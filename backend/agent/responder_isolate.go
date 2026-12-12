package main

// Network isolation: the machine keeps talking to SEER (so it can be
// released and keeps reporting), its DNS servers and its gateway, and
// nothing else. Like the address blocks, every rule is SEER's own and
// carries SEER's name, so lifting isolation removes exactly what was added.

import (
	"fmt"
	"math/big"
	"net"
	"strings"
)

var (
	// Kept reachable whatever the allow list says, so the machine keeps
	// working as a machine: its own loopback, IPv6 neighbour discovery and
	// the DHCP broadcast that renews its address.
	alwaysAllowed = parseNets([]string{"127.0.0.0/8", "::1/128", "fe80::/10", "255.255.255.255/32"})
)

// ---- Windows Firewall --------------------------------------------------

const (
	isolateIn  = "SEER-ISOLATE-IN"
	isolateOut = "SEER-ISOLATE-OUT"
)

var firewallProfiles = map[string]bool{"Domain": true, "Private": true, "Public": true}

// Isolate adds one block rule per direction covering every address except
// the allowed ones. Windows Firewall applies block rules before allow rules,
// so programs that have their own allow rules are cut off too, and no
// existing rule is changed. A firewall profile that is switched off would
// ignore the rules, so any such profile is switched on for the duration and
// named in the returned state, so Release switches it off again.
func (f *netshFirewall) Isolate(allow []*net.IPNet) (string, error) {
	out, err := f.run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name }) -join ','")
	if err != nil {
		return "", fmt.Errorf("could not read the Windows Firewall profiles: %s", out)
	}

	var enabled []string
	for _, name := range strings.Split(lastLine(out), ",") {
		if name = strings.TrimSpace(name); firewallProfiles[name] {
			enabled = append(enabled, name)
		}
	}
	state := strings.Join(enabled, ",")

	if state != "" {
		if out, err := f.run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"Set-NetFirewallProfile -Profile "+state+" -Enabled True"); err != nil {
			return "", fmt.Errorf("could not switch on Windows Firewall: %s", out)
		}
	}

	ranges := strings.Join(append(complementRanges(allow, false), complementRanges(allow, true)...), ",")

	for _, rule := range []struct{ name, direction string }{{isolateIn, "in"}, {isolateOut, "out"}} {
		_, _ = f.run.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule.name)
		if out, err := f.run.Run("netsh", "advfirewall", "firewall", "add", "rule",
			"name="+rule.name, "dir="+rule.direction, "action=block",
			"remoteip="+ranges, "enable=yes", "profile=any"); err != nil {
			_ = f.Release(state) // never leave half an isolation behind
			return "", fmt.Errorf("could not add the isolation rule: %s", out)
		}
	}
	return state, nil
}

func (f *netshFirewall) Release(state string) error {
	var last error
	for _, name := range []string{isolateIn, isolateOut} {
		if out, err := f.run.Run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name); err != nil && !noRulesMatched(out) {
			last = fmt.Errorf("%s", out)
		}
	}

	var profiles []string
	for _, name := range strings.Split(state, ",") {
		if firewallProfiles[strings.TrimSpace(name)] {
			profiles = append(profiles, strings.TrimSpace(name))
		}
	}
	if len(profiles) > 0 {
		if out, err := f.run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"Set-NetFirewallProfile -Profile "+strings.Join(profiles, ",")+" -Enabled False"); err != nil {
			last = fmt.Errorf("%s", out)
		}
	}
	return last
}

// complementRanges lists, as netsh "first-last" ranges, every address of
// one family that is not in allow (or always allowed).
func complementRanges(allow []*net.IPNet, v6 bool) []string {
	bits := 32
	if v6 {
		bits = 128
	}

	type span struct{ first, last *big.Int }
	var spans []span
	for _, network := range append(append([]*net.IPNet{}, allow...), alwaysAllowed...) {
		if (network.IP.To4() == nil) != v6 {
			continue
		}
		first, last := networkBounds(network, bits)
		spans = append(spans, span{first, last})
	}

	// sort by start
	for i := 1; i < len(spans); i++ {
		for j := i; j > 0 && spans[j].first.Cmp(spans[j-1].first) < 0; j-- {
			spans[j], spans[j-1] = spans[j-1], spans[j]
		}
	}

	one := big.NewInt(1)
	maximum := new(big.Int).Sub(new(big.Int).Lsh(one, uint(bits)), one)
	next := big.NewInt(0)
	var out []string

	for _, item := range spans {
		if item.first.Cmp(next) > 0 {
			out = append(out, formatRange(next, new(big.Int).Sub(item.first, one), v6))
		}
		if after := new(big.Int).Add(item.last, one); after.Cmp(next) > 0 {
			next = after
		}
	}
	if next.Cmp(maximum) <= 0 {
		out = append(out, formatRange(next, maximum, v6))
	}
	return out
}

func networkBounds(network *net.IPNet, bits int) (*big.Int, *big.Int) {
	ip := network.IP.To16()
	if bits == 32 {
		ip = network.IP.To4()
	}
	first := new(big.Int).SetBytes(ip.Mask(network.Mask))
	ones, _ := network.Mask.Size()
	size := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones))
	last := new(big.Int).Sub(new(big.Int).Add(first, size), big.NewInt(1))
	return first, last
}

func formatRange(first, last *big.Int, v6 bool) string {
	return bigToIP(first, v6).String() + "-" + bigToIP(last, v6).String()
}

func bigToIP(value *big.Int, v6 bool) net.IP {
	size := 4
	if v6 {
		size = 16
	}
	raw := value.Bytes()
	ip := make(net.IP, size)
	copy(ip[size-len(raw):], raw)
	return ip
}

// ---- iptables ----------------------------------------------------------

const (
	chainIsolateIn  = "SEER-ISOLATE-IN"
	chainIsolateOut = "SEER-ISOLATE-OUT"
)

// Isolate builds two chains per address family: return (carry on as
// normal) for allowed addresses and loopback, drop everything else.
func (f *iptablesFirewall) Isolate(allow []*net.IPNet) (string, error) {
	for _, family := range []struct {
		tool string
		v6   bool
	}{{"iptables", false}, {"ip6tables", true}} {
		var rulesIn, rulesOut [][]string
		rulesIn = append(rulesIn, []string{"-i", "lo", "-j", "RETURN"})
		rulesOut = append(rulesOut, []string{"-o", "lo", "-j", "RETURN"})
		for _, network := range append(append([]*net.IPNet{}, allow...), alwaysAllowed...) {
			if (network.IP.To4() == nil) != family.v6 {
				continue
			}
			rulesIn = append(rulesIn, []string{"-s", network.String(), "-j", "RETURN"})
			rulesOut = append(rulesOut, []string{"-d", network.String(), "-j", "RETURN"})
		}
		rulesIn = append(rulesIn, []string{"-j", "DROP"})
		rulesOut = append(rulesOut, []string{"-j", "DROP"})

		for _, chain := range []struct {
			name, parent string
			rules        [][]string
		}{{chainIsolateIn, "INPUT", rulesIn}, {chainIsolateOut, "OUTPUT", rulesOut}} {
			_, _ = f.run.Run(family.tool, "-w", "-N", chain.name)
			if out, err := f.run.Run(family.tool, "-w", "-F", chain.name); err != nil {
				_ = f.Release("")
				return "", fmt.Errorf("%s: %s", family.tool, out)
			}
			for _, rule := range chain.rules {
				if out, err := f.run.Run(family.tool, append([]string{"-w", "-A", chain.name}, rule...)...); err != nil {
					_ = f.Release("")
					return "", fmt.Errorf("%s: %s", family.tool, out)
				}
			}
			if _, err := f.run.Run(family.tool, "-w", "-C", chain.parent, "-j", chain.name); err != nil {
				if out, err := f.run.Run(family.tool, "-w", "-I", chain.parent, "1", "-j", chain.name); err != nil {
					_ = f.Release("")
					return "", fmt.Errorf("%s: cannot hook chain %s: %s", family.tool, chain.name, out)
				}
			}
		}
	}
	return "", nil
}

func (f *iptablesFirewall) Release(string) error {
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, chain := range []struct{ name, parent string }{{chainIsolateIn, "INPUT"}, {chainIsolateOut, "OUTPUT"}} {
			for range 5 {
				if _, err := f.run.Run(tool, "-w", "-D", chain.parent, "-j", chain.name); err != nil {
					break
				}
			}
			_, _ = f.run.Run(tool, "-w", "-F", chain.name)
			_, _ = f.run.Run(tool, "-w", "-X", chain.name)
		}
	}
	return nil
}

// ---- nftables ----------------------------------------------------------

const nftIsolateTable = "seer_isolate"

// Isolate uses a table of its own, so lifting isolation is deleting it.
func (f *nftFirewall) Isolate(allow []*net.IPNet) (string, error) {
	_, _ = f.run.Run("nft", "delete", "table", "inet", nftIsolateTable)

	steps := [][]string{
		{"add", "table", "inet", nftIsolateTable},
		{"add", "chain", "inet", nftIsolateTable, "input", "{", "type", "filter", "hook", "input", "priority", "-20", ";", "policy", "accept", ";", "}"},
		{"add", "chain", "inet", nftIsolateTable, "output", "{", "type", "filter", "hook", "output", "priority", "-20", ";", "policy", "accept", ";", "}"},
		{"add", "rule", "inet", nftIsolateTable, "input", "iif", "lo", "accept"},
		{"add", "rule", "inet", nftIsolateTable, "output", "oif", "lo", "accept"},
	}
	for _, network := range append(append([]*net.IPNet{}, allow...), alwaysAllowed...) {
		family := "ip"
		if network.IP.To4() == nil {
			family = "ip6"
		}
		steps = append(steps,
			[]string{"add", "rule", "inet", nftIsolateTable, "input", family, "saddr", network.String(), "accept"},
			[]string{"add", "rule", "inet", nftIsolateTable, "output", family, "daddr", network.String(), "accept"})
	}
	steps = append(steps,
		[]string{"add", "rule", "inet", nftIsolateTable, "input", "drop"},
		[]string{"add", "rule", "inet", nftIsolateTable, "output", "drop"})

	for _, step := range steps {
		if out, err := f.run.Run("nft", step...); err != nil {
			_ = f.Release("")
			return "", fmt.Errorf("nft: %s", out)
		}
	}
	return "", nil
}

func (f *nftFirewall) Release(string) error {
	_, _ = f.run.Run("nft", "delete", "table", "inet", nftIsolateTable)
	return nil
}

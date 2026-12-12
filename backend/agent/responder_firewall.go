package main

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Runner runs a fixed program with fixed arguments. It never uses a
// shell, so nothing a command carries can be interpreted as code.
type Runner interface {
	Run(name string, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

// Firewall adds and removes the rules that cut an address off. Only
// SEER's own chains or table are ever touched.
type Firewall interface {
	Name() string
	Block(ip net.IP) error
	Unblock(ip net.IP) error
	// Reset removes everything SEER added.
	Reset() error
}

const (
	chainIn  = "SEER-BLOCK"
	chainOut = "SEER-BLOCK-OUT"
)

// ---- iptables -------------------------------------------------------

// iptablesFirewall keeps all of SEER's rules in two chains of its own
// (SEER-BLOCK for incoming, SEER-BLOCK-OUT for outgoing). We never edit the
// administrator's rules; we only hook our chains in at the top. That makes
// cleanup trivial and keeps us from disturbing the existing firewall setup.
type iptablesFirewall struct{ run Runner }

func (f *iptablesFirewall) Name() string { return "iptables" }

// tool picks iptables or ip6tables to match the address family.
func (f *iptablesFirewall) tool(ip net.IP) string {
	if ip.To4() != nil {
		return "iptables"
	}
	return "ip6tables"
}

// ensure creates SEER's chains if they are missing and makes sure the main
// INPUT/OUTPUT chains jump into them. It is safe to call before every block.
func (f *iptablesFirewall) ensure(tool string) error {
	for _, chain := range []struct{ name, parent string }{{chainIn, "INPUT"}, {chainOut, "OUTPUT"}} {
		_, _ = f.run.Run(tool, "-w", "-N", chain.name) // already existing is fine
		if _, err := f.run.Run(tool, "-w", "-C", chain.parent, "-j", chain.name); err != nil {
			if out, err := f.run.Run(tool, "-w", "-I", chain.parent, "1", "-j", chain.name); err != nil {
				return fmt.Errorf("%s: cannot hook chain %s: %s", tool, chain.name, out)
			}
		}
	}
	return nil
}

// Block drops traffic in both directions for one address. Each rule is
// checked first (-C) so blocking an already-blocked address does not pile up
// duplicate rules. Dropping outgoing traffic too cuts off a reverse shell
// that is already connected.
func (f *iptablesFirewall) Block(ip net.IP) error {
	tool := f.tool(ip)
	if err := f.ensure(tool); err != nil {
		return err
	}

	for _, rule := range [][]string{
		{chainIn, "-s", ip.String(), "-j", "DROP"},
		{chainOut, "-d", ip.String(), "-j", "DROP"},
	} {
		if _, err := f.run.Run(tool, append([]string{"-w", "-C"}, rule...)...); err == nil {
			continue // already there
		}
		if out, err := f.run.Run(tool, append([]string{"-w", "-A"}, rule...)...); err != nil {
			return fmt.Errorf("%s: %s", tool, out)
		}
	}
	return nil
}

// Unblock removes the rules for one address. It loops a few times in case
// duplicates exist, and reports an error only if a delete really failed.
func (f *iptablesFirewall) Unblock(ip net.IP) error {
	tool := f.tool(ip)
	var last error

	for _, rule := range [][]string{
		{chainIn, "-s", ip.String(), "-j", "DROP"},
		{chainOut, "-d", ip.String(), "-j", "DROP"},
	} {
		for range 5 { // remove duplicates, if any
			if _, err := f.run.Run(tool, append([]string{"-w", "-C"}, rule...)...); err != nil {
				break
			}
			if out, err := f.run.Run(tool, append([]string{"-w", "-D"}, rule...)...); err != nil {
				last = fmt.Errorf("%s: %s", tool, out)
				break
			}
		}
	}
	return last
}

// Reset removes everything SEER added: the hooks and both chains. It is what
// the local kill switch and the uninstaller use.
func (f *iptablesFirewall) Reset() error {
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, chain := range []struct{ name, parent string }{
			{chainIn, "INPUT"}, {chainOut, "OUTPUT"}, {chainIsolateIn, "INPUT"}, {chainIsolateOut, "OUTPUT"},
		} {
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

// ---- nftables -------------------------------------------------------

// nftFirewall is the same idea for systems that use nftables. All rules live in
// one table called "seer", so removing the table removes everything we added.
type nftFirewall struct{ run Runner }

func (f *nftFirewall) Name() string { return "nftables" }

// ensure creates the table and its two chains. The priority is slightly
// ahead of the default (-10) so our drops are applied before other rules.
func (f *nftFirewall) ensure() error {
	steps := [][]string{
		{"add", "table", "inet", "seer"},
		{"add", "chain", "inet", "seer", "input", "{", "type", "filter", "hook", "input", "priority", "-10", ";", "policy", "accept", ";", "}"},
		{"add", "chain", "inet", "seer", "output", "{", "type", "filter", "hook", "output", "priority", "-10", ";", "policy", "accept", ";", "}"},
	}
	for _, step := range steps {
		if out, err := f.run.Run("nft", step...); err != nil {
			return fmt.Errorf("nft: %s", out)
		}
	}
	return nil
}

func nftFamily(ip net.IP) string {
	if ip.To4() != nil {
		return "ip"
	}
	return "ip6"
}

func (f *nftFirewall) rules(ip net.IP) [][]string {
	family := nftFamily(ip)
	return [][]string{
		{"input", family, "saddr", ip.String(), "drop"},
		{"output", family, "daddr", ip.String(), "drop"},
	}
}

func (f *nftFirewall) handles(chain string, match []string) []string {
	out, err := f.run.Run("nft", "-a", "list", "chain", "inet", "seer", chain)
	if err != nil {
		return nil
	}

	wanted := strings.Join(match, " ")
	var handles []string

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		index := strings.LastIndex(line, "# handle ")
		if index < 0 || !strings.HasPrefix(line, wanted) {
			continue
		}
		handles = append(handles, strings.TrimSpace(line[index+len("# handle "):]))
	}
	return handles
}

func (f *nftFirewall) Block(ip net.IP) error {
	if err := f.ensure(); err != nil {
		return err
	}

	for _, rule := range f.rules(ip) {
		if len(f.handles(rule[0], rule[1:])) > 0 {
			continue
		}
		args := append([]string{"add", "rule", "inet", "seer"}, rule...)
		if out, err := f.run.Run("nft", args...); err != nil {
			return fmt.Errorf("nft: %s", out)
		}
	}
	return nil
}

func (f *nftFirewall) Unblock(ip net.IP) error {
	var last error

	for _, rule := range f.rules(ip) {
		for _, handle := range f.handles(rule[0], rule[1:]) {
			if _, err := strconv.Atoi(handle); err != nil {
				continue
			}
			if out, err := f.run.Run("nft", "delete", "rule", "inet", "seer", rule[0], "handle", handle); err != nil {
				last = fmt.Errorf("nft: %s", out)
			}
		}
	}
	return last
}

func (f *nftFirewall) Reset() error {
	_, _ = f.run.Run("nft", "delete", "table", "inet", "seer")
	_, _ = f.run.Run("nft", "delete", "table", "inet", nftIsolateTable)
	return nil
}

package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// netshFirewall blocks an address with Windows Firewall, the same approach
// as Wazuh's netsh active response. Each blocked address gets two rules of
// SEER's own, one per direction, named so they can never collide with an
// administrator's rules and can all be found again:
//
//	SEER-BLOCK-203.0.113.9       (inbound)
//	SEER-BLOCK-OUT-203.0.113.9   (outbound)
//
// The address reaches netsh only after net.ParseIP has accepted it and only
// as ip.String(), and no shell is involved, so nothing in a command can be
// read as a netsh option.
type netshFirewall struct{ run Runner }

func (f *netshFirewall) Name() string { return "Windows Firewall" }

func ruleName(direction string, ip net.IP) string {
	if direction == "out" {
		return "SEER-BLOCK-OUT-" + ip.String()
	}
	return "SEER-BLOCK-" + ip.String()
}

// enabled reports whether any firewall profile is switched on. A rule added
// while every profile is off does nothing, and SEER must not report a block
// that is not really there. PowerShell's object model is used instead of
// netsh's text because netsh's words ("ON", "EIN", "ACTIVÉ") change with
// the Windows display language.
func (f *netshFirewall) enabled() (bool, error) {
	out, err := f.run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"@(Get-NetFirewallProfile | Where-Object { $_.Enabled }).Count")
	if err != nil {
		return false, fmt.Errorf("could not read the Windows Firewall state: %s", out)
	}
	count, err := strconv.Atoi(strings.TrimSpace(lastLine(out)))
	if err != nil {
		return false, fmt.Errorf("unexpected Windows Firewall state %q", out)
	}
	return count > 0, nil
}

func (f *netshFirewall) addRule(direction string, ip net.IP) error {
	// Remove any old copy first so a repeated block never stacks rules.
	_ = f.deleteRule(direction, ip)

	out, err := f.run.Run("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleName(direction, ip),
		"dir="+direction,
		"action=block",
		"remoteip="+ip.String(),
		"enable=yes",
		"profile=any",
	)
	if err != nil {
		return fmt.Errorf("%s", out)
	}
	return nil
}

// deleteRule removes one of SEER's rules. netsh says "No rules match" (and
// exits 1) when the rule is already gone, which is the outcome we wanted.
func (f *netshFirewall) deleteRule(direction string, ip net.IP) error {
	out, err := f.run.Run("netsh", "advfirewall", "firewall", "delete", "rule",
		"name="+ruleName(direction, ip))
	if err != nil && !noRulesMatched(out) {
		return fmt.Errorf("%s", out)
	}
	return nil
}

func noRulesMatched(output string) bool {
	return strings.Contains(strings.ToLower(output), "no rules match")
}

func (f *netshFirewall) Block(ip net.IP) error {
	on, err := f.enabled()
	if err != nil {
		return err
	}
	if !on {
		return fmt.Errorf("Windows Firewall is turned off on every profile, so a block would have no effect")
	}

	if err := f.addRule("in", ip); err != nil {
		return err
	}
	if err := f.addRule("out", ip); err != nil {
		_ = f.deleteRule("in", ip) // never leave half a block behind
		return err
	}
	return nil
}

func (f *netshFirewall) Unblock(ip net.IP) error {
	inErr := f.deleteRule("in", ip)
	outErr := f.deleteRule("out", ip)
	if inErr != nil {
		return inErr
	}
	return outErr
}

// Reset removes every SEER-BLOCK and SEER-ISOLATE rule, whatever address it names. The
// pattern is fixed text, so nothing outside SEER's own rules can match it.
func (f *netshFirewall) Reset() error {
	out, err := f.run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"Get-NetFirewallRule -DisplayName 'SEER-BLOCK-*','SEER-ISOLATE-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
	if err != nil {
		return fmt.Errorf("%s", out)
	}
	return nil
}

func lastLine(output string) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

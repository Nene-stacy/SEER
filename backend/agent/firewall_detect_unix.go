//go:build !windows

package main

import (
	"fmt"
	"os/exec"
)

// detectFirewall prefers iptables (also the compatibility layer on
// nftables systems) and falls back to nft.
func detectFirewall(run Runner) (Firewall, error) {
	if _, err := exec.LookPath("iptables"); err == nil {
		return &iptablesFirewall{run: run}, nil
	}
	if _, err := exec.LookPath("nft"); err == nil {
		return &nftFirewall{run: run}, nil
	}
	return nil, fmt.Errorf("no firewall tool found (install iptables or nftables)")
}

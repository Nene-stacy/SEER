//go:build windows

package main

import (
	"fmt"
	"os/exec"
)

func detectFirewall(run Runner) (Firewall, error) {
	if _, err := exec.LookPath("netsh"); err != nil {
		return nil, fmt.Errorf("netsh was not found, so Windows Firewall cannot be managed")
	}
	return &netshFirewall{run: run}, nil
}

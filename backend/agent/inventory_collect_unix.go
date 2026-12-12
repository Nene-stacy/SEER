//go:build !windows

package main

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	command := exec.CommandContext(ctx, name, args...)
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}

	output, err := command.Output()
	return string(output), err
}

var errNoPackageManager = errors.New("no supported package manager (dpkg or rpm) found")

func collectInventory(ctx context.Context) (*Inventory, error) {
	release := readOSRelease()
	inventory := &Inventory{OSID: release.ID, OSVersion: release.Version, OSName: release.Name}

	if path, err := exec.LookPath("dpkg-query"); err == nil {
		output, err := runCommand(ctx, path, "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n")
		if err != nil {
			return nil, err
		}

		inventory.Manager = "dpkg"
		inventory.Packages = parseDpkg(output)
	} else if path, err := exec.LookPath("rpm"); err == nil {
		output, err := runCommand(ctx, path, "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n")
		if err != nil {
			return nil, err
		}

		inventory.Manager = "rpm"
		inventory.Packages = parseRpm(output)
	} else {
		return nil, errNoPackageManager
	}

	if len(inventory.Packages) > maxPackages {
		inventory.Packages = inventory.Packages[:maxPackages]
	}

	if inventory.Packages == nil {
		inventory.Packages = []Package{}
	}

	return inventory, nil
}

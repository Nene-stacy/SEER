package main

import (
	"bufio"
	"context"
	"errors"
	"log"
	"strings"
	"time"
)

const maxPackages = 40000

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Windows only: the uninstall registry records who shipped it, which
	// is what tells "Google Chrome" apart from a lookalike.
	Publisher string `json:"publisher,omitempty"`
}

// Hotfix is an applied Windows update. The date matters more than the
// identifier: a machine whose newest update is four months old is behind
// on everything Microsoft has shipped since.
type Hotfix struct {
	ID          string `json:"id"`
	InstalledOn string `json:"installed_on,omitempty"`
}

type Inventory struct {
	Manager   string    `json:"manager"`
	OSID      string    `json:"os_id,omitempty"`
	OSVersion string    `json:"os_version,omitempty"`
	OSName    string    `json:"os_name,omitempty"`
	OSBuild   string    `json:"os_build,omitempty"`
	Packages  []Package `json:"packages"`
	Hotfixes  []Hotfix  `json:"hotfixes,omitempty"`
	// Windows: how the machine is set up (Defender, firewall, SMBv1, RDP,
	// UAC, ...), judged on the server like Wazuh's configuration assessment.
	Posture map[string]any `json:"posture,omitempty"`
}

// parseDpkg reads `dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\n'`
// and keeps installed ("ii") packages only.
func parseDpkg(output string) []Package {
	var packages []Package

	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")

		if len(fields) != 3 || !strings.HasPrefix(strings.TrimSpace(fields[0]), "ii") {
			continue
		}

		if fields[1] == "" || fields[2] == "" {
			continue
		}

		packages = append(packages, Package{Name: fields[1], Version: fields[2]})
	}

	return packages
}

// parseRpm reads `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n'`.
func parseRpm(output string) []Package {
	var packages []Package

	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		name, version, ok := strings.Cut(scanner.Text(), "\t")

		if !ok || name == "" || version == "" || name == "gpg-pubkey" {
			continue
		}

		packages = append(packages, Package{Name: name, Version: strings.TrimPrefix(version, "0:")})
	}

	return packages
}

func sendInventory(ctx context.Context, client *Client) error {
	inventory, err := collectInventory(ctx)
	if err != nil {
		return err
	}

	response, err := client.PostJSON(ctx, "/api/v1/agent/inventory", inventory)
	if err != nil {
		return err
	}

	if response.Status != 200 {
		return errors.New("SEER rejected the inventory: " + detail(response))
	}

	log.Printf("reported %d installed packages", len(inventory.Packages))
	return nil
}

func runInventory(ctx context.Context, client *Client, every time.Duration) {
	// Let the first heartbeat and logs go first.
	sleep(ctx, 15*time.Second)

	for ctx.Err() == nil {
		if err := sendInventory(ctx, client); err != nil && ctx.Err() == nil {
			log.Printf("software inventory not sent: %v", err)
		}

		sleep(ctx, every)
	}
}

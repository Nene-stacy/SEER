package main

import (
	"bufio"
	"os"
	"runtime"
	"strings"
)

type OSRelease struct {
	ID      string
	Version string
	Name    string
}

// readOSRelease parses /etc/os-release style content.
func parseOSRelease(content string) OSRelease {
	var release OSRelease

	scanner := bufio.NewScanner(strings.NewReader(content))

	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}

		value = strings.Trim(strings.TrimSpace(value), `"'`)

		switch key {
		case "ID":
			release.ID = value
		case "VERSION_ID":
			release.Version = value
		case "PRETTY_NAME":
			release.Name = value
		}
	}

	return release
}

func readOSRelease() OSRelease {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return OSRelease{}
	}

	return parseOSRelease(string(raw))
}

func readFirstField(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}

	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return ""
	}

	return fields[0]
}

func hostName() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}

	return name
}

func hostArch() string { return runtime.GOARCH }

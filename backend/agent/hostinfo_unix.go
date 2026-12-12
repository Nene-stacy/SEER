//go:build !windows

package main

import "strconv"

func hostOSName() string { return readOSRelease().Name }

func hostKernel() string { return readFirstField("/proc/sys/kernel/osrelease") }

func hostUptimeSeconds() int64 {
	value, err := strconv.ParseFloat(readFirstField("/proc/uptime"), 64)
	if err != nil {
		return 0
	}

	return int64(value)
}

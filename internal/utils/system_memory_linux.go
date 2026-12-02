//go:build linux

// cspell:ignore Totalram cgroup

package utils

import (
	"os"

	"golang.org/x/sys/unix"
)

func platformMemoryLimitBytes() (uint64, bool) {
	var limit uint64
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err == nil && info.Totalram > 0 {
		limit = uint64(info.Totalram) * max(1, uint64(info.Unit))
	}
	procCgroup, _ := os.ReadFile("/proc/self/cgroup")
	if cgLimit, ok := parseCgroupMemoryLimit(string(procCgroup), os.ReadFile); ok && cgLimit > 0 {
		if limit == 0 || cgLimit < limit {
			limit = cgLimit
		}
	}
	return limit, limit > 0
}

//go:build linux

// cspell:ignore Totalram cgroup mountinfo unconvert

package utils

import (
	"os"

	"golang.org/x/sys/unix"
)

func hostPhysicalMemoryBytes() (uint64, bool) {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil || info.Totalram == 0 {
		return 0, false
	}
	//nolint:unconvert // Totalram and Unit are uint32 on 32-bit Linux architectures.
	return uint64(info.Totalram) * max(1, uint64(info.Unit)), true
}

func platformDynamicMemoryLimitBytes() (uint64, bool) {
	mountinfo, _ := os.ReadFile("/proc/self/mountinfo")
	procCgroup, _ := os.ReadFile("/proc/self/cgroup")
	return parseCgroupMemoryLimit(string(mountinfo), string(procCgroup), os.ReadFile)
}

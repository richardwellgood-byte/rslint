//go:build !darwin && !linux && !windows

package utils

func hostPhysicalMemoryBytes() (uint64, bool) {
	return 0, false
}

func platformDynamicMemoryLimitBytes() (uint64, bool) {
	return 0, false
}

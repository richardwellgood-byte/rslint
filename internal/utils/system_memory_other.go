//go:build !darwin && !linux && !windows

package utils

func platformMemoryLimitBytes() (uint64, bool) {
	return 0, false
}

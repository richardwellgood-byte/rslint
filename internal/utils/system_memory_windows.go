//go:build windows

// cspell:ignore JOBOBJECT unconvert

package utils

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

var (
	modKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = modKernel32.NewProc("GlobalMemoryStatusEx")
)

func hostPhysicalMemoryBytes() (uint64, bool) {
	var status memoryStatusEx
	status.length = uint32(unsafe.Sizeof(status))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if r1 == 0 || status.totalPhys == 0 {
		return 0, false
	}
	return status.totalPhys, true
}

func platformDynamicMemoryLimitBytes() (uint64, bool) {
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	err := windows.QueryInformationJobObject(
		0,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
		nil,
	)
	if err != nil {
		return 0, false
	}
	//nolint:unconvert // ProcessMemoryLimit and JobMemoryLimit are uintptr across architectures.
	return parseWindowsJobMemoryLimit(
		info.BasicLimitInformation.LimitFlags,
		uint64(info.ProcessMemoryLimit),
		uint64(info.JobMemoryLimit),
	)
}

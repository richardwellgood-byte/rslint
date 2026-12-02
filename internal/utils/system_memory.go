// cspell:ignore cgroup

package utils

import (
	"math"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
)

// unlimitedCgroupBytesThreshold treats Linux cgroup v1 PAGE_COUNTER_MAX
// (~0x7ffffffffffff000) and larger values (>= 1 EiB) as unbounded.
const unlimitedCgroupBytesThreshold uint64 = 1 << 60

var (
	effectiveMemoryOnce  sync.Once
	effectiveMemoryBytes uint64
)

// EffectiveMemoryLimitBytes returns the process's effective physical or
// container memory ceiling in bytes, taking the minimum positive value between
// the platform memory ceiling and any active Go soft memory limit
// (GOMEMLIMIT / debug.SetMemoryLimit). Returns 0 when unknown.
func EffectiveMemoryLimitBytes() uint64 {
	effectiveMemoryOnce.Do(func() {
		effectiveMemoryBytes = resolveEffectiveMemoryLimit(platformMemoryLimitBytes)
	})
	return effectiveMemoryBytes
}

func resolveEffectiveMemoryLimit(platform func() (uint64, bool)) uint64 {
	var limit uint64
	if total, ok := platform(); ok && total > 0 {
		limit = total
	}
	if goMemLimit := debug.SetMemoryLimit(-1); goMemLimit > 0 && goMemLimit < math.MaxInt64 {
		if soft := uint64(goMemLimit); limit == 0 || soft < limit {
			limit = soft
		}
	}
	return limit
}

// parseCgroupMemoryLimit inspects Linux cgroup v2 (memory.max, memory.high) and
// cgroup v1 (memory.limit_in_bytes) hierarchies from /proc/self/cgroup up to the
// root mount, returning the tightest finite positive byte limit.
func parseCgroupMemoryLimit(procSelfCgroup string, readFile func(string) ([]byte, error)) (uint64, bool) {
	var minLimit uint64
	found := false
	record := func(candidate uint64, ok bool) {
		if !ok || candidate == 0 || candidate >= unlimitedCgroupBytesThreshold {
			return
		}
		if !found || candidate < minLimit {
			minLimit = candidate
			found = true
		}
	}

	seenV2 := false
	seenV1 := false
	for line := range strings.SplitSeq(procSelfCgroup, "\n") {
		line = strings.Trim(line, " \t\r\n")
		if line == "" {
			continue
		}
		firstColon := strings.IndexByte(line, ':')
		if firstColon < 0 {
			continue
		}
		rest := line[firstColon+1:]
		secondColon := strings.IndexByte(rest, ':')
		if secondColon < 0 {
			continue
		}
		controllers := rest[:secondColon]
		relPath := path.Clean("/" + strings.TrimPrefix(rest[secondColon+1:], "/"))
		if controllers == "" {
			seenV2 = true
			walkCgroupAncestors("/sys/fs/cgroup", relPath, func(dir string) {
				record(readCgroupUintFile(path.Join(dir, "memory.max"), readFile))
				record(readCgroupUintFile(path.Join(dir, "memory.high"), readFile))
			})
			continue
		}
		for ctrl := range strings.SplitSeq(controllers, ",") {
			if ctrl == "memory" {
				seenV1 = true
				walkCgroupAncestors("/sys/fs/cgroup/memory", relPath, func(dir string) {
					record(readCgroupUintFile(path.Join(dir, "memory.limit_in_bytes"), readFile))
				})
				break
			}
		}
	}

	if !seenV2 {
		record(readCgroupUintFile("/sys/fs/cgroup/memory.max", readFile))
		record(readCgroupUintFile("/sys/fs/cgroup/memory.high", readFile))
	}
	if !seenV1 {
		record(readCgroupUintFile("/sys/fs/cgroup/memory/memory.limit_in_bytes", readFile))
	}
	return minLimit, found
}

func walkCgroupAncestors(mountRoot, relPath string, visit func(dir string)) {
	cur := path.Clean("/" + strings.TrimPrefix(relPath, "/"))
	for {
		if cur == "/" || cur == "." {
			visit(mountRoot)
			return
		}
		visit(path.Join(mountRoot, strings.TrimPrefix(cur, "/")))
		parent := path.Dir(cur)
		if parent == cur {
			visit(mountRoot)
			return
		}
		cur = parent
	}
}

func readCgroupUintFile(filePath string, readFile func(string) ([]byte, error)) (uint64, bool) {
	data, err := readFile(filePath)
	if err != nil {
		return 0, false
	}
	raw := strings.Trim(string(data), " \t\r\n")
	if raw == "" || raw == "max" {
		return 0, false
	}
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || val == 0 || val >= unlimitedCgroupBytesThreshold {
		return 0, false
	}
	return val, true
}

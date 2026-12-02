// cspell:ignore cgroup fstype mountinfo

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

const (
	windowsJobLimitProcessMemory = 0x00000100
	windowsJobLimitJobMemory     = 0x00000200
)

var (
	physicalMemoryOnce  sync.Once
	physicalMemoryBytes uint64
	physicalMemoryKnown bool
)

func cachedHostPhysicalMemoryBytes() (uint64, bool) {
	physicalMemoryOnce.Do(func() {
		physicalMemoryBytes, physicalMemoryKnown = hostPhysicalMemoryBytes()
	})
	return physicalMemoryBytes, physicalMemoryKnown
}

// EffectiveMemoryLimitBytes returns the process's effective physical,
// container, or job memory ceiling in bytes, intersected with any active Go
// soft memory limit (GOMEMLIMIT / debug.SetMemoryLimit). Host physical RAM is
// cached once; dynamic container/job quotas and Go's soft limit are read on
// each call. The boolean reports whether a finite limit (including 0) is known.
func EffectiveMemoryLimitBytes() (uint64, bool) {
	return resolveEffectiveMemoryLimit(cachedHostPhysicalMemoryBytes, platformDynamicMemoryLimitBytes)
}

func resolveEffectiveMemoryLimit(
	physical func() (uint64, bool),
	dynamic func() (uint64, bool),
) (uint64, bool) {
	var limit uint64
	known := false
	merge := func(candidate uint64, ok bool) {
		if !ok {
			return
		}
		if !known || candidate < limit {
			limit = candidate
			known = true
		}
	}
	if total, ok := physical(); ok && total > 0 {
		merge(total, true)
	}
	if quota, ok := dynamic(); ok && quota > 0 {
		merge(quota, true)
	}
	if goMemLimit := debug.SetMemoryLimit(-1); goMemLimit >= 0 && goMemLimit < math.MaxInt64 {
		merge(uint64(goMemLimit), true)
	}
	return limit, known
}

func parseWindowsJobMemoryLimit(limitFlags uint32, processLimit, jobLimit uint64) (uint64, bool) {
	var limit uint64
	found := false
	if limitFlags&windowsJobLimitProcessMemory != 0 && processLimit > 0 {
		limit = processLimit
		found = true
	}
	if limitFlags&windowsJobLimitJobMemory != 0 && jobLimit > 0 && (!found || jobLimit < limit) {
		limit = jobLimit
		found = true
	}
	return limit, found
}

type cgroupMount struct {
	root       string
	mountPoint string
}

// parseCgroupMemoryLimit inspects Linux cgroup v2 (memory.max, memory.high) and
// cgroup v1 (memory.limit_in_bytes) hierarchies resolved via /proc/self/mountinfo
// and /proc/self/cgroup up to each mount root, returning the tightest finite
// positive byte limit.
func parseCgroupMemoryLimit(
	mountinfo string,
	procSelfCgroup string,
	readFile func(string) ([]byte, error),
) (uint64, bool) {
	v2Mounts, v1Mounts := parseCgroupMounts(mountinfo)
	if len(v2Mounts) == 0 {
		v2Mounts = []cgroupMount{{root: "/", mountPoint: "/sys/fs/cgroup"}}
	}
	if len(v1Mounts) == 0 {
		v1Mounts = []cgroupMount{{root: "/", mountPoint: "/sys/fs/cgroup/memory"}}
	}

	var minLimit uint64
	found := false
	record := func(candidate uint64, ok bool) {
		if ok && (!found || candidate < minLimit) {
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
		relPath := cleanRootedPath(rest[secondColon+1:])
		if controllers == "" {
			for _, m := range v2Mounts {
				if subRel, ok := resolveCgroupRelativePath(m.root, relPath); ok {
					seenV2 = true
					walkCgroupAncestors(m.mountPoint, subRel, func(dir string) {
						record(readCgroupUintFile(path.Join(dir, "memory.max"), readFile))
						record(readCgroupUintFile(path.Join(dir, "memory.high"), readFile))
					})
				}
			}
			continue
		}
		for ctrl := range strings.SplitSeq(controllers, ",") {
			if ctrl == "memory" {
				for _, m := range v1Mounts {
					if subRel, ok := resolveCgroupRelativePath(m.root, relPath); ok {
						seenV1 = true
						walkCgroupAncestors(m.mountPoint, subRel, func(dir string) {
							record(readCgroupUintFile(path.Join(dir, "memory.limit_in_bytes"), readFile))
						})
					}
				}
				break
			}
		}
	}

	if !seenV2 {
		for _, m := range v2Mounts {
			record(readCgroupUintFile(path.Join(m.mountPoint, "memory.max"), readFile))
			record(readCgroupUintFile(path.Join(m.mountPoint, "memory.high"), readFile))
		}
	}
	if !seenV1 {
		for _, m := range v1Mounts {
			record(readCgroupUintFile(path.Join(m.mountPoint, "memory.limit_in_bytes"), readFile))
		}
	}
	return minLimit, found
}

func parseCgroupMounts(mountinfo string) (v2 []cgroupMount, v1Memory []cgroupMount) {
	for line := range strings.SplitSeq(mountinfo, "\n") {
		line = strings.Trim(line, " \t\r\n")
		sep := strings.Index(line, " - ")
		if sep < 0 {
			continue
		}
		pre := strings.Fields(line[:sep])
		post := strings.Fields(line[sep+3:])
		if len(pre) < 5 || len(post) < 3 {
			continue
		}
		fstype := post[0]
		if fstype != "cgroup2" && fstype != "cgroup" {
			continue
		}
		mount := cgroupMount{
			root:       cleanRootedPath(unescapeMountinfoPath(pre[3])),
			mountPoint: cleanRootedPath(unescapeMountinfoPath(pre[4])),
		}
		if fstype == "cgroup2" {
			v2 = append(v2, mount)
			continue
		}
		for opt := range strings.SplitSeq(post[2], ",") {
			if opt == "memory" {
				v1Memory = append(v1Memory, mount)
				break
			}
		}
	}
	return v2, v1Memory
}

func unescapeMountinfoPath(raw string) string {
	if strings.IndexByte(raw, '\\') < 0 {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+3 < len(raw) &&
			raw[i+1] >= '0' && raw[i+1] <= '3' &&
			raw[i+2] >= '0' && raw[i+2] <= '7' &&
			raw[i+3] >= '0' && raw[i+3] <= '7' {
			b.WriteByte((raw[i+1]-'0')<<6 | (raw[i+2]-'0')<<3 | (raw[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func cleanRootedPath(p string) string {
	return path.Clean("/" + strings.TrimPrefix(p, "/"))
}

func resolveCgroupRelativePath(mountRoot, cgroupRelPath string) (string, bool) {
	if mountRoot == "/" || cgroupRelPath == "/" {
		return cgroupRelPath, true
	}
	if cgroupRelPath == mountRoot {
		return "/", true
	}
	if strings.HasPrefix(cgroupRelPath, mountRoot+"/") {
		return cgroupRelPath[len(mountRoot):], true
	}
	return "", false
}

func walkCgroupAncestors(mountPoint, relPath string, visit func(dir string)) {
	cur := cleanRootedPath(relPath)
	for {
		if cur == "/" || cur == "." {
			visit(mountPoint)
			return
		}
		visit(path.Join(mountPoint, strings.TrimPrefix(cur, "/")))
		parent := path.Dir(cur)
		if parent == cur {
			visit(mountPoint)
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

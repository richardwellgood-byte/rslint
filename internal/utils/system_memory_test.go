// cspell:ignore cgroup cgroupv cpuacct kubepods mountinfo mountpoint noatime nodev noexec nosuid pids relatime

package utils

import (
	"errors"
	"math"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestEffectiveMemoryLimitBytes(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	first, firstOK := EffectiveMemoryLimitBytes()
	second, secondOK := EffectiveMemoryLimitBytes()
	if first != second || firstOK != secondOK {
		t.Fatalf("EffectiveMemoryLimitBytes() changed across calls: (%d, %v) vs (%d, %v)", first, firstOK, second, secondOK)
	}
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		total, ok := hostPhysicalMemoryBytes()
		if !ok || total == 0 {
			t.Fatalf("hostPhysicalMemoryBytes() on %s = (%d, %v), want (> 0, true)", runtime.GOOS, total, ok)
		}
		if !firstOK || first == 0 {
			t.Fatalf("EffectiveMemoryLimitBytes() on %s = (%d, %v), want (> 0, true)", runtime.GOOS, first, firstOK)
		}
	}

	// Lowering Go's soft limit dynamically in a running process must take effect immediately.
	debug.SetMemoryLimit(2 << 30)
	if got, ok := EffectiveMemoryLimitBytes(); !ok || got > 2<<30 {
		t.Fatalf("EffectiveMemoryLimitBytes() after SetMemoryLimit(2 GiB) = (%d, %v), want (<= 2 GiB, true)", got, ok)
	}
	debug.SetMemoryLimit(0)
	if got, ok := EffectiveMemoryLimitBytes(); !ok || got != 0 {
		t.Fatalf("EffectiveMemoryLimitBytes() after SetMemoryLimit(0) = (%d, %v), want (0, true)", got, ok)
	}
}

func TestResolveEffectiveMemoryLimitDynamicAndZeroSoftLimit(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	none := func() (uint64, bool) { return 0, false }
	phys64 := func() (uint64, bool) { return 64 << 30, true }

	debug.SetMemoryLimit(math.MaxInt64)
	if got, ok := resolveEffectiveMemoryLimit(phys64, none); !ok || got != 64<<30 {
		t.Fatalf("unbounded GOMEMLIMIT with 64 GiB physical = (%d, %v), want (%d, true)", got, ok, uint64(64<<30))
	}
	if got, ok := resolveEffectiveMemoryLimit(none, none); ok || got != 0 {
		t.Fatalf("unbounded GOMEMLIMIT with unknown platform = (%d, %v), want (0, false)", got, ok)
	}

	// Dynamic container quota lowered from 8 GiB to 2 GiB without restarting process.
	quota := uint64(8 << 30)
	dyn := func() (uint64, bool) { return quota, true }
	if got, ok := resolveEffectiveMemoryLimit(phys64, dyn); !ok || got != 8<<30 {
		t.Fatalf("initial 8 GiB dynamic quota = (%d, %v), want (%d, true)", got, ok, uint64(8<<30))
	}
	quota = 2 << 30
	if got, ok := resolveEffectiveMemoryLimit(phys64, dyn); !ok || got != 2<<30 {
		t.Fatalf("lowered 2 GiB dynamic quota = (%d, %v), want (%d, true)", got, ok, uint64(2<<30))
	}

	debug.SetMemoryLimit(4 << 30)
	if got, ok := resolveEffectiveMemoryLimit(phys64, none); !ok || got != 4<<30 {
		t.Fatalf("4 GiB GOMEMLIMIT with 64 GiB platform = (%d, %v), want (%d, true)", got, ok, uint64(4<<30))
	}
	if got, ok := resolveEffectiveMemoryLimit(phys64, dyn); !ok || got != 2<<30 {
		t.Fatalf("4 GiB GOMEMLIMIT with 2 GiB cgroup = (%d, %v), want (%d, true)", got, ok, uint64(2<<30))
	}

	// Explicit GOMEMLIMIT=0B returns (0, true) so constrained tier is selected even on 64 GiB hosts.
	debug.SetMemoryLimit(0)
	if got, ok := resolveEffectiveMemoryLimit(phys64, none); !ok || got != 0 {
		t.Fatalf("GOMEMLIMIT=0B on 64 GiB host = (%d, %v), want (0, true)", got, ok)
	}
	if got, ok := resolveEffectiveMemoryLimit(none, none); !ok || got != 0 {
		t.Fatalf("GOMEMLIMIT=0B on unknown host = (%d, %v), want (0, true)", got, ok)
	}
}

func TestParseWindowsJobMemoryLimit(t *testing.T) {
	if got, ok := parseWindowsJobMemoryLimit(0, 2<<30, 4<<30); ok || got != 0 {
		t.Fatalf("no flags set = (%d, %v), want (0, false)", got, ok)
	}
	if got, ok := parseWindowsJobMemoryLimit(windowsJobLimitProcessMemory, 3<<30, 1<<30); !ok || got != 3<<30 {
		t.Fatalf("process limit only = (%d, %v), want (%d, true)", got, ok, uint64(3<<30))
	}
	if got, ok := parseWindowsJobMemoryLimit(windowsJobLimitJobMemory, 1<<30, 2<<30); !ok || got != 2<<30 {
		t.Fatalf("job limit only = (%d, %v), want (%d, true)", got, ok, uint64(2<<30))
	}
	both := uint32(windowsJobLimitProcessMemory | windowsJobLimitJobMemory)
	if got, ok := parseWindowsJobMemoryLimit(both, 4<<30, 2<<30); !ok || got != 2<<30 {
		t.Fatalf("both limits active = (%d, %v), want tighter (%d, true)", got, ok, uint64(2<<30))
	}
}

func TestParseCgroupMemoryLimit(t *testing.T) {
	errMissing := errors.New("not found")
	reader := func(files map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if content, ok := files[p]; ok {
				return []byte(content), nil
			}
			return nil, errMissing
		}
	}

	t.Run("nonstandard cgroup v2 mountpoint and container mountRoot in mountinfo", func(t *testing.T) {
		mountinfo := "29 22 0:26 /docker/ctr1 /mnt/custom\\040cgroup2 rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw\n"
		files := map[string]string{
			"/mnt/custom cgroup2/sub/memory.max":  "max\n",
			"/mnt/custom cgroup2/sub/memory.high": "max\n",
			"/mnt/custom cgroup2/memory.max":      "2147483648\n",
			"/mnt/custom cgroup2/memory.high":     "max\n",
		}
		got, ok := parseCgroupMemoryLimit(mountinfo, "0::/docker/ctr1/sub\n", reader(files))
		if !ok || got != 2147483648 {
			t.Fatalf("parseCgroupMemoryLimit(nonstandard v2 mount) = (%d, %v), want (2147483648, true)", got, ok)
		}
	})

	t.Run("nonstandard cgroup v1 memory mountpoint in mountinfo", func(t *testing.T) {
		mountinfo := "31 24 0:28 / /var/run/cgroupv1/mem rw,noatime - cgroup cgroup rw,cpu,memory\n"
		files := map[string]string{
			"/var/run/cgroupv1/mem/pods/p1/memory.limit_in_bytes": "1610612736\n",
		}
		got, ok := parseCgroupMemoryLimit(mountinfo, "5:cpu,memory:/pods/p1\n", reader(files))
		if !ok || got != 1610612736 {
			t.Fatalf("parseCgroupMemoryLimit(nonstandard v1 mount) = (%d, %v), want (1610612736, true)", got, ok)
		}
	})

	t.Run("cgroup v2 walks ancestors past max leaf and honors tighter memory.high", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/kubepods/pod1/ctr/memory.max":  "max\n",
			"/sys/fs/cgroup/kubepods/pod1/ctr/memory.high": "max\n",
			"/sys/fs/cgroup/kubepods/pod1/memory.max":      "4294967296\n",
			"/sys/fs/cgroup/kubepods/pod1/memory.high":     "3221225472\n",
			"/sys/fs/cgroup/memory.max":                    "max\n",
		}
		got, ok := parseCgroupMemoryLimit("", "0::/kubepods/pod1/ctr\n", reader(files))
		if !ok || got != 3221225472 {
			t.Fatalf("parseCgroupMemoryLimit(v2 ancestor) = (%d, %v), want (3221225472, true)", got, ok)
		}
	})

	t.Run("cgroup v2 private namespace root path", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/memory.max":  "2147483648\n",
			"/sys/fs/cgroup/memory.high": "max\n",
		}
		got, ok := parseCgroupMemoryLimit("", "0::/\n", reader(files))
		if !ok || got != 2147483648 {
			t.Fatalf("parseCgroupMemoryLimit(v2 root) = (%d, %v), want (2147483648, true)", got, ok)
		}
	})

	t.Run("cgroup v1 ignores PAGE_COUNTER_MAX and walks to bounded ancestor", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/memory/docker/ctr/memory.limit_in_bytes": "9223372036854771712\n",
			"/sys/fs/cgroup/memory/docker/memory.limit_in_bytes":     "2147483648\n",
		}
		procCgroup := "8:cpu,cpuacct:/docker/ctr\n5:memory:/docker/ctr\n"
		got, ok := parseCgroupMemoryLimit("", procCgroup, reader(files))
		if !ok || got != 2147483648 {
			t.Fatalf("parseCgroupMemoryLimit(v1 ancestor) = (%d, %v), want (2147483648, true)", got, ok)
		}
	})

	t.Run("hybrid v1 and v2 selects tighter limit", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/system.slice/memory.max":                "8589934592\n",
			"/sys/fs/cgroup/memory/pod1/memory.limit_in_bytes":      "4294967296\n",
			"/sys/fs/cgroup/memory/memory.limit_in_bytes":           "9223372036854775807\n",
			"/sys/fs/cgroup/system.slice/svc/memory.max":            "max\n",
			"/sys/fs/cgroup/system.slice/svc/memory.high":           "max\n",
			"/sys/fs/cgroup/memory/pod1/ctr1/memory.limit_in_bytes": "9223372036854771712\n",
		}
		procCgroup := "0::/system.slice/svc\n4:pids,memory:/pod1/ctr1\n"
		got, ok := parseCgroupMemoryLimit("", procCgroup, reader(files))
		if !ok || got != 4294967296 {
			t.Fatalf("parseCgroupMemoryLimit(hybrid) = (%d, %v), want (4294967296, true)", got, ok)
		}
	})

	t.Run("unbounded max and PAGE_COUNTER_MAX return false", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/memory.max":                   "max\n",
			"/sys/fs/cgroup/memory.high":                  "max\n",
			"/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n",
		}
		if got, ok := parseCgroupMemoryLimit("", "0::/\n3:memory:/\n", reader(files)); ok || got != 0 {
			t.Fatalf("parseCgroupMemoryLimit(unbounded) = (%d, %v), want (0, false)", got, ok)
		}
	})

	t.Run("empty proc cgroup falls back to root mount", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/memory.max": "6442450944\n",
		}
		got, ok := parseCgroupMemoryLimit("", "", reader(files))
		if !ok || got != 6442450944 {
			t.Fatalf("parseCgroupMemoryLimit(fallback) = (%d, %v), want (6442450944, true)", got, ok)
		}
	})
}

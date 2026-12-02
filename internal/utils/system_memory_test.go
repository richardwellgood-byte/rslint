// cspell:ignore cgroup cpuacct kubepods pids

package utils

import (
	"errors"
	"math"
	"runtime"
	"runtime/debug"
	"testing"
)

func TestEffectiveMemoryLimitBytes(t *testing.T) {
	first := EffectiveMemoryLimitBytes()
	second := EffectiveMemoryLimitBytes()
	if first != second {
		t.Fatalf("EffectiveMemoryLimitBytes() changed across calls: %d vs %d", first, second)
	}
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		total, ok := platformMemoryLimitBytes()
		if !ok || total == 0 {
			t.Fatalf("platformMemoryLimitBytes() on %s = (%d, %v), want (> 0, true)", runtime.GOOS, total, ok)
		}
		if first == 0 {
			t.Fatalf("EffectiveMemoryLimitBytes() on %s = 0, want > 0", runtime.GOOS)
		}
	}
}

func TestResolveEffectiveMemoryLimitWithGOMEMLIMIT(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	debug.SetMemoryLimit(math.MaxInt64)
	if got := resolveEffectiveMemoryLimit(func() (uint64, bool) { return 8 << 30, true }); got != 8<<30 {
		t.Fatalf("unbounded GOMEMLIMIT with 8 GiB platform = %d, want %d", got, uint64(8<<30))
	}
	if got := resolveEffectiveMemoryLimit(func() (uint64, bool) { return 0, false }); got != 0 {
		t.Fatalf("unbounded GOMEMLIMIT with unknown platform = %d, want 0", got)
	}

	debug.SetMemoryLimit(4 << 30)
	if got := resolveEffectiveMemoryLimit(func() (uint64, bool) { return 16 << 30, true }); got != 4<<30 {
		t.Fatalf("4 GiB GOMEMLIMIT with 16 GiB platform = %d, want %d", got, uint64(4<<30))
	}
	if got := resolveEffectiveMemoryLimit(func() (uint64, bool) { return 2 << 30, true }); got != 2<<30 {
		t.Fatalf("4 GiB GOMEMLIMIT with 2 GiB cgroup/platform = %d, want %d", got, uint64(2<<30))
	}
	if got := resolveEffectiveMemoryLimit(func() (uint64, bool) { return 0, false }); got != 4<<30 {
		t.Fatalf("4 GiB GOMEMLIMIT with unknown platform = %d, want %d", got, uint64(4<<30))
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

	t.Run("cgroup v2 walks ancestors past max leaf and honors tighter memory.high", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/kubepods/pod1/ctr/memory.max":  "max\n",
			"/sys/fs/cgroup/kubepods/pod1/ctr/memory.high": "max\n",
			"/sys/fs/cgroup/kubepods/pod1/memory.max":      "4294967296\n",
			"/sys/fs/cgroup/kubepods/pod1/memory.high":     "3221225472\n",
			"/sys/fs/cgroup/memory.max":                    "max\n",
		}
		got, ok := parseCgroupMemoryLimit("0::/kubepods/pod1/ctr\n", reader(files))
		if !ok || got != 3221225472 {
			t.Fatalf("parseCgroupMemoryLimit(v2 ancestor) = (%d, %v), want (3221225472, true)", got, ok)
		}
	})

	t.Run("cgroup v2 private namespace root path", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/memory.max":  "2147483648\n",
			"/sys/fs/cgroup/memory.high": "max\n",
		}
		got, ok := parseCgroupMemoryLimit("0::/\n", reader(files))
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
		got, ok := parseCgroupMemoryLimit(procCgroup, reader(files))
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
		got, ok := parseCgroupMemoryLimit(procCgroup, reader(files))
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
		if got, ok := parseCgroupMemoryLimit("0::/\n3:memory:/\n", reader(files)); ok || got != 0 {
			t.Fatalf("parseCgroupMemoryLimit(unbounded) = (%d, %v), want (0, false)", got, ok)
		}
	})

	t.Run("empty proc cgroup falls back to root mount", func(t *testing.T) {
		files := map[string]string{
			"/sys/fs/cgroup/memory.max": "6442450944\n",
		}
		got, ok := parseCgroupMemoryLimit("", reader(files))
		if !ok || got != 6442450944 {
			t.Fatalf("parseCgroupMemoryLimit(fallback) = (%d, %v), want (6442450944, true)", got, ok)
		}
	})
}

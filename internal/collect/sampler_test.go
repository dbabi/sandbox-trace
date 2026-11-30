package collect

import (
	"testing"
	"time"

	"github.com/dbabi/sandbox-trace/internal/capture"
)

func newTestSampler(lookup func(uint64) (string, bool)) (*sampler, *capture.Capture) {
	start := time.Now()
	c := &capture.Capture{Cgroups: map[uint64]string{1: "/sandbox-trace-1", 2: "/", 3: "/user.slice"}}
	return &sampler{
		c:      c,
		lookup: lookup,
		read:   func(string) (uint64, error) { return 4096, nil },
		now:    func() uint64 { return uint64(time.Since(start)) },
	}, c
}

// TestSamplerSlowLookup blocks the lookup of a new cgroup for 100 ms: the
// named cgroup still gets its samples every 5 ms meanwhile. A lookup that
// blocked the loop would give none. 100 ms, not 20: under go test -race
// ./... in the 4-vCPU VM the loop once got no tick for 23 ms.
func TestSamplerSlowLookup(t *testing.T) {
	var s *sampler
	var from, to uint64
	s, c := newTestSampler(func(uint64) (string, bool) {
		from = s.now()
		time.Sleep(100 * time.Millisecond)
		to = s.now()
		return "/x", true
	})
	newCg := make(chan uint64)
	done := make(chan struct{})
	go func() {
		s.run(5*time.Millisecond, newCg)
		close(done)
	}()
	newCg <- 4
	time.Sleep(110 * time.Millisecond)
	close(newCg)
	<-done
	n := 0
	for _, m := range c.Mem {
		if m.Cgid == 1 && m.TS >= from && m.TS <= to {
			n++
		}
		if m.Cgid == 2 || m.Cgid == 3 {
			t.Errorf("sampled shared parent %d", m.Cgid)
		}
	}
	if n < 3 {
		t.Errorf("%d samples of cgroup 1 during the 100 ms lookup, want >= 3; samples %v", n, c.Mem)
	}
	if c.Cgroups[4] != "/x" {
		t.Errorf("cgroup 4 named %q, want /x", c.Cgroups[4])
	}
}

// TestSamplerSamplesNewCgroupAtOnce uses an interval that never ticks: the
// only sample can come from naming the new cgroup.
func TestSamplerSamplesNewCgroupAtOnce(t *testing.T) {
	s, c := newTestSampler(func(id uint64) (string, bool) { return "/x", id == 4 })
	newCg := make(chan uint64, 2)
	newCg <- 4
	newCg <- 5 // lookup fails: not named, not sampled
	close(newCg)
	s.run(time.Hour, newCg)
	if len(c.Mem) != 1 || c.Mem[0].Cgid != 4 {
		t.Errorf("samples %v, want one of cgroup 4", c.Mem)
	}
	if _, ok := c.Cgroups[5]; ok || c.Cgroups[4] != "/x" {
		t.Errorf("cgroups %v", c.Cgroups)
	}
}

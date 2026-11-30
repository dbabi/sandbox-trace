package collect

import (
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/dbabi/sandbox-trace/internal/capture"
)

// sampler names the cgroups that tracked tasks run in, and samples their
// memory.current every interval and once as soon as each is named.
type sampler struct {
	mu     sync.Mutex // guards c.Cgroups and c.Mem
	c      *capture.Capture
	lookup func(id uint64) (string, bool)    // cgroup id -> path; may be slow
	read   func(path string) (uint64, error) // memory.current; nil: no samples
	now    func() uint64
	wg     sync.WaitGroup // lookups in flight
}

// run samples until newCg is closed. Each id from newCg is looked up on
// its own goroutine, so a slow lookup does not delay the other samples.
func (s *sampler) run(every time.Duration, newCg <-chan uint64) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case id, ok := <-newCg:
			if !ok {
				s.wg.Wait()
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.add(id)
			}()
		case <-t.C:
			s.mu.Lock()
			ids := maps.Clone(s.c.Cgroups)
			s.mu.Unlock()
			for id, path := range ids {
				s.sample(id, path)
			}
		}
	}
}

// add names a cgroup and samples it right away: a container cgroup can be
// gone a few ms later.
func (s *sampler) add(id uint64) {
	s.mu.Lock()
	path, ok := s.c.Cgroups[id]
	s.mu.Unlock()
	if !ok {
		if path, ok = s.lookup(id); !ok {
			return
		}
		s.mu.Lock()
		s.c.Cgroups[id] = path
		s.mu.Unlock()
	}
	s.sample(id, path)
}

func (s *sampler) sample(id uint64, path string) {
	if s.read == nil || path == "/" || strings.HasSuffix(path, ".slice") {
		return // shared parents say nothing about one sandbox
	}
	b, err := s.read(path)
	if err != nil {
		return
	}
	s.mu.Lock()
	// The time is taken under the lock, so c.Mem stays in time order.
	s.c.Mem = append(s.c.Mem, capture.MemSample{TS: s.now(), Cgid: id, Bytes: b})
	s.mu.Unlock()
}

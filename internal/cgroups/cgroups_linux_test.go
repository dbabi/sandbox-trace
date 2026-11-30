package cgroups

import "testing"

// TestUnderRoot checks how Path turns the path of an open cgroup into one
// under root, and that it rejects a deleted cgroup and one outside root.
func TestUnderRoot(t *testing.T) {
	for _, c := range []struct{ p, want string }{
		{"/sys/fs/cgroup", "/"},
		{"/sys/fs/cgroup/user.slice/a.scope", "/user.slice/a.scope"},
		{"/sys/fs/cgroup/sandbox-trace-1 (deleted)", ""},
		{"/sys/fs/cgroupx/a", ""},
		{"/sys/fs", ""},
	} {
		got, err := underRoot("/sys/fs/cgroup", c.p)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%q: %q, %v; want %q", c.p, got, err, c.want)
		}
	}
}

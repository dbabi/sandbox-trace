package syscalls

import "testing"

func TestName(t *testing.T) {
	cases := []struct {
		arch string
		nr   int64
		want string
	}{
		{"arm64", 98, "futex"},
		{"arm64", 260, "wait4"},
		{"amd64", 202, "futex"},
		{"amd64", 59, "execve"},
		{"arm64", 99999, "sys_99999"},
		{"riscv64", 1, "sys_1"},
	}
	for _, c := range cases {
		if got := Name(c.arch, c.nr); got != c.want {
			t.Errorf("Name(%q, %d) = %q, want %q", c.arch, c.nr, got, c.want)
		}
	}
}

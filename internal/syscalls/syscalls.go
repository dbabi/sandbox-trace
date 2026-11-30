// Package syscalls maps syscall numbers to names per architecture.
package syscalls

import "strconv"

// Name returns the syscall name for nr on arch (GOARCH spelling), or
// "sys_<nr>" when unknown.
func Name(arch string, nr int64) string {
	if n, ok := tables[arch][nr]; ok {
		return n
	}
	return "sys_" + strconv.FormatInt(nr, 10)
}

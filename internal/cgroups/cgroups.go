// Package cgroups maps cgroup v2 ids to paths and reads memory usage.
//
// On cgroup v2 a cgroup's id (bpf_get_current_cgroup_id) is the inode
// number of its directory in the cgroup filesystem.
package cgroups

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Root is where cgroup v2 is mounted.
const Root = "/sys/fs/cgroup"

// Resolve walks root and returns id -> path (relative to root, starting
// with "/") for every cgroup directory. Directories that vanish during the
// walk are skipped.
func Resolve(root string) map[uint64]string {
	m := map[uint64]string{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		m[uint64(st.Ino)] = "/" + strings.TrimPrefix(filepath.ToSlash(rel), ".")
		return nil
	})
	return m
}

// MemoryCurrent reads memory.current of the cgroup at rel under root.
func MemoryCurrent(root, rel string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(root, rel, "memory.current"))
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

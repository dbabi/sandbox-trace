package cgroups

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// fileidKernfs is FILEID_KERNFS: a kernfs file handle holds the node id,
// which on cgroup v2 is the cgroup id.
const fileidKernfs = 0xfe

// Path returns the path of cgroup id (relative to root, starting with
// "/") without walking root: it opens the cgroup from its file handle,
// which needs CAP_DAC_READ_SEARCH, and reads the path back.
func Path(root string, id uint64) (string, error) {
	mnt, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(mnt)
	h := unix.NewFileHandle(fileidKernfs, binary.NativeEndian.AppendUint64(nil, id))
	fd, err := unix.OpenByHandleAt(mnt, h, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return "", fmt.Errorf("cgroup %d: %w", id, err)
	}
	defer unix.Close(fd)
	p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", err
	}
	rel, err := underRoot(root, p)
	if err != nil {
		return "", fmt.Errorf("cgroup %d: %w", id, err)
	}
	return rel, nil
}

// underRoot returns p, the path of an open cgroup, relative to root and
// starting with "/". It fails if p is not a live cgroup under root.
func underRoot(root, p string) (string, error) {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") || strings.HasSuffix(p, " (deleted)") {
		return "", fmt.Errorf("path %q is not a live cgroup under %s", p, root)
	}
	if rel == "." {
		return "/", nil
	}
	return "/" + filepath.ToSlash(rel), nil
}

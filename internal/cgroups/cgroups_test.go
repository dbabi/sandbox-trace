package cgroups

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func ino(t *testing.T, p string) uint64 {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(fi.Sys().(*syscall.Stat_t).Ino)
}

func TestResolve(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	m := Resolve(root)
	want := map[uint64]string{
		ino(t, root):                          "/",
		ino(t, filepath.Join(root, "a")):      "/a",
		ino(t, filepath.Join(root, "a", "b")): "/a/b",
	}
	if len(m) != len(want) {
		t.Fatalf("got %v, want %v", m, want)
	}
	for id, p := range want {
		if m[id] != p {
			t.Errorf("id %d: got %q, want %q", id, m[id], p)
		}
	}
}

func TestMemoryCurrent(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "x", "memory.current"), []byte("12288\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := MemoryCurrent(root, "/x")
	if err != nil || got != 12288 {
		t.Errorf("got %d, %v; want 12288", got, err)
	}
	if _, err := MemoryCurrent(root, "/missing"); err == nil {
		t.Error("missing cgroup: want error")
	}
}

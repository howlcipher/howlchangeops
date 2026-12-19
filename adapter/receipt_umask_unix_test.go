//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The receipt honours the umask like os.WriteFile(..., 0644) did.
func TestWriteReceiptNoFollowHonoursUmask(t *testing.T) {
	old := syscall.Umask(0077)
	defer syscall.Umask(old)
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	if err := writeReceiptNoFollow(path, []byte("x")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("mode = %v %v, want 0600 under umask 077", fi.Mode(), err)
	}
}

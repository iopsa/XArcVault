//go:build !windows

package handlers

import "syscall"

// diskSpace reports free (available to unprivileged
// users) and total bytes on the filesystem holding dir.
func diskSpace(dir string) (avail, total int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize),
		int64(st.Blocks) * int64(st.Bsize), nil
}

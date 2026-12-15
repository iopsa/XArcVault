//go:build !windows

package drive

import "syscall"

// saCandidateOpenFlags: O_NONBLOCK keeps opening a FIFO (planted as
// a .json candidate, no writer) from blocking forever; the fstat
// regular-file check in ReadServiceAccountCandidate then refuses
// it. It has no effect on regular files. O_NOFOLLOW is deliberately
// absent: a symlink to a regular service-account file is legitimate,
// and a symlink to a device is caught by the descriptor check.
const saCandidateOpenFlags = syscall.O_NONBLOCK

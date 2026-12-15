//go:build windows

package drive

// saCandidateOpenFlags: Windows has no O_NONBLOCK; the fstat
// regular-file check and the LimitReader cap in
// ReadServiceAccountCandidate still bound the read.
const saCandidateOpenFlags = 0

package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"drivestash/internal/app/config"
	"drivestash/internal/app/middleware"
)

// Audit log: append-only JSON lines next to the credentials, recording who
// did what in the single-admin panel (login, upload, delete, restore,
// settings). Best-effort — a failed audit write never blocks the action.
var auditMu sync.Mutex

// auditMaxBytes caps audit.log; past it the file rotates to audit.log.1
// (one generation kept) and a fresh file starts. A var so tests can shrink it.
var auditMaxBytes int64 = 5 << 20

type auditEntry struct {
	Time   string `json:"time"`
	Event  string `json:"event"`
	Detail string `json:"detail,omitempty"`
	IP     string `json:"ip,omitempty"`
}

func auditPath(cfg *config.Config) string {
	return filepath.Join(cfg.CredentialsDir(), "audit.log")
}

// Caps for audit fields: details often embed a client-supplied username or
// filename, which must not bloat (or log-inject into) the audit file.
const (
	auditMaxEventRunes  = 64
	auditMaxDetailRunes = 512
)

// clientIPForAudit is the unified client-IP resolver shared with
// rate limiting (middleware.ClientIP): CF-Connecting-IP first when TRUST_CF_CONNECTING_IP=1, then
// the rightmost X-Forwarded-For entry, trusted only from a loopback
// peer. Audit and limiter identities therefore never diverge.
func clientIPForAudit(r *http.Request) string {
	return middleware.ClientIP(r)
}

// auditLogReq is auditLog plus the client IP, for auth events
// (login, logout, step-up) where "from where" matters.
func auditLogReq(cfg *config.Config, r *http.Request, event, detail string) {
	auditLogEntry(cfg, event, detail, clientIPForAudit(r))
}

func auditLog(cfg *config.Config, event, detail string) {
	auditLogEntry(cfg, event, detail, "")
}

// Audit filesystem state cached under auditMu. The steady-state
// write path is two syscalls — one Stat of the path and one
// append Write on a cached descriptor — instead of
// open+write+close (plus MkdirAll) per entry. The per-entry
// Stat is load-bearing, not overhead: it re-tightens a mode
// loosened externally since the last entry, gives the true
// size for the rotation check, and (against the identity
// captured at open) detects the file being deleted/replaced
// externally, which a bare cached descriptor would silently
// append past. The descriptor is dropped on any write error,
// rotation, clear, or path switch.
var (
	auditDirEnsured string
	auditCachedPath string
	auditSizeKnown  bool
	auditSize       int64
	auditFile       *os.File
	auditFilePath   string
	auditFileInfo   os.FileInfo
	// auditLineBuf is the reused encode buffer (auditMu
	// serializes writers, so one buffer serves all entries).
	auditLineBuf []byte
	// auditNeedsNewline is set when a write landed partially and
	// the repair newline could not be appended either, or a
	// close failed after writes were accepted: the file may
	// end mid-entry, so the next entry must be prefixed with a
	// newline or it would fuse onto the corrupt partial line
	// and be lost to the tail parser as well.
	auditNeedsNewline bool
)

// closeAuditFileLocked drops the cached descriptor. A close
// failure after accepted writes (e.g. NFS flush) means the
// tail may be partial, so the next entry owes a repair
// newline; fresh-generation callers (rotation, clear) clear
// that flag again via resetAuditCacheLocked. Caller holds
// auditMu.
func closeAuditFileLocked() {
	if auditFile == nil {
		return
	}
	if err := auditFile.Close(); err != nil {
		log.Printf("audit log close failed: %s", logErrStatus(err))
		auditSizeKnown = false
		auditNeedsNewline = true
	}
	auditFile = nil
	auditFilePath = ""
	auditFileInfo = nil
}

// resetAuditCacheLocked forgets the cached size state and
// descriptor. Caller holds auditMu. Every caller is starting a
// fresh file generation (rotation, clear, dir recreated), so a
// pending repair newline for the old generation is dropped
// with it.
func resetAuditCacheLocked() {
	closeAuditFileLocked()
	auditSizeKnown = false
	auditSize = 0
	auditNeedsNewline = false
}

// openAuditFileLocked (re)opens the append descriptor for path
// and captures its identity. An ENOENT (credentials dir removed
// externally) recreates the dir and retries once instead of
// dropping audit lines until restart. Caller holds auditMu.
func openAuditFileLocked(cfg *config.Config, path string) error {
	closeAuditFileLocked()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil && errors.Is(err, os.ErrNotExist) {
		dir := cfg.CredentialsDir()
		auditDirEnsured = ""
		if merr := os.MkdirAll(dir, 0o700); merr == nil {
			auditDirEnsured = dir
			f, err = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		}
	}
	if err != nil {
		return err
	}
	info, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return serr
	}
	auditFile, auditFilePath, auditFileInfo = f, path, info
	return nil
}

// appendAuditJSONString appends s as a JSON string literal.
// Event/detail reach here control/Cf-stripped and truncated;
// the escaper still handles quotes, backslashes, any residual
// control, and invalid UTF-8 (as U+FFFD, like encoding/json).
func appendAuditJSONString(buf []byte, s string) []byte {
	const hexDigits = "0123456789abcdef"
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			buf = append(buf, s[start:i]...)
			switch c {
			case '"', '\\':
				buf = append(buf, '\\', c)
			default:
				buf = append(buf, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			}
			i++
			start = i
			continue
		}
		// Multi-byte: copy valid runes verbatim, replace
		// invalid bytes like encoding/json does.
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0xFFFD && size == 1 {
			buf = append(buf, s[start:i]...)
			buf = append(buf, "\\ufffd"...)
			i++
			start = i
			continue
		}
		i += size
	}
	buf = append(buf, s[start:]...)
	return append(buf, '"')
}

// encodeAuditLine renders one entry into the reused buffer:
// the same field order/omitempty shape json.Marshal produced
// for auditEntry, without reflection or a fresh allocation.
func encodeAuditLine(event, detail, ip string, prefixed bool) []byte {
	buf := auditLineBuf[:0]
	if prefixed {
		buf = append(buf, '\n')
	}
	buf = append(buf, `{"time":"`...)
	buf = time.Now().UTC().AppendFormat(buf, time.RFC3339)
	buf = append(buf, `","event":`...)
	buf = appendAuditJSONString(buf, truncateRunes(stripAuditUnsafe(event), auditMaxEventRunes))
	if detail = truncateRunes(stripAuditUnsafe(detail), auditMaxDetailRunes); detail != "" {
		buf = append(buf, `,"detail":`...)
		buf = appendAuditJSONString(buf, detail)
	}
	if ip != "" {
		buf = append(buf, `,"ip":`...)
		buf = appendAuditJSONString(buf, ip)
	}
	buf = append(buf, '}', '\n')
	auditLineBuf = buf
	return buf
}

// auditLogEntry appends one entry and reports whether it landed.
// Most callers ignore the error (best-effort, see auditLog); the
// audit-clear handler surfaces it, because a clear whose
// audit_cleared record failed must not report plain success.
func auditLogEntry(cfg *config.Config, event, detail, ip string) error {
	auditMu.Lock()
	defer auditMu.Unlock()
	return auditLogEntryLocked(cfg, event, detail, ip)
}

// auditLogEntryLocked is auditLogEntry for a caller already
// holding auditMu (ClearAuditTrail holds it across the remove
// and the audit_cleared write, so no concurrent writer can land
// the fresh log's first entry — or rotate it — ahead of the
// clear record).
func auditLogEntryLocked(cfg *config.Config, event, detail, ip string) error {
	dir := cfg.CredentialsDir()
	if dir != auditDirEnsured {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			log.Printf("audit log mkdir failed: %s", logErrStatus(err))
			return err
		}
		auditDirEnsured = dir
		auditCachedPath = ""
		resetAuditCacheLocked()
	}
	prefixed := auditNeedsNewline
	line := encodeAuditLine(event, detail, ip, prefixed)
	// Cached path string: filepath.Join per entry was a
	// steady-state allocation for a value that only changes
	// with the credentials dir.
	path := auditCachedPath
	if path == "" || filepath.Dir(path) != dir {
		path = auditPath(cfg)
		auditCachedPath = path
	}
	if auditFile == nil || auditFilePath != path {
		if err := openAuditFileLocked(cfg, path); err != nil {
			log.Printf("audit log open failed: %s", logErrStatus(err))
			return err
		}
	}
	// One Stat per entry: mode re-tightening, true size, and
	// external delete/replace detection (see the state
	// comment above).
	info, err := os.Stat(path)
	if err != nil || !os.SameFile(info, auditFileInfo) {
		// Deleted or replaced externally (or unstatable):
		// reopen so the entry lands in the file at the path,
		// not in an unlinked/replaced inode.
		if oerr := openAuditFileLocked(cfg, path); oerr != nil {
			log.Printf("audit log open failed: %s", logErrStatus(oerr))
			return oerr
		}
		info = auditFileInfo
	}
	if info.Mode().Perm()&0o077 != 0 {
		// Re-tighten every entry: a mode loosened after the
		// previous write must not persist. Failure is
		// retried on the next entry (best-effort, like the
		// log itself; /dev/full-style targets ignore it).
		_ = auditFile.Chmod(0o600)
	}
	auditSize, auditSizeKnown = info.Size(), true
	if rotateAuditIfNeeded(cfg, int64(len(line))) {
		// Fresh generation: the repair prefix would only be
		// a blank line, and the descriptor was reopened by
		// the rotation.
		if prefixed && len(line) > 1 {
			copy(line, line[1:])
			line = line[:len(line)-1]
			auditLineBuf = line
		}
		prefixed = false
	}
	if auditFile == nil {
		if err := openAuditFileLocked(cfg, path); err != nil {
			log.Printf("audit log open failed: %s", logErrStatus(err))
			return err
		}
	}
	n, werr := auditFile.Write(line)
	if werr == nil && n < len(line) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		log.Printf("audit log write failed: %s", logErrStatus(werr))
		// Partial write: the true size is unknown, re-stat
		// on the next entry. The entry is lost either way;
		// what must not happen is the NEXT entry fusing onto
		// this unterminated partial line (the tail parser
		// would drop both). Append the missing newline now
		// if the disk allows it; if even that fails, flag
		// the next entry to prefix its own.
		auditSizeKnown = false
		if n > 0 {
			if _, rerr := auditFile.Write([]byte{'\n'}); rerr == nil {
				auditNeedsNewline = false
			} else {
				auditNeedsNewline = true
			}
		}
		// n == 0: nothing landed, so a previously pending
		// repair newline is still owed (flag untouched).
		// Drop the descriptor: its target may be the reason
		// the write failed (full/replaced device), and the
		// next entry must re-resolve the path. Preserve the
		// repair flag across the close.
		needsNewline := auditNeedsNewline
		closeAuditFileLocked()
		auditNeedsNewline = needsNewline
		return fmt.Errorf("writing audit entry: %w", werr)
	}
	auditNeedsNewline = false
	auditSize += int64(n)
	return nil
}

// auditJournalHardCapFactor bounds audit.log growth while an
// import journal is pending recovery: rotation is deferred past
// the normal cap (below), but only up to this multiple of it.
const auditJournalHardCapFactor = 2

// rotateAuditIfNeeded moves audit.log to audit.log.1 when
// appending nextBytes would exceed the cap, reopening the
// descriptor on the fresh file. Reports whether a fresh
// generation started. Caller holds auditMu and has just
// Stat-ed the true size into auditSize. Best-effort like the
// log itself: a failed rotation/truncate leaves the entry to
// append to the existing file rather than dropping it.
func rotateAuditIfNeeded(cfg *config.Config, nextBytes int64) bool {
	capBytes := auditMaxBytes
	if cfg.JournalPending() {
		// Defer rotation while an import journal is pending
		// recovery: keep the trail of the interrupted state
		// in one file until restart resolves it. Deferral is
		// bounded, though — a journal left pending for weeks
		// (restart never happens) must not let audit.log grow
		// without limit and fill the disk. Past the hard cap
		// rotation proceeds as usual: the current generation
		// is preserved as audit.log.1 (only the older .1 is
		// dropped), so the most recent trail survives.
		capBytes = auditMaxBytes * auditJournalHardCapFactor
	}
	if auditSize+nextBytes <= capBytes {
		return false
	}
	path := auditPath(cfg)
	rotated := path + ".1"
	// Close before rename/truncate (required on Windows,
	// and the identity cache must not describe the old
	// generation afterwards).
	closeAuditFileLocked()
	_ = os.Remove(rotated)
	if err := os.Rename(path, rotated); err != nil {
		// Rotation failed: truncate in place so the size cap
		// still holds instead of growing without bound.
		log.Printf("audit log rotation failed (%s); truncating", logErrStatus(err))
		if terr := os.Truncate(path, 0); terr != nil {
			log.Printf("audit log truncate failed: %s", logErrStatus(terr))
			auditSizeKnown = false
			return false
		}
		auditSize = 0
		auditNeedsNewline = false
		_ = openAuditFileLocked(cfg, path)
		return true
	}
	_ = os.Chmod(rotated, 0o600)
	auditSize = 0
	auditNeedsNewline = false
	_ = openAuditFileLocked(cfg, path)
	return true
}

// auditTailEntries returns the last `want` valid entries of one
// audit file, reading backwards from EOF in growing windows
// instead of scanning the whole (up to 5MiB) generation to show
// 100 rows. The window starts at 64KiB — a typical entry is a
// few hundred bytes, so 100 rows usually fit in the first read
// instead of always pulling 256KiB — and quadruples until it
// holds enough valid entries or reaches BOF, so sparse/corrupt
// lines still resolve correctly, just with more reads.
func auditTailEntries(f *os.File, want int) []auditEntry {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return nil
	}
	size := info.Size()
	window := int64(64 << 10)
	for {
		start := size - window
		if start < 0 {
			start = 0
		}
		buf := make([]byte, size-start)
		if _, err := f.ReadAt(buf, start); err != nil {
			return nil
		}
		lines := bytes.Split(buf, []byte{'\n'})
		if start > 0 && len(lines) > 0 {
			lines = lines[1:] // partial first line
		}
		entries := make([]auditEntry, 0, want)
		for _, line := range lines {
			if len(line) == 0 {
				continue
			}
			var e auditEntry
			if json.Unmarshal(line, &e) == nil {
				entries = append(entries, e)
			}
		}
		if len(entries) >= want || start == 0 {
			if len(entries) > want {
				entries = entries[len(entries)-want:]
			}
			return entries
		}
		window *= 4
	}
}

// AuditTrail returns the most recent audit entries, newest first.
func AuditTrail(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Snapshot under auditMu: open both generations while holding
		// the lock so the pair is consistent (a concurrent rotation
		// cannot duplicate or drop entries between the two opens).
		// The open file descriptors pin the inodes, so scanning and
		// writing the response happen outside the mutex — a slow
		// client or a large log must not block auditLog writers.
		auditMu.Lock()
		var files []*os.File
		for _, path := range []string{auditPath(cfg) + ".1", auditPath(cfg)} {
			if f, err := os.Open(path); err == nil {
				files = append(files, f)
			}
		}
		auditMu.Unlock()

		// Newest generation first: only fall back to the rotated
		// file for the shortfall, tail-reading each.
		var entries []auditEntry
		for i := len(files) - 1; i >= 0 && len(entries) < 100; i-- {
			tail := auditTailEntries(files[i], 100-len(entries))
			entries = append(tail, entries...)
		}
		for _, f := range files {
			f.Close()
		}
		if entries == nil {
			entries = []auditEntry{}
		}
		for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
			entries[i], entries[j] = entries[j], entries[i]
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"entries": entries})
	})
}

// ClearAuditTrail empties the audit log (both generations) at the
// admin's request from Settings. Login + a yes/no confirm in the
// panel are enough (user decision 2026-12-19: no step-up password/
// TOTP for clearing the log, same as file delete). Auth, the
// must-change gate, and the write rate limiter still apply at the
// route, and the clear itself is recorded as the first entry of
// the fresh log, with the client IP.
func ClearAuditTrail(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		unlockWrites := cfg.LockWrites()
		var releaseOnce sync.Once
		releaseWrites := func() { releaseOnce.Do(unlockWrites) }
		defer releaseWrites()
		// Recheck under the lock: an import holding it can mark
		// journal-pending while this queues — clearing after that
		// would erase the trail of a state recovery is about to
		// roll back.
		if journalPendingBlock(cfg, w) {
			return
		}
		// Session recheck under the same lock (M3): confirm-only
		// clearing means the session is the whole authorization,
		// so a session revoked/expired (or a must-change gate
		// flipped on) while this queued for LockWrites must
		// refuse here — route auth checked it before the queue,
		// which is exactly the window a revocation lands in.
		if !requireSessionStillValid(cfg, w, r) {
			return
		}
		// auditMu is held across BOTH the remove and the
		// audit_cleared write: releasing it in between let a
		// concurrent writer land the fresh log's first entry
		// ahead of the clear record — or, with a tiny cap,
		// rotate the fresh file before the record was written,
		// burying who cleared the trail in the older
		// generation. The write lock is likewise still held, so
		// a backup import queuing behind us cannot mark
		// journal-pending ahead of this entry, and a partial
		// clear never erases the trail without a record of who
		// did it (round 11 L1/L2). auditMu is separate from
		// LockWrites, so this cannot deadlock.
		auditMu.Lock()
		// Drop the cached append descriptor before removing
		// (required on Windows; also keeps the identity cache
		// from describing the removed generation).
		closeAuditFileLocked()
		var clearErr error
		// Rotated generation first: if it cannot be removed the
		// main log is still there to record the partial clear in.
		for _, path := range []string{auditPath(cfg) + ".1", auditPath(cfg)} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && clearErr == nil {
				clearErr = err
			}
		}
		// The cached size/mode describe the removed files.
		resetAuditCacheLocked()
		detail := cfg.AdminUsername()
		if clearErr != nil {
			detail += " (partial: " + clearErr.Error() + ")"
		}
		recordErr := auditLogEntryLocked(cfg, "audit_cleared", detail, clientIPForAudit(r))
		auditMu.Unlock()
		releaseWrites()
		if clearErr != nil {
			log.Printf("clearing audit log: %s (record err: %s)", logErrStatus(clearErr), logErrStatus(recordErr))
			writeErr(w, http.StatusInternalServerError, "Failed to clear the audit log.")
			return
		}
		if recordErr != nil {
			// The trail is gone but its replacement record
			// did not land: reporting success would claim a
			// recorded clear that never happened. The clear
			// itself is idempotent, so a retry after fixing
			// the disk re-clears and records then.
			log.Printf("recording audit clear: %s", logErrStatus(recordErr))
			writeErr(w, http.StatusInternalServerError,
				"The audit log was cleared, but recording the clear in the fresh log failed. Check the server log and disk, then clear again.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

// stripAuditUnsafe is stripControl plus C1 controls and Unicode
// Cf format characters (zero-width, bidi overrides, BOM): a
// hand-edited Cf account key reaching the audit detail (e.g.
// DeleteAccount of an invalid-email record) could visually spoof
// the entry in the panel/log. Filenames keep Cf (ZWJ is
// legitimate there), so this is audit-only.
func stripAuditUnsafe(s string) string {
	unsafe := func(r rune) bool {
		return r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.In(r, unicode.Cf)
	}
	// Fast path: ordinary details rebuild nothing.
	needs := false
	for _, r := range s {
		if unsafe(r) {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if unsafe(r) {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

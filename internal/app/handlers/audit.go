package handlers

import (
	"bufio"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/middleware"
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

func auditLogEntry(cfg *config.Config, event, detail, ip string) {
	auditMu.Lock()
	defer auditMu.Unlock()
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		return
	}
	line, err := json.Marshal(auditEntry{
		Time:   time.Now().UTC().Format(time.RFC3339),
		Event:  truncateRunes(stripAuditUnsafe(event), auditMaxEventRunes),
		Detail: truncateRunes(stripAuditUnsafe(detail), auditMaxDetailRunes),
		IP:     ip,
	})
	if err != nil {
		return
	}
	line = append(line, '\n')
	rotateAuditIfNeeded(cfg, int64(len(line)))
	f, err := os.OpenFile(auditPath(cfg), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("audit log open failed: %v", err)
		return
	}
	defer f.Close()
	// Tighten a pre-existing audit.log that predates 0600 handling.
	if info, serr := f.Stat(); serr == nil && info.Mode().Perm()&0o077 != 0 {
		_ = f.Chmod(0o600)
	}
	if _, werr := f.Write(line); werr != nil {
		log.Printf("audit log write failed: %v", werr)
	}
}

// rotateAuditIfNeeded moves audit.log to audit.log.1 when appending nextBytes
// would exceed the cap. Caller holds auditMu. Best-effort like the log itself.
func rotateAuditIfNeeded(cfg *config.Config, nextBytes int64) {
	if cfg.JournalPending() {
		// No rotation while an import journal is pending
		// recovery: keep the full trail of the interrupted
		// state in one file until restart resolves it.
		return
	}
	info, err := os.Stat(auditPath(cfg))
	if err != nil || info.Size()+nextBytes <= auditMaxBytes {
		return
	}
	rotated := auditPath(cfg) + ".1"
	_ = os.Remove(rotated)
	if err := os.Rename(auditPath(cfg), rotated); err != nil {
		// Rotation failed: truncate in place so the size cap
		// still holds instead of growing without bound.
		log.Printf("audit log rotation failed (%v); truncating", err)
		if terr := os.Truncate(auditPath(cfg), 0); terr != nil {
			log.Printf("audit log truncate failed: %v", terr)
		}
		return
	}
	_ = os.Chmod(rotated, 0o600)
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

		entries := []auditEntry{}
		// Rotated generation first so a fresh audit.log still fills the
		// 100-entry window with the entries just before rotation.
		for _, f := range files {
			scanner := bufio.NewScanner(f)
			scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			for scanner.Scan() {
				var e auditEntry
				if json.Unmarshal(scanner.Bytes(), &e) == nil {
					entries = append(entries, e)
					// Keep only the tail window in memory.
					if len(entries) > 200 {
						entries = append([]auditEntry(nil), entries[len(entries)-100:]...)
					}
				}
			}
			f.Close()
		}
		if len(entries) > 100 {
			entries = entries[len(entries)-100:]
		}
		for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
			entries[i], entries[j] = entries[j], entries[i]
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"entries": entries})
	})
}

// ClearAuditTrail empties the audit log (both generations) at the
// admin's request from Settings. Requires step-up proof (BOTH
// factors when TOTP is enabled, like backup) so a stolen session
// cannot erase its own trail, and the clear itself is recorded as
// the first entry of the fresh log, with the client IP.
func ClearAuditTrail(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		body, ok := parseOptionalTextBody(cfg, w, r)
		if !ok {
			return
		}
		// Hold the config write lock across re-check + step-up +
		// clear: an import holding it can mark journal-pending
		// while this queues, and clearing after that would erase
		// the trail of a state recovery is about to roll back.
		unlockWrites := cfg.LockWrites()
		defer unlockWrites()
		if journalPendingBlock(cfg, w) {
			return
		}
		if _, _, _, ok := verifyStepUpModeLocked(cfg, w, r, body, stepUpBoth, false); !ok {
			return
		}
		auditMu.Lock()
		var clearErr error
		for _, path := range []string{auditPath(cfg), auditPath(cfg) + ".1"} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && clearErr == nil {
				clearErr = err
			}
		}
		auditMu.Unlock()
		if clearErr != nil {
			log.Printf("clearing audit log: %v", clearErr)
			writeErr(w, http.StatusInternalServerError, "Failed to clear the audit log.")
			return
		}
		auditLogReq(cfg, r, "audit_cleared", cfg.AdminUsername())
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
	var sb strings.Builder
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.In(r, unicode.Cf) {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

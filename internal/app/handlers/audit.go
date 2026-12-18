package handlers

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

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

// clientIPForAudit resolves the public client IP for auth audit
// entries. Behind Cloudflare Tunnel the direct peer is loopback
// (cloudflared) and the real visitor IP arrives in
// CF-Connecting-IP; that header is trusted only from a loopback
// peer, mirroring the X-Forwarded-For rule in middleware.ClientIP,
// which handles the generic reverse-proxy case.
func clientIPForAudit(r *http.Request) string {
	remote := r.RemoteAddr
	if h, _, err := net.SplitHostPort(remote); err == nil {
		remote = h
	}
	if ip := net.ParseIP(remote); ip != nil && ip.IsLoopback() {
		if cf := net.ParseIP(r.Header.Get("CF-Connecting-IP")); cf != nil && !cf.IsLoopback() {
			return cf.String()
		}
	}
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
		Event:  truncateRunes(stripControl(event), auditMaxEventRunes),
		Detail: truncateRunes(stripControl(detail), auditMaxDetailRunes),
		IP:     ip,
	})
	if err != nil {
		return
	}
	line = append(line, '\n')
	rotateAuditIfNeeded(cfg, int64(len(line)))
	f, err := os.OpenFile(auditPath(cfg), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(line)
}

// rotateAuditIfNeeded moves audit.log to audit.log.1 when appending nextBytes
// would exceed the cap. Caller holds auditMu. Best-effort like the log itself.
func rotateAuditIfNeeded(cfg *config.Config, nextBytes int64) {
	info, err := os.Stat(auditPath(cfg))
	if err != nil || info.Size()+nextBytes <= auditMaxBytes {
		return
	}
	rotated := auditPath(cfg) + ".1"
	_ = os.Remove(rotated)
	_ = os.Rename(auditPath(cfg), rotated)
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
// admin's request from Settings. The clear itself is not recorded —
// the point is an empty log.
func ClearAuditTrail(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auditMu.Lock()
		for _, path := range []string{auditPath(cfg), auditPath(cfg) + ".1"} {
			_ = os.Remove(path)
		}
		auditMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

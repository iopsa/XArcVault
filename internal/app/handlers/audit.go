package handlers

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"xarchive/internal/app/config"
)

// Audit log: append-only JSON lines next to the credentials, recording who
// did what in the single-admin panel (login, upload, delete, restore,
// settings). Best-effort — a failed audit write never blocks the action.
var auditMu sync.Mutex

type auditEntry struct {
	Time   string `json:"time"`
	Event  string `json:"event"`
	Detail string `json:"detail,omitempty"`
}

func auditPath(cfg *config.Config) string {
	return filepath.Join(cfg.CredentialsDir(), "audit.log")
}

func auditLog(cfg *config.Config, event, detail string) {
	auditMu.Lock()
	defer auditMu.Unlock()
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(auditPath(cfg), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	line, err := json.Marshal(auditEntry{
		Time:   time.Now().UTC().Format(time.RFC3339),
		Event:  event,
		Detail: detail,
	})
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
}

// AuditTrail returns the most recent audit entries, newest first.
func AuditTrail(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entries := []auditEntry{}
		f, err := os.Open(auditPath(cfg))
		if err == nil {
			defer f.Close()
			scanner := bufio.NewScanner(f)
			scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			for scanner.Scan() {
				var e auditEntry
				if json.Unmarshal(scanner.Bytes(), &e) == nil {
					entries = append(entries, e)
				}
			}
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

package handlers

import (
	"encoding/json"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"xarchive/internal/app/config"
	"xarchive/internal/app/crypto"
)

// Login mirrors POST /api/auth/login (server.js:725-747): host gate,
// bcrypt compare, 120m JWT. Failure responds 400 after a 1500ms delay.
func Login(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The hostCheck middleware already limits the host to the app domain
		// or loopback; admin_domain_only additionally blocks loopback access.
		if cfg.AdminDomainOnly() && isLocalHost(hostHeader(r)) {
			writeErr(w, http.StatusForbidden, "Access denied.")
			return
		}
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		username := body["username"]
		password := body["password"]
		credentialsOk := crypto.CompareHashPassword(cfg.AdminPasswordHash(), password) &&
			username == cfg.AdminUsername()
		if os.Getenv("XARCHIVE_DEBUG") == "1" {
			log.Printf("[debug] login user=%q pwLen=%d hashSet=%v ok=%v userMatch=%v",
				username, len(password), cfg.AdminPasswordHash() != "", credentialsOk, username == cfg.AdminUsername())
		}

		if credentialsOk {
			token, err := crypto.SignAdmin(cfg.SecretKey(), 120*time.Minute)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, loginResponse{AccessToken: token, TokenType: "bearer"})
			return
		}

		time.Sleep(1500 * time.Millisecond)
		writeErr(w, http.StatusBadRequest, "The username or password is incorrect.")
	})
}

type loginResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}

// parseTextBody mirrors parseTextFields (server.js:372-402) plus the Express
// json/urlencoded parsers: JSON, x-www-form-urlencoded and multipart are all
// accepted; multipart file parts are drained, never stored.
func parseTextBody(cfg *config.Config, w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	out := map[string]string{}
	ct := r.Header.Get("Content-Type")
	mt, _, _ := mime.ParseMediaType(ct)
	switch {
	case strings.HasPrefix(mt, "multipart/form-data"):
		mr, err := r.MultipartReader()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Form tidak valid.")
			return nil, false
		}
		fields := 0
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeErr(w, http.StatusBadRequest, "Gagal membaca form.")
				return nil, false
			}
			if part.FileName() == "" {
				fields++
				if fields > 20 {
					part.Close()
					writeErr(w, http.StatusBadRequest, "Gagal membaca form.")
					return nil, false
				}
				val, err := io.ReadAll(io.LimitReader(part, 4096+1))
				part.Close()
				if err != nil {
					writeErr(w, http.StatusBadRequest, "Gagal membaca form.")
					return nil, false
				}
				if len(val) > 4096 {
					writeErr(w, http.StatusBadRequest, "Gagal membaca form.")
					return nil, false
				}
				if name := part.FormName(); name != "" {
					out[name] = string(val)
				}
			} else {
				// Files are not accepted here; drain to keep request flowing.
				_, _ = io.Copy(io.Discard, io.LimitReader(part, 64<<20))
				part.Close()
			}
		}
	case strings.HasPrefix(mt, "application/x-www-form-urlencoded"):
		data, err := io.ReadAll(io.LimitReader(r.Body, (100<<10)+1)) // express default 100kb
		if err != nil || len(data) > 100<<10 {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		vals, err := url.ParseQuery(string(data))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		for k, v := range vals {
			if len(v) > 0 {
				out[k] = v[0]
			}
		}
	case strings.HasPrefix(mt, "application/json"):
		data, err := io.ReadAll(io.LimitReader(r.Body, (100<<10)+1))
		if err != nil || len(data) > 100<<10 {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			writeErr(w, http.StatusBadRequest, "Terjadi kesalahan pada server.")
			return nil, false
		}
		for k, v := range raw {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
	}
	return out, true
}

// Package crypto implements JWT sign/verify and bcrypt compare,
// mirroring the original Node version (jsonwebtoken + bcryptjs) usage.
package crypto

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const algorithm = "HS256"

// Claims carries the verified JWT payload fields used by the app
// (mirrors jwt.verify payloads: {sub:'admin', scope?:'download', fileId?}).
type Claims struct {
	Sub    string
	Scope  string
	FileID string
	// SessionVersion is the sv claim. Tokens issued before session
	// revocation existed have no sv and read as 0, matching a config whose
	// session_version was never bumped.
	SessionVersion int64
}

// SignAdmin creates an admin session JWT
// (mirrors jwt.sign({sub:'admin'}, SECRET, {algorithm:'HS256', expiresIn:'120m'})).
func SignAdmin(secret string, ttl time.Duration, sessionVersion int64) (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "admin",
		"sv":  sessionVersion,
		"iat": now.Unix(),
		"exp": now.Add(ttl).Unix(),
	})
	return token.SignedString([]byte(secret))
}

// SignDownloadTicket mirrors the 60s single-file download ticket JWT
// ({sub:'admin', scope:'download', fileId}).
func SignDownloadTicket(secret, fileID string, ttl time.Duration) (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":    "admin",
		"scope":  "download",
		"fileId": fileID,
		"iat":    now.Unix(),
		"exp":    now.Add(ttl).Unix(),
	})
	return token.SignedString([]byte(secret))
}

// Verify parses and validates an HS256 token strictly.
func Verify(secret, token string) (*Claims, error) {
	parsed, err := jwt.Parse(token, func(t *jwt.Token) (interface{}, error) {
		return []byte(secret), nil
	}, jwt.WithValidMethods([]string{algorithm}), jwt.WithExpirationRequired())
	if err != nil || !parsed.Valid {
		return nil, errors.New("invalid token")
	}
	mc, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid token")
	}
	c := &Claims{}
	if sub, ok := mc["sub"].(string); ok {
		c.Sub = sub
	}
	if scope, ok := mc["scope"].(string); ok {
		c.Scope = scope
	}
	if fid, ok := mc["fileId"].(string); ok {
		c.FileID = fid
	}
	if sv, ok := mc["sv"].(float64); ok {
		c.SessionVersion = int64(sv)
	}
	return c, nil
}

// CompareHashPassword wraps bcrypt comparison. A malformed or empty hash
// never panics — it simply returns false (mirrors the guarded compareSync).
func CompareHashPassword(hash, password string) bool {
	if hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// HashPassword bcrypt-hashes a password with cost 10 — the bcryptjs default
// the original Node service used, so hashes remain interchangeable.
func HashPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

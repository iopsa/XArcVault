// Package crypto implements JWT sign/verify and bcrypt compare,
// mirroring the original Node version (jsonwebtoken + bcryptjs) usage.
package crypto

import (
	"errors"
	"math"
	"regexp"
	"strconv"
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

// Verify parses and validates an HS256 token strictly. Claim typing is
// fail-closed: a claim that is present with the wrong JSON type (sub as a
// number, sv as a string or a fractional float, ...) invalidates the token
// instead of silently reading as the zero value — a type-confused sv must
// never alias session version 0.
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
	sub, present := mc["sub"]
	if !present {
		return nil, errors.New("invalid token")
	}
	subStr, ok := sub.(string)
	if !ok || subStr == "" {
		return nil, errors.New("invalid token")
	}
	c.Sub = subStr
	if scope, present := mc["scope"]; present {
		scopeStr, ok := scope.(string)
		if !ok || (scopeStr != "" && scopeStr != "download") {
			return nil, errors.New("invalid token")
		}
		c.Scope = scopeStr
	}
	if fid, present := mc["fileId"]; present {
		fidStr, ok := fid.(string)
		if !ok {
			return nil, errors.New("invalid token")
		}
		c.FileID = fidStr
	}
	if c.Scope == "download" && c.FileID == "" {
		return nil, errors.New("invalid token")
	}
	if sv, present := mc["sv"]; present {
		svFloat, ok := sv.(float64)
		if !ok || svFloat < 0 || svFloat > 1<<53-1 || svFloat != math.Trunc(svFloat) {
			return nil, errors.New("invalid token")
		}
		c.SessionVersion = int64(svFloat)
	}
	return c, nil
}

// dummyBcryptHash is compared against when the stored hash is missing or
// malformed, so login/step-up timing does not reveal whether a usable
// password hash is configured. It is a cost-10 hash of a random string.
const dummyBcryptHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

var bcryptHashRe = regexp.MustCompile(`^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$`)

// BcryptCost parses a bcrypt hash strictly (format and cost) and returns
// its cost. Backup validation uses it to reject hashes that are malformed
// or carry a cost outside the sane range (a cost-31 hash would make every
// login attempt burn minutes of CPU; cost <4 is trivially crackable).
func BcryptCost(hash string) (int, bool) {
	m := bcryptHashRe.FindStringSubmatch(hash)
	if m == nil {
		return 0, false
	}
	cost, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	if _, err := bcrypt.Cost([]byte(hash)); err != nil {
		return 0, false
	}
	return cost, true
}

// CompareHashPassword wraps bcrypt comparison. A malformed or empty hash
// never panics and never matches — but still burns a dummy comparison so
// the response time does not leak that the stored hash is unusable.
// Passwords over bcrypt's 72-byte limit never match (settings caps new
// passwords at 72) and are not fed to bcrypt unbounded.
func CompareHashPassword(hash, password string) bool {
	if len(password) > 72 {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte(password[:72]))
		return false
	}
	if _, ok := BcryptCost(hash); !ok {
		_ = bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte(password))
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

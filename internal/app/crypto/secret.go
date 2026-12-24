package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// EncPrefix marks a stored secret as encrypted with the legacy v1
// format (AES-256-GCM, no AAD). It is kept for recognising existing
// ciphertexts; new writes use EncPrefixV2. Callers checking "is this
// stored value encrypted?" must use IsEncryptedSecret, not a prefix
// check against EncPrefix alone, or v2 values read as plaintext.
const EncPrefix = "enc:v1:"

// EncPrefixV2 marks the current format: AES-256-GCM with additional
// authenticated data binding the ciphertext to this application and,
// when the caller supplies one via EncryptSecretAAD, to the specific
// field it belongs in — a ciphertext copied into another field (or
// another app sharing the key) fails to open instead of silently
// decrypting. Values without either prefix are legacy plaintext and
// are read as-is, then re-encrypted on the next write so an existing
// store migrates itself in place.
const EncPrefixV2 = "enc:v2:"

// secretAADPrefix domain-separates the v2 AAD; the caller's field
// binding (possibly empty) is appended after it.
const secretAADPrefix = "drivestash:secret:v2:"

// legacySecretAADPrefix is the pre-rename (XArcVault) AAD prefix.
// Existing production secrets were sealed with it, so decryption
// accepts it as a fallback; new writes always use secretAADPrefix
// and SecretNeedsReseal reports legacy-sealed values for re-seal.
const legacySecretAADPrefix = "xarcvault:secret:v2:"

func secretAAD(binding string) []byte {
	return []byte(secretAADPrefix + binding)
}

// IsEncryptedSecret reports whether a stored value carries an
// encryption version prefix (v1, v2, or a future enc:vN: this build
// cannot open). Unknown versions count as encrypted so callers never
// treat them as plaintext; DecryptSecret rejects them explicitly.
func IsEncryptedSecret(stored string) bool {
	_, ok := secretVersion(stored)
	return ok
}

// secretVersion extracts N from an "enc:vN:" prefix. Any N —
// including values far beyond the versions this build knows
// (enc:v1000:, enc:v99999999999999999999:) — counts as encrypted:
// an unknown future version must be an explicit decrypt error,
// never silently read as legacy plaintext. N saturates instead of
// overflowing; the exact value only matters for the error message
// and for distinguishing v1/v2 from everything else.
func secretVersion(stored string) (int, bool) {
	rest, ok := strings.CutPrefix(stored, "enc:v")
	if !ok {
		return 0, false
	}
	i := strings.IndexByte(rest, ':')
	if i <= 0 {
		return 0, false
	}
	n := 0
	for _, c := range rest[:i] {
		if c < '0' || c > '9' {
			return 0, false
		}
		if n <= 999999 {
			n = n*10 + int(c-'0')
		}
	}
	return n, true
}

// NewSecretAEAD builds the AEAD used for secrets at rest. The key is
// derived from the persisted token_encryption_key (falling back to
// secret_key), so a fresh install and an upgraded one both work
// without extra configuration.
//
// Derivation is a single SHA-256, which is only sound for a
// high-entropy (generated) key: a human-chosen or short key is
// brute-forceable offline against any leaked ciphertext. Such keys
// are still accepted (rejecting them would lock an existing install
// out of its own store) but warned about once per distinct weak
// key (a rotation to a different weak key warns again; see
// WeakSecretKey).
func NewSecretAEAD(key string) (cipher.AEAD, error) {
	if key == "" {
		return nil, errors.New("encryption key is not configured")
	}
	if WeakSecretKey(key) {
		sum := sha256.Sum256([]byte(key))
		if _, loaded := weakEncryptionKeyWarned.LoadOrStore(sum, struct{}{}); !loaded {
			log.Printf("WARNING: the secret encryption key looks short or low-entropy (human-chosen keys are brute-forceable against leaked ciphertexts); use a generated key of at least 32 random characters. Existing secrets remain readable; rotating the key makes stored secrets undecryptable until re-entered.")
		}
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// weakEncryptionKeyWarned holds hashes of weak encryption keys
// already warned about, once per distinct key per process (the
// old once-per-process warning hid a rotation to a second weak
// key, and a weak token key behind a weak secret_key).
var weakEncryptionKeyWarned sync.Map // [32]byte -> struct{}

// WeakSecretKey reports whether key looks human-chosen or short:
// under 32 characters, a known placeholder, under ~128 bits of
// estimated entropy (per-character Shannon entropy of the key
// itself times its length), an exact repetition judged by one
// period, or a predictable pattern the entropy estimator credits
// with randomness it does not have — an alphabet/digit sequence
// ("abcdefghijklmnopqrstuvwxyz0123456789", either direction, with
// or without separators, step 1-3, or interleaved with a filler
// character), a keyboard walk ("qwertyuiopasdf…",
// "1qaz2wsx3edc…", separators or not), or a construction mostly
// covered by common
// dictionary words ("correcthorsebatterystaple…", leet spellings
// folded). Generated keys pass easily — the minted
// secret_key/token_encryption_key are 64 hex characters (32
// random bytes, ~256 estimated bits) — while passphrases and
// repeated-character strings do not. Pattern checks judge
// coverage/longest run, not mere presence, so a generated key
// that happens to contain "abc" or one dictionary word is not
// condemned for it. Results are cached by key hash (bounded):
// WarnIfWeakSigningKey runs on every sign/verify, and re-scanning
// the same config key each time is pure waste.
func WeakSecretKey(key string) bool {
	if len(key) < 32 {
		return true
	}
	sum := sha256.Sum256([]byte(key))
	if cached, ok := weakSecretKeyCache.Load(sum); ok {
		return cached.(bool)
	}
	weak := weakSecretKeyUncached(key)
	if weakSecretKeyCacheSize.Add(1) <= 256 {
		weakSecretKeyCache.Store(sum, weak)
	} else {
		weakSecretKeyCacheSize.Add(-1)
	}
	return weak
}

var (
	weakSecretKeyCache     sync.Map // [32]byte -> bool
	weakSecretKeyCacheSize atomic.Int64
)

func weakSecretKeyUncached(key string) bool {
	// Known placeholders / change-me spellings are public values
	// however long they are; a generated key never contains them.
	if lower := strings.ToLower(key); strings.Contains(lower, "change_me") ||
		strings.Contains(lower, "change-me") ||
		strings.Contains(lower, "changeme") {
		return true
	}
	if estimatedEntropyBits(key) < 128 {
		return true
	}
	if period := smallestPeriod(key); period > 0 &&
		estimatedEntropyBits(key[:period]) < 128 {
		return true
	}
	return predictableKeyPattern(key)
}

// predictableKeyPattern detects sequence / keyboard-walk /
// dictionary constructions (see WeakSecretKey). All scans are
// linear in the key except the dictionary occurrence search,
// which is words × key with strings.Index (both small for real
// keys; the result is cached by WeakSecretKey).
func predictableKeyPattern(key string) bool {
	// Alphanumeric form, lowercased, separators dropped: a
	// sequence or walk does not stop being one because the
	// human typed dashes between its characters.
	alnum := make([]byte, 0, len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
			alnum = append(alnum, c)
		case 'A' <= c && c <= 'Z':
			alnum = append(alnum, c+'a'-'A')
		}
	}
	if len(alnum) >= 8 {
		if longest, covered := sequenceRuns(alnum); longest >= 10 ||
			(longest >= 8 && longest*2 >= len(alnum)) ||
			(covered >= 12 && covered*5 >= len(alnum)*3) {
			return true
		}
		// Interleaved sequence: every other character is the
		// sequence and the rest is filler ("aXbXcXdX…", or two
		// sequences woven together). Judge each parity
		// subsequence by the same run thresholds, scaled to
		// the subsequence length: a run of 10 in a random
		// half-length subsequence is as improbable as in the
		// whole key, so generated keys are unaffected.
		for parity := 0; parity < 2; parity++ {
			sub := make([]byte, 0, (len(alnum)+1)/2)
			for i := parity; i < len(alnum); i += 2 {
				sub = append(sub, alnum[i])
			}
			if longest, covered := sequenceRuns(sub); longest >= 10 ||
				(longest >= 8 && longest*2 >= len(sub)) ||
				(covered >= 12 && covered*5 >= len(sub)*3) {
				return true
			}
		}
		if longest, covered := keyboardWalkRuns(key); longest >= 12 ||
			(longest >= 8 && longest*2 >= len(alnum)) ||
			(covered >= 15 && covered*5 >= len(alnum)*3) {
			return true
		}
	}
	return dictionaryCovered(key)
}

// sequenceRuns returns the longest constant-step run (step
// ±1/±2/±3 within letters or within digits, wrapping z→a / 9→0,
// so "xyzabc", "789012" and "adgjmpsvy" count) and the total
// length covered by
// runs of 4+ (so "abcdef123456…" is judged in aggregate).
func sequenceRuns(alnum []byte) (longest, covered int) {
	stepOf := func(a, b byte) int {
		var mod int
		switch {
		case 'a' <= a && a <= 'z' && 'a' <= b && b <= 'z':
			mod = 26
		case '0' <= a && a <= '9' && '0' <= b && b <= '9':
			mod = 10
		default:
			return 0
		}
		diff := (int(b) - int(a)) % mod
		if diff < 0 {
			diff += mod
		}
		switch diff {
		case 1, 2, 3:
			return diff
		case mod - 1:
			return -1
		case mod - 2:
			return -2
		case mod - 3:
			return -3
		}
		return 0
	}
	run, step := 1, 0
	finish := func() {
		if run > longest {
			longest = run
		}
		if run >= 4 {
			covered += run
		}
	}
	for i := 1; i < len(alnum); i++ {
		s := stepOf(alnum[i-1], alnum[i])
		if s != 0 && s == step {
			run++
			continue
		}
		finish()
		if s != 0 {
			run, step = 2, s
		} else {
			run, step = 1, 0
		}
	}
	finish()
	return longest, covered
}

// keyboardRows is the QWERTY layout rows used for walk
// detection; shifted spellings fold to their unshifted key.
var keyboardRows = []string{
	"1234567890-=",
	"qwertyuiop[]\\",
	"asdfghjkl;'",
	"zxcvbnm,./",
}

var keyboardPos = func() map[byte][2]int {
	pos := map[byte][2]int{}
	for row, keys := range keyboardRows {
		for col := 0; col < len(keys); col++ {
			pos[keys[col]] = [2]int{row, col}
		}
	}
	shifted := map[byte]byte{
		'!': '1', '@': '2', '#': '3', '$': '4', '%': '5',
		'^': '6', '&': '7', '*': '8', '(': '9', ')': '0',
		'_': '-', '+': '=', '{': '[', '}': ']', ':': ';',
		'"': '\'', '<': ',', '>': '.', '?': '/', '|': '\\',
	}
	for from, to := range shifted {
		if p, ok := pos[to]; ok {
			pos[from] = p
		}
	}
	for c := byte('A'); c <= 'Z'; c++ {
		pos[c] = pos[c+'a'-'A']
	}
	return pos
}()

// keyboardWalkRuns returns the longest run of adjacent-key
// steps (rows and columns alike: "qwerty…", "1qaz2wsx…" — the
// column jump z→2 is adjacent in this grid) and the total
// covered by runs of 4+ (a keyboard column is exactly 4 keys:
// "1qaz2wsx…" is eight 4-runs, judged in aggregate). Separator
// characters a human types between keys ("1-q-a-z-2-w-s-x…",
// "1_q_a_z…", "1 q a z…") are skipped, not run-breaking: the
// walk does not stop being one because it was punctuated. Other
// unmapped characters (non-ASCII) break a run; the same key
// twice is not a step.
func keyboardWalkRuns(key string) (longest, covered int) {
	run := 0
	var prev [2]int
	havePrev := false
	finish := func() {
		if run > longest {
			longest = run
		}
		if run >= 4 {
			covered += run
		}
	}
	for i := 0; i < len(key); i++ {
		switch key[i] {
		case '-', '_', ' ', '\t', '.':
			continue // separator between keys, not a step
		}
		pos, ok := keyboardPos[key[i]]
		if !ok {
			finish()
			run, havePrev = 0, false
			continue
		}
		if havePrev {
			dr, dc := pos[0]-prev[0], pos[1]-prev[1]
			if dr >= -1 && dr <= 1 && dc >= -1 && dc <= 1 && (dr != 0 || dc != 0) {
				run++
				prev = pos
				continue
			}
			finish()
		}
		run, prev, havePrev = 1, pos, true
	}
	finish()
	return longest, covered
}

// commonKeyWords is the dictionary the coverage check matches:
// password staples, months/weekdays, and common passphrase
// words. Coverage (below), not presence, condemns a key.
var commonKeyWords = []string{
	"password", "passwd", "letmein", "welcome", "admin",
	"changeme", "secret", "master", "dragon", "monkey",
	"football", "baseball", "sunshine", "princess", "superman",
	"batman", "shadow", "michael", "jordan", "computer",
	"internet", "freedom", "forever", "family", "friend",
	"love", "happy", "summer", "winter", "spring", "autumn",
	"january", "february", "march", "april", "august",
	"september", "october", "november", "december", "monday",
	"tuesday", "wednesday", "thursday", "friday", "saturday",
	"sunday", "correct", "horse", "battery", "staple",
	"elephant", "giraffe", "penguin", "dolphin", "tiger",
	"lion", "eagle", "falcon", "wolf", "bear", "snake",
	"apple", "banana", "orange", "purple", "silver", "golden",
	"diamond", "crystal", "thunder", "lightning", "rainbow",
	"mountain", "river", "ocean", "forest", "garden", "flower",
	"sunset", "sunrise", "star", "moon", "earth", "mars",
	"venus", "jupiter", "galaxy", "planet", "rocket", "coffee",
	"chocolate", "cheese", "pizza", "burger", "chicken",
	"king", "queen", "prince", "warrior", "hunter", "killer",
	"angel", "demon", "ghost", "vampire", "wizard", "witch",
	"magic", "power", "strong", "brave", "smile",
	"music", "guitar", "piano", "dance", "song", "rock",
	"metal", "fire", "water", "wind", "storm", "cloud",
	"snow", "rain", "beach", "island", "city", "town",
	"village", "house", "home", "door", "window", "key",
	"lock", "vault", "archive", "backup", "server", "network",
	"security", "private", "public", "access", "system",
	"user", "login", "account", "google", "facebook", "youtube",
	"jakarta", "indonesia", "garuda", "merdeka", "sayang",
	"cinta", "selamat", "bismillah", "deadbeef", "cafebabe",
	"feedface", "qwerty", "asdfgh", "zxcvbn",
}

// dictionaryCovered reports whether common words cover most of
// the key's letter form (leet-folded, separators dropped):
// at least half covered by 2+ distinct words (or one very long
// coverage), or 60% covered at all. A single common word inside
// an otherwise random key stays under every threshold.
func dictionaryCovered(key string) bool {
	letters := make([]byte, 0, len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case 'a' <= c && c <= 'z':
			letters = append(letters, c)
		case 'A' <= c && c <= 'Z':
			letters = append(letters, c+'a'-'A')
		default:
			// Leet fold, so "p@ssw0rd" reads as the word it is.
			switch c {
			case '0':
				letters = append(letters, 'o')
			case '1', '!':
				letters = append(letters, 'i')
			case '3':
				letters = append(letters, 'e')
			case '4', '@':
				letters = append(letters, 'a')
			case '5', '$':
				letters = append(letters, 's')
			case '7':
				letters = append(letters, 't')
			case '8':
				letters = append(letters, 'b')
			}
		}
	}
	if len(letters) < 12 {
		return false
	}
	normalized := string(letters)
	type interval struct {
		word       string
		start, end int
	}
	var intervals []interval
	for _, word := range commonKeyWords {
		if len(word) < 4 {
			continue
		}
		for at := 0; ; {
			idx := strings.Index(normalized[at:], word)
			if idx < 0 {
				break
			}
			start := at + idx
			intervals = append(intervals, interval{word, start, start + len(word)})
			at = start + 1
		}
	}
	if len(intervals) == 0 {
		return false
	}
	// Greedy longest-first non-overlapping coverage, so nested
	// words ("pass" inside "password" — not listed, but e.g.
	// "star" inside "staple" is not a match anyway) never
	// double-count the same letters.
	sort.Slice(intervals, func(i, j int) bool {
		li, lj := intervals[i].end-intervals[i].start, intervals[j].end-intervals[j].start
		if li != lj {
			return li > lj
		}
		return intervals[i].start < intervals[j].start
	})
	used := make([]bool, len(normalized))
	covered, distinct := 0, 0
	seenWords := map[string]bool{}
	for _, iv := range intervals {
		overlap := false
		for i := iv.start; i < iv.end; i++ {
			if used[i] {
				overlap = true
				break
			}
		}
		if overlap {
			continue
		}
		for i := iv.start; i < iv.end; i++ {
			used[i] = true
		}
		covered += iv.end - iv.start
		if !seenWords[iv.word] {
			seenWords[iv.word] = true
			distinct++
		}
	}
	return (covered >= 16 && covered*2 >= len(normalized) &&
		(distinct >= 2 || covered >= 20)) ||
		(covered >= 12 && covered*5 >= len(normalized)*3)
}

// estimatedEntropyBits is per-character Shannon entropy times length.
func estimatedEntropyBits(s string) float64 {
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	entropyPerChar := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(len(s))
		entropyPerChar -= p * math.Log2(p)
	}
	return entropyPerChar * float64(len(s))
}

// smallestPeriod returns the smallest p <= len(key)/2 such that
// key is repetitions of key[:p] (the last repetition may be
// partial), or 0. KMP prefix function: O(n) for any length —
// the old O(n²) scan stopped at 256 chars, so a long periodic
// key ("password…" × 40) escaped the period judgement entirely
// and its entropy estimate credited every repetition.
func smallestPeriod(key string) int {
	n := len(key)
	if n < 2 {
		return 0
	}
	pi := make([]int, n)
	for i := 1; i < n; i++ {
		j := pi[i-1]
		for j > 0 && key[i] != key[j] {
			j = pi[j-1]
		}
		if key[i] == key[j] {
			j++
		}
		pi[i] = j
	}
	if p := n - pi[n-1]; p*2 <= n {
		return p
	}
	return 0
}

// weakSigningKeyWarned holds hashes of weak signing keys already
// warned about, so the warning fires once per distinct weak key per
// process instead of on every sign/verify (or never again after a
// rotation to a different weak key).
var weakSigningKeyWarned sync.Map // [32]byte -> struct{}

// WarnIfWeakSigningKey logs a once-per-key warning when the session
// signing key (secret_key) looks weak by WeakSecretKey. Config
// already refuses a secret_key under 32 characters at startup, but
// a long human-chosen one ("passwordpassword…", a placeholder
// variant) passed silently and is brute-forceable offline against
// any captured session JWT. Like NewSecretAEAD's weak-key warning
// this does not reject the key — refusing to verify would lock an
// existing install out of its own panel with no in-band recovery —
// it makes the weakness visible in the log with the remedy. A hard
// startup refusal belongs in config, alongside the existing
// short-key refusal.
func WarnIfWeakSigningKey(secret string) {
	sum := sha256.Sum256([]byte(secret))
	if _, loaded := weakSigningKeyWarned.Load(sum); loaded {
		return
	}
	if !WeakSecretKey(secret) {
		return
	}
	if _, loaded := weakSigningKeyWarned.LoadOrStore(sum, struct{}{}); loaded {
		return
	}
	log.Printf("WARNING: secret_key looks short or low-entropy (a human-chosen session signing key is brute-forceable against a captured session token); replace secret_key in the config with a generated value of at least 32 random characters (64 hex characters, as minted on fresh installs) and restart. Rotating secret_key revokes all existing sessions. Existing sessions remain valid until then.")
}

// EncryptSecret seals one secret in the v2 format with the default
// (application-level) AAD binding. Empty values stay empty so absent
// secrets do not gain a ciphertext.
func EncryptSecret(aead cipher.AEAD, plain string) (string, error) {
	return EncryptSecretAAD(aead, plain, "")
}

// EncryptSecretBound is the preferred name for EncryptSecretAAD:
// seal plain bound to the field it belongs in (binding, e.g.
// "config:client_secret", "drive:<email>:refresh_token"). Open it
// with DecryptSecretBound and the same binding.
func EncryptSecretBound(aead cipher.AEAD, plain, binding string) (string, error) {
	return EncryptSecretAAD(aead, plain, binding)
}

// EncryptSecretAAD seals one secret in the v2 format, binding it to
// binding (e.g. "config:client_secret", "drive:<email>:refresh_token").
// DecryptSecretAAD must be given the same binding to open it; the
// plain DecryptSecret only opens values sealed with the empty
// binding. Callers that know which field a secret belongs in should
// pass it, so ciphertexts cannot be transplanted between fields.
func EncryptSecretAAD(aead cipher.AEAD, plain, binding string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plain), secretAAD(binding))
	return EncPrefixV2 + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret opens one stored secret sealed with the empty AAD
// binding (or a legacy v1/plaintext value).
func DecryptSecret(aead cipher.AEAD, stored string) (string, error) {
	return DecryptSecretAAD(aead, stored, "")
}

var legacyPlaintextWarnOnce sync.Once

// DecryptSecretBound opens one stored secret for the field named
// by binding, migrating legacy forms transparently:
//
//   - v2 sealed with this binding: opens (the current form).
//   - v2 sealed with the empty binding (written before field
//     binding existed): opens via the unbound fallback, so an
//     existing store keeps working; the caller re-seals bound on
//     its next write.
//   - v1 (no AAD) and legacy plaintext: open as before, likewise
//     re-sealed on the next write.
//
// The fallback does not weaken transplant resistance for bound
// values: a ciphertext sealed for field A opened as field B fails
// both the B-binding attempt and the empty-binding fallback (its
// AAD is neither), so it is rejected. Only genuinely unbound
// legacy values — which carry no field claim at all — are
// accepted under any binding, and only until they are re-sealed.
func DecryptSecretBound(aead cipher.AEAD, stored, binding string) (string, error) {
	plain, err := DecryptSecretAAD(aead, stored, binding)
	if err == nil || binding == "" {
		return plain, err
	}
	// Bound attempt failed: try the legacy unbound (v2
	// empty-binding) form before giving up. v1/plaintext already
	// succeeded above regardless of binding, and unknown versions
	// fail identically on both attempts.
	if legacy, lerr := DecryptSecretAAD(aead, stored, ""); lerr == nil {
		return legacy, nil
	}
	return "", err
}

// SecretNeedsReseal reports whether a stored value is not in the
// current bound v2 form for binding: legacy plaintext, v1, a v2
// value sealed with the empty (or another) binding, or an unknown
// version. Callers that have just decrypted a value successfully
// (DecryptSecretBound) use it to decide whether to proactively
// re-seal on load/persist instead of waiting for an unrelated
// write. An empty stored value needs nothing.
func SecretNeedsReseal(aead cipher.AEAD, stored, binding string) bool {
	if stored == "" {
		return false
	}
	version, encrypted := secretVersion(stored)
	if !encrypted || version != 2 {
		return true
	}
	// v2: current only if it opens under exactly this binding
	// with the current AAD prefix (a legacy-prefix seal opens via
	// DecryptSecretAAD's fallback but still needs re-sealing).
	_, err := decryptSecretAADPrefix(aead, stored, binding, secretAADPrefix)
	return err != nil
}

// DecryptSecretAAD opens one stored secret strictly: v2 values
// must carry the same binding they were sealed with (no fallback
// to the empty binding — see DecryptSecretBound for the migrating
// variant); v1 values (no AAD) open regardless of binding so
// existing stores keep working and migrate to v2 on the next
// write. Legacy plaintext is returned as-is, with a
// once-per-process warning: a plaintext secret at rest should be
// visible in the logs, not silent. Unknown enc:vN: versions are
// an explicit error, never plaintext.
func DecryptSecretAAD(aead cipher.AEAD, stored, binding string) (string, error) {
	plain, err := decryptSecretAADPrefix(aead, stored, binding, secretAADPrefix)
	if err == nil {
		return plain, nil
	}
	// Pre-rename production secrets carry the legacy AAD prefix.
	if legacy, lerr := decryptSecretAADPrefix(aead, stored, binding, legacySecretAADPrefix); lerr == nil {
		return legacy, nil
	}
	return "", err
}

func decryptSecretAADPrefix(aead cipher.AEAD, stored, binding, aadPrefix string) (string, error) {
	if stored == "" {
		return "", nil
	}
	version, encrypted := secretVersion(stored)
	if !encrypted {
		legacyPlaintextWarnOnce.Do(func() {
			log.Printf("WARNING: a stored secret is legacy plaintext (no enc: prefix); it will be re-encrypted on the next write. Check the config/credentials files are not exposed.")
		})
		return stored, nil
	}
	var aad []byte
	switch version {
	case 1:
		aad = nil
	case 2:
		aad = []byte(aadPrefix + binding)
	default:
		return "", fmt.Errorf("versi rahasia terenkripsi tidak didukung: enc:v%d", version)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, fmt.Sprintf("enc:v%d:", version)))
	if err != nil {
		return "", fmt.Errorf("gagal decode rahasia terenkripsi: %w", err)
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("rahasia terenkripsi terlalu pendek")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return "", fmt.Errorf("gagal mendekripsi rahasia: %w", err)
	}
	return string(plain), nil
}

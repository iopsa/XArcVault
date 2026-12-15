package drive

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// serviceAccountFilenameFolder is the shared Unicode case folder
// for service-account filenames. cases.Fold is stateless and safe
// for concurrent use.
var serviceAccountFilenameFolder = cases.Fold()

// FoldServiceAccountFilename is the one comparison form for
// service-account filenames: Unicode NFC normalization plus full
// Unicode case folding (cases.Fold). On a normalization-
// insensitive filesystem (default APFS) the NFC and NFD spellings
// of a name — "caf\u00e9.json" composed vs "cafe\u0301.json"
// decomposed — are the SAME file, exactly as case variants are on
// a case-insensitive filesystem (APFS, NTFS), so reserved-name,
// duplicate, collision and keep-set decisions must all be judged
// on this folded form, not on case alone. Full case folding, not
// mere lowercasing: strings.ToLower leaves the final sigma
// (\u03c2) distinct from sigma (\u03c3, the lowercase of
// \u03a3), the micro sign (\u00b5) distinct from mu (\u03bc),
// and the long s (\u017f) distinct from s, while case-insensitive
// filesystems fold each pair to one slot (NTFS upcases all of
// them alike) — a backup carrying both spellings would restore
// one account over the other. cases.Fold maps every member of
// each pair to one form. Normalizing again after folding folds
// names whose folded mapping itself decomposes.
func FoldServiceAccountFilename(name string) string {
	return norm.NFC.String(serviceAccountFilenameFolder.String(norm.NFC.String(name)))
}

// IsServiceAccountCandidateFilename is the one definition of a
// credentials-directory service-account candidate, shared by
// every scanner (pool load, backup export/import, account-delete
// staging, stale secret-temp cleanup): the FOLDED name ends in
// ".json" and is not the token store. Judging the suffix folded —
// not strings.ToLower, which leaves the long s in "sa.j\u017fon"
// untouched — means a file whose suffix only folds to ".json" is
// seen by every scanner alike: it pools, exports (where it is
// refused with a rename instruction, see HasASCIIJSONSuffix),
// stages for deletion and is replaced on install, instead of
// being installed by a validator that judged the suffix folded
// and then invisible to scanners that did not. The token store
// is excluded folded too, so "oauth_token\u017f.json" and
// "oauth_tokens.j\u017fon" are the token store's slot, never a
// service account.
func IsServiceAccountCandidateFilename(name string) bool {
	folded := FoldServiceAccountFilename(name)
	return strings.HasSuffix(folded, ".json") && folded != "oauth_tokens.json"
}

// HasASCIIJSONSuffix reports whether name ends in ".json" spelled
// with ASCII letters (any letter case). This is the canonical
// suffix a service account may be installed or exported under:
// a non-ASCII variant such as "sa.j\u017fon" folds to the same
// slot as "sa.json" on a case-insensitive filesystem yet is not
// the ".json" suffix other tooling looks for, so backup import
// validation and backup export reject it with a rename
// instruction instead of installing/exporting an account under
// a look-alike suffix. Scanners still recognize the variant (see
// IsServiceAccountCandidateFilename) so a pre-existing file is
// never invisible. A non-ASCII STEM ("sa-\u017f.json") is fine —
// only the suffix must be ASCII.
func HasASCIIJSONSuffix(name string) bool {
	const suffix = ".json"
	if len(name) < len(suffix) {
		return false
	}
	tail := name[len(name)-len(suffix):]
	for i := 0; i < len(suffix); i++ {
		c := tail[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != suffix[i] {
			return false
		}
	}
	return true
}

// MaxServiceAccountBytes bounds one service-account candidate file.
// A real Google service-account JSON is a few KiB (private key
// included); 1 MiB is generous headroom while keeping a planted
// huge .json in credentials/ from exhausting memory on every pool
// load, account deletion scan and backup export.
const MaxServiceAccountBytes = 1 << 20

// ReadServiceAccountCandidate reads one credentials/*.json
// service-account candidate with hard bounds, shared by pool load
// (skip + log on error), the account-deletion scan (fail closed)
// and backup export/import (error). A plain os.ReadFile would block
// forever opening a FIFO with no writer, and read a symlink to
// /dev/zero (or any huge file) until memory ran out — a single
// planted .json could wedge or OOM every one of those paths.
//
// On Unix the file is opened O_NONBLOCK so even a FIFO opens
// immediately; the descriptor is then fstat'ed and anything that is
// not a regular file (FIFO, device, directory, socket) is refused
// before a byte is read. Checking the descriptor rather than the
// path means a symlink swap between check and read cannot smuggle
// a device in: the fd pins the inode that was checked, and a
// symlink to a regular file still works. The read itself is capped
// with io.LimitReader at MaxServiceAccountBytes+1, so a regular
// file that grows (or is simply huge) errors instead of being
// slurped whole.
func ReadServiceAccountCandidate(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|saCandidateOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("checking service account candidate %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("service account candidate %s is not a regular file (%s)", path, info.Mode().Type())
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxServiceAccountBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading service account candidate %s: %w", path, err)
	}
	if len(data) > MaxServiceAccountBytes {
		return nil, fmt.Errorf("service account candidate %s exceeds %d bytes", path, MaxServiceAccountBytes)
	}
	return data, nil
}

# Changelog

## Unreleased

### Fixed
- Audit round 42: folder-delete estimate prices
  unprobed accounts from a cheap sample probe instead
  of worst-case density, so deletable trees are no
  longer refused permanently; multi-parent files kept
  through an in-tree parent no longer abort the final
  cross-check on every retry; login/theme boot wiring
  works on slow links without a stuck "Still loading"
  hint; upload staging in the systemd unit moves off
  tmpfs to disk; static cold-load serves gzip/plain
  immediately while brotli warms in the background,
  with content-hash ETags; log redaction, CLI argument
  echo, upload limit errors, Docker/minify/build
  hardening, and client-IP topology documentation.

## v1.5.5 — 2026-12-21

### Fixed
- Audit rounds 34–41: folder-delete estimate, pacing
  and sharing-change windows priced from measured
  cannot-see density, unprobed-account fractions,
  verdict expiry and actual elapsed time, so trees
  that cannot finish are refused up front honestly
  instead of expiring mid-delete on every retry;
  final cross-check re-probes run as parallel jobs;
  log redaction covers emails, paths (relative,
  Windows, spaced, unicode), bare hosts and URLs;
  frontend mutations treat a lost connection as
  uncertain (like a timeout) with reload/reconcile,
  upload ambiguity is reported honestly, pool summary
  and RAM pill re-derive after auth-render fallback,
  create-folder names its parent, accessibility
  (reflow below 320px, live drop label, toast focus)
  and boot theme/login controls work before the app
  script loads; README screenshots are one aligned
  2×2 table.
- Audit round 33 (total): folder delete re-verifies the tree
  between batches so items moved out mid-delete are kept, and
  aborts instead of guessing when parentage cannot be proven;
  mutation gate retries are bounded; permanent delete frees
  quota immediately; uploads use 1 MiB chunks with progress
  watchdog and retry another account on definite quota/auth
  failure; download peeks the first byte and follows RFC 9110
  Range handling; shared-drive items are handled consistently.
- Frontend: every request class has a timeout, the login page
  recovers if the app script fails to load, quota cards wrap on
  narrow screens, toasts are capped, dropped folders keep empty
  subfolders and cannot race each other, closing the tab during
  an upload warns first, long names no longer overflow dialogs,
  light-theme contrast meets WCAG AA, download double-clicks are
  guarded, and table/progressbar ARIA is complete.
- Security: removed tracked CI workflows, new passwords need at
  least 12 characters (existing logins unchanged), plaintext
  backup export needs an explicit confirmation, dependencies
  updated, Docker base images updated and digest-pinned.

## v1.5.4 — 2026-12-19

### Fixed
- Audit round 14: moved-out subtree contents are no longer
  deleted (folder-chain verification before file phase); batch
  delete claims, O(depth) registry predicate, delete circuit
  breaker with jitter/Retry-After, sticky twin poison covering
  listing skew, upload fresh-check after destination
  registration, post-leg bounded wait instead of double-abort;
  backup indent-expansion capped before encoding, non-regular
  state files rejected, import domain-only lockout and weak-key
  rejection, ambiguous-commit marker check, RSA size caps,
  aggregate prev-state stat precheck; toast container no longer
  captures clicks, date cache evicts oldest.

### Fixed
- Audit round 13: delete/mutation atomicity (mutation gate,
  upload destination registry, post-leg cleanup with honest 409);
  shared enumeration budget; parallel canDelete proof with
  transient-error 502; ancestor walk root-stop/branch tolerance;
  max-size folder delete within deadline; twin recheck+tombstone;
  cache trim/tombstone pruning amortized; slow-body guard on all
  routes; download must-change effective gate; domain-only
  lockout prevention; journal validation before TOTP consumption;
  stat caps before loading; weak-secret sequence/keyboard checks;
  aggregate deleting indicator and focus/aria fixes.

### Performance
- Middleware per-request allocations down (GET 59->43), audit
  write 8->2 allocs, cache trim ~251us->2.2us, listing JSON+gzip
  ~1.54ms/245KB -> ~0.9ms/~20KB per 1000 items, upload account
  selection 84->9 allocs, ancestry proof 86->26 allocs, frontend
  date-format cache and toast template clones.

### Fixed
- Audit round 12: delete registry checks ancestor chains and
  claims descendants as discovered (moved-out items are skipped,
  never deleted from a new home; overlapping tree deletes
  conflict cleanly); enumeration budget enforced during listing;
  landed-upload twin registry; unknown-owner delete proof;
  body-cap enforcement with slow-body deadline on body-ignoring
  routes; admin_domain_only cuts existing loopback sessions;
  clear audit rechecks session under lock; durable fsync on
  import/rollback removals; audit/settings/login/backup/OAuth
  lows; delete/clear-log keyboard focus and persistent deleting
  indicator; ACTION label inset.

### Fixed
- Audit round 11: folder delete stops at the first failing level
  and re-checks each folder is empty before deleting it (no
  orphaned cross-owner children); delete-in-progress registry
  blocks concurrent move/upload/create/delete into a deleting
  tree; parallel enumeration; foreign-owned top folder refused
  before contents are touched; landed-upload lookup only claims
  new file IDs; revoked-account lookup correctness; restore uses
  fresh ancestry; delete/clear-log in-flight UI guards; breadcrumb
  busy/focus; mobile SIZE header and ACTION label alignment;
  clear-log partial failure still records audit_cleared; DELETE
  routes body-capped.

### Changed
- Clear audit log now needs only login + confirmation (no step-up
  password/TOTP), same as file/folder delete.

### Fixed
- Audit round 10: folder permanent delete enumerates descendants
  and deletes each via its owner account (cross-owner files no
  longer orphaned with quota held; foreign-owned descendant
  refuses the delete; partial failure reported honestly, folder
  kept); quota invalidated after delete; folder-delete confirm
  names the contents; preview-row scroll jump; desktop header
  2px offset; "Syncing" sentence case; breadcrumb Root flash,
  busy state, current-crumb focus, long-name ellipsis; upload
  heartbeat/quota-invalidation/ambiguous-error handling; shortcut
  download resolution cache; CreateFolder keyed lock; rename/move
  lock scope; ListFiles partial results; bounded singleflight;
  OAuth account cap; negative ancestry TTL 30s; revoked-account
  rescan backoff; audit delete/restore record client IP.

## v1.5.3 — 2026-12-19

### Changed
- Delete is now permanent: files/folders are deleted from Google
  Drive immediately (quota freed at once) instead of moving to
  the Drive trash. No undo; the confirm dialog warns first.

## v1.5.2 — 2026-12-18

### Changed
- The file manager path is now an XArchive-style breadcrumb
  (Root / folder / folder, mono, clickable ancestors) instead of
  the "Index of /" heading.

### Fixed
- Directory header columns now align with row data: OWNER and
  ACTION tracks are fixed-width instead of content-sized per grid.
- Refresh no longer flashes the login page when the session is
  still valid (last-known-authenticated paint hint, always
  re-verified), and the dark-mode toggle thumb starts in the
  correct position instead of sliding there after load.
- Audit round 9: ancestry proof stored per entry and tombstones
  outlive cache TTLs; quota waiters re-probe after cancellation;
  rejected multipart parts no longer drain unbounded; banner
  snapshot gate and unknown-state handling; passphrase mutated
  dictionary aggregate, combining-mark padding, all-words
  separators; config landed-write adoption and .bak lifecycle.
- Audit round 8: health no-op polls no longer invalidate quota
  probes or dismiss newer warnings; move picker history/focus/
  reopen/submit-lock correctness; fresh ancestry checks never
  join pre-caller walks; quota probe backoff, tombstone lifetime,
  stamp-validated cache stores; passphrase aggregate dictionary/
  sequence coverage and generalized word+year shapes; durability
  discharge for landed renames.
- Audit round 7: reconnect banner identity cannot go stale on
  same-count swaps and health changes invalidate the quota TTL;
  move picker destination guarded while loading/failed with
  keep+retry; quota singleflight detached from leader deadline;
  pool swap clears caches under the lock; marker classification,
  landed-rename fingerprint adoption, revoked-token denylist,
  settings/OAuth must-change rechecks; passphrase dictionary+
  year/sequences rejected, Lo-script passphrases accepted.
- Audit round 6: stale directory rows inert during reload;
  ciphertext reuse never preserves plaintext/legacy secrets;
  degraded pool loads usable without cache thrash; ancestry
  negative cache root/account-scoped; slow-upload reservations
  touched; DeleteAccount bcrypt/revoke outside the write lock;
  session recheck consistent before TOTP consumption; banner
  ordering, quota dirty flag, focus/scroll preservation.

### Performance
- Singleflight for FindFile/ancestry/node/quota probes, cache
  eviction instead of wholesale resets, pooled listing/upload
  buffers, bounded static gzip cache, allocation-free
  Accept-Encoding parsing, fewer bcrypt/persist operations.
- Pool Load reuses unchanged clients and decrypts once; quota
  probes singleflighted; FindFile primary-first; per-account
  invalidation; versioned assets immutable-cached; large
  listings gzip-compressed; directory loads abort when
  superseded; content-visibility rows; move picker chunked.

### Fixed
- Audit round 5 bugs: pool-warning toast ReferenceError removed;
  journal gate rechecked after token lock; journal marker must be
  durable-verified before cleanup-only classification; legacy
  decomposed passphrases restore again; session rechecked under
  lock after backup decrypt; TOTP counter survives import
  rollback; ancestry uncertainty and partial pool-load failures
  surface honestly.

### Performance
- Upload staging buffered (256 KiB), download buffers pooled
  (allocations per download ~zero), StorageStatus served from
  quota cache, ancestry double-walk removed, static assets
  gzip-compressed, full quota load deferred until the Storage
  tab opens, directory rendering via fragment + event
  delegation, step-up bcrypt verified outside the write lock,
  no-op config persists skipped, audit log tail-read.

### Fixed
- Audit round 4: config warnings never quote secret or URL
  values; journal-pending gate enforced at the token-store layer
  (refresh-token rotation included) and rechecked under the write
  lock; committed-journal cleanup no longer locks out mutations;
  TOTP during journal-pending fails distinctly without burning
  budget; argon2 slots held only around derivation; passphrase
  strength rules hardened (NFC, rune-based, leet/separator fold);
  ancestry uncertainty answers 503; second-signal force-exit
  race fixed; pool reloads detached from request cancellation.

## v1.5.1 — 2026-12-18

### Fixed
- Audit round 3: `CF-Connecting-IP` trusted only with
  `TRUST_CF_CONNECTING_IP=1` (enable only behind Cloudflare
  Tunnel); passphrase modal cannot silently export plaintext;
  Cancel all no longer aborts manual folder creation and reloads
  the directory; pool-reload failures surface in the panel and
  retry on re-save; client-ID rotation reports accounts needing
  reconnect; drive tokens proactively reseal to AAD-bound form;
  a stuck import journal blocks mutations instead of silently
  rolling back later changes.
- Audit round 2: must-change gate now also covers direct downloads
  and health detail, legacy default-password flagging is fail-closed
  and detected at startup, and `ChangeMe` is rejected as a new
  password on every path. OAuth credential rotation reloads the
  live pool; health generation bumps unconditionally on grant
  change. Backup import verifies step-up before argon2 decryption
  (semaphore-capped), journal recovery validates its contents
  against its location, and token secrets are AAD-bound per
  account/field. Upload relay budget scales with file size;
  backup passphrase entry is a masked modal with confirmation;
  Cancel all uploads; split-origin CORS/CORP preview fixes.

- Total audit fix round: file manager visible after refresh with a
  valid session; graceful shutdown drains in-flight requests;
  OAuth secret rotation reaches existing accounts; pool reload no
  longer installs stale rotated tokens; backup duplicate-key scan
  is fully recursive and import is crash-atomic with startup
  recovery; delete-account reload failures surface as errors;
  chunked uploads re-check fresh quota before refusing.
- Forced password change: fresh installs on the default `ChangeMe`
  password can only open Settings until a new password is set.
- Step-up consistency: Clear log, Connect Drive, delete pool
  account, revoke-sessions and OAuth validation now require both
  factors when TOTP is enabled; clearing the audit log leaves an
  `audit_cleared` entry.
- One client-IP resolver (CF-Connecting-IP, then rightmost
  X-Forwarded-For, loopback peers only) for rate limits and audit;
  successful-login IPs are exempt from the global failure budget.
- Passphrase-encrypted backup export/import (argon2id +
  AES-256-GCM); plaintext backups still import.
- Download inline allowlist + CSP sandbox on download responses;
  Google Workspace files export (Docs/Slides PDF, Sheets XLSX,
  Drawings PNG); upload stall detection + Cancel button; mobile
  overflow fixes; login response no longer carries a bearer token.

## v1.5.0 — 2026-12-18

### Added
- Audit log in Settings collapses to the newest 5 entries with a
  See more / Show less toggle and a Clear log button; auth events
  (login, failed login, logout, failed step-up) now record the public
  client IP, shown next to the entry.
- RAM usage pill in the bottom-left corner, visible only while signed in.

### Changed
- Panel redesigned to match the XArchive viewer: cream/ink
  dossier palette with a light/dark slider (choice remembered),
  Georgia serif headline, Ubuntu for file/folder names (bundled,
  no Google Fonts dependency), mono labels, pill controls, and
  FOLDERS/FILES section rows in the directory. Sign-in is now a
  login page shown before the dashboard instead of a modal over
  it; the dashboard (tabs, upload, storage pool, settings) is
  unchanged in function.
- Renamed from XArchive to DriveStash everywhere: Go module, binary,
  systemd unit (`deploy/drivestash.service`), system user, install
  and state paths (`/opt/drivestash`, `/var/lib/drivestash`), panel
  branding, session cookie (`drivestash_session` — everyone is
  logged out once), TOTP issuer for new enrolments, instance lock
  file, and backup export file name. State file names and formats
  are unchanged, old backup exports still import, and
  `XARCHIVE_DEBUG=1` is still honoured. See "Renamed from XArchive
  to DriveStash" under Upgrading in the README for migration steps.
- Fresh installs now start with the default admin password
  `ChangeMe` when no password hash is set, so the panel is
  reachable immediately; a startup warning is logged and the
  password must be changed right away. Existing installs are
  untouched.
- Login is password-only: the username field is gone from the
  panel and Settings, and the login API ignores any username an
  older client still sends. `admin_username` remains in the
  config/backup format for compatibility but is no longer used
  for authentication.
- Connect Drive now asks for the step-up password before opening the
  Google sign-in tab, so no empty tab opens first.
- Panel polish: upload button disabled until files are selected, clean
  "← Back" parent row, thin scrollbars, themed backup-import file
  picker, shortened descriptions, and a vault-door favicon.

## v1.4.1 — 2026-12-15

### Fixed
- Docker image panel readable regardless of checkout umask
  (`COPY --chown` + `chmod a+rX`); release tarball now includes
  `deploy/xarchive.service` and `scripts/`, with complete systemd
  install steps in the README.
- Backup export/import and routing/credential settings now require
  both password and TOTP when TOTP is enabled; step-up also covers
  revoke-sessions, TOTP setup, and OAuth validation.
- Service-account backup validation parses the RSA private key and
  pins `token_uri` to Google endpoints.
- Token-store case-variant keys (e.g. `Refresh_Token`) are refused
  loudly instead of staying plaintext; config persists refuse
  duplicate/invalid-UTF8 keys; short `secret_key` fails startup with
  `set-password` recovery.
- Import with missing/null `tokens` preserves existing accounts;
  export refuses duplicate-key collapse and shows warnings in the UI.
- Upload reservation sweep respects recent activity; concurrent
  upload disk accounting; ancestry walk bounded and ctx-aware;
  storage-cap change invalidates quota cache.
- Download tickets die on logout/revoke/password change; OAuth
  callback rejects non-Drive scopes.
- Logout UI only claims success when the server confirms, and resets
  all DOM traces; text preview capped at 256 KiB via Range; mobile
  directory action cell placement; Connect Drive single-flight;
  dropped folders traversed; invalid dates no longer break listing.
- README: Upgrading/breaking-changes section, Windows builds
  explicitly dropped, complete environment-variable defaults table.

## v1.4.0 — 2026-12-15

### Security
- **Audit round 29 hardening**: the Docker healthcheck now
  recognizes every wildcard `BIND_ADDR` spelling the app
  canonicalizes — all-zero IPv6 forms (`0::0`, `0000::`,
  `::0000`, padded full forms, a dotted `0.0.0.0` tail) probe
  `[::1]` and IPv4-mapped zero forms (`::ffff:0.0.0.0`,
  `0:0:0:0:0:ffff:0:0`) probe `127.0.0.1` — instead of
  probing the literal unspecified address and staying
  permanently unhealthy, while real addresses containing
  zeros or an `ffff` group elsewhere still probe as bound.
  Email validity is single-sourced on the 320-char-capped
  account-email check: a service account whose `client_email`
  is overlong is now refused at backup import/export (instead
  of installing a dead account the pool skips and the panel
  cannot delete), and an overlong `primary_download_account`
  is rejected in settings and backups; exactly 320 characters
  remains accepted. Log lines that name file-derived values
  are escaped and capped everywhere, not just for invalid
  token-store keys: undecryptable token records, template /
  unusable service accounts (including the credentials-dir
  filename), and config migration warnings quoting a stored
  value can no longer forge log lines with embedded newlines
  or bloat the log with a multi-KiB key or address.
- **Audit round 28 hardening**: U+FEFF padding is now stripped
  from every non-secret environment variable, not just
  `BACKEND_URL`/`AUTH_URL` — a FEFF-only or FEFF-padded `PORT`,
  `BIND_ADDR`, `APP_DOMAIN`, `ADMIN_DOMAIN_ONLY`,
  `ACCOUNT_STORAGE_CAP_BYTES` or `MAX_UPLOAD_BYTES` no longer
  bricks startup (FEFF-only counts as unset, like
  whitespace-only), and `BASE_DIR`/`CREDENTIALS_DIR`/
  `UPLOAD_TMP_DIR`/`CONFIG_PATH` no longer resolve to a
  directory or file literally named U+FEFF (which for
  `CONFIG_PATH` silently minted a fresh config, orphaning the
  real one). The Docker healthcheck strips FEFF from
  `PORT`/`BIND_ADDR` exactly like the app. The secret
  `TOKEN_ENCRYPTION_KEY` value is still used verbatim, padding
  included; only a whitespace/FEFF-only value counts as unset.
  Separately, an OAuth token-store key that does not normalize
  to a valid email (internal U+FEFF/space, no `@`, overlong) is
  no longer pooled live: pool load skips it with a loud log
  naming the key and the fix, mirroring service accounts, so
  the panel never shows an account it cannot delete and
  primary/quota/health never see it. The record is preserved
  on disk through mutations — never silently destroyed or
  collapsed — until the operator fixes or removes the key in
  `oauth_tokens.json` by hand; backup export keeps refusing it
  until then.
- **Audit round 27 hardening**: normalization is now consistent
  across every write/load path. Settings rejects a non-Google
  `client_id` like the setup wizard and backup import/export
  always did (empty still clears; change detection and step-up
  unchanged). A token record's padded `client_id` is trimmed
  and installed normalized on backup import/export and trimmed
  at pool load, and a whitespace-only record value clears so
  the configured `client_id` fallback works instead of a padded
  ID being sent to Google verbatim. A service account whose
  `client_email` is padded or uppercase is refused in backups
  (with the canonical spelling to fix it to) instead of being
  installed as a clean-looking account whose JWT issuer never
  matches, while a hand-edited on-disk service-account file is
  canonicalized in memory at pool load with a log warning.
  U+FEFF padding — stripped by the panel's JavaScript trim but
  not by Go — is now stripped alongside whitespace for
  identifier fields (admin username, `client_id`, root folder,
  primary account, URLs, account emails) at config load,
  settings/wizard save and backup import/export, and internal
  U+FEFF is rejected or repaired loudly instead of installing
  an identifier the UI can never reproduce. Secret values are
  never trimmed.
- **Audit round 26 hardening**: `root_folder_id` and `client_id`
  are now whitespace-trimmed on config load (with a warning) and
  normalized on backup import/export, matching the settings/OAuth
  write paths and `primary_download_account` — a hand-edited or
  restored `" <root-id> "` previously never matched a Drive folder
  (listings, ancestry, upload/create all failed while health
  reported the root configured) and a padded `client_id` was sent
  to Google verbatim while backup export refused it. Sibling
  non-secret fields are consistent too: a padded `admin_username`
  trims instead of resetting to `admin` (internal whitespace still
  resets/rejects), and backup `redirect_uri`/`backend_url`/
  `auth_url` install in canonical form; whitespace-only values
  clear (root falls back to the placeholder). Secret values are
  never trimmed.
- **Audit round 25 hardening**: backup import and export now
  raw-key-check the nested `revoked_jtis` denylist — a duplicate
  jti key (`{"<jti>":<future>,"<jti>":0}`) previously decoded
  last-wins and silently dropped the revocation, and an
  unpaired-surrogate jti key was renamed to U+FFFD and never
  matched a session; case-differing jtis remain distinct and
  allowed. Listing a subfolder with no Drive account connected
  now reports `is_root:false` for that folder instead of always
  `true`, so the parent-directory row is no longer suppressed
  and the user is not stranded in the subfolder with only the
  no-account message. Export refusals for a stored duplicate or
  case-variant secret key now name the stored file to fix
  (`oauth_tokens.json`, `oauth_config.json`, or the
  service-account file) and say to export again, instead of
  telling the operator to edit a backup file that does not
  exist yet and import again; import refusals keep the
  backup-file wording.
- **Audit round 24 hardening**: backup import refuses
  duplicate and case-variant secret keys inside token records,
  service-account credentials and the config object — a
  `Refresh_Token` plaintext beside the encrypted
  `refresh_token` (or the exact duplicate plaintext-first, and
  likewise `token`/`client_secret`, a `Client_Secret` config
  shadow, duplicate/fold-variant service-account fields)
  previously validated as encrypted, was installed verbatim,
  and survived rewrites and re-exports via unknown-field
  preservation; genuinely unknown keys still import, and
  export refuses to hand out a backup carrying such a shadow.
  Signing in after a reload in a folder with an expired
  session no longer titles the root listing with that folder's
  path: the unauthenticated load restores path/title from the
  displayed state and sign-in resets the history entry to the
  root before loading it. The parent-directory row is no
  longer a dead first click after a failed navigation plus a
  create/upload reload — it uses `history.back()` only when
  the current entry matches the displayed folder and otherwise
  navigates to the parent directly.
- **Audit round 23 hardening**: a failed directory navigation
  no longer leaves history and display inconsistent — the
  listing tracks its displayed folder/path, a failed load
  restores `folderHistory`/title to the folder being left and
  flags the error display, and `popstate` reloads when the
  display is an error or mismatches the history entry (Back to
  the folder being left was previously a no-op leaving the
  failed folder's error under its entry, and a post-create
  reload titled the old listing with the failed folder's path).
  The wizard settings prefill fills only credential fields the
  admin has not touched and drops entirely over a validated
  snapshot or a running validate/save, so a slow prefill can no
  longer overwrite typed/validated credentials; validate and
  save now share one operation token — claiming locks
  Back/step navigation, neither starts over the other, and only
  the token owner unlocks — closing the Back-during-save overlap
  that re-enabled inputs mid-validation and could re-enable
  Save for mismatched or secret-wiped credentials.
  `ensureArchiveFolder` seeds the folder cache and writes
  busy-retry queue status only for the session that asked, so a
  late create response cannot re-seed a dead session's folder
  ID after sign-out/reset for the next sign-in to reuse.
  Connecting Google Drive captures the auth epoch at entry and
  drops a stale completion (popup closed silently, no toast, no
  quota poll under a newer session), while the expiry it itself
  detects still reports. Backup import refuses case-variant
  top-level keys: any two keys differing only in letter case
  (which struct decoding collapsed, keeping only the last
  `config`/`tokens`/… object) and any lone non-exact spelling
  of a known field are rejected with a rename-and-retry error;
  inner map keys keep their case-sensitive meaning.
- **Audit round 22 hardening**: directory navigation now tracks
  its pending target — `currentFolderId` only moved on load
  success, so Back to the folder being left during a load was
  ignored by `popstate` (the pending load then landed on the
  folder history had left), and folder creation/upload submitted
  during a load targeted the folder being left; `popstate` now
  compares against the pending target, create/upload capture
  it, and post-operation reloads refresh it instead of
  superseding the pending navigation. Wizard validation is
  bound to the credentials it checked: a successful validation
  snapshots the exact payload, inputs lock during validate/save,
  editing any credential clears the snapshot and disables Save,
  and saving re-compares before sending — previously editing
  during or after validation saved unchecked values — with
  `wizardSeq` guards on validate/save catch/finally so a stale
  completion cannot write results into, or re-enable Save on, a
  reopened wizard. Removing a storage account, opening Settings
  and deleting an item (Undo included) now capture the auth
  epoch and re-check it after every await, so a stale completion
  — including a 401 handled before any sequence check — can no
  longer run under, toast into, reload or clear a newer session.
- **Audit round 21 hardening**: creating a folder now captures
  the parent folder at submit, so every busy/429 retry attempt
  and the folder-cache seed target the folder the admin submitted
  from — previously each attempt and the seed re-read the current
  folder, so closing the modal and navigating during the retry
  wait silently created (and cached) the folder under wherever
  the listing had moved to; the post-create reload still follows
  the current view. The folder/rename/move modals also carry a
  generation sequence bumped on every open and captured, with the
  item identity, at submit: a completion arriving after the modal
  was closed and reopened for a different item (or a new folder
  name) no longer closes/resets the reopened modal, wipes its
  input, overwrites its button text, or re-enables a submit
  button a newer submit disabled, and rename/move cache
  invalidation uses the captured item/destination. Closing
  without reopening still toasts and reloads, and a stale
  rename/move 401 no longer clears a newer session.
- **Audit round 20 hardening**: the initial `/api/auth/me` probe
  now captures the auth and login epochs before fetching and
  ignores a stale answer — the UI handlers are already live
  while it runs, so previously a sign-in completing underneath
  it was signed back out in the UI by the pre-login 401, and a
  sign-out, expiry or cancelled sign-in (whose issued session is
  revoked) was undone in the UI by a pre-transition 200
  resurrecting authenticated state for a dead session. The
  initial sync and directory/quota loads still run against the
  current state, so a cancelled first sign-in still gets its
  initial load.
- **Audit round 19 hardening**: closing the auth modal (Cancel,
  Escape or backdrop) while a sign-in attempt is still running
  now cancels that attempt instead of being ignored by it —
  previously the attempt completed into the closed dialog,
  signing the admin in anyway on success, unhiding/focusing the
  two-factor field on a `totp_required` answer, or toasting its
  failure after the cancel. The close bumps a login cancel epoch
  the attempt captured up front; a stale completion is discarded
  with no authenticated UI, prompt or error toast, and a session
  the server already issued is revoked by an immediate logout
  before the single-flight flag is released (so it cannot kill a
  newer login), with an honest error toast and reload-and-sign-out
  guidance if that revocation itself fails. The modal deliberately
  stays closable during a slow verification rather than trapping
  the admin in it.
- **Audit round 18 hardening**: a settings save now captures the
  auth epoch and settings sequence and re-checks them on every
  completion path (success, error, the 409 reload confirm, the
  reload-required timer), with Cancel/Logout/wizard launch
  disabled and user-initiated Settings close/logout refused
  while it runs — previously closing Settings and signing out
  (or expiry elsewhere) under a save let it toast, close/reopen
  Settings or reload into the signed-out or a newer session's
  panel, and a stale 401 could clear the newer session; a second
  save attempt now toasts instead of being refused silently.
  Login is single-flight with its submit button disabled for the
  whole attempt, so a double submit cannot run two verifications
  racing over the TOTP code. File download re-checks the auth
  epoch after the ticket request and immediately before
  `link.click()`, so it no longer starts after sign-out under
  it. Small-body routes (`parseTextBody`: login, settings, TOTP,
  OAuth, file ops) read under a 30s total body deadline and
  backup import under 60s idle / 5min total deadlines, so a
  trickling body cannot hold a handler and its rate-limiter slot
  indefinitely (the server has no whole-request read timeout, by
  design for large transfers). Rate-limiter bucket maps are
  capped (8192 per limiter, 4096 for step-up): at the cap,
  expired buckets are reclaimed in a throttled scan and a new
  client is denied rather than evicting a live bucket, so a
  flood of distinct IPs can neither grow memory without bound
  nor flush recorded failures. Escape during IME composition
  cancels the composition instead of closing the modal, and the
  text preview is keyboard-focusable (`tabindex=0`) so it can be
  scrolled from the keyboard.
- **Audit round 17 hardening**: Enter in the TOTP enable/disable
  fields now runs that TOTP action instead of implicitly submitting
  Save settings (the fields live inside the settings form, so the
  typed code was ignored and unrelated settings saved), and a
  settings save and a security action refuse to overlap in either
  direction. While a security action runs, Save settings, Cancel,
  Logout and the wizard launch are disabled, user-initiated Settings
  close (Cancel/Escape/backdrop) and logout are refused, and every
  security handler re-checks its captured auth epoch after each
  await — a completion arriving after sign-out (expiry or
  revocation elsewhere) no longer repopulates the TOTP secret,
  downloads the backup, renders TOTP state, or toasts into the
  signed-out panel. The modal focus trap no longer counts
  iframe/audio/video hosts as single tab stops (their real stops
  live in the frame document / native-controls shadow DOM, so
  wrapping happened at the wrong point and Escape inside a PDF
  iframe never reached the panel): media previews are bracketed by
  focus sentinels, so native Tab walks the media stops and exits to
  Close or a sentinel that wraps the cycle, Escape closes from
  Close/media focus and is forwarded from same-origin frames.
  Limitation: a cross-origin or browser PDF-viewer iframe keeps its
  own Tab/Escape handling — Tab still exits it into the
  Close/sentinel cycle, where Escape works.
- **Audit round 16 hardening**: the panel's security action
  buttons (sign out everywhere, TOTP setup/enable/disable, backup
  export/import) now disable while an action runs. They previously
  stayed enabled, so a double-click — or clicking a second action
  while the first waited on its confirm/step-up prompt — fired
  overlapping requests (two TOTP setups racing over the pending
  secret, an export during an import). One action now runs at a
  time with all six buttons disabled for its whole run, confirm
  and step-up retry included, and they re-enable afterwards even
  on cancel or error. The modal Tab trap also cycles only over
  visible, tabbable elements: it previously missed links, selects
  and textareas (Tab wrapped past the wizard's Google Cloud
  Console link) and included controls inside hidden areas, so
  wrapping could send focus to an invisible element or, from the
  modal container, out of the modal entirely.
- **Audit round 15 hardening**: backup import in the panel now
  sends the chosen file's raw bytes untouched, with step-up proof
  in the `X-Step-Up-Password-B64` / `X-Step-Up-Totp` headers. It
  previously parsed the file and re-stringified the object with
  the step-up fields merged in (after `file.text()` had repaired
  invalid UTF-8 to U+FFFD), which collapsed duplicate keys and
  renamed invalid-UTF-8 keys before the server's raw-key check
  (round 14) could see them — importing through the panel could
  silently drop or rename an entry the check refuses for API
  clients. The RESTORE confirmation and error reporting are
  unchanged, and the server's raw-body + header step-up import
  path is pinned by tests.
- **Audit round 14 hardening**: the service-account filename
  suffix definition is now consistent everywhere. The backup
  validator judged the `.json` suffix on the folded name, so
  `sa.jſon` (long s, folds to `s`) was accepted and installed,
  while the pool, backup export and account-delete staging
  scanners judged it with `strings.ToLower` — which leaves `ſ`
  untouched — so the installed account was invisible to all of
  them. Every scanner (pool load, export/import, delete
  staging, stale secret-temp cleanup) now shares one folded
  candidate definition, so a pre-existing variant-suffix file
  always pools, exports, stages and is replaced like any other
  service account; and backup import validation and backup
  export reject a non-ASCII `.json` suffix variant with a
  rename-to-`.json` instruction instead of installing or
  exporting it under a look-alike suffix (a non-ASCII stem such
  as `ſ.json` stays valid). Backup import also checks the raw
  uploaded bytes before decoding, mirroring the export check:
  duplicate keys — including escaped spellings and keys that
  collapse through U+FFFD repair (invalid UTF-8 bytes, unpaired
  surrogate escapes) — and lone invalid-UTF-8 or
  unpaired-surrogate keys are refused clearly at the top level
  and inside the `config`, `tokens` and `service_accounts`
  objects, instead of the struct/map decode silently dropping
  or renaming an entry while the surviving set still
  validated. Deeper values still travel byte-for-byte.
- **Audit round 13 hardening**: backup export's raw top-level key
  check tracks a duplicate with a separate bool flag instead of
  using the key itself as the sentinel, so a duplicated
  empty-string key is refused like any other duplicate instead
  of slipping past and silently dropping an entry. The check
  also scans the raw key escapes for unpaired surrogate escapes
  (`\ud800`, `\udc00`): pure ASCII in the file, so the
  invalid-UTF-8 check could not see them, yet JSON decoding
  repairs each to U+FFFD — renaming the entry on restore or
  collapsing it with another key — so export now refuses them
  clearly (409, naming the file, the exact key and the fix),
  while a well-formed surrogate pair and an escaped backslash
  before a literal `ud800` export unchanged. Service-account
  filename comparisons now use full Unicode case folding
  (`cases.Fold` from x/text) plus NFC instead of lowercasing, so
  the final sigma vs sigma, micro sign vs mu and long s vs s
  spellings — distinct under `strings.ToLower`, one slot on a
  case-insensitive filesystem — collide everywhere case and
  normalization variants already did: backup validation and
  export reject such a pair with a rename instruction, import
  collision detection recognizes a folding-variant
  non-service-account file, and installing a variant spelling
  replaces the old one.
- **Audit round 12 hardening**: service-account filename
  comparisons fold Unicode normalization (NFC) as well as letter
  case, so the NFC and NFD spellings of a name — distinct files
  on Linux, the same file on a normalization-insensitive
  filesystem such as default APFS — are judged one slot
  everywhere case variants already were: backup validation and
  backup export reject a variant pair with a rename instruction
  instead of producing a backup that restores one account over
  the other, import collision detection recognizes a
  normalization-variant non-service-account file, and installing
  a variant spelling replaces the old one instead of leaving
  both. Backup export also checks the raw config/token file
  bytes with a streaming JSON decoder before decoding them into
  a map, and refuses (409, naming the file and the fix) top-level
  keys that would collapse or be renamed by that decode:
  duplicate keys, keys differing only in invalid UTF-8 bytes
  (repaired to U+FFFD, so both decode to one key and an entry
  was silently dropped while the surviving set still validated),
  and a single invalid-UTF-8 key that would restore under a
  different name. Nested values still travel byte-for-byte, and
  a literal U+FFFD key exports unchanged.
- **Audit round 11 hardening**: backup export refuses credentials
  filenames that are not valid UTF-8 (service-account or skipped
  non-service-account files) with a rename instruction naming the
  exact file, instead of letting JSON encoding rewrite the invalid
  bytes to U+FFFD — which renamed the restored account, collapsed
  two service accounts whose names differed only in invalid bytes
  into one key (silently dropping an account), or warned about a
  skipped file that does not exist. The marshaled backup bytes are
  also round-tripped through the import validator with key/warning
  identity checked, so no encoding loss can hand out a backup that
  restores less than was exported. The instance/credentials lock
  collision check (config named `.xarchive` inside the credentials
  directory) now compares file identity (`os.SameFile` on the lock
  files and their parent directories) instead of path strings, so
  a credentials directory spelled with different letter case or
  Unicode normalization on a case/normalization-insensitive
  filesystem (default APFS, NTFS) is recognized as the same lock
  instead of the server contending with itself and refusing to
  start; on Linux such spellings are different directories and
  behavior is unchanged.
- **Audit round 10 hardening**: a failed account deletion that had
  staged a service-account file aside and restored it (unreadable
  candidate aborting the scan, or the token mutation failing) now
  reloads the pool after the restore, so a pool load that ran
  during the staged window cannot leave the restored account lost
  from the pool until an unrelated reload. A huge
  `MAX_UPLOAD_BYTES` (up to `math.MaxInt64`) is clamped to an
  effectively-unlimited ceiling with headroom for multipart slack,
  and the router body cap, the upload declared-size checks and
  `middleware.MaxBody` all use saturating arithmetic, so the limit
  can never overflow negative — rejecting every declared upload or
  silently dropping the chunked-body cap. Backup export aggregates
  skipped non-service-account credentials files into one counted,
  length-capped warning (env-locked settings likewise), so an
  export with many skipped files or a very long filename no longer
  produces warnings its own import validator rejects. A config
  file named `.xarchive` inside the credentials directory, whose
  instance lock and credentials lock are the same file
  (`<credentials>/.xarchive.lock`), is detected at startup and the
  lock is held once for both guards instead of the server
  contending with itself and refusing to start; the single lock
  still excludes a second server sharing the credentials directory
  and `set-password`.
- **Audit round 9 hardening**: PDF preview works again — framing
  is relaxed (`X-Frame-Options: SAMEORIGIN`, CSP
  `frame-ancestors 'self'` plus the exact panel origins, so a
  split panel/backend deployment still renders) only for a
  successful inline preview response (`GET
  /api/download/{file_id}?inline=1` served 200/206 with an inline
  disposition); attachment downloads, the panel, and inline
  requests that fail ticket-scope/auth or lookup keep
  `DENY`/`frame-ancestors 'none'`, and download ticket scope is
  unchanged. Backup-import warnings render as a list in a
  viewport-capped, internally scrolling, wrapping toast instead
  of one joined string that could overflow the screen, and long
  warnings (more than one, or over 240 characters) persist until
  dismissed instead of vanishing after 15 seconds mid-read; a
  timed toast also pauses its countdown while hovered or focused.
- **Audit round 8 hardening**: the Docker healthcheck always
  presents a loopback `Host` header (the TCP probe still goes to
  the bound address), so a specific `BIND_ADDR` (LAN IP, hostname,
  specific IPv6) no longer fails the host check with 403 and
  reports permanently unhealthy, and it ignores proxy
  configuration (proxy variables unset, `wget -Y off`) so an egress
  `http_proxy` cannot route the local probe through a proxy.
  `set-password` rejects unknown single-dash flags instead of
  hashing them as the password (`-clear-totp` no longer sets that
  literal password while leaving TOTP on), an empty password
  argument is an error instead of a prompt, and `--` terminates
  flag parsing so a password starting with `-` can be given. An
  env-locked storage cap over the panel's 1 PiB input limit is
  compared against the env value before validity classification,
  so resubmitting it untouched is no longer reported as a
  discarded edit. Step-up proof for bodyless actions now travels
  as `X-Step-Up-Password-B64` (base64 of the password's UTF-8
  bytes; the legacy raw `X-Step-Up-Password` header and body
  fields still work, and CORS preflight allows the new header), so
  a non-ASCII admin password works for backup export, account
  deletion and OAuth connect. Backup import warnings returned by
  the server are shown in the panel instead of being dropped
  behind the success toast.
- **Audit round 7 hardening**: env-locked settings (`BACKEND_URL`,
  `AUTH_URL`, `ADMIN_DOMAIN_ONLY`, `ACCOUNT_STORAGE_CAP_BYTES`) are
  disabled and labelled with the locking variable in the Settings
  panel, and the save toast warns when an edit to one was discarded;
  server-side a discarded env-locked edit no longer counts as a
  change — no step-up demanded, absent from `changed_fields` and the
  `settings_updated` audit entry, reported separately as
  `discarded_env_locked_fields`, and even an invalid discarded value
  does not fail the save. The Docker healthcheck now probes the
  address the app actually binds (`BIND_ADDR`: empty defaults to
  `127.0.0.1`, `0.0.0.0` probes `127.0.0.1`, `::` probes `[::1]`,
  bracketed/specific IPv6 and zone IDs handled, hostnames and
  specific IPv4 probed as bound) and trims Unicode whitespace
  (NBSP, U+2003, U+0085, U+2028, and the rest of Go's `TrimSpace`
  set) from `PORT`/`BIND_ADDR` in the shell, matching the app. The
  CLI rejects unknown arguments with a usage error (exit 2) instead
  of silently starting the server; `--help`/`-h` prints usage
  (exit 0), `--version` prints the version, and only `set-password`
  or no arguments do anything else.
- **Audit round 6 hardening**: token mutators normalize account
  keys (trim + lowercase) like pool load does — account deletion,
  OAuth reconnect cleanup and `RemoveAccount` remove every
  case/whitespace variant (deletion still captures and revokes
  every variant grant), and refresh-token rotation CAS is judged
  on the deterministic-preference decryptable variant and
  collapses all variants to the canonical key instead of updating
  one spelling and leaving a stale one to resurrect.
  `MutateTokens` additionally canonicalizes the written store
  centrally (variant dedupe with the same deterministic
  preference, blank keys dropped) while preserving undecryptable
  records under their raw keys. Service-account candidates are
  read through one bounded shared reader (Unix `O_NONBLOCK` open,
  descriptor `fstat` regular-file check, 1 MiB `LimitReader` cap):
  a FIFO, device (e.g. a `/dev/zero` symlink) or huge `.json` in
  `credentials/` is skipped+logged at pool load, fails account
  deletion closed, and errors backup export/import, instead of
  blocking forever or exhausting memory. The Docker healthcheck
  canonicalizes `PORT` like the app (trimmed, empty/whitespace-only
  defaults to 3098, leading zeros/`+` accepted, invalid or
  out-of-range fails the check), so a port the app serves on no
  longer reports permanently unhealthy.
- **Audit round 5 hardening**: an existing regular instance-lock
  file on a read-only filesystem is opened read-only and flocked
  for real on Unix (EROFS/EACCES/EPERM fallback; fatal if the
  read-only open fails or the lock is held; Windows keeps the
  previous behavior) instead of refusing to start. Path envs
  (`CONFIG_PATH`, `BASE_DIR`, `CREDENTIALS_DIR`,
  `UPLOAD_TMP_DIR`) are trimmed, with whitespace-only counting as
  unset. Account deletion fails closed with 500 — staged
  service-account files restored, OAuth grant kept and not
  revoked — when the credentials directory cannot be read
  (non-NotExist) or any `.json` candidate in it is unreadable,
  instead of reporting success while a same-email service account
  might remain pooled. The OAuth success page `postMessage`s the
  opener with target origin `"*"` (the panel filters sender
  origins itself), so split panel/auth hosts actually receive the
  completion signal. Pool load normalizes OAuth token keys
  (trim + lowercase) and dedupes case/whitespace variants of one
  account deterministically (exact canonical key first) instead
  of pooling each spelling separately.
- **Audit round 4 hardening**: the config fingerprint can no longer
  be amplified by huge-exponent numbers (`1e1000000` stays a bounded
  normalized spelling; the stored fingerprint is a fixed-size
  digest). Health stamp + client are captured atomically against
  client swaps and health clears. The instance lock warns and
  continues only when the lock file is absent in a read-only
  directory — an existing non-regular (directory/FIFO/device/
  symlink) or unopenable lock file is fatal. Backup export refuses
  a file over the shared import size limit. Staged
  `.sa-delete-*` service-account copies are cleaned at startup and
  excluded from git/Docker contexts. Symlink resolution is capped
  at 40 levels with an error. Host parsing is strict (bracketed
  IPv6 only with an empty or valid-port suffix; invalid spellings
  never read as loopback/app-domain). The OAuth credential probe
  succeeds only on a 2xx without an error (or the known
  `invalid_grant`); a non-2xx/unknown answer fails.
  `primary_download_account` is trimmed/lowercased at load and on
  backup validate/install. Whitespace-only environment values count
  as unset in validation. Service-account-only accounts are
  removable in storage quota/UI like OAuth accounts.
- **Backup import has no session-resurrection window**: the target
  session version (`max(current, backup)+1`) and, for an identical
  TOTP secret, `max(current, backup)` replay counter are installed
  into the restored config before it is written/reloaded, not
  applied afterwards. Export/import first verify the on-disk config
  fingerprint, refusing a semantic external change (a formatting-only
  rewrite is accepted and no longer bricks writes, including the
  TOTP counter persist).
- **Account health is stamp-bound**: Drive errors are attributed via
  a health stamp (pool epoch + per-account generation) captured at
  client acquisition, never an account re-derived at error time;
  backup import's health clear invalidates every pooled/known stamp.
- **Login gate timing**: the auth snapshot is taken after the body
  is parsed, and `admin_domain_only` is rechecked before signing.
  TOTP counter consumption is bound to the verified secret's hash
  (login, step-up, settings CAS), so a rotated secret's replay
  ledger cannot be poisoned by a code proven against the old one.
- **Instance locks are canonical and cover credentials**: symlinks
  resolved, base name case-folded, plus a credentials-directory
  lock against a second server sharing `credentials/`. A read-only
  directory warns and continues only with a complete config (see
  README). Startup temp cleanup only removes this program's known
  temp shapes. A symlinked config path is resolved once and written
  through to its target.
- **Service-account filenames are case-folded** for reserved names,
  duplicates, collisions and the install keep-set; deleting an
  account also removes a same-email service account under the same
  step-up proof instead of leaving it pooled.
- **One URL canonicalizer** for env/file/settings backend, auth and
  redirect URLs: trims, lowercases scheme/host, strips default
  ports, rejects userinfo/bad ports/whitespace/fragments.
  `BIND_ADDR` accepts IPv6 zone IDs. Bcrypt hashes outside cost
  4-16 are dummy-rejected in compare and warned about at load.
- **OAuth state/verifier expiry is embedded** in the signed cookies
  and enforced server-side (legacy cookies rejected; restart the
  10-minute flow), and the callback's About call carries the
  exchange context. Download rate-limit pricing saturates on
  overflow ranges instead of wrapping to a cheap seek.
- **systemd unit no longer forces `ADMIN_DOMAIN_ONLY=0`**: the env value
  overrode and locked the Settings-panel checkbox, silently forcing
  domain-only mode off. The unit now leaves it unset (panel/config
  decide) with guidance for forcing it on deliberately. Migration
  warning: a stored `admin_domain_only: true` that the old `=0` masked
  takes effect on the next start — see the README.
- **Step-up prompts enforce what the server requires**: the dialog
  shows password and/or TOTP fields according to the server's
  requirement (either proof, password-only for TOTP enrollment, or
  both factors where required) and refuses to submit a missing factor.
  The TOTP-disable form likewise offers both factor fields up front.
- **`.dockerignore` secret coverage**: `oauth_tokens.json`, `*.bak`
  (config/token backups) and `*backup*.json` exports are excluded at
  every directory depth, alongside the existing config/credentials
  exclusions, so they can never be baked into an image.
- **OAuth completion message** is accepted only from the configured
  redirect/auth/panel origins, and duplicate deliveries are ignored.
- **Step-up is bound to the state it authorizes**: TOTP
  enable/disable, OAuth credential changes and account deletion hold
  the config write lock across proof and apply; the connect callback
  re-verifies the admin session and OAuth credentials under the lock
  before saving tokens. Login verifies and signs from one atomic
  auth snapshot, and TOTP counter consumption serializes with other
  config writes.
- **Instance lock + external-change detection**: the server holds an
  advisory lock on the config for its lifetime, so `set-password`
  (or a second server) against a running server fails with "stop the
  server first" instead of interleaving writes; a config file
  changed on disk behind the server's back is refused at the next
  write instead of being silently overwritten.
- **Backup import preflight**: an env `TOKEN_ENCRYPTION_KEY` that
  differs from the backup's key, or a service-account filename
  colliding with an existing non-service-account file, is refused
  before anything is touched; env-locked settings that keep their
  effective values after a restore are warned in the response.
- **Account deletion removes every case-variant key** and revokes
  every captured grant, not just the first match.
- **Download rate limiting prices by span**: open-ended ranges
  (`bytes=0-`) and uncapped inline previews cost full price; bounded
  ranges price proportionally to their span.
- **Temp-secret hygiene**: `.dockerignore`/`.gitignore` cover
  atomic-write temp files (`.<name>.tmp-*`, `.import-check-*`) at
  every depth, and startup removes stale secret temps left by a
  crash. OAuth token refreshes (user and service-account) run on an
  HTTP client with a 30s timeout.

### Fixed
- **Upload destination is re-verified fresh** (uncached) immediately
  before the Drive leg, and exact-fit uploads are accepted: the
  declared-length reservation subtracts multipart overhead and
  chunked rounding is clamped to the staged/free bytes.
- **Folder creation holds its slot under one deadline** for
  recheck + find + create; the panel's busy/429 retry budget
  (~2 minutes) matches the server's wait + hold times.
- **Settings cookie reissue is atomic** with the apply (inside the
  config write lock), so a concurrent credential change/secret
  rotation cannot interleave with signing the replacement cookie.
- **Release script permissions**: `umask 022`, staged tree
  `chmod -R a+rX`, artifacts and `SHA256SUMS` exactly `644`.
- **Step-up retry UX**: a wrong password/code (`403 step_up_failed`)
  re-prompts in place (up to 3 prompts, fresh TOTP code each time)
  instead of failing the whole action; cancelling reports the action
  as canceled rather than surfacing the server's prompt text.
- **Settings compare-and-swap**: the form echoes the version/etag from
  its load (`If-Match` + `settings_version`/`version`/`etag`); a
  concurrent change answers `409 settings_conflict` and the panel
  offers to reload instead of silently overwriting.
- **Folder cache invalidation**: cached upload folder IDs are dropped
  on rename/move/trash, root/settings changes, account removal and
  dead-ID upload failures, and expire after 10 minutes — uploads no
  longer land in renamed-away or trashed folders.
- **Logout/reset is complete**: signing out (or expiry/revocation/
  backup import) aborts the in-flight upload XHR and clears the queue,
  counters, progress UI, toasts, health banner, settings/wizard form
  values and file inputs; a superseded upload loop can no longer
  repaint or clear a newer session's state.
- **Upload `429` backoff**: rate-limited uploads (and folder creation)
  retry with `Retry-After`-aware exponential backoff instead of
  failing the file; signing out during the wait abandons the retry.
- **OAuth popup handling**: the popup is pre-opened inside the click
  (popup blockers), and if the success `postMessage` is missed the
  storage view still refreshes when the popup closes.
- **Release script**: artifacts build into a staging directory and
  swap into `dist/` only on complete success; `SHA256SUMS` lists
  exactly the artifacts built (no glob), stale staging dirs are
  cleaned, and a failed run leaves the previous `dist/` untouched.
- **systemd migration steps fail loudly**: the state-dir migration in
  the unit/README now checks sources and destinations with `test`
  before moving anything and verifies the result before starting.
- **Env overrides keep their load-time meaning**: settings saves
  re-apply the parsed values captured at load, so
  `ADMIN_DOMAIN_ONLY=enabled` and a whitespace-padded
  `ACCOUNT_STORAGE_CAP_BYTES` no longer flip meaning after a save.
  `PORT`/`BIND_ADDR`/`APP_DOMAIN` are canonicalized once through one
  shared validator (spaces, brackets, pasted URLs, case).
- **Settings form snapshot is atomic**: fields, version, TOTP state
  and env-locked keys come from one lock acquisition, so a form and
  the version it echoes always describe the same moment.
- **Sticky reconnect health heals after restore**: backup import
  clears recorded account health (generation-guarded, so pre-import
  probes cannot re-mark it); a successful probe of the restored
  grant reports ok again.
- **Folder creation re-verifies its destination** fresh after
  acquiring the find-or-create slot (a parent trashed/moved while
  queued is rejected), and a busy slot answers
  `503 folder_create_busy` with `Retry-After`, which the panel now
  retries for both manual creation and upload directory creation.
  The step-up dialog never prompts for a session that ended while
  the request was in flight.
- **Upload drain/quota accounting**: rejected-upload draining has a
  shorter budget, releases the upload concurrency slot first, and
  leaves no expired write deadline behind; a completed upload
  releases its quota reservation and adjusts the cached quota
  atomically, so its bytes are never double-counted.
- **Release script**: `dist/` (and the tarballs' top-level
  directory) is `chmod 755` instead of inheriting mktemp's 0700.

### Changed
- **Directory render cap**: large folders render 200 rows at a time
  with a "Show more" row instead of building thousands of DOM rows in
  one pass.

## v1.3.2 — 2026-12-15

### Security
- **OAuth callback bound to the admin session**: the callback now requires
  a valid admin session, state/verifier cookies are HMAC-signed and bound
  to that session, the granted scope must include full Drive access, and
  account emails are lowercased — a third party can no longer inject
  their own Google account into the pool. Reconnect passes `login_hint`.
- **Step-up re-authentication (backend)**: password/credential changes,
  backup export/import, and TOTP enroll/disable require the current
  password or a fresh TOTP code (`403 step_up_required`), rate-limited.
- **Backup import hardening**: legacy backups without a
  `token_encryption_key`, short keys, plaintext secrets, weak bcrypt
  hashes, or records without Drive scope are rejected; trial loads mint
  no keys; import is mutex-serialized with rollback, and the session
  version becomes `max(current, backup)+1` so revoked sessions stay dead.
- **Trashed/root guards**: trashed files/ancestors are rejected for
  download/rename/delete/move (restore still works), the archive root
  cannot be deleted/renamed/moved, and move into an own descendant is
  rejected. Chunked uploads now reserve quota incrementally with disk
  checks and idle deadlines. Pool reloads no longer poison refresh
  tokens with a cancelled request context. Session and OAuth cookies
  are host-only.
- **Exact-origin CORS**: credentialed cross-origin trust is limited to
  `https://<APP_DOMAIN>`, `https://api.<APP_DOMAIN>` (`:8065` included),
  the exact configured `BACKEND_URL`/`AUTH_URL` origins, loopback at the
  exact configured port, and the exact same origin. Sibling subdomains
  and other localhost ports are no longer trusted. The CSP drops its
  subdomain wildcards the same way, and `APP_DOMAIN` values pasted with a
  scheme/port/path are normalised. See the trust model in the README.
- **Proxy headers are trusted only from loopback**: `X-Forwarded-For` /
  `X-Forwarded-Proto` from any other peer are stripped before routing, so
  rate-limit identity and the Secure-cookie/HSTS decisions cannot be
  spoofed by a remote client.
- **Rate limiting everywhere**: general write bucket, strict buckets for
  TOTP proof attempts, backup export/import, OAuth credential
  validation/storage, and settings changes/session revocation; limits sit
  after auth where possible, `429` carries `Retry-After`, and uploads are
  bounded to 3 concurrent transfers by a semaphore.
- **Request body caps** (`MaxBytesReader`) on every write endpoint;
  header/idle timeouts tightened while streaming transfers stay
  timeout-free.
- **Less unauthenticated disclosure**: `/api/health` returns only
  `{"status":"ok"}` without a valid admin session, and `/config.js` no
  longer reveals the admin username. API responses are `no-store`; HSTS
  is sent on HTTPS responses.
- **Step-up re-authentication UI**: sensitive actions that answer
  `403 step_up_required` prompt for the admin password and/or TOTP code
  and retry once with `step_up_password` / `step_up_totp`.
- The systemd unit keeps the install dir read-only
  (`ProtectSystem=strict`, state in `/var/lib/xarchive` as the only
  `ReadWritePaths` entry); Docker base images are pinned to exact patch
  releases and the healthcheck follows `$PORT`.

### Fixed
- **Logout/expiry clears the panel**: health banner and account emails,
  pool summary, quota cards, directory listing, audit entries, secrets in
  the DOM, the upload queue and all modals are reset on sign-out, session
  expiry, revocation and backup import; stale async responses can no
  longer repaint them afterwards.
- **Modal stack**: confirm/step-up dialogs open over Settings/wizard
  correctly — Escape and backdrop clicks act only on the top modal,
  closing the preview backdrop stops media playback, and focus returns to
  the dialog underneath.
- **Settings storage cap** no longer drifts on save: an untouched cap
  field resends the exact original bytes instead of the rounded GiB
  display value.
- Storage cards/pool summary can no longer render `NaN` percentages;
  secrets are cleared from the DOM when their dialog closes; reconnect
  preselects the dead account via `login_hint`.
- `scripts/build.sh` stamps `internal/app.Version` (it previously wrote a
  nonexistent `main.version`); `scripts/build-release.sh` gates on
  `go vet` + `go test` and cleans staging dirs via a trap even on
  failure.
- Static assets carry `Cache-Control` + `ETag` revalidation; `[::1]`
  loopback hosts are recognised everywhere `127.0.0.1` is.

### Added
- **Audit log in Settings**: recent admin actions from
  `GET /api/admin/audit`, newest first, with a refresh button.

## v1.3.1 — 2026-12-15

### Fixed
- **Download tickets can no longer act as admin sessions.** A single-file
  ticket is rejected by every admin endpoint and, however it is presented,
  only downloads its own file; a stale session cookie no longer blocks a
  valid ticket.
- **TOTP hardening**: codes cannot be replayed (the last accepted counter
  is persisted), brute-forcing the code is rate-limited even with the
  correct password, and weak client-supplied secrets are rejected.
- **Backup import** validates the whole backup before touching disk
  (required keys, decryptability with the backup's own keys, trial config
  load), rolls back on any failure, and revokes all pre-restore sessions.
- Changing the admin password or username revokes other sessions.
- Account connect/reconnect/remove clears stale pool caches; ancestry
  checks follow all parents and never cache error verdicts; the lookup
  negative cache works.
- OAuth callback fails instead of saving an unidentified account when the
  email or refresh token is missing.
- A corrupt `session_version` in the config is a startup error instead of
  silently resurrecting revoked sessions.

### Removed
- **Grid view** (LIST/GRID toggle and thumbnails); the file manager is
  list-only again.

## v1.3.0 — 2026-12-15

### Added
- **Account health**: storage status reports per-account `health`
  (`ok` / `reconnect_required` / `error`); a dead Google grant no longer
  removes the account silently — the panel shows a warning banner and a
  Reconnect action, uploads and the primary client skip the account, and
  `/api/health` reports `accounts_needing_reconnect`.
- **Session revocation**: persisted `session_version` carried as the JWT
  `sv` claim; **Settings → Sign out everywhere**
  (`POST /api/auth/revoke-sessions`) invalidates every session at once.
- **TOTP two-factor authentication**: setup/enable/disable in Settings
  (secret stored encrypted), two-step login when enabled.
- **Backup export/import** in Settings (`GET`/`POST /api/admin/backup`):
  config + token store as stored, restorable on a fresh install. The file
  contains decryption keys — treat it as a secret.
- **Grid view with thumbnails** for the file manager (persisted choice);
  Drive `thumbnailLink` is exposed as `thumbnail_url`.
- **Pool total** summary (used/limit/free) above the storage cards.
- `scripts/build-release.sh` cross-compiles release binaries
  (linux/amd64, linux/arm64, darwin/arm64) with `SHA256SUMS`.

### Changed
- Audit log rotates at ~5 MB (`audit.log.1`, one generation kept) instead
  of growing without bound.

### Removed
- **Archive search** (panel search form and `GET /api/search`) removed.
- Internal design notes (`docs/zero-config-oauth-design.md`) removed from
  the repository.

## v1.2.0 — 2026-12-15

### Added
- Archive-wide **search** from the panel, verified against the archive subtree.
- **Preview** for images, video, audio, PDF, and text files, streamed inline.
- **Trash with undo**: delete now moves items to the Google Drive trash
  instead of destroying them; undo from the toast or restore later.
- **Audit log** (`credentials/audit.log`, `GET /api/admin/audit`) recording
  logins, uploads, deletes, and restores.
- **Docker image** (`Dockerfile`) running as an unprivileged user with a
  healthcheck; data lives on the `/data` volume.
- Folder listings over 10,000 items now say so instead of truncating silently.

### Security
- Admin session moved to an **HttpOnly cookie**; the panel JavaScript never
  sees the token (no more `localStorage`). Bearer auth still works for API
  clients. New `POST /api/auth/logout` and `GET /api/auth/me`.
- The systemd unit runs as a **dedicated `xarchive` user** with extra
  sandboxing (`ProtectHome`, `PrivateDevices`, `UMask=0077`, …).
- **Fail-fast startup**: corrupt config, an undecryptable `client_secret`, or
  secrets that cannot be persisted abort startup instead of silently
  falling back to ephemeral keys.
- OAuth state, PKCE verifier, and CSP nonce randomness errors are checked.
- Corrupt token store is reported loudly and never overwritten.

### Reliability
- Parallel uploads **reserve quota** per account, so they spread across the
  pool instead of piling onto one cached quota and failing late.
- Uploads check **local disk space** before staging and fail early with 507.
- **Graceful shutdown** on SIGINT/SIGTERM drains in-flight transfers.
- Orphaned upload temp files are cleaned up at startup.
- `/api/health` reports pool state (`ok`/`degraded`, account count).

### Changed
- The admin panel is served at the root only (`/admin` paths removed).
- Error messages and logs are consistently in English.
- README rewritten; MIT license added.

## v1.1.0

- Previous release (see git history).

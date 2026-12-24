// Single full-admin panel — no separate viewer page or admin-only asset set.
// Portable config: the backend serves /config.js which sets
// window.ARCHIVE_CONFIG (backendUrl / authUrl) before this script runs, so no
// domain is hardcoded here. Upload & download go to backendUrl because that
// path must bypass the tunnel's request body limit.
const ARCHIVE_CONFIG = window.ARCHIVE_CONFIG || {};
const AUTH_URL = ARCHIVE_CONFIG.authUrl || window.location.origin;
// API calls go to the same host that set the (host-only) session cookie at
// login; calling a different host would not carry the cookie. Upload and
// download use BACKEND_URL, which should therefore be the same host as
// AUTH_URL (or both left empty for single-origin, the recommended setup).
const API_URL = AUTH_URL;
const BACKEND_URL = ARCHIVE_CONFIG.backendUrl || window.location.origin;

// All API calls carry the HttpOnly session cookie.
//
// Every request gets a timeout (options.timeoutMs, default 30s;
// 0 disables it; backup export/import pass a long 10-minute
// budget instead of disabling it, so a hung connection cannot
// lock the security buttons until reload). Without
// one, a hung connection locked the UI forever: the directory
// list stayed inert, modals stayed in their "…ing" state, and
// only the health poll (its own 5s controller) ever gave up.
// Callers with legitimately slow work pass a longer budget:
// listings/move picker 45s, storage probe 60s, folder create 90s
// (the server may queue it behind another creation), folder
// delete 30 minutes (a large tree is enumerated and deleted
// item by item). A caller-supplied signal (superseded directory/move
// loads, preview close) is combined with the timeout signal, and
// a timeout is rethrown as a named TimeoutError with a readable
// message — never as AbortError, which callers treat as "stale,
// stay silent". The seq/epoch guards in each caller still drop a
// timeout that lands after the load was superseded, so no false
// error is shown for a navigation the admin already left.
const API_DEFAULT_TIMEOUT_MS = 30000;
function apiTimeoutError(timeoutMs) {
  const err = new Error(timeoutMs
    ? "Request timed out after " + Math.max(1, Math.round(timeoutMs / 1000)) +
      " seconds. Check your connection and try again."
    : "Request timed out. Check your connection and try again.");
  err.name = "TimeoutError";
  return err;
}
async function apiFetch(url, options = {}) {
  const { timeoutMs = API_DEFAULT_TIMEOUT_MS, signal: callerSignal, ...rest } =
    options;
  let signal = callerSignal || null;
  let timeoutSignal = null;
  if (timeoutMs > 0) {
    if (typeof AbortSignal !== "undefined" &&
        typeof AbortSignal.timeout === "function") {
      timeoutSignal = AbortSignal.timeout(timeoutMs);
    } else if (typeof AbortController !== "undefined") {
      // Older browser without AbortSignal.timeout: a manual
      // timer aborts our own controller at the deadline. The
      // timer is deliberately not cleared when headers arrive:
      // it must still fire during the body phase, exactly like
      // AbortSignal.timeout. Firing after the body was fully
      // read aborts a signal nobody listens to — harmless.
      const controller = new AbortController();
      timeoutSignal = controller.signal;
      setTimeout(() => {
        try { controller.abort(apiTimeoutError(timeoutMs)); }
        catch (error) { controller.abort(); }
      }, timeoutMs);
    }
    if (timeoutSignal && callerSignal) {
      if (typeof AbortSignal !== "undefined" &&
          typeof AbortSignal.any === "function") {
        signal = AbortSignal.any([callerSignal, timeoutSignal]);
      } else if (typeof AbortController !== "undefined") {
        // No AbortSignal.any either: forward both aborts into
        // one combined signal by hand. Previously the caller
        // signal won and the timeout was silently dropped, so
        // a hung supersedeable load (directory/move/preview)
        // could spin forever on such a browser.
        const combined = new AbortController();
        const forward = (source) => () => {
          try { combined.abort(source.reason); }
          catch (error) { combined.abort(); }
        };
        if (callerSignal.aborted) forward(callerSignal)();
        else callerSignal.addEventListener("abort", forward(callerSignal),
          { once: true });
        if (timeoutSignal.aborted) forward(timeoutSignal)();
        else timeoutSignal.addEventListener("abort", forward(timeoutSignal),
          { once: true });
        signal = combined.signal;
      } else {
        signal = callerSignal;
      }
    } else if (timeoutSignal) {
      signal = timeoutSignal;
    }
  }
  try {
    return await fetch(url, {
      credentials: "include", ...rest, ...(signal ? { signal } : {})
    });
  } catch (err) {
    // A caller abort (superseded load, modal closed) keeps its
    // AbortError identity even if the timeout fired at the same
    // moment: the caller has already moved on.
    if (timeoutSignal?.aborted && !callerSignal?.aborted) {
      throw apiTimeoutError(timeoutMs);
    }
    // Network failure (round 41 L1): normalize the raw
    // fetch TypeError so mutation callers take the
    // uncertain path, not plain failure. A caller abort
    // keeps its AbortError identity above all.
    if (err instanceof TypeError && !callerSignal?.aborted) {
      throw apiNetworkError();
    }
    throw err;
  }
}
function isTimeoutError(err) {
  return err?.name === "TimeoutError";
}
// Round 41 L1: a non-timeout network failure (fetch
// TypeError: connection reset/refused/DNS, response
// body stream dying) is just as ambiguous for a
// mutation as a timeout -- the request may have
// reached the server and applied before the connection
// dropped -- but it used to fall into the plain-failure
// path claiming the action failed over a stale UI.
// apiFetch/readJsonOrEmpty normalize it to a named
// NetworkError, and every uncertain path keys on
// isUncertainError with connection-lost wording.
function apiNetworkError() {
  const err = new Error(
    "Connection lost. Check your connection and try again.");
  err.name = "NetworkError";
  return err;
}
function isNetworkError(err) {
  return err?.name === "NetworkError";
}
function isUncertainError(err) {
  return isTimeoutError(err) || isNetworkError(err);
}
// uncertainCause/uncertainLead word the two ambiguous
// causes honestly: "Renaming timed out, so the result
// is uncertain" vs "The connection was lost while
// renaming, so the result is uncertain".
function uncertainCause(err, subject, whilePhrase) {
  return isNetworkError(err)
    ? "The connection was lost while " + whilePhrase
    : subject + " timed out";
}
function uncertainLead(err, subject, whilePhrase) {
  return uncertainCause(err, subject, whilePhrase) +
    ", so the result is uncertain";
}
// readJsonOrEmpty parses a JSON body, treating a malformed/empty
// body as {} (the shape every caller already defaults from) but
// rethrowing aborts: a timeout that fires while the body is
// still streaming must surface as a timeout, not as a successful
// empty response that renders an empty listing/settings form.
// Round 41 L2: a TypeError from the body stream (connection
// dying mid-body) is forwarded as a NetworkError for the same
// reason -- it is not a malformed body, and treating it as {}
// rendered empty state / claimed plain failure for a mutation
// that may have applied. Only SyntaxError (genuinely malformed
// or empty JSON) still defaults to {}.
async function readJsonOrEmpty(res) {
  try {
    return await res.json();
  } catch (err) {
    if (err?.name === "TimeoutError") throw apiTimeoutError(0);
    if (err?.name === "AbortError") throw err;
    if (err instanceof TypeError) throw apiNetworkError();
    return {};
  }
}
// downloadPathFor builds the download path from the file id
// (URL-encoded) instead of concatenating the server-supplied
// download_url verbatim: an id containing /, ? or # must not be
// able to reshape the request path/query.
function downloadPathFor(file) {
  return "/api/download/" + encodeURIComponent(String(file?.id ?? ""));
}

// File names come from Google Drive and are attacker-controlled, so they must
// never be interpolated into innerHTML unescaped.
// Icon templates parsed once and cloned per row: innerHTML SVG
// parsing per row was 200 parses per render chunk.
const archiveIconTemplates = {};
function createArchiveIcon(type) {
  const key = type === "folder" ? "folder" : "file";
  if (!archiveIconTemplates[key]) {
    const template = document.createElement("span");
    template.className = "file-icon";
    template.setAttribute("aria-hidden", "true");
    template.innerHTML = key === "folder"
      ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M3 6h7l2 3h9v10H3z"/></svg>'
      : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M6 2h8l4 4v16H6zM14 2v5h4"/></svg>';
    archiveIconTemplates[key] = template;
  }
  return archiveIconTemplates[key].cloneNode(true);
}

function createArchiveCell(className) {
  const cell = document.createElement("div");
  cell.className = "directory-cell " + className;
  cell.setAttribute("role", "cell");
  return cell;
}

// createArchiveState(message, isError, inTable): the state row
// is also used outside the directory table (quota cards, audit
// log, move picker, preview), where role=row/cell would be
// orphaned table semantics. Only directory usages pass inTable,
// and then the content sits in a single cell spanning all six
// columns so the row's cell count matches the header's.
function createArchiveState(message, isError = false, inTable = false) {
  const state = document.createElement("div");
  state.className = "state-row" + (isError ? " error-state" : "");
  const mark = document.createElement("span");
  mark.className = "state-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = isError ? "!" : "—";
  const text = document.createElement("span");
  text.textContent = message;
  if (inTable) {
    state.setAttribute("role", "row");
    const cell = document.createElement("div");
    cell.className = "state-cell";
    cell.setAttribute("role", "cell");
    cell.setAttribute("aria-colspan", "6");
    cell.append(mark, text);
    state.appendChild(cell);
  } else {
    state.append(mark, text);
  }
  return state;
}

// Date formatters hoisted to singletons: constructing an
// Intl.DateTimeFormat per row/audit entry dominated row building.
let archiveDateFormatterInstance = null;
function archiveDateFormatter() {
  if (!archiveDateFormatterInstance) {
    archiveDateFormatterInstance = new Intl.DateTimeFormat("en", {
      year: "numeric", month: "short", day: "2-digit"
    });
  }
  return archiveDateFormatterInstance;
}
let auditTimeFormatterInstance = null;
function auditTimeFormatter() {
  if (!auditTimeFormatterInstance) {
    auditTimeFormatterInstance = new Intl.DateTimeFormat(undefined, {
      year: "numeric", month: "short", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit",
      hour12: false
    });
  }
  return auditTimeFormatterInstance;
}

const archiveDateCache = new Map();
function formatArchiveDate(value) {
  if (!value) return "—";
  const cached = archiveDateCache.get(value);
  if (cached !== undefined) return cached;
  // Drive metadata is not guaranteed parseable: an invalid date
  // must render as "—", not throw RangeError out of the row
  // builder and break the whole listing render.
  const date = new Date(value);
  let formatted = "—";
  if (!Number.isNaN(date.getTime())) {
    try { formatted = archiveDateFormatter().format(date); } catch (error) {}
  }
  // Bounded: a huge folder must not grow this without limit.
  // Evict the oldest quarter (Map iterates in insertion order)
  // instead of clearing all (round 14): clear-all thrashed on
  // folders with >2000 unique timestamps, reformatting every
  // row on each reload; batch eviction keeps 1500 entries hot
  // and amortizes the sweep to once per 500 inserts.
  if (archiveDateCache.size >= 2000) {
    let evict = 500;
    for (const oldest of archiveDateCache.keys()) {
      archiveDateCache.delete(oldest);
      if (--evict <= 0) break;
    }
  }
  archiveDateCache.set(value, formatted);
  return formatted;
}

// Audit timestamps arrive as ISO UTC; show them in the admin's
// local time (the raw value stays available as the title tooltip).
function formatAuditTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  try {
    return auditTimeFormatter().format(date);
  } catch (error) {
    return value;
  }
}

function ensureToastContainer() {
  let container = document.getElementById("toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "toast-container";
    container.setAttribute("aria-live", "polite");
    container.setAttribute("aria-atomic", "false");
    document.body.appendChild(container);
  }
  return container;
}

// toast(message, type, duration, options)
//   options.items:   optional array of strings rendered as a list
//                    under the message (each via textContent, so
//                    server/backup-supplied strings stay inert).
//                    The body scrolls (see .glass-toast-body), so
//                    every item stays readable however many there
//                    are or however long each one is.
//   options.id / options.className: identify a toast so a later
//                    state change can dismiss that exact toast.
//   options.persist: keep the toast until the close button is
//                    clicked instead of auto-dismissing after
//                    `duration` ms (a non-positive duration also
//                    persists). Used for long warning lists that
//                    cannot be read before a timed dismissal.
// A timed toast also pauses its countdown while hovered or focused,
// so scrolling/reading it cannot race the dismissal.
// Toast creation sequence (round 8): a clean quota/health
// response may only dismiss pool-warning toasts that already
// existed when its probe started — a warning created while the
// probe was in flight describes newer state and must survive
// the older clean result landing after it.
let toastSeq = 0;
const toastSeqById = new Map();
// Health-surfaced pool warnings (round 9 H3): one flag per
// episode, synchronized centrally in toast()/dismissToastById
// so EVERY creator (health, OAuth callback, settings/wizard
// save, account removal, restored warnings) marks the episode
// surfaced and every clean dismissal ends it. Declared here,
// before toast(), not with the health poll that reads them.
let healthDegradedToastSurfaced = false;
let healthReloadFailedToastSurfaced = false;
// Toast icons parsed once and cloned (perf pass round 13):
// innerHTML SVG parsing per toast churned the parser on every
// notification, same fix as the directory row icons.
const toastIconTemplates = {};
function toastIcon(type) {
  const key = type === "success" || type === "error" ? type : "info";
  if (!toastIconTemplates[key]) {
    const holder = document.createElement("span");
    holder.innerHTML = {
      success: '<svg class="glass-toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>',
      error: '<svg class="glass-toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m0 3.75h.008v.008H12V16.5zm9-4.5a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>',
      info: '<svg class="glass-toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path stroke-linecap="round" stroke-linejoin="round" d="M11.25 11.25h.008v.008H11.25v-.008zM12 15.75h.008v.008H12v-.008zM12 6.75a.75.75 0 100 1.5.75.75 0 000-1.5z"/><path stroke-linecap="round" stroke-linejoin="round" d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>'
    }[key];
    toastIconTemplates[key] = holder.firstChild;
  }
  return toastIconTemplates[key].cloneNode(true);
}
// Cap stacked non-persistent toasts: a queue of failing uploads
// fired one toast per file and buried the panel. Persistent
// toasts (pool warnings, the deleting indicator) are exempt —
// they carry state the admin must act on — and are not counted.
const MAX_NON_PERSISTENT_TOASTS = 5;
// removeToastEl removes a toast without dropping
// keyboard focus to <body> (round 41 L6): if focus was
// inside the toast (its close button), move it to the
// next toast's close button, else the previous one's,
// else the toast container (tabindex -1, not in tab
// order). Every toast removal path goes through here.
function removeToastEl(el) {
  if (!el) return;
  const hadFocus = el.contains(document.activeElement);
  const container = el.parentElement;
  let target = null;
  if (hadFocus && container) {
    const toasts = Array.from(container.querySelectorAll(".glass-toast"));
    const idx = toasts.indexOf(el);
    const next = toasts[idx + 1] || toasts[idx - 1];
    target = next?.querySelector(".glass-toast-close") || container;
  }
  el.remove();
  if (hadFocus && target) {
    if (target === container && !container.hasAttribute("tabindex")) {
      container.setAttribute("tabindex", "-1");
    }
    target.focus({ preventScroll: true });
  }
}
function capNonPersistentToasts(container) {
  const timed = Array.from(
    container.querySelectorAll(".glass-toast:not([data-persistent])"));
  while (timed.length >= MAX_NON_PERSISTENT_TOASTS) {
    removeToastEl(timed.shift());
  }
}
function toast(message, type = "success", duration = 2800, options = {}) {
  const container = ensureToastContainer();
  const persist = options.persist === true || !(duration > 0);
  if (!persist) capNonPersistentToasts(container);
  const el = document.createElement("div");
  el.className = "glass-toast " + type +
    (options.className ? " " + options.className : "");
  // Per-toast live region (round 13): the container is
  // aria-atomic=false, so a persistent toast is not re-announced
  // whenever another toast arrives or leaves.
  el.setAttribute("role", "status");
  if (options.id) {
    removeToastEl(document.getElementById(options.id));
    el.id = options.id;
    toastSeqById.set(options.id, ++toastSeq);
    if (options.id === "pool-reload-degraded-toast") {
      healthDegradedToastSurfaced = true;
    } else if (options.id === "pool-reload-failed-toast") {
      healthReloadFailedToastSurfaced = true;
    }
  }

  el.appendChild(toastIcon(type));
  const body = document.createElement("div");
  body.className = "glass-toast-body";
  const closeBtn = document.createElement("button");
  closeBtn.className = "glass-toast-close";
  closeBtn.type = "button";
  closeBtn.setAttribute("aria-label", "Close");
  closeBtn.textContent = "\u00d7";
  el.append(body, closeBtn);
  const items = Array.isArray(options.items)
    ? options.items.filter((item) => typeof item === "string" && item.trim() !== "")
    : [];
  if (items.length) {
    const title = document.createElement("div");
    title.className = "glass-toast-title";
    title.textContent = message;
    const list = document.createElement("ul");
    list.className = "glass-toast-list";
    items.forEach((item) => {
      const li = document.createElement("li");
      li.textContent = item;
      list.appendChild(li);
    });
    body.append(title, list);
  } else {
    body.textContent = message;
  }
  if (persist) el.dataset.persistent = "true";
  container.appendChild(el);
  requestAnimationFrame(() => el.classList.add("show"));

  let timer = null;
  let removed = false;
  let hovered = false;
  let focused = false;
  const remove = () => {
    if (removed) return;
    removed = true;
    if (timer !== null) clearTimeout(timer);
    timer = null;
    el.classList.add("hide");
    el.classList.remove("show");
    setTimeout(() => removeToastEl(el), 220);
  };
  const schedule = () => {
    if (persist || removed || hovered || focused) return;
    if (timer !== null) clearTimeout(timer);
    timer = setTimeout(remove, duration);
  };
  const pause = () => {
    if (timer !== null) clearTimeout(timer);
    timer = null;
  };
  el.addEventListener("mouseenter", () => { hovered = true; pause(); });
  el.addEventListener("mouseleave", () => { hovered = false; schedule(); });
  el.addEventListener("focusin", () => { focused = true; pause(); });
  el.addEventListener("focusout", (event) => {
    if (event.relatedTarget && el.contains(event.relatedTarget)) return;
    focused = false;
    schedule();
  });

  closeBtn.addEventListener("click", remove);
  schedule();
}

// dismissToastById(id, createdBeforeOrAtSeq): with a sequence
// cutoff, only dismiss if the toast was created at or before it
// (i.e. it predates the probe whose clean result is landing).
function dismissToastById(id, createdBeforeOrAtSeq = null) {
  if (createdBeforeOrAtSeq !== null &&
      (toastSeqById.get(id) || 0) > createdBeforeOrAtSeq) return;
  removeToastEl(document.getElementById(id));
  toastSeqById.delete(id);
  // A clean dismissal ends the episode (H3): the next degraded/
  // reload-failed state may surface again. Manual close does
  // NOT come through here, so closing a toast is not undone by
  // the next health poll.
  if (id === "pool-reload-degraded-toast") {
    healthDegradedToastSurfaced = false;
  } else if (id === "pool-reload-failed-toast") {
    healthReloadFailedToastSurfaced = false;
  }
}
function poolWarningToastExists(id) {
  return !!document.getElementById(id);
}

// syncDeletingIndicator (round 13): exactly one persistent,
// pointer-events-none indicator for all folder deletes in
// flight — "Deleting folder 'X'…" for one, "Deleting N
// folders…" for several — updated in place (no DOM churn, no
// aria re-announce) and dismissed when none remain. Called on
// delete start/settle and from checkAuthStatus, so logging back
// in while a delete still runs recreates it.
function syncDeletingIndicator() {
  const existing = document.getElementById("deleting-indicator");
  if (!deletingFolders.size) {
    if (existing) dismissToastById("deleting-indicator");
    return;
  }
  const names = Array.from(deletingFolders.values());
  const message = names.length === 1
    ? "Deleting folder '" + names[0] + "' and everything inside it\u2026"
    : "Deleting " + names.length + " folders and everything inside them\u2026";
  if (existing) {
    const body = existing.querySelector(".glass-toast-body");
    if (body && body.textContent !== message) body.textContent = message;
    return;
  }
  toast(message, "info", 0, { id: "deleting-indicator",
    className: "deleting-toast", persist: true });
}

function showSuccessModal(message, isError = false) {
  toast(message, isError ? "error" : "success");
}

let currentFolderId = null;
// Pending navigation target (round 22): currentFolderId only moves
// when a directory load succeeds, so while a load is in flight it
// still names the folder being left. loadDirectory records the
// folder being loaded here (pendingFolderLoad distinguishes a
// pending root, pendingFolderId null, from no load running), and
// navigationFolderId() below is the folder the admin is looking
// at or heading to. popstate compares against it — comparing
// against currentFolderId alone ignored a Back press to the
// folder being left, and the pending load then landed on the
// folder history had already left — and folder creation / upload
// capture it, so acting during a load targets the destination
// folder, not the one being left.
let pendingFolderId = null;
let pendingFolderLoad = false;
// Preserve-intent listeners of the latest directory load /
// chunked render (round 8 M6): they live until restore runs,
// not a fixed 10s that a slow load or hidden-tab rAF outlives.
let activeDirectoryPreserve = null;
let folderHistory = [];
// Displayed directory state (round 23): what the listing area
// actually shows, as opposed to where history/currentFolderId
// point. A failed load leaves currentFolderId on the folder
// being left and shows an error, while folderHistory and the
// browser entry already describe the folder that failed — so
// Back to the folder being left compared equal and was a no-op
// that left the error under the wrong history entry, and a
// post-create reload titled the old folder's listing with the
// failed folder's path. loadDirectory records the displayed
// folder/path on success, restores folderHistory/title from it
// on failure, and flags the error display so popstate reloads
// instead of trusting the folder comparison.
let displayedFolderId = null;
let displayedFolderHistory = [];
let directoryLoadFailed = false;
let renameTargetId = null;
let moveTargetId = null;
let moveTargetName = "";
let moveFolderHistory = [];
let moveFolderId = null;
let isAuthenticated = false; // session lives in an HttpOnly cookie
let mustChangePassword = false;
let currentListing = null; // {files, isRoot, truncated}
let pendingTOTPSecret = null;
let totpEnabledKnown = null; // from settings GET; null = not loaded yet
let confirmResolver = null;
let lastOAuthCompleteAt = 0;
// Connect Drive single-flight: every entry point (main button,
// health-banner Reconnect, quota-card Reconnect, wizard test)
// shares this flag, so a double click cannot open two OAuth
// popups / step-up prompts racing each other.
let connectDriveInFlight = false;
let stepUpResolver = null;
let backupPassphraseResolver = null;
let backupPassphraseSubmitting = false; // checker load in flight
let backupPassphraseSubmitSeq = 0; // invalidates a hung submit
let backupPassphraseMode = "export";
// Modal stack: confirm/step-up dialogs open OVER settings/wizard, so a
// single "active modal" variable loses the one underneath (Escape/backdrop
// then close the wrong dialog and focus/body scroll state break). The top
// of the stack is the only modal that answers Escape, backdrop clicks and
// the Tab trap; closing it returns focus to the modal below.
const modalStack = []; // [{id, returnFocus}]
let activeGlassModalId = null; // top of modalStack, kept in sync below
// Delayed modal focus timers, keyed by modal id. Several openers
// focus a field ~30ms after opening; without cleanup a modal
// closed (or closed and reopened for something else) inside that
// window still had focus stolen into a hidden/replaced dialog.
// Scheduling replaces any pending timer for the modal, closing
// the modal cancels it, and the timer itself re-checks that its
// modal is still the top of the stack before focusing.
const modalFocusTimers = new Map();
function scheduleModalFocus(modalId, elementId, select = false) {
  cancelModalFocus(modalId);
  const timer = setTimeout(() => {
    modalFocusTimers.delete(modalId);
    if (activeGlassModalId !== modalId) return;
    const el = document.getElementById(elementId);
    if (!el || el.closest(".hidden")) return;
    el.focus();
    if (select && typeof el.select === "function") el.select();
  }, 30);
  modalFocusTimers.set(modalId, timer);
}
function cancelModalFocus(modalId) {
  const timer = modalFocusTimers.get(modalId);
  if (timer !== undefined) {
    clearTimeout(timer);
    modalFocusTimers.delete(modalId);
  }
}
// Async sequence guards: every loader captures its counter and drops its
// result if a newer call (or logout/expiry) superseded it, so a slow
// response can never repaint emails/files after sign-out or navigation.
let authEpoch = 0;
// A security action (round 16 guard, below) and a settings save must
// never overlap, and neither may complete into a newer session: the
// flags are claimed synchronously by runSecurityAction /
// handleSaveSettings, and every security handler re-checks its
// captured epoch after each await before touching the DOM, starting
// a download, or toasting (round 17).
let securityActionInFlight = false;
let settingsSaveInFlight = false;
// One login attempt at a time (round 18): a double submit fired two
// bcrypt/TOTP verifications, and the second could consume/fail the
// code the first had just accepted, overwriting its success.
let loginInFlight = false;
// One logout attempt at a time: a double click fired two POSTs
// and the second's result could race the first's UI reset.
let logoutInFlight = false;
// Login cancel epoch (round 19): the auth modal stays closable
// (Cancel, Escape, backdrop) while an attempt runs — a slow
// verification must not trap the admin in the dialog — so closing
// it mid-flight bumps this counter and the attempt, which captured
// it up front, discards its completion: no authenticated UI, no
// TOTP prompt, no error toast, and a session the server already
// issued is revoked by an immediate logout (see handleLogin).
let loginEpoch = 0;
let directorySeq = 0;
// Chunked directory render generation (round 9): a superseding
// load cancels the previous listing's rAF chunk chain even
// while its fetch is still in flight (currentListing still
// names the old listing then, so identity checks alone let the
// old chain append rows, clear aria-busy, and steal focus).
let directoryRenderSeq = 0;
// Last input modality: focus restore after navigation/reload
// is for keyboard users; restoring it after a mouse click
// makes Space/Enter re-activate Back/first-row unexpectedly.
let lastInputWasKeyboard = false;
document.addEventListener("pointerdown", () => {
  lastInputWasKeyboard = false;
}, true);
document.addEventListener("keydown", (event) => {
  if (event.key === "Tab" || event.key === "Enter" ||
      event.key === " " || event.key.startsWith("Arrow")) {
    lastInputWasKeyboard = true;
  }
}, true);
let storageSeq = 0;
// Full quota load coalescing: concurrent callers share one
// in-flight probe; a caller that knows state changed during it
// (refresh=true) queues exactly one rerun instead of probing in
// parallel. Epoch-tagged so a dead session's load never satisfies
// a newer session.
let storageQuotaInFlight = null; // {epoch, promise}
let storageQuotaRefreshQueued = false;
// Refresh intent recorded while the Storage pane was hidden (or a
// load was in flight): opening the tab must not coalesce into a
// pre-change load and show stale cards/banner (round 6).
let storageQuotaDirty = false;
// Dirty-intent generation: a quota probe only clears the dirty
// flag on success, and only for intents recorded before it
// started — a change landing mid-probe (or a failed probe)
// keeps the flag so the next Storage entry retries instead of
// serving pre-change cards inside the TTL (round 7).
let storageQuotaDirtySeq = 0;
function markStorageQuotaDirty() {
  storageQuotaDirty = true;
  storageQuotaDirtySeq++;
}
// Last successful quota probe, for the Storage-tab TTL: toggling
// Files<->Storage inside the TTL reuses the cards instead of
// re-probing every account.
let storageQuotaLoadedAt = 0;
let storageQuotaLoadedEpoch = -1;
const STORAGE_QUOTA_TTL_MS = 60000;
// Last reconnect banner rendered, so the cheap health poll can
// update the count without clobbering the detailed (email) banner
// a quota load produced for the same count.
let accountHealthBannerCount = null;
let accountHealthBannerDetailed = false;
// Banner writer ordering (round 6): health polls and quota loads
// both render the banner, and a slow older response must not
// overwrite a newer one. Each fetch takes a generation at start;
// renders older than the last accepted generation are dropped
// (a detailed render may still upgrade a same-count generic one).
let accountHealthBannerGen = 0;
let accountHealthBannerNextGen = 0;
let accountHealthBannerDetailedKey = null;
// When the detailed (email) banner was last verified by a quota
// probe. The health poll only carries a count, so a same-count
// detailed banner can silently name the wrong account after an
// identity swap (A heals, B dies): trust it only briefly, then
// downgrade to the generic count banner and revalidate (round 7).
let accountHealthBannerDetailedAt = 0;
const ACCOUNT_HEALTH_DETAILED_TRUST_MS = 90000;
let accountHealthBannerTrustTimer = null;
// Health-observation sequence (round 9 H1): every accepted
// health count observation — even a same-count no-op — and
// every trust-timer expiry advances this. A quota probe that
// started before the latest observation may carry a snapshot
// from before an identity swap the count cannot reveal, so it
// must not refresh detailed-banner trust, dismiss/reconcile
// toasts, or be the last word: it renders conservatively
// (trust from probe start) and reruns while Storage is visible.
let accountHealthSnapshotSeq = 0;
// In-flight directory/move fetches, aborted when superseded so a
// stale listing is neither downloaded nor parsed (round 6).
let directoryAbortController = null;
let moveAbortController = null;
// Move picker rows (delegation + chunked render, round 6).
let moveFolderRows = [];
let moveFolderRendered = 0;
// Move picker load state (round 7): Move-here is disabled while
// a picker load is pending or after it failed, so a click can
// never move into the previously displayed folder while the
// title/history already describe the target. moveRetryTarget
// remembers the failed destination for the Retry row.
let movePickerPending = false;
let movePickerFailed = false;
// Move submit in flight (round 8): picker navigation locks
// until the PATCH settles, so a second Move-here cannot race
// the first. Owner is the modal generation that submitted, so
// a stale completion only clears its own lock.
let moveSubmitting = false;
let moveSubmittingOwner = null;
let moveRetryTarget = null; // {folderId, history}
let moveShowMoreRow = null;
let movePickerTruncated = false;
let moveTruncatedRow = null;
let moveSeq = 0;
let previewSeq = 0;
let settingsSeq = 0;
let wizardSeq = 0;
let auditSeq = 0;
// In-flight guards (round 11): a permanent delete (folder trees can
// take minutes) or audit-log clear must not be started twice, and
// the row being deleted must not accept rename/move/open meanwhile.
const deletingFileIds = new Set();
// Folder deletes in flight, id -> name (round 13): one aggregate
// indicator instead of a persistent toast per folder, and the
// names let it be recreated after logout/login clears toasts
// while the delete (and its guard) keeps running.
const deletingFolders = new Map();
let clearAuditInFlight = false;
// Modal generation guards (round 21): the folder/rename/move
// modals stay closable while their request runs and can be
// reopened — for a different item, or a new folder name — before
// it completes. Each show* bumps its modal's sequence and the
// submit captures it; a completion may close/reset the modal or
// re-enable its button only while the sequence is unchanged, so a
// stale completion cannot close the reopened modal, wipe its
// input, or re-enable a button a newer submit disabled. Closing
// without reopening does not bump, so that completion still
// toasts and reloads the listing behind the closed modal.
let folderModalSeq = 0;
let renameModalSeq = 0;
let moveModalSeq = 0;

// authEpochCurrent reports whether the session that captured `epoch`
// is still the live one. resetAuthedUi (logout, expiry, revoke,
// import) and login both bump authEpoch, so a completion that finds
// this false belongs to a dead session and must drop its result.
function authEpochCurrent(epoch) {
  return epoch === authEpoch && isAuthenticated;
}

// navigationFolderId is the folder the admin is in or navigating
// to: the pending load's target while one runs, else the loaded
// folder. Reloads after an operation use it too, so they refresh
// (or restart) the pending navigation instead of superseding it
// with a reload of the folder being left.
function navigationFolderId() {
  return pendingFolderLoad ? pendingFolderId : currentFolderId;
}

// renderDirectoryTitle titles the listing from a folder path:
// the live folderHistory on a successful load, the displayed
// path when a failed load reconciles title with what is shown
// (round 23).
let archiveTitlePath = [];
function renderDirectoryTitle(pathHistory = folderHistory) {
  archiveTitlePath = pathHistory.map((entry) => ({ ...entry }));
  const nav = document.getElementById("archive-title");
  if (!nav) return;
  const crumbs = [{ name: "Root" }, ...archiveTitlePath];
  const nodes = [];
  crumbs.forEach((crumb, i) => {
    if (i) {
      const sep = document.createElement("span");
      sep.textContent = "/";
      sep.setAttribute("aria-hidden", "true");
      nodes.push(sep);
    }
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = crumb.name;
    button.title = crumb.name;
    button.dataset.crumbIndex = String(i - 1);
    if (i === crumbs.length - 1) {
      button.setAttribute("aria-current", "page");
      button.tabIndex = -1; // current folder: click is a no-op
    }
    nodes.push(button);
  });
  // Keep keyboard focus in the breadcrumb across the re-render
  // (round 11): replaceChildren would otherwise drop it to <body>
  // after Enter on a crumb. Restore the same crumb, or the new
  // current crumb when the path shrank past it.
  const focusedCrumb = nav.contains(document.activeElement)
    ? document.activeElement.closest?.("button[data-crumb-index]")
    : null;
  nav.replaceChildren(...nodes);
  syncBreadcrumbBusy();
  if (focusedCrumb) {
    const wanted = Number(focusedCrumb.dataset.crumbIndex);
    const target = nav.querySelector(
      'button[data-crumb-index="' + wanted + '"]') ||
      nav.querySelector('button[aria-current="page"]');
    target?.focus({ preventScroll: true });
  }
}

// While a directory load/render is pending, breadcrumb clicks are
// guarded off in handleBreadcrumbClick; show that state instead of
// a silent dead click (round 10).
function breadcrumbBusy() {
  return pendingFolderLoad ||
    document.getElementById("directory-list")?.getAttribute("aria-busy") === "true";
}

function syncBreadcrumbBusy() {
  const nav = document.getElementById("archive-title");
  if (!nav) return;
  const busy = breadcrumbBusy();
  nav.classList.toggle("crumbs-busy", busy);
  nav.querySelectorAll("button").forEach((button) => {
    if (busy) button.setAttribute("aria-disabled", "true");
    else button.removeAttribute("aria-disabled");
  });
}

// Breadcrumb navigation, like the XArchive viewer: clicking Root or
// an ancestor folder jumps straight there. folderHistory entries
// carry the parent id plus the entered folder's name, so crumb i's
// folder id is the next entry's parent id (or the displayed folder
// for the last crumb).
function handleBreadcrumbClick(event) {
  const button = event.target.closest?.("button[data-crumb-index]");
  if (!button || !isAuthenticated || mustChangePassword) return;
  if (breadcrumbBusy()) return; // same definition as the busy visual
  const index = Number(button.dataset.crumbIndex);
  if (index >= archiveTitlePath.length) return;
  if (index === archiveTitlePath.length - 1) return; // current folder
  const targetId = index < 0 ? null
    : (archiveTitlePath[index + 1]?.id ?? displayedFolderId ?? null);
  folderHistory = archiveTitlePath.slice(0, index + 1);
  history.pushState({
    folderHistory: folderHistory.map((entry) => ({ ...entry })),
    currentFolderId: targetId
  }, "");
  loadDirectory(targetId);
}

function syncModalState() {
  activeGlassModalId = modalStack.length ? modalStack[modalStack.length - 1].id : null;
  document.body.classList.toggle("modal-open", modalStack.length > 0);
}

function openGlassModal(id) {
  const el = document.getElementById(id);
  if (!el) return;
  const existing = modalStack.findIndex((entry) => entry.id === id);
  if (existing !== -1) modalStack.splice(existing, 1);
  modalStack.push({
    id,
    returnFocus: document.activeElement instanceof HTMLElement ? document.activeElement : null
  });
  el.classList.remove("hidden");
  el.style.zIndex = String(1000 + modalStack.length * 10);
  syncModalState();
  el.querySelector(".modal-content")?.focus();
}

function closeGlassModal(id) {
  cancelModalFocus(id);
  const el = document.getElementById(id);
  if (!el) return;
  const idx = modalStack.findIndex((entry) => entry.id === id);
  const entry = idx !== -1 ? modalStack.splice(idx, 1)[0] : null;
  el.classList.add("hidden");
  el.style.zIndex = "";
  syncModalState();
  if (entry) {
    const top = modalStack[modalStack.length - 1];
    const topEl = top ? document.getElementById(top.id) : null;
    const returnFocus = entry.returnFocus;
    const returnFocusUsable = returnFocus && document.contains(returnFocus) &&
      !returnFocus.disabled && !returnFocus.closest(".hidden");
    if (topEl && returnFocusUsable && topEl.contains(returnFocus)) {
      // Return to the invoking control inside the modal below
      // (e.g. Export/Import backup in Settings), not its container.
      returnFocus.focus();
    } else if (topEl) {
      const container = topEl.querySelector(".modal-content");
      container?.focus();
      // The invoker may only be disabled for the action that owned
      // this dialog (backup passphrase under runSecurityAction):
      // focus() on it now would be a no-op and focus would fall to
      // <body>. Keep the modal container focused meanwhile, then
      // move to the invoker once it is re-enabled — but only while
      // that modal is still on top and focus has not moved on to
      // another control/dialog (e.g. the step-up prompt).
      if (returnFocus && topEl.contains(returnFocus) && returnFocus.disabled) {
        const topId = top.id;
        let attempts = 0;
        const retryFocus = () => {
          if (activeGlassModalId !== topId) return;
          if (!document.contains(returnFocus) || returnFocus.closest(".hidden")) return;
          if (document.activeElement !== container &&
              document.activeElement !== document.body) return;
          if (!returnFocus.disabled) { returnFocus.focus(); return; }
          if (++attempts < 40) setTimeout(retryFocus, 50);
        };
        setTimeout(retryFocus, 50);
      }
    } else if (returnFocusUsable) {
      returnFocus.focus();
    }
  }
}

// closeModalById runs each modal's own cleanup (secret clearing, media
// stop, promise resolution) instead of just hiding the element.
// `force` is session teardown (resetAuthedUi) or the settings
// save's own completion: it must close Settings even while a
// security action / save is in flight — the epoch guard then drops
// a stale completion. User-initiated closes (Cancel, Escape,
// backdrop) are refused during either instead, so the admin cannot
// close Settings and sign out underneath one (round 18).
function closeModalById(id, force = false) {
  if (id === "confirm-modal") resolveConfirm(false);
  else if (id === "folder-modal") closeFolderModal();
  else if (id === "settings-modal") closeSettingsModal(force);
  else if (id === "oauth-wizard-modal") closeWizardModal();
  else if (id === "rename-modal") closeRenameModal();
  else if (id === "move-modal") closeMoveModal();
  else if (id === "preview-modal") closePreview();
  else if (id === "stepup-modal") resolveStepUp(null);
  else if (id === "backup-passphrase-modal") resolveBackupPassphrase(null);
  else closeGlassModal(id);
}

function closeTopModal() {
  const top = modalStack[modalStack.length - 1];
  if (top) closeModalById(top.id);
}

function closeAllModals() {
  // Only resetAuthedUi calls this: teardown always forces the close.
  while (modalStack.length) closeModalById(modalStack[modalStack.length - 1].id, true);
}

function clearFieldValue(id) {
  const el = document.getElementById(id);
  if (el) el.value = "";
}

// Secrets must not linger in the DOM after their dialog closes or the
// session ends: anyone with the unlocked browser (or a future XSS) could
// read them back out of the inputs / TOTP setup text.
function clearTOTPSecretDom() {
  pendingTOTPSecret = null;
  const secret = document.getElementById("totp-secret-value");
  if (secret) secret.textContent = "";
  const uri = document.getElementById("totp-uri-value");
  if (uri) uri.textContent = "";
  clearFieldValue("totp-enable-code");
  document.getElementById("totp-setup-area")?.classList.add("hidden");
}

function clearSecretFields() {
  ["password", "login-totp", "setting-admin-password", "setting-client-secret",
   "wizard-client-secret", "totp-disable-password", "totp-disable-code",
   "stepup-password", "stepup-totp",
   "backup-passphrase", "backup-passphrase-confirm"]
    .forEach(clearFieldValue);
  const plaintextConfirm = document.getElementById("backup-plaintext-confirm");
  if (plaintextConfirm) plaintextConfirm.checked = false;
  clearTOTPSecretDom();
}

function clearAuditDom() {
  auditSeq++;
  document.getElementById("audit-list")?.replaceChildren();
}

// resetAuthedUi returns the panel to a signed-out state with no trace of
// the admin session in the DOM: health banner (account emails), pool
// summary, quota cards, directory listing, folder history, audit entries,
// secrets, upload queue and every open modal are cleared, and in-flight
// loaders are invalidated via the sequence counters. Used on logout,
// session expiry, session revocation and backup import.
function clearToasts() {
  document.getElementById("toast-container")?.replaceChildren();
}

function resetAuthedUi() {
  authEpoch++;
  // Invalidate any running upload loop and abort its transfer: the loop
  // observes the epoch/loop change and exits without touching UI state
  // that a fresh session may already own.
  uploadLoopSeq++;
  archiveUploading = false;
  if (activeUploadXhr) {
    const xhr = activeUploadXhr;
    activeUploadXhr = null;
    try { xhr.abort(); } catch (error) {}
  }
  archiveUploadDone = 0;
  archiveUploadFailed = 0;
  archiveEmptyDirsCreated = 0;
    archiveUploadUncertain = 0;
  clearToasts();
  try { sessionStorage.removeItem(POOL_WARNINGS_STORAGE_KEY); } catch (error) {}
  directorySeq++;
  storageSeq++;
  storageQuotaInFlight = null;
  storageQuotaRefreshQueued = false;
  storageQuotaDirty = false;
  storageQuotaLoadedAt = 0;
  storageQuotaLoadedEpoch = -1;
  accountHealthBannerCount = null;
  accountHealthBannerDetailed = false;
  accountHealthBannerDetailedKey = null;
  accountHealthBannerDetailedAt = 0;
  if (accountHealthBannerTrustTimer !== null) {
    clearTimeout(accountHealthBannerTrustTimer);
    accountHealthBannerTrustTimer = null;
  }
  toastSeqById.clear();
  healthDegradedToastSurfaced = false;
  healthReloadFailedToastSurfaced = false;
  // Invalidate banner generations so a dead session's in-flight
  // health/quota response can never render into the next one.
  accountHealthBannerGen = ++accountHealthBannerNextGen;
  directoryAbortController?.abort();
  directoryAbortController = null;
  activeDirectoryPreserve?.cleanup?.();
  activeDirectoryPreserve = null;
  moveAbortController?.abort();
  moveAbortController = null;
  moveFolderRows = [];
  moveFolderRendered = 0;
  movePickerPending = false;
  movePickerFailed = false;
  // moveSubmitting/moveSubmittingOwner intentionally survive
  // reset (round 9): the PATCH is still in flight, and
  // releasing the lock let a reopened picker in the next
  // session race a second move against it. The submit's
  // finally (owner-checked) releases it.
  moveRetryTarget = null;
  moveSeq++;
  previewSeq++;
  settingsSeq++;
  wizardSeq++;
  isAuthenticated = false;
  mustChangePassword = false;
  setAuthedHint(false);
  closeAllModals();
  clearSecretFields();
  clearAuditDom();
  // Identity/session traces the modal closers do not own: modal
  // titles that embed a file name (rename/move/preview/confirm),
  // the move picker's path and folder list, the preview body,
  // and the step-up prompt's requirement text. None of these may
  // describe the dead session to whoever opens the panel next.
  document.getElementById("totp-login-group")?.classList.add("hidden");
  const resetText = (id, text) => {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  };
  resetText("rename-modal-title", "Rename item.");
  resetText("move-modal-title", "Move item.");
  resetText("move-folder-title", "Move to: Root");
  document.getElementById("move-folder-list")?.replaceChildren();
  resetText("preview-title", "Preview");
  document.getElementById("preview-body")?.replaceChildren();
  resetText("confirm-modal-title", "Delete item?");
  resetText("confirm-modal-message", "This action cannot be undone.");
  const confirmOkBtn = document.getElementById("confirm-ok-btn");
  if (confirmOkBtn) {
    confirmOkBtn.textContent = "Delete";
    confirmOkBtn.className = "btn btn-danger";
  }
  resetText("stepup-modal-sub",
    "This action needs a fresh proof of identity. Enter your admin password, a two-factor code, or both.");
  const stepUpError = document.getElementById("stepup-error");
  if (stepUpError) { stepUpError.textContent = ""; stepUpError.classList.add("hidden"); }
  document.getElementById("stepup-password-group")?.classList.remove("hidden");
  document.getElementById("stepup-totp-group")?.classList.remove("hidden");
  // TOTP status back to the signed-out default (the HTML
  // default): the dead session's ON/OFF state, setup area and
  // disable area must not carry over. clearSecretFields already
  // wiped the secret/code fields via clearTOTPSecretDom.
  renderTOTPSettings(false);
  // Wizard generation state: validated snapshot, dirty-field
  // tracking, step/panes, prepare checkbox, validation results
  // and the redirect suggestion (closeWizardModal, via
  // closeAllModals, only cleared the secret and operation
  // token).
  closeAuthModal();
  wizardValidatedPayload = null;
  wizardDirtyInputIds.clear();
  wizardStep = 1;
  renderWizardStep();
  const prepareCheck = document.getElementById("wizard-prepare-check");
  if (prepareCheck) prepareCheck.checked = false;
  document.getElementById("wizard-validation-results")?.replaceChildren();
  resetText("wizard-redirect-suggestion", "");
  const wizardSaveBtn = document.getElementById("wizard-save-btn");
  if (wizardSaveBtn) wizardSaveBtn.disabled = true;
  setWizardCredentialInputsDisabled(false);
  setWizardNavDisabled(false);
  const banner = document.getElementById("account-health-banner");
  if (banner) {
    banner.replaceChildren();
    banner.classList.add("hidden");
  }
  const summary = document.getElementById("pool-summary");
  if (summary) {
    summary.replaceChildren();
    summary.classList.add("hidden");
  }
  document.getElementById("app-quota-container")?.replaceChildren();
  currentListing = null;
  currentFolderId = null;
  // The in-flight load was invalidated above (directorySeq++), so
  // its finally will not clear the pending target; clear it here
  // or the signed-out (or next) session would navigate/create/
  // upload against the dead session's destination.
  pendingFolderId = null;
  pendingFolderLoad = false;
  folderHistory = [];
  // The displayed listing is replaced with the sign-in state
  // below, so no displayed folder or load error survives either
  // (round 23).
  displayedFolderId = null;
  displayedFolderHistory = [];
  directoryLoadFailed = false;
  try { history.replaceState({ folderHistory: [], currentFolderId: null }, ""); } catch (error) {}
  const directoryList = document.getElementById("directory-list");
  if (directoryList) {
    directoryList.replaceChildren(createArchiveState("Sign in to open the admin panel", false, true));
    directoryList.inert = false;
    directoryList.setAttribute("aria-busy", "false");
  }
  syncDirectoryTableAria();
  syncBreadcrumbBusy();
  const itemCount = document.getElementById("item-count");
  if (itemCount) itemCount.textContent = "Auth required";
  renderDirectoryTitle([]);
  archiveFolderCache.clear();
  archiveUploadQueue.length = 0;
  uploadCancelAllLoopId = 0;
  syncUploadCancelButtons(false);
  resetFileLabel();
  const fileInput = document.getElementById("file-input");
  if (fileInput) fileInput.value = "";
  const folderInput = document.getElementById("folder-input");
  if (folderInput) folderInput.value = "";
  const backupInput = document.getElementById("backup-import-file");
  if (backupInput) backupInput.value = "";
  document.getElementById("upload-progress-container")?.classList.add("hidden");
  const queueStatus = document.getElementById("upload-queue-status");
  if (queueStatus) queueStatus.textContent = "";
  // Upload progress details name the file and target account;
  // reset them with the queue so a signed-out panel shows no
  // trace of the dead session's transfer.
  resetText("upload-filename", "Waiting");
  resetText("upload-percentage", "0%");
  resetText("upload-speed", "0 MB/s");
  resetText("upload-target-drive", "Determining target drive");
  const progressFill = document.getElementById("upload-progress-fill");
  if (progressFill) {
    progressFill.style.width = "0%";
    progressFill.style.backgroundColor = "";
  }
  const progressPercent = document.getElementById("upload-percentage");
  if (progressPercent) progressPercent.style.color = "";
  const progressBar = document.getElementById("upload-progress-bar");
  progressBar?.setAttribute("aria-valuenow", "0");
  progressBar?.removeAttribute("aria-valuetext");
  // Settings form values (emails, client ID, URLs) and the CAS token they
  // were loaded with must not survive into the next session.
  ["setting-root-folder", "setting-primary-account", "setting-cap-gib",
   "setting-client-id", "setting-redirect-uri",
   "setting-backend-url", "setting-auth-url", "wizard-client-id",
   "wizard-redirect-uri", "totp-disable-password", "totp-disable-code"]
    .forEach(clearFieldValue);
  // Non-value settings state: the domain-only checkbox and the
  // client-secret placeholder ("Leave blank to keep current"
  // reveals a secret is configured) return to HTML defaults.
  const domainOnly = document.getElementById("setting-admin-domain-only");
  if (domainOnly) domainOnly.checked = false;
  const clientSecret = document.getElementById("setting-client-secret");
  if (clientSecret) clientSecret.placeholder = "Leave blank to keep current";
  settingsVersionToken = null;
  clearSettingsWarnings();
  settingsCapOriginalBytes = null;
  settingsCapDisplayed = "";
  applyEnvLockedSettings([]);
  totpEnabledKnown = null;
  renameTargetId = null;
  moveTargetId = null;
  moveTargetName = "";
  moveFolderId = null;
  moveFolderHistory = [];
  checkAuthStatus();
}

// ---- Step-up re-authentication ----
// Sensitive endpoints may answer 403 {"code":"step_up_required"} when the
// session is too old for the operation. The panel then prompts for the
// admin password and/or a TOTP code and retries ONCE, sending
// step_up_password / step_up_totp in the JSON body (or, for bodyless
// and raw-body requests such as backup import, as headers:
// X-Step-Up-Totp for the code and
// X-Step-Up-Password-B64 — base64 of the password's UTF-8 bytes —
// for the password, since a raw header value cannot carry a
// non-ASCII password: fetch header values are Latin-1 ByteStrings,
// so a CJK/emoji password would throw and a Latin-1 one would
// arrive as the wrong bytes).
function isStepUpRequired(status, data) {
  if (status !== 403 || !data) return false;
  return data.code === "step_up_required" || data.error === "step_up_required" ||
    /step_up_required/.test(String(data.detail || ""));
}

// parseStepUpRequirement normalises what the server demands. Shapes
// accepted (backend may add any of these): an array field
// step_up_requires / step_up_required_factors / requires listing
// "password" and/or "totp", booleans step_up_password_required /
// step_up_totp_required (or password_required / totp_required), a nested
// step_up object, or — for the current backend — the detail sentence
// ("...password or a two-factor code" = either, "...password and a
// two-factor code" = both, password alone = password only, which is how
// TOTP enrollment demands the password). Default: either proof.
function parseStepUpRequirement(data) {
  const req = { password: false, totp: false };
  if (!data || typeof data !== "object") return req;
  const list = data.step_up_requires || data.step_up_required_factors ||
    data.requires || data.step_up?.requires;
  if (Array.isArray(list)) {
    list.forEach((item) => {
      const v = String(item).toLowerCase();
      if (v.includes("password")) req.password = true;
      if (v.includes("totp") || v.includes("two")) req.totp = true;
    });
    if (req.password || req.totp) return req;
  }
  const nested = (data.step_up && typeof data.step_up === "object") ? data.step_up : {};
  req.password = !!(data.step_up_password_required ?? data.password_required ?? nested.password);
  req.totp = !!(data.step_up_totp_required ?? data.totp_required ?? nested.totp);
  if (req.password || req.totp) return req;
  const detail = String(data.detail || "");
  const mentionsPassword = /password/i.test(detail);
  const mentionsCode = /(two-factor|totp|authenticator) code/i.test(detail);
  if (mentionsPassword && mentionsCode) {
    if (/password and/i.test(detail)) return { password: true, totp: true };
    return req; // "password or a ... code": either proof
  }
  if (mentionsPassword) return { password: true, totp: false };
  if (mentionsCode) return { password: false, totp: true };
  return req;
}

let stepUpRequirement = { password: false, totp: false };

function promptStepUp({ requirement = { password: false, totp: false }, message = "" } = {}) {
  return new Promise((resolve) => {
    if (stepUpResolver) stepUpResolver(null);
    stepUpResolver = resolve;
    stepUpRequirement = requirement;
    clearFieldValue("stepup-password");
    clearFieldValue("stepup-totp");
    const both = requirement.password && requirement.totp;
    const passwordOnly = requirement.password && !requirement.totp;
    const totpOnly = requirement.totp && !requirement.password;
    document.getElementById("stepup-password-group")?.classList.toggle("hidden", totpOnly);
    document.getElementById("stepup-totp-group")?.classList.toggle("hidden", passwordOnly);
    const sub = document.getElementById("stepup-modal-sub");
    if (sub) {
      sub.textContent = both
        ? "This action needs both proofs: enter your admin password AND a two-factor code."
        : passwordOnly
          ? "This action needs your current admin password."
          : totpOnly
            ? "This action needs a two-factor code from your authenticator app."
            : "This action needs a fresh proof of identity. Enter your admin password, a two-factor code, or both.";
    }
    const errorEl = document.getElementById("stepup-error");
    if (errorEl) {
      errorEl.textContent = message;
      errorEl.classList.toggle("hidden", !message);
    }
    openGlassModal("stepup-modal");
    scheduleModalFocus("stepup-modal", totpOnly ? "stepup-totp" : "stepup-password");
  });
}

function resolveStepUp(result) {
  closeGlassModal("stepup-modal");
  clearFieldValue("stepup-password");
  clearFieldValue("stepup-totp");
  const errorEl = document.getElementById("stepup-error");
  if (errorEl) { errorEl.textContent = ""; errorEl.classList.add("hidden"); }
  if (stepUpResolver) {
    const resolve = stepUpResolver;
    stepUpResolver = null;
    resolve(result);
  }
}

function submitStepUp(event) {
  event.preventDefault();
  const password = document.getElementById("stepup-password")?.value || "";
  const totp = document.getElementById("stepup-totp")?.value.trim() || "";
  const req = stepUpRequirement;
  // Validate against what the server requires and keep the dialog open
  // on a missing factor instead of burning a server-side attempt.
  let problem = "";
  if (req.password && req.totp && (!password || !totp)) {
    problem = "Both the admin password and a two-factor code are required.";
  } else if (req.password && !password) {
    problem = "Enter your admin password.";
  } else if (req.totp && !totp) {
    problem = "Enter a two-factor code.";
  } else if (!password && !totp) {
    problem = "Enter your admin password or a two-factor code.";
  }
  if (problem) {
    const errorEl = document.getElementById("stepup-error");
    if (errorEl) { errorEl.textContent = problem; errorEl.classList.remove("hidden"); }
    document.getElementById(!password && (req.password || !req.totp) ? "stepup-password" : "stepup-totp")?.focus();
    return;
  }
  const stepUp = {};
  if (password) stepUp.step_up_password = password;
  if (totp) stepUp.step_up_totp = totp;
  resolveStepUp(stepUp);
}

function isStepUpFailure(status, data) {
  return status === 403 && !!data &&
    (data.code === "step_up_failed" || data.error === "step_up_failed");
}

// encodeStepUpPasswordB64 base64-encodes a password's UTF-8 bytes
// for the X-Step-Up-Password-B64 header (see above). btoa alone
// only accepts Latin-1, hence the TextEncoder round-trip.
function encodeStepUpPasswordB64(password) {
  const bytes = new TextEncoder().encode(password);
  let binary = "";
  bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
  return btoa(binary);
}

// fetchWithStepUp(url, options, jsonBody, hint): when jsonBody is an
// object it is sent as the JSON body (step-up fields merged in on
// retry); when null the request is sent as-is and step-up proof travels
// in headers. A wrong proof (403 step_up_failed) re-prompts in place —
// up to 3 prompts — instead of failing the whole action, so the user
// does not have to redo e.g. the backup-import confirmation for a typo.
// Cancelling returns a synthetic 403 step_up_cancelled so callers show
// "canceled" rather than the server's "enter your password" detail.
// 429 step_up_rate_limited is returned as-is (no further prompting).
// hint.requirement pre-declares a known requirement (e.g. password-only
// for TOTP enrollment) if the server detail is ever ambiguous.
async function fetchWithStepUp(url, options = {}, jsonBody = null, hint = {}) {
  // The action belongs to the session that started it: if the user
  // signed out (or the session was revoked/imported over) while the
  // first request was in flight, never prompt for step-up proof for
  // a dead session, and never retry the action under a newer one.
  const epoch = authEpoch;
  const build = (stepUp) => {
    const opts = { ...options, headers: { ...(options.headers || {}) } };
    if (jsonBody !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(stepUp ? { ...jsonBody, ...stepUp } : jsonBody);
    } else if (stepUp) {
      if (stepUp.step_up_password) {
        opts.headers["X-Step-Up-Password-B64"] =
          encodeStepUpPasswordB64(stepUp.step_up_password);
      }
      if (stepUp.step_up_totp) opts.headers["X-Step-Up-Totp"] = stepUp.step_up_totp;
    }
    return opts;
  };
  let res = await apiFetch(url, build(null));
  for (let prompt = 0; prompt < 3; prompt++) {
    if (res.status !== 403) return res;
    const data = await readJsonOrEmpty(res.clone());
    if (!isStepUpRequired(res.status, data) && !isStepUpFailure(res.status, data)) return res;
    if (epoch !== authEpoch || !isAuthenticated) return res;
    const requirement = hint.requirement || parseStepUpRequirement(data);
    const message = isStepUpFailure(res.status, data)
      ? ((data.detail || "That proof was incorrect.") +
         " Try again" + (requirement.totp ? " with a fresh two-factor code" : "") +
         " (" + (3 - prompt) + (prompt === 2 ? " attempt" : " attempts") + " left).")
      : "";
    const stepUp = await promptStepUp({ requirement, message });
    if (epoch !== authEpoch || !isAuthenticated) {
      return new Response(JSON.stringify({
        detail: "Step-up confirmation canceled; the action was not performed.",
        code: "step_up_cancelled"
      }), { status: 403, headers: { "Content-Type": "application/json" } });
    }
    if (!stepUp) {
      return new Response(JSON.stringify({
        detail: "Step-up confirmation canceled; the action was not performed.",
        code: "step_up_cancelled"
      }), { status: 403, headers: { "Content-Type": "application/json" } });
    }
    res = await apiFetch(url, build(stepUp));
  }
  return res;
}

// bothFactorsStepUpHint is the fetchWithStepUp hint for the
// actions that require BOTH proofs when TOTP is enabled (backup
// export/import, sensitive settings changes): the prompt then
// collects password AND code up front instead of letting the
// admin submit one proof, fail, and re-prompt. When TOTP is off
// (or not yet known) no hint is passed and the server's own
// step_up_required detail decides, exactly as before.
function bothFactorsStepUpHint() {
  return totpEnabledKnown === true
    ? { requirement: { password: true, totp: true } }
    : {};
}

function closeFolderModal() {
  closeGlassModal("folder-modal");
  const input = document.getElementById("folder-name-input");
  const btn = document.getElementById("folder-submit-btn");
  if (input) input.value = "";
  if (btn) {
    btn.disabled = false;
    btn.textContent = "Create folder";
  }
}

function showCreateFolderPrompt() {
  folderModalSeq++;
  openGlassModal("folder-modal");
  const input = document.getElementById("folder-name-input");
  if (input) {
    input.value = "";
    scheduleModalFocus("folder-modal", "folder-name-input");
  }
}

async function handleCreateFolder(event) {
  event.preventDefault();
  const input = document.getElementById("folder-name-input");
  const btn = document.getElementById("folder-submit-btn");
  const name = (input?.value || "").trim();
  if (!name) {
    toast("Folder name cannot be empty.", "error");
    input?.focus();
    return;
  }

  // Capture the parent at submit (round 21): the modal can be
  // closed and the listing navigated (or history popped) while a
  // busy/429 retry waits, and every attempt — and the cache seed
  // below — must still target the folder the admin submitted
  // from, not wherever the listing points by then. The modal
  // generation and auth epoch are captured with it so a stale
  // completion cannot touch a reopened modal or a newer session.
  // navigationFolderId, not currentFolderId (round 22): submitting
  // while a navigation load is still running targets the folder
  // being navigated to, not the one being left.
  const parentId = navigationFolderId();
  // Parent label for the result toast (round 41 L4):
  // captured with the parent id, named only when the
  // breadcrumb/history actually proves it.
  const parentName = !parentId ? "Root"
    : parentId === displayedFolderId
      ? (archiveTitlePath[archiveTitlePath.length - 1]?.name || "Root")
      : (folderHistory[folderHistory.length - 1]?.name ||
          "the selected folder");
  const seq = folderModalSeq;
  const epoch = authEpoch;
  const modalCurrent = () => seq === folderModalSeq && epoch === authEpoch;

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Creating...";
  }

  try {
    // Find-or-create is idempotent, so a transient 503
    // folder_create_busy (another creation holds the slot) or a 429
    // is retried with Retry-After-aware backoff instead of failing
    // the manual creation. Other 503s (no account) fail at once.
    let created = null;
    const retryDeadline = Date.now() + FOLDER_CREATE_RETRY_BUDGET_MS;
    for (let attempt = 0; ; attempt++) {
      const formData = new FormData();
      formData.append("name", name);
      if (parentId) formData.append("parent_id", parentId);
      const res = await apiFetch(API_URL + "/api/folder", {
        method: "POST",
        body: formData,
        // The server may queue this behind another creation
        // (30s slot wait + 30s hold); the per-attempt timeout
        // must outlast that or a legitimate create aborts.
        timeoutMs: 90000
      });
      const data = await readJsonOrEmpty(res);
      const busy = res.status === 503 && data.code === "folder_create_busy";
      if ((busy || res.status === 429) && Date.now() < retryDeadline) {
        const waitMs = Math.min(
          parseRetryAfterMs(res.headers.get("Retry-After"),
            Math.min(2000 * 2 ** attempt, 16000)),
          Math.max(retryDeadline - Date.now(), 0));
        if (btn && modalCurrent()) btn.textContent = "Waiting...";
        if (!await sleepUnlessSignedOut(waitMs, epoch)) {
          throw new Error("Signed out while waiting to retry.");
        }
        if (btn && modalCurrent()) btn.textContent = "Creating...";
        continue;
      }
      if (!res.ok) {
        throw new Error(data.detail || "Failed to create folder.");
      }
      created = data;
      break;
    }
    if (authEpochCurrent(epoch)) {
      if (created.folder && created.folder.id) {
        seedFolderCache(parentId, name, created.folder.id);
      } else {
        invalidateFolderCacheKey(parentId, name);
      }
    }
    if (modalCurrent()) closeFolderModal();
    if (authEpochCurrent(epoch)) {
      // Name the folder and its parent (round 41 L4):
      // the admin may have navigated away during a
      // busy/429 wait, and a generic success over a
      // different listing said neither what was created
      // nor where. Reload only when still in (or heading
      // to) the parent: reloading wherever the admin is
      // now restarted an unrelated pending navigation
      // and still did not show the new folder.
      toast("Folder \"" + name + "\" created in " + parentName + ".");
      if (navigationFolderId() === parentId) {
        loadDirectory(parentId);
      }
    }
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Round 40 low: same uncertain pattern as
      // rename/move. Find-or-create is idempotent, but a
      // timed-out attempt may already have created the
      // folder server-side; claiming plain failure over a
      // stale listing invited a duplicate-name retry.
      // Close the modal, drop the cache seed guess, and
      // reload so the admin sees what actually exists.
      invalidateFolderCacheKey(parentId, name);
      if (modalCurrent()) closeFolderModal();
      const stillThere = navigationFolderId() === parentId;
      toast(uncertainLead(err,
          "Creating folder \"" + name + "\" in " + parentName,
          "creating folder \"" + name + "\" in " + parentName) +
        ": it may already exist. " + (stillThere
          ? "The listing has been refreshed — check before retrying."
          : "Check " + parentName + " before retrying."),
        "error", 0, { persist: true });
      if (stillThere) loadDirectory(parentId);
    } else if (authEpochCurrent(epoch)) {
      toast(err.message || "Failed to create folder.", "error");
    }
    if (btn && modalCurrent()) {
      btn.disabled = false;
      btn.textContent = "Create folder";
    }
  }
}

function showConfirmDialog({ title = "Confirm", message = "Are you sure?", okText = "OK", danger = false } = {}) {
  return new Promise((resolve) => {
    const modal = document.getElementById("confirm-modal");
    const titleEl = document.getElementById("confirm-modal-title");
    const msgEl = document.getElementById("confirm-modal-message");
    const okBtn = document.getElementById("confirm-ok-btn");
    const cancelBtn = document.getElementById("confirm-cancel-btn");
    if (!modal || !okBtn || !cancelBtn) {
      resolve(window.confirm(message));
      return;
    }

    if (confirmResolver) {
      confirmResolver(false);
      confirmResolver = null;
    }

    titleEl.textContent = title;
    msgEl.textContent = message;
    okBtn.textContent = okText;
    okBtn.className = danger ? "btn btn-danger" : "btn btn-primary";
    confirmResolver = resolve;
    openGlassModal("confirm-modal");
    // Danger dialogs start focus on Cancel, not the modal
    // container: a stray Enter/Space right after opening must
    // not be one Tab away from the destructive action, and
    // keyboard users land on a real control.
    if (danger) scheduleModalFocus("confirm-modal", "confirm-cancel-btn");
  });
}

function resolveConfirm(result) {
  closeGlassModal("confirm-modal");
  if (confirmResolver) {
    const resolve = confirmResolver;
    confirmResolver = null;
    resolve(!!result);
  }
}

// visibleFocusableElements lists the elements Tab can actually
// reach inside a modal, in tab order. The old selector (buttons,
// inputs and [tabindex] elements that were not disabled) missed
// links, selects and textareas — the wizard's Google Cloud Console
// link sat outside the trap, so Tab wrapped past it — and included
// controls inside hidden areas (the TOTP setup/disable blocks, the
// wizard's other panes), so the first/last element could be
// invisible and wrapping sent focus nowhere visible. An element
// counts only if it is tabbable (tabIndex >= 0, not disabled —
// :disabled also covers a disabled fieldset — and not inert) and
// rendered: getClientRects is empty for a display:none subtree
// (.hidden, [hidden], input type=hidden), and the computed
// visibility covers visibility:hidden, which still lays out.
// aria-disabled stays focusable on purpose: it is not disabled.
//
// iframe/audio/video are deliberately NOT in this list (round 17):
// their real tab stops live inside the frame document or the native
// controls' shadow DOM, which the parent document cannot enumerate
// or intercept — counting the host element as one stop made the
// trap wrap at the wrong point (Shift+Tab from the host skipped the
// native controls in reverse) and Escape inside a PDF iframe never
// reached this document at all. The preview modal instead guards
// the media with focus sentinels (see bindGlassModalChrome): native
// Tab walks the media's own stops, exits to Close / a sentinel, and
// the sentinel redirects back into the cycle. This list therefore
// holds only parent-document controls (for preview: Close).
function visibleFocusableElements(container) {
  if (!container) return [];
  const candidates = container.querySelectorAll(
    'a[href], button, input, select, textarea, summary, ' +
    '[contenteditable]:not([contenteditable="false"]), [tabindex]');
  const tabbable = Array.from(candidates).filter((el) => {
    // Media hosts and sentinels can still match [tabindex]; the
    // sentinel/media cycle is handled separately, never here.
    if (el.matches("iframe, audio, video, [data-focus-sentinel]")) return false;
    if (el.tabIndex < 0 || el.matches(":disabled") || el.closest("[inert]")) return false;
    if (el.closest(".hidden, [hidden]")) return false;
    // Row buttons (move picker: 200+ per Tab) skip layout/style
    // measurement (round 8 M9): a rendered row in the active
    // modal is tabbable; content-visibility-skipped rows still
    // take focus and scroll into view natively.
    if (el.closest(".move-folder-row, .directory-row")) return true;
    if (el.getClientRects().length === 0) return false;
    const style = window.getComputedStyle(el);
    return style.display !== "none" &&
      style.visibility !== "hidden" && style.visibility !== "collapse";
  });
  // Positive tabindex values jump the queue in native tab order;
  // mirror that (stable sort keeps DOM order within a rank) so the
  // trap's first/last are the real ends of the cycle. No positive
  // tabindex anywhere (the normal case, incl. 200+ move rows):
  // DOM order already is tab order, skip the O(n log n) sort
  // on every Tab (round 9 perf).
  if (!tabbable.some((el) => el.tabIndex > 0)) return tabbable;
  const rank = (el) => (el.tabIndex > 0 ? el.tabIndex : Number.MAX_SAFE_INTEGER);
  return tabbable.sort((a, b) => rank(a) - rank(b));
}

function bindGlassModalChrome() {
  const cancelBtn = document.getElementById("confirm-cancel-btn");
  const okBtn = document.getElementById("confirm-ok-btn");
  cancelBtn?.addEventListener("click", () => resolveConfirm(false));
  okBtn?.addEventListener("click", () => resolveConfirm(true));

  // Preview focus sentinels (round 17): invisible tabbable guards
  // bracketing the preview body and its Close button, in DOM order
  // sentinel-start, media, Close, sentinel-end. Focus never rests
  // on one: Tab past Close lands on sentinel-end and is sent to the
  // media; Shift+Tab out of the media's first native/frame stop
  // lands on sentinel-start and is sent to Close. Without media
  // (image/text preview) both redirect to Close, the only control.
  // Limitation: a cross-origin (or browser PDF-viewer) iframe keeps
  // its own Tab/Escape handling — the parent cannot intercept keys
  // inside it. Tab still exits the frame into this cycle (Close,
  // then the sentinel wraps), and Escape works again once focus is
  // on Close or the media host; same-origin frames get an Escape
  // listener in previewFile.
  document.querySelectorAll("[data-focus-sentinel]").forEach((sentinel) => {
    sentinel.addEventListener("focus", () => {
      const closeBtn = document.querySelector('[data-close-modal="preview-modal"]');
      if (sentinel.dataset.focusSentinel === "end") {
        const media = document.querySelector(
          "#preview-body iframe, #preview-body audio[controls], #preview-body video[controls]");
        (media || closeBtn)?.focus();
      } else {
        closeBtn?.focus();
      }
    });
  });

  ["folder-modal", "rename-modal", "move-modal", "confirm-modal", "settings-modal", "oauth-wizard-modal", "preview-modal", "stepup-modal", "backup-passphrase-modal"].forEach((id) => {
    const modal = document.getElementById(id);
    modal?.addEventListener("click", (e) => {
      // Backdrop clicks act only on the top modal of the stack; clicking
      // the dimmed settings backdrop behind a confirm must not close both.
      if (e.target !== modal || activeGlassModalId !== id) return;
      closeModalById(id);
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Tab" && activeGlassModalId) {
      const modal = document.getElementById(activeGlassModalId);
      const focusable = visibleFocusableElements(modal);
      // Media preview: let native Tab walk the iframe/native-control
      // stops and exit to Close or a sentinel, which wraps the
      // cycle. Intercepting here would strand the media (the trap
      // list holds only Close, so wrapping would pin focus to it).
      // Focus on the modal container (where openGlassModal puts it)
      // is the exception: Shift+Tab from there would escape to the
      // page behind, and Tab would hit sentinel-start and skip the
      // media, so enter the cycle explicitly.
      const media = modal?.querySelector("iframe, audio[controls], video[controls]");
      if (media && modal.contains(document.activeElement)) {
        if (document.activeElement.classList.contains("modal-content")) {
          e.preventDefault();
          (e.shiftKey ? focusable[focusable.length - 1] : media)?.focus();
        }
        // Otherwise: native Tab + sentinels own this cycle.
      } else if (!focusable.length) {
        // Nothing tabbable: keep focus inside the modal instead of
        // letting Tab walk into the page behind it.
        e.preventDefault();
      } else {
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        const idx = focusable.indexOf(document.activeElement);
        if (idx === -1) {
          // Focus is on the modal container (tabindex=-1, where
          // openGlassModal puts it) or on a control that just became
          // hidden/disabled: enter the cycle at the matching end.
          // Shift+Tab from the container otherwise escapes behind
          // the modal, and plain Tab could land on a hidden control
          // the browser still considers next in DOM order.
          e.preventDefault();
          (e.shiftKey ? last : first).focus();
        } else if (e.shiftKey && idx === 0) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && idx === focusable.length - 1) {
          e.preventDefault();
          first.focus();
        }
      }
    }
    if (e.key !== "Escape") return;
    // Escape during IME composition cancels the composition, not
    // the modal (round 18, mirroring the Enter guard).
    if (e.isComposing) return;
    closeTopModal();
  });
}

// Browser chrome colour follows the chosen theme, not just the OS
// preference the theme-color metas are keyed to in index.html.
function applyThemeColor(theme) {
  document.querySelectorAll('meta[name="theme-color"]').forEach((meta) => {
    meta.setAttribute("content", theme === "dark" ? "#16140f" : "#f4f1ea");
  });
}

// Paint hint for the next load (theme-init.js): whether the panel was
// last known authenticated, so a refresh shows the dashboard shell
// instead of flashing the login page while /api/auth/me resolves.
// Non-sensitive; the session itself stays in the HttpOnly cookie and
// is always re-verified.
function setAuthedHint(authed) {
  try {
    if (authed) localStorage.setItem("drivestash-authed", "1");
    else localStorage.removeItem("drivestash-authed");
  } catch (e) {}
  if (!authed) document.documentElement.classList.remove("boot-authed");
}

function initThemeToggle() {
  const toggle = document.getElementById("themeToggle");
  if (!toggle) return;
  const saved = document.documentElement.dataset.theme;
  toggle.checked = saved === "dark" ||
    (!saved && window.matchMedia("(prefers-color-scheme: dark)").matches);
  if (saved === "dark" || saved === "light") applyThemeColor(saved);
  // Thumb already sits in the boot-dark position with transitions
  // suppressed; enable transitions from the next frame so the sync
  // above never animates, but user toggles still slide.
  requestAnimationFrame(() => {
    document.documentElement.classList.add("theme-ready");
  });
  // rAF never fires in a hidden tab; make sure transitions still
  // enable so the toggle animates when the user clicks it.
  setTimeout(() => document.documentElement.classList.add("theme-ready"), 300);
  // Follow OS scheme changes until the user picks a theme manually.
  const mq = window.matchMedia("(prefers-color-scheme: dark)");
  if (mq.addEventListener) {
    mq.addEventListener("change", () => {
      if (!document.documentElement.dataset.theme) {
        toggle.checked = mq.matches;
        document.documentElement.classList.toggle("boot-dark", mq.matches);
      }
    });
  }
  // theme-init.js wires the toggle as soon as it is parsed
  // (MutationObserver), so it works before app.js loads on a
  // slow link; adding a second change listener would apply
  // the same theme twice. Only wire it here when the boot
  // handler is absent, and flag it so a late boot sweep
  // cannot add the duplicate either. The OS-scheme listener
  // above still runs either way.
  if (!window.__drivestashBootThemeWired) {
    window.__drivestashAppThemeWired = true;
    toggle.addEventListener("change", () => {
      const theme = toggle.checked ? "dark" : "light";
      document.documentElement.dataset.theme = theme;
      document.documentElement.classList.toggle("boot-dark", theme === "dark");
      applyThemeColor(theme);
      try { localStorage.setItem("drivestash-theme", theme); } catch (e) {}
    });
  }
}

// All handlers are bound here rather than via inline on* attributes, so the CSP
// no longer needs script-src 'unsafe-inline'.
function bindUiHandlers() {
  document.getElementById("auth-btn")?.addEventListener("click", () => {
    if (isAuthenticated) handleLogout();
  });
  const authForm = document.getElementById("auth-form");
  if (authForm) {
    authForm.addEventListener("submit", handleLogin);
    // Flag the real handler for theme-init.js's boot submit
    // handler: from here on it removes itself (and its
    // "Still loading" hint) instead of speaking over a
    // working sign-in while the auth probe is still in
    // flight.
    window.__drivestashAppLoginWired = true;
  }
  document.getElementById("archive-title")?.addEventListener("click", handleBreadcrumbClick);

  document.getElementById("folder-form")?.addEventListener("submit", handleCreateFolder);
  document.getElementById("folder-cancel-btn")?.addEventListener("click", closeFolderModal);

  document.getElementById("rename-form")?.addEventListener("submit", handleRenameSubmit);
  document.getElementById("rename-cancel-btn")?.addEventListener("click", closeRenameModal);
  document.getElementById("move-up-btn")?.addEventListener("click", handleMoveUp);
  document.getElementById("move-cancel-btn")?.addEventListener("click", closeMoveModal);
  document.getElementById("move-here-btn")?.addEventListener("click", handleMoveHere);

  document.getElementById("settings-btn")?.addEventListener("click", () => openSettingsModal());
  document.getElementById("settings-form")?.addEventListener("submit", handleSaveSettings);
  // Arrow wrapper, not the bare function: a click event passed as
  // `force` would bypass the security-action close guard.
  document.getElementById("settings-cancel-btn")?.addEventListener("click", () => closeSettingsModal());
  document.getElementById("launch-wizard-btn")?.addEventListener("click", () => {
    // The wizard's validate/save endpoints are gated during a
    // forced password change; keep Settings open on the password
    // field instead of closing it (which re-showed the warning)
    // and opening a wizard that cannot complete.
    if (mustChangePassword) {
      showMustChangePasswordToast();
      document.getElementById("setting-admin-password")?.focus();
      return;
    }
    // Refused while a security action runs: do not stack the wizard
    // over a Settings modal that would not close.
    if (closeSettingsModal()) openWizard();
  });

  document.getElementById("wizard-cancel-1")?.addEventListener("click", closeWizardModal);
  document.getElementById("wizard-prepare-check")?.addEventListener("change", (e) => {
    // Step navigation stays locked while a validate/save runs
    // (round 23), whatever the checkbox does meanwhile.
    document.getElementById("wizard-next-1").disabled =
      !e.target.checked || wizardOperationToken !== 0;
  });
  document.getElementById("wizard-next-1")?.addEventListener("click", () => goWizardStep(2));
  document.getElementById("wizard-back-2")?.addEventListener("click", () => goWizardStep(1));
  document.getElementById("wizard-validate-btn")?.addEventListener("click", validateWizardCredentials);
  document.getElementById("wizard-back-3")?.addEventListener("click", () => goWizardStep(2));
  document.getElementById("wizard-save-btn")?.addEventListener("click", saveWizardCredentials);
  document.getElementById("wizard-finish-btn")?.addEventListener("click", closeWizardModal);
  document.getElementById("wizard-test-btn")?.addEventListener("click", () => {
    closeWizardModal();
    connectGoogleDrive();
  });
  document.getElementById("wizard-copy-redirect")?.addEventListener("click", copyWizardRedirect);
  // Editing any credential after validation unbinds it from the
  // validated snapshot (round 22): Save disables immediately, and
  // saveWizardCredentials re-checks the snapshot before saving.
  // The edit also marks the field dirty (round 23) so the
  // openWizard settings prefill, which may land late, only fills
  // fields the admin has not touched; programmatic value sets
  // fire no input event, so they never mark a field dirty.
  WIZARD_CREDENTIAL_INPUT_IDS.forEach((id) => {
    document.getElementById(id)?.addEventListener("input", () => {
      wizardDirtyInputIds.add(id);
      if (wizardValidatedPayload &&
          !wizardPayloadMatches(wizardCredentialPayload(), wizardValidatedPayload)) {
        wizardValidatedPayload = null;
        document.getElementById("wizard-save-btn").disabled = true;
      }
    });
  });

  document.querySelectorAll("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchMainTab(btn.dataset.tab));
    btn.addEventListener("keydown", (event) => {
      if (!['ArrowLeft', 'ArrowRight'].includes(event.key)) return;
      event.preventDefault();
      const nextTab = btn.dataset.tab === "files" ? "storage" : "files";
      switchMainTab(nextTab);
      document.getElementById("tab-btn-" + nextTab)?.focus();
    });
  });

  document.getElementById("stepup-form")?.addEventListener("submit", submitStepUp);
  document.getElementById("stepup-cancel-btn")?.addEventListener("click", () => resolveStepUp(null));
  document.getElementById("backup-passphrase-form")?.addEventListener("submit", submitBackupPassphrase);
  document.getElementById("backup-passphrase-cancel-btn")?.addEventListener("click", () => resolveBackupPassphrase(null));
  document.getElementById("audit-load-btn")?.addEventListener("click", loadAuditLog);
  document.getElementById("audit-clear-btn")?.addEventListener("click", clearAuditLog);

  // Security actions run through runSecurityAction: one at a time,
  // with all six buttons disabled while it runs (see below).
  document.getElementById("revoke-sessions-btn")?.addEventListener("click", () => runSecurityAction(handleRevokeSessions));
  document.getElementById("totp-setup-btn")?.addEventListener("click", () => runSecurityAction(handleTOTPSetup));
  document.getElementById("totp-enable-btn")?.addEventListener("click", () => runSecurityAction(handleTOTPEnable));
  document.getElementById("totp-disable-btn")?.addEventListener("click", () => runSecurityAction(handleTOTPDisable));
  document.getElementById("backup-export-btn")?.addEventListener("click", () => runSecurityAction(handleBackupExport));
  document.getElementById("backup-import-btn")?.addEventListener("click", () => runSecurityAction(handleBackupImport));

  // The TOTP enable/disable fields live inside #settings-form, so
  // Enter in one implicitly submitted Save settings instead of
  // running the TOTP action the field belongs to (round 17) — the
  // code just typed was ignored and unrelated settings saved.
  // Route Enter to that field's action, through the same guard as
  // its button. IME composition Enter confirms the composition,
  // not the action.
  const bindEnterToSecurityAction = (fieldId, action) => {
    document.getElementById(fieldId)?.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" || e.isComposing) return;
      e.preventDefault();
      runSecurityAction(action);
    });
  };
  bindEnterToSecurityAction("totp-enable-code", handleTOTPEnable);
  bindEnterToSecurityAction("totp-disable-password", handleTOTPDisable);
  bindEnterToSecurityAction("totp-disable-code", handleTOTPDisable);

  // One delegated listener for every directory row action
  // (open/download/preview/rename/move/delete/back/show-more):
  // rows carry data-action/data-id/data-index instead of ~5
  // listeners each, so a 5,000-item folder costs one listener.
  // Buttons stay native <button>s, so Enter/Space keyboard
  // activation fires the same click path.
  document.getElementById("directory-list")?.addEventListener("click", handleDirectoryListClick);
  document.getElementById("move-folder-list")?.addEventListener("click", handleMoveFolderListClick);
  document.getElementById("upload-form")?.addEventListener("submit", handleUpload);
  document.getElementById("upload-cancel-btn")?.addEventListener("click", () => {
    // Cancels the in-flight file only; the queue moves on to the
    // next item (the aborted result counts as one failure).
    if (activeUploadXhr) {
      try { activeUploadXhr.abort(); } catch (error) {}
    } else {
      toast("No file is transferring right now. Use Cancel all to stop the queue.", "info");
    }
  });
  document.getElementById("upload-cancel-all-btn")?.addEventListener("click", cancelAllUploads);
  document.getElementById("create-folder-btn")?.addEventListener("click", showCreateFolderPrompt);
  document.getElementById("connect-drive-btn")?.addEventListener("click", connectGoogleDrive);

  const fileInput = document.getElementById("file-input");
  const folderInput = document.getElementById("folder-input");
  fileInput?.addEventListener("change", () => updateFileLabel(fileInput));
  folderInput?.addEventListener("change", () => updateFolderLabel(folderInput));
  document.getElementById("pick-files-btn")?.addEventListener("click", () => fileInput?.click());
  document.getElementById("pick-folder-btn")?.addEventListener("click", () => folderInput?.click());
}

// Same as the XArchive viewer: initialise the theme toggle as soon
// as this script loads (end of body), not at DOMContentLoaded.
initThemeToggle();

// Boot-shell fallback handshake (theme-init.js), round 35:
// reaching this point only proves app.js loaded/parsed/ran its
// top level — the DOMContentLoaded handler below can still
// throw before checkAuthStatus resolves auth state, which used
// to lock the shell (boot-authed on, fallback timer already
// canceled). So __drivestashAppAlive is set and the timers are
// cleared at the END of checkAuthStatus instead; until then
// the 30s timer may show the neutral "Loading…" shell and the
// 60s timer releases boot-authed to the login page.
// A very slow load may already have shown that shell: app.js
// is here now, so take it down while auth state resolves (the
// timers re-add/release it if the handler never gets there).
document.documentElement.classList.remove("boot-stalled");
document.addEventListener("DOMContentLoaded", async () => {
  if (!history.state) {
    history.replaceState({ folderHistory: [], currentFolderId: null }, "");
  }
  folderHistory = history.state.folderHistory || [];
  // Title the boot shell with the real path immediately: a
  // subfolder refresh must not flash the static "Root" crumb
  // while auth/load resolve (round 10).
  renderDirectoryTitle(folderHistory);
  window.addEventListener("popstate", (event) => {
    const state = event.state;
    if (!state) return;
    // Always adopt the history entry's path, even when its folder
    // is already the pending target: the load in flight reads
    // folderHistory for its title when it lands.
    folderHistory = state.folderHistory || [];
    // Compare against the pending target, not just the loaded
    // folder (round 22): Back to the folder being left while its
    // replacement is still loading must cancel that load, not be
    // ignored because currentFolderId has not moved yet. The
    // displayed listing must also match the history entry
    // (round 23): after a failed navigation the error is shown
    // while currentFolderId still names the folder being left,
    // so Back to that folder compared equal and left the error
    // under its entry. Reload when the display is a load error
    // or (with no load running, so the round 22 pending target
    // still wins) shows a different folder than the entry.
    const targetFolderId = state.currentFolderId || null;
    if (isAuthenticated && mustChangePassword) {
      renderMustChangeDirectoryState();
    } else if (targetFolderId !== navigationFolderId() || directoryLoadFailed ||
        (!pendingFolderLoad && targetFolderId !== displayedFolderId)) {
      loadDirectory(state.currentFolderId);
    }
  });
  window.addEventListener("message", (event) => {
    // The callback page may be served from the redirect_uri origin, the
    // auth origin, or this panel's own origin depending on how
    // BACKEND_URL/AUTH_URL/redirect_uri are split; accept exactly those
    // configured origins, never "*". The message only triggers a toast
    // and an authenticated quota reload, so a forged one can do no more
    // than refresh the storage view.
    const allowedOrigins = new Set([window.location.origin]);
    [ARCHIVE_CONFIG.oauthOrigin, AUTH_URL, BACKEND_URL].forEach((value) => {
      try { if (value) allowedOrigins.add(new URL(value).origin); } catch (error) {}
    });
    if (!allowedOrigins.has(event.origin) || event.data?.type !== "archive-oauth-complete") return;
    if (!isAuthenticated) return;
    const now = Date.now();
    if (now - lastOAuthCompleteAt < 2000) return; // duplicate postMessage
    lastOAuthCompleteAt = now;
    toast("Google Drive account connected.");
    // Degraded reload (round 8): the account pooled, but
    // another account failed to load and a retry is pending —
    // surface the callback's warning instead of an unqualified
    // success (the popup auto-closes in 700ms).
    if (event.data.pool_reload_degraded) {
      toast(typeof event.data.warning === "string" && event.data.warning
        ? event.data.warning
        : "Account connected, but the storage pool reload was degraded: another account failed to load and a reload retry is pending. Check the storage pool / server log.",
        "error", 0, { persist: true, id: "pool-reload-degraded-toast" });
    }
    if (isAuthenticated) refreshAccountHealthOrQuota(true);
  });
  bindGlassModalChrome();
  bindUiHandlers();
  initDropzone();
  // Initial auth probe (round 20): the handlers above are already
  // live while /api/auth/me is in flight, so the admin can sign in
  // (authEpoch bump in handleLogin), sign out or expire
  // (resetAuthedUi bump), or cancel a sign-in (loginEpoch bump in
  // closeAuthModal, with handleLogin revoking any issued session)
  // before it answers. Capture both epochs up front and drop a
  // stale answer instead of letting it overwrite the newer state:
  // a pre-login 401 would sign the fresh session back out in the
  // UI, and a pre-logout/cancel 200 would resurrect authenticated
  // UI for a dead session. The sync/loads below still run against
  // the current state, so a cancelled first sign-in still gets
  // its initial directory load.
  const initialAuthEpoch = authEpoch;
  const initialLoginEpoch = loginEpoch;
  const initialAuthCurrent = () =>
    initialAuthEpoch === authEpoch && initialLoginEpoch === loginEpoch;
  try {
    const me = await apiFetch(AUTH_URL + "/api/auth/me", { timeoutMs: 15000 });
    if (initialAuthCurrent()) isAuthenticated = me.ok;
    if (me.ok) {
      const meData = await readJsonOrEmpty(me);
      if (initialAuthCurrent()) mustChangePassword = meData.must_change_password === true;
    }
  } catch (error) {
    if (initialAuthCurrent()) isAuthenticated = false;
  }
  checkAuthStatus();
  restorePersistedPoolWarnings();
  if (isAuthenticated && mustChangePassword) {
    promptMustChangePassword();
  } else {
    loadDirectory(history.state.currentFolderId || null);
    // Full quota (a Google probe per account) is deferred until
    // the Storage tab opens; checkAuthStatus already kicked the
    // health poll that renders the reconnect banner from
    // accounts_needing_reconnect.
  }
});

// RAM pill (bottom-left, mirroring the DriveStash label bottom-right):
// the server process RSS from the authenticated health endpoint,
// refreshed every 30s while signed in and the tab is visible. The
// same poll carries accounts_needing_reconnect, which drives the
// reconnect banner without a full per-account quota probe.
let ramPillInFlight = false;
let ramPillOwnerEpoch = null; // session that owns the in-flight fetch
let ramPillRefreshQueued = false; // explicit refresh during a poll
// Health-surfaced pool warning flags are declared with toast()
// above and synchronized there (round 9 H3).
async function updateRamPill(forceRefresh = false) {
  const pill = document.getElementById("ram-pill");
  if (!pill || !isAuthenticated) return;
  // Health detail is gated during must-change; polling it only
  // returns the minimal body, so skip until the password changes.
  if (mustChangePassword) { pill.classList.add("hidden"); return; }
  // A fetch left over from a dead session must not block (or, in
  // its finally, unblock) this session's poll.
  if (ramPillInFlight && ramPillOwnerEpoch === authEpoch) {
    // A caller that knows pool state just changed (OAuth
    // complete, settings save) must not be satisfied by a poll
    // that started before the change: queue one rerun.
    if (forceRefresh) ramPillRefreshQueued = true;
    return;
  }
  const epoch = authEpoch;
  const bannerGen = ++accountHealthBannerNextGen;
  const toastSeqAtStart = toastSeq;
  ramPillInFlight = true;
  ramPillOwnerEpoch = epoch;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await apiFetch(API_URL + "/api/health",
      { signal: controller.signal, timeoutMs: 0 }); // own 5s controller above
    if (!authEpochCurrent(epoch)) return;
    if (res.status === 401) {
      // Session expired server-side (round 9): the poll is the
      // only periodic probe, so it must clear the stale
      // authenticated UI instead of ignoring the 401 forever.
      clearExpiredSession();
      toast("Your admin session expired. Sign in again.", "error");
      return;
    }
    if (!res.ok) return;
    const data = await readJsonOrEmpty(res);
    if (!authEpochCurrent(epoch)) return;
    if (data.accounts_needing_reconnect !== undefined) {
      renderAccountHealthBannerFromHealth(
        data.accounts_needing_reconnect, bannerGen, toastSeqAtStart);
    }
    // Consume pool reload state (round 8): a degraded/dirty
    // reload the save/delete paths never surfaced (or that
    // appeared since) gets its persistent warning; explicit
    // clean flags dismiss warnings that predate this poll.
    if (data.pool_reload_degraded === true) {
      if (!healthDegradedToastSurfaced &&
          !poolWarningToastExists("pool-reload-degraded-toast")) {
        healthDegradedToastSurfaced = true;
        toast("The storage pool reload was degraded: an account failed to load and a reload retry is pending. Check the storage pool / server log.",
          "error", 0, { persist: true, id: "pool-reload-degraded-toast" });
      }
    } else if (data.pool_reload_degraded === false) {
      healthDegradedToastSurfaced = false;
      dismissToastById("pool-reload-degraded-toast", toastSeqAtStart);
    }
    if (data.reload_dirty === true && data.pool_reload_degraded !== true) {
      if (!healthReloadFailedToastSurfaced &&
          !poolWarningToastExists(POOL_WARNING_TOAST_IDS.reloadFailed)) {
        healthReloadFailedToastSurfaced = true;
        toast("The storage pool could not reload, so connected accounts may still use the previous credentials. Save settings again to retry, or restart the panel.",
          "error", 0, { persist: true, id: POOL_WARNING_TOAST_IDS.reloadFailed });
      }
    } else if (data.reload_dirty === false) {
      healthReloadFailedToastSurfaced = false;
      dismissToastById(POOL_WARNING_TOAST_IDS.reloadFailed, toastSeqAtStart);
    }
    const bytes = Number(data.memory_bytes);
    if (!Number.isFinite(bytes) || bytes <= 0) return;
    const mb = bytes / (1024 * 1024);
    pill.textContent = "RAM " + (mb >= 1 ? mb.toFixed(1) + " MB" : Math.round(bytes / 1024) + " KB");
    pill.classList.remove("hidden");
  } catch (_) { /* pill just keeps its last value */ }
  finally {
    clearTimeout(timeout);
    if (ramPillOwnerEpoch === epoch) {
      ramPillInFlight = false;
      ramPillOwnerEpoch = null;
      if (ramPillRefreshQueued) {
        ramPillRefreshQueued = false;
        if (isAuthenticated && !mustChangePassword && authEpochCurrent(epoch)) {
          updateRamPill();
        }
      }
    }
  }
}
setInterval(() => {
  if (isAuthenticated && !mustChangePassword && !document.hidden) updateRamPill();
}, 30000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && isAuthenticated && !mustChangePassword) updateRamPill();
});

// Forced default-password change: the API blocks everything except
// settings until the password changes; surface that immediately.
function showMustChangePasswordToast() {
  toast("You are using the default password. Set a new admin password in Settings to continue.",
    "error", 0, { persist: true, id: "must-change-password-toast", className: "must-change-password-toast" });
}

// Directory loads are skipped while must-change gates the API, so
// replace the loading / sign-in placeholder with the actual state
// instead of leaving "Reading archive index" (aria-busy) forever
// when Settings is closed without changing the password.
function renderMustChangeDirectoryState() {
  const directoryList = document.getElementById("directory-list");
  if (directoryList) {
    directoryList.replaceChildren(
      createArchiveState("Set a new admin password in Settings to continue.", false, true));
    directoryList.inert = false;
    directoryList.setAttribute("aria-busy", "false");
  }
  syncDirectoryTableAria();
  syncBreadcrumbBusy();
  const itemCount = document.getElementById("item-count");
  if (itemCount) itemCount.textContent = "Password change required";
}

function promptMustChangePassword() {
  renderMustChangeDirectoryState();
  showMustChangePasswordToast();
  // Initial-focus parameter, not a .then() focus: openSettingsModal
  // schedules its own delayed focus, which used to land after (and
  // override) the password-field focus.
  openSettingsModal("setting-admin-password").catch(() => {});
}

function renderAuthStatus() {
  // Auth state is known now: persist the paint hint for the next
  // load and drop the boot shell overrides.
  setAuthedHint(isAuthenticated);
  document.documentElement.classList.remove("boot-authed");
  document.documentElement.classList.remove("boot-stalled");
  const settingsBtn = document.getElementById("settings-btn");
  const authBtn = document.getElementById("auth-btn");
  const adminPanel = document.getElementById("admin-panel");
  const adminTabs = document.getElementById("admin-tabs");

  if (isAuthenticated) {
    settingsBtn?.classList.remove("hidden");
    authBtn?.classList.remove("hidden");
    authBtn.textContent = "Logout";
    adminPanel?.classList.remove("hidden");
    adminTabs?.classList.remove("hidden");
    document.getElementById("login-page")?.classList.add("hidden");
    document.getElementById("dashboard")?.classList.remove("hidden");
    // Symmetric with the signed-out branch: a refresh/reopen with a
    // still-valid session never ran that branch, so the file pane
    // (hidden in the HTML) stayed hidden until a tab round-trip.
    document.getElementById("storage-pool-pane")?.classList.add("hidden");
    document.getElementById("file-manager-pane")?.classList.remove("hidden");
    document.getElementById("tab-btn-files")?.classList.add("is-active");
    document.getElementById("tab-btn-storage")?.classList.remove("is-active");
    document.getElementById("tab-btn-files")?.setAttribute("aria-selected", "true");
    document.getElementById("tab-btn-storage")?.setAttribute("aria-selected", "false");
    if (document.getElementById("tab-btn-files")) document.getElementById("tab-btn-files").tabIndex = 0;
    if (document.getElementById("tab-btn-storage")) document.getElementById("tab-btn-storage").tabIndex = -1;
    // A folder delete may still be running across a logout/login
    // (its guard survives resetAuthedUi, its toast did not).
    syncDeletingIndicator();
    updateRamPill();
  } else {
    settingsBtn?.classList.add("hidden");
    authBtn?.classList.add("hidden");
    adminPanel?.classList.add("hidden");
    adminTabs?.classList.add("hidden");
    document.getElementById("dashboard")?.classList.add("hidden");
    document.getElementById("login-page")?.classList.remove("hidden");
    document.getElementById("ram-pill")?.classList.add("hidden");
    accountHealthBannerCount = null;
    accountHealthBannerDetailed = false;
    accountHealthBannerDetailedKey = null;
    accountHealthBannerDetailedAt = 0;
    if (accountHealthBannerTrustTimer !== null) {
      clearTimeout(accountHealthBannerTrustTimer);
      accountHealthBannerTrustTimer = null;
    }
    const banner = document.getElementById("account-health-banner");
    if (banner) { banner.replaceChildren(); banner.classList.add("hidden"); }
    const summary = document.getElementById("pool-summary");
    if (summary) { summary.replaceChildren(); summary.classList.add("hidden"); }
    document.getElementById("storage-pool-pane")?.classList.add("hidden");
    document.getElementById("file-manager-pane")?.classList.remove("hidden");
    document.getElementById("tab-btn-files")?.classList.add("is-active");
    document.getElementById("tab-btn-storage")?.classList.remove("is-active");
    document.getElementById("tab-btn-files")?.setAttribute("aria-selected", "true");
    document.getElementById("tab-btn-storage")?.setAttribute("aria-selected", "false");
    if (document.getElementById("tab-btn-files")) document.getElementById("tab-btn-files").tabIndex = 0;
    if (document.getElementById("tab-btn-storage")) document.getElementById("tab-btn-storage").tabIndex = -1;
  }
}

// Ubuntu 400 (~35 KB, the file/folder-name weight) is not
// preloaded for the anonymous login page, which never
// renders it: theme-init.js preloads it only for a
// last-known-authenticated load, and a fresh sign-in asks
// for it here once auth resolves. font-display: swap means
// names paint in the fallback first either way.
let ubuntuFontRequested = false;
function loadUbuntuFont() {
  if (ubuntuFontRequested) return;
  ubuntuFontRequested = true;
  try {
    document.fonts?.load("400 1em Ubuntu").catch(() => {});
  } catch (e) {}
}

function checkAuthStatus() {
  // Boot-shell handshake (round 35, hardened round 36): auth
  // state is resolved, so the theme-init fallback timers have
  // nothing left to rescue. It runs in finally: a throw midway
  // through renderAuthStatus used to skip it, leaving the 30s
  // timer to re-show the Loading shell over the half-rendered
  // page. Clearing the boot classes here too covers a throw
  // before renderAuthStatus removed them. Idempotent — later
  // calls (login/logout) re-clear already-null timers.
  try {
    renderAuthStatus();
  } catch (err) {
    // Containment (round 37): a renderAuthStatus throw used to
    // propagate into every caller, so the boot path never
    // reached loadDirectory and the login path never opened
    // its modal/success UI. Swallow it here — the finally
    // below still releases the boot shell — and apply the
    // minimal visibility fallback so the page matches the
    // known auth state instead of whichever half rendered.
    // Round 38: the fallback mirrors every visibility
    // renderAuthStatus owns — admin panel/tabs, settings/auth
    // buttons, panes, tab state, paint hint — not just
    // dashboard/login, so a throw midway cannot leave e.g.
    // the admin tabs visible over the login page.
    // Round 39: every step gets its own try, so one element
    // throwing cannot strand the rest half-applied, and the
    // account-health banner, pool summary, ram pill and
    // deleting indicator are cleaned up too — a throw before
    // the signed-out branch cleared them used to leave the
    // previous session's banner/summary over the login page.
    // The cleanup is DOM/state only, deliberately NOT a retry
    // of syncDeletingIndicator/updateRamPill: either may be
    // what threw; round 40 schedules that re-derive on the
    // next tick for the signed-in branch instead of
    // waiting out the 30s health poll. Banner,
    // summary and pill are cleared in both branches rather
    // than shown stale; a deleting indicator for deletes
    // still running while signed in is left as-is, never
    // recreated or reworded here.
    console.error("renderAuthStatus failed; applying fallback " +
      "auth visibility.", err);
    const authed = isAuthenticated;
    const step = (fn) => { try { fn(); } catch (stepErr) {} };
    step(() => document.getElementById("settings-btn")?.classList
      .toggle("hidden", !authed));
    step(() => {
      const authBtn = document.getElementById("auth-btn");
      authBtn?.classList.toggle("hidden", !authed);
      if (authed && authBtn) authBtn.textContent = "Logout";
    });
    step(() => document.getElementById("admin-panel")?.classList
      .toggle("hidden", !authed));
    step(() => document.getElementById("admin-tabs")?.classList
      .toggle("hidden", !authed));
    step(() => document.getElementById("dashboard")?.classList
      .toggle("hidden", !authed));
    step(() => document.getElementById("login-page")?.classList
      .toggle("hidden", authed));
    step(() => {
      accountHealthBannerCount = null;
      accountHealthBannerDetailed = false;
      accountHealthBannerDetailedKey = null;
      accountHealthBannerDetailedAt = 0;
      if (accountHealthBannerTrustTimer !== null) {
        clearTimeout(accountHealthBannerTrustTimer);
        accountHealthBannerTrustTimer = null;
      }
    });
    step(() => {
      const banner = document.getElementById("account-health-banner");
      if (banner) { banner.replaceChildren(); banner.classList.add("hidden"); }
    });
    step(() => {
      const summary = document.getElementById("pool-summary");
      if (summary) { summary.replaceChildren(); summary.classList.add("hidden"); }
    });
    step(() => document.getElementById("ram-pill")?.classList.add("hidden"));
    step(() => {
      if (!authed || !deletingFolders.size) {
        dismissToastById("deleting-indicator");
      }
    });
    step(() => document.getElementById("storage-pool-pane")
      ?.classList.add("hidden"));
    step(() => document.getElementById("file-manager-pane")
      ?.classList.remove("hidden"));
    step(() => {
      const filesTab = document.getElementById("tab-btn-files");
      filesTab?.classList.add("is-active");
      filesTab?.setAttribute("aria-selected", "true");
      if (filesTab) filesTab.tabIndex = 0;
    });
    step(() => {
      const storageTab = document.getElementById("tab-btn-storage");
      storageTab?.classList.remove("is-active");
      storageTab?.setAttribute("aria-selected", "false");
      if (storageTab) storageTab.tabIndex = -1;
    });
    step(() => setAuthedHint(authed));
    // Round 40 low: signed-in fallback cleared the banner,
    // summary and pill above but scheduled no re-derive,
    // so they stayed gone until the 30s health poll.
    // Re-derive on the next tick (not inline: either call
    // may be what threw in renderAuthStatus), guarded to
    // the session that is still signed in by then.
    if (authed) {
      const epoch = authEpoch;
      setTimeout(() => {
        // Guard the epoch, not just signed-in-ness
        // (round 41 L3): a logout/login between the
        // fallback and this tick is a different session,
        // and re-deriving the dead session's summary /
        // pill into it would resurrect stale state.
        if (!authEpochCurrent(epoch)) return;
        try { syncDeletingIndicator(); } catch (stepErr) {}
        // Re-derive the pool summary the fallback
        // cleared, from its cached rows when they belong
        // to this session; force the health poll so a
        // pre-change in-flight poll cannot satisfy it.
        if (lastPoolSummaryRows &&
            lastPoolSummaryEpoch === epoch) {
          try { renderPoolSummary(lastPoolSummaryRows); }
          catch (stepErr) {}
        }
        updateRamPill(true);
      }, 0);
    }
  } finally {
    window.__drivestashAppAlive = true;
    // A sign-in attempted while app.js was still loading
    // left theme-init.js's "Still loading" hint in the
    // form; auth state is resolved now, so it must not
    // linger over the login page (or the dashboard).
    document.getElementById("boot-login-hint")?.remove();
    if (isAuthenticated) loadUbuntuFont();
    document.documentElement.classList.remove("boot-authed");
    document.documentElement.classList.remove("boot-stalled");
    if (window.__drivestashBootTimer) {
      clearTimeout(window.__drivestashBootTimer);
      window.__drivestashBootTimer = null;
    }
    if (window.__drivestashBootReleaseTimer) {
      clearTimeout(window.__drivestashBootReleaseTimer);
      window.__drivestashBootReleaseTimer = null;
    }
  }
}

function clearExpiredSession() {
  resetAuthedUi();
}

// Closing the auth modal while a login attempt runs cancels that
// attempt (round 19): every user path lands here — Cancel via
// toggleAuthModal, Escape/backdrop via closeModalById, session
// teardown via closeAllModals — so bumping loginEpoch here covers
// them all. Only handleLogin's own success close passes false: it
// has already passed the cancel check and must not cancel itself.
function closeAuthModal(cancelInFlightLogin = true) {
  if (loginInFlight && cancelInFlightLogin) loginEpoch++;
  clearFieldValue("password");
  clearFieldValue("login-totp");
  document.getElementById("totp-login-group")?.classList.add("hidden");
}

function toggleAuthModal() {
  // The login form is a page now, not a modal: just focus it.
  document.getElementById("password")?.focus();
}

async function handleLogin(event) {
  event.preventDefault();
  // In-flight guard (round 18): the submit button is disabled for
  // the whole attempt, and this flag also catches implicit
  // submission (Enter in a field), which a disabled button does
  // not reliably block. Released in finally, so the totp_required
  // prompt, errors and success all re-enable the form.
  if (loginInFlight) return;
  loginInFlight = true;
  // Cancel check (round 19): closeAuthModal bumps loginEpoch when
  // the modal is closed mid-flight, so a completion that finds its
  // captured epoch stale was cancelled by the admin and is dropped
  // below instead of signing them in anyway.
  const epoch = loginEpoch;
  const loginCancelled = () => epoch !== loginEpoch;
  const btn = document.getElementById("auth-submit-btn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Signing in...";
  }
  const password = document.getElementById("password").value;
  try {
    const formData = new FormData();
    formData.append("password", password);
    const totpCode = document.getElementById("login-totp")?.value.trim();
    if (totpCode) formData.append("totp_code", totpCode);

    const res = await apiFetch(AUTH_URL + "/api/auth/login", { method: "POST", body: formData });
    const data = await readJsonOrEmpty(res);
    if (!res.ok) throw new Error(data.detail || "Unable to sign in.");
    if (data.totp_required) {
      // No session is issued yet, so a cancelled attempt has
      // nothing to revoke; just do not unhide/focus the code field
      // or toast into a modal the admin already closed (or
      // reopened for a fresh attempt).
      if (loginCancelled()) return;
      document.getElementById("totp-login-group")?.classList.remove("hidden");
      document.getElementById("login-totp")?.focus();
      toast("Enter the two-factor code from your authenticator app.", "info");
      return;
    }
    if (loginCancelled()) {
      // The server already issued the session cookie, so discard
      // is not enough: revoke it with an immediate logout. This
      // runs before finally releases loginInFlight, so no newer
      // login can have started and the logout cannot kill one.
      // (Aborting the login fetch instead would race the server
      // issuing the cookie, with no deterministic point to revoke
      // it.) If revocation fails the cookie may still be live, so
      // say so and point at the recovery — reload renders the
      // signed-in state via /api/auth/me, where Logout works —
      // rather than claiming the cancel fully took effect.
      let revoked = false;
      try {
        const out = await apiFetch(AUTH_URL + "/api/auth/logout", { method: "POST", timeoutMs: 15000 });
        revoked = out.ok;
      } catch (error) {}
      if (revoked) toast("Sign-in cancelled.", "info");
      else toast("Sign-in was cancelled, but the session could not be revoked. Reload the page and sign out.", "error");
      return;
    }
    authEpoch++;
    isAuthenticated = true;
    mustChangePassword = data.must_change_password === true;
    checkAuthStatus();
    if (mustChangePassword) promptMustChangePassword();
    closeAuthModal(false);
    clearSecretFields();
    showSuccessModal("Admin session started.");
    // Restart browsing at the root, mirroring the settings-save
    // restart (round 24): sign-in always loads the root (no
    // folder survives sign-out/expiry), but a reload in folder
    // B with an expired session left B's path in folderHistory
    // and B's history entry current, so the root listing was
    // titled "Index / <B path>", displayedFolderHistory was
    // poisoned with B's path, and Back/Forward disagreed with
    // the display. Reset the path/displayed state and the
    // current entry to the root before loading it.
    currentFolderId = null;
    folderHistory = [];
    displayedFolderId = null;
    displayedFolderHistory = [];
    try { history.replaceState({ folderHistory: [], currentFolderId: null }, ""); } catch (error) {}
    if (!mustChangePassword) {
      loadDirectory(null);
      // Quota deferred to the Storage tab; checkAuthStatus above
      // already started the health poll for the reconnect banner.
    }
  } catch (err) {
    clearFieldValue("login-totp");
    // A cancelled attempt's failure is not news: no error toast
    // after the admin already closed the modal.
    // A timeout is ambiguous: the server may already have
    // issued the session cookie, so say so instead of a plain
    // failure that invites a duplicate sign-in attempt.
    if (!loginCancelled()) {
      showSuccessModal(isUncertainError(err)
        ? uncertainLead(err, "Sign-in", "signing in") +
          ": you may already be signed in. Reload the page to check."
        : err.message, true);
    }
  } finally {
    loginInFlight = false;
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Sign in";
    }
  }
}

async function handleLogout() {
  // Disabled in the UI during a security action / settings save;
  // refuse here too so no path signs out underneath one (the epoch
  // guards are the second line of defence for expiry/revocation
  // from elsewhere, round 18).
  if (securityActionInFlight || settingsSaveInFlight) return;
  if (logoutInFlight) return;
  logoutInFlight = true;
  // The attempt belongs to this session: if expiry/revocation
  // (or a fresh sign-in) replaced it while the POST ran, the
  // result must neither reset nor toast into the newer state.
  const epoch = authEpoch;
  const authBtn = document.getElementById("auth-btn");
  if (authBtn) authBtn.disabled = true;
  let res = null;
  let unreachable = false;
  try {
    res = await apiFetch(AUTH_URL + "/api/auth/logout", { method: "POST", timeoutMs: 15000 });
  } catch (error) {
    unreachable = true;
  } finally {
    logoutInFlight = false;
    // A security action / settings save may have claimed the
    // button meanwhile; only re-enable when nothing else holds
    // it disabled.
    if (authBtn) authBtn.disabled = securityActionInFlight || settingsSaveInFlight;
  }
  if (epoch !== authEpoch) return;
  if (res && res.ok) {
    resetAuthedUi();
    showSuccessModal("Logged out successfully.");
    loadDirectory(null);
    return;
  }
  if (res && res.status === 401) {
    // The server says there is no session to end: the UI reset
    // is still correct, but this was not a logout we performed.
    resetAuthedUi();
    toast("Your admin session had already ended. Sign in again.", "info");
    loadDirectory(null);
    return;
  }
  // Failure (server error or unreachable): the session cookie
  // may still be live, so do NOT reset the UI as signed out or
  // claim success — keep the authenticated panel, warn plainly,
  // and offer a retry. The admin can also just click Logout
  // again once the server is reachable.
  const detail = unreachable
    ? "Logout failed: the server could not be reached, so your session may still be active. Check the connection and try again."
    : "Logout failed (server returned " + res.status + "), so your session may still be active. Try again.";
  toastWithAction(detail, "Retry logout", () => handleLogout(), 30000);
}

// Returns whether the modal closed. A user-initiated close (Cancel,
// Escape, backdrop, wizard launch) is refused while a security
// action or a settings save runs — closing would clear the secret
// fields and expose Logout underneath it. Session teardown (and
// the save's own completion) passes force=true; the epoch guard
// then drops a stale completion.
function closeSettingsModal(force = false) {
  if ((securityActionInFlight || settingsSaveInFlight) && !force) return false;
  settingsSeq++;
  clearSecretFields();
  clearAuditDom();
  clearSettingsWarnings();
  closeGlassModal("settings-modal");
  // Closing Settings without changing the default password leaves
  // the panel gated: restore the state row and re-show the warning
  // (it may have been dismissed) instead of a silent dead end.
  if (!force && isAuthenticated && mustChangePassword) {
    renderMustChangeDirectoryState();
    showMustChangePasswordToast();
  }
  return true;
}

// Settings cap precision: the input shows GiB rounded for display, but
// saving an untouched field must send the exact original bytes back
// (full-precision GiB string; the backend rounds gib*2^30 to bytes), or
// every settings save would silently drift the cap by up to ~5 MiB.
let settingsCapOriginalBytes = null;
let settingsCapDisplayed = "";
// Settings compare-and-swap token from the last GET (version/etag the
// backend is adding): echoed back on save so a stale form cannot
// silently overwrite a concurrent change; the server answers 409
// settings_conflict instead. Null when the backend does not send one
// (older backend: save behaves as before).
let settingsVersionToken = null;

// Settings the server reports as env_locked (overridden by an
// environment variable): the field is disabled and labelled, because
// a panel edit would be discarded on save. token_encryption_key can
// also be env-locked but has no settings field.
const ENV_LOCKED_SETTINGS_FIELDS = {
  account_storage_cap_bytes: { inputId: "setting-cap-gib", noteId: "env-locked-account-storage-cap", envVar: "ACCOUNT_STORAGE_CAP_BYTES", label: "Account storage cap" },
  admin_domain_only: { inputId: "setting-admin-domain-only", noteId: "env-locked-admin-domain-only", envVar: "ADMIN_DOMAIN_ONLY", label: "Restrict admin panel to domain" },
  backend_url: { inputId: "setting-backend-url", noteId: "env-locked-backend-url", envVar: "BACKEND_URL", label: "Backend URL" },
  auth_url: { inputId: "setting-auth-url", noteId: "env-locked-auth-url", envVar: "AUTH_URL", label: "Auth URL" }
};

function applyEnvLockedSettings(envLocked) {
  const locked = new Set(Array.isArray(envLocked) ? envLocked : []);
  for (const [key, field] of Object.entries(ENV_LOCKED_SETTINGS_FIELDS)) {
    const isLocked = locked.has(key);
    const input = document.getElementById(field.inputId);
    if (input) {
      input.disabled = isLocked;
      if (isLocked) {
        input.title = "Set by the " + field.envVar + " environment variable; edits here are discarded.";
        input.setAttribute("aria-describedby", field.noteId);
      } else {
        input.removeAttribute("title");
        input.removeAttribute("aria-describedby");
      }
    }
    document.getElementById(field.noteId)?.classList.toggle("hidden", !isLocked);
  }
}

function captureSettingsVersion(res, data) {
  const value = data?.settings_version ?? data?.version ?? data?.etag ??
    res?.headers?.get("ETag") ?? null;
  settingsVersionToken = (value === null || value === undefined || value === "")
    ? null : String(value);
  return settingsVersionToken;
}

// Settings warnings from the GET payload: journal_pending (a
// backup-import journal awaiting restart recovery blocks
// mutations) and config_warnings (server-redacted strings).
// Rendered with textContent only; cleared on close/reset so no
// stale warning describes a later session.
function renderSettingsWarnings(data) {
  const box = document.getElementById("settings-warnings");
  if (!box) return;
  const warnings = (Array.isArray(data?.config_warnings) ? data.config_warnings : [])
    .filter((warning) => typeof warning === "string" && warning.trim() !== "");
  const journalPending = data?.journal_pending === true;
  const journalCleanupPending = data?.journal_cleanup_pending === true;
  box.replaceChildren();
  if (!journalPending && !journalCleanupPending && warnings.length === 0) {
    box.classList.add("hidden");
    return;
  }
  const title = document.createElement("strong");
  title.textContent = journalPending
    ? "Backup import recovery pending"
    : journalCleanupPending
      ? "Backup import cleanup pending"
      : "Configuration warnings";
  box.appendChild(title);
  const list = document.createElement("ul");
  if (journalPending) {
    const item = document.createElement("li");
    item.textContent = "A backup import journal is awaiting recovery. " +
      "Settings, account and credential changes are blocked until the " +
      "panel restarts and recovery completes.";
    list.appendChild(item);
  }
  if (journalCleanupPending) {
    const item = document.createElement("li");
    item.textContent = "A completed backup import left journal cleanup " +
      "unfinished. The panel keeps working; restart it when convenient " +
      "so cleanup can finish.";
    list.appendChild(item);
  }
  warnings.forEach((warning) => {
    const item = document.createElement("li");
    item.textContent = warning;
    list.appendChild(item);
  });
  box.appendChild(list);
  box.classList.remove("hidden");
}

function clearSettingsWarnings() {
  const box = document.getElementById("settings-warnings");
  if (!box) return;
  box.replaceChildren();
  box.classList.add("hidden");
}

async function openSettingsModal(initialFocusId = "setting-root-folder") {
  if (!isAuthenticated) return;
  // Epoch + sequence captured before the fetch (round 22): the
  // settings sequence alone did not stop a stale completion's
  // 401 from clearing a newer session (it was handled before the
  // sequence check) or its error from toasting into the
  // signed-out/newer panel. Every completion path below checks
  // loadCurrent() first; the expiry this load itself detects
  // still reports via sessionExpired.
  const epoch = authEpoch;
  const seq = ++settingsSeq;
  const loadCurrent = () => seq === settingsSeq && authEpochCurrent(epoch);
  let sessionExpired = false;
  try {
    const res = await apiFetch(AUTH_URL + "/api/admin/settings", {
      timeoutMs: 30000
    });
    if (!loadCurrent()) return;
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) {
      const err = await readJsonOrEmpty(res);
      throw new Error(err.detail || "Failed to load settings.");
    }
    const data = await readJsonOrEmpty(res);
    if (!loadCurrent()) return;
    // Malformed JSON parses to {} via readJsonOrEmpty (round
    // 35): never open the form empty over it — a save would
    // overwrite the stored settings with blanks. The real
    // response always carries these two fields.
    if (!data || typeof data !== "object" || Array.isArray(data) ||
        typeof data.totp_enabled !== "boolean" ||
        typeof data.settings_version !== "string") {
      throw new Error("Failed to load settings: the server returned an unreadable response.");
    }
    captureSettingsVersion(res, data);
    totpEnabledKnown = !!data.totp_enabled;

    document.getElementById("setting-root-folder").value = data.root_folder_id || "";
    document.getElementById("setting-primary-account").value = data.primary_download_account || "";
    const capBytes = Number(data.account_storage_cap_bytes || 0);
    settingsCapOriginalBytes = Number.isFinite(capBytes) && capBytes > 0 ? capBytes : 0;
    settingsCapDisplayed = String(parseFloat((settingsCapOriginalBytes / 1073741824).toFixed(6)) || 0);
    document.getElementById("setting-cap-gib").value = settingsCapDisplayed;
    document.getElementById("setting-admin-password").value = "";
    document.getElementById("setting-admin-domain-only").checked = !!data.admin_domain_only;
    document.getElementById("setting-client-id").value = data.client_id || "";
    document.getElementById("setting-client-secret").value = "";
    document.getElementById("setting-client-secret").placeholder = data.client_secret_set
      ? "Leave blank to keep current"
      : "No secret configured yet";
    document.getElementById("setting-redirect-uri").value = data.redirect_uri || "";
    document.getElementById("setting-backend-url").value = data.backend_url || "";
    document.getElementById("setting-auth-url").value = data.auth_url || "";
    applyEnvLockedSettings(data.env_locked);
    renderSettingsWarnings(data);
    renderTOTPSettings(!!data.totp_enabled);

    openGlassModal("settings-modal");
    scheduleModalFocus("settings-modal",
      typeof initialFocusId === "string" && initialFocusId
        ? initialFocusId : "setting-root-folder");
    loadAuditLog();
  } catch (err) {
    if (loadCurrent() || sessionExpired) {
      toast(err.message || "Failed to load settings.", "error");
    }
  }
}

// Pool warnings a save response may carry: pool_reload_failed
// (credentials stored but the live pool still runs the old
// clients), pool_reload_degraded (snapshot swapped but an
// account failed to load; retry pending), and
// reconnect_required_accounts (accounts whose stored
// grant no longer matches the configured client and must
// reconnect). The backend returns them on every save while the
// condition holds, so the toasts carry fixed ids — a repeat save
// replaces the toast instead of stacking another persistent one,
// and a save without the warning dismisses the stale toast.
const POOL_WARNING_TOAST_IDS = {
  reloadFailed: "pool-reload-failed-toast",
  degraded: "pool-reload-degraded-toast",
  reconnect: "pool-reconnect-required-toast",
  reconnectUnknown: "pool-reconnect-unknown-toast"
};
// Session-storage key carrying pool warnings across the
// reload_required page reload (new Backend/Auth URLs): the
// reload happens ~1s after the save, far too soon to read the
// account list, and reloading the page does not restart the
// pool, so the warning is still true afterwards.
const POOL_WARNINGS_STORAGE_KEY = "drivestash-pool-warnings";

function poolReloadWarnings(data) {
  const warnings = [];
  if (!data || typeof data !== "object") return warnings;
  if (data.pool_reload_failed) {
    warnings.push({
      id: POOL_WARNING_TOAST_IDS.reloadFailed,
      message: "Saved, but the storage pool could not reload, so connected accounts may still use the previous credentials. Save again to retry, or restart the panel.",
      items: []
    });
  }
  if (data.pool_reload_degraded) {
    warnings.push({
      id: POOL_WARNING_TOAST_IDS.degraded,
      message: typeof data.warning === "string" && data.warning
        ? data.warning
        : "Saved, but the storage pool reload was degraded: another account failed to load and a reload retry is pending. Check the storage pool / server log.",
      items: []
    });
  }
  const reconnect = Array.isArray(data.reconnect_required_accounts)
    ? data.reconnect_required_accounts : [];
  const emails = reconnect
    .map((entry) => typeof entry === "string" ? entry : entry?.email)
    .filter((email) => typeof email === "string" && email !== "");
  if (data.reconnect_required_unknown) {
    warnings.push({
      id: POOL_WARNING_TOAST_IDS.reconnectUnknown,
      message: "Could not verify which accounts need reconnecting after this save. Check the storage pool before relying on uploads.",
      items: []
    });
  }
  if (emails.length) {
    warnings.push({
      id: POOL_WARNING_TOAST_IDS.reconnect,
      message: "Reconnect required for " + emails.length + " account" +
        (emails.length === 1 ? "" : "s") +
        " before uploads can use them again.",
      items: emails
    });
  }
  return warnings;
}

function showPoolReloadWarningToasts(warnings, toastSeqAtStart = toastSeq) {
  const shown = new Set(warnings.map((warning) => warning.id));
  Object.values(POOL_WARNING_TOAST_IDS).forEach((id) => {
    // Only warnings predating the save are reconciled away; a
    // warning created while the save ran is newer state.
    if (!shown.has(id)) dismissToastById(id, toastSeqAtStart);
  });
  warnings.forEach((warning) => {
    toast(warning.message, "error", 0,
      { persist: true, id: warning.id, items: warning.items });
  });
}

// Returns the warnings shown, so the settings save can persist
// them across its reload_required reload.
function surfacePoolReloadWarnings(data, toastSeqAtStart = toastSeq) {
  const warnings = poolReloadWarnings(data);
  showPoolReloadWarningToasts(warnings, toastSeqAtStart);
  return warnings;
}

function persistPoolWarningsForReload(warnings) {
  try {
    if (warnings.length) {
      sessionStorage.setItem(POOL_WARNINGS_STORAGE_KEY, JSON.stringify(warnings));
    } else {
      sessionStorage.removeItem(POOL_WARNINGS_STORAGE_KEY);
    }
    return true;
  } catch (error) {
    return false;
  }
}

// After the reload_required reload: re-show the persisted pool
// warnings (once — the entry is removed first). Only for an
// authenticated session; the account list must not render into a
// signed-out panel if the session did not survive the reload.
function restorePersistedPoolWarnings() {
  let raw = null;
  try {
    raw = sessionStorage.getItem(POOL_WARNINGS_STORAGE_KEY);
    if (raw) sessionStorage.removeItem(POOL_WARNINGS_STORAGE_KEY);
  } catch (error) { return; }
  if (!raw || !isAuthenticated) return;
  let parsed = null;
  try { parsed = JSON.parse(raw); } catch (error) { return; }
  const knownIds = new Set(Object.values(POOL_WARNING_TOAST_IDS));
  const warnings = (Array.isArray(parsed) ? parsed : [])
    .filter((warning) => warning && knownIds.has(warning.id) &&
      typeof warning.message === "string" && warning.message !== "")
    .map((warning) => ({
      id: warning.id,
      message: warning.message,
      items: (Array.isArray(warning.items) ? warning.items : [])
        .filter((item) => typeof item === "string" && item !== "")
    }));
  if (warnings.length) showPoolReloadWarningToasts(warnings);
}

async function handleSaveSettings(event) {
  event.preventDefault();
  // Never overlap a security action (round 17): saving mid-action
  // could rotate the admin password / URLs under a TOTP or backup
  // operation, and its success path closes Settings (clearing
  // secret fields) while the action still completes into it. The
  // submit button is disabled then; this also catches implicit
  // submission (Enter in a settings field). One save at a time.
  if (securityActionInFlight) {
    toast("Wait for the current security action to finish before saving settings.", "info");
    return;
  }
  // A second save is refused with feedback, not silently (the
  // submit button is disabled, so this is Enter in a field).
  if (settingsSaveInFlight) {
    toast("Wait for settings to finish saving before saving again.", "info");
    return;
  }
  // Epoch + settings sequence captured before any await (round
  // 18): Cancel/Logout/wizard are disabled and user-initiated
  // close/logout refuse during the save, but expiry/revocation
  // from elsewhere can still end the session (or Settings can be
  // reopened under a new one) while it runs. Every completion
  // path below re-checks saveCurrent() before toasting, closing
  // or reopening Settings, clearing a session, or reloading, so
  // a stale save never acts on a newer session's panel.
  const epoch = authEpoch;
  const seq = settingsSeq;
  const toastSeqAtStart = toastSeq;
  const saveCurrent = () => authEpochCurrent(epoch) && seq === settingsSeq;
  let sessionExpired = false;
  const btn = document.getElementById("settings-submit-btn");
  const blockedBtns = ["settings-cancel-btn", "auth-btn", "launch-wizard-btn"]
    .map((id) => document.getElementById(id))
    .filter(Boolean);
  // New-password rules checked before the step-up prompt and
  // fetch (round 34), mirroring the backend exactly: minimum 12
  // characters counted as Unicode code points (Go runes), maximum
  // 72 UTF-8 bytes (bcrypt limit), public default refused. The
  // forced-change flow shares this form, so it is covered too.
  // Empty = keep current, always allowed. No minlength attribute
  // in the HTML: that counts UTF-16 code units, not code points.
  const newPassword = document.getElementById("setting-admin-password").value;
  if (newPassword !== "") {
    const passwordRunes = [...newPassword].length;
    const passwordBytes = new TextEncoder().encode(newPassword).length;
    const passwordProblem = passwordRunes < 12
      ? "Admin password must be at least 12 characters."
      : passwordBytes > 72
        ? "Admin password must be at most 72 bytes."
        : newPassword === "ChangeMe"
          ? "Admin password must not be the public default password."
          : null;
    if (passwordProblem) {
      toast(passwordProblem, "error");
      document.getElementById("setting-admin-password")?.focus();
      return;
    }
  }
  const capInput = document.getElementById("setting-cap-gib").value.trim();
  const payload = {
    root_folder_id: document.getElementById("setting-root-folder").value.trim(),
    primary_download_account: document.getElementById("setting-primary-account").value.trim(),
    // Untouched cap field: resend exact bytes at full precision (see
    // settingsCapOriginalBytes) instead of the rounded display value.
    account_storage_cap_gib: (settingsCapOriginalBytes !== null && capInput === settingsCapDisplayed)
      ? String(settingsCapOriginalBytes / 1073741824)
      : capInput,
    admin_password: document.getElementById("setting-admin-password").value,
    admin_domain_only: document.getElementById("setting-admin-domain-only").checked ? "true" : "false",
    client_id: document.getElementById("setting-client-id").value.trim(),
    client_secret: document.getElementById("setting-client-secret").value,
    redirect_uri: document.getElementById("setting-redirect-uri").value.trim(),
    backend_url: document.getElementById("setting-backend-url").value.trim(),
    auth_url: document.getElementById("setting-auth-url").value.trim()
  };

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Saving...";
  }
  blockedBtns.forEach((blocked) => { blocked.disabled = true; });

  // Echo the CAS token from the GET this form was loaded with, in every
  // shape the backend may check: If-Match header plus string body fields
  // (the settings body parser keeps only string values). Unknown fields
  // are ignored by older backends.
  const headers = {};
  if (settingsVersionToken !== null) {
    payload.settings_version = settingsVersionToken;
    payload.version = settingsVersionToken;
    payload.etag = settingsVersionToken;
    headers["If-Match"] = settingsVersionToken.startsWith('"')
      ? settingsVersionToken : '"' + settingsVersionToken + '"';
  }

  try {
    // Claimed synchronously with the guard above (no await between),
    // released in finally; runSecurityAction refuses to start while
    // a save is in flight, mirroring the guard at the top.
    settingsSaveInFlight = true;
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/settings",
      { method: "POST", headers, timeoutMs: 120000 }, payload,
      bothFactorsStepUpHint());
    // Stale session/form: drop the completion entirely — in
    // particular a 401 here must not clear a newer session.
    if (!saveCurrent()) return;
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    const data = await readJsonOrEmpty(res);
    if (!saveCurrent()) return;
    if (res.status === 409 || data.code === "settings_conflict") {
      const reload = await showConfirmDialog({
        title: "Settings changed elsewhere",
        message: "These settings were changed since you opened this form, so your edit was not saved (nothing was overwritten). Reload the current settings? Your unsaved edits here will be lost.",
        okText: "Reload settings"
      });
      // The confirm awaited: the session/form may have ended
      // under it, and reloading Settings then would repopulate
      // the signed-out (or a newer session's) panel.
      if (!saveCurrent()) return;
      if (reload) {
        closeSettingsModal(true);
        openSettingsModal();
      }
      return;
    }
    if (!res.ok) throw new Error(data.detail || "Failed to save settings.");
    captureSettingsVersion(res, data);
    applyEnvLockedSettings(data.env_locked);
    // Edits to env-locked fields are discarded server-side; say so
    // instead of letting "Settings saved." imply they applied. (The
    // fields are disabled when locked, so this fires when the lock
    // appeared after the form loaded, or the value was forced.)
    const discardedEnvLocked = Array.isArray(data.discarded_env_locked_fields)
      ? data.discarded_env_locked_fields : [];
    // The archive root may have moved; cached upload folder IDs belong
    // to the old tree.
    archiveFolderCache.clear();

    closeSettingsModal(true);
    mustChangePassword = false;
    dismissToastById("must-change-password-toast");
    toast("Settings saved.");
    const poolWarnings = surfacePoolReloadWarnings(data, toastSeqAtStart);
    if (discardedEnvLocked.length) {
      const labels = discardedEnvLocked.map((key) =>
        ENV_LOCKED_SETTINGS_FIELDS[key]?.label || key);
      toast("Not applied: " + labels.join(", ") +
        (labels.length === 1 ? " is" : " are") +
        " set by environment variable, so that edit was discarded. " +
        "Unset the variable and restart to change it in the panel.",
        "info", 7000);
    }
    if (data.reload_required) {
      toast("Reloading to apply the new URLs...", "info");
      // Pool warnings persist across the reload and re-show
      // after it (restorePersistedPoolWarnings); if session
      // storage is unavailable, hold the reload long enough to
      // read them first. The discarded-edit warning likewise
      // gets reading time. Epoch-checked at fire time: a
      // sign-out (and possible new sign-in) during the wait must
      // not be reloaded away. The sequence has moved on by
      // design (the save closed Settings), so only the epoch is
      // checked here.
      const poolWarningsPersisted = persistPoolWarningsForReload(poolWarnings);
      const reloadDelayMs = poolWarnings.length && !poolWarningsPersisted
        ? 15000
        : discardedEnvLocked.length ? 3500 : 900;
      setTimeout(() => {
        if (authEpochCurrent(epoch)) window.location.reload();
      }, reloadDelayMs);
      return;
    }
    // The archive root may have moved: restart browsing at the root.
    currentFolderId = null;
    folderHistory = [];
    // The old tree's displayed path must not be restored as the
    // title/history if the root reload fails (round 23).
    displayedFolderId = null;
    displayedFolderHistory = [];
    history.replaceState({ folderHistory: [], currentFolderId: null }, "");
    loadDirectory(null);
    if (!document.getElementById("storage-pool-pane")?.classList.contains("hidden")) {
      loadStoragePoolQuota(true);
    } else {
      // Includes the forced-change save: the banner/RAM pill
      // refresh from health, full quota waits for the Storage tab
      // (dirty, so opening it probes instead of reusing stale).
      markStorageQuotaDirty();
      updateRamPill(true);
    }
  } catch (err) {
    // No error toast into a signed-out/newer panel; the expiry
    // this save itself detected still reports.
    if (isUncertainError(err) && saveCurrent()) {
      // Ambiguous mutation (round 34): the server may have
      // applied the save before the response was lost. Do not
      // claim failure over a stale form: probe auth state (a
      // forced password change may now be complete), then
      // reload the form from the server and the listing, so
      // what is on screen is what is actually stored.
      try {
        const me = await apiFetch(AUTH_URL + "/api/auth/me",
          { timeoutMs: 15000 });
        if (saveCurrent() && me.ok) {
          const meData = await readJsonOrEmpty(me);
          if (saveCurrent()) {
            mustChangePassword = meData.must_change_password === true;
            if (!mustChangePassword) {
              dismissToastById("must-change-password-toast");
            }
          }
        }
      } catch (probeError) { /* form reload below still reconciles */ }
      if (saveCurrent()) {
        toast(uncertainLead(err, "Saving settings", "saving settings") + ": " +
          "the server may already have applied it. The form and listing " +
          "have been reloaded from the server — check them before saving again.",
          "error", 0, { persist: true });
        archiveFolderCache.clear();
        markStorageQuotaDirty();
        closeSettingsModal(true);
        if (mustChangePassword) {
          renderMustChangeDirectoryState();
          openSettingsModal("setting-admin-password");
        } else {
          loadDirectory(navigationFolderId());
          openSettingsModal();
        }
      }
    } else if (saveCurrent() || sessionExpired) {
      toast(err.message || "Failed to save settings.", "error");
    }
  } finally {
    settingsSaveInFlight = false;
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Save settings";
    }
    blockedBtns.forEach((blocked) => { blocked.disabled = false; });
  }
}

// Audit log (Settings): newest entries from GET /api/admin/audit, rendered
// with textContent only — details can contain account emails/file names.
// Audit entries render collapsed to the newest 5 so Settings stays
// short; "See more" expands to the full list, "Show less" folds back.
function renderAuditEntries(list, entries, expanded) {
  list.replaceChildren();
  const visible = expanded ? entries : entries.slice(0, 5);
  visible.forEach((entry) => {
    const row = document.createElement("div");
    row.className = "audit-row";
    const time = document.createElement("span");
    time.className = "audit-time";
    time.textContent = formatAuditTime(entry.time);
    if (entry.time) time.title = entry.time;
    const event = document.createElement("strong");
    event.className = "audit-event";
    event.textContent = entry.event || "";
    const detail = document.createElement("span");
    detail.className = "audit-detail";
    detail.textContent = (entry.detail || "") + (entry.ip ? " \u00b7 " + entry.ip : "");
    row.append(time, event, detail);
    list.appendChild(row);
  });
  if (entries.length > 5) {
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "btn audit-more-btn";
    toggle.textContent = expanded
      ? "Show less"
      : "See more (" + (entries.length - 5) + " more)";
    toggle.setAttribute("aria-expanded", expanded ? "true" : "false");
    toggle.addEventListener("click", () => {
      renderAuditEntries(list, entries, !expanded);
      // The re-render replaced this button; keep keyboard focus on
      // its successor instead of dropping it to <body>.
      list.querySelector(".audit-more-btn")?.focus();
    });
    list.appendChild(toggle);
  }
}

async function clearAuditLog() {
  if (!isAuthenticated || clearAuditInFlight) return;
  clearAuditInFlight = true;
  const clearBtn = document.getElementById("audit-clear-btn");
  // Keyboard focus (round 12): the button is disabled only after
  // the confirm, so the dialog can return focus to it; focus is
  // then parked on the stable Refresh button while the request
  // runs and restored to Clear log on settle. Disabling before
  // the confirm dropped focus to <body> for keyboard users.
  // Park based on where focus actually is, not the last input
  // modality (round 13): Tab to the button then clicking the
  // confirm with the mouse still returns focus to the invoker,
  // and disabling it then dropped focus to <body>.
  const keyboardFocus = document.activeElement === clearBtn;
  let parkedFocus = null;
  const epoch = authEpoch;
  // Release (round 39): idempotent, so the timeout path below
  // can free the in-flight guard, the disabled button and the
  // parked focus BEFORE awaiting the audit reload (up to
  // loadAuditLog's 30s timeout) instead of holding all three
  // hostage to it; the finally then no-ops. The uncertain
  // toast is still reworded after the reload, epoch-guarded.
  let clearAuditReleased = false;
  const releaseClearAudit = () => {
    if (clearAuditReleased) return;
    clearAuditReleased = true;
    clearAuditInFlight = false;
    if (clearBtn) {
      clearBtn.disabled = false;
      clearBtn.removeAttribute("aria-disabled");
      // Restore focus to the invoker unless the user deliberately
      // moved it elsewhere meanwhile — and only while this
      // session is still live and Settings is actually visible
      // (round 13): a reset/new session must not have focus
      // stolen into a hidden modal.
      if (keyboardFocus && parkedFocus && authEpochCurrent(epoch) &&
          !document.getElementById("settings-modal")
            ?.classList.contains("hidden") &&
          (document.activeElement === parkedFocus ||
           document.activeElement === document.body)) {
        clearBtn.focus({ preventScroll: true });
      }
    }
  };
  try {
    const ok = await showConfirmDialog({
      title: "Clear audit log",
      message: "Delete all audit log entries? This cannot be undone.",
      okText: "Clear log",
      danger: true
    });
    if (!ok || !authEpochCurrent(epoch)) return;
    if (keyboardFocus && document.activeElement === clearBtn) {
      parkedFocus = document.getElementById("audit-load-btn");
      parkedFocus?.focus({ preventScroll: true });
    }
    if (clearBtn) {
      clearBtn.disabled = true;
      clearBtn.setAttribute("aria-disabled", "true");
    }
    try {
      // Confirm-only (user decision round 10): no step-up proof.
      const res = await apiFetch(AUTH_URL + "/api/admin/audit",
        { method: "DELETE", timeoutMs: 60000 });
      if (!authEpochCurrent(epoch)) return;
      if (res.status === 401) { clearExpiredSession(); return; }
      if (!res.ok) {
        const data = await readJsonOrEmpty(res);
        if (!authEpochCurrent(epoch)) return;
        throw new Error(data.detail || "Failed to clear the audit log.");
      }
      toast("Audit log cleared.");
      // Round 40 low: a retry that succeeds while an
      // earlier timeout's reload is still running resolves
      // that uncertainty -- dismiss its persistent toast
      // instead of leaving it (reworded) beside the success.
      // The earlier invocation rewords only a still-connected
      // element, so dismissal also stops the reword.
      dismissToastById("clear-audit-uncertain-toast");
      // The backend leaves an audit_cleared entry as the fresh
      // log's first row; reload instead of showing an empty list.
      loadAuditLog();
    } catch (err) {
      if (isUncertainError(err) && authEpochCurrent(epoch)) {
        // Same uncertain pattern as delete/rename/move (round
        // 36): the clear may already have applied server-side,
        // so never claim plain failure — reload the log so the
        // admin sees what actually remains before retrying.
        // Round 38: the reload is awaited and the persistent
        // toast is then reworded in place; it used to claim
        // "being reloaded" forever, long after the reload had
        // landed or failed. It keeps its id and stays
        // persistent until the admin closes it, because the
        // uncertainty itself does not expire; if the admin
        // already closed it, it is not resurrected.
        toast(uncertainLead(err, "Clearing the audit log",
            "clearing the audit log") +
          ": it may already be cleared. The log is " +
          "being reloaded — check it before retrying.",
          "error", 0, { persist: true, id: "clear-audit-uncertain-toast" });
        // Capture this toast's element (round 39): releasing
        // the guard before the reload lets a second clear run
        // meanwhile, and its toast reuses the id — the reword
        // below must land only on THIS toast, and never
        // resurrect it if the admin already closed it.
        const uncertainToast = document
          .getElementById("clear-audit-uncertain-toast");
        releaseClearAudit();
        const reload = await loadAuditLog();
        if (authEpochCurrent(epoch) && uncertainToast?.isConnected &&
            document.getElementById("clear-audit-uncertain-toast") ===
              uncertainToast) {
          const body = uncertainToast
            .querySelector(".glass-toast-body");
          if (body) {
            body.textContent = uncertainLead(err,
                "Clearing the audit log", "clearing the audit log") +
              ": it may already be " +
              "cleared. " + (reload === "ok"
                ? "The log has been reloaded — check it before retrying."
                : reload === "superseded"
                  ? "Check the log before retrying."
                  : "Reloading the log failed — refresh it and " +
                    "check before retrying.");
          }
        }
      } else if (authEpochCurrent(epoch)) {
        toast(err.message || "Failed to clear the audit log.", "error");
      }
    }
  } finally {
    releaseClearAudit();
  }
}

// Returns "ok" when the log rendered, "superseded" when a
// newer load owns the list, "failed" otherwise (round 38:
// clearAuditLog's timeout toast rewords itself from this;
// other callers ignore it).
async function loadAuditLog() {
  const list = document.getElementById("audit-list");
  if (!list || !isAuthenticated) return "failed";
  if (mustChangePassword) {
    // The audit endpoint is gated until the password changes;
    // opening Settings must not fire a doomed load into it.
    auditSeq++;
    list.replaceChildren(createArchiveState(
      "Audit log is unavailable until the admin password is changed."));
    return "failed";
  }
  const seq = ++auditSeq;
  list.replaceChildren(createArchiveState("Reading audit log"));
  try {
    const res = await apiFetch(AUTH_URL + "/api/admin/audit", { timeoutMs: 30000 });
    if (seq !== auditSeq) return "superseded";
    if (res.status === 401) {
      clearExpiredSession();
      return "failed";
    }
    const data = await readJsonOrEmpty(res);
    if (seq !== auditSeq) return "superseded";
    if (!res.ok) throw new Error(data.detail || "Failed to load the audit log.");
    const entries = Array.isArray(data.entries) ? data.entries : [];
    list.replaceChildren();
    if (entries.length === 0) {
      list.appendChild(createArchiveState("No audit entries yet"));
      return "ok";
    }
    renderAuditEntries(list, entries.slice(0, 50), false);
    return "ok";
  } catch (err) {
    if (seq !== auditSeq) return "superseded";
    list.replaceChildren(createArchiveState(err.message || "Failed to load the audit log.", true));
    return "failed";
  }
}

// One in-flight download per file: a double-click minted two
// tickets and started two downloads of the same file.
const downloadingFileIds = new Set();
async function downloadAdminFile(file) {
  const downloadKey = String(file?.id ?? "");
  if (downloadingFileIds.has(downloadKey)) {
    toast("That download is already starting.", "info");
    return;
  }
  downloadingFileIds.add(downloadKey);
  toast("Preparing download: " + (file?.name || "file"), "info", 1500);
  // Epoch captured before the ticket request (round 18): if the
  // session ended (logout/expiry/revocation) while the ticket was
  // being minted, the download must not start into the signed-out
  // panel, a stale 401 must not clear a newer session, and no
  // error toast lands there either.
  const epoch = authEpoch;
  let sessionExpired = false;
  try {
    const res = await apiFetch(API_URL + downloadPathFor(file) + "/ticket", {
      method: "POST",
      timeoutMs: 30000
    });
    if (!authEpochCurrent(epoch)) return;
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) {
      const data = await readJsonOrEmpty(res);
      if (!authEpochCurrent(epoch)) return;
      throw new Error(data.detail || "Failed to download file.");
    }

    const data = await readJsonOrEmpty(res);
    if (!authEpochCurrent(epoch)) return;
    if (!data.ticket) throw new Error("Failed to authorize download.");

    const link = document.createElement("a");
    const downloadUrl = new URL(BACKEND_URL + downloadPathFor(file));
    downloadUrl.searchParams.set("ticket", data.ticket);
    link.href = downloadUrl;
    document.body.appendChild(link);
    // Final check immediately before the click; nothing awaits
    // between it and link.click(), so the epoch cannot change
    // in between.
    if (!authEpochCurrent(epoch)) {
      link.remove();
      return;
    }
    link.click();
    link.remove();
  } catch (err) {
    if (authEpochCurrent(epoch) || sessionExpired) {
      toast(err.message || "Failed to download file.", "error");
    }
  } finally {
    downloadingFileIds.delete(downloadKey);
  }
}

// Directory table ARIA bookkeeping: aria-rowcount must cover
// rows not yet rendered by the chunked renderer (plus header,
// parent, section, show-more/truncated and retry rows), and the
// columns CSS hides on narrow screens (LAST MODIFIED / OWNER at
// <=860px) must leave the accessibility tree too, or
// screen-reader table navigation announces columns that are not
// on screen. ACTION is NOT hidden at <=640px (round 34): its
// cells wrap to a second row and stay visible, so its header
// stays in the accessibility tree too (CSS makes it
// visually-hidden only) and aria-colcount stays 4 on narrow
// screens (TYPE/NAME/SIZE/ACTION). New rows stamp aria-hidden
// at creation (createAdminDirectoryRow); a breakpoint change
// re-stamps the rows already rendered.
const directoryNarrowMql = window.matchMedia("(max-width: 860px)");
function syncDirectoryTableAria(updateCells = false) {
  const frame = document.querySelector(".directory-frame");
  const list = document.getElementById("directory-list");
  if (!frame || !list) return;
  const narrow = directoryNarrowMql.matches;
  const head = document.getElementById("directory-head");
  head?.querySelectorAll("span").forEach((span, index) => {
    const hidden = narrow && (index === 2 || index === 4);
    if (hidden) span.setAttribute("aria-hidden", "true");
    else span.removeAttribute("aria-hidden");
  });
  // State rows span the visible columns only.
  list.querySelectorAll(".state-cell[aria-colspan]").forEach((cell) => {
    cell.setAttribute("aria-colspan", narrow ? "4" : "6");
  });
  if (updateCells) {
    list.querySelectorAll(".date-cell, .owner-cell").forEach((cell) => {
      if (narrow) cell.setAttribute("aria-hidden", "true");
      else cell.removeAttribute("aria-hidden");
    });
  }
  frame.setAttribute("aria-colcount", narrow ? "4" : "6");
  let rows;
  // A state row replacing the listing (must-change gate) has no
  // directory rows on screen even though currentListing may
  // still hold the previous folder: count what is displayed.
  if (currentListing && list.querySelector(".directory-row")) {
    const remaining = currentListing.files.length -
      (currentListing.rendered || 0);
    rows = 1 + (currentListing.isRoot ? 0 : 1) +
      currentListing.files.length +
      (currentListing.mixed ? 2 : 0) +
      (currentListing.files.length === 0 ? 1
        : (remaining > 0 || currentListing.truncated) ? 1 : 0) +
      (list.querySelector(".load-error-row") ? 1 : 0);
  } else {
    rows = 1 + list.children.length;
  }
  frame.setAttribute("aria-rowcount", String(rows));
}
directoryNarrowMql.addEventListener?.("change",
  () => syncDirectoryTableAria(true));
syncDirectoryTableAria(true);

// Rows carry data-action/data-id/data-index and one delegated
// listener on #directory-list dispatches them (see
// handleDirectoryListClick): no per-row listeners to build or
// garbage-collect in large folders.
function createAdminDirectoryRow(file, index) {
  const row = document.createElement("article");
  row.className = "directory-row";
  row.setAttribute("role", "row");
  const typeCell = createArchiveCell("type-cell");
  const icon = createArchiveIcon(file.is_folder ? "folder" : "file");
  typeCell.appendChild(icon);
  const nameCell = createArchiveCell("name-cell");

  if (file.is_folder) {
    const button = document.createElement("button");
    button.className = "folder-button";
    button.type = "button";
    button.textContent = file.name;
    button.title = file.name;
    button.setAttribute("aria-label", "Open folder " + file.name);
    button.dataset.action = "open-folder";
    button.dataset.id = file.id;
    button.dataset.index = String(index);
    nameCell.appendChild(button);
  } else {
    const button = document.createElement("button");
    button.className = "folder-button";
    button.type = "button";
    button.textContent = file.name;
    button.title = file.name;
    button.setAttribute("aria-label", "Download " + file.name);
    button.dataset.action = "download";
    button.dataset.id = file.id;
    button.dataset.index = String(index);
    nameCell.appendChild(button);
  }

  const dateCell = createArchiveCell("date-cell");
  if (directoryNarrowMql.matches) dateCell.setAttribute("aria-hidden", "true");
  dateCell.textContent = formatArchiveDate(file.modified_time);
  const sizeCell = createArchiveCell("size-cell");
  sizeCell.textContent = file.is_folder ? "—" : formatBytes(file.size);
  row.append(typeCell, nameCell, dateCell, sizeCell);

  if (isAuthenticated) {
    const ownerCell = createArchiveCell("owner-cell");
    if (directoryNarrowMql.matches) ownerCell.setAttribute("aria-hidden", "true");
    ownerCell.textContent = file.owner || "—";
    ownerCell.title = file.owner || "Owner unavailable";
    const actionCell = createArchiveCell("action-cell");
    const actionGroup = document.createElement("div");
    actionGroup.className = "row-action-group";

    if (!file.is_folder && isPreviewable(file)) {
      // Four action buttons wrap to two lines in the fitted
      // ACTION track; the class sizes the content-visibility
      // placeholder to the real two-line height (round 10).
      row.classList.add("has-preview");
      const previewButton = document.createElement("button");
      previewButton.className = "row-action-btn";
      previewButton.type = "button";
      previewButton.textContent = "Preview";
      previewButton.setAttribute("aria-label", "Preview " + file.name);
      previewButton.dataset.action = "preview";
      previewButton.dataset.id = file.id;
      previewButton.dataset.index = String(index);
      actionGroup.appendChild(previewButton);
    }

    const renameButton = document.createElement("button");
    renameButton.className = "row-action-btn";
    renameButton.type = "button";
    renameButton.textContent = "Rename";
    renameButton.setAttribute("aria-label", "Rename " + file.name);
    renameButton.dataset.action = "rename";
    renameButton.dataset.id = file.id;
    renameButton.dataset.index = String(index);
    actionGroup.appendChild(renameButton);

    const moveButton = document.createElement("button");
    moveButton.className = "row-action-btn";
    moveButton.type = "button";
    moveButton.textContent = "Move";
    moveButton.setAttribute("aria-label", "Move " + file.name);
    moveButton.dataset.action = "move";
    moveButton.dataset.id = file.id;
    moveButton.dataset.index = String(index);
    actionGroup.appendChild(moveButton);

    const deleteButton = document.createElement("button");
    deleteButton.className = "btn-delete";
    deleteButton.type = "button";
    deleteButton.textContent = "Delete";
    deleteButton.setAttribute("aria-label", "Delete " + file.name);
    deleteButton.dataset.action = "delete";
    deleteButton.dataset.id = file.id;
    deleteButton.dataset.index = String(index);
    actionGroup.appendChild(deleteButton);

    actionCell.appendChild(actionGroup);
    row.append(ownerCell, actionCell);
  }
  if (deletingFileIds.has(String(file.id))) markRowDeleting(row);
  return row;
}

// markRowDeleting shows a row whose permanent delete is in flight
// (round 11): dimmed, every button disabled. The delegated click
// handler also refuses actions for deleting ids, covering rows
// rendered before the delete started.
function markRowDeleting(row) {
  row.classList.add("row-deleting");
  row.setAttribute("aria-busy", "true");
  row.querySelectorAll("button").forEach((button) => {
    button.disabled = true;
    button.setAttribute("aria-disabled", "true");
  });
}

function unmarkDeletingRows(fileId) {
  document.querySelectorAll(
    '#directory-list button[data-id="' + CSS.escape(String(fileId)) + '"]'
  ).forEach((button) => {
    const row = button.closest(".directory-row");
    if (!row) return;
    row.classList.remove("row-deleting");
    row.removeAttribute("aria-busy");
    button.disabled = false;
    button.removeAttribute("aria-disabled");
  });
}

function syncDeletingRows(fileId) {
  document.querySelectorAll(
    '#directory-list button[data-id="' + CSS.escape(String(fileId)) + '"]'
  ).forEach((button) => {
    const row = button.closest(".directory-row");
    if (row) markRowDeleting(row);
  });
}

// parkDeleteFocus (round 12): disabling the deleting row drops
// keyboard focus to <body>. Before that, move focus to the next
// row's Delete button (or the previous row's, the parent row, or
// the current breadcrumb). On success the reload's focus-preserve
// then lands on that successor row; on failure deleteItem
// refocuses the invoker. Returns the element focus was parked
// on, or null when focus was not in the deleting row.
function parkDeleteFocus(fileId) {
  const active = document.activeElement;
  const row = active?.closest?.(".directory-row");
  if (!row || !row.querySelector(
      'button[data-id="' + CSS.escape(String(fileId)) + '"]')) {
    return null;
  }
  const rows = Array.from(
    document.querySelectorAll("#directory-list .directory-row"));
  const index = rows.indexOf(row);
  const candidates = [
    ...rows.slice(index + 1),
    ...rows.slice(0, index).reverse()
  ];
  for (const candidate of candidates) {
    const btn = candidate.querySelector(
      'button[data-action="delete"]:not(:disabled)') ||
      candidate.querySelector("button:not(:disabled)");
    if (btn && !deletingFileIds.has(String(btn.dataset.id || ""))) {
      btn.focus({ preventScroll: true });
      return btn;
    }
  }
  const crumb = document.querySelector(
    '#archive-title button[aria-current="page"]') ||
    document.querySelector("#archive-title button:last-child");
  if (crumb) {
    crumb.focus({ preventScroll: true });
    return crumb;
  }
  return null;
}

function createAdminParentRow() {
  const row = document.createElement("article");
  row.className = "directory-row parent-row";
  row.setAttribute("role", "row");
  const typeCell = createArchiveCell("type-cell");
  typeCell.appendChild(createArchiveIcon("folder"));
  const nameCell = createArchiveCell("name-cell");
  const button = document.createElement("button");
  button.className = "folder-button";
  button.type = "button";
  button.textContent = "\u2190 Back";
  button.setAttribute("aria-label", "Back to parent folder");
  button.dataset.action = "parent";
  nameCell.appendChild(button);
  const dateCell = createArchiveCell("date-cell");
  if (directoryNarrowMql.matches) dateCell.setAttribute("aria-hidden", "true");
  dateCell.textContent = "";
  const sizeCell = createArchiveCell("size-cell");
  sizeCell.textContent = "—";
  row.append(typeCell, nameCell, dateCell, sizeCell);
  if (isAuthenticated) {
    const ownerCell = createArchiveCell("owner-cell");
    if (directoryNarrowMql.matches) ownerCell.setAttribute("aria-hidden", "true");
    row.append(ownerCell, createArchiveCell("action-cell"));
  }
  return row;
}

// Load-failure row with a retry action (round 6): a transient
// reload failure keeps the previous listing (see loadDirectory)
// and offers an explicit retry of the folder that failed,
// instead of replacing everything with a dead error state.
function createDirectoryRetryRow(message, folderId) {
  const row = createArchiveState(message, true, true);
  row.classList.add("load-error-row");
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-compact";
  btn.textContent = "Retry";
  btn.dataset.action = "retry-load";
  btn.dataset.folderId = folderId || "";
  (row.querySelector(".state-cell") || row).appendChild(btn);
  return row;
}

// Render at most this many rows at a time: a folder with thousands of
// entries (the API returns up to its own cap) would otherwise build
// thousands of DOM rows with buttons/listeners in one jank-heavy pass.
const DIRECTORY_RENDER_PAGE = 200;

function appendDirectoryChunk() {
  const directoryList = document.getElementById("directory-list");
  if (!directoryList || !currentListing) return null;
  currentListing.showMoreRow?.remove();
  currentListing.showMoreRow = null;
  currentListing.truncatedRow?.remove();
  currentListing.truncatedRow = null;
  const start = currentListing.rendered || 0;
  const end = Math.min(start + DIRECTORY_RENDER_PAGE,
    currentListing.files.length);
  // Build the whole chunk off-DOM and append once: per-row
  // appendChild into the live list churned layout 200x per chunk.
  const fragment = document.createDocumentFragment();
  let firstNewRow = null;
  for (let index = start; index < end; index++) {
    const file = currentListing.files[index];
    if (currentListing.mixed) {
      const section = file.is_folder ? "Folders" : "Files";
      if (currentListing.section !== section) {
        currentListing.section = section;
        const sec = document.createElement("div");
        sec.className = "sec-row";
        sec.setAttribute("role", "row");
        const secCell = document.createElement("div");
        secCell.className = "state-cell";
        secCell.setAttribute("role", "cell");
        secCell.setAttribute("aria-colspan", "6");
        secCell.textContent = section;
        sec.appendChild(secCell);
        fragment.appendChild(sec);
      }
    }
    const row = createAdminDirectoryRow(file, index);
    if (!firstNewRow) firstNewRow = row;
    fragment.appendChild(row);
  }
  currentListing.rendered = end;
  const remaining = currentListing.files.length - currentListing.rendered;
  if (remaining > 0) {
    const row = document.createElement("div");
    row.className = "state-row show-more-row";
    row.setAttribute("role", "row");
    const cell = document.createElement("div");
    cell.className = "state-cell";
    cell.setAttribute("role", "cell");
    cell.setAttribute("aria-colspan", "6");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-compact";
    btn.textContent = "Show more (" + remaining + " remaining)";
    btn.dataset.action = "show-more";
    cell.appendChild(btn);
    row.appendChild(cell);
    currentListing.showMoreRow = row;
    fragment.appendChild(row);
  } else if (currentListing.truncated) {
    const note = createArchiveState(
      currentListing.truncatedReason === "error" || currentListing.truncatedReason === "timeout"
        ? "Showing " + currentListing.files.length +
          " items \u2014 loading the rest failed. Reload to try again."
        : "Showing the first " + currentListing.files.length +
          " items \u2014 this folder has more. Split it into subfolders to see the rest.",
      false, true);
    note.classList.add("truncated-row");
    currentListing.truncatedRow = note;
    fragment.appendChild(note);
  }
  directoryList.appendChild(fragment);
  syncDirectoryTableAria();
  return firstNewRow;
}

// Delegated directory actions. The file object is recovered by
// index into currentListing and verified against data-id, so a
// stale row kept on screen during a reload (aria-busy) can never
// act on a different item than the one it labels.
function handleDirectoryListClick(event) {
  const button = event.target.closest?.("button[data-action]");
  const directoryList = document.getElementById("directory-list");
  if (!button || !directoryList?.contains(button)) return;
  const action = button.dataset.action;
  // Pending guard (round 6): rows kept on screen during a reload
  // are display-only. Acting on them corrupted history lineage
  // (double-click folder -> .../X/X, parent row during A->B
  // history.back() to A) and mutated/downloaded stale items.
  // The list is also inert while busy; this guard covers
  // keyboard activation and browsers without inert.
  if (pendingFolderLoad || directoryList.getAttribute("aria-busy") === "true") return;
  if (action === "retry-load") {
    loadDirectory(button.dataset.folderId || null);
    return;
  }
  if (action === "parent") {
    handleParentNavigation();
    return;
  }
  if (action === "show-more") {
    const firstNewRow = appendDirectoryChunk();
    // The clicked button was just replaced: move focus to the
    // next Show more (or the first new row) instead of dropping
    // it to <body>, and scroll it into view — the first new row
    // is a full page below the old button (round 9).
    const next = directoryList.querySelector(".show-more-row button") ||
      firstNewRow?.querySelector("button");
    if (next) {
      next.focus({ preventScroll: true });
      try { next.scrollIntoView({ block: "nearest", behavior: "instant" }); }
      catch (error) { next.scrollIntoView(); }
    }
    return;
  }
  const file = currentListing?.files?.[Number(button.dataset.index)];
  if (!file || String(file.id) !== button.dataset.id) return;
  // Row is being permanently deleted: no open/download/preview/
  // rename/move/second delete until it settles (round 11).
  if (deletingFileIds.has(String(file.id))) return;
  if (action === "open-folder") {
    folderHistory.push({ id: navigationFolderId(), name: file.name });
    history.pushState({ folderHistory: folderHistory.map((entry) => ({ ...entry })), currentFolderId: file.id }, "");
    loadDirectory(file.id);
  } else if (action === "download") {
    downloadAdminFile(file);
  } else if (action === "preview") {
    previewFile(file);
  } else if (action === "rename") {
    showRenameModal(file);
  } else if (action === "move") {
    showMoveModal(file);
  } else if (action === "delete") {
    deleteItem(file.id, file.name, file.is_folder);
  }
}

function renderDirectory(preserve = null) {
  const directoryList = document.getElementById("directory-list");
  if (!directoryList || !currentListing) return;
  const listing = currentListing;
  const renderToken = ++directoryRenderSeq;
  listing.renderToken = renderToken;
  directoryList.replaceChildren();
  if (!listing.isRoot) directoryList.appendChild(createAdminParentRow());
  listing.rendered = 0;
  listing.section = null;
  if (listing.files.length === 0) {
    directoryList.appendChild(createArchiveState("This directory is empty", false, true));
    syncDirectoryTableAria();
  } else {
    // Computed once per listing, not per chunk.
    listing.mixed = listing.files.some((f) => f.is_folder) &&
      listing.files.some((f) => !f.is_folder);
    appendDirectoryChunk();
  }
  const restoreFocusScroll = () => {
    listing.rendering = false;
    if (currentListing === listing) {
      directoryList.setAttribute("aria-busy", "false");
      syncBreadcrumbBusy();
    }
    preserve?.cleanup?.();
    if (activeDirectoryPreserve === preserve) activeDirectoryPreserve = null;
    if (!preserve || currentListing !== listing) return;
    // Conditional restore (round 7): never steal focus/scroll
    // from a user who moved on during the load — another tab,
    // another control, or a deliberate scroll.
    const filesVisible = !document.getElementById("file-manager-pane")
      ?.classList.contains("hidden");
    if (!filesVisible || preserve.interacted) return;
    const active = document.activeElement;
    const focusFree = !active || active === document.body ||
      directoryList.contains(active);
    if (preserve.focusAction && focusFree) {
      let target = null;
      if (preserve.sameFolder) {
        const selector = preserve.focusId
          ? 'button[data-action="' + preserve.focusAction + '"][data-id="' +
            CSS.escape(preserve.focusId) + '"]'
          : 'button[data-action="' + preserve.focusAction + '"]';
        target = directoryList.querySelector(selector);
      }
      // Navigation / retry / deleted item: land on the parent
      // row or first row action instead of <body>.
      target = target ||
        directoryList.querySelector('button[data-action="parent"]') ||
        directoryList.querySelector(".directory-row button, .show-more-row button");
      if (target) {
        target.focus({ preventScroll: true });
        // Navigation/retry focus must be visible, not a page
        // above the scroll position the old folder left
        // (round 9). Same-folder restore scrolls below instead.
        if (!preserve.sameFolder) {
          try {
            target.scrollIntoView({ block: "nearest", behavior: "instant" });
          } catch (error) { target.scrollIntoView(); }
        }
      }
    }
    if (preserve.sameFolder && preserve.scrollY != null) {
      // No deliberate scroll intent was recorded during the
      // load (interacted checked above), so any scroll delta is
      // the list collapsing/expanding under replaceChildren:
      // restore the depth the admin was at.
      // Instant, not the stylesheet's smooth scroll (M6).
      try {
        window.scrollTo({ top: preserve.scrollY, left: 0, behavior: "instant" });
      } catch (error) {
        window.scrollTo(0, preserve.scrollY);
      }
    }
  };
  // Same-folder reload: restore how many rows were shown, so
  // scroll depth after Show-more survives. Huge restores are
  // chunked across animation frames instead of building
  // thousands of rows in one synchronous pass (round 7 perf);
  // focus/scroll restore waits for the rows to exist.
  const target = preserve?.sameFolder
    ? Math.min(preserve.rendered || 0, listing.files.length) : 0;
  if (target <= listing.rendered + DIRECTORY_RENDER_PAGE) {
    while (listing.rendered < target) appendDirectoryChunk();
    restoreFocusScroll();
    return;
  }
  // Busy until the chunked render finishes (round 8 M7): the
  // delegation guard keys off aria-busy, so Show-more/rows
  // cannot be acted on (or focus-stolen by a chunk replacing
  // the focused Show-more row) mid-restore.
  listing.rendering = true;
  directoryList.setAttribute("aria-busy", "true");
  syncBreadcrumbBusy();
  if (preserve) preserve.renderPending = true;
  const step = () => {
    if (currentListing !== listing || renderToken !== directoryRenderSeq) {
      // Superseded: the newer render owns listing.rendering.
      if (preserve) preserve.renderPending = false;
      return;
    }
    // Two chunks per frame: fast enough to feel instant, slow
    // enough to keep input/scroll responsive.
    appendDirectoryChunk();
    if (listing.rendered < target) appendDirectoryChunk();
    if (listing.rendered < target) scheduleStep();
    else {
      if (preserve) preserve.renderPending = false;
      restoreFocusScroll();
    }
  };
  // rAF pauses in a hidden tab, which would strand aria-busy;
  // fall back to a timer there (round 9).
  const scheduleStep = () => {
    if (document.hidden) setTimeout(step, 0);
    else requestAnimationFrame(step);
  };
  scheduleStep();
}

async function loadDirectory(folderId = null) {
  // A new load supersedes any pending preserve restore and any
  // chunked render chain still appending the old listing.
  directoryRenderSeq++;
  if (currentListing) currentListing.rendering = false;
  activeDirectoryPreserve?.cleanup?.();
  activeDirectoryPreserve = null;
  if (isAuthenticated && mustChangePassword) {
    // Every directory load is gated until the password changes
    // (popstate, tab round-trips, reloads after operations):
    // keep the must-change state row instead of firing a doomed
    // fetch that replaces it with a load error. Invalidate any
    // in-flight load and clear its pending target.
    directorySeq++;
    directoryAbortController?.abort();
    directoryAbortController = null;
    pendingFolderId = null;
    pendingFolderLoad = false;
    directoryLoadFailed = false;
    renderMustChangeDirectoryState();
    return;
  }
  const seq = ++directorySeq;
  // Record the pending target before any await (round 22), so
  // popstate, folder creation and upload submitted during the
  // load act on this folder. A superseding load overwrites it;
  // only the latest load's finally (or resetAuthedUi) clears it.
  pendingFolderId = folderId || null;
  pendingFolderLoad = true;
  // The error display (if any) is being replaced by this load;
  // a failure below re-flags it (round 23). Clearing here keeps
  // popstate to the pending target a no-op while it runs.
  directoryLoadFailed = false;
  const directoryList = document.getElementById("directory-list");
  const itemCount = document.getElementById("item-count");
  // Supersede any in-flight directory fetch: aborting it means a
  // stale listing is neither downloaded nor JSON-parsed, and the
  // server-side walk can stop (round 6).
  directoryAbortController?.abort();
  const abortController = new AbortController();
  directoryAbortController = abortController;
  // Capture focus/scroll/rendered-count for a same-folder reload
  // BEFORE inert drops focus; renderDirectory restores them.
  const activeButton = document.activeElement?.closest?.("button[data-action]");
  const focusInList = !!(activeButton && directoryList.contains(activeButton));
  const sameFolder = !!currentListing &&
    ((folderId || null) === displayedFolderId ||
     (!folderId && currentListing.isRoot && displayedFolderHistory.length === 0));
  const preserve = (sameFolder || focusInList)
    ? {
        sameFolder,
        rendered: currentListing?.rendered || 0,
        scrollY: window.scrollY,
        focusAction: focusInList && lastInputWasKeyboard
          ? activeButton.dataset.action : null,
        focusId: focusInList && lastInputWasKeyboard
          ? activeButton.dataset.id || null : null,
        // Set by deliberate scroll/tab intent during the load;
        // restore then leaves focus/scroll alone (round 7).
        interacted: false
      }
    : null;
  if (preserve) {
    const markInteracted = () => { preserve.interacted = true; };
    window.addEventListener("wheel", markInteracted, { passive: true });
    window.addEventListener("touchmove", markInteracted, { passive: true });
    window.addEventListener("pointerdown", markInteracted, true);
    document.addEventListener("keydown", markInteracted, true);
    // Listeners live until restoreFocusScroll runs (chunked
    // rAF restore can outlive the load's finally); the timeout
    // is the backstop for superseded loads.
    preserve.cleanup = () => {
      window.removeEventListener("wheel", markInteracted);
      window.removeEventListener("touchmove", markInteracted);
      window.removeEventListener("pointerdown", markInteracted, true);
      document.removeEventListener("keydown", markInteracted, true);
      preserve.cleanup = null;
      if (activeDirectoryPreserve === preserve) activeDirectoryPreserve = null;
    };
    // Superseding load: the previous preserve's restore will
    // never run, so its listeners end here. No fixed timeout:
    // a slow load / hidden-tab chunked render keeps recording
    // intent until restore or supersession (round 8 M6).
    activeDirectoryPreserve?.cleanup?.();
    activeDirectoryPreserve = preserve;
  }
  // Keep the previous listing on screen (aria-busy) while the
  // reload runs: replacing it with a placeholder flickered and
  // lost scroll position/focus on every post-operation reload.
  // Only a list with no real rows yet gets the placeholder.
  // Kept rows are inert + delegation-guarded until it lands.
  if (!directoryList.querySelector(".directory-row")) {
    directoryList.replaceChildren(createArchiveState("Reading archive index", false, true));
  }
  directoryList.setAttribute("aria-busy", "true");
  syncBreadcrumbBusy();
  directoryList.inert = true;
  itemCount.textContent = "Syncing";

  try {
    const url = new URL(API_URL + "/api/files");
    if (folderId) url.searchParams.set("folder_id", folderId);
    if (!isAuthenticated) {
      // Reconcile with the displayed state like the failure
      // branch below (round 24): a reload in folder B with an
      // expired session adopted B's path from history.state
      // before this load, and returning without reconciling
      // left folderHistory describing B while nothing was
      // displayed — sign-in then loaded the root and titled it
      // with B's path, poisoning displayedFolderHistory so the
      // next folder opened under "B / …". The sign-in display
      // shows no folder, so the path/title go back to the
      // displayed state (empty on a fresh page); handleLogin
      // also resets the history entry to the root.
      folderHistory = displayedFolderHistory.map((entry) => ({ ...entry }));
      renderDirectoryTitle(displayedFolderHistory);
      preserve?.cleanup?.();
      directoryList.replaceChildren(createArchiveState("Sign in to open the admin panel", false, true));
      itemCount.textContent = "Auth required";
      return;
    }
    const res = await apiFetch(url, {
      signal: abortController.signal, timeoutMs: 45000
    });
    const data = await readJsonOrEmpty(res);
    if (seq !== directorySeq) return; // superseded by navigation/logout
    if (res.status === 401 && isAuthenticated) {
      preserve?.cleanup?.();
      clearExpiredSession();
      toast("Your admin session expired. Sign in again.", "error");
      directoryList.replaceChildren(createArchiveState("Sign in to open the admin panel", false, true));
      itemCount.textContent = "Auth required";
      return;
    }
    if (!res.ok) throw new Error(data.detail || "Failed to load this directory.");

    currentFolderId = data.current_folder || null;
    // This folder/path is now what is displayed (round 23):
    // record it so a later failed navigation can reconcile
    // folderHistory/title back to it and popstate can tell the
    // display apart from the history entry.
    displayedFolderId = currentFolderId;
    displayedFolderHistory = folderHistory.map((entry) => ({ ...entry }));
    renderDirectoryTitle();

    if (data.message) {
      preserve?.cleanup?.();
      currentListing = null;
      directoryList.replaceChildren();
      if (!data.is_root) directoryList.appendChild(createAdminParentRow());
      directoryList.appendChild(createArchiveState(data.message, false, true));
      itemCount.textContent = "Unavailable";
      return;
    }

    const files = Array.isArray(data.files) ? data.files : [];
    currentListing = { files, isRoot: !!data.is_root, truncated: !!data.truncated, truncatedReason: data.truncated_reason || "" };
    directoryList.inert = false;
    renderDirectory(preserve);
    itemCount.textContent = files.length + (files.length === 1 ? " Item" : " Items") + (data.truncated ? "+" : "");
  } catch (err) {
    if (seq !== directorySeq || err?.name === "AbortError") return;
    // Reconcile with the displayed state (round 23):
    // currentFolderId still names the folder being left, so
    // folderHistory/title go back to that folder's path instead
    // of describing the folder that failed — otherwise a
    // post-create/upload reload of the old folder is titled
    // with the failed folder's path. The error display itself
    // is flagged so popstate reloads rather than comparing
    // equal to the folder being left and doing nothing. The
    // browser entry still describes the failed folder; Back/
    // Forward re-adopts its path in popstate.
    directoryLoadFailed = true;
    folderHistory = displayedFolderHistory.map((entry) => ({ ...entry }));
    renderDirectoryTitle(displayedFolderHistory);
    directoryList.inert = false;
    const message = err.message || "Failed to load the archive.";
    if (currentListing && directoryList.querySelector(".directory-row")) {
      // Keep the listing the admin was looking at (round 6): a
      // transient reload failure must not discard it. The retry
      // row targets the folder that failed; the kept rows act on
      // the displayed folder again (pending guard lifts with
      // aria-busy in finally).
      directoryList.querySelector(".load-error-row")?.remove();
      directoryList.prepend(createDirectoryRetryRow(message, folderId));
      const count = currentListing.files.length;
      itemCount.textContent = count + (count === 1 ? " Item" : " Items") +
        (currentListing.truncated ? "+" : "");
    } else {
      currentListing = null;
      directoryList.replaceChildren();
      if (displayedFolderHistory.length > 0 || displayedFolderId) {
        directoryList.appendChild(createAdminParentRow());
      }
      directoryList.appendChild(createDirectoryRetryRow(message, folderId));
      itemCount.textContent = "Load error";
    }
    // Keyboard user whose focus was in the list (or dropped to
    // <body> by inert) lands on Retry, not the top of the page.
    if (preserve?.focusAction && !preserve.interacted &&
        (!document.activeElement || document.activeElement === document.body ||
         directoryList.contains(document.activeElement))) {
      const retryBtn = directoryList.querySelector(".load-error-row button");
      if (retryBtn) {
        retryBtn.focus({ preventScroll: true });
        try { retryBtn.scrollIntoView({ block: "nearest", behavior: "instant" }); }
        catch (error) { retryBtn.scrollIntoView(); }
      }
    }
    preserve?.cleanup?.();
  } finally {
    if (seq === directorySeq) {
      pendingFolderId = null;
      pendingFolderLoad = false;
      if (directoryAbortController === abortController) {
        directoryAbortController = null;
      }
      directoryList.inert = false;
      // Chunked preserve render still appending: stay busy
      // until restoreFocusScroll clears it (round 8 M7).
      directoryList.setAttribute("aria-busy",
        currentListing?.rendering ? "true" : "false");
      syncBreadcrumbBusy();
      syncDirectoryTableAria();
      if (preserve && !preserve.renderPending) preserve.cleanup?.();
    }
  }
}

function handleParentNavigation() {
  // history.back() only when the current entry actually
  // describes the folder being shown/navigated to (round 24).
  // After a failed navigation to B from A, the browser entry
  // still describes B while the display is A; a create/upload
  // reload then re-renders A (with its parent row) under B's
  // entry, and an unconditional back() landed on A's entry,
  // where popstate compared equal and no-oped — the first
  // parent click was dead. On an entry/display mismatch, pop
  // folderHistory and load the parent directly instead. In
  // the normal case the entry matches and back() keeps
  // Back/Forward consistent with the parent row.
  const state = history.state;
  if (state && state.folderHistory && state.folderHistory.length > 0 &&
      (state.currentFolderId || null) === navigationFolderId()) {
    history.back();
    return;
  }
  if (folderHistory.length > 0) {
    const prev = folderHistory.pop();
    // The current browser entry does not describe the folder
    // being left (that is why back() was not used), so replace
    // it with the parent being loaded: leaving it in place made
    // Back land on a child folder and Forward describe a folder
    // the panel was not showing. Replacing keeps the stack
    // ordered — Back goes to the entry before the mismatched
    // one, Forward returns here.
    try {
      history.replaceState({
        folderHistory: folderHistory.map((entry) => ({ ...entry })),
        currentFolderId: prev.id || null
      }, "");
    } catch (error) {}
    loadDirectory(prev.id);
    return;
  }
  // No recorded path (e.g. the panel was reloaded straight into
  // a subfolder whose history entry carried no path): the
  // parent ID is unknown, so the row must not be dead — go to
  // the root, replacing the entry the same way.
  try {
    history.replaceState({ folderHistory: [], currentFolderId: null }, "");
  } catch (error) {}
  loadDirectory(null);
}

const FORMAT_BYTES_SIZES = ["Bytes", "KB", "MB", "GB", "TB", "PB"];
function formatBytes(bytes, decimals = 2) {
  const n = Number(bytes);
  if (bytes == null || !Number.isFinite(n) || n < 0) return "—";
  if (n === 0) return "0 Bytes";
  const k = 1024, dm = decimals < 0 ? 0 : decimals;
  const sizes = FORMAT_BYTES_SIZES;
  const i = Math.min(sizes.length - 1, Math.max(0, Math.floor(Math.log(n) / Math.log(k))));
  return parseFloat((n / Math.pow(k, i)).toFixed(dm)) + " " + sizes[i];
}

// finiteNumber coerces API quota fields; non-numeric/NaN becomes 0 so
// storage math can never render "NaN% used" or a NaN-width progress bar.
function finiteNumber(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

// Multi-file / folder upload queue (admin)
let archiveUploadQueue = [];
let archiveUploading = false;
let archiveUploadDone = 0;
let archiveUploadFailed = 0;
let archiveEmptyDirsCreated = 0;
let archiveUploadUncertain = 0; // subset of failed: may already be stored
let activeUploadXhr = null; // in-flight upload, aborted on logout/reset
let uploadLoopSeq = 0; // invalidates a superseded queue loop's cleanup
let currentUploadLoopId = 0;
let uploadCancelAllLoopId = 0; // loop whose queue Cancel all stopped

// Leaving mid-upload kills the transfer and the queue with no
// resume: warn, but only while an upload is actually running
// or queued (never for a merely selected file). The same
// warning covers the other long/destructive operations
// (round 34): a permanent delete, a security action (backup
// export/import, TOTP, revoke — securityActionInFlight spans
// its confirm/passphrase prompts too, which is the safe side
// to err on), and a settings save. Leaving mid-delete can
// leave a folder tree partially deleted with nobody watching
// the result.
window.addEventListener("beforeunload", (event) => {
  if (archiveUploading || archiveUploadQueue.length ||
      deletingFileIds.size > 0 || securityActionInFlight ||
      settingsSaveInFlight) {
    event.preventDefault();
    event.returnValue = "";
  }
});

function syncUploadCancelButtons(visible = archiveUploading) {
  const cancelBtn = document.getElementById("upload-cancel-btn");
  cancelBtn?.classList.toggle("hidden", !visible);
  // Single-file cancel only aborts an in-flight transfer; during
  // 429/folder-create backoff there is none, so disable it instead
  // of leaving a visible button that silently does nothing.
  if (cancelBtn) {
    cancelBtn.disabled = !activeUploadXhr;
    cancelBtn.title = activeUploadXhr
      ? "Cancel the file currently uploading"
      : "No file is transferring right now; use Cancel all to stop the queue";
  }
  document.getElementById("upload-cancel-all-btn")?.classList.toggle("hidden", !visible);
}

// Explicit loopId required: defaulting to the running upload loop
// let unrelated callers (manual folder creation) be cancelled by
// an upload Cancel all they had nothing to do with.
function uploadCancelAllRequested(loopId) {
  return loopId !== 0 && uploadCancelAllLoopId === loopId;
}

function cancelAllUploads() {
  if (!archiveUploading && !archiveUploadQueue.length) return;
  // Mark only the running loop: files submitted after this click
  // are a new intent and start once the current loop settles.
  uploadCancelAllLoopId = currentUploadLoopId;
  archiveUploadQueue.length = 0;
  updateArchiveQueueStatus("canceling uploads");
  if (activeUploadXhr) {
    try { activeUploadXhr.abort(); } catch (error) {}
  }
  toast("Upload queue canceled.", "info");
}
const archiveFolderCache = new Map(); // parentId\nname -> {id, at}
const FOLDER_CACHE_TTL_MS = 10 * 60 * 1000;
// Folder-create retry budget, sized against the server: one request
// may wait up to 30s for the find-or-create slot
// (folderCreateWaitTimeout) and the holder may then hold it for up
// to 30s total (single recheck+find+create deadline,
// folderCreateCallTimeout), answering 503 folder_create_busy with
// Retry-After: 5 when the wait expires. Retrying for ~2 minutes
// total therefore covers several queued creations; a fixed small
// attempt count gave up while the queue was still legitimately
// draining.
const FOLDER_CREATE_RETRY_BUDGET_MS = 120 * 1000;

// Folder-cache invalidation: cached IDs go stale when a folder is
// renamed/moved/trashed or the archive root changes; without this an
// upload could silently land in a renamed-away or trashed folder (or
// fail against a dead ID) until reload.
function invalidateFolderCacheKey(parentId, name) {
  archiveFolderCache.delete((parentId || "root") + "\n" + name);
}

function invalidateFolderCacheForId(folderId) {
  if (!folderId) return;
  for (const [key, entry] of archiveFolderCache) {
    if (entry.id === folderId || key.startsWith(folderId + "\n")) {
      archiveFolderCache.delete(key);
    }
  }
}

function seedFolderCache(parentId, name, folderId) {
  if (folderId) {
    archiveFolderCache.set((parentId || "root") + "\n" + name, { id: folderId, at: Date.now() });
  }
}
let pendingArchiveSelection = [];
// Empty directories from a dropped folder, as relative paths.
// The folder picker (webkitdirectory) never exposes empty
// directories, so only drops can fill this; handleUpload queues
// them for explicit creation or they would silently vanish.
let pendingEmptyDirs = [];
// Drop-walk generation: a slow folder walk must not overwrite a
// newer selection (second drop, or a picker choice) when it
// finally lands. Every new selection source bumps this; a walk
// that finds its generation stale drops its result untouched.
let dropWalkSeq = 0;
// Walkers awaiting a FileSystemEntry callback race it against
// this generation's cancellation (round 35): entry.file /
// readEntries callbacks that never return used to strand the
// walk's workers forever — cancel only bumped the seq, which a
// stuck await never observes. Every bump resolves the waiters
// registered by walks from earlier generations.
let dropWalkCancelWaiters = [];
function bumpDropWalkSeq() {
  dropWalkSeq++;
  const waiters = dropWalkCancelWaiters;
  dropWalkCancelWaiters = [];
  waiters.forEach((resolve) => resolve());
  return dropWalkSeq;
}
// Hard cap on one drop (files + folders, round 34): the walk
// used to build a promise per entry and unbounded result
// arrays, so dropping a 100k-file tree could hang/OOM the tab
// with no way to cancel. Over the cap the whole drop is
// refused with a message — never silently truncated, which
// would upload a partial tree the admin thinks is complete.
const MAX_DROP_ENTRIES = 20000;
// Per-callback timeout for the drop walk (round 39): an
// entry.file/readEntries callback that never returns used to
// strand its worker until the admin hit Cancel. 60s per
// callback is deliberately generous — a local entry normally
// answers in milliseconds and even a slow removable or
// network-backed folder answers a batch in seconds — so only
// a callback that is never coming back hits it. A timeout
// fails the whole walk with an honest message and selects
// nothing; it never presents a partial walk as complete.
const DROP_WALK_CALLBACK_TIMEOUT_MS = 60000;
// One refusal for every selection source (round 35): the file/
// folder pickers used to accept unbounded selections the drop
// path refused. Same cap, nothing selected — but the wording
// names the actual source (round 36): a picker refusal used to
// say "That drop…". The picker cap also counts files only:
// webkitdirectory exposes no folder entries (and no empty
// folders at all — see the upload-card note), so its message
// must not claim folders were counted.
function toastSelectionTooLarge(source) {
  const isDrop = source === "drop";
  toast("That " + (isDrop ? "drop" : "selection") +
    " contains more than " +
    MAX_DROP_ENTRIES.toLocaleString("en") +
    (isDrop ? " files and folders" : " files") +
    ", so nothing was selected. " +
    (isDrop ? "Drop" : "Select") + " it in smaller batches.",
    "error", 0, { persist: true });
}
function rejectOversizedPickerSelection(input) {
  // Clear both inputs: the rejected pick must not linger as a
  // change-event-dead value, and the previous source's files
  // must not resurface under the reset label.
  input.value = "";
  const fileInput = document.getElementById("file-input");
  const folderInput = document.getElementById("folder-input");
  if (fileInput) fileInput.value = "";
  if (folderInput) folderInput.value = "";
  resetFileLabel();
  toastSelectionTooLarge("selection");
}
let activeDropWalkSeq = 0; // seq that owns the cancel button
function syncDropWalkCancelButton(visible, seq = activeDropWalkSeq) {
  if (visible) activeDropWalkSeq = seq;
  else if (seq !== activeDropWalkSeq) return; // a newer walk owns it
  document.getElementById("drop-walk-cancel-btn")
    ?.classList.toggle("hidden", !visible);
}

function updateFileLabel(input) {
  bumpDropWalkSeq();
  syncDropWalkCancelButton(false);
  pendingEmptyDirs = [];
  const label = document.getElementById("file-input-label");
  const dropzone = document.getElementById("upload-dropzone");
  if (!input.files || input.files.length === 0) {
    resetFileLabel();
    pendingArchiveSelection = [];
    return;
  }
  if (input.files.length > MAX_DROP_ENTRIES) {
    rejectOversizedPickerSelection(input);
    return;
  }
  pendingArchiveSelection = Array.from(input.files).map((file) => ({
    file,
    relativePath: file.webkitRelativePath || file.name
  }));
  if (label) {
    label.textContent = input.files.length === 1
      ? input.files[0].name
      : `${input.files.length} files selected`;
  }
  if (dropzone) dropzone.classList.add("has-files");
  // clear folder input so submit uses latest selection source
  const folderInput = document.getElementById("folder-input");
  if (folderInput) folderInput.value = "";
  syncUploadSubmitButton();
}

function updateFolderLabel(input) {
  bumpDropWalkSeq();
  syncDropWalkCancelButton(false);
  // Platform limit (round 36): webkitdirectory only ever lists
  // files, so empty folders in a picked tree silently vanish —
  // there is nothing here to detect or queue. The upload card
  // says so in the UI; dropping the folder instead walks real
  // entries and preserves empty folders via pendingEmptyDirs.
  pendingEmptyDirs = [];
  const label = document.getElementById("file-input-label");
  const dropzone = document.getElementById("upload-dropzone");
  if (!input.files || input.files.length === 0) {
    resetFileLabel();
    pendingArchiveSelection = [];
    return;
  }
  if (input.files.length > MAX_DROP_ENTRIES) {
    rejectOversizedPickerSelection(input);
    return;
  }
  pendingArchiveSelection = Array.from(input.files).map((file) => ({
    file,
    relativePath: file.webkitRelativePath || file.name
  }));
  if (label) {
    const top = (input.files[0].webkitRelativePath || input.files[0].name).split("/")[0];
    label.textContent = `Folder: ${top} (${input.files.length} file${input.files.length === 1 ? "" : "s"})`;
  }
  if (dropzone) dropzone.classList.add("has-files");
  const fileInput = document.getElementById("file-input");
  if (fileInput) fileInput.value = "";
  syncUploadSubmitButton();
}

function syncUploadSubmitButton() {
  const btn = document.getElementById("start-upload-btn");
  if (btn) {
    btn.disabled = pendingArchiveSelection.length === 0 &&
      pendingEmptyDirs.length === 0;
  }
}

function resetFileLabel() {
  bumpDropWalkSeq();
  syncDropWalkCancelButton(false);
  const label = document.getElementById("file-input-label");
  const dropzone = document.getElementById("upload-dropzone");
  if (label) label.textContent = "Drop files here or choose from disk";
  if (dropzone) dropzone.classList.remove("has-files");
  pendingArchiveSelection = [];
  pendingEmptyDirs = [];
  syncUploadSubmitButton();
}

// collectDroppedEntries walks dropped FileSystemEntry objects
// (webkitGetAsEntry) into selection items with relative paths,
// mirroring what the folder picker produces via
// webkitRelativePath, so dropped folders upload with their
// structure instead of as one empty placeholder File (which is
// what dataTransfer.files holds for a directory — uploading it
// created a bogus empty file). Directory readers return entries
// in batches, so readEntries is called until it yields none.
// A directory with no children at all is recorded in
// walk.emptyDirs (its ancestors are created as part of its
// chain, so only truly empty leaves need recording); a
// directory whose read failed is not recorded — creating a
// folder that may not be empty would misrepresent the drop.
//
// Bounded (round 34): a fixed pool of 8 workers pulls from one
// explicit stack — no promise per entry, no recursive
// Promise.all — and walk.countEntry() enforces MAX_DROP_ENTRIES
// on every entry seen (the stack itself can therefore never
// hold more than the cap). Cancellation/supersession is the
// dropWalkSeq check: workers stop taking new entries and the
// caller drops the partial result untouched.
async function collectDroppedEntries(entries, walk) {
  const stack = entries.map((entry) => ({ entry, prefix: "" }));
  let active = 0;
  // First worker failure stops the walk (round 38):
  // Promise.all used to reject on the first throw while the
  // other workers kept walking — and writing the progress
  // label — after the drop handler's catch had already
  // reset that label. This flag plus allSettled below mean
  // collectDroppedEntries only settles once every worker has
  // stopped, so the catch's reset is final.
  let failed = false;
  const walkAlive = () => !failed && walk.isCurrent() && !walk.tooLarge;
  let waiters = [];
  const notify = () => {
    const waiting = waiters;
    waiters = [];
    waiting.forEach((resolve) => resolve());
  };
  // Callback race (round 35): a file/readEntries callback that
  // never returns must not strand its worker. Cancellation —
  // supersession/cancel via bumpDropWalkSeq, or the entry cap
  // below — resolves the race as a failed read; the seq/tooLarge
  // checks then drop the partial walk untouched. Round 39 adds
  // the per-callback timeout (DROP_WALK_CALLBACK_TIMEOUT_MS):
  // it resolves as the CALLBACK_TIMEOUT sentinel, which the
  // caller turns into a thrown failure — the worker catch then
  // stops the pool via cancelWalk/allSettled exactly like any
  // other walk failure, and the drop handler reports the
  // timeout and selects nothing. A callback that answers late,
  // after cancel or timeout settled the race, resolves a
  // settled promise and changes nothing.
  let cancelWalk;
  const walkCancelled = new Promise((resolve) => {
    cancelWalk = resolve;
    dropWalkCancelWaiters.push(resolve);
  });
  const CALLBACK_TIMEOUT = Symbol("drop-walk-callback-timeout");
  const raceCallback = (invoke) => {
    let timer = null;
    const timedOut = new Promise((resolve) => {
      timer = setTimeout(() => resolve(CALLBACK_TIMEOUT),
        DROP_WALK_CALLBACK_TIMEOUT_MS);
    });
    return Promise.race([
      new Promise((resolve) => {
        // Sync-throw guard (round 37): entry.file/readEntries/
        // createReader can throw synchronously in some browsers
        // instead of calling the error callback; resolve as a
        // failed read (null) like the error callback does.
        try { invoke(resolve); } catch (err) { resolve(null); }
      }),
      walkCancelled.then(() => null),
      timedOut
    ]).finally(() => clearTimeout(timer));
  };
  const entryFile = (entry) => raceCallback((resolve) => {
    entry.file((file) => resolve(file), () => resolve(null));
  });
  const readBatch = (reader) => raceCallback((resolve) => {
    reader.readEntries(
      (batch) => resolve(batch),
      () => resolve(null));
  });
  const callbackTimeoutError = () => {
    const err = new Error("drop walk callback timed out");
    err.dropWalkTimeout = true;
    return err;
  };
  const process = async ({ entry, prefix }) => {
    if (!entry || !walkAlive()) return;
    if (entry.isFile) {
      const file = await entryFile(entry);
      if (file === CALLBACK_TIMEOUT) throw callbackTimeoutError();
      if (file && walkAlive()) {
        walk.items.push({ file, relativePath: prefix + file.name });
        walk.onProgress();
      }
      return;
    }
    if (!entry.isDirectory) return;
    const dirPath = prefix + entry.name;
    let reader;
    try {
      reader = entry.createReader();
    } catch (err) {
      // Unreadable directory: record nothing, exactly like a
      // readEntries failure below (round 37).
      return;
    }
    let sawChild = false;
    let readFailed = false;
    for (;;) {
      if (!walkAlive()) return;
      const batch = await readBatch(reader);
      if (batch === CALLBACK_TIMEOUT) throw callbackTimeoutError();
      if (batch === null) { readFailed = true; break; }
      if (!batch.length) break;
      sawChild = true;
      for (const child of batch) {
        if (!walk.countEntry()) {
          stack.length = 0;
          cancelWalk(); // unstrand workers stuck in callbacks
          notify();
          return;
        }
        stack.push({ entry: child, prefix: dirPath + "/" });
      }
      notify();
    }
    if (!sawChild && !readFailed && walkAlive()) {
      walk.emptyDirs.push(dirPath);
    }
  };
  const worker = async () => {
    for (;;) {
      if (!walkAlive()) return;
      const job = stack.pop();
      if (!job) {
        if (active === 0) { notify(); return; }
        await new Promise((resolve) => waiters.push(resolve));
        continue;
      }
      active++;
      try {
        await process(job);
      } catch (err) {
        // Stop the rest of the pool (round 38): cancelWalk
        // unstrands workers awaiting entry callbacks, the
        // notify in finally wakes workers awaiting jobs, and
        // the failed flag keeps both from taking new work or
        // writing the label. Rethrown for allSettled below.
        if (!failed) {
          failed = true;
          cancelWalk();
        }
        throw err;
      } finally { active--; notify(); }
    }
  };
  try {
    // allSettled, not all (round 38): the first throw must
    // not orphan the other workers (see the failed flag
    // above). Every worker stops first, then the first
    // failure is rethrown to the drop handler's catch.
    const results = await Promise.allSettled(
      Array.from({ length: 8 }, () => worker()));
    const rejected = results.find((r) => r.status === "rejected");
    if (rejected) throw rejected.reason;
  } finally {
    // Deregister this walk's cancel waiter (round 36): walks
    // that finish normally used to leave their resolve closure
    // in dropWalkCancelWaiters until the next bump, so repeated
    // drops accumulated dead waiters (and kept each walk's
    // promise chain reachable) for no reason.
    dropWalkCancelWaiters =
      dropWalkCancelWaiters.filter((resolve) => resolve !== cancelWalk);
  }
}

function initDropzone() {
  const dz = document.getElementById("upload-dropzone");
  if (!dz) return;
  document.getElementById("drop-walk-cancel-btn")
    ?.addEventListener("click", () => {
      // Supersede the walk: its workers stop and its partial
      // result is dropped by the seq check in the drop handler.
      resetFileLabel();
      toast("Reading the dropped folder was canceled.", "info");
    });
  ["dragenter", "dragover"].forEach(evt => {
    dz.addEventListener(evt, (e) => {
      e.preventDefault(); e.stopPropagation();
      if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
      dz.classList.add("drag-over");
    });
  });
  ["dragleave", "drop"].forEach(evt => {
    dz.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); dz.classList.remove("drag-over"); });
  });
  dz.addEventListener("drop", async (e) => {
    const transfer = e.dataTransfer;
    if (!transfer) return;
    // Entries must be captured synchronously: the DataTransfer
    // is neutered once the drop handler returns.
    const entries = [];
    const looseFiles = [];
    let sawDirectory = false;
    for (const item of Array.from(transfer.items || [])) {
      if (item.kind !== "file") continue;
      const entry = typeof item.webkitGetAsEntry === "function"
        ? item.webkitGetAsEntry() : null;
      if (entry) {
        if (entry.isDirectory) sawDirectory = true;
        entries.push(entry);
      } else {
        const file = typeof item.getAsFile === "function" ? item.getAsFile() : null;
        if (file) looseFiles.push(file);
      }
    }
    const hasFallbackFiles = !entries.length && !looseFiles.length &&
      transfer.files && transfer.files.length;
    if (!entries.length && !looseFiles.length && !hasFallbackFiles) {
      return; // e.g. dropped text: keep the current selection
    }
    // This drop supersedes any walk/selection before it. Clear
    // the pending selection up front so Start upload cannot
    // submit the previous selection while the walk runs; a
    // newer drop or picker choice bumps dropWalkSeq again and
    // this walk then drops its result without touching the UI.
    const seq = bumpDropWalkSeq();
    const epoch = authEpoch;
    pendingArchiveSelection = [];
    pendingEmptyDirs = [];
    syncUploadSubmitButton();
    const label = document.getElementById("file-input-label");
    if (label && entries.length) {
      // Status for the whole walk (round 39), file-only drops
      // included: with the per-callback timeout a stuck walk
      // can sit here up to a minute, and the label plus the
      // cancel button are what say it is still reading.
      label.textContent = sawDirectory
        ? "Reading dropped folder\u2026"
        : "Reading dropped files\u2026";
    }
    let items = looseFiles.map((file) => ({ file, relativePath: file.name }));
    const emptyDirs = [];
    let dropTooLarge = items.length + entries.length > MAX_DROP_ENTRIES;
    if (entries.length && !dropTooLarge) {
      const walk = {
        items,
        emptyDirs,
        tooLarge: false,
        seen: items.length + entries.length,
        countEntry() {
          if (++this.seen > MAX_DROP_ENTRIES) {
            this.tooLarge = true;
            return false;
          }
          return true;
        },
        isCurrent: () => seq === dropWalkSeq,
        onProgress: () => {
          if (label && seq === dropWalkSeq && items.length % 100 === 0) {
            // Round 40 low: match the initial label -- a
            // file-only drop of >=100 files used to flip
            // to "Reading dropped folder…" mid-walk.
            label.textContent = (sawDirectory
              ? "Reading dropped folder\u2026 ("
              : "Reading dropped files\u2026 (") +
              items.length + " files found)";
          }
        }
      };
      syncDropWalkCancelButton(true, seq);
      try {
        await collectDroppedEntries(entries, walk);
      } catch (err) {
        // Last-resort containment (round 37): any walk throw
        // that escapes the per-entry guards must not strand
        // the "Reading dropped folder…" label or reject the
        // drop handler unhandled. A superseded walk touches
        // nothing — the newer selection owns the label.
        if (seq === dropWalkSeq) {
          if (epoch === authEpoch && isAuthenticated) {
            toast(err?.dropWalkTimeout
              ? "Reading the drop timed out — the browser stopped " +
                "responding for one entry, so nothing was selected. " +
                "Try dropping it again, in smaller batches if it " +
                "keeps happening."
              : "Reading the dropped folder failed. " +
                "Try dropping it again.", "error");
          }
          resetFileLabel();
        }
        return;
      } finally {
        syncDropWalkCancelButton(false, seq);
      }
      dropTooLarge = walk.tooLarge;
    } else if (hasFallbackFiles) {
      // No entry API (older browser): plain files only. A
      // dropped directory surfaces here as a zero-byte,
      // typeless File; never queue that as an upload.
      if (transfer.files.length > MAX_DROP_ENTRIES) {
        dropTooLarge = true;
      } else {
        items = Array.from(transfer.files)
          .filter((file) => !(file.size === 0 && file.type === ""))
          .map((file) => ({ file, relativePath: file.name }));
        sawDirectory = items.length !== transfer.files.length;
      }
    }
    if (seq !== dropWalkSeq) return; // superseded by a newer selection
    // Signed out while a large folder was being walked: the
    // selection belongs to the dead session, drop it.
    if (epoch !== authEpoch || !isAuthenticated) return;
    if (dropTooLarge) {
      toastSelectionTooLarge("drop");
      resetFileLabel();
      return;
    }
    if (!items.length && !emptyDirs.length) {
      toast(sawDirectory
        ? "That folder contained no files to upload."
        : "Nothing uploadable was dropped.", "error");
      resetFileLabel();
      return;
    }
    // Parents before children, duplicates out: creation order
    // for the empty-folder queue items in handleUpload.
    const uniqueEmptyDirs = Array.from(new Set(emptyDirs)).sort((a, b) =>
      a.split("/").length - b.split("/").length || a.localeCompare(b));
    pendingArchiveSelection = items;
    pendingEmptyDirs = uniqueEmptyDirs;
    if (label) {
      const parts = [];
      if (items.length) {
        parts.push(items.length === 1
          ? items[0].relativePath
          : items.length + " files selected");
      }
      if (uniqueEmptyDirs.length) {
        parts.push(uniqueEmptyDirs.length + " empty folder" +
          (uniqueEmptyDirs.length === 1 ? "" : "s") +
          (items.length ? "" : " selected"));
      }
      label.textContent = parts.join(" + ");
    }
    dz.classList.add("has-files");
    // The pending selection is the source now; clear both
    // inputs so a stale picker selection cannot shadow it.
    const fileInput = document.getElementById("file-input");
    if (fileInput) fileInput.value = "";
    const folderInput = document.getElementById("folder-input");
    if (folderInput) folderInput.value = "";
    syncUploadSubmitButton();
  });
}

function normalizeArchiveRelPath(relPath, fileName) {
  const raw = (relPath || fileName || "").replace(/\\/g, "/").replace(/^\/+/, "");
  const parts = raw.split("/").filter(Boolean);
  if (!parts.length) return { dirs: [], fileName: fileName || "file" };
  const name = parts.pop();
  return { dirs: parts, fileName: name || fileName || "file" };
}

function updateArchiveQueueStatus(extra = "") {
  const el = document.getElementById("upload-queue-status");
  if (!el) return;
  const total = archiveUploadDone + archiveUploadFailed + archiveUploadQueue.length + (archiveUploading ? 1 : 0);
  const current = archiveUploadDone + archiveUploadFailed +
    archiveEmptyDirsCreated + (archiveUploading ? 1 : 0);
  const base = total > 0
    ? `Queue: ${current}/${total}` + (archiveUploadFailed ? ` · failed ${archiveUploadFailed}` : "")
    : "";
  el.textContent = [base, extra].filter(Boolean).join(" · ");
}

function parseRetryAfterMs(value, fallbackMs) {
  const seconds = Number(value);
  if (Number.isFinite(seconds) && seconds > 0) {
    return Math.min(Math.max(seconds, 1), 60) * 1000;
  }
  const when = Date.parse(value || "");
  if (Number.isFinite(when)) {
    return Math.min(Math.max(when - Date.now(), 1000), 60000);
  }
  return fallbackMs;
}

// Abortable sleep for 429/folder-create backoff: resolves false
// when the session ended (logout/expiry) or the caller's own
// cancel predicate fires. Only upload callers pass a predicate
// (their loop's Cancel all); manual folder creation passes none,
// so cancelling uploads cannot abort it.
function sleepUnlessSignedOut(ms, epoch, shouldCancel = null) {
  return new Promise((resolve) => {
    const started = Date.now();
    const tick = () => {
      if (epoch !== authEpoch || !isAuthenticated || (shouldCancel && shouldCancel())) {
        resolve(false); return;
      }
      const left = ms - (Date.now() - started);
      if (left <= 0) { resolve(true); return; }
      setTimeout(tick, Math.min(left, 250));
    };
    tick();
  });
}

async function ensureArchiveFolder(parentId, name, uploadLoopId = 0) {
  const parentKey = parentId || "root";
  const cacheKey = parentKey + "\n" + name;
  const cached = archiveFolderCache.get(cacheKey);
  if (cached && Date.now() - cached.at < FOLDER_CACHE_TTL_MS) return cached.id;
  if (cached) archiveFolderCache.delete(cacheKey);

  // Find-or-create on the server, so retrying a 429 (rate limit) or
  // a 503 folder_create_busy (another creation holds the slot)
  // cannot create a duplicate folder. Other 503s (no account
  // connected) are not retried.
  const epoch = authEpoch;
  const retryDeadline = Date.now() + FOLDER_CREATE_RETRY_BUDGET_MS;
  for (let attempt = 0; ; attempt++) {
    const formData = new FormData();
    formData.append("name", name);
    if (parentId) formData.append("parent_id", parentId);
    const res = await apiFetch(API_URL + "/api/folder", {
      method: "POST",
      body: formData,
      timeoutMs: 90000 // server-side creation queue, see handleCreateFolder
    });
    const data = await readJsonOrEmpty(res);
    const busy = res.status === 503 && data.code === "folder_create_busy";
    if ((res.status === 429 || busy) && Date.now() < retryDeadline) {
      // A sign-out/reset during the request cleared the queue
      // status (and the folder cache below): a late busy answer
      // must not write into the signed-out or a newer session's
      // queue (round 23, mirroring handleCreateFolder). The
      // upload loop observes the epoch change and stops.
      if (!authEpochCurrent(epoch)) {
        throw new Error("Signed out while waiting to retry.");
      }
      const waitMs = Math.min(
        parseRetryAfterMs(res.headers.get("Retry-After"),
          Math.min(2000 * 2 ** attempt, 16000)),
        Math.max(retryDeadline - Date.now(), 0));
      updateArchiveQueueStatus((busy ? "folder creation busy" : "rate limited") +
        ", retrying folder in " + Math.ceil(waitMs / 1000) + "s");
      if (!await sleepUnlessSignedOut(waitMs, epoch,
          uploadLoopId ? () => uploadCancelAllRequested(uploadLoopId) : null)) {
        throw new Error(uploadCancelAllRequested(uploadLoopId)
          ? "Upload canceled." : "Signed out while waiting to retry.");
      }
      continue;
    }
    if (!res.ok || !data.folder || !data.folder.id) {
      const err = new Error(data.detail || ('Failed to create folder "' + name + '"'));
      err.status = res.status;
      err.code = data.code || null;
      throw err;
    }
    // Seed the cache only for the session that asked
    // (round 23): resetAuthedUi cleared it on sign-out/reset,
    // and a late success re-seeding the dead session's folder
    // ID let the next sign-in reuse it for the cache TTL
    // without a server find-or-create. The ID is still
    // returned; the upload loop's epoch check stops it from
    // uploading under a newer session, so the queue ends
    // instead of hanging.
    if (authEpochCurrent(epoch)) {
      archiveFolderCache.set(cacheKey, { id: data.folder.id, at: Date.now() });
    }
    return data.folder.id;
  }
}

// ensureArchiveFolderChain creates dirs parent-first under the
// destination via the find-or-create /api/folder endpoint (the
// same one manual creation and file uploads use, with its
// cache), returning the deepest folder id.
async function ensureArchiveFolderChain(dirs, destinationFolderId, uploadLoopId = 0) {
  let parentId = destinationFolderId || null;
  for (const dir of dirs) {
    // Cancel all stops between nested folders too, not only
    // during a folder-create backoff sleep: without this check
    // the whole remaining chain was still created.
    if (uploadCancelAllRequested(uploadLoopId)) {
      throw new Error("Upload canceled.");
    }
    parentId = await ensureArchiveFolder(parentId, dir, uploadLoopId);
  }
  return parentId;
}

async function resolveArchiveUploadFolderId(relativePath, fileName, destinationFolderId = navigationFolderId(), uploadLoopId = 0) {
  const { dirs } = normalizeArchiveRelPath(relativePath, fileName);
  return ensureArchiveFolderChain(dirs, destinationFolderId, uploadLoopId);
}

function uploadSingleArchiveFile(file, folderId) {
  return new Promise((resolve) => {
    const formData = new FormData();
    if (folderId) formData.append("folder_id", folderId);
    formData.append("file", file);

    const progressContainer = document.getElementById("upload-progress-container");
    const progressFill = document.getElementById("upload-progress-fill");
    const progressBar = document.getElementById("upload-progress-bar");
    const progressPercent = document.getElementById("upload-percentage");
    const progressFilename = document.getElementById("upload-filename");
    const progressSpeed = document.getElementById("upload-speed");
    const progressTarget = document.getElementById("upload-target-drive");
    syncUploadCancelButtons(true);

    progressContainer.classList.remove("hidden");
    progressFilename.textContent = file.name;
    progressPercent.textContent = "0%";
    progressPercent.style.color = "";
    progressFill.style.width = "0%";
    progressFill.style.backgroundColor = "";
    progressBar?.setAttribute("aria-valuenow", "0");
    progressBar?.removeAttribute("aria-valuetext");
    progressSpeed.textContent = "0 MB/s";
    progressTarget.textContent = "Connecting to server...";

    const xhr = new XMLHttpRequest();
    let startTime = Date.now();
    // Stall detection instead of a tight total timeout: a large
    // file on a slow link may legitimately take hours, but two
    // minutes without a single progress byte means the connection
    // is dead and the queue would hang forever. Once the body is
    // fully sent, the server is relaying to Google Drive with no
    // progress events at all, so that phase gets a size-scaled
    // budget (at least 15 minutes, then 2 MiB/s) instead of a
    // flat cap that false-canceled large legitimate relays. A
    // generous xhr.timeout is only a backstop.
    let lastLoaded = 0;
    let lastProgressAt = Date.now();
    let bodySent = false;
    let stalled = false;
    const relayLimitMs = Math.max(15 * 60 * 1000,
      Math.ceil((Number(file.size) || 0) / (2 * 1024 * 1024)) * 1000);
    const stallTimer = setInterval(() => {
      const limitMs = bodySent ? relayLimitMs : 120 * 1000;
      if (Date.now() - lastProgressAt > limitMs) {
        stalled = true;
        try { xhr.abort(); } catch (error) {}
      }
    }, 5000);
    xhr.timeout = 6 * 60 * 60 * 1000;

    // The upload-load event is the reliable "body fully sent"
    // signal even when no final 100% progress event fires.
    xhr.upload.addEventListener("load", () => {
      if (!bodySent) {
        bodySent = true;
        lastProgressAt = Date.now();
      }
    });
    // Progress DOM writes are throttled to one render per 100ms
    // (and only when the rounded percent moved): progress events
    // can fire far more often than the eye or layout needs, and
    // each render wrote width/text/aria. A trailing timer lands
    // the latest suppressed value; 100% renders immediately.
    // Stall tracking above stays per-event.
    let lastProgressRenderAt = 0;
    let lastRenderedPercent = -1;
    let pendingProgress = null;
    let progressRenderTimer = null;
    const renderUploadProgress = (percentage, loaded) => {
      lastProgressRenderAt = Date.now();
      lastRenderedPercent = percentage;
      pendingProgress = null;
      if (percentage === 100) {
        progressFill.style.width = "100%";
        progressPercent.textContent = "Processing...";
        progressBar?.setAttribute("aria-valuenow", "100");
        progressBar?.setAttribute("aria-valuetext", "Upload received. Processing on Google Drive.");
        progressSpeed.textContent = "Uploading from VPS to Google Drive...";
        progressTarget.textContent = "Connecting to storage pool...";
      } else {
        progressFill.style.width = percentage + "%";
        progressPercent.textContent = percentage + "%";
        progressBar?.setAttribute("aria-valuenow", String(percentage));
        const elapsedSeconds = (Date.now() - startTime) / 1000;
        if (elapsedSeconds > 0) {
          const speedMB = (loaded / (1024 * 1024)) / elapsedSeconds;
          progressSpeed.textContent = speedMB.toFixed(1) + " MB/s";
        }
        progressTarget.textContent = "Uploading to VPS server...";
      }
    };
    xhr.upload.addEventListener("progress", (e) => {
      if (e.loaded !== lastLoaded) {
        lastLoaded = e.loaded;
        lastProgressAt = Date.now();
      }
      if (!e.lengthComputable) return;
      const percentage = Math.round((e.loaded / e.total) * 100);
      if (percentage === 100 && !bodySent) {
        bodySent = true;
        lastProgressAt = Date.now();
      }
      if (percentage === lastRenderedPercent) return;
      const waitMs = 100 - (Date.now() - lastProgressRenderAt);
      if (percentage === 100 || waitMs <= 0) {
        if (progressRenderTimer) {
          clearTimeout(progressRenderTimer);
          progressRenderTimer = null;
        }
        renderUploadProgress(percentage, e.loaded);
        return;
      }
      pendingProgress = { percentage, loaded: e.loaded };
      if (!progressRenderTimer) {
        progressRenderTimer = setTimeout(() => {
          progressRenderTimer = null;
          if (pendingProgress) {
            renderUploadProgress(pendingProgress.percentage, pendingProgress.loaded);
          }
        }, waitMs);
      }
    });

    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearInterval(stallTimer);
      if (progressRenderTimer) clearTimeout(progressRenderTimer);
      pendingProgress = null;
      // Null the active transfer BEFORE syncing the buttons:
      // sync reads activeUploadXhr to enable/disable single
      // Cancel, so syncing first left it enabled through the
      // following backoff with nothing transferring.
      if (activeUploadXhr === xhr) activeUploadXhr = null;
      // Keep Cancel/Cancel all visible through backoff and the
      // gap between files; the queue loop hides them at the end.
      syncUploadCancelButtons(archiveUploading);
      resolve(result);
    };
    xhr.addEventListener("load", () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        let data = {};
        try { data = JSON.parse(xhr.responseText); } catch (e) {}
        progressPercent.textContent = "Success!";
        progressPercent.style.color = "var(--success)";
        progressFill.style.backgroundColor = "var(--success)";
        progressSpeed.textContent = "100% Done";
        progressTarget.textContent = "Stored on: " + (data.account_used || "-");
        progressBar?.setAttribute("aria-valuetext", "Upload complete");
        finish({ ok: true, status: xhr.status, data });
      } else {
        let errMsg = "Failed to upload file.";
        let errCode = null;
        try {
          const d = JSON.parse(xhr.responseText);
          errMsg = d.detail || errMsg;
          errCode = d.code || null;
        } catch (e) {}
        finish({
          ok: false,
          status: xhr.status,
          code: errCode,
          retryAfter: xhr.getResponseHeader("Retry-After"),
          error: xhr.status === 429
            ? (errMsg || "Too many requests.")
            : errMsg
        });
      }
    });

    // Ambiguous endings (round 41 L5): a connection
    // error/timeout, a stall abort, or a cancel after
    // the body was fully sent may all land after the
    // server stored the file. Claiming plain failure /
    // plain cancel invited a duplicate re-upload; mark
    // the result uncertain so the queue words it that
    // way and reloads the listing on every exit path,
    // cancel included.
    xhr.addEventListener("error", () => finish({
      ok: false, status: 0, uncertain: true,
      error: "The connection was lost while uploading, so the " +
        "result is uncertain: the file may already be stored. " +
        "Check the listing before re-uploading."
    }));
    xhr.addEventListener("timeout", () => finish({
      ok: false, status: 0, uncertain: true,
      error: "Uploading timed out, so the result is uncertain: " +
        "the file may already be stored. Check the listing " +
        "before re-uploading."
    }));
    xhr.addEventListener("abort", () => finish({
      ok: false,
      status: 0,
      aborted: true,
      uncertain: stalled || bodySent,
      error: stalled
        ? "Upload stalled (no progress) and was canceled, so " +
          "the result is uncertain: the file may already be " +
          "stored. Check the listing before re-uploading."
        : bodySent
          ? "Upload canceled after the file was sent, so the " +
            "result is uncertain: it may already be stored. " +
            "Check the listing before re-uploading."
          : "Upload canceled."
    }));

    xhr.open("POST", BACKEND_URL + "/api/upload");
    xhr.withCredentials = true;
    activeUploadXhr = xhr;
    syncUploadCancelButtons(archiveUploading);
    xhr.send(formData);
  });
}

async function processArchiveUploadQueue() {
  if (archiveUploading) return;
  if (!archiveUploadQueue.length) return;
  const epoch = authEpoch;
  const loopId = ++uploadLoopSeq;

  archiveUploading = true;
  currentUploadLoopId = loopId;
  document.getElementById("upload-progress-container")?.classList.remove("hidden");
  syncUploadCancelButtons(true);
  updateArchiveQueueStatus();

  let stopReason = null; // "expired" | "must-change"
  while (archiveUploadQueue.length) {
    if (uploadCancelAllRequested(loopId)) break;
    if (mustChangePassword) { stopReason = "must-change"; break; }
    if (epoch !== authEpoch || !isAuthenticated) {
      // Signed out mid-queue: resetAuthedUi already dropped the old
      // queue and aborted the transfer; anything queued now belongs to
      // a newer session and must not be cleared here.
      break;
    }
    const item = archiveUploadQueue.shift();
    if (item.emptyDirPath) {
      // Empty dropped folder: create its chain explicitly
      // (parents first; ancestors shared with files hit the
      // folder cache) instead of letting it vanish.
      updateArchiveQueueStatus(item.emptyDirPath);
      try {
        await ensureArchiveFolderChain(
          item.emptyDirPath.split("/").filter(Boolean),
          item.destinationFolderId, loopId);
        if (uploadCancelAllRequested(loopId)) break;
        if (epoch !== authEpoch || !isAuthenticated) break;
        archiveEmptyDirsCreated += 1;
      } catch (err) {
        if (uploadCancelAllRequested(loopId)) break;
        if (epoch !== authEpoch || !isAuthenticated) break;
        archiveUploadFailed += 1;
        if (err?.status === 401) { stopReason = "expired"; break; }
        if (err?.code === "must_change_password") {
          mustChangePassword = true;
          stopReason = "must-change";
          break;
        }
        toast("Failed: " + item.emptyDirPath + " — " +
          (err.message || err), "error");
      }
      updateArchiveQueueStatus();
      continue;
    }
    updateArchiveQueueStatus(item.file.name);
    try {
      const folderId = await resolveArchiveUploadFolderId(item.relativePath, item.file.name, item.destinationFolderId, loopId);
      if (uploadCancelAllRequested(loopId)) break;
      if (epoch !== authEpoch || !isAuthenticated) break;
      // 429 = rejected before processing (concurrency semaphore / rate
      // limit), so resending the file cannot duplicate it. Back off by
      // Retry-After when sent, else exponential 2s/4s/8s/16s + jitter.
      // Other failures are NOT auto-retried: the server may already
      // have stored the file.
      let result = null;
      for (let attempt = 0; ; attempt++) {
        result = await uploadSingleArchiveFile(item.file, folderId);
        if (uploadCancelAllRequested(loopId)) break;
        if (result.ok || result.status !== 429 || attempt >= 4) break;
        if (epoch !== authEpoch || !isAuthenticated) break;
        const waitMs = parseRetryAfterMs(result.retryAfter,
          Math.min(2000 * 2 ** attempt, 16000)) + Math.floor(Math.random() * 500);
        updateArchiveQueueStatus(item.file.name + " — rate limited (429), retry " +
          (attempt + 1) + "/4 in " + Math.ceil(waitMs / 1000) + "s");
        if (!await sleepUnlessSignedOut(waitMs, epoch, () => uploadCancelAllRequested(loopId))) break;
        updateArchiveQueueStatus(item.file.name);
      }
      if (result?.uncertain) archiveUploadUncertain += 1;
      if (uploadCancelAllRequested(loopId)) break;
      if (epoch !== authEpoch || !isAuthenticated) break;
      // 401 / must-change (round 9): every remaining file would
      // fail the same way — stop the queue with one message
      // instead of N requests + N toasts.
      if (!result.ok && result.status === 401) {
        archiveUploadFailed += 1;
        stopReason = "expired";
        break;
      }
      if (!result.ok && result.code === "must_change_password") {
        archiveUploadFailed += 1;
        mustChangePassword = true;
        stopReason = "must-change";
        break;
      }
      if (result.ok) archiveUploadDone += 1;
      else {
        archiveUploadFailed += 1;
        // A dead cached folder ID (trashed/renamed away) must not
        // poison the next file in the queue.
        if (result.status === 404 || result.status === 410) {
          invalidateFolderCacheForId(folderId);
        }
        toast("Failed: " + item.file.name + " — " + result.error, "error");
      }
    } catch (err) {
      if (uploadCancelAllRequested(loopId)) break;
      if (epoch !== authEpoch || !isAuthenticated) break;
      archiveUploadFailed += 1;
      if (err?.status === 401) { stopReason = "expired"; break; }
      if (err?.code === "must_change_password") {
        mustChangePassword = true;
        stopReason = "must-change";
        break;
      }
      toast("Failed: " + item.file.name + " — " + (err.message || err), "error");
    }
    updateArchiveQueueStatus();
  }

  // A reset (logout/expiry) superseded this loop and already cleared
  // flags/counters/progress; a newer session's loop may own them now.
  if (loopId !== uploadLoopSeq) return;
  if (stopReason && epoch === authEpoch) {
    const remaining = archiveUploadQueue.length;
    archiveUploadQueue.length = 0;
    archiveUploading = false;
    if (currentUploadLoopId === loopId) currentUploadLoopId = 0;
    syncUploadCancelButtons(false);
    const done = archiveUploadDone;
    const uncertainDone = archiveUploadUncertain;
    archiveUploadDone = 0;
    archiveUploadFailed = 0;
    archiveEmptyDirsCreated = 0;
    archiveUploadUncertain = 0;
    document.getElementById("upload-progress-container")?.classList.add("hidden");
    const queueStatus = document.getElementById("upload-queue-status");
    if (queueStatus) queueStatus.textContent = "";
    if (stopReason === "expired") {
      clearExpiredSession();
      toast("Your admin session expired. Sign in again." +
        (remaining ? " " + remaining + " queued upload" +
          (remaining === 1 ? "" : "s") + " stopped." : ""), "error");
    } else {
      toast("Uploads stopped: set a new admin password in Settings to continue." +
        (remaining ? " " + remaining + " queued upload" +
          (remaining === 1 ? "" : "s") + " stopped." : ""), "error");
      promptMustChangePassword();
    }
    if ((done > 0 || uncertainDone > 0) && stopReason !== "expired") {
      loadDirectory(navigationFolderId());
    }
    return;
  }
  const cancelled = uploadCancelAllRequested(loopId);
  archiveUploading = false;
  if (currentUploadLoopId === loopId) currentUploadLoopId = 0;
  syncUploadCancelButtons(false);
  if (epoch === authEpoch && isAuthenticated && archiveUploadQueue.length) {
    // Submitted after Cancel all (or while this loop was settling):
    // a fresh queue, not part of the canceled one. Files the
    // canceled loop already stored still need surfacing, or the
    // counts reset below would lose them until the new loop ends.
    const doneBeforeCancel = cancelled ? archiveUploadDone : 0;
    const uncertainBeforeCancel = cancelled ? archiveUploadUncertain : 0;
    archiveUploadDone = 0;
    archiveUploadFailed = 0;
    archiveEmptyDirsCreated = 0;
    archiveUploadUncertain = 0;
    if (doneBeforeCancel > 0 || uncertainBeforeCancel > 0) {
      toast("Upload canceled. " + doneBeforeCancel + " file" +
        (doneBeforeCancel === 1 ? "" : "s") + " uploaded before cancel" +
        (uncertainBeforeCancel
          ? "; " + uncertainBeforeCancel + " uncertain — the file " +
            "may already be stored, check the listing before " +
            "re-uploading" : "") + ".", "info");
      loadDirectory(navigationFolderId());
    }
    processArchiveUploadQueue();
    return;
  }
  if (cancelled && epoch === authEpoch) {
    const doneBeforeCancel = archiveUploadDone;
    const failedBeforeCancel = archiveUploadFailed;
    const uncertainBeforeCancel = archiveUploadUncertain;
    archiveUploadDone = 0;
    archiveUploadFailed = 0;
    archiveEmptyDirsCreated = 0;
    archiveUploadUncertain = 0;
    document.getElementById("upload-progress-container")?.classList.add("hidden");
    const queueStatus = document.getElementById("upload-queue-status");
    if (queueStatus) queueStatus.textContent = "";
    // Files stored before the cancel must appear without a manual
    // refresh, with a count, or the admin may re-upload duplicates.
    if (doneBeforeCancel > 0 || uncertainBeforeCancel > 0) {
      toast("Upload canceled. " + doneBeforeCancel + " file" +
        (doneBeforeCancel === 1 ? "" : "s") + " uploaded before cancel" +
        (failedBeforeCancel ? ", " + failedBeforeCancel + " failed" : "") +
        (uncertainBeforeCancel
          ? "; " + uncertainBeforeCancel + " uncertain — the file " +
            "may already be stored, check the listing before " +
            "re-uploading" : "") + ".", "info");
      if (isAuthenticated) loadDirectory(navigationFolderId());
    }
    return;
  }
  if (epoch !== authEpoch) {
    archiveUploadDone = 0;
    archiveUploadFailed = 0;
    archiveEmptyDirsCreated = 0;
    archiveUploadUncertain = 0;
    document.getElementById("upload-progress-container")?.classList.add("hidden");
    const queueStatus = document.getElementById("upload-queue-status");
    if (queueStatus) queueStatus.textContent = "";
    return;
  }
  const done = archiveUploadDone;
  const failed = archiveUploadFailed;
  const uncertainCount = archiveUploadUncertain;
  const foldersCreated = archiveEmptyDirsCreated;
  archiveUploadDone = 0;
  archiveUploadFailed = 0;
  archiveEmptyDirsCreated = 0;
    archiveUploadUncertain = 0;

  loadDirectory(navigationFolderId());

  const foldersNote = foldersCreated
    ? foldersCreated + " empty folder" + (foldersCreated === 1 ? "" : "s")
    : "";
  if (failed === 0) {
    showSuccessModal(done
      ? "Uploaded " + done + " files successfully" +
        (foldersNote ? " and created " + foldersNote : "")
      : "Created " + foldersNote + " successfully");
  } else {
    showSuccessModal("Done: " + done + " succeeded, " + failed + " failed" +
      (uncertainCount
        ? " (" + uncertainCount + " uncertain — may already be " +
          "stored; check the listing before re-uploading)" : "") +
      (foldersNote ? ", " + foldersNote + " created" : ""), true);
  }

  setTimeout(() => {
    if (!archiveUploading && !archiveUploadQueue.length) {
      const progressContainer = document.getElementById("upload-progress-container");
      const progressPercent = document.getElementById("upload-percentage");
      const progressFill = document.getElementById("upload-progress-fill");
      const queueStatus = document.getElementById("upload-queue-status");
      if (progressContainer) progressContainer.classList.add("hidden");
      if (progressPercent) progressPercent.style.color = "";
      if (progressFill) progressFill.style.backgroundColor = "";
      if (queueStatus) queueStatus.textContent = "";
    }
  }, 2500);
}

function handleUpload(event) {
  event.preventDefault();
  if (mustChangePassword) {
    showMustChangePasswordToast();
    return;
  }
  const fileInput = document.getElementById("file-input");
  const folderInput = document.getElementById("folder-input");

  let items = pendingArchiveSelection.slice();
  let emptyDirs = pendingEmptyDirs.slice();
  if (!items.length && !emptyDirs.length && fileInput && fileInput.files && fileInput.files.length) {
    items = Array.from(fileInput.files).map((file) => ({
      file,
      relativePath: file.webkitRelativePath || file.name
    }));
  }
  if (!items.length && !emptyDirs.length && folderInput && folderInput.files && folderInput.files.length) {
    items = Array.from(folderInput.files).map((file) => ({
      file,
      relativePath: file.webkitRelativePath || file.name
    }));
  }

  if (!items.length && !emptyDirs.length) {
    toast("Select a file or folder first.", "error");
    return;
  }

  // Capture the destination at submit (round 22): an upload
  // submitted while a navigation load runs goes to the folder
  // being navigated to, not the one being left, and later
  // navigation does not retarget the queued files.
  const destinationFolderId = navigationFolderId();
  // Empty folders first (already sorted parents-before-children
  // at drop time), so the structure exists even if a file then
  // fails; shared ancestors are cache hits for the files.
  archiveUploadQueue.push(
    ...emptyDirs.map((emptyDirPath) => ({ emptyDirPath, destinationFolderId })),
    ...items.map((item) => ({ ...item, destinationFolderId })));
  toast((items.length ? items.length + " files" : "") +
    (items.length && emptyDirs.length ? " and " : "") +
    (emptyDirs.length
      ? emptyDirs.length + " empty folder" +
        (emptyDirs.length === 1 ? "" : "s")
      : "") +
    " added to upload queue.");
  if (fileInput) fileInput.value = "";
  if (folderInput) folderInput.value = "";
  resetFileLabel();
  processArchiveUploadQueue();
}

async function deleteItem(fileId, filename, isFolder = false) {
  if (deletingFileIds.has(String(fileId))) return;
  // Epoch captured before the confirm (round 22): signing out
  // (or expiry/revocation) under the confirm or the delete must
  // not let the delete run under, toast
  // into, reload, or clear a newer session — a stale 401
  // included.
  const epoch = authEpoch;
  const ok = await showConfirmDialog({
    title: "Delete Permanently",
    message: isFolder
      ? "Delete folder '" + filename + "' and everything inside it permanently? It will not go to the Drive trash, cannot be restored, and its storage quota is freed immediately."
      : "Delete '" + filename + "' permanently? It will not go to the Drive trash, cannot be restored, and its storage quota is freed immediately.",
    okText: "Delete permanently",
    danger: true
  });
  if (!ok || !authEpochCurrent(epoch)) return;
  if (deletingFileIds.has(String(fileId))) return;
  // Park focus on a successor row before the deleting row's
  // buttons are disabled (round 12), based on where focus
  // actually is (round 13): parkDeleteFocus no-ops unless focus
  // is in the deleting row, so mixed keyboard/mouse use is
  // covered and mouse-only users are untouched.
  const parkedFocus = parkDeleteFocus(fileId);
  deletingFileIds.add(String(fileId));
  syncDeletingRows(fileId);
  // One aggregate persistent indicator for all folder deletes
  // (round 13), updated/dismissed by syncDeletingIndicator.
  if (isFolder) {
    deletingFolders.set(String(fileId), filename);
    syncDeletingIndicator();
  }
  let sessionExpired = false;
  let deleted = false;
  let uncertain = false;
  try {
    const res = await apiFetch(
      API_URL + "/api/files/" + encodeURIComponent(String(fileId)), {
      method: "DELETE",
      // A folder tree is enumerated and deleted item by item
      // across owners; a large one legitimately takes far
      // longer than the old 5 minutes, and aborting it from
      // the client could leave a partial tree behind a stale
      // listing. There is no delete-status/polling endpoint to
      // reconcile against, so: a 30-minute budget (the
      // deleting indicator + beforeunload warning cover the
      // wait), and a timeout is reported as uncertain with a
      // listing reload below.
      timeoutMs: isFolder ? 1800000 : 60000
    });
    if (!authEpochCurrent(epoch)) return;
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) {
      const errData = await readJsonOrEmpty(res);
      if (!authEpochCurrent(epoch)) return;
      throw new Error(errData.detail || "Failed to delete file.");
    }
    deleted = true;
    invalidateFolderCacheForId(fileId);
    toast("Deleted permanently: " + filename);
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous: the delete may have finished, may still be
      // running server-side, or may have stopped partway (a
      // folder tree can be partially deleted). Never claim
      // plain failure; the finally reloads the listing so the
      // admin sees what actually remains.
      uncertain = true;
      invalidateFolderCacheForId(fileId);
      showSuccessModal(
        uncertainLead(err, "Deleting '" + filename + "'",
          "deleting '" + filename + "'") +
        ": it may already be deleted" +
        (isFolder ? ", still be deleting, or be partially deleted" : "") +
        ". The listing has been refreshed — check what remains " +
        "before retrying.", true);
    } else if (authEpochCurrent(epoch) || sessionExpired) {
      showSuccessModal(err.message, true);
    }
  } finally {
    deletingFileIds.delete(String(fileId));
    if (isFolder) {
      deletingFolders.delete(String(fileId));
      syncDeletingIndicator();
    }
    if ((deleted || uncertain) && authEpochCurrent(epoch)) {
      // Focus already sits on the successor row (or breadcrumb);
      // the reload's preserve mechanism keeps it there.
      loadDirectory(navigationFolderId());
    } else {
      // Failure (or dead session): make the row usable in place
      // without a disruptive reload behind the error modal.
      unmarkDeletingRows(fileId);
      // Give keyboard focus back to the Delete invoker unless
      // the user moved it on deliberately meanwhile. The error
      // modal (when shown) captures this as its return focus.
      if (parkedFocus && authEpochCurrent(epoch) &&
          (document.activeElement === parkedFocus ||
           document.activeElement === document.body)) {
        document.querySelector(
          '#directory-list button[data-action="delete"][data-id="' +
          CSS.escape(String(fileId)) + '"]')
          ?.focus({ preventScroll: true });
      }
    }
  }
}

function closeRenameModal() {
  closeGlassModal("rename-modal");
  const input = document.getElementById("rename-name-input");
  const btn = document.getElementById("rename-submit-btn");
  if (input) input.value = "";
  if (btn) {
    btn.disabled = false;
    btn.textContent = "Rename";
  }
}

function showRenameModal(file) {
  renameModalSeq++;
  renameTargetId = file.id;
  document.getElementById("rename-modal-title").textContent = "Rename '" + file.name + "'";
  openGlassModal("rename-modal");
  const input = document.getElementById("rename-name-input");
  if (input) {
    input.value = file.name;
    scheduleModalFocus("rename-modal", "rename-name-input", true);
  }
}

async function handleRenameSubmit(event) {
  event.preventDefault();
  const input = document.getElementById("rename-name-input");
  const btn = document.getElementById("rename-submit-btn");
  const name = (input?.value || "").trim();
  if (!name) {
    toast("Name cannot be empty.", "error");
    input?.focus();
    return;
  }
  // Capture the target and modal generation at submit (round
  // 21): closing and reopening for another item while this runs
  // replaces the rename target, and this completion must neither
  // invalidate that item's cache entry nor close/reset its modal
  // or re-enable a button its own submit disabled.
  const targetId = renameTargetId;
  const seq = renameModalSeq;
  const epoch = authEpoch;
  const modalCurrent = () => seq === renameModalSeq && epoch === authEpoch;
  let sessionExpired = false;
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Renaming...";
  }
  try {
    const res = await apiFetch(
      API_URL + "/api/files/" + encodeURIComponent(String(targetId)), {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ name }),
      timeoutMs: 60000
    });
    const data = await readJsonOrEmpty(res);
    if (res.status === 401) {
      // Only clear the session this submit belonged to: a stale
      // 401 must not sign out a newer session.
      if (epoch === authEpoch) {
        sessionExpired = true;
        clearExpiredSession();
      }
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) throw new Error(data.detail || "Failed to rename item.");
    invalidateFolderCacheForId(targetId);
    if (modalCurrent()) closeRenameModal();
    if (authEpochCurrent(epoch)) {
      toast("Item renamed.");
      loadDirectory(navigationFolderId());
    }
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous: the rename may already be applied. Close
      // the modal (its old name is stale either way) and reload
      // the listing instead of reporting plain failure.
      invalidateFolderCacheForId(targetId);
      if (modalCurrent()) closeRenameModal();
      toast(uncertainLead(err, "Renaming", "renaming") + ": the " +
        "item may already have the new name. The listing has " +
        "been refreshed.", "error", 0, { persist: true });
      loadDirectory(navigationFolderId());
    } else if (authEpochCurrent(epoch) || sessionExpired) {
      toast(err.message || "Failed to rename item.", "error");
    }
    if (btn && modalCurrent()) {
      btn.disabled = false;
      btn.textContent = "Rename";
    }
  }
}

function syncMovePickerButtons() {
  const hereBtn = document.getElementById("move-here-btn");
  if (hereBtn) {
    hereBtn.disabled = moveSubmitting || movePickerPending ||
      movePickerFailed || !moveFolderId;
  }
  const upBtn = document.getElementById("move-up-btn");
  if (upBtn) {
    upBtn.disabled = moveSubmitting || movePickerPending ||
      moveFolderHistory.length === 0;
  }
}

// Snapshot of the destination actually displayed, captured by
// callers BEFORE they mutate moveFolderHistory for the target
// (round 8 H3): a failed load restores exactly this, so title,
// history, rows and Move-here target can never describe
// different folders (retry/open/up all mutated history first).
function snapshotDisplayedMovePicker() {
  const list = document.getElementById("move-folder-list");
  const title = document.getElementById("move-folder-title");
  return {
    folderId: moveFolderId,
    history: moveFolderHistory.map((entry) => ({ ...entry })),
    title: title ? title.textContent : "Move to: Root",
    hadRows: !!list?.querySelector(".move-folder-row")
  };
}

// Clear picker display/state (round 8 H5): reopening must not
// flash the previous session's rows/title, and a failed first
// load must not keep stale rows actionable under a root title.
function clearMovePickerDisplay() {
  moveFolderHistory = [];
  moveFolderId = null;
  moveFolderRows = [];
  moveFolderRendered = 0;
  moveShowMoreRow = null;
  movePickerPending = false;
  movePickerFailed = false;
  moveRetryTarget = null;
  movePickerTruncated = false;
  moveTruncatedRow = null;
  const title = document.getElementById("move-folder-title");
  if (title) title.textContent = "Move to: Root";
  const list = document.getElementById("move-folder-list");
  if (list) {
    list.replaceChildren();
    list.scrollTop = 0;
    list.inert = false;
    list.setAttribute("aria-busy", "false");
  }
}

function closeMoveModal() {
  moveSeq++;
  moveAbortController?.abort();
  moveAbortController = null;
  clearMovePickerDisplay();
  closeGlassModal("move-modal");
  const btn = document.getElementById("move-here-btn");
  if (btn && !moveSubmitting) btn.textContent = "Move here";
  syncMovePickerButtons();
}

function showMoveModal(file) {
  moveModalSeq++;
  moveTargetId = file.id;
  moveTargetName = file.name || "";
  clearMovePickerDisplay();
  document.getElementById("move-modal-title").textContent = "Move '" + file.name + "'";
  openGlassModal("move-modal");
  const displayed = snapshotDisplayedMovePicker();
  displayed.hadRows = false;
  if (moveSubmitting) {
    // Reopened while the previous move still submits: show a
    // busy state, not a blank picker; the submit's finally
    // starts this picker's initial load (round 9).
    const list = document.getElementById("move-folder-list");
    list?.replaceChildren(createArchiveState("Moving..."));
    list?.setAttribute("aria-busy", "true");
    syncMovePickerButtons();
    return;
  }
  loadMoveFolder(null, { displayed, targetHistory: [] });
}

// Move picker chunked render (round 6): fragment append +
// one delegated listener, like the directory list, instead of
// a listener and live appendChild per folder row.
const MOVE_RENDER_PAGE = 200;
function appendMoveChunk() {
  const list = document.getElementById("move-folder-list");
  if (!list) return null;
  moveShowMoreRow?.remove();
  moveShowMoreRow = null;
  moveTruncatedRow?.remove();
  moveTruncatedRow = null;
  const start = moveFolderRendered;
  const chunk = moveFolderRows.slice(start, start + MOVE_RENDER_PAGE);
  const fragment = document.createDocumentFragment();
  let firstNewRow = null;
  chunk.forEach((folder, offset) => {
    const row = document.createElement("div");
    row.className = "move-folder-row";
    const button = document.createElement("button");
    button.className = "folder-button";
    button.type = "button";
    button.textContent = folder.name;
    button.setAttribute("aria-label", "Open folder " + folder.name);
    button.dataset.action = "move-open";
    button.dataset.id = folder.id;
    button.dataset.index = String(start + offset);
    row.appendChild(button);
    if (!firstNewRow) firstNewRow = row;
    fragment.appendChild(row);
  });
  moveFolderRendered = start + chunk.length;
  const remaining = moveFolderRows.length - moveFolderRendered;
  if (remaining > 0) {
    const row = document.createElement("div");
    row.className = "move-folder-row move-show-more-row";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-compact";
    btn.textContent = "Show more (" + remaining + " remaining)";
    btn.dataset.action = "move-show-more";
    row.appendChild(btn);
    moveShowMoreRow = row;
    fragment.appendChild(row);
  } else if (movePickerTruncated) {
    // Truncated listing (round 9): say so instead of silently
    // hiding subfolders past the API cap.
    const note = document.createElement("div");
    note.className = "move-folder-empty";
    note.textContent = "Showing the first folders \u2014 this folder has more. " +
      "Split it into subfolders to see the rest.";
    moveTruncatedRow = note;
    fragment.appendChild(note);
  }
  list.appendChild(fragment);
  return firstNewRow;
}

function handleMoveFolderListClick(event) {
  const button = event.target.closest?.("button[data-action]");
  const list = document.getElementById("move-folder-list");
  if (!button || !list?.contains(button)) return;
  // Rows kept during a picker load are display-only (same
  // double-click history corruption as the directory list);
  // navigation also locks while a move submits (round 8 M5).
  if (moveSubmitting || movePickerPending ||
      list.getAttribute("aria-busy") === "true") return;
  if (button.dataset.action === "move-show-more") {
    const firstNewRow = appendMoveChunk();
    const next = list.querySelector(".move-show-more-row button") ||
      firstNewRow?.querySelector("button");
    if (next) {
      next.focus({ preventScroll: true });
      try { next.scrollIntoView({ block: "nearest", behavior: "instant" }); }
      catch (error) { next.scrollIntoView(); }
    }
    return;
  }
  if (button.dataset.action === "move-retry") {
    if (!moveRetryTarget) return;
    const displayed = snapshotDisplayedMovePicker();
    const targetHistory = moveRetryTarget.history.map((entry) => ({ ...entry }));
    const folderId = moveRetryTarget.folderId;
    moveFolderHistory = targetHistory.map((entry) => ({ ...entry }));
    loadMoveFolder(folderId, { displayed, targetHistory });
    return;
  }
  if (button.dataset.action !== "move-open") return;
  const folder = moveFolderRows[Number(button.dataset.index)];
  if (!folder || String(folder.id) !== button.dataset.id) return;
  const displayed = snapshotDisplayedMovePicker();
  moveFolderHistory.push({ id: moveFolderId, name: folder.name });
  const targetHistory = moveFolderHistory.map((entry) => ({ ...entry }));
  loadMoveFolder(folder.id, { displayed, targetHistory });
}

async function loadMoveFolder(folderId, options = {}) {
  if (moveSubmitting) return;
  const seq = ++moveSeq;
  const list = document.getElementById("move-folder-list");
  const title = document.getElementById("move-folder-title");
  const displayed = options.displayed || snapshotDisplayedMovePicker();
  const targetHistory = (options.targetHistory || moveFolderHistory)
    .map((entry) => ({ ...entry }));
  // Keyboard focus source: inert drops list focus to <body>;
  // Up-to-root disables the focused Up button. Restore after
  // inert clears, only if focus did not deliberately move on
  // (e.g. Tab to Cancel during the load) (round 8 H4).
  const active = document.activeElement;
  const focusSource = !lastInputWasKeyboard ? null
    : list.contains(active) ? "list"
    : active?.id === "move-up-btn" ? "up" : null;
  let focusTarget = null; // element to focus in finally
  moveAbortController?.abort();
  const abortController = new AbortController();
  moveAbortController = abortController;
  movePickerPending = true;
  movePickerFailed = false;
  syncMovePickerButtons();
  if (!displayed.hadRows) {
    list.replaceChildren(createArchiveState("Reading folders..."));
  }
  list.setAttribute("aria-busy", "true");
  list.inert = true;
  try {
    let data;
    // Reuse the displayed listing when the picker opens on the
    // folder already on screen (complete listings only, and not
    // while that listing is itself being replaced): no refetch
    // of a files page just to filter folders out of it.
    if (currentListing && !currentListing.truncated && !directoryLoadFailed &&
        !pendingFolderLoad &&
        ((folderId || null) === displayedFolderId ||
         (!folderId && currentListing.isRoot && displayedFolderHistory.length === 0))) {
      data = {
        current_folder: displayedFolderId,
        is_root: currentListing.isRoot,
        files: currentListing.files
      };
    } else {
      const url = new URL(API_URL + "/api/files");
      if (folderId) url.searchParams.set("folder_id", folderId);
      const res = await apiFetch(url, {
        signal: abortController.signal, timeoutMs: 45000
      });
      data = await readJsonOrEmpty(res);
      if (seq !== moveSeq) return;
      if (res.status === 401) {
        clearExpiredSession();
        throw new Error("Your admin session expired. Sign in again.");
      }
      if (!res.ok) throw new Error(data.detail || "Failed to read folders.");
      // Unavailable destination (round 9): same failure-keep
      // path as a load error — Move-here must not stay enabled
      // into a folder the API says cannot be used.
      if (data.message) throw new Error(data.message);
    }
    if (seq !== moveSeq) return;
    movePickerTruncated = !!data.truncated;

    moveFolderId = data.current_folder || null;
    moveFolderHistory = targetHistory.map((entry) => ({ ...entry }));
    moveRetryTarget = null;
    const path = moveFolderHistory.map((entry) => entry.name).join(" / ");
    title.textContent = path ? "Move to: " + path : "Move to: Root";

    moveShowMoreRow = null;
    moveTruncatedRow = null;
    moveFolderRows = (Array.isArray(data.files) ? data.files : []).filter(
      (folder) => folder.is_folder && folder.id !== moveTargetId
    );
    moveFolderRendered = 0;
    list.replaceChildren();
    list.scrollTop = 0; // new destination starts at the top (M8)
    if (moveFolderRows.length === 0 && !movePickerTruncated) {
      const empty = document.createElement("div");
      empty.className = "move-folder-empty";
      empty.textContent = "No subfolders here";
      list.appendChild(empty);
    } else {
      appendMoveChunk();
    }
    movePickerPending = false;
    syncMovePickerButtons();
    if (focusSource === "up" && moveFolderHistory.length > 0) {
      // Up to a non-root folder: Up was disabled during the
      // load and focus dropped; restore it to Up itself
      // (round 9), not the first row.
      focusTarget = document.getElementById("move-up-btn");
    } else if (focusSource) {
      focusTarget = list.querySelector(".move-folder-row button") ||
        document.getElementById("move-up-btn");
      if (focusTarget?.disabled) {
        focusTarget = document.getElementById("move-cancel-btn");
      }
    }
  } catch (err) {
    if (seq === moveSeq && err?.name !== "AbortError") {
      // Failure keep (round 7/8): restore the displayed
      // destination (snapshot taken before history mutation)
      // and its rows, offer Retry for the folder that failed,
      // and keep Move-here disabled until a load succeeds.
      movePickerFailed = true;
      moveRetryTarget = { folderId: folderId || null, history: targetHistory };
      moveFolderId = displayed.folderId;
      moveFolderHistory = displayed.history.map((entry) => ({ ...entry }));
      title.textContent = displayed.title;
      list.querySelector(".load-error-row")?.remove();
      const retryRow = createDirectoryRetryRow(
        err.message || "Failed to read folders.", folderId);
      retryRow.querySelector("button").dataset.action = "move-retry";
      if (displayed.hadRows) {
        list.prepend(retryRow);
      } else {
        list.replaceChildren(retryRow);
      }
      list.scrollTop = 0; // Retry row visible (M8)
      if (focusSource) focusTarget = retryRow.querySelector("button");
    }
  } finally {
    if (seq === moveSeq) {
      if (moveAbortController === abortController) moveAbortController = null;
      movePickerPending = false;
      list.inert = false;
      list.setAttribute("aria-busy", "false");
      syncMovePickerButtons();
      // Focus only now that inert is cleared (H4), and only if
      // focus is still free / on the source control — a user
      // who Tabbed to Cancel during the load keeps their place.
      if (focusTarget && document.contains(focusTarget) && !focusTarget.disabled) {
        const now = document.activeElement;
        const focusFree = !now || now === document.body ||
          list.contains(now) || now.id === "move-up-btn";
        if (focusFree) focusTarget.focus({ preventScroll: true });
      }
    }
  }
}

function handleMoveUp() {
  if (moveSubmitting || movePickerPending || moveFolderHistory.length === 0) return;
  if (document.getElementById("move-folder-list")?.getAttribute("aria-busy") === "true") return;
  const displayed = snapshotDisplayedMovePicker();
  const parent = moveFolderHistory.pop();
  const targetHistory = moveFolderHistory.map((entry) => ({ ...entry }));
  loadMoveFolder(parent.id, { displayed, targetHistory });
}

async function handleMoveHere() {
  // Pending/failed/submitting picker guard (round 7/8): the
  // displayed destination is not the one history describes
  // until a load succeeds, and a second submit must not race
  // the first.
  if (moveSubmitting || movePickerPending || movePickerFailed ||
      document.getElementById("move-folder-list")?.getAttribute("aria-busy") === "true") {
    toast("Wait for the destination folder to finish loading.", "info");
    return;
  }
  if (!moveFolderId) {
    toast("Choose a destination folder first.", "error");
    return;
  }
  const btn = document.getElementById("move-here-btn");
  // Capture the target, destination and modal generation at
  // submit (round 21): closing and reopening for another item
  // while this runs replaces the move target/destination, and
  // this completion must invalidate the entries for the move
  // it actually made and must not close/reset the reopened
  // modal or re-enable a button its own submit disabled.
  const targetId = moveTargetId;
  const targetName = moveTargetName;
  const destinationId = moveFolderId;
  const seq = moveModalSeq;
  const epoch = authEpoch;
  const modalCurrent = () => seq === moveModalSeq && epoch === authEpoch;
  let sessionExpired = false;
  moveSubmitting = true;
  moveSubmittingOwner = seq;
  if (btn) btn.textContent = "Moving...";
  syncMovePickerButtons();
  try {
    const res = await apiFetch(
      API_URL + "/api/files/" + encodeURIComponent(String(targetId)), {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ parent_id: destinationId }),
      timeoutMs: 60000
    });
    const data = await readJsonOrEmpty(res);
    if (res.status === 401) {
      // Only clear the session this submit belonged to: a stale
      // 401 must not sign out a newer session.
      if (epoch === authEpoch) {
        sessionExpired = true;
        clearExpiredSession();
      }
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) throw new Error(data.detail || "Failed to move item.");
    invalidateFolderCacheForId(targetId);
    if (targetName) invalidateFolderCacheKey(destinationId, targetName);
    if (modalCurrent()) closeMoveModal();
    if (authEpochCurrent(epoch)) {
      toast("Item moved.");
      loadDirectory(navigationFolderId());
    }
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous: the move may already be applied. Close the
      // picker and reload the listing instead of reporting
      // plain failure over a stale destination.
      invalidateFolderCacheForId(targetId);
      if (targetName) invalidateFolderCacheKey(destinationId, targetName);
      if (modalCurrent()) closeMoveModal();
      toast(uncertainLead(err, "Moving", "moving") + ": the " +
        "item may already be in the destination folder. The " +
        "listing has been refreshed.", "error", 0, { persist: true });
      loadDirectory(navigationFolderId());
    } else if (authEpochCurrent(epoch) || sessionExpired) {
      toast(err.message || "Failed to move item.", "error");
    }
    if (btn && modalCurrent()) btn.textContent = "Move here";
  } finally {
    if (moveSubmittingOwner === seq) {
      moveSubmitting = false;
      moveSubmittingOwner = null;
      // Reset the label even when the picker was reopened for
      // another item meanwhile (round 9): "Moving..." must not
      // survive into the new session's picker.
      if (btn && btn.textContent === "Moving...") {
        btn.textContent = "Move here";
      }
      syncMovePickerButtons();
      // Submit failure: Move-here was disabled under focus;
      // restore focus to it if focus is free (round 9).
      if (btn && modalCurrent() && !btn.disabled &&
          (!document.activeElement ||
           document.activeElement === document.body)) {
        btn.focus({ preventScroll: true });
      }
      // Picker reopened for another item while this submitted:
      // its initial load was refused by the submit lock, so
      // start it now instead of leaving an empty picker.
      if (!modalCurrent() && isAuthenticated &&
          activeGlassModalId === "move-modal") {
        const displayed = snapshotDisplayedMovePicker();
        displayed.hadRows = false;
        loadMoveFolder(null, { displayed, targetHistory: [] });
      }
    }
  }
}

// connectGoogleDrive starts the OAuth flow. For a reconnect, loginHint is
// the dead account's email: it is forwarded as ?login_hint= so Google
// preselects that account instead of whichever one the browser defaults
// to (connecting the wrong account would not heal the dead grant). The
// backend must pass it through as the OAuth login_hint parameter.
//
// Single-flight wrapper: the flag is claimed synchronously
// (before the popup opens, so a re-entrant click opens nothing)
// and every connect/reconnect trigger is disabled for the run.
// Buttons re-rendered mid-run (quota refresh) start enabled, so
// the flag — not the disabled state — is the real guard; a
// re-entrant call just explains itself. The Google tab opens
// only after the step-up password prompt succeeds.
async function connectGoogleDrive(loginHint) {
  if (mustChangePassword) {
    showMustChangePasswordToast();
    return;
  }
  if (connectDriveInFlight) {
    toast("A Google Drive connection is already in progress.", "info");
    return;
  }
  connectDriveInFlight = true;
  const triggers = Array.from(document.querySelectorAll(
    "#connect-drive-btn, .quota-reconnect-btn, #account-health-banner .btn"));
  triggers.forEach((btn) => { btn.disabled = true; });
  try {
    await connectGoogleDriveOnce(loginHint);
  } finally {
    connectDriveInFlight = false;
    // Re-enable whatever triggers are still in the DOM (quota /
    // banner re-renders may have replaced some meanwhile).
    document.querySelectorAll(
      "#connect-drive-btn, .quota-reconnect-btn, #account-health-banner .btn")
      .forEach((btn) => { btn.disabled = false; });
  }
}

async function connectGoogleDriveOnce(loginHint) {
  // Epoch captured at entry (round 23): signing out (or expiry/
  // revocation, then possibly a new sign-in) while the step-up
  // prompt/fetch runs must not let the completion open the
  // Google tab, toast, or start a quota refresh poll under the
  // newer session. The expiry this attempt itself detects (a 401
  // under the same epoch) still reports, like
  // removeStorageAccount (round 22).
  //
  // The Google tab opens only AFTER the step-up password prompt
  // and the login-url fetch succeed (user request): no blank tab
  // sits open while the password is typed. The step-up submit is
  // a fresh user gesture and the fetch is fast, so popup blockers
  // normally allow it; if one still blocks, a toast action lets
  // the admin open the sign-in tab with a direct click.
  const epoch = authEpoch;
  let sessionExpired = false;
  let popup = null;
  const url = new URL(AUTH_URL + "/api/auth/google/login");
  if (typeof loginHint === "string" && loginHint) {
    url.searchParams.set("login_hint", loginHint);
  }
  const startPoll = () => {
    // Fallback if the success page's postMessage never arrives
    // (wrong target origin, split panel/auth hosts): when the
    // popup closes, refresh the pool view anyway. No success
    // toast here — the user may have cancelled in the popup; the
    // quota/banner state shows whether the account actually
    // connected. The poll belongs to the session that started
    // it: an epoch change stops it instead of refreshing quota
    // under a newer session.
    const startedAt = Date.now();
    const poll = setInterval(() => {
      if (!authEpochCurrent(epoch)) {
        clearInterval(poll);
        return;
      }
      if (!popup || popup.closed || Date.now() - startedAt > 10 * 60 * 1000) {
        clearInterval(poll);
        refreshAccountHealthOrQuota(true);
      }
    }, 1000);
  };
  try {
    const res = await fetchWithStepUp(url.toString(), {});
    if (!authEpochCurrent(epoch)) { return; }
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    const data = await readJsonOrEmpty(res);
    if (!authEpochCurrent(epoch)) { return; }
    let oauthUrl = null;
    try {
      const parsed = new URL(data.url);
      if (parsed.protocol === "https:") oauthUrl = parsed.toString();
    } catch (error) { /* not a URL at all */ }
    if (!oauthUrl) {
      showSuccessModal(data.detail || "Failed to start Google Drive connection.", true);
      return;
    }
    popup = window.open(oauthUrl, "_blank");
    if (!popup) {
      toastWithAction("Popup blocked.", "Open Google sign-in", () => {
        if (!authEpochCurrent(epoch)) return;
        popup = window.open(oauthUrl, "_blank");
        if (popup) {
          try { popup.opener = null; } catch (error) {}
          startPoll();
        }
      }, 15000);
      return;
    }
    // Sever window.opener (older Safari does not imply noopener for
    // _blank); polling popup.closed still works without it.
    try { popup.opener = null; } catch (error) {}
    startPoll();
  } catch (err) {
    if (popup && !popup.closed) popup.close();
    if (authEpochCurrent(epoch) || sessionExpired) {
      showSuccessModal(
        sessionExpired ? err.message : "Failed to start Google Drive connection.",
        true);
    }
  }
}

const WIZARD_STEP_COUNT = 4;
let wizardStep = 1;
// Validated-credentials snapshot (round 22): validation used to
// enable Save for whatever the inputs held when Save was clicked,
// so editing a credential during (or after) validation saved
// values Google never checked. A successful validation snapshots
// the exact payload it checked; editing any input clears the
// snapshot and disables Save, and saving re-compares the current
// inputs against it before sending. Inputs are also disabled
// while a validate/save runs, so the payload cannot change
// underneath the request.
let wizardValidatedPayload = null;
const WIZARD_CREDENTIAL_INPUT_IDS = [
  "wizard-client-id", "wizard-client-secret", "wizard-redirect-uri"
];
// Credential fields the admin has typed in since openWizard
// (round 23): the settings prefill GET can land after typing
// (or after validation), and overwriting a typed client ID /
// redirect URI unbound the validated snapshot and bounced Save
// back to revalidation. Prefill now fills only untouched
// fields and never lands over a validated snapshot or a
// running validate/save.
const wizardDirtyInputIds = new Set();
// Shared validate/save operation token (round 23): Back stayed
// enabled during a save, so Back -> Validate overlapped it —
// the save's finally re-enabled the inputs mid-validation,
// edits during that window did not invalidate anything, and
// validation enabled Save for mismatched inputs (and the
// mirror: a validate landing after a successful save
// re-enabled Save with the secret wiped). One operation at a
// time now: claiming locks step navigation, validate and save
// refuse to start while the other runs, and only the token
// owner unlocks — a stale finally after close/reopen (which
// revokes the token) cannot unlock a newer operation.
let wizardOperationSeq = 0;
let wizardOperationToken = 0; // 0 = no validate/save running
const WIZARD_NAV_BUTTON_IDS = [
  "wizard-cancel-1", "wizard-next-1", "wizard-back-2", "wizard-back-3"
];

function wizardCredentialPayload() {
  return {
    client_id: document.getElementById("wizard-client-id").value.trim(),
    client_secret: document.getElementById("wizard-client-secret").value,
    redirect_uri: document.getElementById("wizard-redirect-uri").value.trim()
  };
}

function wizardPayloadMatches(payload, snapshot) {
  return !!snapshot &&
    payload.client_id === snapshot.client_id &&
    payload.client_secret === snapshot.client_secret &&
    payload.redirect_uri === snapshot.redirect_uri;
}

function setWizardCredentialInputsDisabled(disabled) {
  WIZARD_CREDENTIAL_INPUT_IDS.forEach((id) => {
    const input = document.getElementById(id);
    if (input) input.disabled = disabled;
  });
}

// setWizardNavDisabled locks/unlocks step navigation for a
// running validate/save (round 23). Next additionally depends
// on the prepare checkbox, so unlocking never enables it
// unchecked.
function setWizardNavDisabled(disabled) {
  WIZARD_NAV_BUTTON_IDS.forEach((id) => {
    const btn = document.getElementById(id);
    if (!btn) return;
    btn.disabled = disabled ||
      (id === "wizard-next-1" &&
        !document.getElementById("wizard-prepare-check")?.checked);
  });
}

// claimWizardOperation starts a validate/save if none is
// running, locking step navigation; returns the operation
// token, or 0 when another operation already owns the wizard.
function claimWizardOperation() {
  if (wizardOperationToken !== 0) return 0;
  wizardOperationToken = ++wizardOperationSeq;
  setWizardNavDisabled(true);
  return wizardOperationToken;
}

// releaseWizardOperation unlocks step navigation only for the
// operation that still owns the token; a stale finally (the
// wizard was closed/reopened and a newer operation claimed, or
// the token was revoked on close) unlocks nothing. Returns
// whether this operation owned the lock.
function releaseWizardOperation(token) {
  if (token === 0 || token !== wizardOperationToken) return false;
  wizardOperationToken = 0;
  setWizardNavDisabled(false);
  return true;
}

function closeWizardModal() {
  // No gated load or warning toast on wizard close during a
  // forced password change; just keep the state row accurate.
  if (isAuthenticated && mustChangePassword) renderMustChangeDirectoryState();
  wizardSeq++;
  wizardValidatedPayload = null;
  // Revoke any running validate/save's operation token
  // (round 23): its finally must not unlock step navigation or
  // controls a reopened wizard (or a newer operation) owns.
  wizardOperationToken = 0;
  setWizardNavDisabled(false);
  clearFieldValue("wizard-client-secret");
  closeGlassModal("oauth-wizard-modal");
}

function suggestedRedirectURI() {
  return window.location.origin + "/api/auth/google/callback";
}

async function openWizard() {
  if (!isAuthenticated) return;
  if (mustChangePassword) {
    // Validate/save are gated; do not open a wizard that cannot
    // complete (the launch button guards this too).
    showMustChangePasswordToast();
    return;
  }
  const seq = ++wizardSeq;
  wizardStep = 1;
  renderWizardStep();

  const suggestion = suggestedRedirectURI();
  const suggestionEl = document.getElementById("wizard-redirect-suggestion");
  if (suggestionEl) suggestionEl.textContent = suggestion;
  document.getElementById("wizard-redirect-uri").value = suggestion;
  document.getElementById("wizard-client-id").value = "";
  document.getElementById("wizard-client-secret").value = "";
  document.getElementById("wizard-prepare-check").checked = false;
  document.getElementById("wizard-next-1").disabled = true;
  // Fresh generation, fresh binding (round 22): no validated
  // snapshot survives a reopen, Save starts disabled, and inputs
  // a stale validate/save left disabled are usable again (its
  // guarded finally will not touch this generation's controls).
  // Dirty tracking and the operation token reset with it
  // (round 23): prefill may fill every field again, and step
  // navigation a stale operation locked is usable (Next stays
  // disabled until the prepare box is checked again).
  wizardValidatedPayload = null;
  wizardDirtyInputIds.clear();
  wizardOperationToken = 0;
  setWizardNavDisabled(false);
  setWizardCredentialInputsDisabled(false);
  document.getElementById("wizard-save-btn").disabled = true;
  document.getElementById("wizard-validation-results").replaceChildren();
  const validateBtn = document.getElementById("wizard-validate-btn");
  validateBtn.disabled = false;
  validateBtn.textContent = "Validate credentials";

  openGlassModal("oauth-wizard-modal");

  // Prefill credentials already stored so a re-run does not start blank.
  try {
    const res = await apiFetch(AUTH_URL + "/api/admin/settings", {
      timeoutMs: 30000
    });
    if (seq !== wizardSeq) return; // wizard closed/reopened meanwhile
    if (res.ok) {
      const data = await readJsonOrEmpty(res);
      if (seq !== wizardSeq) return; // closed/reopened during the parse
      // A slow prefill must not overwrite what the admin typed
      // or validated meanwhile (round 23): once a validated
      // snapshot exists, or a validate/save is running, the
      // form is the admin's and prefill drops entirely;
      // otherwise it fills only fields still untouched. The
      // redirect suggestion follows the redirect field, so it
      // only moves when that field is prefilled.
      if (wizardValidatedPayload || wizardOperationToken !== 0) return;
      if (data.client_id && !wizardDirtyInputIds.has("wizard-client-id")) {
        document.getElementById("wizard-client-id").value = data.client_id;
      }
      if (data.redirect_uri && !wizardDirtyInputIds.has("wizard-redirect-uri")) {
        document.getElementById("wizard-redirect-uri").value = data.redirect_uri;
        if (suggestionEl) suggestionEl.textContent = data.redirect_uri;
      }
    }
  } catch (error) {
    // Prefill is best-effort; the wizard works without it.
  }
}

function goWizardStep(step) {
  wizardStep = Math.min(Math.max(step, 1), WIZARD_STEP_COUNT);
  renderWizardStep();
}

function renderWizardStep() {
  document.querySelectorAll("#wizard-steps .wizard-step").forEach((el) => {
    const n = Number(el.dataset.step);
    el.classList.toggle("is-active", n === wizardStep);
    el.classList.toggle("is-done", n < wizardStep);
  });
  for (let i = 1; i <= WIZARD_STEP_COUNT; i++) {
    document.getElementById("wizard-pane-" + i)?.classList.toggle("hidden", i !== wizardStep);
  }
}

function createWizardResultRow(ok, message) {
  const row = document.createElement("div");
  row.className = "wizard-result-row " + (ok ? "is-ok" : "is-fail");
  const mark = document.createElement("span");
  mark.className = "wizard-result-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = ok ? "✓" : "!";
  const body = document.createElement("div");
  body.className = "wizard-result-body";
  const title = document.createElement("strong");
  title.textContent = ok ? "Passed" : "Failed";
  const text = document.createElement("span");
  text.textContent = message;
  body.append(title, text);
  row.append(mark, body);
  return row;
}

async function validateWizardCredentials() {
  // One wizard operation at a time (round 23): validation must
  // not overlap a running save (Back during the save used to
  // reach here), and claiming locks step navigation until this
  // operation's finally releases it.
  const operationToken = claimWizardOperation();
  if (!operationToken) return;
  const btn = document.getElementById("wizard-validate-btn");
  const results = document.getElementById("wizard-validation-results");
  const saveBtn = document.getElementById("wizard-save-btn");
  const payload = wizardCredentialPayload();

  const seq = wizardSeq;
  let sessionExpired = false;
  // A new validation unbinds any earlier snapshot until it
  // succeeds, and the inputs lock while it runs (round 22), so
  // the payload checked is the payload still in the form when
  // Save is enabled.
  wizardValidatedPayload = null;
  btn.disabled = true;
  btn.textContent = "Validating...";
  saveBtn.disabled = true;
  setWizardCredentialInputsDisabled(true);
  results.replaceChildren(createArchiveState("Checking credentials with Google"));

  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/oauth/validate",
      { method: "POST", timeoutMs: 60000 }, payload);
    if (seq !== wizardSeq) return;
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    const data = await readJsonOrEmpty(res);
    if (seq !== wizardSeq) return; // closed/reopened during the parse
    if (!res.ok) throw new Error(data.detail || "Validation failed.");

    results.replaceChildren();
    (data.checks || []).forEach((check) => {
      results.appendChild(createWizardResultRow(check.ok, check.message));
    });
    // Bind Save to exactly what was validated (round 22).
    wizardValidatedPayload = data.valid ? { ...payload } : null;
    saveBtn.disabled = !data.valid;
    goWizardStep(3);
    if (!data.valid) {
      toast("Credential validation failed. Review the checks above.", "error");
    }
  } catch (err) {
    // A stale completion (wizard closed/reopened, or signed out
    // under it) must not write results into, or disable Save on,
    // the newer generation; the expiry this attempt itself
    // detected still reports (round 22).
    if (seq !== wizardSeq && !sessionExpired) return;
    wizardValidatedPayload = null;
    results.replaceChildren();
    results.appendChild(createWizardResultRow(false, err.message || "Validation failed."));
    saveBtn.disabled = true;
  } finally {
    // Only the operation that still owns the token unlocks
    // navigation/controls (round 23): owning it implies this
    // generation is still current, since close/reopen revokes
    // the token — so a stale finally cannot unlock a newer
    // operation or re-enable Save/inputs on a reopened wizard
    // (round 22). The expiry this attempt itself detected
    // still restores the closed wizard's controls.
    const ownsOperation = releaseWizardOperation(operationToken);
    if (ownsOperation || sessionExpired) {
      btn.disabled = false;
      btn.textContent = "Validate credentials";
      setWizardCredentialInputsDisabled(false);
    }
  }
}

async function saveWizardCredentials() {
  // One wizard operation at a time (round 23), claimed before
  // the snapshot compare: a save attempted while validation
  // runs must not toast, step back, or disable Save underneath
  // it, and claiming locks Back/step navigation so validation
  // cannot be started over this save either.
  const operationToken = claimWizardOperation();
  if (!operationToken) return;
  const btn = document.getElementById("wizard-save-btn");
  const validateBtn = document.getElementById("wizard-validate-btn");
  const payload = wizardCredentialPayload();
  // Save only the credentials validation approved (round 22):
  // anything edited since — during validation, after it, or
  // after a previous save cleared the secret — must be
  // revalidated, however Save came to be enabled.
  if (!wizardPayloadMatches(payload, wizardValidatedPayload)) {
    releaseWizardOperation(operationToken);
    wizardValidatedPayload = null;
    btn.disabled = true;
    toast("Credentials changed since validation. Validate them again before saving.", "error");
    goWizardStep(2);
    return;
  }

  const seq = wizardSeq;
  const toastSeqAtStart = toastSeq;
  let sessionExpired = false;
  btn.disabled = true;
  btn.textContent = "Saving...";
  validateBtn.disabled = true;
  setWizardCredentialInputsDisabled(true);
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/oauth/credentials",
      { method: "POST", timeoutMs: 120000 }, payload);
    if (seq !== wizardSeq) return;
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    const data = await readJsonOrEmpty(res);
    if (seq !== wizardSeq) return; // closed/reopened during the parse
    if (!res.ok) throw new Error(data.detail || "Failed to save credentials.");
    wizardValidatedPayload = null;
    clearFieldValue("wizard-client-secret");
    toast("Google OAuth credentials saved.");
    surfacePoolReloadWarnings(data, toastSeqAtStart);
    // Pool composition/health may have changed: refresh now if
    // Storage is visible, else mark dirty for tab open.
    refreshAccountHealthOrQuota(true);
    goWizardStep(4);
  } catch (err) {
    // No toast into a closed/reopened wizard or a newer session;
    // the expiry this save itself detected still reports. The
    // snapshot survives a failed save so it can be retried as-is.
    if (isUncertainError(err) && seq === wizardSeq) {
      // Ambiguous mutation (round 35): the server may already
      // have stored the credentials and reloaded the pool.
      // Reconcile from the server (storage/health refresh)
      // instead of claiming failure; the wizard stays on this
      // step with its snapshot, so verify before saving again.
      toast(uncertainLead(err, "Saving credentials",
          "saving credentials") +
        ": the server may already have saved them. " +
        "Storage status has been refreshed — verify the " +
        "accounts and Settings before saving again.",
        "error", 0, { persist: true });
      refreshAccountHealthOrQuota(true);
    } else if (seq === wizardSeq || sessionExpired) {
      toast(err.message || "Failed to save credentials.", "error");
    }
  } finally {
    // Guarded like validate (rounds 22-23): only the operation
    // that still owns the token unlocks navigation/controls, so
    // a stale save cannot re-enable Save (or the inputs) on a
    // reopened wizard or unlock a newer validation. Save
    // re-enables only while the validated snapshot still
    // matches, so a successful save (snapshot cleared, secret
    // wiped) cannot be replayed, while a failed save keeps its
    // snapshot and can be retried as-is.
    const ownsOperation = releaseWizardOperation(operationToken);
    if (ownsOperation || sessionExpired) {
      btn.disabled = !wizardPayloadMatches(wizardCredentialPayload(), wizardValidatedPayload);
      btn.textContent = "Save credentials";
      validateBtn.disabled = false;
      validateBtn.textContent = "Validate credentials";
      setWizardCredentialInputsDisabled(false);
    }
  }
}

function copyWizardRedirect() {
  const value = document.getElementById("wizard-redirect-suggestion")?.textContent || "";
  if (!value) return;
  const btn = document.getElementById("wizard-copy-redirect");
  const done = () => {
    if (!btn) return;
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = "Copy"; }, 1600);
  };
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(value).then(done).catch(() => fallbackCopyText(value, done));
  } else {
    fallbackCopyText(value, done);
  }
}

function fallbackCopyText(value, done) {
  const ta = document.createElement("textarea");
  ta.value = value;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand("copy"); } catch (error) { /* ignore */ }
  ta.remove();
  done();
}

async function removeStorageAccount(email, button) {
  // Epoch captured before the confirm (round 22): signing out
  // (or expiry/revocation) under the confirm or the request must
  // not let the removal run under, toast into, or clear a newer
  // session — a stale 401 included.
  const epoch = authEpoch;
  const toastSeqAtStart = toastSeq;
  const ok = await showConfirmDialog({
    title: "Remove Drive Account",
    message: "Remove '" + email + "' from this storage pool? The Google account and its Drive files will not be deleted.",
    okText: "Remove Account",
    danger: true
  });
  if (!ok || !authEpochCurrent(epoch)) return;

  if (button) {
    button.disabled = true;
    button.textContent = "Removing...";
  }

  let sessionExpired = false;
  try {
    const res = await fetchWithStepUp(
      AUTH_URL + "/api/storage/accounts/" + encodeURIComponent(email),
      { method: "DELETE", timeoutMs: 60000 });
    const data = await readJsonOrEmpty(res);
    if (!authEpochCurrent(epoch)) return;
    if (res.status === 401) {
      sessionExpired = true;
      clearExpiredSession();
      throw new Error("Session expired. Please sign in again.");
    }
    if (!res.ok) throw new Error(data.detail || "Failed to remove account.");
    archiveFolderCache.clear(); // pool composition changed under the cache
    toast("Account removed from the storage pool.");
    // Degraded reload (round 6): the deleted account is gone from
    // the swapped snapshot, but another account failed to load
    // and a retry is pending. Fixed toast id dedupes repeat
    // deletes; a clean delete dismisses the stale warning.
    if (data.pool_reload_degraded) {
      toast(typeof data.warning === "string" && data.warning
        ? data.warning
        : "Account removed, but the storage pool reload was degraded: another account failed to load and a reload retry is pending. Check the storage pool / server log.",
        "error", 0, { persist: true, id: "pool-reload-degraded-toast" });
    } else {
      dismissToastById("pool-reload-degraded-toast", toastSeqAtStart);
    }
    loadStoragePoolQuota(true);
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous mutation (round 35): the account may already
      // be removed. Reconcile the quota cards from the server
      // instead of claiming failure over a stale card.
      archiveFolderCache.clear();
      toast(uncertainLead(err, "Removing the account",
          "removing the account") +
        ": it may already be removed. The storage " +
        "pool has been refreshed — check it before trying again.",
        "error", 0, { persist: true });
      loadStoragePoolQuota(true);
      if (button) {
        button.disabled = false;
        button.textContent = "Remove";
      }
    } else if (authEpochCurrent(epoch) || sessionExpired) {
      toast(err.message || "Failed to remove account.", "error");
      if (button) {
        button.disabled = false;
        button.textContent = "Remove";
      }
    }
  }
}

function switchMainTab(tab) {
  const filesTab = document.getElementById("tab-btn-files");
  const storageTab = document.getElementById("tab-btn-storage");
  const fileManagerPane = document.getElementById("file-manager-pane");
  const adminPanel = document.getElementById("admin-panel");
  const storagePane = document.getElementById("storage-pool-pane");

  if (tab === "files") {
    filesTab.classList.add("is-active");
    storageTab.classList.remove("is-active");
    filesTab.setAttribute("aria-selected", "true");
    storageTab.setAttribute("aria-selected", "false");
    filesTab.tabIndex = 0;
    storageTab.tabIndex = -1;
    adminPanel?.classList.remove("hidden");
    fileManagerPane?.classList.remove("hidden");
    storagePane?.classList.add("hidden");
  } else if (tab === "storage") {
    filesTab.classList.remove("is-active");
    storageTab.classList.add("is-active");
    filesTab.setAttribute("aria-selected", "false");
    storageTab.setAttribute("aria-selected", "true");
    filesTab.tabIndex = -1;
    storageTab.tabIndex = 0;
    adminPanel?.classList.add("hidden");
    fileManagerPane?.classList.add("hidden");
    storagePane?.classList.remove("hidden");
    // TTL: re-entering Storage within a minute reuses the cards
    // instead of re-probing every account — unless pool state
    // changed while hidden (dirty) or must-change gates it.
    const quotaFresh = !storageQuotaDirty && !mustChangePassword &&
      storageQuotaLoadedEpoch === authEpoch &&
      Date.now() - storageQuotaLoadedAt < STORAGE_QUOTA_TTL_MS;
    if (!quotaFresh) loadStoragePoolQuota(storageQuotaDirty);
  }
}

// Detailed-banner trust expiry (round 8): a timer, not the
// health poll, bounds how long a detailed (email) banner is
// trusted — health failure, a hidden tab, or must-change must
// not leave a possibly identity-swapped banner naming the
// wrong account indefinitely. On expiry: downgrade to the
// generic count banner, mark quota dirty, reload if visible.
function clearAccountHealthBannerTrustTimer() {
  if (accountHealthBannerTrustTimer !== null) {
    clearTimeout(accountHealthBannerTrustTimer);
    accountHealthBannerTrustTimer = null;
  }
}
function scheduleAccountHealthBannerTrustExpiry() {
  clearAccountHealthBannerTrustTimer();
  if (!accountHealthBannerDetailed || !accountHealthBannerDetailedAt) return;
  const remaining = ACCOUNT_HEALTH_DETAILED_TRUST_MS -
    (Date.now() - accountHealthBannerDetailedAt);
  accountHealthBannerTrustTimer = setTimeout(() => {
    accountHealthBannerTrustTimer = null;
    if (!isAuthenticated || !accountHealthBannerDetailed ||
        accountHealthBannerCount === null || accountHealthBannerCount === 0) return;
    if (Date.now() - accountHealthBannerDetailedAt <
        ACCOUNT_HEALTH_DETAILED_TRUST_MS) {
      scheduleAccountHealthBannerTrustExpiry();
      return;
    }
    accountHealthSnapshotSeq++;
    markStorageQuotaDirty();
    storageQuotaLoadedAt = 0;
    renderGenericAccountHealthBanner(accountHealthBannerCount);
    if (!mustChangePassword &&
        !document.getElementById("storage-pool-pane")?.classList.contains("hidden")) {
      loadStoragePoolQuota(true);
    }
  }, Math.max(0, remaining));
}

// Generic count banner (health poll / trust downgrade): no
// emails without a quota probe, so the action opens Storage.
function renderGenericAccountHealthBanner(n) {
  const banner = document.getElementById("account-health-banner");
  if (!banner) return;
  clearAccountHealthBannerTrustTimer();
  accountHealthBannerCount = n;
  accountHealthBannerDetailed = false;
  accountHealthBannerDetailedKey = null;
  accountHealthBannerDetailedAt = 0;
  banner.replaceChildren();
  if (n === 0 || !isAuthenticated) {
    banner.classList.add("hidden");
    return;
  }
  const text = document.createElement("span");
  text.textContent = "Reconnect required: " + n + " account" + (n === 1 ? "" : "s") +
    " \u2014 Google rejected the stored grant, so " +
    (n === 1 ? "it" : "they") + " cannot serve files until reconnected.";
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-compact";
  btn.textContent = "Review";
  btn.addEventListener("click", () => switchMainTab("storage"));
  banner.append(text, btn);
  banner.classList.remove("hidden");
}

// Returns true when the render was accepted. A quota probe that
// started before the last accepted banner *change* is stale as
// a whole — its identity list may predate a health poll that
// already moved on — so there is no same-count "upgrade"
// exception anymore: that exception installed a dead account's
// identity over a newer generic banner after an identity swap
// (round 7). The caller discards the probe and reruns.
// options.toastSeqAtStart bounds toast dismissal/reconciliation
// to warnings predating the probe (round 8 H2/M2);
// options.verifiedClean is the strict clean shape (non-empty,
// every row ok + identified + non-stale) — anything else does
// not dismiss degraded/reconnect warnings (round 8 M4).
function renderAccountHealthBanner(data, gen = ++accountHealthBannerNextGen, options = {}) {
  const banner = document.getElementById("account-health-banner");
  if (!banner) return false;
  const rows = Array.isArray(data) ? data : [];
  const dead = rows.filter((q) => q && q.health === "reconnect_required");
  const detailedKey = dead.map((q) => q.email).sort().join("\n");
  if (gen < accountHealthBannerGen) return false;
  const toastCutoff = options.toastSeqAtStart ?? toastSeq;
  const snapshotCurrent = options.snapshotCurrent !== false;
  const verifiedAt = options.verifiedAt || Date.now();
  // Same detailed banner already shown: keep DOM/focus as-is,
  // but refresh its trust timestamp — this probe re-verified
  // the identities just now. No generation bump: nothing
  // changed, so an in-flight probe must not go stale (H1).
  if (dead.length > 0 && accountHealthBannerDetailed &&
      detailedKey === accountHealthBannerDetailedKey &&
      !banner.classList.contains("hidden")) {
    accountHealthBannerCount = dead.length;
    // A probe predating the latest health observation does not
    // refresh trust to its landing time (H1): trust runs from
    // when the probe started, the earliest its snapshot can
    // describe, and toasts are not reconciled from it.
    accountHealthBannerDetailedAt = snapshotCurrent
      ? Date.now()
      : Math.min(accountHealthBannerDetailedAt || verifiedAt, verifiedAt);
    scheduleAccountHealthBannerTrustExpiry();
    if (snapshotCurrent) reconcileReconnectToasts(dead, toastCutoff);
    return true;
  }
  const changed = accountHealthBannerCount !== dead.length ||
    accountHealthBannerDetailed !== (dead.length > 0) ||
    accountHealthBannerDetailedKey !== (dead.length > 0 ? detailedKey : null) ||
    banner.classList.contains("hidden") !== (dead.length === 0 || !isAuthenticated);
  if (changed) accountHealthBannerGen = gen;
  accountHealthBannerCount = dead.length;
  accountHealthBannerDetailed = dead.length > 0;
  accountHealthBannerDetailedKey = dead.length > 0 ? detailedKey : null;
  accountHealthBannerDetailedAt = dead.length > 0
    ? (snapshotCurrent ? Date.now() : verifiedAt) : 0;
  if (dead.length > 0) scheduleAccountHealthBannerTrustExpiry();
  else clearAccountHealthBannerTrustTimer();
  banner.replaceChildren();
  if (dead.length === 0 || !isAuthenticated) {
    banner.classList.add("hidden");
    if (dead.length === 0 && isAuthenticated && options.verifiedClean &&
        snapshotCurrent) {
      // Recovery verified by a strict-clean full probe:
      // persistent warnings predating the probe are stale.
      dismissToastById(POOL_WARNING_TOAST_IDS.reconnect, toastCutoff);
      dismissToastById(POOL_WARNING_TOAST_IDS.reconnectUnknown, toastCutoff);
      // Degraded is NOT dismissed here: an all-ok row set can
      // still be a degraded snapshot missing an account. The
      // health poll's explicit pool_reload_degraded=false is
      // the authoritative clear.
    }
    return true;
  }
  if (snapshotCurrent) reconcileReconnectToasts(dead, toastCutoff);
  const text = document.createElement("span");
  text.textContent = "Reconnect required: " + dead.map((q) => q.email).join(", ") +
    " — Google rejected the stored grant, so these accounts cannot serve files until reconnected.";
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-compact";
  btn.textContent = "Reconnect";
  btn.addEventListener("click", () => connectGoogleDrive(dead.length === 1 ? dead[0].email : null));
  banner.append(text, btn);
  banner.classList.remove("hidden");
  return true;
}

// A verified dead set reconciles older persistent toasts
// (round 8 M2): reconnect-unknown is answered, and a reconnect
// toast naming a previous set is replaced with this one.
// Toasts created after the probe started are newer state and
// are left alone; no toast is created where none existed (the
// banner already carries the state).
function reconcileReconnectToasts(dead, toastCutoff) {
  dismissToastById(POOL_WARNING_TOAST_IDS.reconnectUnknown, toastCutoff);
  if (!poolWarningToastExists(POOL_WARNING_TOAST_IDS.reconnect)) return;
  if ((toastSeqById.get(POOL_WARNING_TOAST_IDS.reconnect) || 0) > toastCutoff) return;
  const emails = dead.map((q) => q.email)
    .filter((email) => typeof email === "string" && email !== "");
  toast("Reconnect required for " + emails.length + " account" +
    (emails.length === 1 ? "" : "s") +
    " before uploads can use them again.",
    "error", 0, { persist: true, id: POOL_WARNING_TOAST_IDS.reconnect, items: emails });
}

// Banner from the health poll's accounts_needing_reconnect count.
function renderAccountHealthBannerFromHealth(count, gen = ++accountHealthBannerNextGen, toastSeqAtStart = toastSeq) {
  const banner = document.getElementById("account-health-banner");
  if (!banner || !isAuthenticated || mustChangePassword) return;
  // A health poll that started before the last accepted banner
  // change (e.g. before a reconnect + quota refresh) is stale.
  if (gen < accountHealthBannerGen) return;
  // Malformed count is unknown, not zero (round 9): never let
  // it dismiss warnings or hide the banner.
  if (typeof count !== "number" || !Number.isFinite(count) || count < 0) return;
  accountHealthSnapshotSeq++;
  const n = Math.floor(count);
  const prevCount = accountHealthBannerCount;
  const countChanged = prevCount !== null && n !== prevCount;
  if (n === 0) {
    // Recovery: reconnect warnings predating this poll are
    // stale whatever the previous count was.
    dismissToastById(POOL_WARNING_TOAST_IDS.reconnect, toastSeqAtStart);
    dismissToastById(POOL_WARNING_TOAST_IDS.reconnectUnknown, toastSeqAtStart);
  }
  if (countChanged) {
    // Pool health changed under the cached cards: the TTL must
    // not defeat the banner's own Review action, and a visible
    // Storage pane reloads now instead of at the next tab
    // round-trip (round 7). This is an actual banner change,
    // so it takes the generation (round 8 H1).
    accountHealthBannerGen = gen;
    markStorageQuotaDirty();
    storageQuotaLoadedAt = 0;
    if (!document.getElementById("storage-pool-pane")?.classList.contains("hidden")) {
      loadStoragePoolQuota(true);
    }
  }
  if (n === prevCount) {
    if (n === 0) return; // already hidden; no-op poll, no gen bump
    if (accountHealthBannerDetailed) {
      // Same count is not same identity: trust the detailed
      // banner only briefly after its verifying probe. The
      // trust timer downgrades on expiry even if polls stop;
      // a poll landing after expiry downgrades here too.
      if (Date.now() - accountHealthBannerDetailedAt <
          ACCOUNT_HEALTH_DETAILED_TRUST_MS) return;
      accountHealthBannerGen = gen;
      markStorageQuotaDirty();
      storageQuotaLoadedAt = 0;
      if (!document.getElementById("storage-pool-pane")?.classList.contains("hidden")) {
        loadStoragePoolQuota(true);
      }
      renderGenericAccountHealthBanner(n);
      return;
    }
    if (!banner.classList.contains("hidden") &&
        banner.childElementCount > 0) {
      return; // generic banner already shown; no-op, no gen bump
    }
  }
  // First render (prevCount null) or count change: actual change.
  accountHealthBannerGen = gen;
  renderGenericAccountHealthBanner(n);
}

// Pool state changed somewhere that may not be looking at the
// Storage tab: refresh the full quota only when it is visible,
// otherwise the cheap health poll updates banner + RAM pill and
// the quota load stays deferred until the tab opens.
function refreshAccountHealthOrQuota(refresh = false) {
  if (!document.getElementById("storage-pool-pane")?.classList.contains("hidden")) {
    loadStoragePoolQuota(refresh);
  } else {
    // Record the intent: opening Storage later must probe fresh
    // (or queue a rerun behind an in-flight pre-change load),
    // not coalesce into stale cards/banner.
    if (refresh) markStorageQuotaDirty();
    updateRamPill(true);
  }
}

// Last rendered pool-summary rows + owning epoch
// (round 41 L3): the render-auth fallback clears the
// summary DOM, and re-deriving it needed the rows --
// they lived only in the quota load's local scope, so
// the summary stayed gone until the next Storage load.
let lastPoolSummaryRows = null;
let lastPoolSummaryEpoch = -1;
function renderPoolSummary(data) {
  const summary = document.getElementById("pool-summary");
  if (!summary) return;
  const rows = Array.isArray(data) ? data : [];
  lastPoolSummaryRows = rows.length ? rows : null;
  lastPoolSummaryEpoch = rows.length ? authEpoch : -1;
  if (rows.length === 0) {
    summary.classList.add("hidden");
    summary.replaceChildren();
    return;
  }
  let used = 0, limit = 0, free = 0;
  rows.forEach((q) => {
    const qLimit = finiteNumber(q.limit);
    if (qLimit > 0) {
      used += finiteNumber(q.usage);
      limit += qLimit;
      free += finiteNumber(q.free);
    }
  });
  const pct = limit > 0 ? ((used / limit) * 100).toFixed(1) : "0.0";
  summary.replaceChildren();
  const title = document.createElement("strong");
  title.textContent = "Pool total";
  const detail = document.createElement("span");
  detail.textContent = formatBytes(used) + " used of " + formatBytes(limit) +
    " (" + pct + "%) · " + formatBytes(free) + " free across " +
    rows.length + (rows.length === 1 ? " account" : " accounts");
  summary.append(title, detail);
  summary.classList.remove("hidden");
}

// Coalescing wrapper: concurrent callers share one in-flight
// per-account Google probe instead of firing parallel ones whose
// results the seq guard then discards. refresh=true (pool state
// changed during the load) queues exactly one rerun.
function loadStoragePoolQuota(refresh = false) {
  const quotaContainer = document.getElementById("app-quota-container");
  if (isAuthenticated && mustChangePassword) {
    // Storage status is gated until the password changes (tab
    // switch, OAuth-complete message, reconnect poll): show the
    // state instead of firing a doomed fetch + error. Drop the
    // in-flight reference too, or the first post-change load
    // would coalesce into this invalidated one and never run.
    storageSeq++;
    storageQuotaInFlight = null;
    storageQuotaRefreshQueued = false;
    // Must-change is "unknown", not verified clean (round 8
    // M3): keep the dirty intent and the existing banner/toasts
    // untouched — rendering an empty banner here dismissed
    // persistent pool warnings with no probe behind it. The
    // first post-change Storage entry probes fresh.
    markStorageQuotaDirty();
    storageQuotaLoadedAt = 0;
    storageQuotaLoadedEpoch = -1;
    renderPoolSummary([]);
    quotaContainer?.replaceChildren(createArchiveState(
      "Set a new admin password in Settings to continue."));
    quotaContainer?.setAttribute("aria-busy", "false");
    return Promise.resolve();
  }
  if (storageQuotaInFlight && storageQuotaInFlight.epoch === authEpoch) {
    // A refresh intent (or dirty flag from while hidden) during
    // an in-flight pre-change load queues exactly one rerun.
    // The dirty flag itself is NOT cleared here: only a
    // successful probe that started after the intent clears it
    // (round 7), so a failed rerun still retries on next entry.
    if (refresh) markStorageQuotaDirty();
    if (refresh || storageQuotaDirty) {
      storageQuotaRefreshQueued = true;
    }
    return storageQuotaInFlight.promise;
  }
  if (refresh) markStorageQuotaDirty();
  const epoch = authEpoch;
  const promise = (async () => {
    try {
      let staleReruns = 0;
      do {
        storageQuotaRefreshQueued = false;
        const result = await loadStoragePoolQuotaOnce();
        // Probe discarded as banner-stale, rendered from stale
        // rows, or predating the latest health observation
        // (round 9 H1/H4): rerun for a consistent banner +
        // cards + TTL. Unbounded while dirty + Storage visible
        // (round 8 H1 — a capped rerun left the pane stuck on
        // stale cards / the loading state), with backoff so a
        // health-change storm cannot loop probes hot. Hidden:
        // stop; the dirty flag makes the next entry probe.
        if ((result === "stale" || result === "stale-rows" ||
             result === "snapshot-stale") && storageQuotaDirty &&
            !document.getElementById("storage-pool-pane")?.classList.contains("hidden")) {
          staleReruns++;
          const backoff = Math.min(30000, 250 * 2 ** Math.min(staleReruns - 1, 7));
          await new Promise((resolve) => setTimeout(resolve, backoff));
          if (authEpochCurrent(epoch) && isAuthenticated && !mustChangePassword) {
            storageQuotaRefreshQueued = true;
          }
        }
      } while (storageQuotaRefreshQueued && authEpochCurrent(epoch) && isAuthenticated);
    } finally {
      if (storageQuotaInFlight?.promise === promise) {
        storageQuotaInFlight = null;
        storageQuotaRefreshQueued = false;
      }
    }
  })();
  storageQuotaInFlight = { epoch, promise };
  return promise;
}

async function loadStoragePoolQuotaOnce() {
  const quotaContainer = document.getElementById("app-quota-container");
  const seq = ++storageSeq;
  const bannerGen = ++accountHealthBannerNextGen;
  const epoch = authEpoch;
  // Dirty intents this probe can satisfy: recorded up to now.
  // Intents landing during the probe keep the flag (and queue
  // a rerun via the wrapper); failure keeps/sets it too.
  const dirtySeqAtStart = storageQuotaDirtySeq;
  const toastSeqAtStart = toastSeq;
  const snapshotSeqAtStart = accountHealthSnapshotSeq;
  const probeStartedAt = Date.now();
  // No loading churn when cards are already on screen: keep them
  // (aria-busy) until the fresh probe lands.
  const hasCards = !!quotaContainer?.querySelector(".quota-card");
  if (!hasCards) {
    quotaContainer.replaceChildren(createArchiveState("Reading storage pool capacity"));
  }
  quotaContainer?.setAttribute("aria-busy", "true");
  try {
    // Requires an admin token — the endpoint is no longer gated by Host alone.
    const res = await apiFetch(AUTH_URL + "/api/storage/status", {
      // One Google quota probe per pooled account.
      timeoutMs: 60000
    });
    if (seq !== storageSeq) return; // superseded, or signed out meanwhile
    if (res.status === 401) {
      clearExpiredSession();
      return;
    }
    if (!res.ok) throw new Error("Failed to fetch quota status.");
    // readJsonOrEmpty (round 35): a malformed body becomes {}
    // and the strict shape check below reports it as malformed
    // instead of leaking a raw SyntaxError message.
    const data = await readJsonOrEmpty(res);
    if (seq !== storageSeq || !isAuthenticated) return;
    // Strict shape (round 8 M4): a non-array success body is
    // malformed, not an empty clean pool.
    if (!Array.isArray(data) || data.some((q) => !q ||
        typeof q.email !== "string" || q.email === "" ||
        !["ok", "error", "reconnect_required"].includes(q.health))) {
      throw new Error("Malformed storage status response.");
    }
    const rows = data;
    // Stale rows (superseded probe round): render them, but
    // they describe the previous account set/grant — no TTL
    // stamp, dirty stays set, and they never verify clean.
    const headerStale = res.headers.get("X-Storage-Status-Stale") === "true";
    const stale = headerStale || rows.some((q) => q && q.stale === true);
    const snapshotCurrent = snapshotSeqAtStart === accountHealthSnapshotSeq;
    // Unknown banner state (round 9 H2): stale, empty, or
    // error-row results do not prove the reconnect set — they
    // must not reset the banner, refresh its trust, or
    // reconcile/dismiss toasts. The existing banner stands
    // until a known probe or a health count replaces it.
    const bannerKnown = !stale && rows.length > 0 &&
      rows.every((q) => q.health !== "error");
    const verifiedClean = bannerKnown && snapshotCurrent &&
      rows.every((q) =>
        q && typeof q.email === "string" && q.email !== "" &&
        q.health === "ok" && q.stale !== true);
    // Banner-stale probe (round 7): a newer health render landed
    // while this probe ran, so its identities/cards may already
    // be wrong. Discard the whole result — no TTL stamp, no
    // cards — and let the wrapper rerun, instead of accepting
    // cards whose banner was dropped.
    if (bannerGen < accountHealthBannerGen) {
      markStorageQuotaDirty();
      return "stale";
    }
    if (!bannerKnown || !snapshotCurrent) {
      // Unknown or pre-observation snapshot: no TTL stamp and
      // the dirty intent survives for the rerun/next entry.
      markStorageQuotaDirty();
      storageQuotaLoadedAt = 0;
    } else {
      storageQuotaLoadedAt = Date.now();
      storageQuotaLoadedEpoch = epoch;
      if (storageQuotaDirtySeq === dirtySeqAtStart) {
        storageQuotaDirty = false;
      }
    }
    quotaContainer.replaceChildren();
    if (bannerKnown) {
      renderAccountHealthBanner(rows, bannerGen,
        { toastSeqAtStart, verifiedClean, snapshotCurrent,
          verifiedAt: probeStartedAt });
    }
    renderPoolSummary(rows);
    if (rows.length === 0) {
      quotaContainer.appendChild(createArchiveState("No active storage pool"));
      return stale ? "stale-rows" : undefined;
    }

    const cardsFragment = document.createDocumentFragment();
    rows.forEach(quota => {
      const usage = finiteNumber(quota.usage);
      const limit = finiteNumber(quota.limit);
      const free = finiteNumber(quota.free);
      const parsedPercent = limit > 0 ? Math.min(100, Math.max(0, (usage / limit) * 100)) : 0;
      const usedPercent = parsedPercent.toFixed(1);
      let progressColor = "var(--success)";
      if (parsedPercent > 90) progressColor = "var(--danger)";
      else if (parsedPercent > 75) progressColor = "var(--warning)";

      const card = document.createElement("article");
      card.className = "quota-card";

      const header = document.createElement("div");
      header.className = "quota-card-header";
      const email = document.createElement("h3");
      email.className = "quota-email";
      email.textContent = quota.email;
      header.appendChild(email);

      const badge = document.createElement("span");
      const health = quota.health || "ok";
      badge.className = "health-badge health-" + health;
      badge.textContent = health === "reconnect_required" ? "Reconnect required"
        : health === "error" ? "Error" : "OK";
      if (quota.health_message) badge.title = quota.health_message;
      header.appendChild(badge);

      if (health === "reconnect_required") {
        const reconnect = document.createElement("button");
        reconnect.type = "button";
        reconnect.className = "btn quota-reconnect-btn";
        reconnect.textContent = "Reconnect";
        reconnect.setAttribute("aria-label", "Reconnect " + quota.email);
        reconnect.addEventListener("click", () => connectGoogleDrive(quota.email));
        header.appendChild(reconnect);
      }

      if (quota.removable) {
        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "btn quota-remove-btn";
        remove.textContent = "Remove";
        header.appendChild(remove);
      }

      const info = document.createElement("div");
      info.className = "quota-info";
      const used = document.createElement("span");
      used.textContent = "Used: " + formatBytes(usage);
      const limitEl = document.createElement("span");
      limitEl.textContent = "Limit: " + formatBytes(limit);
      info.append(used, limitEl);

      const track = document.createElement("div");
      track.className = "progress-bar-bg";
      track.setAttribute("role", "progressbar");
      track.setAttribute("aria-label", "Storage used for " + quota.email);
      track.setAttribute("aria-valuemin", "0");
      track.setAttribute("aria-valuemax", "100");
      track.setAttribute("aria-valuenow", usedPercent);
      track.setAttribute("aria-valuetext", usedPercent + "% used");
      const fill = document.createElement("div");
      fill.className = "progress-bar-fill";
      fill.style.width = parsedPercent + "%";
      fill.style.background = progressColor;
      track.appendChild(fill);

      const footer = document.createElement("div");
      footer.className = "quota-footer";
      const freeEl = document.createElement("span");
      freeEl.textContent = "Free: " + formatBytes(free);
      const percent = document.createElement("span");
      percent.className = "quota-used-label";
      percent.style.color = progressColor;
      percent.textContent = usedPercent + "% used" +
        (quota.stale || headerStale ? " (stale)" : "");
      footer.append(freeEl, percent);
      card.append(header, info, track, footer);

      const removeButton = card.querySelector(".quota-remove-btn");
      removeButton?.setAttribute("aria-label", "Remove " + quota.email + " from storage pool");
      removeButton?.addEventListener("click", () => removeStorageAccount(quota.email, removeButton));
      cardsFragment.appendChild(card);
    });
    quotaContainer.appendChild(cardsFragment);
    if (stale) return "stale-rows";
    if (!snapshotCurrent && bannerKnown) return "snapshot-stale";
  } catch (err) {
    if (seq === storageSeq) {
      // Failed probe: cards (if any) are pre-change and the TTL
      // must not suppress the retry on next Storage entry.
      markStorageQuotaDirty();
      if (hasCards) {
        // Keep the stale cards rather than blanking the pane on
        // a transient probe failure; say so in a toast.
        toast("Failed to fetch storage status: " + err.message, "error");
      } else {
        quotaContainer.replaceChildren(createArchiveState("Failed to fetch storage status: " + err.message, true));
      }
    }
  } finally {
    if (seq === storageSeq) quotaContainer?.setAttribute("aria-busy", "false");
  }
}

// ---- Preview, undo toast ----

function toastWithAction(message, actionLabel, onAction, duration = 8000) {
  const container = ensureToastContainer();
  capNonPersistentToasts(container);
  const el = document.createElement("div");
  // glass-toast-with-action: the base toast grid reserves a 20px
  // first column for the icon toast() renders; this toast has no
  // icon, so without its own column layout the message body was
  // squeezed into that 20px column.
  el.className = "glass-toast glass-toast-with-action info";
  el.setAttribute("role", "status");
  const body = document.createElement("div");
  body.className = "glass-toast-body";
  body.textContent = message;
  const action = document.createElement("button");
  action.className = "glass-toast-action";
  action.type = "button";
  action.textContent = actionLabel;
  const close = document.createElement("button");
  close.className = "glass-toast-close";
  close.type = "button";
  close.setAttribute("aria-label", "Close");
  close.textContent = "×";
  el.append(body, action, close);
  container.appendChild(el);
  requestAnimationFrame(() => el.classList.add("show"));
  const remove = () => {
    el.classList.add("hide");
    el.classList.remove("show");
    setTimeout(() => removeToastEl(el), 220);
  };
  const timer = duration > 0 ? setTimeout(remove, duration) : null;
  close.addEventListener("click", () => { clearTimeout(timer); remove(); });
  action.addEventListener("click", async () => {
    clearTimeout(timer);
    action.disabled = true;
    try {
      await onAction();
      remove();
    } catch (err) {
      toast(err.message || "Action failed.", "error");
      remove();
    }
  });
}

function isPreviewable(file) {
  const mime = (file.mime_type || "").toLowerCase();
  // SVG is served as an attachment by design (anti-XSS), so a
  // Preview button for it could never render — download-only.
  if (mime.startsWith("image/svg+xml") || /\.svg$/i.test(file.name || "")) return false;
  return mime.startsWith("image/") || mime.startsWith("video/") ||
    mime.startsWith("audio/") || mime.startsWith("text/") ||
    mime === "application/pdf";
}

// Text previews fetch at most this many bytes (first 256 KiB),
// matching the backend's inline text cap. The Range header asks
// the server for just that slice; if a server/proxy ignores the
// range and answers 200 with the whole file, the body is still
// read through a capped stream reader and cancelled at the cap,
// so a multi-GB text file is never downloaded to preview it.
const TEXT_PREVIEW_CAP_BYTES = 256 * 1024;

async function readTextPreviewCapped(res) {
  const cap = TEXT_PREVIEW_CAP_BYTES;
  // Truncation evidence from headers: a 206 whose Content-Range
  // total runs past the slice served, or a 200 whose
  // Content-Length exceeds the cap.
  let truncated = false;
  const contentRange = res.headers.get("Content-Range") || "";
  const rangeMatch = contentRange.match(/bytes\s+(\d+)-(\d+)\/(\d+|\*)/i);
  if (rangeMatch && rangeMatch[3] !== "*") {
    truncated = Number(rangeMatch[2]) + 1 < Number(rangeMatch[3]);
  }
  const contentLength = Number(res.headers.get("Content-Length"));
  if (res.status === 200 && Number.isFinite(contentLength) && contentLength > cap) {
    truncated = true;
  }
  if (!res.body || typeof res.body.getReader !== "function") {
    const buffer = await res.arrayBuffer();
    if (buffer.byteLength > cap) truncated = true;
    return {
      text: new TextDecoder().decode(buffer.slice(0, cap)),
      truncated
    };
  }
  const reader = res.body.getReader();
  const chunks = [];
  let received = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      if (received + value.byteLength > cap) {
        chunks.push(value.slice(0, cap - received));
        received = cap;
        truncated = true;
        // Stop the transfer: the rest of the file is not wanted.
        try { await reader.cancel(); } catch (error) {}
        break;
      }
      chunks.push(value);
      received += value.byteLength;
      // A 206 slice that filled the cap exactly may still be a
      // prefix; the Content-Range check above decides. A 200
      // that fills it without a usable Content-Length is
      // treated as truncated only if more bytes actually arrive
      // (the branch above), so an exactly-256KiB file is whole.
    }
  } finally {
    try { reader.releaseLock(); } catch (error) {}
  }
  const bytes = new Uint8Array(received);
  let offset = 0;
  chunks.forEach((chunk) => { bytes.set(chunk, offset); offset += chunk.byteLength; });
  // A cap cut can split a multi-byte character; TextDecoder
  // renders the partial sequence as U+FFFD at the very end,
  // which the truncated note below already explains.
  return { text: new TextDecoder().decode(bytes), truncated };
}

// In-flight preview ticket/text fetch, aborted when the modal
// closes or another preview supersedes it: without this the
// transfer (and its ticket) ran to completion behind a closed
// modal. Media elements stop via closePreview detaching src.
let previewAbortController = null;
// No thumbnail endpoint exists on the backend (checked round
// 34: no thumbnail route), so an image preview always
// downloads and decodes the full-size original. Above this
// size the admin is warned and must confirm first, instead of
// a stray Preview click pulling e.g. a 200 MB photo over a
// slow link; async decoding keeps the panel responsive while
// it loads. Residual: the transfer itself stays full-size
// until the backend grows a thumbnail route.
const LARGE_IMAGE_PREVIEW_BYTES = 25 * 1024 * 1024;
async function previewFile(file) {
  const previewMime = (file.mime_type || "").toLowerCase();
  const previewSize = file.size == null ? NaN : Number(file.size);
  if (previewMime.startsWith("image/") &&
      Number.isFinite(previewSize) &&
      previewSize > LARGE_IMAGE_PREVIEW_BYTES) {
    const epochAtConfirm = authEpoch;
    const ok = await showConfirmDialog({
      title: "Large image preview",
      message: "'" + file.name + "' is " + formatBytes(previewSize) +
        ". There is no thumbnail, so previewing downloads and " +
        "decodes the full-size image. Continue?",
      okText: "Preview full-size"
    });
    if (!ok || !authEpochCurrent(epochAtConfirm)) return;
  }
  const seq = ++previewSeq;
  previewAbortController?.abort();
  const abortController = new AbortController();
  previewAbortController = abortController;
  const epoch = authEpoch;
  const body = document.getElementById("preview-body");
  document.getElementById("preview-title").textContent = file.name;
  body.replaceChildren(createArchiveState("Loading preview"));
  openGlassModal("preview-modal");
  // A 401 at either step (ticket mint or the ticket download)
  // means the session is gone: run the same expiry flow as the
  // directory loader instead of leaving a dead preview modal
  // over an authenticated-looking panel. Epoch-checked so a
  // stale preview cannot clear a newer session.
  const sessionExpired = () => {
    if (seq !== previewSeq || epoch !== authEpoch) return true;
    clearExpiredSession();
    toast("Your admin session expired. Sign in again.", "error");
    loadDirectory(null);
    return true;
  };
  try {
    const res = await apiFetch(API_URL + downloadPathFor(file) + "/ticket", {
      method: "POST", signal: abortController.signal, timeoutMs: 30000
    });
    if (seq !== previewSeq) return; // closed or another preview opened
    if (res.status === 401) { sessionExpired(); return; }
    if (!res.ok) throw new Error("Failed to authorize preview.");
    const data = await readJsonOrEmpty(res);
    if (seq !== previewSeq) return;
    if (!data.ticket) throw new Error("Failed to authorize preview.");
    const url = new URL(BACKEND_URL + downloadPathFor(file));
    url.searchParams.set("ticket", data.ticket);
    url.searchParams.set("inline", "1");
    const mime = (file.mime_type || "").toLowerCase();
    let el;
    let truncatedNote = null;
    // An expired ticket / 404 must not leave a broken-media icon or
    // a blank frame with no explanation. Seq/epoch-guarded so the
    // error fired by closePreview detaching the source (seq already
    // bumped) cannot paint into a newer preview or signed-out panel.
    const onMediaError = (event) => {
      const el = event?.currentTarget;
      // A transient error after media has loaded/started playing
      // must not destroy a working player; only a failure to load
      // at all replaces the preview with the error state.
      if (el && typeof el.readyState === "number" && el.readyState > 0) return;
      if (el?.tagName === "IMG" && el.complete && el.naturalWidth > 0) return;
      if (seq === previewSeq && epoch === authEpoch) {
        body.replaceChildren(createArchiveState(
          "Failed to load preview. The download link may have expired — close and try again.", true));
      }
    };
    if (mime.startsWith("image/")) {
      el = document.createElement("img");
      el.alt = file.name;
      // Full-size original (see LARGE_IMAGE_PREVIEW_BYTES);
      // async decoding keeps the panel responsive while it
      // downloads/decodes, CSS caps only the display size.
      el.decoding = "async";
      el.referrerPolicy = "no-referrer";
      el.addEventListener("error", onMediaError);
      el.src = url;
    } else if (mime.startsWith("video/")) {
      el = document.createElement("video");
      el.controls = true;
      el.preload = "metadata";
      el.playsInline = true;
      el.addEventListener("error", onMediaError);
      el.src = url;
    } else if (mime.startsWith("audio/")) {
      el = document.createElement("audio");
      el.controls = true;
      el.preload = "metadata";
      el.addEventListener("error", onMediaError);
      el.src = url;
    } else if (mime === "application/pdf") {
      el = document.createElement("iframe");
      el.title = file.name;
      el.referrerPolicy = "no-referrer";
      // Deliberately no sandbox attribute: sandboxing (even
      // allow-scripts) blocks the browser's built-in PDF viewer
      // in Chrome, turning the preview into a blank frame. The
      // ticket URL is same-origin and short-lived, and the
      // backend serves PDFs inline only for this preview path.
      // Escape inside the frame never reaches the parent document's
      // modal handler. When the frame document is accessible
      // (same-origin, non-viewer), forward Escape to closePreview.
      // A cross-origin frame or the browser's PDF viewer exposes no
      // document: that limitation stands (see the sentinel comment
      // in bindGlassModalChrome) — Tab exits the frame to Close,
      // where Escape works, and the Close button always works.
      el.addEventListener("error", onMediaError);
      el.addEventListener("load", () => {
        try {
          el.contentDocument?.addEventListener("keydown", (e) => {
            if (e.key === "Escape" && activeGlassModalId === "preview-modal" && !e.isComposing) closePreview();
          });
        } catch (error) { /* cross-origin frame: no access */ }
      });
      el.src = url;
    } else {
      // Range-capped text fetch (see TEXT_PREVIEW_CAP_BYTES). A
      // known-empty file skips the Range header: any range of a
      // 0-byte file is unsatisfiable (416) on the backend.
      const knownSize = file.size == null ? NaN : Number(file.size);
      const headers = {};
      if (!(Number.isFinite(knownSize) && knownSize === 0)) {
        headers.Range = "bytes=0-" + (TEXT_PREVIEW_CAP_BYTES - 1);
      }
      const textRes = await apiFetch(url, {
        headers, signal: abortController.signal, timeoutMs: 30000
      });
      if (seq !== previewSeq) {
        try { await textRes.body?.cancel(); } catch (error) {}
        return;
      }
      if (textRes.status === 401) { sessionExpired(); return; }
      let previewText = "";
      let truncated = false;
      if (textRes.status === 416 &&
          /\/0\s*$/.test(textRes.headers.get("Content-Range") || "")) {
        previewText = ""; // empty file raced the size check
      } else if (textRes.status === 200 || textRes.status === 206) {
        const capped = await readTextPreviewCapped(textRes);
        if (seq !== previewSeq) return;
        previewText = capped.text;
        truncated = capped.truncated ||
          (Number.isFinite(knownSize) && knownSize > TEXT_PREVIEW_CAP_BYTES);
      } else {
        throw new Error("Failed to load preview.");
      }
      el = document.createElement("pre");
      // Keyboard-scrollable (round 18): the pre overflows
      // (overflow:auto) but was not focusable, so keyboard users
      // could not scroll it. tabindex=0 puts it in the modal Tab
      // cycle (visibleFocusableElements) before Close.
      el.tabIndex = 0;
      el.setAttribute("aria-label", file.name);
      el.textContent = previewText;
      if (truncated) {
        truncatedNote = document.createElement("p");
        truncatedNote.className = "preview-truncated-note";
        truncatedNote.textContent =
          "Preview truncated: showing the first 256 KiB. Download the file to see the rest.";
      }
    }
    if (seq !== previewSeq) return;
    el.className = "preview-media";
    if (truncatedNote) {
      const wrap = document.createElement("div");
      wrap.className = "preview-text-wrap";
      wrap.append(el, truncatedNote);
      body.replaceChildren(wrap);
    } else {
      body.replaceChildren(el);
    }
  } catch (err) {
    if (seq === previewSeq && epoch === authEpoch) {
      body.replaceChildren(createArchiveState(err.message || "Preview failed.", true));
    }
  }
}

function closePreview() {
  previewSeq++;
  previewAbortController?.abort();
  previewAbortController = null;
  // Stop playback and release the stream: hiding the modal alone would
  // keep audio/video playing (and downloading) behind the panel.
  document.querySelectorAll("#preview-body video, #preview-body audio").forEach((media) => {
    try {
      media.pause();
      media.removeAttribute("src");
      media.load();
    } catch (error) { /* already detached */ }
  });
  closeGlassModal("preview-modal");
  document.getElementById("preview-body")?.replaceChildren();
}
document.querySelector('[data-close-modal="preview-modal"]')
  ?.addEventListener("click", closePreview);

// ---- Security settings: session revocation, TOTP, backup ----

// In-flight guard for the security actions. None of them disabled
// their button while running, so a double-click — or clicking a
// second action while the first waited on its confirm/step-up
// prompt — fired overlapping requests: two TOTP setups racing to
// overwrite pendingTOTPSecret, an export downloading while an
// import replaced the config, a second revoke/import confirmation
// stacked over the first. runSecurityAction admits one action at a
// time and disables ALL six buttons for its whole run (the
// confirm/RESTORE prompt and any step-up retry included, since the
// handler awaits them), then re-enables them in finally, so early
// validation returns, cancels and errors cannot leave the panel
// stuck disabled. None of the six is disabled for any other
// reason, so unconditional re-enable is safe; success paths that
// sign out (revoke, import) or hide their area (TOTP enable)
// re-enable into a hidden/signed-out UI, ready for the next
// sign-in or setup.
//
// Round 17: the run also disables Save settings / Cancel / Logout /
// wizard launch and refuses to start during a settings save, so the
// admin cannot save over, close Settings under, or sign out under a
// running action (closeSettingsModal/handleLogout/handleSaveSettings
// refuse too, for Escape/backdrop/implicit-submit paths a disabled
// button cannot block). Sign-out from elsewhere (expiry, another
// tab) is still possible, so each handler also re-checks its
// captured authEpoch after every await and drops its completion —
// no TOTP secret repopulated and no backup downloaded into a
// signed-out panel.
const SECURITY_ACTION_BUTTON_IDS = [
  "revoke-sessions-btn", "totp-setup-btn", "totp-enable-btn",
  "totp-disable-btn", "backup-export-btn", "backup-import-btn"
];
const SECURITY_ACTION_BLOCKED_BUTTON_IDS = [
  "settings-submit-btn", "settings-cancel-btn", "auth-btn", "launch-wizard-btn"
];

async function runSecurityAction(action) {
  if (securityActionInFlight) return;
  if (settingsSaveInFlight) {
    toast("Wait for settings to finish saving before running a security action.", "info");
    return;
  }
  securityActionInFlight = true;
  const buttons = SECURITY_ACTION_BUTTON_IDS
    .concat(SECURITY_ACTION_BLOCKED_BUTTON_IDS)
    .map((id) => document.getElementById(id))
    .filter(Boolean);
  buttons.forEach((btn) => { btn.disabled = true; });
  try {
    await action();
  } finally {
    securityActionInFlight = false;
    buttons.forEach((btn) => { btn.disabled = false; });
  }
}

async function handleRevokeSessions() {
  const epoch = authEpoch;
  const ok = await showConfirmDialog({
    title: "Sign out everywhere",
    message: "Revoke every admin session, including this one? You will need to sign in again.",
    okText: "Sign out everywhere",
    danger: true
  });
  if (!ok || !authEpochCurrent(epoch)) return;
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/auth/revoke-sessions", { method: "POST" }, {});
    if (!authEpochCurrent(epoch)) return;
    if (!res.ok) {
      const data = await readJsonOrEmpty(res);
      if (!authEpochCurrent(epoch)) return;
      throw new Error(data.detail || "Failed to revoke sessions.");
    }
    resetAuthedUi();
    toast("All sessions revoked. Sign in again.");
    loadDirectory(null);
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous mutation (round 35): revocation includes this
      // session, so probe auth state instead of claiming
      // failure — a dead session means it almost certainly
      // went through (same pattern as backup import).
      let sessionGone = false;
      let sessionAlive = false;
      try {
        const me = await apiFetch(AUTH_URL + "/api/auth/me",
          { timeoutMs: 15000 });
        sessionGone = me.status === 401;
        sessionAlive = me.ok;
        if (me.ok) await readJsonOrEmpty(me).catch(() => ({}));
      } catch (probeError) { /* uncertain either way */ }
      if (!authEpochCurrent(epoch)) return;
      if (sessionGone) {
        resetAuthedUi();
        toast(uncertainCause(err, "Revoking sessions",
            "revoking sessions") + ", and this session " +
          "has ended, so the revocation likely completed. " +
          "Sign in again.", "error", 0, { persist: true });
        loadDirectory(null);
      } else {
        toast(uncertainLead(err, "Revoking sessions",
            "revoking sessions") +
          ": other sessions may or may not have been " +
          "revoked" + (sessionAlive
            ? " (this session is still active)" : "") +
          ". Try again if you still want every session signed out.",
          "error", 0, { persist: true });
      }
    } else if (authEpochCurrent(epoch)) {
      toast(err.message || "Failed to revoke sessions.", "error");
    }
  }
}

function renderTOTPSettings(enabled) {
  const status = document.getElementById("totp-status");
  if (status) {
    status.textContent = enabled
      ? "Two-factor authentication is ON. Login requires an authenticator code."
      : "Two-factor authentication is off.";
  }
  document.getElementById("totp-setup-btn")?.classList.toggle("hidden", enabled);
  document.getElementById("totp-disable-area")?.classList.toggle("hidden", !enabled);
  if (enabled) document.getElementById("totp-setup-area")?.classList.add("hidden");
}

// reconcileTOTPEnabled reloads just the TOTP state from the
// settings GET after an ambiguous security-action timeout
// (round 35) and renders it, without repopulating the settings
// form (unsaved edits and its CAS token stay untouched).
// Returns true/false, or null when the state could not be read.
async function reconcileTOTPEnabled(epoch) {
  try {
    const res = await apiFetch(AUTH_URL + "/api/admin/settings",
      { timeoutMs: 15000 });
    if (!res.ok || !authEpochCurrent(epoch)) return null;
    const data = await readJsonOrEmpty(res);
    if (!authEpochCurrent(epoch) ||
        typeof data?.totp_enabled !== "boolean") return null;
    totpEnabledKnown = data.totp_enabled;
    renderTOTPSettings(data.totp_enabled);
    return data.totp_enabled;
  } catch (probeError) {
    return null;
  }
}

async function handleTOTPSetup() {
  const epoch = authEpoch;
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/totp/setup", { method: "POST" }, {});
    const data = await readJsonOrEmpty(res);
    // Signed out while setup was in flight: never repopulate the
    // pending secret or its DOM text into the signed-out panel.
    if (!authEpochCurrent(epoch)) return;
    if (!res.ok) throw new Error(data.detail || "Failed to start two-factor setup.");
    // Validate the secret shape before showing/storing
    // it (round 41 L2): a malformed/empty body used to
    // render "undefined" as the secret and stash it as
    // the pending secret, so enable could only fail
    // confusingly. A pending secret may already exist
    // server-side, so this takes the uncertain path
    // (clear + reconcile + start again), not plain
    // failure over a stale secret display.
    if (typeof data.secret !== "string" ||
        !/^[A-Z2-7]{16,}={0,6}$/.test(data.secret) ||
        typeof data.otpauth_uri !== "string" ||
        !data.otpauth_uri.startsWith("otpauth://")) {
      throw apiNetworkError();
    }
    pendingTOTPSecret = data.secret;
    document.getElementById("totp-secret-value").textContent = data.secret;
    document.getElementById("totp-uri-value").textContent = data.otpauth_uri;
    document.getElementById("totp-setup-area")?.classList.remove("hidden");
    document.getElementById("totp-enable-code")?.focus();
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous (round 35): a new pending secret may already
      // exist server-side, but it never reached this page, and
      // any earlier secret is presumed overwritten. Clear the
      // stale secret, reconcile the on/off state, and have the
      // admin start setup again for a secret they can see.
      clearTOTPSecretDom();
      await reconcileTOTPEnabled(epoch);
      if (authEpochCurrent(epoch)) {
        toast(uncertainLead(err, "Starting two-factor setup",
            "starting two-factor setup") +
          " and any secret shown before may " +
          "no longer be valid. Start the setup again to get a " +
          "fresh secret.", "error", 0, { persist: true });
      }
    } else if (authEpochCurrent(epoch)) {
      toast(err.message || "Failed to start two-factor setup.", "error");
    }
  }
}

async function handleTOTPEnable() {
  const epoch = authEpoch;
  const code = document.getElementById("totp-enable-code")?.value.trim() || "";
  if (!pendingTOTPSecret) {
    toast("Start the setup first to get a secret.", "error");
    return;
  }
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/totp/enable",
      { method: "POST" }, { secret: pendingTOTPSecret, code },
      { requirement: { password: true, totp: false } });
    const data = await readJsonOrEmpty(res);
    if (!authEpochCurrent(epoch)) return;
    if (!res.ok) throw new Error(data.detail || "Failed to enable two-factor authentication.");
    clearTOTPSecretDom();
    totpEnabledKnown = true;
    renderTOTPSettings(true);
    toast("Two-factor authentication enabled.");
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous mutation (round 35): reconcile the on/off
      // state from the server instead of claiming failure. If
      // it is on, the pending secret is spent — clear it. If
      // still off, the secret/code form stays for a retry.
      const enabled = await reconcileTOTPEnabled(epoch);
      if (!authEpochCurrent(epoch)) return;
      if (enabled === true) clearTOTPSecretDom();
      toast(uncertainLead(err,
          "Enabling two-factor authentication",
          "enabling two-factor authentication") + ": " +
        (enabled === true
          ? "the reloaded status shows it is ON, so login now " +
            "requires an authenticator code."
          : enabled === false
            ? "the reloaded status shows it is still off. " +
              "Check the code and try again."
            : "verify the status in Settings before trying again."),
        "error", 0, { persist: true });
    } else if (authEpochCurrent(epoch)) {
      toast(err.message || "Failed to enable two-factor authentication.", "error");
    }
  }
}

async function handleTOTPDisable() {
  const epoch = authEpoch;
  // Both factor fields are offered up front; fill whichever the server
  // requires (both, when it demands both). If the proof is missing or
  // wrong, fetchWithStepUp re-prompts in the step-up dialog.
  const password = document.getElementById("totp-disable-password")?.value || "";
  const code = document.getElementById("totp-disable-code")?.value.trim() || "";
  if (!password && !code) {
    toast("Enter the admin password and/or a valid authenticator code.", "error");
    return;
  }
  const payload = {};
  if (password) payload.step_up_password = password;
  if (code) payload.step_up_totp = code;
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/totp/disable", { method: "POST" }, payload);
    const data = await readJsonOrEmpty(res);
    if (!authEpochCurrent(epoch)) return;
    if (!res.ok) throw new Error(data.detail || "Failed to disable two-factor authentication.");
    clearFieldValue("totp-disable-password");
    clearFieldValue("totp-disable-code");
    totpEnabledKnown = false;
    renderTOTPSettings(false);
    toast("Two-factor authentication disabled.");
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous mutation (round 35): reconcile the on/off
      // state from the server instead of claiming failure. If
      // it is off, the proof fields are spent — clear them. If
      // still on, retry needs a fresh code.
      const enabled = await reconcileTOTPEnabled(epoch);
      if (!authEpochCurrent(epoch)) return;
      if (enabled === false) {
        clearFieldValue("totp-disable-password");
        clearFieldValue("totp-disable-code");
      }
      toast(uncertainLead(err,
          "Disabling two-factor authentication",
          "disabling two-factor authentication") + ": " +
        (enabled === false
          ? "the reloaded status shows it is off."
          : enabled === true
            ? "the reloaded status shows it is still ON. " +
              "Try again with a fresh authenticator code."
            : "verify the status in Settings before trying again."),
        "error", 0, { persist: true });
    } else if (authEpochCurrent(epoch)) {
      toast(err.message || "Failed to disable two-factor authentication.", "error");
    }
  }
}

// backupWarningsFrom collects warning strings from every shape
// the API uses: a JSON body's `warnings` array (export embeds
// them in the downloaded backup file; import returns them in
// its response; an error/409 body may carry them too) and
// warning headers on a download response (X-Backup-Warnings /
// X-Backup-Warning / X-Export-Warnings / X-Warning, either a
// JSON array or plain text). Deduped, order preserved, strings
// only — they are rendered via textContent in the toast list.
function backupWarningsFrom(data, headers) {
  const warnings = [];
  const add = (value) => {
    if (typeof value === "string" && value.trim() !== "" &&
        !warnings.includes(value)) {
      warnings.push(value);
    }
  };
  if (data && Array.isArray(data.warnings)) data.warnings.forEach(add);
  if (data && typeof data.warning === "string") add(data.warning);
  if (headers) {
    // Weak-KDF envelope warning (round 6): the header value is a
    // machine token; surface a human sentence unless the JSON
    // warnings already carry the long form (success response),
    // so it is not shown twice.
    const kdfWarning = headers.get("X-Backup-Kdf-Warning");
    if (kdfWarning &&
        !warnings.some((w) => w.includes("KDF parameters"))) {
      add("This backup was encrypted with weaker-than-current KDF parameters, so it offered less protection against passphrase guessing while it existed; re-export a fresh encrypted backup and destroy the old file.");
    }
    ["X-Backup-Warnings", "X-Backup-Warning",
     "X-Export-Warnings", "X-Warning"].forEach((name) => {
      const raw = headers.get(name);
      if (!raw) return;
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) { parsed.forEach(add); return; }
      } catch (error) { /* plain-text header */ }
      add(raw);
    });
  }
  return warnings;
}

// showBackupWarningsToast displays export/import warnings the
// admin must not miss (env-locked settings not captured,
// skipped credentials files, an older backup keeping existing
// service accounts, ...). Long lists persist until dismissed
// instead of vanishing mid-read; the toast body scrolls, and
// hovering/focusing pauses a timed dismissal.
function showBackupWarningsToast(title, warnings) {
  if (!warnings.length) return;
  const warningChars = warnings.reduce((n, w) => n + w.length, 0);
  const longWarnings = warnings.length > 1 || warningChars > 240;
  toast(warnings.length === 1 ? title : title + "s (" + warnings.length + ")",
    "info", longWarnings ? 0 : 15000,
    { items: warnings, persist: longWarnings });
}

// Backup passphrase entry is a masked modal, never window.prompt:
// a prompt echoes the passphrase on screen, and export needs a
// confirmation entry — one typo would otherwise produce an
// encrypted backup that can never be restored. Resolves
// { passphrase, plaintextConfirmed } ("" passphrase = plaintext,
// export only with the explicit contains-secrets checkbox
// ticked) or null when canceled.
function encodeBackupPassphrase(passphrase) {
  // NFC-normalize like the backend (normalizeBackupPassphrase) so
  // the same typed passphrase derives the same key regardless of
  // keyboard/OS composition form, on export and import alike.
  const bytes = new TextEncoder().encode(passphrase.normalize("NFC"));
  let binary = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

// The passphrase strength checker lives in passphrase-check.js
// (round 34), lazy-loaded when the export dialog opens instead
// of riding in app.js for every panel load. Classic script
// under CSP script-src 'self'; bump ?v= with the file. The
// load is fail-safe: a failed/timed-out load rejects, the
// dialog stays open with a clear error, and no export starts
// (plaintext export and import never need the checker). A
// failed load clears the cached promise so the next submit
// retries instead of reusing the rejection forever.
const PASSPHRASE_CHECK_SRC = "/passphrase-check.js?v=2";
let passphraseCheckPromise = null;
function loadPassphraseCheck() {
  if (typeof window.__drivestashPassphraseWeak === "function") {
    return Promise.resolve(window.__drivestashPassphraseWeak);
  }
  if (passphraseCheckPromise) return passphraseCheckPromise;
  passphraseCheckPromise = new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = PASSPHRASE_CHECK_SRC;
    script.async = true;
    const timer = setTimeout(() => {
      passphraseCheckPromise = null;
      script.remove();
      reject(new Error("passphrase checker load timed out"));
    }, 30000);
    script.addEventListener("load", () => {
      clearTimeout(timer);
      if (typeof window.__drivestashPassphraseWeak === "function") {
        resolve(window.__drivestashPassphraseWeak);
      } else {
        passphraseCheckPromise = null;
        reject(new Error("passphrase checker did not initialise"));
      }
    }, { once: true });
    script.addEventListener("error", () => {
      clearTimeout(timer);
      passphraseCheckPromise = null;
      script.remove();
      reject(new Error("passphrase checker failed to load"));
    }, { once: true });
    document.head.appendChild(script);
  });
  return passphraseCheckPromise;
}

// resetBackupPassphraseControls unlocks the dialog after a
// checker-load submit (round 35). A submit whose lazy load
// hangs used to leave the flag set and every control disabled:
// cancel + reopen then showed a dead dialog whose submit
// early-returned until the old load settled.
function resetBackupPassphraseControls() {
  backupPassphraseSubmitting = false;
  const submitBtn = document.getElementById("backup-passphrase-submit-btn");
  if (submitBtn) {
    submitBtn.disabled = false;
    submitBtn.textContent = "Continue";
  }
  ["backup-passphrase", "backup-passphrase-confirm",
   "backup-plaintext-confirm"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.disabled = false;
  });
}

function promptBackupPassphrase(mode, invokerId = null) {
  return new Promise((resolve) => {
    if (backupPassphraseResolver) {
      const stale = backupPassphraseResolver;
      backupPassphraseResolver = null;
      stale(null);
    }
    // A fresh prompt supersedes any submit still awaiting the
    // checker from a canceled prompt: invalidate it so its
    // completion cannot unlock/reset this dialog, and start
    // with controls enabled.
    backupPassphraseSubmitSeq++;
    resetBackupPassphraseControls();
    backupPassphraseMode = mode;
    const exporting = mode === "export";
    document.getElementById("backup-passphrase-title").textContent =
      exporting ? "Encrypt this backup?" : "Backup passphrase.";
    document.getElementById("backup-passphrase-sub").textContent = exporting
      ? "Enter a passphrase (at least 12 characters) to encrypt the backup, or tick the box below to export a plaintext backup containing OAuth tokens and secret keys."
      : "If this backup is passphrase-encrypted, enter its passphrase. Leave empty for a plaintext backup.";
    document.getElementById("backup-passphrase-confirm-group")
      ?.classList.toggle("hidden", !exporting);
    document.getElementById("backup-plaintext-confirm-group")
      ?.classList.toggle("hidden", !exporting);
    const plaintextConfirm = document.getElementById("backup-plaintext-confirm");
    if (plaintextConfirm) plaintextConfirm.checked = false;
    const input = document.getElementById("backup-passphrase");
    const confirm = document.getElementById("backup-passphrase-confirm");
    input.value = "";
    confirm.value = "";
    input.autocomplete = exporting ? "new-password" : "current-password";
    confirm.autocomplete = "new-password";
    input.placeholder = "Leave empty for plaintext";
    const error = document.getElementById("backup-passphrase-error");
    error.textContent = "";
    error.classList.add("hidden");
    backupPassphraseResolver = resolve;
    // Start the checker download now (export only) so it is
    // ready by submit; a failure is reported at submit time,
    // not as a surprise while the dialog is opening.
    if (exporting) loadPassphraseCheck().catch(() => {});
    openGlassModal("backup-passphrase-modal");
    // Focus returns to the invoking Export/Import button on close;
    // the click may not have focused it (and import's RESTORE
    // prompt drops focus entirely), so record it explicitly.
    const invoker = invokerId ? document.getElementById(invokerId) : null;
    const stackEntry = modalStack.find((entry) => entry.id === "backup-passphrase-modal");
    if (invoker && stackEntry) stackEntry.returnFocus = invoker;
    scheduleModalFocus("backup-passphrase-modal", "backup-passphrase");
  });
}

function resolveBackupPassphrase(value) {
  // Invalidate a submit still awaiting the checker (cancel
  // during the lazy load) and unlock the controls, so the
  // next prompt never inherits the hung submit's lock.
  backupPassphraseSubmitSeq++;
  resetBackupPassphraseControls();
  clearFieldValue("backup-passphrase");
  clearFieldValue("backup-passphrase-confirm");
  const plaintextConfirm = document.getElementById("backup-plaintext-confirm");
  if (plaintextConfirm) plaintextConfirm.checked = false;
  closeGlassModal("backup-passphrase-modal");
  if (backupPassphraseResolver) {
    const resolve = backupPassphraseResolver;
    backupPassphraseResolver = null;
    resolve(value);
  }
}

async function submitBackupPassphrase(event) {
  event.preventDefault();
  if (backupPassphraseSubmitting) return;
  const passphrase = document.getElementById("backup-passphrase").value;
  const error = document.getElementById("backup-passphrase-error");
  const fail = (message, focusId) => {
    error.textContent = message;
    error.classList.remove("hidden");
    document.getElementById(focusId)?.focus();
  };
  // Import cap too (round 9): the 1024-rune backend cap is
  // checked here, before resolveBackupPassphrase leads to the
  // both-factors step-up — an over-long import passphrase must
  // not burn a TOTP code on a request that cannot succeed.
  if (passphrase.length > 8192 ||
      [...passphrase.normalize("NFC")].length > 1024) {
    fail("Passphrase must be at most 1024 characters.", "backup-passphrase");
    return;
  }
  if (backupPassphraseMode === "export") {
    const confirm = document.getElementById("backup-passphrase-confirm").value;
    if (confirm.length > 8192 ||
        [...confirm.normalize("NFC")].length > 1024) {
      fail("Passphrase must be at most 1024 characters.", "backup-passphrase-confirm");
      return;
    }
    // Either field filled means encryption was intended: an empty
    // passphrase with a filled confirmation (autofill, or the first
    // field cleared after typing) must never silently fall through
    // to a plaintext backup.
    if (passphrase || confirm) {
      if (!passphrase) {
        fail("Enter the passphrase, or clear the confirmation to export a plaintext backup.",
          "backup-passphrase");
        return;
      }
      // The backend minimum is 12 code points after NFC.
      const normalizedLength = [...passphrase.normalize("NFC")].length;
      if (normalizedLength < 12) {
        fail("Passphrase must be at least 12 characters.", "backup-passphrase");
        return;
      }
      if (normalizedLength > 1024) {
        fail("Passphrase must be at most 1024 characters.", "backup-passphrase");
        return;
      }
      // Weak check via the lazy-loaded checker. The dialog
      // stays open and usable throughout: Cancel still works
      // (the resolver identity check drops this completion),
      // and a load failure is a clear in-dialog error with
      // the export not started — never a locked UI. Inputs
      // disable during the load so the checked passphrase is
      // the submitted one.
      const resolverAtSubmit = backupPassphraseResolver;
      const submitSeq = ++backupPassphraseSubmitSeq;
      const submitBtn = document.getElementById("backup-passphrase-submit-btn");
      const lockIds = ["backup-passphrase", "backup-passphrase-confirm",
        "backup-plaintext-confirm"];
      backupPassphraseSubmitting = true;
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Checking...";
      }
      lockIds.forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.disabled = true;
      });
      let passphraseWeak;
      try {
        passphraseWeak = await loadPassphraseCheck();
      } catch (loadError) {
        // Superseded by cancel/reopen while loading: that path
        // already reset the controls; do not touch the new
        // dialog's lock or error line.
        if (submitSeq !== backupPassphraseSubmitSeq ||
            backupPassphraseResolver !== resolverAtSubmit) return;
        resetBackupPassphraseControls();
        fail("Could not load the passphrase strength checker, so " +
          "the export was not started. Check your connection and " +
          "try again.", "backup-passphrase");
        return;
      }
      // Canceled (or reopened for another prompt) while the
      // checker loaded: drop this completion untouched — in
      // particular do not unlock a newer submit's controls.
      if (submitSeq !== backupPassphraseSubmitSeq ||
          backupPassphraseResolver !== resolverAtSubmit) return;
      resetBackupPassphraseControls();
      if (passphraseWeak(passphrase)) {
        fail("Passphrase is too weak: use a longer, less repetitive passphrase.",
          "backup-passphrase");
        return;
      }
      if (confirm.normalize("NFC") !== passphrase.normalize("NFC")) {
        fail("Passphrases do not match.", "backup-passphrase-confirm");
        return;
      }
    } else if (!document.getElementById("backup-plaintext-confirm")?.checked) {
      // Plaintext export is an explicit opt-in, never the
      // fall-through of an empty passphrase field: the file
      // contains OAuth tokens and secret keys, and the backend
      // refuses it without the confirmation header.
      fail("Enter a passphrase to encrypt the backup, or tick the box to export plaintext containing OAuth tokens and secret keys.",
        "backup-plaintext-confirm");
      return;
    }
  }
  resolveBackupPassphrase({
    passphrase,
    plaintextConfirmed: backupPassphraseMode === "export" && !passphrase &&
      !!document.getElementById("backup-plaintext-confirm")?.checked
  });
}

// Backup transfer budget (round 34): export/import used to run
// with timeoutMs: 0, so a hung connection left every security
// button disabled until reload. 10 minutes total (the timeout
// signal also covers the body phase), plus stall detection on
// the export download: the backup body is at most a few MiB,
// so 60s without a single byte is a dead connection, not a
// slow one.
const BACKUP_TIMEOUT_MS = 600000;
const BACKUP_STALL_MS = 60000;
async function readBackupBlob(res) {
  if (!res.body || typeof res.body.getReader !== "function") {
    return res.blob();
  }
  const reader = res.body.getReader();
  const chunks = [];
  try {
    for (;;) {
      let stallTimer = null;
      const stall = new Promise((resolve, reject) => {
        stallTimer = setTimeout(() => {
          const err = new Error(
            "Backup download stalled (no data for " +
            Math.round(BACKUP_STALL_MS / 1000) +
            " seconds). Check your connection and try again.");
          err.name = "TimeoutError";
          reject(err);
        }, BACKUP_STALL_MS);
      });
      let result;
      try {
        result = await Promise.race([reader.read(), stall]);
      } catch (err) {
        try { await reader.cancel(); } catch (error) {}
        throw err;
      } finally {
        clearTimeout(stallTimer);
      }
      if (result.done) break;
      if (result.value && result.value.byteLength) {
        chunks.push(result.value);
      }
    }
  } finally {
    try { reader.releaseLock(); } catch (error) {}
  }
  return new Blob(chunks,
    { type: res.headers.get("Content-Type") || "application/json" });
}

async function handleBackupExport() {
  const epoch = authEpoch;
  const prompt = await promptBackupPassphrase("export", "backup-export-btn");
  if (prompt === null) {
    if (authEpochCurrent(epoch)) toast("Backup export canceled.", "info");
    return;
  }
  if (!authEpochCurrent(epoch)) return;
  try {
    const passphrase = prompt.passphrase;
    // Defense in depth: submitBackupPassphrase already refuses
    // an unticked plaintext export; never send the confirmation
    // header for a prompt that did not carry the tick.
    if (!passphrase && !prompt.plaintextConfirmed) return;
    const headers = passphrase
      ? { "X-Backup-Passphrase-B64": encodeBackupPassphrase(passphrase) }
      : { "X-Backup-Confirm-Plaintext": "contains-secrets" };
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/backup",
      { headers, timeoutMs: BACKUP_TIMEOUT_MS }, null,
      bothFactorsStepUpHint());
    if (!authEpochCurrent(epoch)) return;
    if (!res.ok) {
      const data = await readJsonOrEmpty(res);
      if (!authEpochCurrent(epoch)) return;
      // An error/409 body may carry warnings alongside the
      // refusal detail; show both, not just the detail.
      showBackupWarningsToast("Backup export warning",
        backupWarningsFrom(data, res.headers));
      throw new Error(data.detail || "Failed to export backup.");
    }
    const blob = await readBackupBlob(res);
    // Signed out while the backup streamed in: drop it instead of
    // downloading the secret-bearing file into a signed-out panel.
    if (!authEpochCurrent(epoch)) return;
    // Export warnings (skipped credentials files, env-locked
    // settings the backup does not capture) travel inside the
    // downloaded JSON's `warnings` array — there is no separate
    // warnings endpoint or header on the current backend — so
    // read them back out of the blob and show them BEFORE the
    // download starts, instead of leaving them buried in a file
    // the admin may never open until restore day. Parsing is
    // local-only; the blob itself is downloaded byte-for-byte
    // whether or not it parses. Warning headers, if a backend
    // ever sends them, are merged in too.
    let exportWarnings = backupWarningsFrom(null, res.headers);
    // Encrypted envelope: warnings cannot exist in the
    // ciphertext plaintext, so skip reading/parsing the whole
    // blob (up to 5 MiB) just to harvest them (round 7 perf).
    if (!passphrase) {
      try {
        const parsed = JSON.parse(await blob.text());
        exportWarnings = backupWarningsFrom(parsed, res.headers);
      } catch (error) { /* unparseable body: download as-is */ }
    }
    if (!authEpochCurrent(epoch)) return;
    showBackupWarningsToast("Backup export warning", exportWarnings);
    const disposition = res.headers.get("Content-Disposition") || "";
    const match = disposition.match(/filename="([^"]+)"/);
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = match ? match[1] : "drivestash-backup.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    toast("Backup downloaded. Store it like a password.");
  } catch (err) {
    if (authEpochCurrent(epoch)) {
      toast(err.message || "Failed to export backup.", "error");
    }
  }
}

async function handleBackupImport() {
  const epoch = authEpoch;
  const input = document.getElementById("backup-import-file");
  const file = input?.files?.[0];
  if (!file) {
    toast("Choose a backup file first.", "error");
    return;
  }
  const typed = window.prompt(
    "Importing replaces the current config and connected accounts and signs you out. Type RESTORE to continue:");
  if (typed !== "RESTORE") {
    toast("Import canceled.", "info");
    return;
  }
  const prompt = await promptBackupPassphrase("import", "backup-import-btn");
  if (prompt === null) {
    if (authEpochCurrent(epoch)) toast("Import canceled.", "info");
    return;
  }
  if (!authEpochCurrent(epoch)) return;
  const passphrase = prompt.passphrase;
  try {
    // Send the file's raw bytes untouched, with step-up proof in
    // headers (no jsonBody, so fetchWithStepUp never merges proof
    // into the backup object). Parsing and re-stringifying here
    // would collapse duplicate keys, and reading the file as text
    // would repair invalid UTF-8 to U+FFFD, before the server's
    // raw-key check could see them — silently dropping or
    // renaming an entry the check exists to refuse. The File/Blob body is reusable,
    // so a step-up retry resends the exact same bytes, and any
    // server refusal (raw-key, validation, step-up) surfaces via
    // data.detail below.
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/backup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(passphrase
          ? { "X-Backup-Passphrase-B64": encodeBackupPassphrase(passphrase) }
          : {})
      },
      body: file,
      timeoutMs: BACKUP_TIMEOUT_MS
    }, null, bothFactorsStepUpHint());
    const data = await readJsonOrEmpty(res);
    // Signed out while the import ran: the panel is already reset;
    // do not reset again or toast the result/warnings into it.
    if (!authEpochCurrent(epoch)) return;
    if (!res.ok) {
      showBackupWarningsToast("Backup import warning",
        backupWarningsFrom(data, res.headers));
      throw new Error(data.detail || "Failed to import backup.");
    }
    resetAuthedUi();
    toast(data.message || "Backup restored. Sign in again.");
    // The import response carries warnings the admin must not miss
    // (env-locked settings keeping their environment values, an
    // older backup keeping existing service accounts, a rotated
    // session key, warnings recorded in the backup itself). Show
    // every one — as a toast list via textContent, so
    // backup-supplied strings stay inert — instead of dropping them
    // behind the success toast. The toast body scrolls, so a long
    // list (a backup may carry up to 32 warnings) cannot overflow
    // the viewport unreadably; and when the warnings are long
    // (more than one, or over 240 characters total) the toast
    // persists until dismissed instead of vanishing after 15s
    // mid-read. A single short warning still auto-dismisses, and
    // hovering/focusing it pauses that countdown.
    showBackupWarningsToast("Backup import warning",
      backupWarningsFrom(data, res.headers));
    loadDirectory(null);
  } catch (err) {
    if (isUncertainError(err) && authEpochCurrent(epoch)) {
      // Ambiguous: the import may already have replaced the
      // config and revoked this session. Probe auth state
      // instead of claiming failure over a possibly-restored
      // panel; a dead session here means it almost certainly
      // went through.
      let sessionGone = false;
      try {
        const me = await apiFetch(AUTH_URL + "/api/auth/me",
          { timeoutMs: 15000 });
        sessionGone = me.status === 401;
        if (me.ok) await readJsonOrEmpty(me).catch(() => ({}));
      } catch (probeError) { /* uncertain either way */ }
      if (!authEpochCurrent(epoch)) return;
      if (sessionGone) {
        resetAuthedUi();
        toast(uncertainCause(err, "Importing the backup",
            "importing the backup") + ", and this session " +
          "has ended, so the restore likely completed. Sign in " +
          "again and verify the settings and accounts.",
          "error", 0, { persist: true });
        loadDirectory(null);
      } else {
        toast(uncertainLead(err, "Importing the backup",
            "importing the backup") +
          ": it may or may not have been applied. " +
          "Verify the settings and accounts before importing again.",
          "error", 0, { persist: true });
      }
    } else if (authEpochCurrent(epoch)) {
      toast(err.message || "Failed to import backup.", "error");
    }
  }
}

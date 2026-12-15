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
function apiFetch(url, options = {}) {
  return fetch(url, { credentials: "include", ...options });
}

// File names come from Google Drive and are attacker-controlled, so they must
// never be interpolated into innerHTML unescaped.
function createArchiveIcon(type) {
  const wrapper = document.createElement("span");
  wrapper.className = "file-icon";
  wrapper.setAttribute("aria-hidden", "true");
  wrapper.innerHTML = type === "folder"
    ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M3 6h7l2 3h9v10H3z"/></svg>'
    : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M6 2h8l4 4v16H6zM14 2v5h4"/></svg>';
  return wrapper;
}

function createArchiveCell(className) {
  const cell = document.createElement("div");
  cell.className = "directory-cell " + className;
  cell.setAttribute("role", "cell");
  return cell;
}

function createArchiveState(message, isError = false) {
  const state = document.createElement("div");
  state.className = "state-row" + (isError ? " error-state" : "");
  state.setAttribute("role", "row");
  const mark = document.createElement("span");
  mark.className = "state-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = isError ? "!" : "—";
  const text = document.createElement("span");
  text.textContent = message;
  state.append(mark, text);
  return state;
}

function formatArchiveDate(value) {
  if (!value) return "—";
  return new Intl.DateTimeFormat("en", {
    year: "numeric",
    month: "short",
    day: "2-digit"
  }).format(new Date(value));
}

function ensureToastContainer() {
  let container = document.getElementById("toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "toast-container";
    container.setAttribute("aria-live", "polite");
    container.setAttribute("aria-atomic", "true");
    document.body.appendChild(container);
  }
  return container;
}

function toast(message, type = "success", duration = 2800) {
  const container = ensureToastContainer();
  const el = document.createElement("div");
  el.className = "glass-toast " + type;

  const icons = {
    success: '<svg class="glass-toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>',
    error: '<svg class="glass-toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m0 3.75h.008v.008H12V16.5zm9-4.5a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>',
    info: '<svg class="glass-toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path stroke-linecap="round" stroke-linejoin="round" d="M11.25 11.25h.008v.008H11.25v-.008zM12 15.75h.008v.008H12v-.008zM12 6.75a.75.75 0 100 1.5.75.75 0 000-1.5z"/><path stroke-linecap="round" stroke-linejoin="round" d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>'
  };

  el.innerHTML = (icons[type] || icons.info) + '<div class="glass-toast-body"></div><button class="glass-toast-close" type="button" aria-label="Close">×</button>';
  el.querySelector(".glass-toast-body").textContent = message;
  container.appendChild(el);
  requestAnimationFrame(() => el.classList.add("show"));

  const remove = () => {
    el.classList.add("hide");
    el.classList.remove("show");
    setTimeout(() => el.remove(), 220);
  };

  el.querySelector(".glass-toast-close").addEventListener("click", remove);
  setTimeout(remove, duration);
}

function showSuccessModal(message, isError = false) {
  toast(message, isError ? "error" : "success");
}

let currentFolderId = null;
let folderHistory = [];
let renameTargetId = null;
let moveTargetId = null;
let moveFolderHistory = [];
let moveFolderId = null;
let isAuthenticated = false; // session lives in an HttpOnly cookie
let currentListing = null; // {files, isRoot, truncated}
let pendingTOTPSecret = null;
let confirmResolver = null;
let stepUpResolver = null;
// Modal stack: confirm/step-up dialogs open OVER settings/wizard, so a
// single "active modal" variable loses the one underneath (Escape/backdrop
// then close the wrong dialog and focus/body scroll state break). The top
// of the stack is the only modal that answers Escape, backdrop clicks and
// the Tab trap; closing it returns focus to the modal below.
const modalStack = []; // [{id, returnFocus}]
let activeGlassModalId = null; // top of modalStack, kept in sync below
// Async sequence guards: every loader captures its counter and drops its
// result if a newer call (or logout/expiry) superseded it, so a slow
// response can never repaint emails/files after sign-out or navigation.
let authEpoch = 0;
let directorySeq = 0;
let storageSeq = 0;
let moveSeq = 0;
let previewSeq = 0;
let settingsSeq = 0;
let wizardSeq = 0;
let auditSeq = 0;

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
  const el = document.getElementById(id);
  if (!el) return;
  const idx = modalStack.findIndex((entry) => entry.id === id);
  const entry = idx !== -1 ? modalStack.splice(idx, 1)[0] : null;
  el.classList.add("hidden");
  el.style.zIndex = "";
  syncModalState();
  if (entry) {
    const top = modalStack[modalStack.length - 1];
    if (top) {
      document.getElementById(top.id)?.querySelector(".modal-content")?.focus();
    } else if (entry.returnFocus && document.contains(entry.returnFocus)) {
      entry.returnFocus.focus();
    }
  }
}

// closeModalById runs each modal's own cleanup (secret clearing, media
// stop, promise resolution) instead of just hiding the element.
function closeModalById(id) {
  if (id === "confirm-modal") resolveConfirm(false);
  else if (id === "folder-modal") closeFolderModal();
  else if (id === "settings-modal") closeSettingsModal();
  else if (id === "oauth-wizard-modal") closeWizardModal();
  else if (id === "rename-modal") closeRenameModal();
  else if (id === "move-modal") closeMoveModal();
  else if (id === "preview-modal") closePreview();
  else if (id === "auth-modal") closeAuthModal();
  else if (id === "stepup-modal") resolveStepUp(null);
  else closeGlassModal(id);
}

function closeTopModal() {
  const top = modalStack[modalStack.length - 1];
  if (top) closeModalById(top.id);
}

function closeAllModals() {
  while (modalStack.length) closeModalById(modalStack[modalStack.length - 1].id);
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
   "wizard-client-secret", "totp-disable-proof", "stepup-password", "stepup-totp"]
    .forEach(clearFieldValue);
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
function resetAuthedUi() {
  authEpoch++;
  directorySeq++;
  storageSeq++;
  moveSeq++;
  previewSeq++;
  settingsSeq++;
  wizardSeq++;
  isAuthenticated = false;
  closeAllModals();
  clearSecretFields();
  clearAuditDom();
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
  folderHistory = [];
  try { history.replaceState({ folderHistory: [], currentFolderId: null }, ""); } catch (error) {}
  const directoryList = document.getElementById("directory-list");
  if (directoryList) {
    directoryList.replaceChildren(createArchiveState("Sign in to open the admin panel"));
    directoryList.setAttribute("aria-busy", "false");
  }
  const itemCount = document.getElementById("item-count");
  if (itemCount) itemCount.textContent = "AUTH REQUIRED";
  const title = document.getElementById("archive-title");
  if (title) title.textContent = "Index of /";
  archiveFolderCache.clear();
  archiveUploadQueue.length = 0;
  resetFileLabel();
  checkAuthStatus();
}

// ---- Step-up re-authentication ----
// Sensitive endpoints may answer 403 {"code":"step_up_required"} when the
// session is too old for the operation. The panel then prompts for the
// admin password and/or a TOTP code and retries ONCE, sending
// step_up_password / step_up_totp in the JSON body (or as
// X-Step-Up-Password / X-Step-Up-Totp headers for bodyless requests).
function isStepUpRequired(status, data) {
  if (status !== 403 || !data) return false;
  return data.code === "step_up_required" || data.error === "step_up_required" ||
    /step_up_required/.test(String(data.detail || ""));
}

function promptStepUp() {
  return new Promise((resolve) => {
    if (stepUpResolver) stepUpResolver(null);
    stepUpResolver = resolve;
    clearFieldValue("stepup-password");
    clearFieldValue("stepup-totp");
    openGlassModal("stepup-modal");
    setTimeout(() => document.getElementById("stepup-password")?.focus(), 30);
  });
}

function resolveStepUp(result) {
  closeGlassModal("stepup-modal");
  clearFieldValue("stepup-password");
  clearFieldValue("stepup-totp");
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
  if (!password && !totp) {
    toast("Enter your admin password or a two-factor code.", "error");
    return;
  }
  const stepUp = {};
  if (password) stepUp.step_up_password = password;
  if (totp) stepUp.step_up_totp = totp;
  resolveStepUp(stepUp);
}

// fetchWithStepUp(url, options, jsonBody): when jsonBody is an object it is
// sent as the JSON body (step-up fields merged in on retry); when null the
// request is sent as-is and step-up proof travels in headers. Cancelling
// the prompt returns the original 403 so callers surface its detail.
async function fetchWithStepUp(url, options = {}, jsonBody = null) {
  const build = (stepUp) => {
    const opts = { ...options, headers: { ...(options.headers || {}) } };
    if (jsonBody !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(stepUp ? { ...jsonBody, ...stepUp } : jsonBody);
    } else if (stepUp) {
      if (stepUp.step_up_password) opts.headers["X-Step-Up-Password"] = stepUp.step_up_password;
      if (stepUp.step_up_totp) opts.headers["X-Step-Up-Totp"] = stepUp.step_up_totp;
    }
    return opts;
  };
  const res = await apiFetch(url, build(null));
  if (res.status !== 403) return res;
  const data = await res.clone().json().catch(() => ({}));
  if (!isStepUpRequired(res.status, data)) return res;
  const stepUp = await promptStepUp();
  if (!stepUp) return res;
  return apiFetch(url, build(stepUp));
}

function closeFolderModal() {
  closeGlassModal("folder-modal");
  const input = document.getElementById("folder-name-input");
  const btn = document.getElementById("folder-submit-btn");
  if (input) input.value = "";
  if (btn) {
    btn.disabled = false;
    btn.textContent = "Create";
  }
}

function showCreateFolderPrompt() {
  openGlassModal("folder-modal");
  const input = document.getElementById("folder-name-input");
  if (input) {
    input.value = "";
    setTimeout(() => input.focus(), 30);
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

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Creating...";
  }

  try {
    const formData = new FormData();
    formData.append("name", name);
    if (currentFolderId) formData.append("parent_id", currentFolderId);
    const res = await apiFetch(API_URL + "/api/folder", {
      method: "POST",
      body: formData
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new Error(d.detail || "Failed to create folder.");
    }
    closeFolderModal();
    toast("Folder created successfully.");
    loadDirectory(currentFolderId);
  } catch (err) {
    toast(err.message || "Failed to create folder.", "error");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Create";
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

function bindGlassModalChrome() {
  const cancelBtn = document.getElementById("confirm-cancel-btn");
  const okBtn = document.getElementById("confirm-ok-btn");
  cancelBtn?.addEventListener("click", () => resolveConfirm(false));
  okBtn?.addEventListener("click", () => resolveConfirm(true));

  ["auth-modal", "folder-modal", "rename-modal", "move-modal", "confirm-modal", "settings-modal", "oauth-wizard-modal", "preview-modal", "stepup-modal"].forEach((id) => {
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
      const focusable = Array.from(modal?.querySelectorAll('button:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])') || []);
      if (focusable.length) {
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    }
    if (e.key !== "Escape") return;
    closeTopModal();
  });
}

// All handlers are bound here rather than via inline on* attributes, so the CSP
// no longer needs script-src 'unsafe-inline'.
function bindUiHandlers() {
  document.getElementById("auth-btn")?.addEventListener("click", () => {
    if (isAuthenticated) handleLogout();
    else toggleAuthModal();
  });
  document.getElementById("auth-cancel-btn")?.addEventListener("click", toggleAuthModal);
  document.getElementById("auth-form")?.addEventListener("submit", handleLogin);

  document.getElementById("folder-form")?.addEventListener("submit", handleCreateFolder);
  document.getElementById("folder-cancel-btn")?.addEventListener("click", closeFolderModal);

  document.getElementById("rename-form")?.addEventListener("submit", handleRenameSubmit);
  document.getElementById("rename-cancel-btn")?.addEventListener("click", closeRenameModal);
  document.getElementById("move-up-btn")?.addEventListener("click", handleMoveUp);
  document.getElementById("move-cancel-btn")?.addEventListener("click", closeMoveModal);
  document.getElementById("move-here-btn")?.addEventListener("click", handleMoveHere);

  document.getElementById("settings-btn")?.addEventListener("click", openSettingsModal);
  document.getElementById("settings-form")?.addEventListener("submit", handleSaveSettings);
  document.getElementById("settings-cancel-btn")?.addEventListener("click", closeSettingsModal);
  document.getElementById("launch-wizard-btn")?.addEventListener("click", () => {
    closeSettingsModal();
    openWizard();
  });

  document.getElementById("wizard-cancel-1")?.addEventListener("click", closeWizardModal);
  document.getElementById("wizard-prepare-check")?.addEventListener("change", (e) => {
    document.getElementById("wizard-next-1").disabled = !e.target.checked;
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
  document.getElementById("audit-load-btn")?.addEventListener("click", loadAuditLog);

  document.getElementById("revoke-sessions-btn")?.addEventListener("click", handleRevokeSessions);
  document.getElementById("totp-setup-btn")?.addEventListener("click", handleTOTPSetup);
  document.getElementById("totp-enable-btn")?.addEventListener("click", handleTOTPEnable);
  document.getElementById("totp-disable-btn")?.addEventListener("click", handleTOTPDisable);
  document.getElementById("backup-export-btn")?.addEventListener("click", handleBackupExport);
  document.getElementById("backup-import-btn")?.addEventListener("click", handleBackupImport);

  document.getElementById("upload-form")?.addEventListener("submit", handleUpload);
  document.getElementById("create-folder-btn")?.addEventListener("click", showCreateFolderPrompt);
  document.getElementById("connect-drive-btn")?.addEventListener("click", connectGoogleDrive);

  const fileInput = document.getElementById("file-input");
  const folderInput = document.getElementById("folder-input");
  fileInput?.addEventListener("change", () => updateFileLabel(fileInput));
  folderInput?.addEventListener("change", () => updateFolderLabel(folderInput));
  document.getElementById("pick-files-btn")?.addEventListener("click", () => fileInput?.click());
  document.getElementById("pick-folder-btn")?.addEventListener("click", () => folderInput?.click());
}

document.addEventListener("DOMContentLoaded", async () => {
  if (!history.state) {
    history.replaceState({ folderHistory: [], currentFolderId: null }, "");
  }
  folderHistory = history.state.folderHistory || [];
  window.addEventListener("popstate", (event) => {
    const state = event.state;
    if (state && state.currentFolderId !== currentFolderId) {
      folderHistory = state.folderHistory || [];
      loadDirectory(state.currentFolderId);
    }
  });
  window.addEventListener("message", (event) => {
    const allowedOrigin = ARCHIVE_CONFIG.oauthOrigin || (() => {
      try { return new URL(AUTH_URL).origin; } catch (error) { return window.location.origin; }
    })();
    if (event.origin !== allowedOrigin || event.data?.type !== "archive-oauth-complete") return;
    toast("Google Drive account connected.");
    if (isAuthenticated) loadStoragePoolQuota();
  });
  bindGlassModalChrome();
  bindUiHandlers();
  initDropzone();
  try {
    const me = await apiFetch(AUTH_URL + "/api/auth/me");
    isAuthenticated = me.ok;
  } catch (error) {
    isAuthenticated = false;
  }
  checkAuthStatus();
  loadDirectory(history.state.currentFolderId || null);
  if (isAuthenticated) loadStoragePoolQuota();
});

function checkAuthStatus() {
  const settingsBtn = document.getElementById("settings-btn");
  const authBtn = document.getElementById("auth-btn");
  const adminPanel = document.getElementById("admin-panel");
  const adminTabs = document.getElementById("admin-tabs");

  if (isAuthenticated) {
    settingsBtn?.classList.remove("hidden");
    authBtn.textContent = "Logout";
    adminPanel?.classList.remove("hidden");
    adminTabs?.classList.remove("hidden");
  } else {
    settingsBtn?.classList.add("hidden");
    authBtn.textContent = "Admin login";
    adminPanel?.classList.add("hidden");
    adminTabs?.classList.add("hidden");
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

function clearExpiredSession() {
  resetAuthedUi();
}

function closeAuthModal() {
  clearFieldValue("password");
  clearFieldValue("login-totp");
  document.getElementById("totp-login-group")?.classList.add("hidden");
  closeGlassModal("auth-modal");
}

function toggleAuthModal() {
  const modal = document.getElementById("auth-modal");
  if (!modal) return;
  if (modal.classList.contains("hidden")) {
    const usernameInput = document.getElementById("login-username");
    if (usernameInput && !usernameInput.value) {
      // /config.js no longer discloses the admin username; default only.
      usernameInput.value = "admin";
    }
    openGlassModal("auth-modal");
    setTimeout(() => document.getElementById("password")?.focus(), 30);
  } else {
    closeAuthModal();
  }
}

async function handleLogin(event) {
  event.preventDefault();
  const password = document.getElementById("password").value;
  const usernameInput = document.getElementById("login-username");
  const username = (usernameInput?.value || "").trim() || "admin";
  try {
    const formData = new FormData();
    formData.append("username", username);
    formData.append("password", password);
    const totpCode = document.getElementById("login-totp")?.value.trim();
    if (totpCode) formData.append("totp_code", totpCode);

    const res = await apiFetch(AUTH_URL + "/api/auth/login", { method: "POST", body: formData });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Unable to sign in.");
    if (data.totp_required) {
      document.getElementById("totp-login-group")?.classList.remove("hidden");
      document.getElementById("login-totp")?.focus();
      toast("Enter the two-factor code from your authenticator app.", "info");
      return;
    }
    authEpoch++;
    isAuthenticated = true;
    checkAuthStatus();
    closeAuthModal();
    clearSecretFields();
    showSuccessModal("Admin session started.");
    loadDirectory(currentFolderId);
    loadStoragePoolQuota();
  } catch (err) {
    clearFieldValue("login-totp");
    showSuccessModal(err.message, true);
  }
}

async function handleLogout() {
  try { await apiFetch(AUTH_URL + "/api/auth/logout", { method: "POST" }); } catch (error) {}
  resetAuthedUi();
  showSuccessModal("Logged out successfully.");
  loadDirectory(null);
}

function closeSettingsModal() {
  settingsSeq++;
  clearSecretFields();
  clearAuditDom();
  closeGlassModal("settings-modal");
}

// Settings cap precision: the input shows GiB rounded for display, but
// saving an untouched field must send the exact original bytes back
// (full-precision GiB string; the backend rounds gib*2^30 to bytes), or
// every settings save would silently drift the cap by up to ~5 MiB.
let settingsCapOriginalBytes = null;
let settingsCapDisplayed = "";

async function openSettingsModal() {
  if (!isAuthenticated) return;
  const seq = ++settingsSeq;
  try {
    const res = await apiFetch(AUTH_URL + "/api/admin/settings", {
    });
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to load settings.");
    }
    const data = await res.json();
    if (seq !== settingsSeq || !isAuthenticated) return;

    document.getElementById("setting-root-folder").value = data.root_folder_id || "";
    document.getElementById("setting-primary-account").value = data.primary_download_account || "";
    const capBytes = Number(data.account_storage_cap_bytes || 0);
    settingsCapOriginalBytes = Number.isFinite(capBytes) && capBytes > 0 ? capBytes : 0;
    settingsCapDisplayed = String(parseFloat((settingsCapOriginalBytes / 1073741824).toFixed(6)) || 0);
    document.getElementById("setting-cap-gib").value = settingsCapDisplayed;
    document.getElementById("setting-admin-username").value = data.admin_username || "";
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
    renderTOTPSettings(!!data.totp_enabled);

    openGlassModal("settings-modal");
    setTimeout(() => document.getElementById("setting-root-folder")?.focus(), 30);
    loadAuditLog();
  } catch (err) {
    toast(err.message || "Failed to load settings.", "error");
  }
}

async function handleSaveSettings(event) {
  event.preventDefault();
  const btn = document.getElementById("settings-submit-btn");
  const capInput = document.getElementById("setting-cap-gib").value.trim();
  const payload = {
    root_folder_id: document.getElementById("setting-root-folder").value.trim(),
    primary_download_account: document.getElementById("setting-primary-account").value.trim(),
    // Untouched cap field: resend exact bytes at full precision (see
    // settingsCapOriginalBytes) instead of the rounded display value.
    account_storage_cap_gib: (settingsCapOriginalBytes !== null && capInput === settingsCapDisplayed)
      ? String(settingsCapOriginalBytes / 1073741824)
      : capInput,
    admin_username: document.getElementById("setting-admin-username").value.trim(),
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

  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/settings", { method: "POST" }, payload);
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Failed to save settings.");

    closeSettingsModal();
    toast("Settings saved.");
    if (data.reload_required) {
      toast("Reloading to apply the new URLs...", "info");
      setTimeout(() => window.location.reload(), 900);
      return;
    }
    // The archive root may have moved: restart browsing at the root.
    currentFolderId = null;
    folderHistory = [];
    history.replaceState({ folderHistory: [], currentFolderId: null }, "");
    loadDirectory(null);
    if (!document.getElementById("storage-pool-pane")?.classList.contains("hidden")) {
      loadStoragePoolQuota();
    }
  } catch (err) {
    toast(err.message || "Failed to save settings.", "error");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Save settings";
    }
  }
}

// Audit log (Settings): newest entries from GET /api/admin/audit, rendered
// with textContent only — details can contain account emails/file names.
async function loadAuditLog() {
  const list = document.getElementById("audit-list");
  if (!list || !isAuthenticated) return;
  const seq = ++auditSeq;
  list.replaceChildren(createArchiveState("Reading audit log"));
  try {
    const res = await apiFetch(AUTH_URL + "/api/admin/audit");
    if (seq !== auditSeq) return;
    if (res.status === 401) {
      clearExpiredSession();
      return;
    }
    const data = await res.json().catch(() => ({}));
    if (seq !== auditSeq) return;
    if (!res.ok) throw new Error(data.detail || "Failed to load the audit log.");
    const entries = Array.isArray(data.entries) ? data.entries : [];
    list.replaceChildren();
    if (entries.length === 0) {
      list.appendChild(createArchiveState("No audit entries yet"));
      return;
    }
    entries.slice(0, 50).forEach((entry) => {
      const row = document.createElement("div");
      row.className = "audit-row";
      const time = document.createElement("span");
      time.className = "audit-time";
      time.textContent = entry.time || "";
      const event = document.createElement("strong");
      event.className = "audit-event";
      event.textContent = entry.event || "";
      const detail = document.createElement("span");
      detail.className = "audit-detail";
      detail.textContent = entry.detail || "";
      row.append(time, event, detail);
      list.appendChild(row);
    });
  } catch (err) {
    if (seq === auditSeq) {
      list.replaceChildren(createArchiveState(err.message || "Failed to load the audit log.", true));
    }
  }
}

async function downloadAdminFile(file) {
  try {
    const res = await apiFetch(API_URL + file.download_url + "/ticket", {
      method: "POST",
    });
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.detail || "Failed to download file.");
    }

    const data = await res.json().catch(() => ({}));
    if (!data.ticket) throw new Error("Failed to authorize download.");

    const link = document.createElement("a");
    const downloadUrl = new URL(BACKEND_URL + file.download_url);
    downloadUrl.searchParams.set("ticket", data.ticket);
    link.href = downloadUrl;
    document.body.appendChild(link);
    link.click();
    link.remove();
  } catch (err) {
    toast(err.message || "Failed to download file.", "error");
  }
}

function createAdminDirectoryRow(file) {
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
    button.setAttribute("aria-label", "Open folder " + file.name);
    button.addEventListener("click", () => {
      folderHistory.push({ id: currentFolderId, name: file.name });
      history.pushState({ folderHistory: folderHistory.map((entry) => ({ ...entry })), currentFolderId: file.id }, "");
      loadDirectory(file.id);
    });
    nameCell.appendChild(button);
  } else {
    const button = document.createElement("button");
    button.className = "folder-button";
    button.type = "button";
    button.textContent = file.name;
    button.setAttribute("aria-label", "Download " + file.name);
    button.addEventListener("click", () => downloadAdminFile(file));
    nameCell.appendChild(button);
  }

  const dateCell = createArchiveCell("date-cell");
  dateCell.textContent = formatArchiveDate(file.modified_time);
  const sizeCell = createArchiveCell("size-cell");
  sizeCell.textContent = file.is_folder ? "—" : formatBytes(file.size);
  row.append(typeCell, nameCell, dateCell, sizeCell);

  if (isAuthenticated) {
    const ownerCell = createArchiveCell("owner-cell");
    ownerCell.textContent = file.owner || "—";
    ownerCell.title = file.owner || "Owner unavailable";
    const actionCell = createArchiveCell("action-cell");
    const actionGroup = document.createElement("div");
    actionGroup.className = "row-action-group";

    if (!file.is_folder && isPreviewable(file)) {
      const previewButton = document.createElement("button");
      previewButton.className = "row-action-btn";
      previewButton.type = "button";
      previewButton.textContent = "Preview";
      previewButton.setAttribute("aria-label", "Preview " + file.name);
      previewButton.addEventListener("click", () => previewFile(file));
      actionGroup.appendChild(previewButton);
    }

    const renameButton = document.createElement("button");
    renameButton.className = "row-action-btn";
    renameButton.type = "button";
    renameButton.textContent = "Rename";
    renameButton.setAttribute("aria-label", "Rename " + file.name);
    renameButton.addEventListener("click", () => showRenameModal(file));
    actionGroup.appendChild(renameButton);

    const moveButton = document.createElement("button");
    moveButton.className = "row-action-btn";
    moveButton.type = "button";
    moveButton.textContent = "Move";
    moveButton.setAttribute("aria-label", "Move " + file.name);
    moveButton.addEventListener("click", () => showMoveModal(file));
    actionGroup.appendChild(moveButton);

    const deleteButton = document.createElement("button");
    deleteButton.className = "btn-delete";
    deleteButton.type = "button";
    deleteButton.textContent = "Delete";
    deleteButton.setAttribute("aria-label", "Delete " + file.name);
    deleteButton.addEventListener("click", () => deleteItem(file.id, file.name));
    actionGroup.appendChild(deleteButton);

    actionCell.appendChild(actionGroup);
    row.append(ownerCell, actionCell);
  }
  return row;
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
  button.textContent = "../ Parent directory";
  button.addEventListener("click", handleParentNavigation);
  nameCell.appendChild(button);
  const dateCell = createArchiveCell("date-cell");
  dateCell.textContent = "UP ONE LEVEL";
  const sizeCell = createArchiveCell("size-cell");
  sizeCell.textContent = "—";
  row.append(typeCell, nameCell, dateCell, sizeCell);
  if (isAuthenticated) {
    row.append(createArchiveCell("owner-cell"), createArchiveCell("action-cell"));
  }
  return row;
}

function renderDirectory() {
  const directoryList = document.getElementById("directory-list");
  if (!directoryList || !currentListing) return;
  directoryList.replaceChildren();
  if (!currentListing.isRoot) directoryList.appendChild(createAdminParentRow());
  currentListing.files.forEach((file) => directoryList.appendChild(createAdminDirectoryRow(file)));
  if (currentListing.files.length === 0) {
    directoryList.appendChild(createArchiveState("This directory is empty"));
  }
  if (currentListing.truncated) {
    directoryList.appendChild(createArchiveState(
      "Showing the first " + currentListing.files.length +
      " items — this folder has more. Split it into subfolders to see the rest."));
  }
}

async function loadDirectory(folderId = null) {
  const seq = ++directorySeq;
  const directoryList = document.getElementById("directory-list");
  const itemCount = document.getElementById("item-count");
  directoryList.replaceChildren(createArchiveState("Reading archive index"));
  directoryList.setAttribute("aria-busy", "true");
  itemCount.textContent = "SYNCING";

  try {
    const url = new URL(API_URL + "/api/files");
    if (folderId) url.searchParams.set("folder_id", folderId);
    if (!isAuthenticated) {
      directoryList.replaceChildren(createArchiveState("Sign in to open the admin panel"));
      itemCount.textContent = "AUTH REQUIRED";
      return;
    }
    const res = await apiFetch(url);
    const data = await res.json().catch(() => ({}));
    if (seq !== directorySeq) return; // superseded by navigation/logout
    if (res.status === 401 && isAuthenticated) {
      clearExpiredSession();
      toast("Your admin session expired. Sign in again.", "error");
      directoryList.replaceChildren(createArchiveState("Sign in to open the admin panel"));
      itemCount.textContent = "AUTH REQUIRED";
      return;
    }
    if (!res.ok) throw new Error(data.detail || "Failed to load this directory.");

    currentFolderId = data.current_folder || null;
    const path = folderHistory.map((entry) => entry.name).join(" / ");
    document.getElementById("archive-title").textContent = path ? "Index / " + path : "Index of /";

    if (data.message) {
      currentListing = null;
      directoryList.replaceChildren();
      if (!data.is_root) directoryList.appendChild(createAdminParentRow());
      directoryList.appendChild(createArchiveState(data.message));
      itemCount.textContent = "UNAVAILABLE";
      return;
    }

    const files = Array.isArray(data.files) ? data.files : [];
    currentListing = { files, isRoot: !!data.is_root, truncated: !!data.truncated };
    renderDirectory();
    itemCount.textContent = files.length + (files.length === 1 ? " ITEM" : " ITEMS") + (data.truncated ? "+" : "");
  } catch (err) {
    if (seq !== directorySeq) return;
    directoryList.replaceChildren(createArchiveState(err.message || "Failed to load the archive.", true));
    itemCount.textContent = "LOAD ERROR";
  } finally {
    if (seq === directorySeq) directoryList.setAttribute("aria-busy", "false");
  }
}

function handleParentNavigation() {
  if (history.state && history.state.folderHistory && history.state.folderHistory.length > 0) history.back();
  else if (folderHistory.length > 0) { const prev = folderHistory.pop(); loadDirectory(prev.id); }
}

function formatBytes(bytes, decimals = 2) {
  const n = Number(bytes);
  if (bytes == null || !Number.isFinite(n) || n < 0) return "—";
  if (n === 0) return "0 Bytes";
  const k = 1024, dm = decimals < 0 ? 0 : decimals;
  const sizes = ["Bytes", "KB", "MB", "GB", "TB", "PB"];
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
const archiveFolderCache = new Map(); // parentId\nname -> folderId
let pendingArchiveSelection = [];

function updateFileLabel(input) {
  const label = document.getElementById("file-input-label");
  const dropzone = document.getElementById("upload-dropzone");
  if (!input.files || input.files.length === 0) {
    resetFileLabel();
    pendingArchiveSelection = [];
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
}

function updateFolderLabel(input) {
  const label = document.getElementById("file-input-label");
  const dropzone = document.getElementById("upload-dropzone");
  if (!input.files || input.files.length === 0) {
    resetFileLabel();
    pendingArchiveSelection = [];
    return;
  }
  pendingArchiveSelection = Array.from(input.files).map((file) => ({
    file,
    relativePath: file.webkitRelativePath || file.name
  }));
  if (label) {
    const top = (input.files[0].webkitRelativePath || input.files[0].name).split("/")[0];
    label.textContent = `Folder: ${top} (${input.files.length} file)`;
  }
  if (dropzone) dropzone.classList.add("has-files");
  const fileInput = document.getElementById("file-input");
  if (fileInput) fileInput.value = "";
}

function resetFileLabel() {
  const label = document.getElementById("file-input-label");
  const dropzone = document.getElementById("upload-dropzone");
  if (label) label.textContent = "Drop files here or choose from disk";
  if (dropzone) dropzone.classList.remove("has-files");
  pendingArchiveSelection = [];
}

function initDropzone() {
  const dz = document.getElementById("upload-dropzone");
  if (!dz) return;
  ["dragenter", "dragover"].forEach(evt => {
    dz.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); dz.classList.add("dragover"); });
  });
  ["dragleave", "drop"].forEach(evt => {
    dz.addEventListener(evt, (e) => { e.preventDefault(); e.stopPropagation(); dz.classList.remove("dragover"); });
  });
  dz.addEventListener("drop", (e) => {
    const files = e.dataTransfer.files;
    if (!files || files.length === 0) return;
    const fileInput = document.getElementById("file-input");
    if (fileInput) { fileInput.files = files; updateFileLabel(fileInput); }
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
  const current = archiveUploadDone + archiveUploadFailed + (archiveUploading ? 1 : 0);
  const base = total > 0
    ? `Queue: ${current}/${total}` + (archiveUploadFailed ? ` · failed ${archiveUploadFailed}` : "")
    : "";
  el.textContent = [base, extra].filter(Boolean).join(" · ");
}

async function ensureArchiveFolder(parentId, name) {
  const parentKey = parentId || "root";
  const cacheKey = parentKey + "\n" + name;
  if (archiveFolderCache.has(cacheKey)) return archiveFolderCache.get(cacheKey);

  const formData = new FormData();
  formData.append("name", name);
  if (parentId) formData.append("parent_id", parentId);

  const res = await apiFetch(API_URL + "/api/folder", {
    method: "POST",
    body: formData
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.folder || !data.folder.id) {
    throw new Error(data.detail || ('Failed to create folder "' + name + '"'));
  }
  archiveFolderCache.set(cacheKey, data.folder.id);
  return data.folder.id;
}

async function resolveArchiveUploadFolderId(relativePath, fileName, destinationFolderId = currentFolderId) {
  const { dirs } = normalizeArchiveRelPath(relativePath, fileName);
  let parentId = destinationFolderId || null;
  for (const dir of dirs) {
    parentId = await ensureArchiveFolder(parentId, dir);
  }
  return parentId;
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

    xhr.upload.addEventListener("progress", (e) => {
      if (!e.lengthComputable) return;
      const percentage = Math.round((e.loaded / e.total) * 100);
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
          const speedMB = (e.loaded / (1024 * 1024)) / elapsedSeconds;
          progressSpeed.textContent = speedMB.toFixed(1) + " MB/s";
        }
        progressTarget.textContent = "Uploading to VPS server...";
      }
    });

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
        resolve({ ok: true, data });
      } else {
        let errMsg = "Failed to upload file.";
        try {
          const d = JSON.parse(xhr.responseText);
          errMsg = d.detail || errMsg;
        } catch (e) {}
        resolve({ ok: false, error: errMsg });
      }
    });

    xhr.addEventListener("error", () => resolve({ ok: false, error: "Failed to upload file (connection lost)." }));
    xhr.addEventListener("abort", () => resolve({ ok: false, error: "Upload canceled." }));

    xhr.open("POST", BACKEND_URL + "/api/upload");
    xhr.withCredentials = true;
    xhr.send(formData);
  });
}

async function processArchiveUploadQueue() {
  if (archiveUploading) return;
  if (!archiveUploadQueue.length) return;
  const epoch = authEpoch;

  archiveUploading = true;
  updateArchiveQueueStatus();

  while (archiveUploadQueue.length) {
    if (epoch !== authEpoch || !isAuthenticated) {
      // Signed out mid-queue: drop the rest instead of uploading (or
      // erroring) under a dead session.
      archiveUploadQueue.length = 0;
      break;
    }
    const item = archiveUploadQueue.shift();
    updateArchiveQueueStatus(item.file.name);
    try {
      const folderId = await resolveArchiveUploadFolderId(item.relativePath, item.file.name, item.destinationFolderId);
      const result = await uploadSingleArchiveFile(item.file, folderId);
      if (result.ok) archiveUploadDone += 1;
      else {
        archiveUploadFailed += 1;
        toast("Failed: " + item.file.name + " — " + result.error, "error");
      }
    } catch (err) {
      archiveUploadFailed += 1;
      toast("Failed: " + item.file.name + " — " + (err.message || err), "error");
    }
    updateArchiveQueueStatus();
  }

  archiveUploading = false;
  if (epoch !== authEpoch) {
    archiveUploadDone = 0;
    archiveUploadFailed = 0;
    document.getElementById("upload-progress-container")?.classList.add("hidden");
    return;
  }
  const done = archiveUploadDone;
  const failed = archiveUploadFailed;
  archiveUploadDone = 0;
  archiveUploadFailed = 0;

  loadDirectory(currentFolderId);

  if (failed === 0) showSuccessModal("Uploaded " + done + " files successfully");
  else showSuccessModal("Done: " + done + " succeeded, " + failed + " failed", true);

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
  const fileInput = document.getElementById("file-input");
  const folderInput = document.getElementById("folder-input");

  let items = pendingArchiveSelection.slice();
  if (!items.length && fileInput && fileInput.files && fileInput.files.length) {
    items = Array.from(fileInput.files).map((file) => ({
      file,
      relativePath: file.webkitRelativePath || file.name
    }));
  }
  if (!items.length && folderInput && folderInput.files && folderInput.files.length) {
    items = Array.from(folderInput.files).map((file) => ({
      file,
      relativePath: file.webkitRelativePath || file.name
    }));
  }

  if (!items.length) {
    toast("Select a file or folder first.", "error");
    return;
  }

  const destinationFolderId = currentFolderId;
  archiveUploadQueue.push(...items.map((item) => ({ ...item, destinationFolderId })));
  toast(items.length + " files added to upload queue.");
  if (fileInput) fileInput.value = "";
  if (folderInput) folderInput.value = "";
  resetFileLabel();
  processArchiveUploadQueue();
}

async function deleteItem(fileId, filename) {
  const ok = await showConfirmDialog({
    title: "Move to Trash",
    message: "Move '" + filename + "' to the Drive trash? You can undo right after, or restore it later from Google Drive.",
    okText: "Move to trash",
    danger: true
  });
  if (!ok) return;
  try {
    const res = await apiFetch(API_URL + "/api/files/" + fileId, {
      method: "DELETE",
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.detail || "Failed to delete file.");
    }
    toastWithAction("Moved to trash: " + filename, "Undo", async () => {
      const undo = await apiFetch(API_URL + "/api/files/" + fileId + "/restore", { method: "POST" });
      if (!undo.ok) throw new Error("Restore failed.");
      toast("Restored: " + filename);
      loadDirectory(currentFolderId);
    });
    loadDirectory(currentFolderId);
  } catch (err) {
    showSuccessModal(err.message, true);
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
  renameTargetId = file.id;
  document.getElementById("rename-modal-title").textContent = "Rename '" + file.name + "'";
  openGlassModal("rename-modal");
  const input = document.getElementById("rename-name-input");
  if (input) {
    input.value = file.name;
    setTimeout(() => {
      input.focus();
      input.select();
    }, 30);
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
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Renaming...";
  }
  try {
    const res = await apiFetch(API_URL + "/api/files/" + renameTargetId, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ name })
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) throw new Error(data.detail || "Failed to rename item.");
    closeRenameModal();
    toast("Item renamed.");
    loadDirectory(currentFolderId);
  } catch (err) {
    toast(err.message || "Failed to rename item.", "error");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Rename";
    }
  }
}

function closeMoveModal() {
  moveSeq++;
  closeGlassModal("move-modal");
  const btn = document.getElementById("move-here-btn");
  if (btn) {
    btn.disabled = false;
    btn.textContent = "Move here";
  }
}

function showMoveModal(file) {
  moveTargetId = file.id;
  moveFolderHistory = [];
  moveFolderId = null;
  document.getElementById("move-modal-title").textContent = "Move '" + file.name + "'";
  openGlassModal("move-modal");
  loadMoveFolder(null);
}

async function loadMoveFolder(folderId) {
  const seq = ++moveSeq;
  const list = document.getElementById("move-folder-list");
  const title = document.getElementById("move-folder-title");
  const upBtn = document.getElementById("move-up-btn");
  list.replaceChildren(createArchiveState("Reading folders..."));
  if (upBtn) upBtn.disabled = true;
  try {
    const url = new URL(API_URL + "/api/files");
    if (folderId) url.searchParams.set("folder_id", folderId);
    const res = await apiFetch(url);
    const data = await res.json().catch(() => ({}));
    if (seq !== moveSeq) return;
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) throw new Error(data.detail || "Failed to read folders.");

    moveFolderId = data.current_folder || null;
    const path = moveFolderHistory.map((entry) => entry.name).join(" / ");
    title.textContent = path ? "Move to: " + path : "Move to: Root";
    if (upBtn) upBtn.disabled = moveFolderHistory.length === 0;

    list.replaceChildren();
    const folders = (Array.isArray(data.files) ? data.files : []).filter(
      (folder) => folder.is_folder && folder.id !== moveTargetId
    );
    if (folders.length === 0) {
      const empty = document.createElement("div");
      empty.className = "move-folder-empty";
      empty.textContent = "No subfolders here";
      list.appendChild(empty);
      return;
    }
    folders.forEach((folder) => {
      const row = document.createElement("div");
      row.className = "move-folder-row";
      const button = document.createElement("button");
      button.className = "folder-button";
      button.type = "button";
      button.textContent = folder.name;
      button.setAttribute("aria-label", "Open folder " + folder.name);
      button.addEventListener("click", () => {
        moveFolderHistory.push({ id: moveFolderId, name: folder.name });
        loadMoveFolder(folder.id);
      });
      row.appendChild(button);
      list.appendChild(row);
    });
  } catch (err) {
    if (seq === moveSeq) {
      list.replaceChildren(createArchiveState(err.message || "Failed to read folders.", true));
    }
  }
}

function handleMoveUp() {
  if (moveFolderHistory.length === 0) return;
  const parent = moveFolderHistory.pop();
  loadMoveFolder(parent.id);
}

async function handleMoveHere() {
  if (!moveFolderId) {
    toast("Choose a destination folder first.", "error");
    return;
  }
  const btn = document.getElementById("move-here-btn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Moving...";
  }
  try {
    const res = await apiFetch(API_URL + "/api/files/" + moveTargetId, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ parent_id: moveFolderId })
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    if (!res.ok) throw new Error(data.detail || "Failed to move item.");
    closeMoveModal();
    toast("Item moved.");
    loadDirectory(currentFolderId);
  } catch (err) {
    toast(err.message || "Failed to move item.", "error");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Move here";
    }
  }
}

// connectGoogleDrive starts the OAuth flow. For a reconnect, loginHint is
// the dead account's email: it is forwarded as ?login_hint= so Google
// preselects that account instead of whichever one the browser defaults
// to (connecting the wrong account would not heal the dead grant). The
// backend must pass it through as the OAuth login_hint parameter.
function connectGoogleDrive(loginHint) {
  const url = new URL(AUTH_URL + "/api/auth/google/login");
  if (typeof loginHint === "string" && loginHint) {
    url.searchParams.set("login_hint", loginHint);
  }
  fetchWithStepUp(url.toString(), {}).then(res => res.json()).then(data => {
    if (data.url) window.open(data.url, "_blank");
    else showSuccessModal("Failed to start Google Drive connection.", true);
  }).catch(() => showSuccessModal("Failed to start Google Drive connection.", true));
}

const WIZARD_STEP_COUNT = 4;
let wizardStep = 1;

function closeWizardModal() {
  wizardSeq++;
  clearFieldValue("wizard-client-secret");
  closeGlassModal("oauth-wizard-modal");
}

function suggestedRedirectURI() {
  return window.location.origin + "/api/auth/google/callback";
}

async function openWizard() {
  if (!isAuthenticated) return;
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
  document.getElementById("wizard-save-btn").disabled = true;
  document.getElementById("wizard-validation-results").replaceChildren();
  const validateBtn = document.getElementById("wizard-validate-btn");
  validateBtn.disabled = false;
  validateBtn.textContent = "Validate credentials";

  openGlassModal("oauth-wizard-modal");

  // Prefill credentials already stored so a re-run does not start blank.
  try {
    const res = await apiFetch(AUTH_URL + "/api/admin/settings", {
    });
    if (seq !== wizardSeq) return; // wizard closed/reopened meanwhile
    if (res.ok) {
      const data = await res.json();
      if (data.client_id) document.getElementById("wizard-client-id").value = data.client_id;
      if (data.redirect_uri) {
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
  const btn = document.getElementById("wizard-validate-btn");
  const results = document.getElementById("wizard-validation-results");
  const saveBtn = document.getElementById("wizard-save-btn");
  const payload = {
    client_id: document.getElementById("wizard-client-id").value.trim(),
    client_secret: document.getElementById("wizard-client-secret").value,
    redirect_uri: document.getElementById("wizard-redirect-uri").value.trim()
  };

  const seq = wizardSeq;
  btn.disabled = true;
  btn.textContent = "Validating...";
  saveBtn.disabled = true;
  results.replaceChildren(createArchiveState("Checking credentials with Google"));

  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/oauth/validate", { method: "POST" }, payload);
    if (seq !== wizardSeq) return;
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Validation failed.");

    results.replaceChildren();
    (data.checks || []).forEach((check) => {
      results.appendChild(createWizardResultRow(check.ok, check.message));
    });
    saveBtn.disabled = !data.valid;
    goWizardStep(3);
    if (!data.valid) {
      toast("Credential validation failed. Review the checks above.", "error");
    }
  } catch (err) {
    results.replaceChildren();
    results.appendChild(createWizardResultRow(false, err.message || "Validation failed."));
    saveBtn.disabled = true;
  } finally {
    btn.disabled = false;
    btn.textContent = "Validate credentials";
  }
}

async function saveWizardCredentials() {
  const btn = document.getElementById("wizard-save-btn");
  const payload = {
    client_id: document.getElementById("wizard-client-id").value.trim(),
    client_secret: document.getElementById("wizard-client-secret").value,
    redirect_uri: document.getElementById("wizard-redirect-uri").value.trim()
  };

  const seq = wizardSeq;
  btn.disabled = true;
  btn.textContent = "Saving...";
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/oauth/credentials", { method: "POST" }, payload);
    if (seq !== wizardSeq) return;
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Your admin session expired. Sign in again.");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Failed to save credentials.");
    clearFieldValue("wizard-client-secret");
    toast("Google OAuth credentials saved.");
    goWizardStep(4);
  } catch (err) {
    toast(err.message || "Failed to save credentials.", "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Save credentials";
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
  const ok = await showConfirmDialog({
    title: "Remove Drive Account",
    message: "Remove '" + email + "' from this storage pool? The Google account and its Drive files will not be deleted.",
    okText: "Remove Account",
    danger: true
  });
  if (!ok) return;

  if (button) {
    button.disabled = true;
    button.textContent = "Removing...";
  }

  try {
    const res = await fetchWithStepUp(
      AUTH_URL + "/api/storage/accounts/" + encodeURIComponent(email), { method: "DELETE" });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      clearExpiredSession();
      throw new Error("Session expired. Please sign in again.");
    }
    if (!res.ok) throw new Error(data.detail || "Failed to remove account.");
    toast("Account removed from the storage pool.");
    loadStoragePoolQuota();
  } catch (err) {
    toast(err.message || "Failed to remove account.", "error");
    if (button) {
      button.disabled = false;
      button.textContent = "Remove";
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
    loadStoragePoolQuota();
  }
}

function renderAccountHealthBanner(data) {
  const banner = document.getElementById("account-health-banner");
  if (!banner) return;
  const dead = (Array.isArray(data) ? data : []).filter((q) => q.health === "reconnect_required");
  banner.replaceChildren();
  if (dead.length === 0 || !isAuthenticated) {
    banner.classList.add("hidden");
    return;
  }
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
}

function renderPoolSummary(data) {
  const summary = document.getElementById("pool-summary");
  if (!summary) return;
  const rows = Array.isArray(data) ? data : [];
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

async function loadStoragePoolQuota() {
  const seq = ++storageSeq;
  const quotaContainer = document.getElementById("app-quota-container");
  quotaContainer.replaceChildren(createArchiveState("Reading storage pool capacity"));
  try {
    // Requires an admin token — the endpoint is no longer gated by Host alone.
    const res = await apiFetch(AUTH_URL + "/api/storage/status", {
    });
    if (seq !== storageSeq) return; // superseded, or signed out meanwhile
    if (res.status === 401) {
      clearExpiredSession();
      return;
    }
    if (!res.ok) throw new Error("Failed to fetch quota status.");
    const data = await res.json();
    if (seq !== storageSeq || !isAuthenticated) return;
    quotaContainer.replaceChildren();
    renderAccountHealthBanner(data);
    renderPoolSummary(data);
    if (data.length === 0) { quotaContainer.appendChild(createArchiveState("No active storage pool")); return; }

    data.forEach(quota => {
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
      percent.textContent = usedPercent + "% used";
      footer.append(freeEl, percent);
      card.append(header, info, track, footer);

      const removeButton = card.querySelector(".quota-remove-btn");
      removeButton?.setAttribute("aria-label", "Remove " + quota.email + " from storage pool");
      removeButton?.addEventListener("click", () => removeStorageAccount(quota.email, removeButton));
      quotaContainer.appendChild(card);
    });
  } catch (err) {
    if (seq === storageSeq) {
      quotaContainer.replaceChildren(createArchiveState("Failed to fetch storage status: " + err.message, true));
    }
  }
}

// ---- Preview, undo toast ----

function toastWithAction(message, actionLabel, onAction) {
  const container = ensureToastContainer();
  const el = document.createElement("div");
  el.className = "glass-toast info";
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
    setTimeout(() => el.remove(), 220);
  };
  const timer = setTimeout(remove, 8000);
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
  const mime = file.mime_type || "";
  return mime.startsWith("image/") || mime.startsWith("video/") ||
    mime.startsWith("audio/") || mime.startsWith("text/") ||
    mime === "application/pdf";
}

async function previewFile(file) {
  const seq = ++previewSeq;
  const body = document.getElementById("preview-body");
  document.getElementById("preview-title").textContent = file.name;
  body.replaceChildren(createArchiveState("Loading preview"));
  openGlassModal("preview-modal");
  try {
    const res = await apiFetch(API_URL + file.download_url + "/ticket", { method: "POST" });
    if (seq !== previewSeq) return; // closed or another preview opened
    if (!res.ok) throw new Error("Failed to authorize preview.");
    const data = await res.json().catch(() => ({}));
    if (seq !== previewSeq) return;
    if (!data.ticket) throw new Error("Failed to authorize preview.");
    const url = new URL(BACKEND_URL + file.download_url);
    url.searchParams.set("ticket", data.ticket);
    url.searchParams.set("inline", "1");
    const mime = file.mime_type || "";
    let el;
    if (mime.startsWith("image/")) {
      el = document.createElement("img");
      el.alt = file.name;
      el.src = url;
    } else if (mime.startsWith("video/")) {
      el = document.createElement("video");
      el.controls = true;
      el.src = url;
    } else if (mime.startsWith("audio/")) {
      el = document.createElement("audio");
      el.controls = true;
      el.src = url;
    } else if (mime === "application/pdf") {
      el = document.createElement("iframe");
      el.title = file.name;
      el.src = url;
    } else {
      const textRes = await apiFetch(url);
      if (seq !== previewSeq) return;
      if (!textRes.ok) throw new Error("Failed to load preview.");
      el = document.createElement("pre");
      el.textContent = (await textRes.text()).slice(0, 200000);
    }
    if (seq !== previewSeq) return;
    el.className = "preview-media";
    body.replaceChildren(el);
  } catch (err) {
    if (seq === previewSeq) {
      body.replaceChildren(createArchiveState(err.message || "Preview failed.", true));
    }
  }
}


function closePreview() {
  previewSeq++;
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

async function handleRevokeSessions() {
  const ok = await showConfirmDialog({
    title: "Sign out everywhere",
    message: "Revoke every admin session, including this one? You will need to sign in again.",
    okText: "Sign out everywhere",
    danger: true
  });
  if (!ok) return;
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/auth/revoke-sessions", { method: "POST" }, {});
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.detail || "Failed to revoke sessions.");
    }
    resetAuthedUi();
    toast("All sessions revoked. Sign in again.");
    loadDirectory(null);
  } catch (err) {
    toast(err.message || "Failed to revoke sessions.", "error");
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

async function handleTOTPSetup() {
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/totp/setup", { method: "POST" }, {});
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Failed to start two-factor setup.");
    pendingTOTPSecret = data.secret;
    document.getElementById("totp-secret-value").textContent = data.secret;
    document.getElementById("totp-uri-value").textContent = data.otpauth_uri;
    document.getElementById("totp-setup-area")?.classList.remove("hidden");
    document.getElementById("totp-enable-code")?.focus();
  } catch (err) {
    toast(err.message || "Failed to start two-factor setup.", "error");
  }
}

async function handleTOTPEnable() {
  const code = document.getElementById("totp-enable-code")?.value.trim() || "";
  if (!pendingTOTPSecret) {
    toast("Start the setup first to get a secret.", "error");
    return;
  }
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/totp/enable",
      { method: "POST" }, { secret: pendingTOTPSecret, code });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Failed to enable two-factor authentication.");
    clearTOTPSecretDom();
    renderTOTPSettings(true);
    toast("Two-factor authentication enabled.");
  } catch (err) {
    toast(err.message || "Failed to enable two-factor authentication.", "error");
  }
}

async function handleTOTPDisable() {
  const proof = document.getElementById("totp-disable-proof")?.value || "";
  if (!proof) {
    toast("Enter the admin password or a valid authenticator code.", "error");
    return;
  }
  // A 6-digit numeric proof is treated as a code, anything else as password.
  const payload = /^\d{6}$/.test(proof.trim()) ? { code: proof.trim() } : { password: proof };
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/totp/disable", { method: "POST" }, payload);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Failed to disable two-factor authentication.");
    clearFieldValue("totp-disable-proof");
    renderTOTPSettings(false);
    toast("Two-factor authentication disabled.");
  } catch (err) {
    toast(err.message || "Failed to disable two-factor authentication.", "error");
  }
}

async function handleBackupExport() {
  try {
    const res = await fetchWithStepUp(AUTH_URL + "/api/admin/backup", {});
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.detail || "Failed to export backup.");
    }
    const blob = await res.blob();
    const disposition = res.headers.get("Content-Disposition") || "";
    const match = disposition.match(/filename="([^"]+)"/);
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = match ? match[1] : "xarchive-backup.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    toast("Backup downloaded. Store it like a password.");
  } catch (err) {
    toast(err.message || "Failed to export backup.", "error");
  }
}

async function handleBackupImport() {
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
  try {
    const text = await file.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch (error) { /* backend reports it */ }
    const res = (parsed && typeof parsed === "object")
      ? await fetchWithStepUp(AUTH_URL + "/api/admin/backup", { method: "POST" }, parsed)
      : await fetchWithStepUp(AUTH_URL + "/api/admin/backup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: text
        });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Failed to import backup.");
    resetAuthedUi();
    toast(data.message || "Backup restored. Sign in again.");
    loadDirectory(null);
  } catch (err) {
    toast(err.message || "Failed to import backup.", "error");
  }
}

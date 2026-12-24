// Apply saved theme before first paint to avoid a flash, and point
// the theme-color metas at the saved theme so browser chrome matches
// a manual choice that differs from the OS preference. Also mark the
// effective-dark and last-known-authenticated states on <html> so CSS
// can place the theme toggle thumb correctly and show the dashboard
// shell (instead of flashing the login page) before app.js loads and
// /api/auth/me resolves. The auth hint is non-sensitive and only a
// paint hint: app.js still verifies the session and clears the hint
// on logout/expiry.
try {
  var t = localStorage.getItem('drivestash-theme') || localStorage.getItem('xarcvault-theme');
  if (t === 'dark' || t === 'light') {
    document.documentElement.dataset.theme = t;
    var metas = document.querySelectorAll('meta[name="theme-color"]');
    for (var i = 0; i < metas.length; i++) {
      metas[i].setAttribute('content', t === 'dark' ? '#16140f' : '#f4f1ea');
    }
  }
  if (t === 'dark' ||
      (t !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches)) {
    document.documentElement.classList.add('boot-dark');
  }
  if (localStorage.getItem('drivestash-authed') === '1' || localStorage.getItem('xarcvault-authed') === '1') {
    document.documentElement.classList.add('boot-authed');
    // Ubuntu 400 is the dashboard file/folder-name weight and
    // is ~35 KB -- 41% of first-load bytes -- so index.html no
    // longer preloads it for everyone: the anonymous login
    // page never renders it. A last-known-authenticated load
    // is about to show the dashboard shell, so preload it
    // here instead; a fresh sign-in loads it from app.js
    // (checkAuthStatus) once auth resolves.
    var fontPreload = document.createElement('link');
    fontPreload.rel = 'preload';
    fontPreload.href = '/fonts/ubuntu-400.woff2?v=1';
    fontPreload.as = 'font';
    fontPreload.type = 'font/woff2';
    fontPreload.crossOrigin = 'anonymous';
    fontPreload.setAttribute('fetchpriority', 'low');
    document.head.appendChild(fontPreload);
    // Boot-shell fallback: only app.js (checkAuthStatus) normally
    // removes boot-authed. If app.js fails to load/parse/run, the
    // login page would stay hidden forever behind a dead shell.
    // app.js marks window.__drivestashAppAlive only at the end of
    // checkAuthStatus (round 35) and clears these timers there:
    // top-level execution alone no longer cancels the fallback,
    // so a DOMContentLoaded handler that throws before auth state
    // resolves cannot leave the boot shell locked forever.
    // 30s (round 34, was 10s): app.js is ~90 KB gzip, so on a
    // ~100 kbps link it legitimately needs >10s and the old
    // fallback flashed the login form at a signed-in admin.
    // When the fallback does fire it shows a neutral
    // "Loading…" shell (boot-stalled, see style.css/index.html)
    // instead of the login form: boot-authed stays on, so there
    // is no login flash, and if app.js eventually arrives it
    // removes boot-stalled itself. Anonymous first paint is
    // untouched (no boot-authed, login form as before).
    window.__drivestashBootTimer = setTimeout(function () {
      if (!window.__drivestashAppAlive) {
        document.documentElement.classList.add('boot-stalled');
      }
    }, 30000);
    // Second timer (round 35): if auth state still has not
    // resolved a minute in (app.js handler error, or a load so
    // slow the shell would otherwise sit on Loading… forever),
    // release the shell and show the login page. A legitimately
    // slow load that resolves before this is untouched; one
    // slower than this may flash login before the dashboard,
    // which beats a permanently locked shell.
    window.__drivestashBootReleaseTimer = setTimeout(function () {
      if (!window.__drivestashAppAlive &&
          document.documentElement.classList.contains('boot-authed')) {
        document.documentElement.classList.remove('boot-authed');
        document.documentElement.classList.remove('boot-stalled');
      }
    }, 60000);
  }
} catch (e) {}

// Boot controls: the theme toggle and the login form are
// parsed (and visible) long before app.js necessarily
// arrives, and on a slow link they used to sit dead -- the
// toggle flipped without applying a theme, and submitting
// login did nothing visible (form-action none blocks the
// navigation). Wire both as soon as the parser inserts
// them, via MutationObserver: DOMContentLoaded cannot do
// this job, because it does not fire until the classic
// config.js/app.js scripts at the end of <body> have
// loaded and run -- exactly the slow-link window these
// handlers exist for (the old DOMContentLoaded wiring
// therefore only ran after app.js, adding a second toggle
// listener on top of app.js's own). Whichever side wires
// first wins, via flags both sides check
// (__drivestashBootThemeWired / __drivestashAppThemeWired,
// __drivestashBootLoginWired / __drivestashAppLoginWired),
// so no control ever gets two handlers. The boot login
// handler only speaks while app.js's real handler is not
// installed yet, then removes itself; checkAuthStatus
// also removes any "Still loading" hint it left behind.
(function () {
  var observer = null;
  function wireBootControls() {
    var toggleDone = false;
    var formDone = false;
    try {
      var toggle = document.getElementById("themeToggle");
      if (toggle) {
        toggleDone = true;
        if (!window.__drivestashBootThemeWired &&
            !window.__drivestashAppThemeWired) {
          window.__drivestashBootThemeWired = true;
          toggle.checked =
            document.documentElement.classList.contains("boot-dark");
          toggle.addEventListener("change", function () {
            var theme = toggle.checked ? "dark" : "light";
            document.documentElement.dataset.theme = theme;
            document.documentElement.classList.toggle(
              "boot-dark", theme === "dark");
            var metas = document.querySelectorAll(
              "meta[name=\"theme-color\"]");
            for (var i = 0; i < metas.length; i++) {
              metas[i].setAttribute("content",
                theme === "dark" ? "#16140f" : "#f4f1ea");
            }
            try { localStorage.setItem("drivestash-theme", theme); }
            catch (e) {}
          });
        }
      }
      var form = document.getElementById("auth-form");
      if (form) {
        formDone = true;
        if (!window.__drivestashBootLoginWired &&
            !window.__drivestashAppLoginWired) {
          window.__drivestashBootLoginWired = true;
          var bootLoginHandler = function (event) {
            if (window.__drivestashAppLoginWired) {
              // app.js's handler is installed and runs on
              // this same submit; drop the boot hint and
              // this handler instead of claiming the panel
              // is still loading.
              form.removeEventListener("submit", bootLoginHandler);
              var stale = document.getElementById("boot-login-hint");
              if (stale) stale.remove();
              return;
            }
            event.preventDefault();
            var hint = document.getElementById("boot-login-hint");
            if (!hint) {
              hint = document.createElement("p");
              hint.id = "boot-login-hint";
              hint.className = "field-hint";
              hint.setAttribute("role", "status");
              form.appendChild(hint);
            }
            hint.textContent =
              "Still loading — wait a moment, then sign in again.";
          };
          form.addEventListener("submit", bootLoginHandler);
        }
      }
    } catch (e) {}
    return toggleDone && formDone;
  }
  function stopObserving() {
    if (observer) {
      observer.disconnect();
      observer = null;
    }
  }
  if (wireBootControls()) return;
  if (window.MutationObserver && document.documentElement) {
    observer = new MutationObserver(function () {
      if (wireBootControls()) stopObserving();
    });
    observer.observe(document.documentElement,
      { childList: true, subtree: true });
  }
  // Fallback for no-MutationObserver browsers, and a final
  // sweep (plus observer cleanup) in every browser: by
  // DOMContentLoaded both controls are parsed, so wiring
  // either completed above or completes here -- the flags
  // keep it from ever doubling app.js's handlers.
  document.addEventListener("DOMContentLoaded", function () {
    wireBootControls();
    stopObserving();
  });
})();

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
  var t = localStorage.getItem('xarcvault-theme');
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
  if (localStorage.getItem('xarcvault-authed') === '1') {
    document.documentElement.classList.add('boot-authed');
    // Boot-shell fallback: only app.js (checkAuthStatus) normally
    // removes boot-authed. If app.js fails to load/parse/run, the
    // login page would stay hidden forever behind a dead shell.
    // app.js marks window.__xarcvaultAppAlive only at the end of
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
    window.__xarcvaultBootTimer = setTimeout(function () {
      if (!window.__xarcvaultAppAlive) {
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
    window.__xarcvaultBootReleaseTimer = setTimeout(function () {
      if (!window.__xarcvaultAppAlive &&
          document.documentElement.classList.contains('boot-authed')) {
        document.documentElement.classList.remove('boot-authed');
        document.documentElement.classList.remove('boot-stalled');
      }
    }, 60000);
  }
} catch (e) {}

// Boot controls (round 41 L8): the theme toggle and the
// login form render before app.js loads, and on a slow
// link they sat dead -- the toggle flipped without
// applying a theme, and submitting login reloaded the
// page (form-action none blocks the navigation, so it
// just did nothing visible). Wire both at
// DOMContentLoaded, before app.js necessarily runs:
// the toggle applies + persists the theme exactly like
// app.js does (which then skips adding a second change
// listener, see __xarcvaultBootThemeWired), and the
// login submit is held with a loading hint until
// app.js marks itself alive and its own handler takes
// over (both handlers preventDefault; the boot one
// only speaks while the app is not alive yet).
document.addEventListener("DOMContentLoaded", function () {
  try {
    var toggle = document.getElementById("themeToggle");
    if (toggle && !window.__xarcvaultBootThemeWired) {
      window.__xarcvaultBootThemeWired = true;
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
        try { localStorage.setItem("xarcvault-theme", theme); }
        catch (e) {}
      });
    }
    var form = document.getElementById("auth-form");
    if (form && !window.__xarcvaultBootLoginWired) {
      window.__xarcvaultBootLoginWired = true;
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        if (window.__xarcvaultAppAlive) return;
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
      });
    }
  } catch (e) {}
});

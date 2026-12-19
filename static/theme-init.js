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
    // app.js marks window.__xarcvaultAppAlive once it has run far
    // enough to register its boot handler and clears this timer.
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
  }
} catch (e) {}

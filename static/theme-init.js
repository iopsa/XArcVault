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
  }
} catch (e) {}

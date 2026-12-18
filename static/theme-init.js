// Apply saved theme before first paint to avoid a flash, and point
// the theme-color metas at the saved theme so browser chrome matches
// a manual choice that differs from the OS preference.
try {
  var t = localStorage.getItem('xarcvault-theme');
  if (t === 'dark' || t === 'light') {
    document.documentElement.dataset.theme = t;
    var metas = document.querySelectorAll('meta[name="theme-color"]');
    for (var i = 0; i < metas.length; i++) {
      metas[i].setAttribute('content', t === 'dark' ? '#16140f' : '#f4f1ea');
    }
  }
} catch (e) {}

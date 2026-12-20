// Runs before CSS so the first paint matches the stored (or OS) theme. No flash.
(function (root) {
  const KEY = 'ex360-theme';
  let theme = null;
  try { theme = root.localStorage.getItem(KEY); } catch { /* storage blocked */ }
  if (theme !== 'light' && theme !== 'dark') {
    try { theme = root.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'; }
    catch { theme = 'light'; }
  }
  root.document.documentElement.dataset.theme = theme;
  // Hide navigation (favorites.js): fold the left pane before the first paint, so it does not flash open.
  try { if (root.localStorage.getItem('ex360/nav/hidden') === '1') root.document.documentElement.classList.add('nav-hidden'); } catch { /* storage blocked */ }
})(window);

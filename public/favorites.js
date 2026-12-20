// Favorites and a hideable left pane (asked for 2026-11-29). A star button next to each page title adds the page to
// a Favorites strip across the top, so you can move between pages with the left pane hidden. Hide navigation
// folds the left pane away and the same button brings it back. Both choices live only in this browser
// (localStorage), so they survive container rebuilds and nothing is written to the tenant.
export const FAVORITES_STORE = 'ex360/favorites';
export const NAV_HIDDEN_STORE = 'ex360/nav/hidden';

export function readFavorites(storage, isPage = () => true) {
  try {
    const value = JSON.parse(storage?.getItem(FAVORITES_STORE) || '[]');
    if (!Array.isArray(value)) return [];
    return [...new Set(value.filter(id => typeof id === 'string' && isPage(id)))];
  } catch { return []; }
}

export function saveFavorites(storage, ids) {
  try { storage?.setItem(FAVORITES_STORE, JSON.stringify(ids)); } catch { /* storage blocked */ }
}

// Adds the page at the end, or removes it. Returns the new list.
export function toggleFavorite(ids, id) {
  return ids.includes(id) ? ids.filter(x => x !== id) : [...ids, id];
}

export function readNavHidden(storage) {
  try { return storage?.getItem(NAV_HIDDEN_STORE) === '1'; } catch { return false; }
}

export function saveNavHidden(storage, hidden) {
  try { if (hidden) storage?.setItem(NAV_HIDDEN_STORE, '1'); else storage?.removeItem(NAV_HIDDEN_STORE); } catch { /* storage blocked */ }
}

export function starLabel(on) { return on ? '★ Remove from favorites' : '☆ Add to favorites'; }
// The same choice on the Favorites row itself, naming the page, so it is found where favorites are listed.
export function stripLabel(on, title) { return on ? `★ Remove ${title} from favorites` : `☆ Add ${title} to favorites`; }
export function navButtonLabel(hidden) { return hidden ? 'Show navigation' : 'Hide navigation'; }

// A visible "it did something" for buttons whose work is instant: a green outline for a moment.
function done(button) {
  button.classList.add('is-done');
  clearTimeout(button._doneTimer);
  button._doneTimer = setTimeout(() => button.classList.remove('is-done'), 1200);
}

export function installFavorites(doc, storage, pages) {
  const byId = new Map(pages.map(p => [p.id, p]));
  let favorites = readFavorites(storage, id => byId.has(id));
  let current = null;
  const strip = doc.getElementById('favorites-bar');
  const star = doc.getElementById('favorite-toggle');
  const stripStar = doc.getElementById('favorite-strip-toggle');
  const navButton = doc.getElementById('nav-hide');
  const status = doc.getElementById('favorites-status');
  const say = text => { if (status) status.textContent = text; };

  const drawStrip = () => {
    if (!strip) return;
    const list = strip.querySelector('.favorites-list');
    list.replaceChildren();
    if (!favorites.length) {
      const empty = doc.createElement('span');
      empty.className = 'muted favorites-empty';
      empty.textContent = 'None yet. Click the yellow ☆ Add button to star the page you are on.';
      list.append(empty);
      return;
    }
    for (const id of favorites) {
      const page = byId.get(id);
      const a = doc.createElement('a');
      a.href = `#${id}`;
      a.className = `btn sm favorite-link${id === current ? ' primary' : ''}`;
      a.dataset.favorite = id;
      a.textContent = page.title;
      a.title = page.section ? `${page.section}${page.group ? ` > ${page.group}` : ''} > ${page.title}` : page.title;
      if (id === current) a.setAttribute('aria-current', 'page');
      list.append(a);
    }
  };
  const drawStar = () => {
    const on = favorites.includes(current);
    const title = byId.get(current)?.title || 'this page';
    for (const [button, label] of [[star, starLabel(on)], [stripStar, stripLabel(on, title)]]) {
      if (!button) continue;
      button.textContent = label;
      button.setAttribute('aria-pressed', String(on));
      button.classList.toggle('is-favorite', on);
      button.title = on ? 'Take this page off the Favorites row' : 'Put this page on the Favorites row at the top';
      button.hidden = !current;
    }
  };

  for (const button of [star, stripStar]) button?.addEventListener('click', () => {
    if (!current) return;
    const adding = !favorites.includes(current);
    favorites = toggleFavorite(favorites, current);
    saveFavorites(storage, favorites);
    drawStar(); drawStrip(); done(button);
    say(`${byId.get(current)?.title || 'This page'} ${adding ? 'added to' : 'removed from'} favorites.`);
  });

  const root = doc.documentElement;
  const applyNav = hidden => {
    root.classList.toggle('nav-hidden', hidden);
    if (navButton) {
      navButton.textContent = navButtonLabel(hidden);
      navButton.setAttribute('aria-expanded', String(!hidden));
      navButton.title = hidden ? 'Bring the left pane back' : 'Fold the left pane away. Use the Favorites strip to move between pages.';
    }
  };
  applyNav(readNavHidden(storage));
  navButton?.addEventListener('click', () => {
    const hidden = !root.classList.contains('nav-hidden');
    saveNavHidden(storage, hidden);
    applyNav(hidden); done(navButton);
    say(hidden ? 'Navigation hidden.' : 'Navigation shown.');
  });

  drawStrip(); drawStar();
  return {
    setCurrent(id) { current = byId.has(id) ? id : null; drawStar(); drawStrip(); },
    get favorites() { return [...favorites]; },
  };
}

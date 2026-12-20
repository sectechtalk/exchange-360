// Favorites strip and Hide navigation (asked for 2026-11-29): saved in this browser only, never sent to the tenant.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readFavorites, saveFavorites, toggleFavorite, readNavHidden, saveNavHidden, starLabel, stripLabel, navButtonLabel, FAVORITES_STORE, NAV_HIDDEN_STORE } from '../public/favorites.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const memory = () => { const m = new Map(); return { getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), m }; };

test('favorites are kept in localStorage in the order they were added, unknown pages dropped', () => {
  const s = memory();
  assert.deepEqual(readFavorites(s), []);
  let ids = toggleFavorite([], 'connectors');
  ids = toggleFavorite(ids, 'trace');
  saveFavorites(s, ids);
  assert.equal(s.getItem(FAVORITES_STORE), '["connectors","trace"]');
  assert.deepEqual(toggleFavorite(ids, 'connectors'), ['trace'], 'the same star takes a page off');
  s.setItem(FAVORITES_STORE, '["trace","gone","trace",5]');
  assert.deepEqual(readFavorites(s, id => id !== 'gone'), ['trace']);
  s.setItem(FAVORITES_STORE, 'not json');
  assert.deepEqual(readFavorites(s), []);
  const blocked = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); } };
  assert.deepEqual(readFavorites(blocked), []);
  assert.doesNotThrow(() => saveFavorites(blocked, ['trace']));
});

test('Hide navigation is remembered, and the same button brings the pane back', () => {
  const s = memory();
  assert.equal(readNavHidden(s), false);
  saveNavHidden(s, true);
  assert.equal(s.getItem(NAV_HIDDEN_STORE), '1');
  assert.equal(readNavHidden(s), true);
  saveNavHidden(s, false);
  assert.equal(readNavHidden(s), false);
  assert.equal(navButtonLabel(false), 'Hide navigation');
  assert.equal(navButtonLabel(true), 'Show navigation');
  assert.equal(starLabel(false), '☆ Add to favorites');
  assert.equal(starLabel(true), '★ Remove from favorites');
  assert.equal(stripLabel(false, 'Connectors'), '☆ Add Connectors to favorites');
  assert.equal(stripLabel(true, 'Connectors'), '★ Remove Connectors from favorites');
});

test('the page has the star by the title, the Favorites strip and the Hide navigation button, wired up', () => {
  const html = read('public/index.html');
  assert.match(html, /id="nav-hide" class="btn sm"[^>]*>Hide navigation</);
  assert.match(html, /<nav id="favorites-bar"[^>]*aria-label="Favorites"/);
  assert.match(html, /<h1 id="page-title">[^<]*<\/h1>\s*<button type="button" id="favorite-toggle" class="btn favorite-star"/);
  // The same choice sits on the Favorites row, where people look for it.
  assert.match(html, /<span class="favorites-label">Favorites<\/span>\s*<button type="button" id="favorite-strip-toggle" class="btn sm favorite-star"/);
  const app = read('public/app.js');
  assert.match(app, /favorites = installFavorites\(document, storage, PAGES\)/);
  assert.match(app, /favorites\?\.setCurrent\(id\)/);
  assert.match(read('public/theme-boot.js'), /ex360\/nav\/hidden/, 'hidden before the first paint');
  const css = read('public/styles.css');
  assert.match(css, /html\.nav-hidden \.sidebar\{display:none\}/);
  // Nothing about favorites reaches the server.
  assert.doesNotMatch(read('public/favorites.js'), /fetch\(|\/api\//);
});

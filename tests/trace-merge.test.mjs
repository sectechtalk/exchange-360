// Owner ask, 2026-11-30: remove Trace a message (#trace); Single recipient > Message trace (#mb-messages) holds its search.
// Message hops (#hops) stays in Troubleshoot for now.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isPage } from '../lib/pages.js';

const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
const app = read('public/app.js');
const html = read('public/index.html');

test('Trace a message is gone from the menu and the page list; old links land on Message trace with their query', () => {
  assert.equal(isPage('trace'), false);
  assert.doesNotMatch(html, /data-view="trace"/);
  assert.match(app, /const LEGACY_VIEWS = \{[^}]*\btrace: 'mb-messages'/);
  assert.match(app, /split\('\?'\)\[1\]; history\.replaceState\(null, '', `#\$\{LEGACY_VIEWS\[legacy\]\}\$\{qs \? `\?\$\{qs\}` : ''\}`\)/, 'the redirect keeps ?sender=...&run=1');
  assert.doesNotMatch(app, /href: [`']#trace/);
  assert.doesNotMatch(read('lib/lockouts.js'), /'#trace'/);
  assert.doesNotMatch(read('lib/content.js'), /view: 'trace'/);
});

test('Message trace keeps everything Trace a message had', () => {
  const page = app.slice(app.indexOf("'mb-messages': () => {"), app.indexOf("'mb-quarantine':"));
  assert.match(page, /traceSearch\(box && !na \? box\.primary : ''\)/, 'the full search, filled in with the open recipient');
  assert.doesNotMatch(page, /guard\(/, 'it works with no recipient open');
  const search = app.slice(app.indexOf('function traceSearch('), app.indexOf('function quarantineNodes('));
  for (const must of ["field('messageId'", "name: 'subject'", "name: 'status'", 'TRACE_DAY_CHOICES', 'Search this address as the recipient', 'Search the last 10 days', 'historyPanes(opsCtx())', 'traceDetails(rows[i]', 'form.requestSubmit()']) assert.ok(search.includes(must), must);
  // The details flyout (rows on both panes) still offers Compare with NextHop.
  assert.match(app, /text: 'Compare with NextHop', onclick: \(\) => queueTraceCompare\(row, events\)/);
  assert.match(app, /onRowClick: i => traceDetails\(rows\[i\], data\.query \|\| \{\}\)/);
});

test('Message hops stays in Troubleshoot', () => {
  assert.equal(isPage('hops'), true);
  assert.match(html, /data-view="hops"/);
});

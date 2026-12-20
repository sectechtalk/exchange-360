// Organization > Access and assignments > PIM access matrix (owner request, 2026-12-02).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';
import { PIM_MATRIX, PIM_MATRIX_HEADERS, pimMatrixRows, PIM_SCENARIOS, LIVE, ASSUMED, REFUSED, UNCONFIRMED } from '../lib/pim-matrix.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

test('the matrix page sits right after the runbook, works signed out and links to it', () => {
  const ids = PAGES.map(p => p.id);
  assert.equal(ids.indexOf('pim-matrix'), ids.indexOf('pim-exchange') + 1);
  assert.equal(PAGES.find(p => p.id === 'pim-matrix').group, 'Access and assignments');
  assert.match(read('public/app.js'), /SIGNED_OUT_VIEWS = new Set\(\[[^\]]*'pim-matrix'/);
  assert.match(read('public/pim-exchange-page.js'), /href: '#pim-exchange'/);
  assert.equal(PANE_PORTALS['pim-matrix'], 'pim-groups');
});

test('every row says how far it was proven, and the live results are recorded as they happened', () => {
  for (const row of pimMatrixRows()) assert.equal(row.length, PIM_MATRIX_HEADERS.length);
  for (const r of PIM_MATRIX) for (const s of [r.link, r.rights]) assert.ok([LIVE, ASSUMED, REFUSED, UNCONFIRMED].includes(s), r.id);
  const by = id => PIM_MATRIX.find(r => r.id === id);
  assert.equal(by('m365').link, REFUSED);
  for (const id of ['builtin-rg', 'custom-rg', 'custom-role', 'scoped-rg', 'full-access', 'send-as']) { assert.equal(by(id).link, LIVE, id); assert.equal(by(id).rights, ASSUMED, id); }
  assert.equal(by('ca').rights, UNCONFIRMED);
  assert.match(by('builtin-rg').portal, /^No/);
});

test('every scenario has portal steps, a PowerShell-only version and a verified line for each', () => {
  assert.equal(PIM_SCENARIOS.length, 4);
  for (const s of PIM_SCENARIOS) {
    assert.ok(s.portal.length >= 3, s.id);
    assert.match(s.ps, /Connect-/);
    assert.ok(s.status && s.psStatus, s.id);
  }
});

// NextHop > What the headers say happened (owner ask, 2026-11-30): Message hops' analysis beside the prediction.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyze } from '../lib/analyzer.js';
import { SAMPLES } from '../lib/samples.js';
import { headersCompare, headerVerdict } from '../lib/headers-compare.js';

const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
const inbox = { direction: 'inbound', where: 'Inbox', outcome: 'Delivered to the Inbox', steps: [] };
const junk = { direction: 'inbound', where: 'Junk Email folder', outcome: 'Delivered to Junk Email', steps: [] };

test('the spam stamps are read as spam, not spam, skipped or not stamped', () => {
  assert.equal(headerVerdict({ scl: 6, sfv: 'SPM' }).key, 'spam');
  assert.equal(headerVerdict({ scl: 1, sfv: 'NSPM' }).key, 'notspam');
  assert.equal(headerVerdict({ scl: -1, sfv: 'SKN' }).key, 'bypass');
  assert.equal(headerVerdict({ scl: null, sfv: '' }).key, 'none');
});

test('a spam verdict in the headers against an Inbox prediction is a difference; the same verdict against Junk is not', () => {
  const a = { summary: { scl: 6, sfv: 'SPM', cat: 'SPM' }, hops: [] };
  const off = headersCompare(inbox, a);
  assert.equal(off.rows[0].match, false);
  assert.equal(off.differences.length, 1);
  assert.match(off.differences[0], /SCL 6/);
  const on = headersCompare(junk, a);
  assert.equal(on.rows[0].match, true);
  assert.equal(on.differences.length, 0);
});

test('a rule named in the headers that NextHop does not predict is a difference; a predicted rule missing from the headers is not', () => {
  const r = { ...inbox, steps: [{ component: 'Mail flow rule', text: '"Tag external" (priority 0) matches' }] };
  const c = headersCompare(r, { summary: {}, hops: [] }, ['Tag external', 'Block payroll']);
  assert.deepEqual(c.rows.filter(x => x.what.startsWith('Mail flow rule')).map(x => x.match), [true, false]);
  assert.equal(c.differences.length, 1);
  assert.match(c.differences[0], /Block payroll/);
  assert.equal(headersCompare(r, { summary: {}, hops: [] }, []).differences.length, 0);
});

test('outbound predictions show the verdict without comparing it', () => {
  const c = headersCompare({ direction: 'outbound', where: 'Left Exchange Online', steps: [] }, { summary: { scl: 6, sfv: 'SPM' }, hops: [] });
  assert.equal(c.rows[0].match, null);
  assert.equal(c.differences.length, 0);
});

test('every sample header set compares without throwing and lists its hops', () => {
  for (const s of Object.values(SAMPLES)) {
    const a = analyze(s.headers);
    const c = headersCompare(inbox, a);
    assert.ok(c.rows.length >= 1, s.id);
    if (a.hops.length) assert.ok(c.rows.some(r => r.what.startsWith('Hops')), s.id);
  }
});

test('NextHop shows the pane after a prediction from real headers, collapsed like every pane; Message hops stays', () => {
  const page = read('public/nexthop-page.js');
  assert.match(page, /panel\(h2\('What the headers say happened'\)/);
  assert.match(page, /nh\.headers = \{ analysis: analyze\(area\.value\), rules: parsed\.rulesInHeaders \|\| \[\] \}/);
  assert.match(page, /resultHost, headersHost, compareHost/);
  assert.match(page, /Download redacted copy/);
  assert.doesNotMatch(read('lib/headers-compare.js'), /fetch\(|resolve|dns\./i, 'no DNS, no network: config-only rule');
});

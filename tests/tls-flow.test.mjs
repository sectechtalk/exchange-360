// Troubleshoot > DANE and MTA-STS (owner ask, 2026-11-30): the step-by-step diagram model and its wiring.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';
import { walk, outcome, policyUsed, scenarioFromDns, liveFacts, PRESETS, ACTORS, DEFAULT_SCENARIO } from '../lib/tls-flow.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

test('the page is under Troubleshoot, in the menu, routed, works signed out and has a portal', () => {
  const page = PAGES.find(p => p.id === 'tls-flow');
  assert.equal(page.section, 'Troubleshoot');
  assert.equal(page.title, 'DANE and MTA-STS');
  assert.match(read('public/index.html'), /href="#tls-flow" data-view="tls-flow"/);
  const app = read('public/app.js');
  assert.match(app, /'tls-flow': \(\) => renderTlsFlow\(/);
  assert.match(app, /SIGNED_OUT_VIEWS = new Set\(\[[^\]]*'tls-flow'/);
  assert.ok(portalsFor(PANE_PORTALS['tls-flow'])?.links?.length);
});

test('every scenario keeps nine steps in the same order, so the diagram keeps its shape', () => {
  for (const pr of PRESETS) {
    const f = walk({ ...DEFAULT_SCENARIO, ...pr.set, domain: 'contoso.com' });
    assert.equal(f.steps.length, 9, pr.id);
    for (const s of f.steps) { assert.ok(ACTORS.some(a => a.id === s.from)); assert.ok(ACTORS.some(a => a.id === s.to)); assert.ok(s.what && s.why); }
    assert.deepEqual(f.steps.map(s => s.n), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  }
});

test('DANE that validates wins over MTA-STS, and the MTA-STS steps say they were skipped', () => {
  const f = walk({ dane: 'secure', sts: 'enforce', tls: 'good' });
  assert.equal(f.policy, 'DANE');
  assert.equal(f.steps[2].state, 'skip');
  assert.equal(f.steps[3].state, 'skip');
  assert.match(f.steps[2].result, /DANE takes precedence/);
  assert.equal(policyUsed({ dane: 'insecure', sts: 'testing' }), 'MTA-STS', 'TLSA without DNSSEC is ignored');
});

test('outcomes: enforce and DANE queue and bounce, testing delivers and reports, neither is opportunistic', () => {
  assert.equal(outcome({ ...DEFAULT_SCENARIO, dane: 'secure', tls: 'badcert' }).tone, 'fail');
  assert.equal(outcome({ ...DEFAULT_SCENARIO, sts: 'enforce', tls: 'nostarttls' }).result, 'Queued, then bounced');
  assert.equal(outcome({ ...DEFAULT_SCENARIO, sts: 'enforce', tls: 'good', mxInPolicy: false }).tone, 'fail', 'MX not in policy fails like a bad certificate');
  assert.equal(outcome({ ...DEFAULT_SCENARIO, sts: 'testing', tls: 'badcert' }).result, 'Delivered anyway, failure reported');
  assert.equal(outcome({ ...DEFAULT_SCENARIO, sts: 'none', tls: 'nostarttls' }).result, 'Delivered in plain text');
  assert.equal(outcome({ ...DEFAULT_SCENARIO, sts: 'broken', tls: 'good' }).tone, 'info', 'an unreadable policy file counts as no policy');
  assert.equal(walk({ tlsRpt: false }).steps[8].state, 'skip');
});

test('a live DNS read sets the scenario: MTA-STS testing, no DANE, TLS-RPT', () => {
  const receiving = {
    domain: 'contoso.com', dnssec: false,
    mx: [{ preference: 0, exchange: 'contoso-com.mail.protection.outlook.com', tlsa: { records: [], secure: false } }],
    mtaSts: { record: 'v=STSv1; id=20261120060000', policy: { version: 'STSv1', mode: 'testing', mx: ['*.mail.protection.outlook.com'], maxAge: 604800, valid: true } },
    tlsRpt: { record: 'v=TLSRPTv1; rua=mailto:tlsrpt@contoso.com' },
  };
  const s = scenarioFromDns(receiving, { ...DEFAULT_SCENARIO, tls: 'badcert' });
  assert.deepEqual([s.domain, s.dane, s.sts, s.mxInPolicy, s.tlsRpt, s.tls], ['contoso.com', 'none', 'testing', true, true, 'badcert']);
  assert.equal(s.mxHost, 'contoso-com.mail.protection.outlook.com');
  assert.equal(liveFacts(receiving).length, 6);
  const dane = scenarioFromDns({ ...receiving, mx: [{ preference: 10, exchange: 'mx.contoso.com', tlsa: { records: ['3 1 1 ab'], secure: true } }] });
  assert.equal(dane.dane, 'secure');
  assert.equal(dane.mxInPolicy, false, 'mx.contoso.com is not *.mail.protection.outlook.com');
  assert.equal(scenarioFromDns({ domain: 'x.com', mtaSts: { record: 'v=STSv1; id=1', policyError: 'timeout' } }).sts, 'broken');
});

test('every button on the page gives feedback: busy() for work, flash() or a redraw for instant ones', () => {
  const page = read('public/tls-flow-page.js');
  const buttons = (page.match(/el\('button'/g) || []).length;
  assert.equal(buttons, 7, 'a new button was added: give it busy() or flash(), then update this count');
  assert.match(page, /busy\(play, 'Playing…'/);
  assert.match(page, /busy\(read, 'Reading DNS…'/);
  for (const b of ['back', 'next', 'all', 'restart']) assert.match(page, new RegExp(`flash\\(${b}, `), b);
  assert.match(page, /flash\(b, 'Set'\)/);
  // Every pane goes through panel(), so it is collapsible and starts collapsed.
  assert.equal((page.match(/root\.append\(panel\(h2\(/g) || []).length, 5);
});

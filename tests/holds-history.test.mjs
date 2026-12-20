// Holds and recovery > History of holds and policies: what is recorded, when nothing may be called deleted, the audit
// entries and gaps, the append-only file, the saved state, and the sign-in rule.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { historyInput, advanceHistory, historyFromAudit, auditWindow, auditGaps, mergeHistory, historyCsv, POLICY_OPERATIONS, AUDIT_MAX_DAYS, AUDIT_OVERLAP_HOURS, KINDS, NOT_RECORDED, demoHistory } from '../lib/holds-history.js';
import { holdAuditRows, summarizeRun } from '../lib/holds-runs.js';
import { shapeHolds, demoHolds } from '../lib/holds.js';

const root = path.resolve(import.meta.dirname, '..');
const read = f => readFileSync(path.join(root, f), 'utf8');
const T1 = '2026-11-28T06:00:00Z';
const T2 = '2026-11-29T06:00:00Z';
const T3 = '2026-11-30T06:00:00Z';

const POLICY = { Name: 'Keep mail 7 years', Guid: 'id-b1', Enabled: true, Mode: 'Enforce', ExchangeLocation: ['All'], RestrictiveRetention: false };
const commands = (base, over) => ({ commands: Object.entries({ ...base, ...over }).map(([name, v]) => (v && v.fail ? { name, ok: false, error: v.fail } : { name, ok: true, value: v })) });
const IPPS = {
  policies: [POLICY],
  rules: [{ Policy: 'Keep mail 7 years', RetentionComplianceAction: 'Keep', RetentionDuration: 2555 }],
  appPolicies: [], appRules: [],
  labels: [{ Name: 'HR record', Guid: 'id-b2', RetentionAction: 'Keep', RetentionDuration: 2555, IsRecordLabel: true }],
  scopes: [{ Name: 'Sales users', LocationType: 'User', RawQuery: 'Department -eq "Sales"' }],
  cases: [{ Name: 'Case A', Identity: 'case-a', CaseType: 'eDiscovery' }], premiumCases: [],
  caseHolds: [{ Name: 'Case hold', Guid: 'id-b3', CaseId: 'case-a', Enabled: true, ExchangeLocation: ['megan@contoso.com'] }],
  caseHoldRules: [{ Policy: 'Case hold', ContentMatchQuery: '' }],
};
const EXO = {
  mrmPolicies: [{ Name: 'Default MRM Policy', Guid: 'id-b4', IsDefault: true, RetentionPolicyTagLinks: ['Deleted Items'] }],
  mrmTags: [{ Name: 'Deleted Items', Guid: 'id-b5', Type: 'DeletedItems', RetentionEnabled: true, AgeLimitForRetention: '30.00:00:00', RetentionAction: 'DeleteAndAllowRecovery' }],
  org: [{ InPlaceHolds: ['mbxaaaaaaaa00004000800000000000b1:2'] }],
  mailboxes: [], inactive: [], softDeleted: [], groupMailboxes: [],
};
const ROWS = [
  { exchangeGuid: 'id-c1', email: 'lee@contoso.com', displayName: 'Lee Gu', litigation: true, litigationDays: null, litigationOwner: 'legal@contoso.com' },
  { exchangeGuid: 'id-c2', email: 'alex@contoso.com', displayName: 'Alex Wilber', litigation: false },
];
const input = ({ ipps = {}, exo = {}, rows = ROWS } = {}) => historyInput({ ipps: commands(IPPS, ipps), exo: commands(EXO, exo), rows });
const step = (state, inp, at, audit = []) => advanceHistory(state, inp, { at, audit });
const find = (entries, change, name) => entries.find(e => e.change === change && e.name === name);

test('the first run records every kind that was read in full as First recorded', () => {
  const { entries, state } = step(null, input(), T1);
  assert.deepEqual([...new Set(entries.map(e => e.kind))].sort(), ['Adaptive scope', 'Litigation hold', 'MRM retention policy', 'MRM retention tag', 'Organization-wide hold', 'Retention label', 'Retention policy', 'eDiscovery hold']);
  assert.ok(entries.every(e => e.change === 'First recorded'));
  assert.equal(entries.filter(e => e.kind === 'Litigation hold').length, 1, 'only the mailbox on litigation hold');
  assert.equal(Object.keys(state.kinds).length, Object.keys(KINDS).length);
});

test('created, changed, turned off and deleted, with each setting before and after', () => {
  const { state } = step(null, input(), T1);
  const { entries } = step(state, input({
    ipps: {
      policies: [{ ...POLICY, ExchangeLocationException: ['sales@contoso.com'] }, { ...POLICY, Name: 'Teams 1 year', Guid: 'id-b6' }],
      rules: [{ Policy: 'Keep mail 7 years', RetentionComplianceAction: 'Keep', RetentionDuration: 3650 }],
      caseHolds: [{ ...IPPS.caseHolds[0], Enabled: false }],
      labels: [],
    },
    rows: [{ ...ROWS[0], litigation: false }, { ...ROWS[1], litigation: true, litigationDays: 365 }],
  }), T2);
  const changed = find(entries, 'Changed', 'Keep mail 7 years');
  assert.deepEqual(changed.details.map(d => d.setting).sort(), ['Exchange mailboxes excluded', 'Rules']);
  assert.match(changed.details.find(d => d.setting === 'Rules').before, /2555/);
  assert.ok(find(entries, 'Created', 'Teams 1 year'));
  assert.ok(find(entries, 'Turned off', 'Case hold'));
  assert.ok(find(entries, 'Deleted', 'HR record'));
  assert.ok(find(entries, 'Turned off', 'Lee Gu'));
  assert.ok(find(entries, 'Turned on', 'Alex Wilber'));
  assert.equal(changed.source, `Seen between ${T1} and ${T2} (saved runs)`);
});

test('item 1: a deletion made while the read failed is recorded by the next good run, once, and never as a false deletion', () => {
  let { state } = step(null, input(), T1);
  // Run 2: the policy read fails. Nothing about retention policies is recorded, and their last verified copy is kept.
  const failed = step(state, input({ ipps: { policies: { fail: 'Denied.' } } }), T2);
  assert.ok(!failed.entries.some(e => e.kind === 'Retention policy'));
  assert.equal(failed.state.kinds['Retention policy'].at, T1);
  state = failed.state;
  // Run 3: read again, and the policy is gone: Deleted, compared with the copy from run 1.
  const good1 = step(state, input({ ipps: { policies: [], rules: [] } }), T3);
  const del = find(good1.entries, 'Deleted', 'Keep mail 7 years');
  assert.ok(del);
  assert.equal(del.source, `Seen between ${T1} and ${T3} (saved runs)`);
  // Run 4: a second good run records nothing more.
  const good2 = step(good1.state, input({ ipps: { policies: [], rules: [] } }), '2026-12-01T06:00:00Z');
  assert.ok(!good2.entries.some(e => e.kind === 'Retention policy'));
});

test('item 2: First recorded is per kind: a kind first read later is First recorded then, the others are compared', () => {
  const r1 = step(null, input({ exo: { mrmPolicies: { fail: 'Denied.' } } }), T1);
  assert.ok(!r1.entries.some(e => e.kind === 'MRM retention policy'));
  const r2 = step(r1.state, input(), T2);
  assert.deepEqual(r2.entries.map(e => `${e.change}|${e.kind}`), ['First recorded|MRM retention policy']);
});

test('item 6: a failed rules read never shows Keep as changed; when rules are read again only real changes show', () => {
  const r1 = step(null, input(), T1);
  const r2 = step(r1.state, input({ ipps: { rules: { fail: 'Denied.' } } }), T2);
  assert.deepEqual(r2.entries, []);
  assert.match(JSON.stringify(r2.state.kinds['Retention policy'].objects), /2555/, 'the last verified rules are kept');
  assert.deepEqual(step(r2.state, input(), T3).entries, []);
  assert.ok(find(step(r2.state, input({ ipps: { rules: [{ Policy: 'Keep mail 7 years', RetentionComplianceAction: 'Keep', RetentionDuration: 30 }] } }), T3).entries, 'Changed', 'Keep mail 7 years'));
});

test('item 6: an organization-wide hold is compared by value, so it never looks renamed', () => {
  const r1 = step(null, input(), T1);
  assert.deepEqual(step(r1.state, input({ ipps: { policies: { fail: 'Denied.' } } }), T2).entries, []);
  const r3 = step(r1.state, input({ exo: { org: [{ InPlaceHolds: [] }] } }), T2);
  assert.deepEqual(r3.entries.map(e => e.change), ['Deleted']);
});

test('locations read without -DistributionDetail and an unread hold query are not compared', () => {
  const r1 = step(null, input(), T1);
  const r2 = step(r1.state, input({ ipps: { policies: [{ ...POLICY, ExchangeLocation: [], DetailError: 'Refused.' }], caseHoldRules: { fail: 'Denied.' } } }), T2);
  assert.deepEqual(r2.entries, []);
});

test('item 9: Invoke-HoldRemovalAction counts only when it removes a hold, in either Parameters shape', () => {
  const rows = holdAuditRows([
    { Id: '1', RunDate: T1, Caller: 'a@contoso.com', CmdletName: 'Invoke-HoldRemovalAction', Parameters: ['Action=GetHolds'] },
    { Id: '2', RunDate: T1, Caller: 'a@contoso.com', CmdletName: 'Invoke-HoldRemovalAction', ParametersText: '-Action GetHoldRemovals -Identity lee@contoso.com' },
    { Id: '3', RunDate: T1, Caller: 'a@contoso.com', CmdletName: 'Invoke-HoldRemovalAction', Parameters: ['Action=RemoveHold', 'Identity=lee@contoso.com'] },
    { Id: '4', RunDate: T1, Caller: 'a@contoso.com', CmdletName: 'Invoke-HoldRemovalAction', ParametersText: '-Action RemoveHold -Identity lee@contoso.com' },
  ]);
  const h = historyFromAudit(rows);
  assert.equal(h.length, 2);
  assert.ok(h.every(e => e.change === 'Removed a hold'));
});

test('item 10: a litigation-hold mailbox that disappears is "Mailbox gone", not "Turned off"', () => {
  const r1 = step(null, input(), T1);
  const r2 = step(r1.state, input({ rows: [ROWS[1]] }), T2);
  const e = find(r2.entries, 'Mailbox gone', 'Lee Gu');
  assert.ok(e);
  assert.match(e.details[0].after, /Whether its hold was turned off first is not known/);
  assert.ok(!r2.entries.some(x => x.change === 'Turned off'));
});

test('item 11: Who names a person only for the same kind and the exact name or GUID', () => {
  const r1 = step(null, input(), T1);
  const audit = holdAuditRows([
    { Id: 'a1', RunDate: T2, Caller: 'right@contoso.com', CmdletName: 'Set-RetentionCompliancePolicy', ObjectModified: 'Keep mail 7 years' },
    { Id: 'a2', RunDate: T2, Caller: 'wrong@contoso.com', CmdletName: 'Set-RetentionCompliancePolicy', ObjectModified: 'Keep mail 7 years (old)' },
    { Id: 'a3', RunDate: T2, Caller: 'wrong@contoso.com', CmdletName: 'Set-ComplianceTag', ObjectModified: 'Keep mail 7 years' },
  ]);
  const r2 = step(r1.state, input({ ipps: { policies: [{ ...POLICY, Enabled: false }] } }), T2, audit);
  const e = find(r2.entries, 'Turned off', 'Keep mail 7 years');
  assert.match(e.who, /right@contoso\.com/);
  assert.doesNotMatch(e.who, /wrong/);
  const none = step(r1.state, input({ ipps: { labels: [] } }), T2, audit);
  assert.equal(find(none.entries, 'Deleted', 'HR record').who, '');
});

test('items 12 and 13: Purview parameters are text; two edits in the same second stay two entries', () => {
  const rows = holdAuditRows([
    { Id: 'x1', RunDate: T1, Caller: 'a', CmdletName: 'Set-RetentionCompliancePolicy', ObjectModified: 'P', ParametersText: '-Identity "P" -Enabled $false' },
    { Id: 'x2', RunDate: T1, Caller: 'a', CmdletName: 'Set-RetentionCompliancePolicy', ObjectModified: 'P', ParametersText: '-Identity "P" -Enabled $false' },
  ]);
  const h = historyFromAudit(rows);
  assert.equal(h.length, 2);
  assert.notEqual(h[0].id, h[1].id);
  assert.equal(mergeHistory([], h).added.length, 2);
  assert.deepEqual(h[0].details, [{ setting: 'Parameters', before: '', after: '-Identity "P" -Enabled $false' }]);
  // Without an Id, the same record read twice is still one entry.
  const noId = historyFromAudit(holdAuditRows([{ RunDate: T1, Caller: 'a', CmdletName: 'New-ComplianceTag', ObjectModified: 'L' }]));
  assert.equal(mergeHistory(mergeHistory([], noId).all, noId).added.length, 0);
});

test('item 5: the audit search starts where the last one that worked ended, and failures or cut-offs are gaps', () => {
  const now = Date.parse(T3);
  assert.equal(auditWindow({ audit: { lastEnd: T2 } }, now).start, new Date(Date.parse(T2) - AUDIT_OVERLAP_HOURS * 3600000).toISOString(), 'starts a day early, for late audit records');
  assert.equal(AUDIT_OVERLAP_HOURS, 24);
  // A record found again in the overlap is not added twice.
  const again = historyFromAudit(holdAuditRows([{ Id: 'late-1', RunDate: T2, Caller: 'a', CmdletName: 'Set-ComplianceTag', ObjectModified: 'L' }]));
  assert.equal(mergeHistory(mergeHistory([], again).all, again).added.length, 0);
  assert.equal(auditWindow({}, now).start, '');
  assert.equal(auditWindow({ audit: { lastEnd: '2026-01-01T00:00:00Z' } }, now).start, '', `older than ${AUDIT_MAX_DAYS} days: searched from ${AUDIT_MAX_DAYS} days back`);
  const failed = auditGaps({ audit: { lastEnd: T2 } }, { ok: false, error: 'Timed out.', at: T3 });
  assert.equal(failed.length, 1);
  assert.match(failed[0].details[0].after, /Timed out/);
  assert.equal(auditGaps({ audit: { lastEnd: '2026-01-01T00:00:00Z' } }, { ok: true, meta: { clipped: true, start: '2026-09-01T00:00:00Z' }, at: T3 }).length, 1);
  assert.match(auditGaps({}, { ok: true, meta: { truncated: true, start: T2, end: T3 }, at: T3 })[0].details[0].after, /50,000/);
  assert.deepEqual(auditGaps({}, { ok: true, meta: { clipped: true, start: T2, end: T3 }, at: T3 }), [], 'the first search has nothing before it to miss');
});

test('item 15: the CSV defuses formulas after spaces, tabs and carriage returns, and keeps one row per entry', () => {
  const e = (name, who = 'a') => ({ at: T1, change: 'Created', kind: 'Retention policy', name, details: [{ setting: 'Keep', before: '', after: '7 years' }], who, source: 'Audit log' });
  const lines = historyCsv([e('=HYPERLINK("x")'), e('  +1'), e('\t-2'), e('\r@3'), e('a\rb', 'c\nd')]).split('\r\n');
  assert.equal(lines.length, 6);
  assert.match(lines[1], /"'=HYPERLINK\(""x""\)"/);
  for (const i of [2, 3, 4]) assert.match(lines[i], /,"'/, lines[i]);
  assert.match(lines[5], /,a b,/);
});

test('the policy audit search lists only policy and hold commands and starts from the saved state', () => {
  assert.ok(POLICY_OPERATIONS.every(op => /^(New|Set|Remove|Invoke)-/.test(op)));
  assert.ok(!POLICY_OPERATIONS.includes('Set-Mailbox'));
  const ps = read('server/Invoke-Ex360Command.ps1');
  assert.match(ps, /Invoke-Read 'policyHistory' \{/);
  assert.match(ps, /SessionCommand = 'ReturnLargeSet'/);
  assert.match(ps, /\$request\.audit\.policyStart/);
  assert.match(read('server/holds-runs.mjs'), /policyStart: auditWindow\(historyState\.state\)\.start/);
  assert.match(read('server/index.mjs'), /mode: 'retentionmapipps'/);
});

test('a saved run keeps the policy audit rows, with their id and text parameters', () => {
  const d = structuredClone(demoHolds(Date.parse(T3)));
  d.exo.commands.push({ name: 'policyHistory', ok: true, value: [{ Id: 'r1', RunDate: T2, Caller: 'a', CmdletName: 'New-ComplianceTag', ObjectModified: 'L', ParametersText: '-Name L' }] });
  const summary = summarizeRun(shapeHolds({ ...d, now: Date.parse(T3) }), { at: T3 });
  assert.equal(summary.policyAudit[0].id, 'r1');
  assert.equal(summary.policyAudit[0].parametersText, '-Name L');
});

async function serverIn(dir) {
  process.env.EX360_SNAPSHOTS_DIR = dir;
  return import(`../server/holds-runs.mjs?dir=${encodeURIComponent(dir)}`);
}

test('items 3 and 4: the file is only added to, a cut-off last line is closed first, and a secret-shaped entry is withheld, not blocking', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-history-'));
  const { appendHistory, readHistory, runsDir } = await serverIn(dir);
  const entries = demoHistory();
  assert.equal(appendHistory(entries).added, 4);
  assert.equal(appendHistory(entries).added, 0);
  const file = path.join(runsDir(), 'history.jsonl');
  writeFileSync(file, `${readFileSync(file, 'utf8')}{"cut off`);
  const secret = { ...entries[0], id: 'secret-one', at: '2026-12-02T00:00:00Z', details: [{ setting: 'Parameters', before: '', after: `-Token ${['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJTdXAzclMzY3JldCJ9', 'c2lnbmF0dXJlc2lnbmF0dXJl'].join('.')}` }] }; // a token-shaped value, built here so the file itself holds none
  const res = appendHistory([{ ...entries[0], id: 'new-one', at: '2026-12-01T00:00:00Z' }, secret]);
  assert.equal(res.ok, true);
  assert.equal(res.added, 2);
  const lines = readFileSync(file, 'utf8').split('\n');
  assert.equal(lines[4], '{"cut off', 'the cut-off line is left alone, on its own line');
  assert.match(lines[5], /"new-one"/);
  const got = readHistory();
  assert.equal(got.bad, 1);
  const kept = got.entries.find(e => e.id === 'secret-one');
  assert.equal(res.withheld, 1);
  assert.match(kept.details[0].after, /Withheld/);
  assert.doesNotMatch(readFileSync(file, 'utf8'), /eyJhbGciOiJIUzI1NiJ9\./);
});

test('item 3: the state moves on only after the history is saved; the audit window moves on only when the search worked', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-history-state-'));
  const { recordHistory, readHistoryState, runsDir } = await serverIn(dir);
  const result = ok => ({ history: { ipps: commands(IPPS, {}), exo: commands(EXO, {}) }, report: { rows: ROWS, reads: [{ id: 'policyHistory', ok, error: ok ? '' : 'Timed out.' }], policyAuditMeta: ok ? { start: T1, end: T2 } : null } });
  const summary = { policyAudit: [], audit: [] };
  const first = recordHistory({ prior: readHistoryState().state, result: result(true), summary, at: T2 });
  assert.equal(first.ok, true);
  assert.ok(first.added > 0);
  assert.equal(readHistoryState().state.audit.lastEnd, T2);
  const second = recordHistory({ prior: readHistoryState().state, result: result(false), summary, at: T3 });
  assert.equal(second.ok, true);
  assert.equal(readHistoryState().state.audit.lastEnd, T2, 'a failed search does not move the window');
  assert.match(readFileSync(path.join(runsDir(), 'history.jsonl'), 'utf8'), /Audit gap/);
  // The history file cannot be written (a folder in its place): nothing saved, and the state stays where it was.
  const dir2 = mkdtempSync(path.join(tmpdir(), 'ex360-history-fail-'));
  const s2 = await serverIn(dir2);
  mkdirSync(path.join(s2.runsDir(), 'history.jsonl'), { recursive: true });
  const failed = s2.recordHistory({ prior: s2.readHistoryState().state, result: result(true), summary, at: T2 });
  assert.equal(failed.ok, false);
  assert.match(failed.message, /NOT saved|could not be read/);
  assert.equal(existsSync(path.join(s2.runsDir(), 'history-state.json')), false);
});

test('the running server: history is empty when signed out, the CSV needs sign-in, demo only when asked', async () => {
  const { spawn } = await import('node:child_process');
  const port = 21000 + Math.floor(Math.random() * 1000);
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-history-srv-'));
  const child = spawn(process.execPath, ['server/index.mjs'], { cwd: root, env: { ...process.env, PORT: String(port), EX360_DEMO: '', EX360_SNAPSHOTS_DIR: dir }, stdio: 'ignore' });
  try {
    let res;
    for (let i = 0; i < 50; i += 1) { try { res = await fetch(`http://127.0.0.1:${port}/api/holds/history`); break; } catch { await new Promise(r => setTimeout(r, 100)); } }
    const out = await res.json();
    assert.equal(out.signedOut, true);
    assert.deepEqual(out.entries, []);
    assert.equal((await fetch(`http://127.0.0.1:${port}/api/holds/history.csv`)).status, 401);
    const demo = await (await fetch(`http://127.0.0.1:${port}/api/holds/history?demo=1`)).json();
    assert.equal(demo.source, 'demo');
    assert.equal((await fetch(`http://127.0.0.1:${port}/api/holds/history`, { method: 'POST' })).ok, false);
  } finally { child.kill(); }
});

test('item 16: the History pane is on the page, its download button gives feedback on itself, and the gaps are listed', () => {
  assert.match(read('public/holds-page.js'), /historyPane\(ctx\)/);
  const page = read('public/holds-runs-page.js');
  assert.match(page, /busy\(b, 'Preparing the file…'/);
  assert.match(page, /flash\(b, res\.status === 401 \? 'Sign in first' : 'Download failed'\)/);
  assert.doesNotMatch(page, /flash\('[^']*'\)/, 'flash always names the button');
  assert.match(page, /NOT_RECORDED\.map/);
  assert.ok(NOT_RECORDED.length >= 3);
});

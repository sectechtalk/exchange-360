import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { shapeHolds, demoHolds } from '../lib/holds.js';
import { summarizeRun, diffRuns, runFileName, parseRunName, rereadInput, holdAuditRows, dueRun, cleanSchedule, demoRuns, AUDIT_OPERATIONS } from '../lib/holds-runs.js';

test('run file names round-trip and reject anything else', () => {
  const n = runFileName('full', '2026-11-30T17:08:55.123Z');
  assert.equal(n, 'holds-20261130-170855Z-full.json');
  assert.deepEqual(parseRunName(n), { name: n, at: '2026-11-30T17:08:55Z', kind: 'full' });
  assert.equal(parseRunName('../holds-20261130-170855Z-full.json'), null);
  assert.equal(parseRunName('schedule.json'), null);
});

test('summary keeps one entry per mailbox and the first run is a baseline with standing problems only', () => {
  const report = shapeHolds(demoHolds());
  const s = summarizeRun(report, { kind: 'full', at: '2026-11-30T00:00:00Z' });
  assert.equal(s.counts.mailboxes, report.rows.length);
  const changes = diffRuns(null, s);
  assert.ok(changes.every(c => /quota|about to be purged/i.test(c.change)));
});

test('daily diff finds removed holds, litigation hold off, new deletions, quota and who changed it', () => {
  const { prev, curr } = demoRuns(Date.parse('2026-11-30T12:00:00Z'));
  const changes = diffRuns(prev, curr);
  const by = t => changes.find(c => c.change === t);
  assert.ok(by('Litigation hold turned off'));
  assert.match(by('Litigation hold turned off').who, /admin@contoso.com ran Set-Mailbox/);
  assert.ok(by('Mailbox soft-deleted'));
  assert.equal(by('Mailbox soft-deleted').daysLeft, 30);
  assert.ok(by('Soft-deleted mailbox gone'));
  assert.ok(by('Near Recoverable Items quota'));
  assert.ok(by('Recoverable Items grew'));
  assert.ok(by('User deleted'));
  assert.equal(changes[0].severity, 'high');
  const removed = structuredClone(curr);
  removed.mailboxes.b.holds = [];
  assert.ok(diffRuns(prev, removed).some(c => c.change === 'Hold removed' && c.detail === 'Keep mail 7 years'));
});

test('reread input carries bytes, hold values and litigation hold', () => {
  const { prev } = demoRuns();
  const r = rereadInput(prev);
  assert.equal(r.a.l, true);
  assert.deepEqual(r.b.h, ['mbx9f3c1b2a00004000800000000000c001:2']);
});

test('audit rows keep Set-Mailbox only for hold parameters', () => {
  const rows = holdAuditRows([
    { RunDate: '2026-11-30T01:00:00Z', Caller: 'a@x', CmdletName: 'Set-Mailbox', ObjectModified: 'Ann', Parameters: ['LitigationHoldEnabled=False'] },
    { RunDate: '2026-11-30T02:00:00Z', Caller: 'a@x', CmdletName: 'Set-Mailbox', ObjectModified: 'Bob', Parameters: ['DisplayName=Bob'] },
    { RunDate: '2026-11-30T03:00:00Z', Caller: 'b@x', CmdletName: 'Remove-CaseHoldPolicy', ObjectModified: 'Case A hold', Parameters: ['Identity=Case A hold'] },
  ]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].operation, 'Remove-CaseHoldPolicy');
});

test('schedule: due once a day after the time, full on the chosen day or when the last full is old', () => {
  const s = cleanSchedule({ enabled: true, time: '06:00', fullDay: 'Sun', timeZone: 'America/Los_Angeles' });
  const mon7 = Date.parse('2026-11-30T15:00:00Z'); // Monday 7:00 AM Pacific
  assert.deepEqual(dueRun(s, { now: mon7, lastFullAt: '2026-11-29T15:00:00Z' }), { kind: 'daily', date: '2026-11-30' });
  assert.equal(dueRun(s, { now: mon7, lastScheduledDate: '2026-11-30' }), null);
  assert.equal(dueRun(s, { now: Date.parse('2026-11-30T13:00:00Z') }), null); // 5:00 AM Pacific
  assert.equal(dueRun(s, { now: mon7, lastFullAt: '2026-11-20T00:00:00Z' }).kind, 'full');
  assert.equal(dueRun(s, { now: Date.parse('2026-11-29T15:00:00Z'), lastFullAt: '2026-11-28T00:00:00Z' }).kind, 'full'); // Sunday
  assert.equal(dueRun({ ...s, enabled: false }, { now: mon7 }), null);
  assert.equal(cleanSchedule({ time: '25:00', timeZone: 'Not/AZone' }).time, '06:00');
});

test('the PowerShell script keeps the operation names out and only searches', () => {
  const ps = readFileSync(new URL('../server/Invoke-Ex360Command.ps1', import.meta.url), 'utf8');
  assert.match(ps, /folderMode/);
  assert.match(ps, /Invoke-Read 'holdChanges'/);
  assert.match(ps, /Search-UnifiedAuditLog @p/);
  assert.ok(AUDIT_OPERATIONS.includes('Set-Mailbox'));
  assert.ok(!/'Remove-CaseHoldPolicy'/.test(ps));
});

test('saved runs are stored on disk, listed newest first, and compared with the last one', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-runs-'));
  process.env.EX360_SNAPSHOTS_DIR = dir;
  const mod = await import('../server/holds-runs.mjs');
  const report = shapeHolds(demoHolds());
  let calls = [];
  const runner = async opts => { calls.push(opts); return { ok: true, report, seconds: 3, account: 'admin@contoso.com' }; };
  let t = Date.parse('2026-11-29T10:00:00Z');
  const now = () => new Date(t).toISOString();
  const first = mod.startHoldsRun({ kind: 'full', limit: 10000, runner, now });
  await first.done;
  assert.equal(mod.holdsJob().state, 'done', mod.holdsJob().message);
  assert.equal(calls[0].prev, null);
  assert.ok(calls[0].audit.operations.length > 5);
  t += 86400000;
  const second = mod.startHoldsRun({ kind: 'daily', limit: 10000, runner, now });
  await second.done;
  assert.ok(calls[1].prev && Object.keys(calls[1].prev).length > 0);
  const list = mod.listRuns().value;
  assert.equal(list.length, 2);
  assert.equal(list[0].kind, 'daily');
  const got = mod.readRun(list[0].name);
  assert.equal(got.run.comparedWith, list[1].name);
  assert.ok(readdirSync(path.join(dir, 'holds-runs')).every(n => !n.endsWith('.tmp')));
  assert.equal(mod.readRun('../etc/passwd').ok, false);
  const saved = mod.saveSchedule({ enabled: true, time: '07:30', fullDay: 'Sat', timeZone: 'America/Los_Angeles' });
  assert.equal(saved.schedule.time, '07:30');
  assert.equal(mod.loadSchedule().schedule.fullDay, 'Sat');
});

test('the page has the saved runs pane and every button gives busy feedback', () => {
  const page = readFileSync(new URL('../public/holds-runs-page.js', import.meta.url), 'utf8');
  assert.match(page, /Run and save: daily/);
  assert.match(page, /Run and save: weekly full/);
  assert.match(page, /Save schedule/);
  const buttons = page.match(/el\('button'/g).length;
  const busyCalls = page.match(/busy\(/g).length;
  assert.ok(busyCalls >= buttons);
  assert.match(readFileSync(new URL('../public/holds-page.js', import.meta.url), 'utf8'), /savedRunsPane\(ctx\)/);
});

test('a failed read is not reported as deletions, and its last values are kept for the next run', () => {
  const report = shapeHolds(demoHolds());
  const prev = summarizeRun(report, { kind: 'full', at: '2026-11-29T00:00:00Z' });
  const broken = structuredClone(report);
  broken.rows = broken.rows.filter(r => r.state !== 'inactive' && r.state !== 'active');
  broken.policies = [];
  broken.caseHolds = [];
  broken.reads = broken.reads.map(r => (['mailboxes', 'inactive', 'retentionPolicies', 'caseHolds'].includes(r.id) ? { ...r, ok: false, error: 'Not read.' } : r));
  const curr = summarizeRun(broken, { kind: 'daily', at: '2026-11-30T00:00:00Z', previous: prev });
  assert.deepEqual(curr.carried.sort(), ['caseHolds', 'inactive', 'mailboxes', 'retentionPolicies']);
  assert.equal(curr.counts.mailboxes, prev.counts.mailboxes);
  assert.equal(curr.policies.length, prev.policies.length);
  const changes = diffRuns(prev, curr);
  assert.ok(!changes.some(c => /(policy deleted|hold deleted|^User deleted|^Group deleted|gone|became inactive|soft-deleted$)/.test(c.change)), JSON.stringify(changes.map(c => c.change)));
  assert.equal(changes.filter(c => c.change === 'Not compared: read failed').length, 4);
  // The next good run compares with the carried values, not a hole.
  const next = summarizeRun(report, { kind: 'daily', at: '2026-12-01T00:00:00Z', previous: curr });
  assert.ok(!diffRuns(curr, next).some(c => /(policy deleted|hold deleted|^User deleted|^Group deleted|gone|became inactive|soft-deleted$|created)/.test(c.change)));
});

test('saved runs need a sign-in', () => {
  const server = readFileSync(new URL('../server/index.mjs', import.meta.url), 'utf8');
  assert.match(server, /pathname === '\/api\/holds\/runs\/file'\) \{\n\s+if \(!session\?\.graph\?\.access_token\) return json\(res, 401/);
  assert.match(server, /if \(!session\?\.graph\?\.access_token\) return signedOutRuns\(\);/);
});

test('a removal seen while another mailbox read failed is reported by the next good run, not lost', () => {
  const report = shapeHolds(demoHolds());
  const prev = summarizeRun(report, { kind: 'full', at: '2026-11-29T00:00:00Z' });
  const gone = report.rows.find(r => r.state === 'inactive');
  const without = structuredClone(report);
  without.rows = without.rows.filter(r => r.exchangeGuid !== gone.exchangeGuid);
  const broken = structuredClone(without);
  broken.rows = broken.rows.filter(r => r.state !== 'group');
  broken.reads = broken.reads.map(r => (r.id === 'groupMailboxes' ? { ...r, ok: false, error: 'Not read.' } : r));
  const curr = summarizeRun(broken, { kind: 'daily', at: '2026-11-30T00:00:00Z', previous: prev });
  assert.ok(!diffRuns(prev, curr).some(c => /gone/.test(c.change)));
  const next = summarizeRun(without, { kind: 'daily', at: '2026-12-01T00:00:00Z', previous: curr });
  const changes = diffRuns(curr, next);
  assert.ok(changes.some(c => c.change === 'Inactive mailbox gone' && c.object === gone.displayName), JSON.stringify(changes.map(c => c.change)));
  assert.ok(!changes.some(c => c.change === 'Mailbox gone'));
});

test('a new mailbox is reported even when a different kind of mailbox read failed', () => {
  const report = shapeHolds(demoHolds());
  const soft = report.rows.find(r => r.state === 'softDeleted');
  const before = structuredClone(report);
  before.rows = before.rows.filter(r => r !== soft && r.exchangeGuid !== soft.exchangeGuid);
  const prev = summarizeRun(before, { kind: 'full', at: '2026-11-29T00:00:00Z' });
  const broken = structuredClone(report);
  broken.rows = broken.rows.filter(r => r.state !== 'group');
  broken.reads = broken.reads.map(r => (r.id === 'groupMailboxes' ? { ...r, ok: false, error: 'Not read.' } : r));
  const curr = summarizeRun(broken, { kind: 'daily', at: '2026-11-30T00:00:00Z', previous: prev });
  assert.ok(diffRuns(prev, curr).some(c => c.change === 'Mailbox soft-deleted'));
});

test('the running server answers signed out with no runs, and demo only when asked', async () => {
  const { spawn } = await import('node:child_process');
  const port = 19000 + Math.floor(Math.random() * 1000);
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-runs-srv-'));
  const child = spawn(process.execPath, ['server/index.mjs'], { cwd: new URL('..', import.meta.url), env: { ...process.env, PORT: String(port), EX360_DEMO: '', EX360_SNAPSHOTS_DIR: dir }, stdio: 'ignore' });
  try {
    let res;
    for (let i = 0; i < 50; i += 1) { try { res = await fetch(`http://127.0.0.1:${port}/api/holds/runs`); break; } catch { await new Promise(r => setTimeout(r, 100)); } }
    const out = await res.json();
    assert.equal(out.signedOut, true);
    assert.equal(out.source, undefined);
    assert.deepEqual(out.runs, []);
    assert.equal(out.latest, null);
    assert.equal(out.schedule.enabled, false);
    const file = await fetch(`http://127.0.0.1:${port}/api/holds/runs/file?name=holds-20261130-170855Z-full.json`);
    assert.equal(file.status, 401);
    const demo = await (await fetch(`http://127.0.0.1:${port}/api/holds/runs?demo=1`)).json();
    assert.equal(demo.source, 'demo');
  } finally { child.kill(); }
});

test('a failed Premium or standard case read keeps the last run\'s holds: no false "eDiscovery hold deleted", then no false "created"', async () => {
  const { summarizeRun, diffRuns } = await import('../lib/holds-runs.js');
  const { shapeHolds, demoHolds } = await import('../lib/holds.js');
  const NOW = Date.parse('2026-11-30T12:00:00Z');
  const good = shapeHolds({ ...demoHolds(NOW), now: NOW });
  const prev = summarizeRun(good, { at: '2026-11-29T06:00:00Z' });
  for (const failedRead of ['premiumCases', 'cases']) {
    const broken = structuredClone(good);
    broken.caseHolds = [];
    broken.reads = broken.reads.map(r => (r.id === failedRead ? { ...r, ok: false, error: 'Not licensed.' } : r));
    const curr = summarizeRun(broken, { at: '2026-11-30T06:00:00Z', previous: prev });
    assert.equal(curr.caseHolds.length, prev.caseHolds.length, failedRead);
    const changes = diffRuns(prev, curr);
    assert.ok(!changes.some(c => /eDiscovery hold (deleted|created)/.test(c.change)), failedRead);
    assert.ok(changes.some(c => c.change === 'Not compared: read failed'), failedRead);
    const next = summarizeRun(good, { at: '2026-12-01T06:00:00Z', previous: curr });
    assert.ok(!diffRuns(curr, next).some(c => /eDiscovery hold (deleted|created)/.test(c.change)), `${failedRead}: recovery`);
  }
});

// ---- eDiscovery holds when Premium cases cannot be read (review of PR #99)
const caseRun = async (holds, failed = [], at, previous) => {
  const { summarizeRun } = await import('../lib/holds-runs.js');
  const { shapeHolds, demoHolds } = await import('../lib/holds.js');
  const NOW = Date.parse('2026-11-30T12:00:00Z');
  const report = structuredClone(shapeHolds({ ...demoHolds(NOW), now: NOW }));
  report.caseHolds = holds.map(([name, caseType]) => ({ name, guid: `guid-${name}`, case: `${caseType} case`, enabled: true, caseType }));
  report.reads = report.reads.map(r => (failed.includes(r.id) ? { ...r, ok: false, error: 'Not licensed for eDiscovery Premium.' } : r));
  return summarizeRun(report, { at, previous });
};
const holdChanges = (prev, curr) => diffRuns(prev, curr).filter(c => /^eDiscovery hold (deleted|created|turned off)/.test(c.change)).map(c => `${c.severity} ${c.change}: ${c.object}`);

test('Premium never readable: a deleted standard hold is reported HIGH once and leaves the saved list', async () => {
  const P = ['premiumCases'];
  const r1 = await caseRun([['S1', 'standard'], ['S2', 'standard']], P, '2026-11-26T06:00:00Z');
  const r2 = await caseRun([['S1', 'standard'], ['S2', 'standard']], P, '2026-11-27T06:00:00Z', r1);
  assert.deepEqual(holdChanges(r1, r2), []);
  const r3 = await caseRun([['S1', 'standard']], P, '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), ['high eDiscovery hold deleted: S2']);
  assert.deepEqual(r3.caseHolds.map(h => h.name), ['S1']);
  const r4 = await caseRun([['S1', 'standard']], P, '2026-11-29T06:00:00Z', r3);
  assert.deepEqual(holdChanges(r3, r4), []);
  const r5 = await caseRun([['S1', 'standard'], ['S3', 'standard']], P, '2026-11-30T06:00:00Z', r4);
  assert.deepEqual(holdChanges(r4, r5), ['info eDiscovery hold created: S3']);
});

test('good baseline, then Premium fails every run: standard changes reported, Premium holds kept until Premium is read again', async () => {
  const P = ['premiumCases'];
  const r1 = await caseRun([['S1', 'standard'], ['S2', 'standard'], ['P1', 'premium'], ['P2', 'premium']], [], '2026-11-26T06:00:00Z');
  const r2 = await caseRun([['S1', 'standard'], ['S2', 'standard']], P, '2026-11-27T06:00:00Z', r1);
  assert.deepEqual(holdChanges(r1, r2), []);
  assert.deepEqual(r2.caseHolds.map(h => h.name).sort(), ['P1', 'P2', 'S1', 'S2']);
  const r3 = await caseRun([['S1', 'standard']], P, '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), ['high eDiscovery hold deleted: S2']);
  const r4 = await caseRun([['S1', 'standard']], P, '2026-11-29T06:00:00Z', r3);
  assert.deepEqual(holdChanges(r3, r4), []);
  // Premium read again: P1 still there (no false created or deleted); P2 was deleted while Premium failed.
  const r5 = await caseRun([['S1', 'standard'], ['P1', 'premium']], [], '2026-11-30T06:00:00Z', r4);
  assert.deepEqual(holdChanges(r4, r5), ['high eDiscovery hold deleted: P2']);
  const r6 = await caseRun([['S1', 'standard'], ['P1', 'premium']], [], '2026-12-01T06:00:00Z', r5);
  assert.deepEqual(holdChanges(r5, r6), []);
});

test('Premium fails in runs 1 and 2 and works in run 3: existing Premium holds are not reported as created', async () => {
  const P = ['premiumCases'];
  const r1 = await caseRun([['S1', 'standard']], P, '2026-11-27T06:00:00Z');
  const r2 = await caseRun([['S1', 'standard']], P, '2026-11-28T06:00:00Z', r1);
  assert.ok(!r2.carried.includes('premiumCases'), 'run 1 never read Premium, so run 2 has nothing to keep');
  const r3 = await caseRun([['S1', 'standard'], ['S2', 'standard'], ['P1', 'premium']], [], '2026-11-29T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), ['info eDiscovery hold created: S2']);
  const r4 = await caseRun([['S1', 'standard'], ['S2', 'standard']], [], '2026-11-30T06:00:00Z', r3);
  assert.deepEqual(holdChanges(r3, r4), ['high eDiscovery hold deleted: P1']);
});

test('a saved hold with no case type is not called deleted while Premium is not read; it is listed as not compared', async () => {
  const r1 = await caseRun([['S1', 'standard'], ['Old', 'standard']], [], '2026-11-28T06:00:00Z');
  for (const h of r1.caseHolds) delete h.type; // saved by the version before case types were recorded
  const r2 = await caseRun([['S1', 'standard']], ['premiumCases'], '2026-11-29T06:00:00Z', r1);
  const changes = diffRuns(r1, r2);
  assert.ok(!changes.some(c => /eDiscovery hold deleted/.test(c.change)), JSON.stringify(changes));
  assert.ok(changes.some(c => c.change === 'eDiscovery holds not compared' && /Old/.test(c.object)));
  assert.ok(r2.caseHolds.some(h => h.name === 'Old' && h.carried));
  // The next run that reads Premium settles it.
  const r3 = await caseRun([['S1', 'standard']], [], '2026-11-30T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), ['high eDiscovery hold deleted: Old']);
});

test('a hole is not kept: a part the last run could not read stays a hole until a run reads it', async () => {
  const r1 = await caseRun([['S1', 'standard']], ['retentionPolicies'], '2026-11-28T06:00:00Z');
  const r2 = await caseRun([['S1', 'standard']], ['retentionPolicies'], '2026-11-29T06:00:00Z', r1);
  assert.ok(!r2.carried.includes('retentionPolicies'));
  const r3 = await caseRun([['S1', 'standard']], [], '2026-11-30T06:00:00Z', r2);
  assert.ok(!diffRuns(r2, r3).some(c => /Retention policy created/.test(c.change)));
});

// Full flow (shapeHolds -> summarizeRun -> diffRuns) with the Premium case also in the standard case list.
const flowRun = async (holdNames, failed, at, previous) => {
  const { summarizeRun } = await import('../lib/holds-runs.js');
  const { shapeHolds, demoHolds } = await import('../lib/holds.js');
  const NOW = Date.parse('2026-11-30T12:00:00Z');
  const d = structuredClone(demoHolds(NOW));
  const std = { Name: 'Std case', Identity: 'case-s', Status: 'Active', CaseType: 'eDiscovery' };
  const prem = { Name: 'Prem case', Identity: 'case-p', Status: 'Active', CaseType: 'AdvancedEdiscovery' };
  const holds = { S: { Name: 'S', Guid: 'hold-s', CaseId: 'case-s', Enabled: true }, P: { Name: 'P', Guid: 'hold-p', CaseId: 'case-p', Enabled: true }, Poff: { Name: 'P', Guid: 'hold-p', CaseId: 'case-p', Enabled: false } };
  d.ipps.commands = d.ipps.commands.map(c => {
    if (failed.includes(c.name)) return { name: c.name, ok: false, error: 'Not read.' };
    if (c.name === 'cases') return { ...c, value: [std, prem] };
    if (c.name === 'premiumCases') return { ...c, value: [prem] };
    if (c.name === 'caseHolds') return { ...c, value: holdNames.map(n => holds[n]) };
    if (c.name === 'caseHoldRules') return { ...c, value: [] };
    return c;
  });
  return summarizeRun(shapeHolds({ ...d, now: NOW }), { at, previous });
};

test('Premium case also in the standard list: the hold stays, and is not dropped or reported created', async () => {
  const r1 = await flowRun(['S', 'P'], [], '2026-11-26T06:00:00Z');
  const r2 = await flowRun(['S', 'P'], ['premiumCases'], '2026-11-27T06:00:00Z', r1);
  assert.deepEqual(r2.caseHolds.map(h => h.name).sort(), ['P', 'S']);
  assert.deepEqual(holdChanges(r1, r2), []);
  const r3 = await flowRun(['S', 'P'], [], '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), []);
});

test('Premium case also in the standard list: deleted after Premium works again is reported once', async () => {
  const r1 = await flowRun(['S', 'P'], [], '2026-11-26T06:00:00Z');
  const r2 = await flowRun(['S', 'P'], ['premiumCases'], '2026-11-27T06:00:00Z', r1);
  const r3 = await flowRun(['S'], [], '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), ['high eDiscovery hold deleted: P']);
  const r4 = await flowRun(['S'], [], '2026-11-29T06:00:00Z', r3);
  assert.deepEqual(holdChanges(r3, r4), []);
});

test('Premium case also in the standard list: deleted while Premium keeps failing is kept as not compared, then reported', async () => {
  const r1 = await flowRun(['S', 'P'], [], '2026-11-26T06:00:00Z');
  const r2 = await flowRun(['S', 'P'], ['premiumCases'], '2026-11-27T06:00:00Z', r1);
  const r3 = await flowRun(['S'], ['premiumCases'], '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), []);
  assert.ok(diffRuns(r2, r3).some(c => c.change === 'eDiscovery holds not compared' && c.object === 'P'));
  assert.ok(r3.caseHolds.some(h => h.name === 'P' && h.carried));
  const r4 = await flowRun(['S'], [], '2026-11-29T06:00:00Z', r3);
  assert.deepEqual(holdChanges(r3, r4), ['high eDiscovery hold deleted: P']);
});

test('mixed failures: Premium fails, then the hold read fails, then all work: no false created', async () => {
  const r1 = await flowRun(['S'], ['premiumCases', 'cases'], '2026-11-26T06:00:00Z'); // Premium not in either list this run
  const r1b = await flowRun(['S'], ['premiumCases'], '2026-11-27T06:00:00Z', r1);
  const r2 = await flowRun(['S'], ['caseHolds'], '2026-11-28T06:00:00Z', r1b);
  assert.equal(r2.caseHoldsCover.premium, false, 'the kept list still has no Premium holds');
  // Standard holds are still compared (the kept list covers them); the existing Premium hold is not called created.
  const r3 = await flowRun(['P'], [], '2026-11-29T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), ['high eDiscovery hold deleted: S']);
  const r4 = await flowRun([], [], '2026-11-30T06:00:00Z', r3);
  assert.deepEqual(holdChanges(r3, r4), ['high eDiscovery hold deleted: P']);
});

test('the reviewer case: Premium fails in run 1, the hold read fails in run 2, all work in run 3', async () => {
  const P = ['premiumCases'];
  const r1 = await caseRun([['S1', 'standard']], P, '2026-11-27T06:00:00Z');
  const r2 = await caseRun([], ['caseHolds'], '2026-11-28T06:00:00Z', r1);
  const r3 = await caseRun([['S1', 'standard'], ['P1', 'premium']], [], '2026-11-29T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), []);
});

test('Premium read fails in run 1 but its hold is read through the standard list; gone by run 2 (all reads work): HIGH once', async () => {
  const r1 = await flowRun(['S', 'P'], ['premiumCases'], '2026-11-26T06:00:00Z');
  const r2 = await flowRun(['S'], [], '2026-11-27T06:00:00Z', r1);
  assert.deepEqual(holdChanges(r1, r2), ['high eDiscovery hold deleted: P']);
  const r3 = await flowRun(['S'], [], '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), []);
});

test('Premium fails runs 1-3 but its hold is read each time; turned off in run 2: HIGH once, not repeated when Premium works', async () => {
  const P = ['premiumCases'];
  const r1 = await flowRun(['S', 'P'], P, '2026-11-26T06:00:00Z');
  const r2 = await flowRun(['S', 'Poff'], P, '2026-11-27T06:00:00Z', r1);
  assert.deepEqual(holdChanges(r1, r2), ['high eDiscovery hold turned off: P']);
  const r3 = await flowRun(['S', 'Poff'], P, '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), []);
  const r4 = await flowRun(['S', 'Poff'], [], '2026-11-29T06:00:00Z', r3);
  assert.deepEqual(holdChanges(r3, r4), []);
});

test('a hold kept while the hold read failed is not compared that run, then compared with its last real status', async () => {
  const r1 = await flowRun(['S', 'P'], [], '2026-11-26T06:00:00Z');
  const r2 = await flowRun([], ['caseHolds'], '2026-11-27T06:00:00Z', r1);
  assert.ok(r2.caseHolds.every(h => h.carried));
  assert.deepEqual(holdChanges(r1, r2), []);
  const r3 = await flowRun(['S', 'Poff'], [], '2026-11-28T06:00:00Z', r2);
  assert.deepEqual(holdChanges(r2, r3), ['high eDiscovery hold turned off: P']);
});

test('saved-run counts: a failed read is "not read" (first run) or "kept from an earlier run"; totals say at least', async () => {
  const { runCountsWords } = await import('../lib/holds-runs.js');
  const { shapeHolds, demoHolds } = await import('../lib/holds.js');
  const NOW = Date.parse('2026-11-30T12:00:00Z');
  const good = shapeHolds({ ...demoHolds(NOW), now: NOW });
  const bad = structuredClone(good);
  bad.rows = bad.rows.filter(x => x.state !== 'inactive' && x.state !== 'softDeleted');
  bad.reads = bad.reads.map(x => (['inactive', 'softDeleted'].includes(x.id) ? { ...x, ok: false, error: 'Denied.' } : x));
  const first = summarizeRun(bad, { at: '2026-11-29T06:00:00Z' });
  const w1 = runCountsWords(first);
  assert.match(w1, /^at least \d+ mailboxes, at least \d+ on hold, inactive not read, soft-deleted not read, \d+ deleted users\.$/);
  const base = summarizeRun(good, { at: '2026-11-28T06:00:00Z' });
  const later = summarizeRun(bad, { at: '2026-11-29T06:00:00Z', previous: base });
  const w2 = runCountsWords(later);
  assert.match(w2, /^\d+ mailboxes \(some kept from an earlier run\), \d+ on hold, \d+ inactive \(kept from an earlier run\), \d+ soft-deleted \(kept from an earlier run\), \d+ deleted users\.$/);
  assert.match(runCountsWords(base), /^\d+ mailboxes, \d+ on hold, \d+ inactive, \d+ soft-deleted, \d+ deleted users\.$/);
  assert.match(readFileSync(new URL('../public/holds-runs-page.js', import.meta.url), 'utf8'), /runCountsWords\(run\)/);
});

test('"eDiscovery holds not compared" names the read that failed when it was the cases or holds read', async () => {
  const r1 = await flowRun(['S', 'P'], [], '2026-11-26T06:00:00Z');
  for (const id of ['caseHolds', 'cases']) {
    const r2 = await flowRun([], [id], '2026-11-27T06:00:00Z', r1);
    const nc = diffRuns(r1, r2).find(c => c.change === 'eDiscovery holds not compared');
    assert.ok(nc, id);
    assert.doesNotMatch(nc.detail, /Premium/, id);
    assert.match(nc.detail, id === 'cases' ? /eDiscovery cases read failed/ : /eDiscovery holds read failed/, id);
  }
});

test('kept restore deadlines count down across failed runs, cross 7 days and 0, and an unknown date stays unknown', async () => {
  const { shapeHolds, demoHolds } = await import('../lib/holds.js');
  const NOW = Date.parse('2026-11-30T12:00:00Z');
  const deletedAt = new Date(Date.parse('2026-11-01T06:00:00Z')).toISOString(); // 30-day window ends 2026-12-01
  const base = summarizeRun(shapeHolds({ ...demoHolds(NOW), now: NOW }), { at: '2026-11-16T06:00:00Z' });
  base.mailboxes.jl = { name: 'Johanna Lorenz', email: 'johanna.lorenz@contoso.com', upn: '', dn: '', type: 'UserMailbox', state: 'softDeleted', lit: false, tag: false, delay: false, holds: [], excluded: [], org: 0, onHold: false, deleted: null, quota: null, folders: null, foldersAt: '', deletedAt, daysLeft: 15 };
  base.deletedUsers = [{ id: 'u1', name: 'Johanna Lorenz', upn: 'johanna.lorenz@contoso.com', deletedAt, daysLeft: 15 }, { id: 'u2', name: 'No Date', upn: 'no.date@contoso.com', deletedAt: '', daysLeft: 12 }];
  const failing = at => {
    const bad = structuredClone(shapeHolds({ ...demoHolds(NOW), now: NOW }));
    bad.rows = bad.rows.filter(x => x.state !== 'softDeleted');
    bad.deletedUsers = [];
    bad.reads = bad.reads.map(x => (['softDeleted', 'deletedUsers'].includes(x.id) ? { ...x, ok: false, error: 'Denied.' } : x));
    return at;
  };
  let prev = base;
  const seen = [];
  for (const at of ['2026-11-26T06:00:00Z', '2026-11-28T06:00:00Z', '2026-12-02T06:00:00Z']) {
    const bad = structuredClone(shapeHolds({ ...demoHolds(NOW), now: NOW }));
    bad.rows = bad.rows.filter(x => x.state !== 'softDeleted');
    bad.deletedUsers = [];
    bad.reads = bad.reads.map(x => (['softDeleted', 'deletedUsers'].includes(x.id) ? { ...x, ok: false, error: 'Denied.' } : x));
    failing(at);
    const curr = summarizeRun(bad, { at, previous: prev });
    const box = curr.mailboxes.jl;
    const user = curr.deletedUsers.find(u => u.id === 'u1');
    const noDate = curr.deletedUsers.find(u => u.id === 'u2');
    assert.equal(box.daysLeft, user.daysLeft, at);
    assert.equal(noDate.daysLeft, null, `${at}: no date means unknown, not the old number`);
    const changes = diffRuns(prev, curr);
    seen.push({ at, days: box.daysLeft, changes: changes.map(c => `${c.severity} ${c.change}: ${c.object}`) });
    prev = curr;
  }
  assert.deepEqual(seen.map(x => x.days), [5, 3, 0]);
  for (const { at, days, changes } of seen) {
    const purge = days === 0 ? 'may already be purged' : 'about to be purged';
    assert.ok(changes.includes(`high Soft-deleted mailbox ${purge}: Johanna Lorenz`), `${at}: ${changes}`);
    assert.ok(changes.includes(`high Deleted user ${purge}: Johanna Lorenz`), `${at}: ${changes}`);
    assert.ok(changes.includes('medium Deleted user: deadline unknown: No Date'), `${at}: ${changes}`);
  }
  const last = diffRuns(seen.length && prev, prev).find(c => c.change === 'Deleted user may already be purged');
  assert.match(last.detail, /From an earlier saved run/);
});


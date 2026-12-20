// Mailbox storage and quotas: shaping, status tiers, the trend, the weekly schedule, the files on the PC, and the real
// 'quotas' block of server/Invoke-Ex360Command.ps1 against the fake ExchangeOnlineManagement module (needs PowerShell 7;
// skipped locally without pwsh, required where EX360_REQUIRE_PWSH=1).
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { shapeQuotas, demoQuotaExo, storeStatus, quotaOf, trendByKey, trendFor, historyLines, summarizeRun, dueRun, nextRunWords, cleanSchedule, DEFAULT_SCHEDULE, runFileName, parseRunName, QUOTA_HEADERS, AUTO_EXPANDING_LIMIT, weeksWords } from '../lib/quotas.js';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';

const GB = 1024 ** 3;
const root = path.resolve(import.meta.dirname, '..');

test('every store that can run out of space is a row: mailbox, Recoverable Items, archive, archive Recoverable Items', () => {
  const { rows, reads, counts } = shapeQuotas(demoQuotaExo());
  assert.deepEqual(reads, []);
  assert.equal(counts.mailboxes, 6);
  const megan = rows.filter(r => r.name === 'Megan Bowen').map(r => r.store).sort();
  assert.deepEqual(megan, ['archive', 'archiveRecoverable', 'primary', 'recoverable']);
  const types = new Set(rows.map(r => r.typeRaw));
  for (const t of ['UserMailbox', 'SharedMailbox', 'RoomMailbox', 'GroupMailbox']) assert.ok(types.has(t), t);
  assert.ok(rows.some(r => r.inactive && /^Inactive mailbox/.test(r.type)));
  // Worst first: the full Recoverable Items folder of the inactive mailbox and the shared mailbox past Prohibit send.
  assert.ok(['riFull', 'sendReceive', 'send', 'archiveFull'].includes(rows[0].status), rows[0].status);
});

test('quota tiers: warning, send prohibited, send/receive prohibited; Recoverable Items and archive limits', () => {
  const q = { warn: 98 * GB, send: 99 * GB, sendReceive: 100 * GB, riWarn: 20 * GB, riQuota: 30 * GB, archiveWarn: 90 * GB, archiveQuota: 100 * GB };
  assert.equal(storeStatus('primary', 10 * GB, q).status, 'good');
  assert.equal(storeStatus('primary', 98 * GB, q).status, 'warning');
  assert.equal(storeStatus('primary', 99.5 * GB, q).status, 'send');
  assert.equal(storeStatus('primary', 100 * GB, q).status, 'sendReceive');
  assert.equal(storeStatus('primary', 10 * GB, q).limit, 100 * GB);
  assert.equal(storeStatus('recoverable', 21 * GB, q).status, 'warning');
  assert.equal(storeStatus('recoverable', 30 * GB, q).status, 'riFull');
  assert.equal(storeStatus('archive', 95 * GB, q).status, 'warning');
  assert.equal(storeStatus('archive', 100 * GB, q).status, 'archiveFull');
  // Auto-expanding: past the archive quota is normal; measured against 1.5 TB.
  assert.deepEqual(storeStatus('archive', 150 * GB, { ...q, autoExpanding: true }), { status: 'good', limit: AUTO_EXPANDING_LIMIT });
  // Not read is never Good.
  assert.equal(storeStatus('primary', null, q).status, 'unknown');
  assert.equal(quotaOf('Unlimited'), 'unlimited');
  assert.equal(quotaOf('49.5 GB (53,150,220,288 bytes)'), 53150220288);
});

test('a failed statistics read leaves rows Not read, and the read is listed', () => {
  const exo = demoQuotaExo();
  exo.commands = exo.commands.map(c => (c.name === 'stats' ? { ok: false, name: 'stats', error: 'Access denied' } : c));
  const { rows, reads } = shapeQuotas(exo);
  assert.ok(reads.some(r => r.id === 'stats' && r.error === 'Access denied'));
  assert.ok(rows.filter(r => r.store === 'primary').every(r => r.status === 'unknown' && r.bytes === null));
});

test('column names follow the Mailbox usage report (checked live 2026-12-13)', () => {
  for (const name of ['Username', 'Display name', 'Recipient type', 'Item count', 'Storage used (MB)', 'Issue warning quota (MB)', 'Prohibit send quota (MB)', 'Prohibit send/receive quota (MB)', 'Recoverable Item Quota (MB)', 'Quota status']) assert.ok(QUOTA_HEADERS.includes(name), name);
});

test('trend: change since the last run, growth per week and weeks until full', () => {
  const day = 86400000;
  const t0 = Date.parse('2026-11-01T02:00:00Z');
  const entries = [0, 1, 2, 3].map(i => ({ at: new Date(t0 + i * 7 * day).toISOString(), key: 'a:primary', bytes: (10 + i) * GB, limit: 20 * GB }));
  const tr = trendFor(trendByKey(entries)['a:primary'], { at: entries[3].at, bytes: 13 * GB, limit: 20 * GB });
  assert.equal(tr.change, GB);
  assert.equal(Math.round(tr.perWeek / GB), 1);
  assert.equal(Math.round(tr.weeksToFull), 7);
  assert.match(weeksWords(tr.weeksToFull), /About 7 weeks/);
  assert.equal(trendFor([], { at: entries[0].at, bytes: GB, limit: 2 * GB }).change, null);
  // A store that was not read adds nothing to the history, so it never looks like a drop.
  const run = summarizeRun({ rows: [{ key: 'x:primary', bytes: null, limit: 1 }, { key: 'y:primary', bytes: 5, limit: 10 }], reads: [], counts: {} }, { at: '2026-12-19T02:00:00Z' });
  assert.deepEqual(historyLines(run), [{ at: '2026-12-19T02:00:00Z', key: 'y:primary', bytes: 5, limit: 10 }]);
});

test('weekly schedule: Saturday 6 PM Pacific by default, tried once that day, catch-up after 7 days', () => {
  assert.deepEqual(DEFAULT_SCHEDULE, { enabled: true, day: 'Sat', time: '18:00', timeZone: 'America/Los_Angeles' });
  const s = cleanSchedule({});
  // Saturday 2026-12-19 18:05 PST = 2026-12-20T02:05Z.
  const satEvening = Date.parse('2026-12-20T02:05:00Z');
  assert.deepEqual(dueRun(s, { now: satEvening, lastSavedAt: '2026-12-13T02:00:00Z' }), { date: '2026-12-19', catchUp: false });
  assert.equal(dueRun(s, { now: satEvening, lastScheduledDate: '2026-12-19', lastSavedAt: '2026-12-20T02:01:00Z' }), null);
  assert.equal(dueRun(s, { now: Date.parse('2026-12-20T01:55:00Z'), lastSavedAt: '2026-12-13T02:00:00Z' }), null, 'not before 6 PM');
  // Missed Saturday: on Monday the last saved run is 9 days old, so a catch-up is due.
  assert.deepEqual(dueRun(s, { now: Date.parse('2026-12-22T17:00:00Z'), lastScheduledDate: '2026-12-19', lastSavedAt: '2026-12-13T02:00:00Z' }), { date: '2026-12-22', catchUp: true });
  assert.equal(dueRun({ ...s, enabled: false }, { now: satEvening }), null);
  assert.equal(nextRunWords(s, { now: Date.parse('2026-12-13T08:00:00Z') }), 'Saturday, Dec 19, 2026 at 6:00 PM (America/Los_Angeles)');
  assert.equal(cleanSchedule({ day: 'Sun', time: '20:30', enabled: false }).day, 'Sun');
  assert.equal(cleanSchedule({ time: '99:99' }).time, '18:00');
});

test('run file names round-trip', () => {
  const name = runFileName('2026-12-20T02:00:05Z');
  assert.equal(name, 'quota-20261220-020005Z.json');
  assert.equal(parseRunName(name).at, '2026-12-20T02:00:05Z');
  assert.equal(parseRunName('../quota-20261220-020005Z.json'), null);
});

test('saved runs are files on the PC; the history is only added to', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-quota-'));
  process.env.EX360_SNAPSHOTS_DIR = dir;
  try {
    const { startQuotaRun, listQuotaRuns, readQuotaHistory, loadQuotaSchedule, saveQuotaSchedule } = await import('../server/quota-runs.mjs');
    const shaped = shapeQuotas(demoQuotaExo());
    let n = 0;
    const clock = () => `2026-12-${20 + n}T02:00:00.000Z`;
    for (n = 0; n < 2; n += 1) {
      const out = startQuotaRun({ runner: async () => ({ ok: true, shaped, seconds: 3, account: 'admin@contoso.com' }), now: clock });
      await out.done;
    }
    const runs = listQuotaRuns().value;
    assert.equal(runs.length, 2);
    assert.deepEqual(readdirSync(path.join(dir, 'quota-runs')).sort(), ['history.jsonl', 'quota-20261220-020000Z.json', 'quota-20261221-020000Z.json']);
    const lines = readQuotaHistory().entries;
    assert.equal(lines.length, 2 * shaped.rows.filter(r => Number.isFinite(r.bytes)).length);
    const before = readFileSync(path.join(dir, 'quota-runs', 'history.jsonl'), 'utf8');
    const failed = startQuotaRun({ runner: async () => ({ ok: false, message: 'Sign-in ended' }) });
    await failed.done;
    assert.equal(readFileSync(path.join(dir, 'quota-runs', 'history.jsonl'), 'utf8'), before, 'a failed run adds nothing');
    assert.deepEqual(loadQuotaSchedule().schedule, DEFAULT_SCHEDULE);
    saveQuotaSchedule({ enabled: true, day: 'Sat', time: '20:00', timeZone: 'America/Los_Angeles' });
    assert.equal(loadQuotaSchedule().schedule.time, '20:00');
  } finally {
    delete process.env.EX360_SNAPSHOTS_DIR;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('both pages are on the rail under Organization > Mailboxes, with portal links', () => {
  for (const id of ['mailbox-quotas', 'mailbox-quota-runs']) {
    const page = PAGES.find(p => p.id === id);
    assert.equal(page.group, 'Mailboxes', id);
    assert.equal(PANE_PORTALS[id], 'mailbox-usage');
  }
  assert.match(portalsFor('mailbox-usage').links[0].url, /reportsUsage\/MailboxUsage$/);
  const page = readFileSync(path.join(root, 'public', 'quotas-page.js'), 'utf8');
  assert.match(page, /busy\(e\.currentTarget, 'Running the storage run…'/);
  assert.match(page, /busy\(b, 'Saving the schedule…'/);
  // Every column header lists its values to tick; the link buttons are as wide as their text, on the left.
  assert.match(page, /choices: QUOTA_HEADERS\.map\(\(_, i\) => i\)/);
  assert.match(page, /el\('div', \{ class: 'row' \}, el\('a', \{ class: 'btn', href: '#mailbox-quotas'/);
});

const pwsh = process.env.EX360_PWSH || 'pwsh';
const hasPwsh = spawnSync(pwsh, ['-NoProfile', '-Command', '1'], { encoding: 'utf8' }).status === 0;
const skip = !hasPwsh && process.env.EX360_REQUIRE_PWSH !== '1' && 'pwsh not installed';

function runQuotas(shape = '1') {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-quotas-ps-'));
  try {
    writeFileSync(path.join(dir, 'token'), 'fake-token');
    writeFileSync(path.join(dir, 'args.json'), '{}');
    const res = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', path.join(root, 'server', 'Invoke-Ex360Command.ps1'), '-TokenPath', path.join(dir, 'token'), '-Organization', 'contoso.onmicrosoft.com', '-UserPrincipalName', 'alex@contoso.com', '-Mode', 'quotas', '-ArgsPath', path.join(dir, 'args.json')], {
      encoding: 'utf8', env: { ...process.env, PSModulePath: path.join(root, 'tests', 'fixtures', 'fake-exo'), EX360_FAKE_QUOTAS: shape },
    });
    assert.ok(res.stdout, `no output; stderr: ${res.stderr}`);
    return JSON.parse(res.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('PowerShell quotas mode reads every kind of mailbox, sizes, archives and auxiliary archives', { skip }, () => {
  const out = runQuotas();
  const read = name => out.commands.find(c => c.name === name);
  for (const name of ['mailboxes', 'groupMailboxes', 'inactive', 'stats', 'archiveStats', 'auxArchives']) assert.equal(read(name)?.ok, true, `${name}: ${read(name)?.error}`);
  assert.equal(read('publicFolders').ok, false, 'a failed read is reported, not hidden');
  const { rows, reads } = shapeQuotas(out);
  assert.deepEqual(reads.map(r => r.id), ['publicFolders']);
  assert.equal(new Set(rows.map(r => r.guid)).size, 4);
  const megan = rows.filter(r => r.name === 'megan');
  assert.deepEqual(megan.map(r => r.store).sort(), ['archive', 'archiveRecoverable', 'primary', 'recoverable']);
  assert.equal(megan.find(r => r.store === 'archive').auxArchives, 1);
  assert.equal(megan.find(r => r.store === 'recoverable').bytes, 25 * GB);
  assert.equal(rows.find(r => r.name === 'isaiah' && r.store === 'primary').bytes, 2 * GB, 'inactive mailboxes are read one at a time');
  assert.equal(megan.find(r => r.store === 'recoverable').status, 'warning');
});

test('PowerShell quotas mode falls back to one mailbox at a time when the fast statistics read fails', { skip }, () => {
  const { rows } = shapeQuotas(runQuotas('exo-fails'));
  assert.equal(rows.find(r => r.name === 'sales' && r.store === 'primary').bytes, 2 * GB);
});

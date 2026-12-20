// Holds and recovery: saved runs on the PC, one run at a time, and the daily schedule.
//
// Where: the holds-runs folder inside the snapshots folder (%USERPROFILE%\Ex360-snapshots\holds-runs on the PC,
// /snapshots/holds-runs in the container). One JSON file per run (lib/holds-runs.js runFileName), plus schedule.json.
// Nothing is written to the tenant. A run whose file contains text shaped like a secret is refused and never stored.
// The schedule runs inside Exchange 360 with the most recently used sign-in, so it runs only while the container is
// running and someone is signed in (a rebuild or restart signs everyone out).
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync, renameSync, appendFileSync, openSync, readSync, closeSync } from 'node:fs';
import path from 'node:path';
import { snapshotDir, snapshotHostDir } from './snapshots.mjs';
import { secretsIn } from '../lib/snapshot-diff.js';
import { clip } from '../lib/logsafe.js';
import { summarizeRun, diffRuns, runFileName, parseRunName, isRunName, rereadInput, cleanSchedule, dueRun, nextRunWords, DEFAULT_SCHEDULE, AUDIT_OPERATIONS } from '../lib/holds-runs.js';
import { historyInput, advanceHistory, historyFromAudit, auditWindow, auditGaps, mergeHistory, POLICY_OPERATIONS } from '../lib/holds-history.js';

const arr = v => (Array.isArray(v) ? v : v == null ? [] : [v]);
export const runsDir = () => path.join(snapshotDir(), 'holds-runs');
export const runsHostDir = () => `${snapshotHostDir()}\\holds-runs`;
const SCHEDULE_FILE = 'schedule.json';
const HISTORY_FILE = 'history.jsonl';
const HISTORY_STATE_FILE = 'history-state.json'; // The last verified copy of each kind, and where the audit search got to.

// ------------------------------------------------------------------ History (added to, never rewritten)
/** Every history entry on the PC, newest first. A line that cannot be read is skipped and counted. */
export function readHistory() {
  let text = '';
  try { text = readFileSync(path.join(runsDir(), HISTORY_FILE), 'utf8'); } catch (error) {
    if (error.code === 'ENOENT') return { entries: [], bad: 0, problem: '' };
    return { entries: [], bad: 0, problem: `The history could not be read: ${clip(error.message)}` };
  }
  const entries = [];
  let bad = 0;
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { entries.push(JSON.parse(line)); } catch { bad += 1; }
  }
  entries.sort((a, b) => String(b.at).localeCompare(String(a.at)));
  return { entries, bad, problem: '' };
}
/**
 * Append entries not already in the history. Never rewrites or removes a line. An entry with text shaped like a secret
 * is kept with its details withheld (so one bad value never blocks the rest). A last line cut off by a crash is
 * closed with a line break first, so the new entries never join it.
 */
export function appendHistory(entries) {
  const { entries: existing, problem } = readHistory();
  if (problem) return { ok: false, added: 0, message: problem };
  const { added } = mergeHistory(existing, entries);
  if (!added.length) return { ok: true, added: 0, withheld: 0 };
  let withheld = 0;
  const lines = added.map(e => {
    const line = JSON.stringify(e);
    if (!secretsIn(line).length) return line;
    withheld += 1;
    return JSON.stringify({ ...e, name: secretsIn(JSON.stringify(e.name || '')).length ? '(withheld)' : e.name, details: [{ setting: 'Details', before: '', after: 'Withheld: the details contained text shaped like a secret.' }], who: secretsIn(JSON.stringify(e.who || '')).length ? '(withheld)' : e.who });
  });
  const file = path.join(runsDir(), HISTORY_FILE);
  try {
    mkdirSync(runsDir(), { recursive: true });
    let lead = '';
    try { const size = statSync(file).size; if (size > 0) { const fd = openSync(file, 'r'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, size - 1); closeSync(fd); if (b[0] !== 10) lead = '\n'; } } catch (error) { if (error.code !== 'ENOENT') throw error; }
    appendFileSync(file, `${lead}${lines.join('\n')}\n`);
  } catch (error) {
    return { ok: false, added: 0, withheld: 0, message: `History NOT saved: ${clip(error.message)}` };
  }
  return { ok: true, added: added.length, withheld };
}
/** The last verified state the history compares with. Missing: an empty state (the first run records First recorded). */
export function readHistoryState() {
  try { return { ok: true, state: JSON.parse(readFileSync(path.join(runsDir(), HISTORY_STATE_FILE), 'utf8')) }; } catch (error) {
    if (error.code === 'ENOENT') return { ok: true, state: { version: 2, kinds: {}, audit: {} } };
    return { ok: false, state: null, message: `The history state could not be read: ${clip(error.message)}` };
  }
}
function saveHistoryState(state) {
  const file = path.join(runsDir(), HISTORY_STATE_FILE);
  try {
    mkdirSync(runsDir(), { recursive: true });
    writeFileSync(`${file}.tmp`, JSON.stringify(state));
    renameSync(`${file}.tmp`, file);
    return { ok: true };
  } catch (error) { return { ok: false, message: clip(error.message) }; }
}
/**
 * One saved run's history: compare it with the last verified state, add the audit entries and any audit gap, append,
 * and only then save the new state. When the append fails the state is not moved on, so the next run records the
 * same changes again instead of losing them.
 */
export function recordHistory({ prior, result, summary, at }) {
  const hist = result?.history || {};
  const input = historyInput({ ipps: hist.ipps ?? null, exo: hist.exo ?? null, rows: result?.report?.rows });
  const { entries, state } = advanceHistory(prior, input, { at, audit: summary.policyAudit });
  const policyRead = arr(result?.report?.reads).find(r => r.id === 'policyHistory');
  const meta = result?.report?.policyAuditMeta || null;
  const auditOk = Boolean(policyRead?.ok);
  const gaps = policyRead ? auditGaps(prior, { ok: auditOk, error: policyRead.error, meta, at }) : [];
  const appended = appendHistory([...entries, ...historyFromAudit(summary.policyAudit), ...historyFromAudit(summary.audit), ...gaps]);
  if (!appended.ok) return appended;
  // The audit search moves on only when it worked; a failed search is searched again next time (and is a gap).
  state.audit = auditOk && meta?.end ? { lastEnd: meta.end } : { ...(prior?.audit || {}) };
  const saved = saveHistoryState(state);
  if (!saved.ok) return { ...appended, ok: false, message: `History saved, but its state was NOT saved (${saved.message}): the next run may record some of the same changes again.` };
  return appended;
}
export const historyHostPath = () => `${runsHostDir()}\\${HISTORY_FILE}`;

export function listRuns() {
  let names = [];
  try { names = readdirSync(runsDir()); } catch (error) {
    if (error.code !== 'ENOENT') return { value: [], problem: `The saved runs folder could not be read: ${error.code || error.message}` };
  }
  const value = [];
  for (const name of names) {
    const meta = parseRunName(name);
    if (!meta) continue;
    try { value.push({ ...meta, bytes: statSync(path.join(runsDir(), name)).size }); } catch { /* removed meanwhile */ }
  }
  value.sort((a, b) => b.at.localeCompare(a.at));
  return { value, problem: '' };
}

export function readRun(name) {
  if (!isRunName(name)) return { ok: false, message: 'Not a saved run name.' };
  try {
    return { ok: true, name, run: JSON.parse(readFileSync(path.join(runsDir(), name), 'utf8')) };
  } catch (error) {
    return { ok: false, message: error.code === 'ENOENT' ? 'That saved run is not on this PC any more.' : `The saved run could not be read: ${clip(error.message)}` };
  }
}

export function latestRun({ kind } = {}) {
  const hit = listRuns().value.find(r => !kind || r.kind === kind);
  if (!hit) return null;
  const got = readRun(hit.name);
  return got.ok ? got.run : null;
}

export function saveRun(run) {
  const text = JSON.stringify(run);
  const secrets = secretsIn(text);
  if (secrets.length) return { ok: false, message: `Not saved: the run contains text shaped like a secret (${secrets.slice(0, 3).join(', ')}).` };
  const name = runFileName(run.kind, run.at);
  try {
    mkdirSync(runsDir(), { recursive: true });
    const tmp = path.join(runsDir(), `.${name}.tmp`);
    writeFileSync(tmp, text);
    renameSync(tmp, path.join(runsDir(), name));
  } catch (error) {
    return { ok: false, message: `Not saved: ${clip(error.message)}` };
  }
  return { ok: true, name, where: runsHostDir() };
}

export function loadSchedule() {
  try {
    const raw = JSON.parse(readFileSync(path.join(runsDir(), SCHEDULE_FILE), 'utf8'));
    return { schedule: cleanSchedule(raw.schedule || raw), state: raw.state || {} };
  } catch {
    return { schedule: { ...DEFAULT_SCHEDULE }, state: {} };
  }
}
export function saveSchedule(schedule, state) {
  const current = loadSchedule();
  const body = { schedule: schedule ? cleanSchedule(schedule) : current.schedule, state: { ...current.state, ...(state || {}) } };
  try {
    mkdirSync(runsDir(), { recursive: true });
    const tmp = path.join(runsDir(), `.${SCHEDULE_FILE}.tmp`);
    writeFileSync(tmp, JSON.stringify(body, null, 2));
    renameSync(tmp, path.join(runsDir(), SCHEDULE_FILE));
    return { ok: true, ...body };
  } catch (error) {
    return { ok: false, message: `The schedule was not saved: ${clip(error.message)}`, ...body };
  }
}

// ------------------------------------------------------------------ One run at a time
let job = { state: 'none' };
export const holdsJob = () => ({ ...job });

/**
 * Start a saved run. `runner({ kind, limit, prev, audit })` reads the tenant (index.mjs) and resolves to
 * { ok, report, seconds, account } or { ok: false, label, message }. Resolves when the run is stored.
 */
export function startHoldsRun({ kind = 'daily', limit, by = 'you', runner, now = () => new Date().toISOString() }) {
  if (job.state === 'running') return { started: false, job: holdsJob() };
  const previous = latestRun();
  const lastAt = Date.parse(previous?.at || '');
  const auditDays = Number.isFinite(lastAt) ? Math.min(90, Math.max(1, Math.ceil((Date.now() - lastAt) / 86400000) + 1)) : 7;
  const thisKind = kind === 'full' ? 'full' : 'daily';
  job = { state: 'running', kind: thisKind, by, startedAt: now(), finishedAt: '', step: thisKind === 'full' ? 'Reading every mailbox, hold and Recoverable Items folder' : 'Reading every mailbox and hold; re-reading Recoverable Items only where needed', message: '', name: '' };
  const mine = job;
  const historyState = readHistoryState();
  const done = Promise.resolve()
    .then(() => runner({
      kind: thisKind, limit,
      // Without a saved run to compare with, a daily run cannot tell what changed: it reads like a full run.
      prev: thisKind === 'daily' && previous ? rereadInput(previous) : null,
      // The policy history search starts where the last search that worked ended (at most 90 days back).
      audit: { operations: AUDIT_OPERATIONS, days: auditDays, policyOperations: POLICY_OPERATIONS, policyStart: auditWindow(historyState.state).start },
    }))
    .then(result => {
      if (job !== mine) return;
      if (!result || result.ok === false || !result.report) {
        Object.assign(job, { state: 'error', finishedAt: now(), step: 'Failed', message: clip(result?.message || result?.label || 'The read did not return a report.', 2000) });
        return;
      }
      const at = now();
      const summary = summarizeRun(result.report, { kind: thisKind, at, seconds: result.seconds ?? null, account: result.account || '', by, previous });
      summary.comparedWith = previous ? runFileName(previous.kind, previous.at) : '';
      summary.changes = diffRuns(previous, summary);
      const saved = saveRun(summary);
      if (!saved.ok) { Object.assign(job, { state: 'error', finishedAt: at, step: 'Failed', message: saved.message }); return; }
      // History: compared with the last verified state on the PC, not with the last run (lib/holds-history.js).
      const history = historyState.ok ? recordHistory({ prior: historyState.state, result, summary, at }) : { ok: false, message: `History NOT saved: ${historyState.message}` };
      const high = summary.changes.filter(c => c.severity === 'high').length;
      Object.assign(job, { state: 'done', finishedAt: at, step: 'Done', name: saved.name, message: `Saved ${saved.name} to ${saved.where}: ${summary.counts.mailboxes} mailboxes, ${summary.changes.length} change${summary.changes.length === 1 ? '' : 's'}${previous ? '' : ' (first saved run: this is the baseline)'}${high ? `, ${high} high` : ''}. ${history.ok ? `History: ${history.added} new entr${history.added === 1 ? 'y' : 'ies'}${history.withheld ? ` (${history.withheld} with details withheld: text shaped like a secret)` : ''}.` : history.message}` });
    })
    .catch(error => {
      if (job !== mine) return;
      Object.assign(job, { state: 'error', finishedAt: now(), step: 'Failed', message: clip(error?.message || String(error), 2000) });
    });
  return { started: true, job: holdsJob(), done };
}

// ------------------------------------------------------------------ Schedule
/** Check every few minutes; start the day's run when it is due and someone is signed in. Returns a stop function. */
export function startHoldsScheduler({ getRunner, everyMs = 5 * 60 * 1000, log = () => {} }) {
  const tick = async () => {
    const { schedule, state } = loadSchedule();
    const lastFull = listRuns().value.find(r => r.kind === 'full');
    const due = dueRun(schedule, { lastScheduledDate: state.lastScheduledDate || '', lastFullAt: lastFull?.at || '' });
    if (!due || job.state === 'running') return;
    const runner = await getRunner();
    if (!runner) {
      saveSchedule(null, { lastScheduledDate: due.date, lastResult: 'missed', lastMessage: 'Not run: nobody was signed in to Exchange 360. Sign in, then use Run and save, or wait for tomorrow.', lastAt: new Date().toISOString() });
      log('holds.schedule', { result: 'missed' });
      return;
    }
    saveSchedule(null, { lastScheduledDate: due.date, lastResult: 'running', lastMessage: `Started a ${due.kind} run.`, lastAt: new Date().toISOString() });
    const started = startHoldsRun({ kind: due.kind, limit: due.kind === 'full' ? schedule.fullLimit : schedule.dailyLimit, by: 'schedule', runner });
    await started.done;
    const j = holdsJob();
    saveSchedule(null, { lastResult: j.state === 'done' ? 'saved' : 'failed', lastMessage: j.message, lastAt: new Date().toISOString() });
    log('holds.schedule', { result: j.state, kind: due.kind });
  };
  const timer = setInterval(() => { tick().catch(error => log('holds.schedule', { result: 'error', message: clip(error.message) })); }, everyMs);
  timer.unref?.();
  return () => clearInterval(timer);
}

export function scheduleView() {
  const { schedule, state } = loadSchedule();
  return { schedule, state, next: nextRunWords(schedule, { lastScheduledDate: state.lastScheduledDate || '' }) };
}

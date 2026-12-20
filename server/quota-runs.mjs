// Mailbox storage and quotas: saved runs on the PC, one run at a time, and the weekly schedule.
//
// Where: the quota-runs folder inside the snapshots folder (%USERPROFILE%\Ex360-snapshots\quota-runs on the PC,
// /snapshots/quota-runs in the container). One JSON file per run (never rewritten), history.jsonl (one line per store
// per run, only ever added to) for the trend, and schedule.json. Nothing is written to the tenant. A run whose file
// contains text shaped like a secret is refused and never stored.
// The schedule runs inside Exchange 360 with the most recently used sign-in, so it runs only while the container is
// running and someone is signed in (a rebuild or restart signs everyone out). A missed week runs at the next sign-in.
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync, renameSync, appendFileSync, openSync, readSync, closeSync } from 'node:fs';
import path from 'node:path';
import { snapshotDir, snapshotHostDir } from './snapshots.mjs';
import { secretsIn } from '../lib/snapshot-diff.js';
import { clip } from '../lib/logsafe.js';
import { summarizeRun, historyLines, runFileName, parseRunName, isRunName, cleanSchedule, dueRun, nextRunWords, DEFAULT_SCHEDULE } from '../lib/quotas.js';

export const quotaDir = () => path.join(snapshotDir(), 'quota-runs');
export const quotaHostDir = () => `${snapshotHostDir()}\\quota-runs`;
const SCHEDULE_FILE = 'schedule.json';
const HISTORY_FILE = 'history.jsonl';

// ------------------------------------------------------------------ History (added to, never rewritten)
export function readQuotaHistory() {
  let text = '';
  try { text = readFileSync(path.join(quotaDir(), HISTORY_FILE), 'utf8'); } catch (error) {
    if (error.code === 'ENOENT') return { entries: [], bad: 0, problem: '' };
    return { entries: [], bad: 0, problem: `The history could not be read: ${clip(error.message)}` };
  }
  const entries = [];
  let bad = 0;
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { entries.push(JSON.parse(line)); } catch { bad += 1; }
  }
  return { entries, bad, problem: '' };
}
/** Append lines. A last line cut off by a crash is closed with a line break first, so new lines never join it. */
export function appendQuotaHistory(lines) {
  if (!lines.length) return { ok: true, added: 0 };
  const file = path.join(quotaDir(), HISTORY_FILE);
  try {
    mkdirSync(quotaDir(), { recursive: true });
    let lead = '';
    try { const size = statSync(file).size; if (size > 0) { const fd = openSync(file, 'r'); const b = Buffer.alloc(1); readSync(fd, b, 0, 1, size - 1); closeSync(fd); if (b[0] !== 10) lead = '\n'; } } catch (error) { if (error.code !== 'ENOENT') throw error; }
    appendFileSync(file, `${lead}${lines.map(l => JSON.stringify(l)).join('\n')}\n`);
    return { ok: true, added: lines.length };
  } catch (error) {
    return { ok: false, added: 0, message: `Trend history NOT saved: ${clip(error.message)}` };
  }
}

// ------------------------------------------------------------------ Saved runs
export function listQuotaRuns() {
  let names = [];
  try { names = readdirSync(quotaDir()); } catch (error) {
    if (error.code !== 'ENOENT') return { value: [], problem: `The saved runs folder could not be read: ${error.code || error.message}` };
  }
  const value = [];
  for (const name of names) {
    const meta = parseRunName(name);
    if (!meta) continue;
    try { value.push({ ...meta, bytes: statSync(path.join(quotaDir(), name)).size }); } catch { /* removed meanwhile */ }
  }
  value.sort((a, b) => b.at.localeCompare(a.at));
  return { value, problem: '' };
}
export function readQuotaRun(name) {
  if (!isRunName(name)) return { ok: false, message: 'Not a saved run name.' };
  try { return { ok: true, name, run: JSON.parse(readFileSync(path.join(quotaDir(), name), 'utf8')) }; } catch (error) {
    return { ok: false, message: error.code === 'ENOENT' ? 'That saved run is not on this PC any more.' : `The saved run could not be read: ${clip(error.message)}` };
  }
}
export function saveQuotaRun(run) {
  const text = JSON.stringify(run);
  const secrets = secretsIn(text);
  if (secrets.length) return { ok: false, message: `Not saved: the run contains text shaped like a secret (${secrets.slice(0, 3).join(', ')}).` };
  const name = runFileName(run.at);
  try {
    mkdirSync(quotaDir(), { recursive: true });
    const tmp = path.join(quotaDir(), `.${name}.tmp`);
    writeFileSync(tmp, text);
    renameSync(tmp, path.join(quotaDir(), name));
  } catch (error) { return { ok: false, message: `Not saved: ${clip(error.message)}` }; }
  return { ok: true, name, where: quotaHostDir() };
}

export function loadQuotaSchedule() {
  try {
    const raw = JSON.parse(readFileSync(path.join(quotaDir(), SCHEDULE_FILE), 'utf8'));
    return { schedule: cleanSchedule(raw.schedule || {}), state: raw.state || {} };
  } catch { return { schedule: { ...DEFAULT_SCHEDULE }, state: {} }; }
}
export function saveQuotaSchedule(schedule, state) {
  const current = loadQuotaSchedule();
  const body = { schedule: schedule ? cleanSchedule(schedule) : current.schedule, state: { ...current.state, ...(state || {}) } };
  try {
    mkdirSync(quotaDir(), { recursive: true });
    const tmp = path.join(quotaDir(), `.${SCHEDULE_FILE}.tmp`);
    writeFileSync(tmp, JSON.stringify(body, null, 2));
    renameSync(tmp, path.join(quotaDir(), SCHEDULE_FILE));
    return { ok: true, ...body };
  } catch (error) { return { ok: false, message: `The schedule was not saved: ${clip(error.message)}`, ...body }; }
}
export function quotaScheduleView() {
  const { schedule, state } = loadQuotaSchedule();
  return { schedule, state, next: nextRunWords(schedule, { lastScheduledDate: state.lastScheduledDate || '' }) };
}

// ------------------------------------------------------------------ One run at a time
let job = { state: 'none' };
export const quotaJob = () => ({ ...job });

/** Start a saved run. `runner()` resolves to { ok, shaped, seconds, account } or { ok: false, message }. */
export function startQuotaRun({ by = 'you', runner, now = () => new Date().toISOString() }) {
  if (job.state === 'running') return { started: false, job: quotaJob() };
  job = { state: 'running', by, startedAt: now(), finishedAt: '', step: 'Reading every mailbox, archive and Recoverable Items size', message: '', name: '' };
  const mine = job;
  const done = Promise.resolve()
    .then(() => runner())
    .then(result => {
      if (job !== mine) return;
      if (!result || result.ok === false || !result.shaped) {
        Object.assign(job, { state: 'error', finishedAt: now(), step: 'Failed', message: clip(result?.message || result?.label || 'The read did not return mailbox sizes.', 2000) });
        return;
      }
      const at = now();
      const run = summarizeRun(result.shaped, { at, seconds: result.seconds ?? null, account: result.account || '', by });
      const saved = saveQuotaRun(run);
      if (!saved.ok) { Object.assign(job, { state: 'error', finishedAt: at, step: 'Failed', message: saved.message }); return; }
      const history = appendQuotaHistory(historyLines(run));
      const c = run.counts;
      Object.assign(job, { state: 'done', finishedAt: at, step: 'Done', name: saved.name, message: `Saved ${saved.name} to ${saved.where}: ${c.mailboxes} mailboxes, ${c.stores} stores, ${c.problems} at or over a quota tier${c.unknown ? `, ${c.unknown} not read` : ''}${run.reads.length ? `, ${run.reads.length} read${run.reads.length === 1 ? '' : 's'} failed` : ''}. ${history.ok ? `Trend: ${history.added} sizes added.` : history.message}` });
    })
    .catch(error => {
      if (job !== mine) return;
      Object.assign(job, { state: 'error', finishedAt: now(), step: 'Failed', message: clip(error?.message || String(error), 2000) });
    });
  return { started: true, job: quotaJob(), done };
}

// ------------------------------------------------------------------ Schedule
/** Check every few minutes; start the week's run when it is due and someone is signed in. Returns a stop function. */
export function startQuotaScheduler({ getRunner, everyMs = 5 * 60 * 1000, log = () => {} }) {
  const tick = async () => {
    const { schedule, state } = loadQuotaSchedule();
    const last = listQuotaRuns().value[0];
    const due = dueRun(schedule, { lastScheduledDate: state.lastScheduledDate || '', lastSavedAt: last?.at || '' });
    if (!due || job.state === 'running') return;
    if (due.catchUp && state.lastCatchUpDate === due.date) return; // One catch-up try a day, so a failing read is not retried every 5 minutes.
    const runner = await getRunner();
    if (!runner) {
      // A catch-up waits quietly for the next sign-in; the scheduled day is marked missed once.
      if (due.catchUp) return;
      saveQuotaSchedule(null, { lastScheduledDate: due.date, lastResult: 'missed', lastMessage: 'Not run: nobody was signed in to Exchange 360. It runs at the next sign-in, or select Run and save now.', lastAt: new Date().toISOString() });
      log('quotas.schedule', { result: 'missed' });
      return;
    }
    saveQuotaSchedule(null, { ...(due.catchUp ? { lastCatchUpDate: due.date } : { lastScheduledDate: due.date }), lastResult: 'running', lastMessage: due.catchUp ? 'Started a catch-up run (the last saved run was more than 7 days old).' : 'Started the weekly run.', lastAt: new Date().toISOString() });
    const started = startQuotaRun({ by: due.catchUp ? 'schedule (catch-up)' : 'schedule', runner });
    await started.done;
    const j = quotaJob();
    saveQuotaSchedule(null, { lastResult: j.state === 'done' ? 'saved' : 'failed', lastMessage: j.message, lastAt: new Date().toISOString() });
    log('quotas.schedule', { result: j.state, catchUp: due.catchUp });
  };
  const timer = setInterval(() => { tick().catch(error => log('quotas.schedule', { result: 'error', message: clip(error.message) })); }, everyMs);
  timer.unref?.();
  return () => clearInterval(timer);
}

// Organization > Mailboxes > Mailbox storage and quotas, and Weekly storage runs (owner, 2026-12-13: "track how much of
// each mailbox is being used vs. what their quota is ... run weekly ... Saturday evening ... *all* mailboxes that can
// possibly run out of space"). Pure functions only (no fs, no network), so the page, the server and the tests share them.
//
// Every place that has its own quota is one row ("store"): the mailbox itself, its Recoverable Items folder, the archive
// and the archive's Recoverable Items folder, for user, shared, room, equipment, Microsoft 365 group, public folder and
// inactive mailboxes. Soft-deleted mailboxes are not listed: they take no mail and are purged after 30 days.
//
// Column names follow the Microsoft 365 admin center > Reports > Usage > Exchange > Mailbox usage report, checked live
// on 2026-12-13 (Choose columns): Username, Display name, Recipient type, Item count, Storage used (MB), Issue warning
// quota (MB), Prohibit send quota (MB), Prohibit send/receive quota (MB), Recoverable Item Quota (MB), Quota status.
// Store, Archive quota (MB), % used and Change since last run (MB) are not portal columns: that report has one row per
// user mailbox only, so they are needed to show every store and the trend.
import { bytesOf, sizeWords } from './holds.js';

export { sizeWords };
const arr = v => (Array.isArray(v) ? v : v == null ? [] : [v]);
const low = v => String(v ?? '').trim().toLowerCase();
const bare = v => low(v).replace(/[{}-]/g, '');
const EMPTY_GUID = '00000000000000000000000000000000';

export const STORES = { primary: 'Mailbox', recoverable: 'Recoverable Items', archive: 'Archive', archiveRecoverable: 'Archive Recoverable Items' };
export const STORE_ORDER = ['primary', 'recoverable', 'archive', 'archiveRecoverable'];
// An auto-expanding archive grows in auxiliary archives up to 1.5 TB (Microsoft Learn, autoexpanding archiving).
export const AUTO_EXPANDING_LIMIT = 1.5 * 1024 ** 4;

// Quota status words. "Good (under limits)" was seen live in the Mailbox usage report table on 2026-12-13; "Warning
// issued", "Send prohibited" and "Send/receive prohibited" were seen live as that report's chart labels the same day.
export const STATUS = {
  good: { words: 'Good (under limits)', tone: 'ok', rank: 4 },
  warning: { words: 'Warning issued', tone: 'medium', rank: 2 },
  send: { words: 'Send prohibited', tone: 'high', rank: 1 },
  sendReceive: { words: 'Send/receive prohibited', tone: 'high', rank: 0 },
  riFull: { words: 'Full: deleting stops', tone: 'high', rank: 0 },
  archiveFull: { words: 'Full: archiving stops', tone: 'high', rank: 0 },
  unknown: { words: 'Not read', tone: 'info', rank: 3 },
};

export const QUOTA_HEADERS = ['Username', 'Display name', 'Recipient type', 'Store', 'Item count', 'Storage used (MB)', 'Issue warning quota (MB)', 'Prohibit send quota (MB)', 'Prohibit send/receive quota (MB)', 'Recoverable Item Quota (MB)', 'Archive quota (MB)', '% used', 'Quota status', 'Change since last run (MB)'];

// What the PowerShell read runs (shown on the page, so an admin can run the same thing).
export const QUOTA_COMMANDS = [
  'Get-Mailbox -ResultSize Unlimited',
  'Get-Mailbox -GroupMailbox -ResultSize Unlimited',
  'Get-Mailbox -PublicFolder -ResultSize Unlimited',
  'Get-Mailbox -InactiveMailboxOnly -ResultSize Unlimited',
  'Get-EXOMailboxStatistics -ExchangeGuid <each mailbox>   # inactive: Get-MailboxStatistics -IncludeSoftDeletedRecipients',
  'Get-MailboxStatistics -Identity <each mailbox with an archive> -Archive',
  "Get-MailboxLocation -User <each auto-expanding archive> | Where-Object MailboxLocationType -eq 'AuxArchive'",
];

export const READ_WORDS = {
  mailboxes: 'User, shared, room and equipment mailboxes', groupMailboxes: 'Microsoft 365 group mailboxes', publicFolders: 'Public folder mailboxes',
  inactive: 'Inactive mailboxes', stats: 'Mailbox and Recoverable Items sizes', archiveStats: 'Archive sizes', auxArchives: 'Auxiliary archives (auto-expanding)',
};

/** A quota value from Exchange: bytes, 'unlimited', or null when it is missing. */
export function quotaOf(text) {
  if (text == null || text === '') return null;
  if (/unlimited/i.test(String(text))) return 'unlimited';
  const b = bytesOf(text);
  return Number.isFinite(b) ? b : null;
}
const finite = q => (Number.isFinite(q) ? q : null);
export const mb = bytes => (Number.isFinite(bytes) ? Math.round(bytes / 1048576) : null);
export const quotaMb = q => (q === 'unlimited' ? 'Unlimited' : Number.isFinite(q) ? mb(q) : null);

function readOf(exo, name) {
  const c = arr(exo?.commands).find(x => x.name === name);
  if (!c) return { ok: false, rows: [], error: 'Not run' };
  return { ok: c.ok !== false, rows: c.ok === false ? [] : arr(c.value), error: c.error || '' };
}

/** The status of one store, and the limit its % used is measured against. */
export function storeStatus(store, bytes, q) {
  if (!Number.isFinite(bytes)) return { status: 'unknown', limit: null };
  const at = v => Number.isFinite(v) && bytes >= v;
  if (store === 'primary') {
    const limit = finite(q.sendReceive) ?? finite(q.send) ?? finite(q.warn);
    if (at(q.sendReceive)) return { status: 'sendReceive', limit };
    if (at(q.send)) return { status: 'send', limit };
    if (at(q.warn)) return { status: 'warning', limit };
    return { status: 'good', limit };
  }
  if (store === 'recoverable' || store === 'archiveRecoverable') {
    const limit = finite(q.riQuota) ?? finite(q.riWarn);
    if (at(q.riQuota)) return { status: 'riFull', limit };
    if (at(q.riWarn)) return { status: 'warning', limit };
    return { status: 'good', limit };
  }
  // Archive. Auto-expanding: the archive quota is where expansion starts, so it is measured against 1.5 TB.
  if (q.autoExpanding) {
    if (bytes >= AUTO_EXPANDING_LIMIT) return { status: 'archiveFull', limit: AUTO_EXPANDING_LIMIT };
    if (bytes >= 0.9 * AUTO_EXPANDING_LIMIT) return { status: 'warning', limit: AUTO_EXPANDING_LIMIT };
    return { status: 'good', limit: AUTO_EXPANDING_LIMIT };
  }
  const limit = finite(q.archiveQuota) ?? finite(q.archiveWarn);
  if (at(q.archiveQuota)) return { status: 'archiveFull', limit };
  if (at(q.archiveWarn)) return { status: 'warning', limit };
  return { status: 'good', limit };
}

const TYPE_WORDS = { UserMailbox: 'User mailbox', SharedMailbox: 'Shared mailbox', RoomMailbox: 'Room mailbox', EquipmentMailbox: 'Equipment mailbox', GroupMailbox: 'Microsoft 365 group mailbox', PublicFolderMailbox: 'Public folder mailbox', DiscoveryMailbox: 'Discovery mailbox', SchedulingMailbox: 'Scheduling mailbox', TeamMailbox: 'Team mailbox' };
export const typeWords = (t, inactive) => (inactive ? `Inactive mailbox (was ${TYPE_WORDS[t] || t || 'a mailbox'})` : TYPE_WORDS[t] || t || 'Mailbox');

/**
 * Turn the PowerShell 'quotas' read into one row per store. A store whose size was not read has status 'unknown',
 * never Good. Failed reads are listed in `reads` (they mean mailboxes are missing, not that there are none).
 */
export function shapeQuotas(exo) {
  const reads = [];
  const boxes = [];
  for (const [id, inactive] of [['mailboxes', false], ['groupMailboxes', false], ['publicFolders', false], ['inactive', true]]) {
    const r = readOf(exo, id);
    if (!r.ok) reads.push({ id, error: r.error || 'The read failed.' });
    for (const m of r.rows) boxes.push({ ...m, _inactive: inactive || m.IsInactiveMailbox === true });
  }
  const statsRead = readOf(exo, 'stats');
  const archiveRead = readOf(exo, 'archiveStats');
  const auxRead = readOf(exo, 'auxArchives');
  for (const [id, r] of [['stats', statsRead], ['archiveStats', archiveRead], ['auxArchives', auxRead]]) if (!r.ok && r.error !== 'Not run') reads.push({ id, error: r.error || 'The read failed.' });
  const byGuid = rows => new Map(rows.filter(s => s?.ExchangeGuid).map(s => [bare(s.ExchangeGuid), s]));
  const stats = byGuid(statsRead.rows);
  const archives = byGuid(archiveRead.rows);
  const aux = byGuid(auxRead.rows);
  const rows = [];
  const seen = new Set();
  for (const m of boxes) {
    const guid = bare(m.ExchangeGuid);
    if (!guid || seen.has(guid)) continue; // A mailbox listed by two reads is shown once.
    seen.add(guid);
    const q = {
      warn: quotaOf(m.IssueWarningQuota), send: quotaOf(m.ProhibitSendQuota), sendReceive: quotaOf(m.ProhibitSendReceiveQuota),
      riWarn: quotaOf(m.RecoverableItemsWarningQuota), riQuota: quotaOf(m.RecoverableItemsQuota),
      archiveWarn: quotaOf(m.ArchiveWarningQuota), archiveQuota: quotaOf(m.ArchiveQuota), autoExpanding: m.AutoExpandingArchiveEnabled === true,
    };
    const base = {
      guid, name: m.DisplayName || m.Name || '', upn: m.UserPrincipalName || '', email: m.PrimarySmtpAddress || '',
      typeRaw: m.RecipientTypeDetails || '', type: typeWords(m.RecipientTypeDetails, m._inactive), inactive: m._inactive,
      onHold: m.LitigationHoldEnabled === true || arr(m.InPlaceHolds).some(h => h && !String(h).startsWith('-')),
    };
    const st = stats.get(guid);
    const statErr = !statsRead.ok ? statsRead.error : st?.error || (!st ? 'No statistics returned for this mailbox.' : '');
    const hasArchive = /active/i.test(m.ArchiveStatus || '') || (bare(m.ArchiveGuid) && bare(m.ArchiveGuid) !== EMPTY_GUID);
    const ar = archives.get(guid);
    const arErr = !archiveRead.ok ? archiveRead.error : ar?.error || (!ar ? 'No archive statistics returned.' : '');
    const add = (store, bytes, items, error, extra = {}) => {
      const { status, limit } = storeStatus(store, error ? null : bytes, q);
      rows.push({
        ...base, key: `${guid}:${store}`, store, storeWords: STORES[store], items: Number.isFinite(items) ? items : null, bytes: error ? null : finite(bytes),
        warn: store === 'primary' ? q.warn : store === 'archive' ? q.archiveWarn : q.riWarn,
        send: store === 'primary' ? q.send : null, sendReceive: store === 'primary' ? q.sendReceive : null,
        riQuota: store === 'recoverable' || store === 'archiveRecoverable' ? q.riQuota : null,
        archiveQuota: store === 'archive' ? q.archiveQuota : null, autoExpanding: store === 'archive' && q.autoExpanding,
        status, limit, pct: Number.isFinite(limit) && limit > 0 && !error && Number.isFinite(bytes) ? bytes / limit : null, error: error || '', ...extra,
      });
    };
    add('primary', bytesOf(st?.TotalItemSize), Number(st?.ItemCount), statErr);
    add('recoverable', bytesOf(st?.TotalDeletedItemSize), Number(st?.DeletedItemCount), statErr);
    if (hasArchive) {
      const a = aux.get(guid);
      const auxExtra = q.autoExpanding ? { auxArchives: a && !a.error ? Number(a.Count) || 0 : null, auxError: a?.error || (!auxRead.ok ? auxRead.error : '') } : {};
      add('archive', bytesOf(ar?.TotalItemSize), Number(ar?.ItemCount), arErr, auxExtra);
      add('archiveRecoverable', bytesOf(ar?.TotalDeletedItemSize), Number(ar?.DeletedItemCount), arErr);
    }
  }
  rows.sort(compareRows);
  const mailboxes = seen.size;
  const counts = { mailboxes, stores: rows.length, problems: rows.filter(r => ['warning', 'send', 'sendReceive', 'riFull', 'archiveFull'].includes(r.status)).length, unknown: rows.filter(r => r.status === 'unknown').length };
  return { rows, reads, counts };
}

/** Worst status first, then highest % used, then name and store. */
export function compareRows(a, b) {
  return STATUS[a.status].rank - STATUS[b.status].rank || (b.pct ?? -1) - (a.pct ?? -1) || String(a.name).localeCompare(String(b.name)) || STORE_ORDER.indexOf(a.store) - STORE_ORDER.indexOf(b.store);
}

// ------------------------------------------------------------------ Saved runs and the trend
/** File name for a saved run: quota-20261219-020000Z.json */
export function runFileName(at) {
  const d = new Date(at);
  const p = n => String(n).padStart(2, '0');
  return `quota-${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z.json`;
}
const RUN_NAME = /^quota-(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})Z\.json$/;
export function parseRunName(name) {
  const m = RUN_NAME.exec(String(name || ''));
  return m ? { name: m[0], at: `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` } : null;
}
export const isRunName = name => Boolean(parseRunName(name));

/** The saved run: every row, the failed reads, counts and who ran it. */
export function summarizeRun(shaped, { at = new Date().toISOString(), seconds = null, account = '', by = 'you' } = {}) {
  return { version: 1, at, seconds, account, by, counts: shaped.counts, reads: shaped.reads, rows: shaped.rows };
}

/** History lines appended for one run: one per store that was read (a store not read adds nothing, so no false drop). */
export function historyLines(run) {
  return arr(run?.rows).filter(r => Number.isFinite(r.bytes)).map(r => ({ at: run.at, key: r.key, bytes: r.bytes, limit: finite(r.limit) }));
}

/** History entries grouped by store key, oldest first. */
export function trendByKey(entries) {
  const out = {};
  for (const e of arr(entries)) {
    if (!e?.key || !Number.isFinite(e.bytes)) continue;
    (out[e.key] ||= []).push({ at: e.at, bytes: e.bytes, limit: finite(e.limit) });
  }
  for (const list of Object.values(out)) {
    list.sort((a, b) => String(a.at).localeCompare(String(b.at)));
    // One point per run: a run recorded twice keeps its last line.
    for (let i = list.length - 2; i >= 0; i -= 1) if (list[i].at === list[i + 1].at) list.splice(i, 1);
  }
  return out;
}

/**
 * For one store: the change since the run before `at`, the average growth per week over the last 8 points, and an
 * estimate of the weeks until it reaches its limit (only when it is growing). Estimates, never promises.
 */
export function trendFor(points, { at, bytes, limit } = {}) {
  const list = arr(points).filter(p => !at || String(p.at) <= String(at));
  const now = Number.isFinite(bytes) ? { at, bytes } : list[list.length - 1];
  const before = list.filter(p => String(p.at) < String(now?.at ?? '')).pop() || null;
  const change = now && before ? now.bytes - before.bytes : null;
  const recent = [...list.filter(p => String(p.at) < String(now?.at ?? '')).slice(-7), ...(now ? [now] : [])];
  let perWeek = null;
  if (recent.length >= 2) {
    const first = recent[0];
    const last = recent[recent.length - 1];
    const weeks = (Date.parse(last.at) - Date.parse(first.at)) / (7 * 86400000);
    if (weeks > 0) perWeek = (last.bytes - first.bytes) / weeks;
  }
  const weeksToFull = Number.isFinite(limit) && Number.isFinite(now?.bytes) && perWeek > 0 && now.bytes < limit ? (limit - now.bytes) / perWeek : null;
  return { change, perWeek, weeksToFull, points: list, previousAt: before?.at || '' };
}

export function weeksWords(w) {
  if (w == null) return 'Not growing (or not enough saved runs yet)';
  if (w < 1) return 'Under a week at this rate';
  if (w > 520) return 'More than 10 years at this rate';
  return `About ${Math.round(w)} week${Math.round(w) === 1 ? '' : 's'} at this rate`;
}

// ------------------------------------------------------------------ Schedule (weekly)
export const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
export const DAY_WORDS = { Sun: 'Sunday', Mon: 'Monday', Tue: 'Tuesday', Wed: 'Wednesday', Thu: 'Thursday', Fri: 'Friday', Sat: 'Saturday' };
// Owner, 2026-12-13: weekly, Saturday at 6 PM Pacific.
export const DEFAULT_SCHEDULE = { enabled: true, day: 'Sat', time: '18:00', timeZone: 'America/Los_Angeles' };
export const CATCH_UP_DAYS = 7; // When the last saved run is older than this, the next sign-in starts a catch-up run.

export function cleanSchedule(input = {}) {
  const s = { ...DEFAULT_SCHEDULE };
  if (typeof input.enabled === 'boolean') s.enabled = input.enabled;
  if (/^([01]\d|2[0-3]):[0-5]\d$/.test(String(input.time || ''))) s.time = input.time;
  if (DAYS.includes(input.day)) s.day = input.day;
  const tz = String(input.timeZone || '');
  try { if (tz && /^[A-Za-z_+\-/0-9]{1,64}$/.test(tz)) { new Intl.DateTimeFormat('en-US', { timeZone: tz }); s.timeZone = tz; } } catch { /* keep the default */ }
  return s;
}

export function localParts(timeZone, now = Date.now()) {
  const parts = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit', weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(now)).map(x => [x.type, x.value]));
  return { date: `${parts.year}-${parts.month}-${parts.day}`, weekday: parts.weekday, minutes: Number(parts.hour) * 60 + Number(parts.minute) };
}
const minutesOf = time => { const [h, m] = String(time).split(':').map(Number); return h * 60 + m; };

/**
 * Should the scheduler start a run now? null, or { date, catchUp }. The scheduled day is tried once (`lastScheduledDate`
 * is the local date of the last scheduled attempt). A catch-up is due when the last saved run is more than 7 days old,
 * so a Saturday missed because nobody was signed in runs at the next sign-in instead of waiting a week.
 */
export function dueRun(schedule, { now = Date.now(), lastScheduledDate = '', lastSavedAt = '' } = {}) {
  if (!schedule?.enabled) return null;
  const local = localParts(schedule.timeZone, now);
  if (local.weekday === schedule.day && local.minutes >= minutesOf(schedule.time) && lastScheduledDate !== local.date) return { date: local.date, catchUp: false };
  const last = Date.parse(lastSavedAt || '');
  if (Number.isFinite(last) && now - last > CATCH_UP_DAYS * 86400000) return { date: local.date, catchUp: true };
  return null;
}

export function timeWords(time) {
  const [h, m] = String(time).split(':').map(Number);
  return `${((h + 11) % 12) + 1}:${String(m).padStart(2, '0')} ${h < 12 ? 'AM' : 'PM'}`;
}

/** The next scheduled run in words, for the page. */
export function nextRunWords(schedule, { now = Date.now(), lastScheduledDate = '' } = {}) {
  if (!schedule?.enabled) return 'Off';
  const local = localParts(schedule.timeZone, now);
  let ahead = (DAYS.indexOf(schedule.day) - DAYS.indexOf(local.weekday) + 7) % 7;
  if (ahead === 0 && (local.minutes >= minutesOf(schedule.time) || lastScheduledDate === local.date)) ahead = 7;
  const [y, mo, d] = local.date.split('-').map(Number);
  const day = new Date(Date.UTC(y, mo - 1, d + ahead));
  const dateWords = day.toLocaleDateString('en-US', { timeZone: 'UTC', weekday: 'long', month: 'short', day: 'numeric', year: 'numeric' });
  return `${dateWords} at ${timeWords(schedule.time)} (${schedule.timeZone})`;
}

// ------------------------------------------------------------------ Demo (fictional Contoso)
export function demoQuotaExo() {
  const GB = 1024 ** 3;
  const size = b => `${(b / GB).toFixed(2)} GB (${Math.round(b).toLocaleString('en-US')} bytes)`;
  const box = (name, type, guid, extra = {}) => ({
    DisplayName: name, UserPrincipalName: `${name.toLowerCase().replace(/\s+/g, '.')}@contoso.com`, PrimarySmtpAddress: `${name.toLowerCase().replace(/\s+/g, '.')}@contoso.com`,
    RecipientTypeDetails: type, ExchangeGuid: guid, ArchiveStatus: 'None', ArchiveGuid: '00000000-0000-0000-0000-000000000000', AutoExpandingArchiveEnabled: false,
    IssueWarningQuota: size(98 * GB), ProhibitSendQuota: size(99 * GB), ProhibitSendReceiveQuota: size(100 * GB),
    RecoverableItemsWarningQuota: size(20 * GB), RecoverableItemsQuota: size(30 * GB), ArchiveWarningQuota: size(90 * GB), ArchiveQuota: size(100 * GB),
    LitigationHoldEnabled: false, InPlaceHolds: [], ...extra,
  });
  const g = n => `0000000${n}-0000-4000-8000-00000000000${n}`;
  const mailboxes = [
    box('Megan Bowen', 'UserMailbox', g(1), { ArchiveStatus: 'Active', AutoExpandingArchiveEnabled: true, LitigationHoldEnabled: true, RecoverableItemsWarningQuota: size(90 * GB), RecoverableItemsQuota: size(100 * GB) }),
    box('Alex Wilber', 'UserMailbox', g(2)),
    box('Sales', 'SharedMailbox', g(3), { IssueWarningQuota: size(49 * GB), ProhibitSendQuota: size(49.5 * GB), ProhibitSendReceiveQuota: size(50 * GB), ArchiveStatus: 'Active' }),
    box('Conference Room 1', 'RoomMailbox', g(4), { IssueWarningQuota: size(49 * GB), ProhibitSendQuota: size(49.5 * GB), ProhibitSendReceiveQuota: size(50 * GB) }),
  ];
  const groups = [box('Project Falcon', 'GroupMailbox', g(5), { IssueWarningQuota: size(49 * GB), ProhibitSendQuota: size(49.5 * GB), ProhibitSendReceiveQuota: size(50 * GB) })];
  const inactive = [box('Isaiah Langer', 'UserMailbox', g(6), { IsInactiveMailbox: true, LitigationHoldEnabled: true, RecoverableItemsWarningQuota: size(90 * GB), RecoverableItemsQuota: size(100 * GB) })];
  const st = (n, total, items, deleted, dItems) => ({ ExchangeGuid: g(n), TotalItemSize: size(total * GB), ItemCount: items, TotalDeletedItemSize: size(deleted * GB), DeletedItemCount: dItems });
  return {
    ok: true,
    commands: [
      { ok: true, name: 'mailboxes', value: mailboxes },
      { ok: true, name: 'groupMailboxes', value: groups },
      { ok: true, name: 'publicFolders', value: [] },
      { ok: true, name: 'inactive', value: inactive },
      { ok: true, name: 'stats', value: [st(1, 71.4, 182340, 92.4, 40211), st(2, 12.1, 30122, 1.3, 2210), st(3, 49.6, 99311, 4.1, 8812), st(4, 0.4, 1290, 0.01, 12), st(5, 22.9, 41003, 0.8, 1310), st(6, 18.2, 51200, 26.5, 9100)] },
      { ok: true, name: 'archiveStats', value: [{ ExchangeGuid: g(1), TotalItemSize: size(184.3 * GB), ItemCount: 402113, TotalDeletedItemSize: size(3.2 * GB), DeletedItemCount: 1800 }, { ExchangeGuid: g(3), TotalItemSize: size(91.5 * GB), ItemCount: 201004, TotalDeletedItemSize: size(0.2 * GB), DeletedItemCount: 100 }] },
      { ok: true, name: 'auxArchives', value: [{ ExchangeGuid: g(1), Count: 1 }] },
    ],
  };
}

/** Demo history: four weekly runs before `at`, growing, so the trend column and flyout have something to show. */
export function demoHistory(rows, at = new Date().toISOString()) {
  const out = [];
  const week = 7 * 86400000;
  for (let i = 4; i >= 1; i -= 1) {
    const when = new Date(Date.parse(at) - i * week).toISOString();
    for (const r of arr(rows)) if (Number.isFinite(r.bytes)) out.push({ at: when, key: r.key, bytes: Math.max(0, Math.round(r.bytes * (1 - 0.012 * i))), limit: finite(r.limit) });
  }
  return out;
}

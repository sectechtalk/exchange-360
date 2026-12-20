// Holds and recovery: saved runs, the daily diff, and the schedule (decided 2026-11-30: "Baseline, daily diff, weekly full").
//
//   - Every saved run is a compact summary of the report (one entry per mailbox, deleted user, deleted group, policy and
//     case hold), stored as a file on the PC. The first one is the baseline.
//   - A daily run reads every mailbox and hold again (fast), re-reads Recoverable Items subfolders only for the mailboxes
//     that need it, and is compared with the last saved run: holds removed or added, new deletions with days left,
//     mailboxes near their Recoverable Items quota, growth, and who changed it from the unified audit log.
//   - A weekly full run re-reads the Recoverable Items subfolders for every mailbox.
// Pure functions only (no fs, no network), so the page, the server and the tests share them.
import { sizeWords, SOFT_DELETE_DAYS } from './holds.js';

export const RUN_KINDS = { daily: 'Daily (fast)', full: 'Weekly full' };
export const QUOTA_WARN = 0.8; // Recoverable Items at or above 80% of its quota.
export const GROWTH_WARN = 0.1; // Recoverable Items grew more than 10% since the last run.
export const FULL_EVERY_DAYS = 7; // A daily run becomes a full run when the last full run is older than this.
export const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
export const DAY_WORDS = { Sun: 'Sunday', Mon: 'Monday', Tue: 'Tuesday', Wed: 'Wednesday', Thu: 'Thursday', Fri: 'Friday', Sat: 'Saturday' };
export const REREAD_RULES = [
  'Every inactive mailbox',
  'Recoverable Items at or above 80% of its quota',
  'Recoverable Items grew more than 10% since the last saved run',
  'A hold was added, or litigation hold turned on, since the last saved run',
  'A mailbox that was not in the last saved run and has a hold',
];

// Hold-related changes searched in the unified audit log (Search-UnifiedAuditLog -Operations). The names are the cmdlet
// names Exchange and Purview record as the Operation; taken from Learn, not yet confirmed in a live audit search.
// They live here (not in the PowerShell script) because that script holds reads only.
export const AUDIT_OPERATIONS = [
  'Set-Mailbox', 'Remove-Mailbox', 'Undo-SoftDeletedMailbox', 'New-MailboxRestoreRequest',
  'New-RetentionCompliancePolicy', 'Set-RetentionCompliancePolicy', 'Remove-RetentionCompliancePolicy',
  'New-RetentionComplianceRule', 'Set-RetentionComplianceRule', 'Remove-RetentionComplianceRule',
  'New-CaseHoldPolicy', 'Set-CaseHoldPolicy', 'Remove-CaseHoldPolicy',
  'New-CaseHoldRule', 'Set-CaseHoldRule', 'Remove-CaseHoldRule',
  'Set-ComplianceCase', 'Remove-ComplianceCase', 'Invoke-HoldRemovalAction', 'New-ComplianceSearchAction',
];
// Set-Mailbox is recorded for every mailbox change; only these parameters matter for holds and recovery.
export const HOLD_PARAMETERS = ['LitigationHoldEnabled', 'LitigationHoldDuration', 'LitigationHoldOwner', 'RetentionHoldEnabled', 'ElcProcessingDisabled', 'SingleItemRecoveryEnabled', 'RetainDeletedItemsFor', 'RemoveDelayHoldApplied', 'RemoveDelayReleaseHoldApplied', 'InactiveMailbox', 'ExcludeFromAllOrgHolds', 'ExcludeFromOrgHolds', 'RemoveOrphanedHolds', 'RetentionPolicy', 'RecoverableItemsQuota', 'RecoverableItemsWarningQuota'];

const arr = v => (Array.isArray(v) ? v : v == null ? [] : [v]);
const low = v => String(v ?? '').trim().toLowerCase();
const bare = v => low(v).replace(/[{}-]/g, '');
const holdLabel = h => `${h.name || `Unnamed ${String(h.kind || 'hold').toLowerCase()}`}${h.case ? ` (case ${h.case})` : ''}`;

/** File name for a saved run: holds-20261130-170855Z-daily.json */
export function runFileName(kind, at) {
  const d = new Date(at);
  const p = n => String(n).padStart(2, '0');
  return `holds-${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z-${kind === 'full' ? 'full' : 'daily'}.json`;
}
const RUN_NAME = /^holds-(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})Z-(daily|full)\.json$/;
export function parseRunName(name) {
  const m = RUN_NAME.exec(String(name || ''));
  if (!m) return null;
  return { name: m[0], at: `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`, kind: m[7] };
}
export const isRunName = name => Boolean(parseRunName(name));

/**
 * The compact summary that is saved. One entry per mailbox keyed by ExchangeGuid. `previous` (the last saved summary)
 * carries Recoverable Items subfolders forward for mailboxes this run did not re-read, with the date they were read.
 */
export function summarizeRun(report, { kind = 'daily', at = new Date().toISOString(), seconds = null, account = '', by = 'you', previous = null } = {}) {
  const mailboxes = {};
  const prevBoxes = previous?.mailboxes || {};
  for (const r of arr(report?.rows)) {
    const key = bare(r.exchangeGuid) || low(r.email) || low(r.dn);
    if (!key) continue;
    const folders = r.folders ? { total: r.folders.total ?? null, parts: r.folders.parts || null } : null;
    const carried = !folders && prevBoxes[key]?.folders ? prevBoxes[key] : null;
    mailboxes[key] = {
      name: r.displayName || '', email: r.email || '', upn: r.upn || '', dn: r.dn || '', type: r.type || '', state: r.state,
      lit: Boolean(r.litigation), tag: Boolean(r.tagHold), delay: Boolean(r.delayHold || r.delayReleaseHold),
      holds: arr(r.holds).map(h => ({ value: h.value, label: holdLabel(h), keeps: h.keeps !== false })),
      excluded: arr(r.excluded).map(h => ({ value: h.value, label: holdLabel(h) })),
      org: arr(r.orgHolds).length, onHold: Boolean(r.onHold), holdUnknown: Boolean(r.holdUnknown),
      deleted: Number.isFinite(r.deletedBytes) ? r.deletedBytes : null, quota: Number.isFinite(r.quotaBytes) ? r.quotaBytes : null,
      folders: folders || carried?.folders || null, foldersAt: folders ? at : carried?.foldersAt || '',
      deletedAt: r.deletedAt || '', daysLeft: r.daysLeft ?? null,
    };
  }
  const plan = report?.plan || null;
  return carryFailed(previous, {
    kind: kind === 'full' ? 'full' : 'daily', at, seconds, account, by,
    counts: {
      mailboxes: Object.keys(mailboxes).length,
      onHold: Object.values(mailboxes).filter(m => m.onHold).length,
      holdUnknown: Object.values(mailboxes).filter(m => m.holdUnknown).length,
      inactive: Object.values(mailboxes).filter(m => m.state === 'inactive').length,
      softDeleted: Object.values(mailboxes).filter(m => m.state === 'softDeleted').length,
      deletedUsers: arr(report?.deletedUsers).length, deletedGroups: arr(report?.deletedGroups).length,
      foldersRead: plan ? arr(plan.read).length : Object.values(mailboxes).filter(m => m.foldersAt === at).length,
      findings: arr(report?.findings).length,
    },
    reread: plan?.reasons || null,
    mailboxes,
    orgHolds: arr(report?.orgHolds).map(h => ({ value: h.value, label: holdLabel(h) })),
    policies: arr(report?.policies).map(p => ({ guid: bare(p.guid), name: p.name, enabled: p.enabled !== false })),
    caseHolds: arr(report?.caseHolds).map(h => ({ guid: bare(h.guid), name: h.name, case: h.case || '', enabled: h.enabled !== false, type: h.caseType || '' })),
    deletedUsers: arr(report?.deletedUsers).map(u => ({ id: u.id, name: u.name, upn: u.upn || u.mail || '', deletedAt: u.deletedAt, daysLeft: u.daysLeft })),
    deletedGroups: arr(report?.deletedGroups).map(g => ({ id: g.id, name: g.name, mail: g.mail || '', deletedAt: g.deletedAt, daysLeft: g.daysLeft })),
    reads: arr(report?.reads).filter(r => !r.ok).map(r => ({ id: r.id, error: r.error })),
    audit: report?.auditRows ? holdAuditRows(report.auditRows) : arr(report?.audit),
    // Policy and hold cmdlets from the audit log, for the history (lib/holds-history.js historyFromAudit).
    policyAudit: report?.policyAuditRows ? holdAuditRows(report.policyAuditRows) : arr(report?.policyAudit),
    auditRead: Boolean(report?.auditRows),
    auditTruncated: arr(report?.auditRows).length >= AUDIT_LIMIT,
  });
}

// Which part of a saved run each read fills. A read that failed must not look like everything it returns was deleted.
export const READ_PARTS = {
  mailboxes: 'Active mailboxes', groupMailboxes: 'Group mailboxes', inactive: 'Inactive mailboxes', softDeleted: 'Soft-deleted mailboxes',
  stats: 'Recoverable Items sizes', org: 'Organization-wide holds', retentionPolicies: 'Retention policies', caseHolds: 'eDiscovery holds',
  cases: 'eDiscovery cases', premiumCases: 'eDiscovery Premium cases',
  deletedUsers: 'Deleted users', deletedGroups: 'Deleted groups',
};
const STATE_OF_READ = { mailboxes: 'active', groupMailboxes: 'group', inactive: 'inactive', softDeleted: 'softDeleted' };
// Said on every warning built from a value kept from an earlier run (its read failed in this run).
const KEPT_WORDS = ' From an earlier saved run: the read failed in this run, so the days left are counted from the deletion date and not confirmed. Check Entra or Exchange before the deadline.';
export const AUDIT_LIMIT = 5000; // Search-UnifiedAuditLog -ResultSize in the saved-run read.

/**
 * When a read failed in this run, keep what the last saved run had for that part (marked carried), so the comparison
 * shows no false deletions and the next run is not compared with a hole. `carried` lists the reads filled this way.
 */
export function carryFailed(previous, summary) {
  const failed = new Set(arr(summary.reads).map(r => r.id).filter(id => READ_PARTS[id]));
  summary.carried = [];
  const read = id => !failed.has(id);
  // Which case types the saved eDiscovery hold list really covers. It travels with the list whenever the list is kept.
  summary.caseHoldsCover = { standard: read('caseHolds') && read('cases'), premium: read('caseHolds') && read('cases') && read('premiumCases') };
  if (!failed.size || !previous) return summary;
  // A part is only "kept" when the last run had real values for it: it read it, or kept it from a run that did. A part
  // the last run could not read either stays a hole, so the next good run starts from it instead of reporting
  // everything in it as created.
  const hole = new Set(arr(previous.reads).map(r => r.id).filter(id => !arr(previous.carried).includes(id)));
  const carry = ids => summary.carried.push(...ids.filter(id => !hole.has(id)));
  // A mailbox can move between kinds (active to soft-deleted or inactive, inactive back to active), so when any mailbox
  // read failed, every mailbox of the last run that is missing now is kept, not just those of the failed kind. It is
  // compared again by the next run whose mailbox reads all work, so a real removal is reported then, not lost.
  const mailboxReadsFailed = Object.keys(STATE_OF_READ).filter(id => failed.has(id));
  if (mailboxReadsFailed.length) {
    for (const [key, m] of Object.entries(previous.mailboxes || {})) if (!summary.mailboxes[key]) summary.mailboxes[key] = m.state === 'softDeleted' ? { ...m, ...countDown(m, summary.at), carried: true } : { ...m, carried: true };
    carry(mailboxReadsFailed);
  }
  if (failed.has('stats')) {
    for (const [key, m] of Object.entries(summary.mailboxes)) if (m.deleted == null && previous.mailboxes?.[key]) m.deleted = previous.mailboxes[key].deleted ?? null;
    carry(['stats']);
  }
  // eDiscovery holds are read case by case. When the hold read itself failed (a failed standard case read fails it
  // too), every hold of the last run is kept. When only the Premium case read failed, the standard holds read now are
  // real; only Premium holds, and older saved holds whose case type was never recorded, are kept from the last run.
  // A hold read in this run is never dropped (a Premium case can also be in the standard list).
  if (failed.has('caseHolds') || failed.has('cases')) {
    summary.caseHolds = arr(previous.caseHolds).map(h => ({ ...h, carried: true }));
    summary.caseHoldsCover = holdsCover(previous);
    carry(['caseHolds', 'cases', 'premiumCases'].filter(id => failed.has(id)));
  } else if (failed.has('premiumCases')) {
    const now = new Set(summary.caseHolds.map(h => h.guid || h.name));
    const keep = arr(previous.caseHolds).filter(h => h.type !== 'standard' && !now.has(h.guid || h.name));
    summary.caseHolds = [...summary.caseHolds, ...keep.map(h => ({ ...h, carried: true }))];
    summary.caseHoldsCover = { standard: true, premium: holdsCover(previous).premium };
    carry(['premiumCases']);
  }
  for (const [id, part] of [['org', 'orgHolds'], ['retentionPolicies', 'policies'], ['deletedUsers', 'deletedUsers'], ['deletedGroups', 'deletedGroups']]) {
    if (!failed.has(id)) continue;
    // Kept deletions count down from their deletion date to this run's time, so a deadline never stands still.
    summary[part] = part === 'deletedUsers' || part === 'deletedGroups' ? arr(previous[part]).map(x => ({ ...x, ...countDown(x, summary.at), carried: true })) : arr(previous[part]);
    carry([id]);
  }
  const boxes = Object.values(summary.mailboxes);
  Object.assign(summary.counts, {
    mailboxes: boxes.length, onHold: boxes.filter(m => m.onHold).length, holdUnknown: boxes.filter(m => m.holdUnknown).length, inactive: boxes.filter(m => m.state === 'inactive').length,
    softDeleted: boxes.filter(m => m.state === 'softDeleted').length, deletedUsers: arr(summary.deletedUsers).length, deletedGroups: arr(summary.deletedGroups).length,
  });
  return summary;
}

/**
 * The counts line of a saved run in words: a count whose read failed says "not read", or "kept from an earlier run"
 * when the last run's value was carried; totals that may be missing mailboxes say "at least".
 */
export function runCountsWords(run = {}) {
  const c = run.counts || {};
  const failed = new Set(arr(run.reads).map(r => r.id));
  const carried = new Set(arr(run.carried));
  const part = (id, n, label) => (!failed.has(id) ? `${n ?? 0} ${label}` : carried.has(id) ? `${n ?? 0} ${label} (kept from an earlier run)` : `${label} not read`);
  const boxFailed = Object.keys(STATE_OF_READ).filter(id => failed.has(id));
  const total = n => (boxFailed.some(id => !carried.has(id)) ? `at least ${n ?? 0}` : `${n ?? 0}`);
  const keptNote = boxFailed.some(id => carried.has(id)) ? ' (some kept from an earlier run)' : '';
  return `${total(c.mailboxes)} mailboxes${keptNote}, ${total(c.onHold)} on hold, ${c.holdUnknown ? `${c.holdUnknown} hold status unknown, ` : ''}${part('inactive', c.inactive, 'inactive')}, ${part('softDeleted', c.softDeleted, 'soft-deleted')}, ${part('deletedUsers', c.deletedUsers, 'deleted users')}.`;
}

/** Which case types a saved hold list covers; worked out from its reads for runs saved before this was recorded. */
export function holdsCover(summary) {
  if (!summary) return { standard: false, premium: false };
  if (summary.caseHoldsCover) return summary.caseHoldsCover;
  const failed = new Set(arr(summary.reads).map(r => r.id));
  const has = id => !failed.has(id) || arr(summary.carried).includes(id);
  return { standard: has('caseHolds') && has('cases'), premium: has('caseHolds') && has('cases') && has('premiumCases') };
}

/**
 * Days left for something kept from an earlier run: worked out from its deletion date and this run's time.
 * No deletion date means the deadline is unknown (null), never the old number.
 */
export function countDown(x, at) {
  const deleted = Date.parse(x?.deletedAt || '');
  const now = Date.parse(at || '');
  if (!Number.isFinite(deleted) || !Number.isFinite(now)) return { daysLeft: null, deadlineUnknown: true };
  return { daysLeft: Math.max(0, SOFT_DELETE_DAYS - Math.floor((now - deleted) / 86400000)), deadlineUnknown: false };
}

/** What the PowerShell daily run needs from the last saved run to pick which mailboxes to re-read. */
export function rereadInput(previous) {
  const out = {};
  for (const [key, m] of Object.entries(previous?.mailboxes || {})) {
    out[key] = { b: m.deleted ?? 0, h: [...m.holds.map(h => h.value), ...m.excluded.map(h => h.value)], l: m.lit };
  }
  return out;
}

/** Turn Search-UnifiedAuditLog rows into hold changes; Set-Mailbox only when a hold parameter was set. */
export function holdAuditRows(rows) {
  const keep = new Set(HOLD_PARAMETERS.map(low));
  return arr(rows).map(r => {
    const params = arr(r.Parameters).map(String);
    const relevant = params.filter(x => keep.has(low(x.split('=')[0])));
    // Purview records Parameters as one text value (ParametersText); Exchange as name=value pairs. Id keeps two
    // edits in the same second apart.
    const text = String(r.ParametersText || '').slice(0, 1000);
    return {
      id: String(r.Id || ''), when: String(r.RunDate || r.CreationDate || ''), who: String(r.Caller || r.UserIds || ''), operation: String(r.CmdletName || r.Operations || ''),
      object: String(r.ObjectModified || r.ObjectId || ''), parameters: (low(r.CmdletName || r.Operations) === 'set-mailbox' ? relevant : params).join('; ').slice(0, 600), parametersText: text,
      succeeded: r.Succeeded !== false, setMailbox: low(r.CmdletName || r.Operations) === 'set-mailbox', relevant: relevant.length > 0,
    };
  }).filter(r => !r.setMailbox || r.relevant).sort((a, b) => String(b.when).localeCompare(String(a.when)));
}

// Audit rows that may explain a change on a mailbox: the mailbox named as the object, or the policy or case hold named.
function whoFor(audit, { box, label } = {}) {
  const names = [box?.name, box?.email, box?.upn, box?.dn].map(low).filter(Boolean);
  const policy = low(String(label || '').replace(/ \(case .*\)$/, ''));
  const hits = arr(audit).filter(a => {
    const obj = low(a.object);
    const par = low(a.parameters);
    return (obj && names.some(n => obj === n || obj.endsWith(`/${n}`) || obj.includes(n))) || (policy && !policy.startsWith('unnamed') && (obj.includes(policy) || par.includes(policy)));
  });
  return hits.slice(0, 3).map(a => `${a.who || 'Unknown'} ran ${a.operation}${a.object ? ` on ${a.object}` : ''} (${a.when})`).join('; ');
}

const pct = (a, b) => (Number.isFinite(a) && Number.isFinite(b) && b > 0 ? a / b : null);

/**
 * Compare two saved summaries. Returns changes, newest problems first: { severity, change, object, detail, daysLeft, who }.
 * `prev` null means this is the baseline: only the standing problems (near quota, deletions about to expire) are listed.
 */
export function diffRuns(prev, curr) {
  const out = [];
  const audit = arr(curr?.audit);
  const push = (severity, change, object, detail, extra = {}) => out.push({ severity, change, object, detail, daysLeft: extra.daysLeft ?? null, who: extra.who ?? '' });
  const P = prev?.mailboxes || {};
  const C = curr?.mailboxes || {};
  const nameOf = m => m.name || m.email || m.upn || 'Unnamed mailbox';
  // A part is not compared when its read failed in this run (its last values were carried, so nothing to compare) or
  // failed in the last run without anything to carry (the last run has a hole there).
  const failedNow = new Map(arr(curr?.reads).filter(r => READ_PARTS[r.id]).map(r => [r.id, r.error]));
  const failedBefore = new Set(arr(prev?.reads).map(r => r.id).filter(id => READ_PARTS[id] && !arr(prev?.carried).includes(id)));
  const skip = id => failedNow.has(id) || failedBefore.has(id);
  for (const [id, error] of failedNow) push('medium', 'Not compared: read failed', READ_PARTS[id], `${error || 'The read failed.'} The values from the last saved run were kept for this part.`);
  for (const id of failedBefore) if (!failedNow.has(id)) push('info', 'Not compared: the last run could not read it', READ_PARTS[id], 'This run is the new starting point for this part.');
  if (curr?.auditTruncated) push('medium', 'Audit log search hit its limit', 'Audit log', `${AUDIT_LIMIT} entries were returned, so older changes in this window may be missing from Who changed it.`);
  // Mailboxes the last run could not read (a hole, nothing carried) cannot be called new; each kind is judged on its own read.
  const newSkip = state => Object.entries(STATE_OF_READ).some(([id, st]) => st === state && failedBefore.has(id));
  if (prev && Object.keys(STATE_OF_READ).some(id => failedNow.has(id))) push('info', 'Missing mailboxes checked again next run', 'Mailboxes', 'A mailbox read failed, so mailboxes that are missing this time were kept from the last saved run. The next run whose mailbox reads all work reports any that are really gone.');
  if (prev) {
    for (const [key, c] of Object.entries(C)) {
      const p = P[key];
      if (!p) {
        if (newSkip(c.state)) continue;
        if (c.state === 'inactive') push('high', 'Mailbox became inactive', nameOf(c), 'Kept by its holds. When the last hold ends, it is permanently deleted.', { who: whoFor(audit, { box: c }) });
        else if (c.state === 'softDeleted') push(c.onHold ? 'medium' : 'high', 'Mailbox soft-deleted', nameOf(c), c.onHold ? 'On hold.' : c.holdUnknown ? `Hold status unknown (organization-wide holds not read): treat it as permanently deleted after ${SOFT_DELETE_DAYS} days unless restored.` : `No hold: permanently deleted after ${SOFT_DELETE_DAYS} days unless restored.`, { daysLeft: c.daysLeft, who: whoFor(audit, { box: c }) });
        else if (c.holds.length || c.lit) push('info', 'New mailbox with a hold', nameOf(c), [c.lit ? 'Litigation hold' : '', ...c.holds.map(h => h.label)].filter(Boolean).join('; '));
        continue;
      }
      if (p.state !== c.state) {
        if (c.state === 'inactive') push('high', 'Mailbox became inactive', nameOf(c), `Was ${p.state}. Kept by its holds; when the last hold ends it is permanently deleted.`, { who: whoFor(audit, { box: c }) });
        else if (c.state === 'softDeleted') push(c.onHold ? 'medium' : 'high', 'Mailbox soft-deleted', nameOf(c), c.onHold ? 'On hold.' : c.holdUnknown ? `Hold status unknown (organization-wide holds not read): treat it as permanently deleted after ${SOFT_DELETE_DAYS} days unless restored.` : `No hold: permanently deleted after ${SOFT_DELETE_DAYS} days unless restored.`, { daysLeft: c.daysLeft, who: whoFor(audit, { box: c }) });
        else if (p.state === 'softDeleted' || p.state === 'inactive') push('info', 'Mailbox recovered', nameOf(c), `Was ${p.state}, now ${c.state}.`, { who: whoFor(audit, { box: c }) });
      }
      if (p.lit && !c.lit) push('high', 'Litigation hold turned off', nameOf(c), 'Content it kept can now be purged once no other hold keeps it.', { who: whoFor(audit, { box: c }) });
      if (!p.lit && c.lit) push('info', 'Litigation hold turned on', nameOf(c), '', { who: whoFor(audit, { box: c }) });
      const pv = new Set(p.holds.map(h => h.value));
      const cv = new Set(c.holds.map(h => h.value));
      for (const h of p.holds) if (!cv.has(h.value)) push(h.keeps ? 'high' : 'medium', 'Hold removed', nameOf(c), h.label, { who: whoFor(audit, { box: c, label: h.label }) });
      for (const h of c.holds) if (!pv.has(h.value)) push('info', 'Hold added', nameOf(c), h.label, { who: whoFor(audit, { box: c, label: h.label }) });
      const pe = new Set(p.excluded.map(h => h.value));
      for (const h of c.excluded) if (!pe.has(h.value)) push('high', 'Excluded from an organization-wide policy', nameOf(c), h.label, { who: whoFor(audit, { box: c, label: h.label }) });
      if (p.tag && !c.tag) push('medium', 'Retention label hold ended', nameOf(c), 'No item in the mailbox carries a label that keeps it any more.');
      if (!p.delay && c.delay) push('medium', 'Delay hold started', nameOf(c), 'A hold was removed; content is kept up to 30 more days, then purged.', { who: whoFor(audit, { box: c }) });
      const grew = skip('stats') ? null : Number.isFinite(p.deleted) && p.deleted > 0 && Number.isFinite(c.deleted) ? (c.deleted - p.deleted) / p.deleted : null;
      if (grew != null && grew > GROWTH_WARN) push('medium', 'Recoverable Items grew', nameOf(c), `${sizeWords(p.deleted)} to ${sizeWords(c.deleted)} (+${Math.round(grew * 100)}%).`);
    }
    for (const [key, p] of Object.entries(P)) {
      if (C[key]) continue;
      if (p.state === 'inactive') push('high', 'Inactive mailbox gone', nameOf(p), 'It was recovered, restored into another mailbox, or permanently deleted after its last hold ended.', { who: whoFor(audit, { box: p }) });
      else if (p.state === 'softDeleted') push('medium', 'Soft-deleted mailbox gone', nameOf(p), `Recovered, or permanently deleted (${SOFT_DELETE_DAYS} days passed or it was purged).`, { who: whoFor(audit, { box: p }) });
      else push('medium', 'Mailbox gone', nameOf(p), 'Not in this run at all (not active, inactive or soft-deleted).', { who: whoFor(audit, { box: p }) });
    }
    const po = new Set(arr(prev.orgHolds).map(h => h.value));
    const co = new Set(arr(curr.orgHolds).map(h => h.value));
    if (!skip('org')) for (const h of arr(prev.orgHolds)) if (!co.has(h.value)) push('high', 'Organization-wide hold removed', 'Organization', h.label, { who: whoFor(audit, { label: h.label }) });
    if (!skip('org')) for (const h of arr(curr.orgHolds)) if (!po.has(h.value)) push('info', 'Organization-wide hold added', 'Organization', h.label, { who: whoFor(audit, { label: h.label }) });
    const byGuid = list => new Map(arr(list).map(x => [x.guid || x.name, x]));
    // When Premium cases were not read (now, or by the last run), standard holds are still compared; Premium holds and
    // saved holds with no case type are not, and the ones that could not be compared are listed.
    if (!skip('retentionPolicies')) {
      const pm = byGuid(prev.policies);
      const cm = byGuid(curr.policies);
      for (const [g, x] of pm) {
        const now = cm.get(g);
        if (!now) push('high', 'Retention policy deleted', x.name, '', { who: whoFor(audit, { label: x.name }) });
        else if (x.enabled && !now.enabled) push('high', 'Retention policy turned off', x.name, '', { who: whoFor(audit, { label: x.name }) });
      }
      for (const [g, x] of cm) if (!pm.has(g)) push('info', 'Retention policy created', x.name, '', { who: whoFor(audit, { label: x.name }) });
    }
    // eDiscovery holds: each kind of change needs its own evidence.
    //  Deleted: the saved list has it (read then, or kept from an earlier read) and this run read every case of its type
    //           (both types when its type was never recorded) without finding it.
    //  Turned off: its last real status against a real read now; coverage does not matter.
    //  Created: read now, and the saved list covered its case type.
    // A hold kept in this run (not read now) has no new status and is listed as not compared.
    const pc = holdsCover(prev);
    const cc = holdsCover(curr);
    const covers = (cover, x) => (x.type === 'standard' ? cover.standard : x.type === 'premium' ? cover.premium : cover.standard && cover.premium);
    if (cc.standard) {
      const notCompared = [];
      const pm = byGuid(prev.caseHolds);
      const cm = byGuid(curr.caseHolds);
      const detail = x => (x.case ? `Case ${x.case}` : '');
      for (const [g, x] of pm) {
        const now = cm.get(g);
        if (now?.carried) { notCompared.push(x.name); continue; }
        if (!now) { if (covers(cc, x)) push('high', 'eDiscovery hold deleted', x.name, detail(x), { who: whoFor(audit, { label: x.name }) }); else notCompared.push(x.name); continue; }
        if (x.enabled && !now.enabled) push('high', 'eDiscovery hold turned off', x.name, detail(now), { who: whoFor(audit, { label: x.name }) });
      }
      for (const [g, x] of cm) if (!pm.has(g) && !x.carried && covers(pc, x)) push('info', 'eDiscovery hold created', x.name, detail(x), { who: whoFor(audit, { label: x.name }) });
      const holdFail = ['cases', 'caseHolds'].filter(id => failedNow.has(id));
      if (notCompared.length) push('info', 'eDiscovery holds not compared', [...new Set(notCompared)].join(', '), holdFail.length
        ? `The ${holdFail.map(id => READ_PARTS[id]).join(' and ')} read failed in this run, so every eDiscovery hold was kept from the last saved run and none was compared. They are compared by the next run whose eDiscovery cases and holds reads work.`
        : 'eDiscovery Premium cases were not read in this run, so these holds (in Premium cases, or saved before case types were recorded) were kept from the last saved run: a missing one may be deleted or only unread. They are compared by the next run that reads Premium cases.');
    }
    const pu = new Set(arr(prev.deletedUsers).map(u => u.id));
    if (!skip('deletedUsers')) for (const u of arr(curr.deletedUsers)) if (!pu.has(u.id)) push('medium', 'User deleted', u.name || u.upn, u.upn || '', { daysLeft: u.daysLeft });
    const pg = new Set(arr(prev.deletedGroups).map(g => g.id));
    if (!skip('deletedGroups')) for (const g of arr(curr.deletedGroups)) if (!pg.has(g.id)) push('medium', 'Group deleted', g.name || g.mail, g.mail || '', { daysLeft: g.daysLeft });
  }
  // Standing problems, listed every run (the baseline included).
  for (const c of Object.values(C)) {
    const used = pct(c.deleted, c.quota);
    if (used != null && used >= QUOTA_WARN) push(used >= 0.95 ? 'high' : 'medium', 'Near Recoverable Items quota', nameOf(c), `${sizeWords(c.deleted)} of ${sizeWords(c.quota)} (${Math.round(used * 100)}%). At the quota, deleting stops working for the user.`);
    if (c.state === 'softDeleted' && !c.onHold && c.daysLeft != null && c.daysLeft <= 7) push('high', c.carried && c.daysLeft === 0 ? 'Soft-deleted mailbox may already be purged' : 'Soft-deleted mailbox about to be purged', nameOf(c), `${c.holdUnknown ? 'No hold of its own; organization-wide holds were not read.' : 'No hold keeps it.'}${c.carried ? KEPT_WORDS : ''}`, { daysLeft: c.daysLeft });
    if (c.state === 'softDeleted' && c.carried && c.deadlineUnknown) push('medium', 'Soft-deleted mailbox: deadline unknown', nameOf(c), `Its deletion date was never read, so the days left are unknown.${KEPT_WORDS}`);
  }
  for (const u of arr(curr?.deletedUsers)) {
    if (u.daysLeft != null && u.daysLeft <= 7) push('high', u.carried && u.daysLeft === 0 ? 'Deleted user may already be purged' : 'Deleted user about to be purged', u.name || u.upn, `${u.upn || ''}${u.carried ? KEPT_WORDS : ''}`.trim(), { daysLeft: u.daysLeft });
    else if (u.carried && u.deadlineUnknown) push('medium', 'Deleted user: deadline unknown', u.name || u.upn, `Its deletion date was never read, so the days left are unknown.${KEPT_WORDS}`);
  }
  for (const g of arr(curr?.deletedGroups)) {
    if (g.carried && g.daysLeft != null && g.daysLeft <= 7) push('high', g.daysLeft === 0 ? 'Deleted group may already be purged' : 'Deleted group about to be purged', g.name || g.mail, `${g.mail || ''}${KEPT_WORDS}`.trim(), { daysLeft: g.daysLeft });
    else if (g.carried && g.deadlineUnknown) push('medium', 'Deleted group: deadline unknown', g.name || g.mail, `Its deletion date was never read, so the days left are unknown.${KEPT_WORDS}`);
  }
  const rank = { high: 0, medium: 1, info: 2 };
  // One line per change: the standing checks can repeat what the diff already said.
  const seen = new Set();
  return out.filter(x => { const k = `${x.change}|${x.object}|${x.detail}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .sort((a, b) => rank[a.severity] - rank[b.severity] || String(a.object).localeCompare(String(b.object)));
}

// ------------------------------------------------------------------ Schedule
export const DEFAULT_SCHEDULE = { enabled: false, time: '06:00', fullDay: 'Sun', timeZone: 'America/Los_Angeles', fullLimit: 10000, dailyLimit: 10000 };

export function cleanSchedule(input = {}) {
  const s = { ...DEFAULT_SCHEDULE };
  s.enabled = input.enabled === true;
  if (/^([01]\d|2[0-3]):[0-5]\d$/.test(String(input.time || ''))) s.time = input.time;
  if (DAYS.includes(input.fullDay)) s.fullDay = input.fullDay;
  const tz = String(input.timeZone || '');
  try { if (tz && /^[A-Za-z_+\-/0-9]{1,64}$/.test(tz)) { new Intl.DateTimeFormat('en-US', { timeZone: tz }); s.timeZone = tz; } } catch { /* keep the default */ }
  return s;
}

/** Local date, weekday and minutes since midnight in the schedule's time zone. */
export function localParts(timeZone, now = Date.now()) {
  const parts = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit', weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(now)).map(x => [x.type, x.value]));
  return { date: `${parts.year}-${parts.month}-${parts.day}`, weekday: parts.weekday, minutes: Number(parts.hour) * 60 + Number(parts.minute) };
}

/**
 * Should the scheduler start a run now? Returns null, or { kind }. `lastScheduledDate` is the local date of the last
 * scheduled attempt (successful or not), so a day is tried once. `lastFullAt` is the time of the last saved full run.
 */
export function dueRun(schedule, { now = Date.now(), lastScheduledDate = '', lastFullAt = '' } = {}) {
  if (!schedule?.enabled) return null;
  const local = localParts(schedule.timeZone, now);
  const [h, m] = schedule.time.split(':').map(Number);
  if (local.minutes < h * 60 + m || lastScheduledDate === local.date) return null;
  const fullAge = Date.parse(lastFullAt || '');
  const fullDue = local.weekday === schedule.fullDay || !Number.isFinite(fullAge) || now - fullAge > FULL_EVERY_DAYS * 86400000;
  return { kind: fullDue ? 'full' : 'daily', date: local.date };
}

/** The next time the schedule will start, in words, for the page. */
export function nextRunWords(schedule, { now = Date.now(), lastScheduledDate = '' } = {}) {
  if (!schedule?.enabled) return 'Off';
  const local = localParts(schedule.timeZone, now);
  const [h, m] = schedule.time.split(':').map(Number);
  const today = local.minutes < h * 60 + m && lastScheduledDate !== local.date;
  return `${today ? 'Today' : 'Tomorrow'} at ${schedule.time} (${schedule.timeZone}). Full run every ${DAY_WORDS[schedule.fullDay]}.`;
}

export function demoRuns(now = Date.now()) {
  const day = 86400000;
  const at = n => new Date(now - n * day).toISOString();
  const box = (name, extra = {}) => ({ name, email: `${name.toLowerCase().replace(/\s+/g, '.')}@contoso.com`, upn: '', dn: '', type: 'UserMailbox', state: 'active', lit: false, tag: false, delay: false, holds: [], excluded: [], org: 1, onHold: true, deleted: 1e9, quota: 1e11, folders: null, foldersAt: '', deletedAt: '', daysLeft: null, ...extra });
  const policy = { value: 'mbx9f3c1b2a00004000800000000000c001:2', label: 'Keep mail 7 years', keeps: true };
  const prev = { kind: 'full', at: at(1), mailboxes: {
    a: box('Megan Bowen', { lit: true }), b: box('Alex Wilber', { holds: [policy] }), c: box('Lynne Robbins', { deleted: 2e10, quota: 3e10 }),
    d: box('Isaiah Langer', { state: 'softDeleted', onHold: false, org: 0, deletedAt: at(20), daysLeft: 10 }),
  }, orgHolds: [], policies: [{ guid: 'p1', name: 'Keep mail 7 years', enabled: true }], caseHolds: [], deletedUsers: [], deletedGroups: [] };
  const curr = { kind: 'daily', at: at(0), mailboxes: {
    a: box('Megan Bowen'), b: box('Alex Wilber', { holds: [policy] }), c: box('Lynne Robbins', { deleted: 2.6e10, quota: 3e10 }),
    e: box('Diego Siciliani', { state: 'softDeleted', onHold: false, org: 0, deletedAt: at(0), daysLeft: 30 }),
  }, orgHolds: [], policies: [{ guid: 'p1', name: 'Keep mail 7 years', enabled: true }], caseHolds: [], deletedUsers: [{ id: 'u1', name: 'Diego Siciliani', upn: 'diego.siciliani@contoso.com', deletedAt: at(0), daysLeft: 30 }], deletedGroups: [],
  counts: { mailboxes: 4, onHold: 3, inactive: 0, softDeleted: 1, deletedUsers: 1, deletedGroups: 0, foldersRead: 1, findings: 2 }, reread: { e: 'New since the last saved run, with a hold' }, auditRead: true,
  audit: [{ when: at(0.5), who: 'admin@contoso.com', operation: 'Set-Mailbox', object: 'Megan Bowen', parameters: 'LitigationHoldEnabled=False', succeeded: true }] };
  return { prev, curr };
}

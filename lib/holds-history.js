// Holds and recovery > History of holds and policies: a permanent record of every hold and retention policy being
// created, changed and deleted. It is kept on the PC (history.jsonl next to the saved runs) and only ever added to,
// so it outlasts the audit log (Microsoft keeps audit records 180 days on most licences). Because nothing is ever
// rewritten, an entry is only written when it is known to be true:
//
//  - Each kind of object (retention policies, labels, eDiscovery holds, ...) is compared with the LAST VERIFIED copy of
//    that kind (history-state.json), never with whatever the last run happened to read. A kind whose reads failed is
//    left alone and compared later, so a change made while a read failed is recorded by the next run that can read it.
//  - Inside an object, a setting whose source was not read (rules, hold queries, locations without
//    -DistributionDetail) keeps its last verified value and is not compared.
//  - The first time a kind is read it is recorded as First recorded, kind by kind.
//  - Audit log entries (exact time and who) come from a search that starts where the last successful search ended,
//    is paged past 5,000 records, and records a gap when it fails or is cut off.

const arr = v => (Array.isArray(v) ? v : v == null ? [] : [v]);
const low = v => String(v ?? '').trim().toLowerCase();
const bare = v => low(v).replace(/[{}-]/g, '');
const yes = v => v === true || /^true$/i.test(String(v));
const words = v => (v == null ? '' : Array.isArray(v) ? v.join(', ') : v === true ? 'Yes' : v === false ? 'No' : String(v));
const sorted = v => arr(v).map(String).filter(Boolean).sort();

// The commands that create, change or delete a policy or hold. Mailbox edits (Set-Mailbox) are not here: they come
// from the saved runs' own audit search, filtered to the hold parameters. Names are from Microsoft Learn, not yet
// confirmed in a live audit search.
export const POLICY_OPERATIONS = [
  'New-RetentionCompliancePolicy', 'Set-RetentionCompliancePolicy', 'Remove-RetentionCompliancePolicy',
  'New-RetentionComplianceRule', 'Set-RetentionComplianceRule', 'Remove-RetentionComplianceRule',
  'New-AppRetentionCompliancePolicy', 'Set-AppRetentionCompliancePolicy', 'Remove-AppRetentionCompliancePolicy',
  'New-AppRetentionComplianceRule', 'Set-AppRetentionComplianceRule', 'Remove-AppRetentionComplianceRule',
  'New-ComplianceTag', 'Set-ComplianceTag', 'Remove-ComplianceTag',
  'New-AdaptiveScope', 'Set-AdaptiveScope', 'Remove-AdaptiveScope',
  'New-CaseHoldPolicy', 'Set-CaseHoldPolicy', 'Remove-CaseHoldPolicy',
  'New-CaseHoldRule', 'Set-CaseHoldRule', 'Remove-CaseHoldRule',
  'New-ComplianceCase', 'Set-ComplianceCase', 'Remove-ComplianceCase',
  'New-RetentionPolicy', 'Set-RetentionPolicy', 'Remove-RetentionPolicy',
  'New-RetentionPolicyTag', 'Set-RetentionPolicyTag', 'Remove-RetentionPolicyTag',
  'Invoke-HoldRemovalAction',
];
export const AUDIT_OVERLAP_HOURS = 24; // Each audit search re-reads the last day, for records that arrived late.
export const AUDIT_MAX_DAYS = 90; // The audit search never starts earlier than this; older gaps are recorded as gaps.

// What this history does not record, shown on the page so nobody reads silence as "no change".
export const NOT_RECORDED = [
  'Mailbox retention settings other than litigation hold (retention hold, single item recovery, deleted item retention): they are in Daily changes, not here.',
  'Holds on SharePoint sites, OneDrive or Teams made outside Purview policies, and the content those locations keep: Exchange 360 reads mailboxes and Purview policy settings only.',
  'Retired In-Place Holds, sensitivity labels and Communication Compliance.',
  'Changes while a read failed are recorded when a later run can read that kind again, with that run\'s time.',
];

// Location properties of a Purview policy, in page words. Every one is recorded.
const LOCATION_PROPS = [
  ['ExchangeLocation', 'Exchange mailboxes'], ['ExchangeLocationException', 'Exchange mailboxes excluded'],
  ['SharePointLocation', 'SharePoint sites'], ['SharePointLocationException', 'SharePoint sites excluded'],
  ['OneDriveLocation', 'OneDrive accounts'], ['OneDriveLocationException', 'OneDrive accounts excluded'],
  ['ModernGroupLocation', 'Microsoft 365 groups'], ['ModernGroupLocationException', 'Microsoft 365 groups excluded'],
  ['PublicFolderLocation', 'Public folders'], ['SkypeLocation', 'Skype for Business'],
  ['TeamsChannelLocation', 'Teams channels'], ['TeamsChannelLocationException', 'Teams channels excluded'],
  ['TeamsChatLocation', 'Teams chats'], ['TeamsChatLocationException', 'Teams chats excluded'],
  ['AdaptiveScopeLocation', 'Adaptive scopes'],
];
const LOCATION_WORDS = new Set(LOCATION_PROPS.map(([, w]) => w).concat(['Locations']));

// Each kind: the reads it needs (all must work for the kind to be compared) and the settings that depend on another read.
export const KINDS = {
  'Retention policy': { reads: ['policies'], fieldReads: { Rules: ['rules'] } },
  'Teams/Copilot retention policy': { reads: ['appPolicies'], fieldReads: { Rules: ['appRules'] } },
  'Retention label': { reads: ['labels'] },
  'Adaptive scope': { reads: ['scopes'] },
  'eDiscovery hold': { reads: ['cases', 'premiumCases', 'caseHolds'], fieldReads: { Query: ['caseHoldRules'] } },
  'MRM retention policy': { reads: ['mrmPolicies'] },
  'MRM retention tag': { reads: ['mrmTags'] },
  'Organization-wide hold': { reads: ['org'] },
  'Litigation hold': { reads: ['mailboxes', 'inactive', 'softDeleted', 'groupMailboxes'] },
};

const commandsOf = result => arr(result?.commands);
function readMap(...results) {
  const out = {};
  for (const r of results) for (const c of commandsOf(r)) if (c && c.name) out[c.name] = c.ok === false ? { ok: false, error: String(c.error || 'The read failed.'), rows: [] } : { ok: true, error: '', rows: arr(c.value) };
  return out;
}
const ruleText = r => [
  r.RetentionComplianceAction ? `${r.RetentionComplianceAction} ${r.RetentionDuration ?? ''}`.trim() : r.RetentionDuration ? `Duration ${r.RetentionDuration}` : '',
  r.ExpirationDateOption ? `from ${r.ExpirationDateOption}` : '',
  arr(r.PublishComplianceTag).length ? `publishes ${sorted(r.PublishComplianceTag).map(t => t.split(',')[0]).join(', ')}` : '',
  r.ApplyComplianceTag ? `applies ${r.ApplyComplianceTag}` : '',
  r.ContentMatchQuery ? `query ${r.ContentMatchQuery}` : '',
].filter(Boolean).join(' ');

/**
 * Everything the history compares, from one saved run: the full Purview read (the Retention and hold policies reads),
 * the Exchange holds read (MRM, organization-wide holds) and the report rows (litigation hold per mailbox).
 * Returns { reads: { id: { ok, error } }, objects: { key: { kind, name, settings, unknown: [setting] } } }.
 */
export function historyInput({ ipps, exo, rows } = {}) {
  const r = readMap(ipps, exo);
  // A Purview read that was never run (Compliance PowerShell not connected) is a failed read, not an empty one.
  for (const id of ['policies', 'rules', 'appPolicies', 'appRules', 'labels', 'scopes', 'cases', 'premiumCases', 'caseHolds', 'caseHoldRules']) {
    if (!r[id]) r[id] = { ok: false, error: ipps && ipps.ok === false ? String(ipps.message || ipps.label || 'Not read.') : 'Not read.', rows: [] };
  }
  for (const id of ['mrmPolicies', 'mrmTags', 'org', 'mailboxes', 'inactive', 'softDeleted', 'groupMailboxes']) if (!r[id]) r[id] = { ok: false, error: 'Not read.', rows: [] };
  const objects = {};
  const put = (key, kind, name, settings, unknown = []) => { objects[key] = { kind, name: String(name || ''), settings, unknown }; };
  const rulesBy = rs => { const m = new Map(); for (const x of rs) for (const k of new Set([low(x.Policy), bare(x.Policy), bare(x.PolicyGuid)].filter(Boolean))) m.set(k, [...(m.get(k) || []), x]); return m; };
  const rulesFor = (m, p) => m.get(low(p.Name)) || m.get(bare(p.Guid)) || [];
  const policySettings = (p, rules, rulesOk) => {
    const s = { Status: yes(p.Enabled) || p.Enabled == null ? 'On' : 'Off', Mode: String(p.Mode || ''), 'Preservation Lock': yes(p.RestrictiveRetention) };
    for (const [prop, w] of LOCATION_PROPS) s[w] = sorted(p[prop]);
    s.Rules = rulesOk ? rules.map(ruleText).filter(Boolean).sort() : null;
    return s;
  };
  const unknownFor = (p, rulesOk) => [...(p.DetailError ? LOCATION_PROPS.map(([, w]) => w) : []), ...(rulesOk ? [] : ['Rules'])];
  const pr = rulesBy(r.rules.rows);
  for (const p of r.policies.rows) put(`policy:${bare(p.Guid) || low(p.Name)}`, 'Retention policy', p.Name, policySettings(p, rulesFor(pr, p), r.rules.ok), unknownFor(p, r.rules.ok));
  const ar = rulesBy(r.appRules.rows);
  for (const p of r.appPolicies.rows) put(`app:${bare(p.Guid) || low(p.Name)}`, 'Teams/Copilot retention policy', p.Name, { ...policySettings(p, rulesFor(ar, p), r.appRules.ok), Applications: sorted(p.Applications) }, unknownFor(p, r.appRules.ok));
  for (const t of r.labels.rows) put(`label:${bare(t.Guid) || low(t.Name)}`, 'Retention label', t.Name, { Action: String(t.RetentionAction || ''), Duration: String(t.RetentionDuration ?? ''), 'From': String(t.RetentionType || ''), Record: yes(t.IsRecordLabel), 'Regulatory record': yes(t.Regulatory) });
  for (const sc of r.scopes.rows) put(`scope:${low(sc.Name)}`, 'Adaptive scope', sc.Name, { Type: String(sc.LocationType || ''), Query: String(sc.RawQuery || sc.FilterConditions || '') });
  const caseName = new Map([...r.cases.rows, ...r.premiumCases.rows].map(c => [bare(c.Identity), c.Name]));
  const hr = rulesBy(r.caseHoldRules.rows);
  for (const h of r.caseHolds.rows) {
    const rule = rulesFor(hr, h)[0];
    put(`hold:${bare(h.Guid) || low(h.Name)}`, 'eDiscovery hold', h.Name, {
      Status: yes(h.Enabled) || h.Enabled == null ? 'On' : 'Off', Case: caseName.get(bare(h.CaseId)) || String(h.CaseId || ''),
      Locations: sorted([...arr(h.ExchangeLocation), ...arr(h.SharePointLocation), ...arr(h.PublicFolderLocation)]),
      Query: r.caseHoldRules.ok ? String(rule?.ContentMatchQuery || '') : null,
    }, [...(h.DetailError ? ['Locations'] : []), ...(r.caseHoldRules.ok ? [] : ['Query'])]);
  }
  for (const p of r.mrmPolicies.rows) put(`mrm:${bare(p.Guid) || low(p.Name)}`, 'MRM retention policy', p.Name, { Default: yes(p.IsDefault), Tags: sorted(p.RetentionPolicyTagLinks) });
  for (const t of r.mrmTags.rows) put(`mrmtag:${bare(t.Guid) || low(t.Name)}`, 'MRM retention tag', t.Name, { Type: String(t.Type || ''), Enabled: yes(t.RetentionEnabled), 'Age limit': String(t.AgeLimitForRetention || ''), Action: String(t.RetentionAction || '') });
  const org = r.org.rows[0] || {};
  for (const v of arr(org.InPlaceHolds).map(String)) put(`org:${low(v)}`, 'Organization-wide hold', v, { Value: v });
  // Litigation hold, one object per mailbox on hold. allBoxes lets a vanished mailbox be told from a hold turned off.
  const allBoxes = {};
  for (const row of arr(rows)) {
    const key = bare(row.exchangeGuid) || low(row.email);
    if (!key) continue;
    allBoxes[key] = row.displayName || row.email || '';
    if (row.litigation) put(`lit:${key}`, 'Litigation hold', row.displayName || row.email, { Mailbox: String(row.email || ''), Duration: row.litigationDays == null ? 'Unlimited' : `${row.litigationDays} days`, Owner: String(row.litigationOwner || '') });
  }
  const reads = Object.fromEntries(Object.entries(r).map(([id, v]) => [id, { ok: v.ok, error: v.error }]));
  return { reads, objects, mailboxes: allBoxes };
}

const sameValue = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
const settingsList = (s, unknown = []) => Object.entries(s).filter(([k, v]) => v !== null && !unknown.includes(k)).map(([setting, v]) => ({ setting, before: '', after: words(v) }));

/** Audit rows that name this exact object and kind (exact name or GUID), for Who. Nothing when unsure. */
function whoFor(audit, kind, name, key) {
  const n = low(name);
  const guid = key.split(':').slice(1).join(':');
  const hits = arr(audit).filter(a => {
    if (auditKind(a.operation) !== kind) return false;
    const obj = low(a.object);
    return (n && (obj === n || obj.endsWith(`\\${n}`) || obj.endsWith(`/${n}`))) || (guid.length >= 32 && bare(obj).includes(guid));
  });
  return hits.slice(0, 3).map(a => `${a.who || 'Unknown'} ran ${a.operation} (${a.when})`).join('; ');
}

/**
 * Compare a saved run's history input with the last verified state, kind by kind.
 * Returns { entries, state } where state is the new last-verified state to save AFTER the entries are saved.
 */
export function advanceHistory(state, input, { at = new Date().toISOString(), audit = [] } = {}) {
  const prior = state && state.version === 2 ? state : { version: 2, kinds: {} };
  const next = { ...prior, kinds: { ...prior.kinds } };
  const entries = [];
  const reads = input?.reads || {};
  for (const [kind, spec] of Object.entries(KINDS)) {
    if (spec.reads.some(id => !reads[id]?.ok)) continue; // Not verified this run: compare later, keep the last copy.
    const failedField = field => arr(spec.fieldReads?.[field]).some(id => !reads[id]?.ok);
    const before = prior.kinds[kind]?.objects || null;
    const now = {};
    for (const [key, o] of Object.entries(input.objects || {})) {
      if (o.kind !== kind) continue;
      const unknown = new Set([...arr(o.unknown), ...Object.keys(spec.fieldReads || {}).filter(failedField)]);
      // Settings not read this time keep their last verified value (or stay unknown on an object never verified).
      const settings = { ...o.settings };
      for (const f of unknown) settings[f] = before?.[key] ? before[key].settings[f] ?? null : null;
      now[key] = { name: o.name, settings, unknown: [...unknown].filter(f => !before?.[key] || before[key].settings[f] == null) };
    }
    if (!before) {
      for (const [key, o] of Object.entries(now)) entries.push({ id: `first|${key}|${at}`, at, change: 'First recorded', kind, name: o.name, details: settingsList(o.settings, o.unknown), who: '', source: 'First saved run that could read it' });
      next.kinds[kind] = { at, objects: now };
      continue;
    }
    const source = `Seen between ${prior.kinds[kind].at} and ${at} (saved runs)`;
    for (const [key, o] of Object.entries(now)) {
      const p = before[key];
      if (!p) {
        entries.push({ id: `run|${key}|created|${at}`, at, change: kind === 'Litigation hold' ? 'Turned on' : 'Created', kind, name: o.name, details: settingsList(o.settings, o.unknown), who: whoFor(audit, kind, o.name, key), source });
        continue;
      }
      const details = Object.keys({ ...p.settings, ...o.settings })
        .filter(k => p.settings[k] != null && o.settings[k] != null && !sameValue(p.settings[k], o.settings[k]))
        .map(setting => ({ setting, before: words(p.settings[setting]), after: words(o.settings[setting]) }));
      if (kind !== 'Organization-wide hold' && p.name !== o.name) details.unshift({ setting: 'Name', before: p.name, after: o.name });
      if (!details.length) continue;
      const status = details.length === 1 && details[0].setting === 'Status' ? details[0] : null;
      entries.push({ id: `run|${key}|changed|${at}`, at, change: status ? (status.after === 'Off' ? 'Turned off' : 'Turned on') : 'Changed', kind, name: o.name, details, who: whoFor(audit, kind, o.name, key) || whoFor(audit, kind, p.name, key), source });
    }
    for (const [key, p] of Object.entries(before)) {
      if (now[key]) continue;
      if (kind === 'Litigation hold') {
        const box = key.slice(4);
        const gone = !(input.mailboxes && box in input.mailboxes);
        entries.push({ id: `run|${key}|${gone ? 'gone' : 'off'}|${at}`, at, change: gone ? 'Mailbox gone' : 'Turned off', kind, name: p.name, details: gone ? [{ setting: 'Why', before: '', after: 'The mailbox is no longer in any mailbox read (active, inactive, soft-deleted or group). Whether its hold was turned off first is not known.' }] : settingsList(p.settings).map(d => ({ ...d, before: d.after, after: '' })), who: '', source });
        continue;
      }
      entries.push({ id: `run|${key}|deleted|${at}`, at, change: 'Deleted', kind, name: p.name, details: settingsList(p.settings).map(d => ({ ...d, before: d.after, after: '' })), who: whoFor(audit, kind, p.name, key), source });
    }
    next.kinds[kind] = { at, objects: now };
  }
  return { entries, state: next };
}

// ------------------------------------------------------------------ Audit log
const NOUNS = [
  [/AppRetentionComplianceRule$/i, 'Teams/Copilot retention rule'], [/AppRetentionCompliancePolicy$/i, 'Teams/Copilot retention policy'],
  [/RetentionComplianceRule$/i, 'Retention rule'], [/RetentionCompliancePolicy$/i, 'Retention policy'],
  [/ComplianceTag$/i, 'Retention label'], [/AdaptiveScope$/i, 'Adaptive scope'], [/CaseHoldRule$/i, 'eDiscovery hold query'], [/CaseHoldPolicy$/i, 'eDiscovery hold'],
  [/ComplianceCase$/i, 'eDiscovery case'], [/RetentionPolicyTag$/i, 'MRM retention tag'], [/RetentionPolicy$/i, 'MRM retention policy'],
  [/^Set-Mailbox$/i, 'Mailbox hold setting'], [/HoldRemovalAction$/i, 'Hold removal'],
];
const auditKind = op => (NOUNS.find(([re]) => re.test(String(op || ''))) || [])[1] || '';
const VERBS = { new: 'Created', set: 'Changed', remove: 'Deleted' };

/** Parameters in both audit shapes: name=value pairs (Exchange) or one text value (Purview). */
export function auditParameters(row) {
  const pairs = String(row.parameters || '').split('; ').filter(Boolean).map(x => { const i = x.indexOf('='); return i > 0 ? { setting: x.slice(0, i), before: '', after: x.slice(i + 1) } : { setting: x, before: '', after: '' }; });
  return row.parametersText ? [...pairs, { setting: 'Parameters', before: '', after: String(row.parametersText) }] : pairs;
}

/** History entries from audit rows (lib/holds-runs.js holdAuditRows shape): exact time and who. */
export function historyFromAudit(rows) {
  const out = [];
  for (const r of arr(rows)) {
    if (!r || !r.operation) continue;
    const op = String(r.operation);
    const details = auditParameters(r);
    // Invoke-HoldRemovalAction also only views (GetHolds, GetHoldRemovals); only RemoveHold removes a hold.
    if (/HoldRemovalAction$/i.test(op) && !/(^|[\s=:"'-])RemoveHold\b/i.test(details.map(d => `${d.setting}=${d.after}`).join(' '))) continue;
    const verb = /HoldRemovalAction$/i.test(op) ? 'Removed a hold' : VERBS[low(op.split('-')[0])] || 'Changed';
    const fallback = `${r.when}|${r.who}|${op}|${r.object}|${details.map(d => `${d.setting}=${d.after}`).join(';')}`;
    out.push({
      id: r.id ? `audit|${r.id}` : `audit|${fallback}`, at: String(r.when || ''), change: r.succeeded === false ? `${verb} (failed)` : verb,
      kind: auditKind(op) || op, name: String(r.object || ''), details, who: String(r.who || ''), source: `Audit log (${op})`,
    });
  }
  return out;
}

/**
 * The audit window to search next, and a gap entry when the last successful search ended more than AUDIT_MAX_DAYS ago.
 * state.audit.lastEnd is advanced only by a search that worked.
 */
export function auditWindow(state, now = Date.now()) {
  const last = Date.parse(state?.audit?.lastEnd || '');
  const floor = now - AUDIT_MAX_DAYS * 86400000;
  // Audit records can take hours to become searchable, so each search starts AUDIT_OVERLAP_HOURS before the last one
  // ended. Records found twice are dropped by their id (mergeHistory).
  const from = Number.isFinite(last) ? Math.max(last - AUDIT_OVERLAP_HOURS * 3600000, floor) : NaN;
  return { start: Number.isFinite(last) && last > floor ? new Date(from).toISOString() : '', since: Number.isFinite(last) ? new Date(last).toISOString() : '' };
}

/** Gap entries for a policy audit search that failed, was cut off, or could not reach back far enough. */
export function auditGaps(state, { ok, error = '', meta = null, at }) {
  const since = state?.audit?.lastEnd || '';
  const gaps = [];
  const gap = (why, from, to) => gaps.push({ id: `gap|${from}|${to}|${why}`, at, change: 'Audit gap', kind: 'Audit log', name: from || to ? `${from || 'start'} to ${to || at}` : '', details: [{ setting: 'Why', before: '', after: why }], who: '', source: 'Audit log search' });
  if (!ok) { gap(`The audit search failed: ${error || 'no reason given'}. Changes in this window have no exact time or who until a later search covers it.`, since, at); return gaps; }
  if (meta?.clipped && since) gap(`The last search that worked ended ${since}, more than ${AUDIT_MAX_DAYS} days before this one; the audit log was searched from ${meta.start} only.`, since, meta.start);
  if (meta?.truncated) gap(`The search returned 50,000 records, the most it pages through, so some records in this window are missing.`, meta.start, meta.end);
  return gaps;
}

/** Add new entries to the history, skipping any already in it. Newest first. */
export function mergeHistory(existing, entries) {
  const seen = new Set(arr(existing).map(e => e.id));
  const added = arr(entries).filter(e => e && e.id && !seen.has(e.id) && seen.add(e.id));
  return { added, all: [...arr(existing), ...added].sort((a, b) => String(b.at).localeCompare(String(a.at))) };
}

// A cell Excel could run as a formula: = + - @ first, also after spaces, tabs or carriage returns, or a tab or CR first.
const risky = t => /^[\s]*[=+\-@]/.test(t) || /^[\t\r]/.test(t);
const csvCell = v => {
  const t = String(v ?? '').replace(/[\r\n]+/g, ' ');
  const safe = risky(t) ? `'${t}` : t;
  return /[",]/.test(safe) || safe !== t ? `"${safe.replace(/"/g, '""')}"` : safe;
};
/** The whole history as CSV, one row per entry, for Excel. */
export function historyCsv(entries) {
  const head = ['When (UTC)', 'Change', 'Type', 'Name', 'What changed', 'Who', 'Source'];
  const rows = arr(entries).map(e => [e.at, e.change, e.kind, e.name, arr(e.details).map(d => `${d.setting}: ${d.before ? `${d.before} -> ` : ''}${d.after}`).join('; '), e.who, e.source]);
  return [head, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n');
}

export const isLocationSetting = s => LOCATION_WORDS.has(s);

/** Fictional Contoso history for the automated tests and the demo answer. */
export function demoHistory() {
  return [
    { id: 'demo-4', at: '2026-11-30T06:00:00Z', change: 'Turned off', kind: 'Retention policy', name: 'Keep all mail 7 years', details: [{ setting: 'Status', before: 'On', after: 'Off' }], who: 'admin@contoso.com ran Set-RetentionCompliancePolicy (2026-11-29T18:11:40Z)', source: 'Seen between 2026-11-29T06:00:00Z and 2026-11-30T06:00:00Z (saved runs)' },
    { id: 'demo-3', at: '2026-11-29T18:11:40Z', change: 'Changed', kind: 'Retention policy', name: 'Keep all mail 7 years', details: [{ setting: 'Parameters', before: '', after: '-Identity "Keep all mail 7 years" -Enabled $false' }], who: 'admin@contoso.com', source: 'Audit log (Set-RetentionCompliancePolicy)' },
    { id: 'demo-2', at: '2026-11-20T15:02:00Z', change: 'Created', kind: 'eDiscovery hold', name: 'Contoso v. Fabrikam hold', details: [{ setting: 'Parameters', before: '', after: '-Name "Contoso v. Fabrikam hold" -Case "Contoso v. Fabrikam"' }], who: 'legal@contoso.com', source: 'Audit log (New-CaseHoldPolicy)' },
    { id: 'demo-1', at: '2026-11-01T06:00:00Z', change: 'First recorded', kind: 'Litigation hold', name: 'Lee Gu', details: [{ setting: 'Duration', before: '', after: '2555 days' }], who: '', source: 'First saved run that could read it' },
  ];
}

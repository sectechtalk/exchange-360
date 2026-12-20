// Retention and hold policies (Organization > Compliance): every policy object in the tenant that can keep, hold or
// delete data, and what each one touches. Owner ask, 2026-11-30: "a page that lists all the policy objects that can
// have any sort of hold, retention, or anything on data and what is impacted by it."
//
// One list across Purview retention (policies, newer-location policies for Teams and Copilot, label policies, labels,
// adaptive scopes), eDiscovery holds, Exchange litigation hold, Exchange MRM retention policies and tags, the mailbox
// settings that pause or shorten retention, legacy In-Place Holds, and the Microsoft 365 group expiration policy.
// Impact on mailboxes is counted from the mailboxes themselves (InPlaceHolds, RetentionPolicy, LitigationHoldEnabled),
// so an organization-wide policy and its exclusions are counted the way Exchange applies them.
// Read-only. Pure functions so the page, the server and the tests share them.
import { decodeHold, daysOf } from './holds.js';
import { SKUS } from './licenses.js';

const PURVIEW = 'https://purview.microsoft.com';
const EAC = 'https://admin.exchange.microsoft.com';
const ENTRA = 'https://entra.microsoft.com';

const arr = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]);
const low = v => String(v ?? '').toLowerCase();
const bare = v => low(v).replace(/[{}-]/g, '');
const yes = v => v === true || /^true$/i.test(String(v));
const list = v => arr(v).map(String).filter(Boolean);

// Portal pages. checked: opened live in the SecTechTalk tenant (built-in browser, look only); the rest come from Learn
// or the Purview menu and are marked unconfirmed on the page.
export const MAP_PORTALS = {
  retention: { name: 'Purview > Data lifecycle management > Retention policies', url: `${PURVIEW}/datalifecyclemanagement/retention`, checked: true },
  labels: { name: 'Purview > Data lifecycle management > Retention labels', url: `${PURVIEW}/datalifecyclemanagement/labels`, checked: true },
  labelPolicies: { name: 'Purview > Data lifecycle management > Label policies', url: `${PURVIEW}/datalifecyclemanagement/labelpolicies`, checked: true },
  adaptiveScopes: { name: 'Purview > Settings > Adaptive scopes', url: `${PURVIEW}/settings/adaptivescopes`, checked: false },
  policyLookup: { name: 'Purview > Data lifecycle management > Policy lookup', url: `${PURVIEW}/datalifecyclemanagement/policylookup`, checked: false },
  cases: { name: 'Purview > eDiscovery > Cases (case > Hold policies)', url: `${PURVIEW}/ediscovery/casespage`, checked: true },
  holdReport: { name: 'Purview > eDiscovery > Hold report (preview)', url: `${PURVIEW}/ediscovery/holdreportspage`, checked: true },
  mrm: { name: 'Purview > Data lifecycle management > Exchange (legacy) > MRM Retention policies', url: `${PURVIEW}/datalifecyclemanagement/exchange/retentionpolicies`, checked: true },
  mrmTags: { name: 'Purview > Data lifecycle management > Exchange (legacy) > MRM Retention tags', url: `${PURVIEW}/datalifecyclemanagement/exchange/retentiontags`, checked: true },
  mailboxes: { name: 'Exchange admin center > Mailboxes > a mailbox > Others', url: `${EAC}/#/mailboxes`, checked: true },
  groupExpiry: { name: 'Entra admin center > Groups > Expiration', url: `${ENTRA}/#view/Microsoft_AAD_IAM/GroupsManagementMenuBlade/~/Lifecycle`, checked: false },
};

// The kinds of policy object, in the order the page lists them, with what each can do to data.
export const KINDS = [
  { id: 'retentionPolicy', name: 'Retention policy', does: 'Keeps, deletes, or keeps then deletes everything in the locations it covers.', portal: 'retention' },
  { id: 'appPolicy', name: 'Retention policy (Teams chats, Copilot)', does: 'The same, for the newer locations: Teams chats and private channels, Copilot and AI app interactions.', portal: 'retention' },
  { id: 'labelPolicy', name: 'Retention label policy (published)', does: 'Publishes retention labels so users can apply them to items.', portal: 'labelPolicies' },
  { id: 'autoLabelPolicy', name: 'Retention label policy (auto-apply)', does: 'Applies a retention label to items that match a query, sensitive info type or trainable classifier.', portal: 'labelPolicies' },
  { id: 'label', name: 'Retention label', does: 'Keeps or deletes the item it is on. A record label also blocks editing or deleting the item.', portal: 'labels' },
  { id: 'adaptiveScope', name: 'Adaptive scope', does: 'Picks the users, groups or sites a policy covers by query, so who is covered changes as attributes change.', portal: 'adaptiveScopes' },
  { id: 'caseHold', name: 'eDiscovery hold', does: 'Keeps everything (or what matches its query) in the mailboxes and sites of a case, until the hold is removed.', portal: 'cases' },
  { id: 'litigation', name: 'Litigation hold', does: 'Keeps everything in a mailbox, forever or for a set number of days from when each item was received.', portal: 'mailboxes' },
  { id: 'inPlace', name: 'In-Place Hold (retired)', does: 'Old Exchange eDiscovery hold. No new ones can be made; existing ones keep content until removed.', portal: 'mailboxes' },
  { id: 'mrmPolicy', name: 'MRM retention policy (Exchange legacy)', does: 'Moves mail to the archive or deletes it after a set age, by tag. Deletes are still kept by any hold.', portal: 'mrm' },
  { id: 'mrmTag', name: 'MRM retention tag', does: 'One age-and-action rule inside an MRM retention policy (move to archive, delete and allow recovery, or permanently delete).', portal: 'mrmTags' },
  { id: 'setting', name: 'Mailbox setting', does: 'A per-mailbox or organization setting that pauses retention or changes how long deleted items stay.', portal: 'mailboxes' },
  { id: 'groupExpiry', name: 'Microsoft 365 group expiration policy', does: 'Deletes Microsoft 365 groups (and their mailbox, site and Teams content) that are not renewed. Deleted groups can be restored for 30 days.', portal: 'groupExpiry' },
];
const KIND_BY_ID = Object.fromEntries(KINDS.map(k => [k.id, k]));

// Locations a Purview retention policy can cover: property on Get-RetentionCompliancePolicy / Get-AppRetentionCompliancePolicy.
// Locations whose content lives only in the mailboxes Exchange 360 reads. Every other location is reported as not checked.
export const MAILBOX_ONLY = new Set(['ExchangeLocation']);
export const LOCATIONS = [
  ['ExchangeLocation', 'Exchange mailboxes'], ['SharePointLocation', 'SharePoint sites'], ['OneDriveLocation', 'OneDrive accounts'],
  ['ModernGroupLocation', 'Microsoft 365 group mailboxes and sites'], ['PublicFolderLocation', 'Exchange public folders'],
  ['SkypeLocation', 'Skype for Business'], ['TeamsChannelLocation', 'Teams channel messages'], ['TeamsChatLocation', 'Teams chats'],
];

// How retention settings combine when more than one applies (Microsoft Learn: "The principles of retention"). Shown on
// the page as the reason a delete can be overruled. From Learn, not tested live.
export const PRINCIPLES = [
  ['1. Retention wins over deletion', 'If anything says keep, the item is kept, even if another policy says delete.'],
  ['2. The longest retention period wins', 'If several say keep, the item is kept until the longest one ends.'],
  ['3. Explicit wins over implicit (for deletes)', 'A retention label on the item decides when it is deleted, over a retention policy. A policy that names the location wins over an organization-wide one.'],
  ['4. The shortest deletion period wins', 'If several say delete and none is more explicit, the item is deleted at the shortest period.'],
];

// Every read, where it runs and what it returns.
export const MAP_SOURCES = [
  { id: 'policies', read: 'ipps', command: 'Get-RetentionCompliancePolicy, then Get-RetentionCompliancePolicy -Identity <each> -DistributionDetail', tells: 'Retention policies and retention label policies: locations, exceptions, adaptive scopes, Preservation Lock.' },
  { id: 'rules', read: 'ipps', command: 'Get-RetentionComplianceRule', tells: 'What each policy does: keep how long, delete, which label it publishes or applies, and its query.' },
  { id: 'appPolicies', read: 'ipps', command: 'Get-AppRetentionCompliancePolicy, then -Identity <each> -DistributionDetail', tells: 'Retention policies for the newer locations (Teams chats, private channels, Copilot).' },
  { id: 'appRules', read: 'ipps', command: 'Get-AppRetentionComplianceRule', tells: 'What each newer-location policy does: keep how long, or delete.' },
  { id: 'labels', read: 'ipps', command: 'Get-ComplianceTag', tells: 'Retention labels: keep or delete, how long, from when, record or regulatory record.' },
  { id: 'scopes', read: 'ipps', command: 'Get-AdaptiveScope', tells: 'Adaptive scopes and their queries.' },
  { id: 'cases', read: 'ipps', command: 'Get-ComplianceCase', tells: 'eDiscovery cases, so each hold can be read by its case.' },
  { id: 'premiumCases', read: 'ipps', command: 'Get-ComplianceCase -CaseType AdvancedEdiscovery', tells: 'eDiscovery Premium cases, read on their own so a refused read is listed, not hidden.' },
  { id: 'caseHolds', read: 'ipps', command: 'Get-CaseHoldPolicy -Case <each case> -DistributionDetail', tells: 'eDiscovery holds and the locations they cover.' },
  { id: 'caseHoldRules', read: 'ipps', command: 'Get-CaseHoldRule -Policy <each hold>', tells: 'The query that limits each eDiscovery hold, if any.' },
  { id: 'mailboxes', read: 'exo', command: 'Get-Mailbox -ResultSize Unlimited', tells: 'Per mailbox: InPlaceHolds, litigation hold, MRM policy, retention hold, retention processing, deleted items retention, label hold.' },
  { id: 'inactive', read: 'exo', command: 'Get-Mailbox -InactiveMailboxOnly -ResultSize Unlimited', tells: 'The same for inactive mailboxes (kept only because a hold applies).' },
  { id: 'groupMailboxes', read: 'exo', command: 'Get-Mailbox -GroupMailbox -ResultSize Unlimited', tells: 'The same for Microsoft 365 group mailboxes.' },
  { id: 'org', read: 'exo', command: 'Get-OrganizationConfig', tells: 'Organization-wide holds (InPlaceHolds) and organization-wide retention processing.' },
  { id: 'mrmPolicies', read: 'exo', command: 'Get-RetentionPolicy', tells: 'MRM retention policies and their tags.' },
  { id: 'mrmTags', read: 'exo', command: 'Get-RetentionPolicyTag', tells: 'MRM tags: type, age limit, action, enabled.' },
  { id: 'groupExpiry', read: 'graph', command: 'GET /groupLifecyclePolicies', tells: 'The Microsoft 365 group expiration policy: lifetime in days and which groups.' },
  { id: 'organization', read: 'graph', command: 'GET /organization?$select=id,displayName,verifiedDomains', tells: 'The tenant: its name, ID and domains (top of the org chart).' },
  { id: 'skus', read: 'graph', command: 'GET /subscribedSkus?$select=skuPartNumber,capabilityStatus,consumedUnits,prepaidUnits', tells: 'The subscriptions the tenant pays for, and how many licences are in use (top of the org chart).' },
];

export function mapCommands() {
  return MAP_SOURCES.map(s => s.command);
}

function readOf(result, name) {
  const c = arr(result?.commands).find(x => x && x.name === name);
  if (!c) return { ok: false, missing: true, rows: [], error: result && result.ok === false ? String(result.message || result.label || 'Not read.') : 'Not read.' };
  return { ok: c.ok !== false, rows: c.ok === false ? [] : arr(c.value), error: c.ok === false ? String(c.error || 'The read failed.') : '' };
}

const FROM_WORDS = { creationageindays: 'from when created', modificationageindays: 'from when last modified', taggedageindays: 'from when labelled', eventageindays: 'from an event' };
const MRM_WORDS = { movetoarchive: 'Move to archive', deleteandallowrecovery: 'Delete (recoverable)', permanentlydelete: 'Permanently delete', markaspastretentionlimit: 'Mark as past retention limit' };
export function spanWords(days) {
  const d = daysOf(days);
  if (d == null) return /unlimited/i.test(String(days)) ? 'forever' : '';
  return d % 365 === 0 ? `${d / 365} year${d === 365 ? '' : 's'}` : `${d} days`;
}
function durationWords(days, action, from) {
  const span = spanWords(days);
  const when = from ? ` ${FROM_WORDS[low(from)] || `from ${from}`}` : '';
  const a = low(action).replace(/\s+/g, '');
  if (a === 'keep') return `Keep ${span || 'for a set time'}${when}`;
  if (a === 'keepanddelete') return `Keep, then delete after ${span || 'a set time'}${when}`;
  if (a === 'delete') return `Delete after ${span || 'a set time'}${when}`;
  if (MRM_WORDS[a]) return `${MRM_WORDS[a]} after ${span || 'a set time'}${when}`;
  if (span) return `${action ? `${action} after ` : ''}${span}${when}`;
  return action ? String(action) : '';
}

function locationsOf(p) {
  const out = [];
  for (const [prop, words] of LOCATIONS) {
    const v = list(p[prop]);
    if (!v.length) continue;
    const ex = list(p[`${prop}Exception`]);
    out.push({ prop, words, all: v.some(x => /^all$/i.test(x)), items: v.filter(x => !/^all$/i.test(x)), exceptions: ex });
  }
  for (const s of list(p.AdaptiveScopeLocation)) out.push({ prop: 'AdaptiveScopeLocation', words: 'Adaptive scope', all: false, items: [s], exceptions: [] });
  return out;
}
const locationWords = locs => locs.map(l => `${l.words}: ${l.all ? 'All' : l.items.join(', ')}${l.exceptions.length ? ` (except ${l.exceptions.length})` : ''}`).join('; ');

/** Shape the reads into one list of policy objects, each with what it does and what it touches. */
export function shapeMap({ exo = {}, ipps = {}, graph = {} } = {}) {
  const policiesRead = readOf(ipps, 'policies');
  const rulesRead = readOf(ipps, 'rules');
  const appRead = readOf(ipps, 'appPolicies');
  const appRulesRead = readOf(ipps, 'appRules');
  const labelsRead = readOf(ipps, 'labels');
  const scopesRead = readOf(ipps, 'scopes');
  const holdsRead = readOf(ipps, 'caseHolds');
  const holdRulesRead = readOf(ipps, 'caseHoldRules');
  const casesRead = readOf(ipps, 'cases');
  const premiumRead = readOf(ipps, 'premiumCases');
  const boxesRead = readOf(exo, 'mailboxes');
  const inactiveRead = readOf(exo, 'inactive');
  const groupBoxesRead = readOf(exo, 'groupMailboxes');
  const orgRead = readOf(exo, 'org');
  const mrmRead = readOf(exo, 'mrmPolicies');
  const tagsRead = readOf(exo, 'mrmTags');
  const graphRead = v => (v && v.ok !== false ? { ok: true, rows: arr(v.value) } : { ok: false, rows: [], error: v ? String(v.message || v.label || 'The read failed.') : 'Not read.' });
  const orgInfoRead = graphRead(graph.organization);
  const skusRead = graphRead(graph.skus);
  const expiry = graph.groupExpiry && graph.groupExpiry.ok !== false ? { ok: true, rows: arr(graph.groupExpiry.value) } : { ok: false, rows: [], error: graph.groupExpiry ? String(graph.groupExpiry.message || graph.groupExpiry.label || 'The read failed.') : 'Not read.' };

  // Every mailbox, with its holds decoded once.
  const boxes = [
    ...boxesRead.rows.map(m => ({ m, state: 'active' })),
    ...inactiveRead.rows.map(m => ({ m, state: 'inactive' })),
    ...groupBoxesRead.rows.map(m => ({ m, state: 'group' })),
  ].map(({ m, state }) => ({ name: m.DisplayName || m.Name || '', email: String(m.PrimarySmtpAddress || ''), type: String(m.RecipientTypeDetails || ''), state, holds: arr(m.InPlaceHolds).map(v => decodeHold(v)), m }));
  const userBoxes = boxes.filter(b => b.state !== 'group');
  const groupBoxes = boxes.filter(b => b.state === 'group');
  const org = orgRead.rows[0] || {};
  const orgHolds = arr(org.InPlaceHolds).map(v => decodeHold(v));
  const who = b => `${b.name}${b.state === 'inactive' ? ' (inactive)' : ''}`;
  // A count is only a count when the mailboxes were read. Active mailboxes failed: no count at all. A smaller read
  // failed (inactive, group mailboxes, organization holds): the count is a minimum and says what is missing.
  const boxesOk = boxesRead.ok;
  const missingParts = [[inactiveRead, 'inactive mailboxes'], [groupBoxesRead, 'group mailboxes'], [orgRead, 'organization-wide holds']].filter(([r]) => !r.ok).map(([, w]) => w);
  const partial = missingParts.length ? ` (at least; ${missingParts.join(', ')} not read)` : '';
  const NOT_READ = 'Not read: the mailbox read failed';
  const countWords = (n, tail = '') => (boxesOk ? `${n} mailbox${n === 1 ? '' : 'es'}${tail}${partial}` : NOT_READ);
  const countOf = n => (boxesOk ? n : null);
  const isOn = p => yes(p.Enabled) || p.Enabled == null;
  // Enforced: on and in Enforce mode. Off, test mode and PendingDeletion keep nothing new, so they are not coverage.
  const enforced = p => isOn(p) && (!p.Mode || /^enforce$/i.test(String(p.Mode)));
  const notEnforcedWhy = p => (!isOn(p) ? 'Off' : `Not enforced (${p.Mode})`);
  const detailNote = p => (p.DetailError ? `Locations may be incomplete (${String(p.DetailError).replace(/\.$/, '')}). ` : '');

  // Mailboxes a Purview policy (by GUID) actually covers: named on the mailbox, or organization-wide minus exclusions.
  const coveredBy = guid => {
    const g = bare(guid);
    const orgWide = orgHolds.filter(h => h.guid === g && !h.excluded);
    const hit = [];
    for (const b of boxes) {
      const own = b.holds.filter(h => h.guid === g);
      if (own.some(h => !h.excluded)) { hit.push(b); continue; }
      if (own.some(h => h.excluded)) continue;
      if (orgWide.some(h => (b.state === 'group' ? h.prefix === 'grp' : h.prefix !== 'grp'))) hit.push(b);
    }
    return { boxes: hit, orgWide: orgWide.length > 0, excluded: boxes.filter(b => b.holds.some(h => h.guid === g && h.excluded)) };
  };
  // When no mailbox carries the policy's GUID (label policies, a policy still distributing), fall back to its Exchange
  // location: All (minus exceptions), or the mailboxes it names.
  const byLocation = (p, cov) => {
    if (cov.boxes.length) return { ...cov, how: 'holds' };
    const ex = list(p.ExchangeLocation);
    if (!ex.length) return { ...cov, how: 'none' };
    const except = new Set(list(p.ExchangeLocationException).map(low));
    const named = new Set(ex.map(low));
    const hit = ex.some(x => /^all$/i.test(x)) ? userBoxes.filter(b => !except.has(low(b.email)) && !except.has(low(b.name))) : userBoxes.filter(b => named.has(low(b.email)) || named.has(low(b.name)));
    return { ...cov, boxes: hit, how: 'location' };
  };

  // A policy or hold that is not enforced can still have its ID on mailboxes (or organization-wide) until Exchange
  // catches up. Never call that None: say the ID is still there and to check it.
  // The rule: None only when the locations are verified, every location is Exchange mailboxes, every mailbox and
  // organization read worked, and no mailbox read carries its ID. Anything else says what is not known.
  const idleImpact = (p, why, locs = []) => {
    const stamped = coveredBy(p.Guid);
    const n = stamped.boxes.length;
    const unknown = [];
    if (p.DetailError) unknown.push(`its locations are unknown (${String(p.DetailError).replace(/\.$/, '')})`);
    else if (!locs.length) unknown.push('no locations were returned, so where it applied is unknown');
    const unchecked = [...new Set(locs.filter(l => !MAILBOX_ONLY.has(l.prop)).map(l => (l.prop === 'AdaptiveScopeLocation' ? `adaptive scope ${l.items.join(', ')}` : l.words)))];
    if (unchecked.length) unknown.push(`not checked (Exchange 360 reads mailboxes only): ${unchecked.join(', ')}`);
    if (!boxesOk) unknown.push('active mailboxes were not read');
    if (missingParts.length) unknown.push(`not read: ${missingParts.join(', ')}`);
    if (n || stamped.orgWide) {
      const count = `${boxesOk && !missingParts.length ? '' : 'at least '}${n} mailbox${n === 1 ? '' : 'es'}`;
      const where = stamped.orgWide ? `organization-wide${n ? ` and on ${count}` : ''}` : `on ${count}`;
      return { impactedCount: n, impactedNames: stamped.boxes.map(who), impacted: `${why}, but its ID is still ${where}: check it in Purview before relying on it${unknown.length ? `. Also: ${unknown.join('; ')}` : ''}` };
    }
    if (unknown.length) return { impactedCount: null, impactedNames: [], impacted: `${why}: no ID found on the mailboxes read, but ${unknown.join('; ')}. Check it in Purview` };
    return { impactedCount: 0, impactedNames: [], impacted: `None while ${why.toLowerCase()}: no mailbox carries its ID` };
  };


  const rows = [];
  const add = (kind, row) => rows.push({ kind, kindName: KIND_BY_ID[kind].name, portal: MAP_PORTALS[KIND_BY_ID[kind].portal], status: '', action: '', appliesTo: '', impacted: '', impactedCount: null, impactedNames: [], locked: false, facts: [], source: '', ...row });

  // Purview retention policies and label policies (Get-RetentionCompliancePolicy returns both; the rule says which).
  const groupRules = rs => { const m = new Map(); for (const r of rs) for (const k of new Set([low(r.Policy), bare(r.Policy), bare(r.PolicyGuid)].filter(Boolean))) m.set(k, [...(m.get(k) || []), r]); return m; };
  const rulesFor = (m, p) => m.get(low(p.Name)) || m.get(bare(p.Guid)) || [];
  const rulesBy = groupRules(rulesRead.rows);
  const labelPublishers = new Map();
  for (const p of policiesRead.rows) {
    const rules = rulesFor(rulesBy, p);
    const publish = rules.flatMap(r => list(r.PublishComplianceTag).map(t => t.split(',')[0]));
    const apply = rules.flatMap(r => list(r.ApplyComplianceTag));
    const kind = apply.length ? 'autoLabelPolicy' : publish.length ? 'labelPolicy' : 'retentionPolicy';
    const kindUnknown = !rulesRead.ok;
    for (const t of [...publish, ...apply]) labelPublishers.set(low(t), [...(labelPublishers.get(low(t)) || []), p.Name]);
    const locs = locationsOf(p);
    const cov = byLocation(p, coveredBy(p.Guid));
    const mailboxLoc = locs.some(l => /Exchange|ModernGroup|Teams|Skype/.test(l.prop) || l.prop === 'AdaptiveScopeLocation');
    const ruleText = kind === 'retentionPolicy' ? rules.map(r => durationWords(r.RetentionDuration, r.RetentionComplianceAction, r.ExpirationDateOption)).filter(Boolean).join('; ') : kind === 'labelPolicy' ? `Publishes: ${publish.join(', ')}` : `Applies: ${apply.join(', ')}${rules.some(r => r.ContentMatchQuery) ? ' (by query)' : ''}`;
    const action = ruleText || (rulesRead.ok ? '' : 'Not read: the rule read failed');
    const on = enforced(p);
    add(kind, {
      ...(kindUnknown ? { kindName: 'Retention or label policy (rules not read)' } : {}),
      name: p.Name, guid: bare(p.Guid), on, kindUnknown, detailError: p.DetailError || '', status: `${isOn(p) ? 'On' : 'Off'}${p.DetailError ? ', locations unverified' : ''}${p.Mode && !/enforce/i.test(p.Mode) ? `, ${p.Mode}` : ''}${p.DistributionStatus && !/success/i.test(p.DistributionStatus) ? `, ${p.DistributionStatus}` : ''}`,
      action, appliesTo: `${detailNote(p)}${locationWords(locs) || 'No locations'}`, locked: yes(p.RestrictiveRetention),
      impactedCount: mailboxLoc ? countOf(cov.boxes.length) : null, impactedNames: boxesOk ? cov.boxes.map(who) : [],
      impacted: kind === 'labelPolicy' && mailboxLoc ? (boxesOk ? `${countWords(cov.boxes.length)} can use its labels; nothing is kept until an item is labelled` : NOT_READ) : mailboxLoc ? countWords(cov.boxes.length, `${cov.orgWide ? ' (organization-wide)' : cov.how === 'location' ? ' (from its locations)' : ''}${cov.excluded.length ? `, ${cov.excluded.length} excluded` : ''}`) : 'Sites and accounts listed under Applies to',
      locations: locs, excludedNames: cov.excluded.map(who), rules,
      source: `Get-RetentionCompliancePolicy, Get-RetentionComplianceRule; mailboxes counted from Get-Mailbox InPlaceHolds${cov.orgWide ? ' and Get-OrganizationConfig InPlaceHolds' : ''}`,
      ...(kindUnknown ? { impactedCount: null, impactedNames: [], impacted: 'Not counted: the rule read failed, so this may be a label policy, which keeps nothing by itself' } : {}),
      ...(on ? {} : idleImpact(p, notEnforcedWhy(p), locs)),
    });
  }
  // Newer locations (Teams chats, private channels, Copilot).
  const appRulesBy = groupRules(appRulesRead.rows);
  for (const p of appRead.rows) {
    const rules = rulesFor(appRulesBy, p);
    const cov = byLocation(p, coveredBy(p.Guid));
    const on = enforced(p);
    add('appPolicy', {
      name: p.Name, guid: bare(p.Guid), on, detailError: p.DetailError || '', status: `${isOn(p) ? 'On' : 'Off'}${p.DetailError ? ', locations unverified' : ''}${p.Mode && !/^enforce$/i.test(p.Mode) ? `, ${p.Mode}` : ''}`,
      action: rules.map(r => durationWords(r.RetentionDuration, r.RetentionComplianceAction, r.ExpirationDateOption)).filter(Boolean).join('; ') || (appRulesRead.ok ? '' : 'Not read: the rule read failed'),
      appliesTo: `${detailNote(p)}${list(p.Applications).join(', ') || 'Apps'}: ${list(p.ExchangeLocation).join(', ') || 'see policy'}`, locked: yes(p.RestrictiveRetention),
      impactedCount: countOf(cov.boxes.length), impactedNames: boxesOk ? cov.boxes.map(who) : [], impacted: countWords(cov.boxes.length, cov.orgWide ? ' (organization-wide)' : ''),
      rules, source: 'Get-AppRetentionCompliancePolicy, Get-AppRetentionComplianceRule',
      ...(on ? {} : idleImpact(p, notEnforcedWhy(p), [{ prop: 'App', words: list(p.Applications).join(', ') || 'Teams/Copilot locations', items: [] }])),
    });
  }
  // Retention labels: what they do, which policies put them out, and how many mailboxes hold items they keep.
  const tagHeld = userBoxes.filter(b => yes(b.m.ComplianceTagHoldApplied));
  for (const t of labelsRead.rows) {
    const by = labelPublishers.get(low(t.Name)) || [];
    const known = policiesRead.ok && rulesRead.ok;
    add('label', {
      name: t.Name, guid: bare(t.Guid), status: by.length ? 'Published' : known ? 'Not in any policy' : 'Not read: publishing policies unknown',
      action: `${durationWords(t.RetentionDuration, t.RetentionAction, t.RetentionType) || 'No retention (classification only)'}${yes(t.Regulatory) ? ', regulatory record' : yes(t.IsRecordLabel) ? ', record' : ''}`,
      appliesTo: by.length ? `Policies: ${by.join(', ')}${known ? '' : ' (and possibly others: a policy read failed)'}` : known ? 'Not published' : 'Not read', locked: yes(t.Regulatory),
      impacted: by.length ? 'Items users or auto-apply labelled' : known ? 'Nothing until published' : 'Not read: items may still carry it', impactedCount: null,
      source: 'Get-ComplianceTag; publishing policies from Get-RetentionComplianceRule',
    });
  }
  if (tagHeld.length) add('setting', { name: 'Retention label hold on items', status: 'On', action: 'Items carry a label that keeps them', appliesTo: 'Mailboxes with ComplianceTagHoldApplied', impactedCount: tagHeld.length, impactedNames: tagHeld.map(who), impacted: countWords(tagHeld.length), source: 'Get-Mailbox ComplianceTagHoldApplied' });
  // Adaptive scopes and the policies that use them.
  for (const s of scopesRead.rows) {
    const users = rows.filter(r => arr(r.locations).some(l => l.prop === 'AdaptiveScopeLocation' && l.items.some(i => low(i) === low(s.Name))));
    add('adaptiveScope', { name: s.Name, status: String(s.LocationType || ''), action: 'Chooses who a policy covers', appliesTo: String(s.RawQuery || s.FilterConditions || '').slice(0, 400) || 'See the scope', impacted: users.length ? `Used by: ${users.map(u => u.name).join(', ')}` : policiesRead.ok && appRead.ok ? 'Not used by any policy' : 'Not read: a policy read failed', impactedCount: null, source: 'Get-AdaptiveScope' });
  }
  // eDiscovery holds.
  const caseName = new Map([...casesRead.rows, ...premiumRead.rows].map(c => [bare(c.Identity || c.Guid), c.Name]));
  const holdRulesBy = groupRules(holdRulesRead.rows);
  for (const h of holdsRead.rows) {
    const cov = byLocation(h, coveredBy(h.Guid));
    const locs = locationsOf(h);
    const rule = rulesFor(holdRulesBy, h)[0];
    const on = isOn(h);
    const holdAction = !holdRulesRead.ok ? 'Not read: the hold rule read failed, so any query that limits the hold is unknown' : rule?.ContentMatchQuery ? `Keep items matching: ${String(rule.ContentMatchQuery).slice(0, 200)}` : 'Keep everything';
    add('caseHold', {
      name: h.Name, guid: bare(h.Guid), on, detailError: h.DetailError || '', status: `${on ? 'On' : 'Off'}${h.DetailError ? ', locations unverified' : ''}${h.DistributionStatus && !/success/i.test(h.DistributionStatus) ? `, ${h.DistributionStatus}` : ''}`,
      action: holdAction, appliesTo: `${detailNote(h)}${caseName.get(bare(h.CaseId)) ? `Case ${caseName.get(bare(h.CaseId))}. ` : ''}${locationWords(locs) || 'No locations'}`,
      impactedCount: countOf(cov.boxes.length), impactedNames: boxesOk ? cov.boxes.map(who) : [], impacted: countWords(cov.boxes.length), locations: locs,
      ...(on ? {} : idleImpact(h, 'Off', locs)),
      source: 'Get-ComplianceCase, then Get-CaseHoldPolicy -Case -DistributionDetail and Get-CaseHoldRule -Policy for each; mailboxes counted from Get-Mailbox InPlaceHolds (UniH)',
    });
  }
  // Litigation hold (one row), legacy In-Place Holds (one row), and the mailbox settings.
  const lit = userBoxes.filter(b => yes(b.m.LitigationHoldEnabled));
  add('litigation', { name: 'Litigation hold', readFailed: !boxesOk, status: !boxesOk ? 'Not read' : lit.length ? 'On' : partial ? 'Not used on the mailboxes read' : 'Not used', action: lit.length ? [...new Set(lit.map(b => (daysOf(b.m.LitigationHoldDuration) ? `Keep ${spanWords(b.m.LitigationHoldDuration)} from when received` : 'Keep forever')))].join('; ') : boxesOk ? DASH_WORD : NOT_READ, appliesTo: 'Each mailbox where it is turned on', impactedCount: countOf(lit.length), impactedNames: lit.map(who), impacted: countWords(lit.length), source: 'Get-Mailbox LitigationHoldEnabled, LitigationHoldDuration' });
  const legacy = boxes.filter(b => b.holds.some(h => !h.prefix && !h.excluded && h.value));
  if (legacy.length) add('inPlace', { name: 'In-Place Holds (retired eDiscovery)', status: 'On', action: 'Keep (cannot be changed any more; remove to release)', appliesTo: 'Mailboxes with an unprefixed InPlaceHolds value', impactedCount: legacy.length, impactedNames: legacy.map(who), impacted: countWords(legacy.length), source: 'Get-Mailbox InPlaceHolds (no prefix)' });
  // MRM retention policies (by mailbox assignment) and tags.
  const tagByName = new Map(tagsRead.rows.map(t => [low(t.Name), t]));
  const tagUsers = new Map();
  for (const p of mrmRead.rows) {
    const tags = list(p.RetentionPolicyTagLinks);
    for (const t of tags) tagUsers.set(low(t), [...(tagUsers.get(low(t)) || []), p.Name]);
    const using = userBoxes.filter(b => low(b.m.RetentionPolicy) === low(p.Name) || (!b.m.RetentionPolicy && yes(p.IsDefault)));
    const deletes = tags.map(t => tagByName.get(low(t))).filter(t => t && yes(t.RetentionEnabled) && /delete/i.test(t.RetentionAction || '')).length;
    add('mrmPolicy', { name: p.Name, status: yes(p.IsDefault) ? 'Default' : 'Assigned', action: `${tags.length} tag${tags.length === 1 ? '' : 's'}${!tagsRead.ok ? ' (tag settings not read)' : deletes ? `, ${deletes} that delete` : ''}`, appliesTo: 'Mailboxes it is assigned to', impactedCount: countOf(using.length), impactedNames: using.map(who), impacted: countWords(using.length), tags, source: 'Get-RetentionPolicy; mailboxes from Get-Mailbox RetentionPolicy' });
  }
  for (const t of tagsRead.rows) {
    const inPolicies = tagUsers.get(low(t.Name)) || [];
    add('mrmTag', { name: t.Name, status: `${yes(t.RetentionEnabled) ? 'On' : 'Off'}, ${t.Type || ''}`.replace(/, $/, ''), action: durationWords(t.AgeLimitForRetention, t.RetentionAction) || MRM_WORDS[low(t.RetentionAction)] || String(t.RetentionAction || ''), appliesTo: inPolicies.length ? `In: ${inPolicies.join(', ')}` : mrmRead.ok ? 'Not in any MRM policy' : 'Not read: the MRM policy read failed', impacted: inPolicies.length ? 'Mailboxes on those policies' : mrmRead.ok ? 'Nothing' : 'Not read', impactedCount: null, source: 'Get-RetentionPolicyTag' });
  }
  const setting = (name, pick, action, src) => {
    const hit = userBoxes.filter(pick);
    if (hit.length) add('setting', { name, status: 'On', action, appliesTo: 'Each mailbox where it is set', impactedCount: hit.length, impactedNames: hit.map(who), impacted: countWords(hit.length), source: src });
  };
  setting('Retention hold (MRM paused)', b => yes(b.m.RetentionHoldEnabled), 'MRM tags do not move or delete mail while it is on', 'Get-Mailbox RetentionHoldEnabled');
  setting('Retention processing off (mailbox)', b => yes(b.m.ElcProcessingDisabled), 'MRM and Purview deletes are not processed for the mailbox', 'Get-Mailbox ElcProcessingDisabled');
  setting('Single item recovery off', b => b.m.SingleItemRecoveryEnabled != null && !yes(b.m.SingleItemRecoveryEnabled), 'Users can purge deleted items before the deleted items window ends (when no hold applies)', 'Get-Mailbox SingleItemRecoveryEnabled');
  const shortKeep = userBoxes.filter(b => { const d = daysOf(b.m.RetainDeletedItemsFor); return d != null && d < 14; });
  if (shortKeep.length) add('setting', { name: 'Deleted items kept less than the 14-day default', status: 'On', action: [...new Set(shortKeep.map(b => `${daysOf(b.m.RetainDeletedItemsFor)} days`))].join(', '), appliesTo: 'RetainDeletedItemsFor below 14 days (the default; 30 is the maximum)', impactedCount: shortKeep.length, impactedNames: shortKeep.map(who), impacted: countWords(shortKeep.length), source: 'Get-Mailbox RetainDeletedItemsFor' });
  if (yes(org.ElcProcessingDisabled)) add('setting', { name: 'Retention processing off (organization)', status: 'On', action: 'Retention is not processed for any mailbox', appliesTo: 'The whole organization', impactedCount: userBoxes.length, impacted: 'Every mailbox', source: 'Get-OrganizationConfig ElcProcessingDisabled' });
  // Group expiration.
  for (const g of expiry.rows) {
    const scope = String(g.managedGroupTypes || '');
    add('groupExpiry', { name: 'Microsoft 365 group expiration', status: /none/i.test(scope) ? 'Off' : 'On', action: `Groups not renewed are deleted after ${g.groupLifetimeInDays} days`, appliesTo: /all/i.test(scope) ? 'All Microsoft 365 groups' : /selected/i.test(scope) ? 'Selected Microsoft 365 groups' : 'No groups', impactedCount: /all/i.test(scope) && groupBoxesRead.ok ? groupBoxes.length : null, impacted: /all/i.test(scope) ? (groupBoxesRead.ok ? `${groupBoxes.length} group mailbox${groupBoxes.length === 1 ? '' : 'es'}` : 'Not read: the group mailbox read failed') : /selected/i.test(scope) ? 'Selected groups' : 'Nothing', source: 'Graph GET /groupLifecyclePolicies' });
  }

  // Coverage by location: which retention policies that are on keep or delete each place. Label policies are listed
  // apart: publishing a label keeps nothing until an item carries it (auto-apply policies do label items). When the
  // policy read failed, every location says Not read rather than None.
  const coverageRead = policiesRead.ok && rulesRead.ok;
  const coverage = LOCATIONS.map(([prop, words]) => {
    const here = kinds => rows.filter(r => kinds.includes(r.kind) && r.on && arr(r.locations).some(l => l.prop === prop));
    const pols = here(['retentionPolicy']);
    return {
      location: words, notRead: !coverageRead, unverified: rows.some(r => ['retentionPolicy', 'labelPolicy', 'autoLabelPolicy'].includes(r.kind) && r.detailError),
      policies: pols.map(r => r.name), all: pols.filter(r => r.locations.some(l => l.prop === prop && l.all)).map(r => r.name),
      labels: here(['labelPolicy', 'autoLabelPolicy']).map(r => r.name),
    };
  });
  const reads = [
    ['policies', policiesRead], ['rules', rulesRead], ['appPolicies', appRead], ['appRules', appRulesRead], ['labels', labelsRead], ['scopes', scopesRead],
    ['cases', casesRead], ['premiumCases', premiumRead], ['caseHolds', holdsRead], ['caseHoldRules', holdRulesRead],
    ['mailboxes', boxesRead], ['inactive', inactiveRead], ['groupMailboxes', groupBoxesRead], ['org', orgRead], ['mrmPolicies', mrmRead], ['mrmTags', tagsRead], ['groupExpiry', expiry], ['organization', orgInfoRead], ['skus', skusRead],
  ].map(([id, r]) => ({ id, ok: r.ok, count: r.rows.length, error: r.error || '' }));
  const order = Object.fromEntries(KINDS.map((k, i) => [k.id, i]));
  rows.sort((a, b) => order[a.kind] - order[b.kind] || String(a.name).localeCompare(String(b.name)));
  const unverified = rows.filter(r => r.detailError).map(r => r.name);
  const t = orgInfoRead.rows[0] || {};
  const domains = arr(t.verifiedDomains);
  const tenant = orgInfoRead.ok && orgInfoRead.rows.length ? { name: String(t.displayName || ''), id: String(t.id || ''), defaultDomain: String((domains.find(d => d.isDefault) || {}).name || ''), domains: domains.map(d => String(d.name || '')).filter(Boolean) } : null;
  const subscriptions = skusRead.ok ? skusRead.rows.map(k => ({ name: SKUS[k.skuPartNumber]?.name || String(k.skuPartNumber || 'Unnamed subscription'), part: String(k.skuPartNumber || ''), status: String(k.capabilityStatus || ''), used: Number.isFinite(k.consumedUnits) ? k.consumedUnits : null, total: Number.isFinite(k.prepaidUnits?.enabled) ? k.prepaidUnits.enabled : null })).sort((a, b) => a.name.localeCompare(b.name)) : null;
  return { tenant, subscriptions, rows, coverage, reads, unverified, mailboxCount: boxesOk ? userBoxes.length : null, groupCount: groupBoxesRead.ok ? groupBoxes.length : null, orgHolds: orgHolds.length };
}
// The portal each portal page belongs to, by its address. Order is the order of the columns in the org chart.
// title is how the org chart heads each portal column (owner's wording, 2026-11-30). wide: its pages are laid out three
// across, because most pages are in Purview.
export const PORTAL_FAMILIES = [
  { id: 'purview', name: 'Microsoft Purview portal', title: 'Microsoft Purview Portal', wide: true, host: 'purview.microsoft.com', url: PURVIEW },
  { id: 'exchange', name: 'Exchange admin center', title: 'Exchange Admin Center', host: 'admin.exchange.microsoft.com', url: EAC },
  { id: 'entra', name: 'Microsoft Entra admin center', title: 'Microsoft Entra Admin Center', host: 'entra.microsoft.com', url: ENTRA },
];

/**
 * Retention and hold policies as an org chart: the subscriptions at the top, the tenant under them, then each portal,
 * then each portal page with every policy object that is changed there. Every portal page keeps its box even when it
 * holds nothing. A page whose kinds were not read says so instead of showing 0.
 */
export function orgChart(report) {
  const reads = arr(report?.reads);
  const failed = id => reads.some(r => r.id === id && !r.ok);
  const why = id => reads.find(r => r.id === id && !r.ok)?.error || '';
  const rows = arr(report?.rows);
  // A row that stands for a failed read (readFailed, e.g. Litigation hold when the mailbox read failed) is not a policy
  // object found in the tenant, so it is not counted. A row that was read but has an unknown detail is counted.
  const real = r => !r.readFailed;
  // The reads behind each portal page. A page with no kinds only shows policies (view only).
  // appRules and caseHoldRules only add details to objects already counted, so they do not change a count.
  const PAGE_READS = { retention: ['policies', 'rules', 'appPolicies'], labels: ['labels'], labelPolicies: ['policies', 'rules'], adaptiveScopes: ['scopes'], policyLookup: [], cases: ['cases', 'premiumCases', 'caseHolds'], holdReport: [], mrm: ['mrmPolicies'], mrmTags: ['mrmTags'], mailboxes: ['mailboxes', 'inactive', 'groupMailboxes', 'org'], groupExpiry: ['groupExpiry'] };
  // Reads the count cannot do without: if one fails, the number is unknown ("?"), not "at least".
  // retention needs rules: without them label policies cannot be told from retention policies, so its count can be
  // too high. labelPolicies needs both policies and rules. Every eDiscovery hold comes from caseHolds.
  const DECISIVE = { retention: ['rules'], labelPolicies: ['policies', 'rules'], cases: ['caseHolds'] };
  const pages = Object.entries(MAP_PORTALS).map(([key, pg]) => {
    const kinds = KINDS.filter(k => k.portal === key).map(k => k.id);
    const items = rows.map((r, i) => ({ r, i })).filter(x => kinds.includes(x.r.kind) && real(x.r));
    const needed = arr(PAGE_READS[key]);
    const notRead = needed.filter(failed);
    const state = !kinds.length ? 'viewOnly'
      : !notRead.length ? 'read'
        : notRead.length === needed.length || arr(DECISIVE[key]).some(failed) || !items.length ? 'notRead' : 'partial';
    return { key, name: pg.name.split(' > ').slice(1).join(' > ') || pg.name, fullName: pg.name, url: pg.url, checked: pg.checked, kinds, count: items.length, rows: items.map(x => x.i), state, notRead, notReadWhy: notRead.map(id => `${id}: ${why(id)}`) };
  });
  // A partly read total of 0 says nothing ("0+"), so it is unknown ("?") instead.
  const combine = (states, count) => {
    const s = states.filter(x => x !== 'viewOnly');
    if (!s.length || s.every(x => x === 'read')) return 'read';
    return s.every(x => x === 'notRead') || !count ? 'notRead' : 'partial';
  };
  const portals = PORTAL_FAMILIES.map(f => {
    const own = pages.filter(pg => pg.url.includes(f.host));
    const count = own.reduce((n, pg) => n + pg.count, 0);
    return { ...f, pages: own, count, state: combine(own.map(pg => pg.state), count) };
  });
  const tenant = report?.tenant || null;
  const tenantCount = portals.reduce((n, f) => n + f.count, 0);
  const orgRead = reads.find(r => r.id === 'organization');
  const subs = report?.subscriptions || null;
  return {
    subscription: { count: subs ? subs.length : null, state: subs ? 'read' : 'notRead', notReadWhy: why('skus') || 'Not read.', items: arr(subs).map(s => `${s.name}${s.status && !/^enabled$/i.test(s.status) ? ` (${s.status})` : ''}${s.total != null ? `: ${s.used ?? '?'} of ${s.total} licences in use` : ''}`) },
    tenant: { name: tenant?.name || '', nameNotRead: !tenant, notReadWhy: why('organization') || (orgRead?.ok ? 'the organization read returned nothing' : 'Not read.'), count: tenantCount, state: combine(portals.map(f => f.state), tenantCount), items: tenant ? [tenant.defaultDomain ? `Default domain: ${tenant.defaultDomain}` : '', tenant.id ? `Tenant ID: ${tenant.id}` : '', tenant.domains.length ? `${tenant.domains.length} verified domain${tenant.domains.length === 1 ? '' : 's'}: ${tenant.domains.join(', ')}` : ''].filter(Boolean) : [] },
    portals,
  };
}

/** The front of a chart box: the number shown, its flag, and the same meaning in words for screen readers. */
export function chartFront(count, state, noun = ['item', 'items']) {
  const n = count ?? 0;
  const words = `${n} ${n === 1 ? noun[0] : noun[1]}`;
  if (state === 'viewOnly') return { shown: '—', flag: 'View only', words: 'view only: no policies are changed here' };
  if (state === 'notRead') return { shown: '?', flag: 'Not read', words: 'not read: the number is unknown' };
  if (state === 'partial') return { shown: `${n}+`, flag: 'Some not read', words: `at least ${words}, some not read` };
  return { shown: String(n), flag: '', words };
}

const DASH_WORD = 'Not used';

export function demoMap() {
  const ok = (name, value) => ({ name, ok: true, value });
  const box = (name, extra = {}) => ({ DisplayName: name, PrimarySmtpAddress: `${name.toLowerCase().replace(/\s+/g, '.')}@contoso.com`, RecipientTypeDetails: 'UserMailbox', RetentionPolicy: 'Default MRM Policy', InPlaceHolds: [], SingleItemRecoveryEnabled: true, RetainDeletedItemsFor: '14.00:00:00', ...extra });
  return {
    exo: { ok: true, commands: [
      ok('mailboxes', [box('Megan Bowen', { LitigationHoldEnabled: true, InPlaceHolds: ['UniH9f3c1b2a00004000800000000000c001'] }), box('Alex Wilber', { RetentionHoldEnabled: true }), box('Sales', { RecipientTypeDetails: 'SharedMailbox', InPlaceHolds: ['-mbx5c1a2b3c000040008000000000000a01'], SingleItemRecoveryEnabled: false }), box('Diego Siciliani', { ComplianceTagHoldApplied: true, RetentionPolicy: 'Finance 2 years' }), box('Adele Vance', { RetainDeletedItemsFor: '7.00:00:00' })]),
      ok('inactive', [box('Lee Gu', { LitigationHoldEnabled: true, LitigationHoldDuration: '2555' })]),
      ok('groupMailboxes', [box('Project Falcon', { RecipientTypeDetails: 'GroupMailbox' })]),
      ok('org', [{ InPlaceHolds: ['mbx5c1a2b3c000040008000000000000a01:2', 'grp7d2e4f5a000040008000000000000b02:3'], ElcProcessingDisabled: false }]),
      ok('mrmPolicies', [{ Name: 'Default MRM Policy', IsDefault: true, RetentionPolicyTagLinks: ['Default 2 year move to archive', 'Deleted Items'] }, { Name: 'Finance 2 years', IsDefault: false, RetentionPolicyTagLinks: ['Delete after 2 years'] }]),
      ok('mrmTags', [{ Name: 'Default 2 year move to archive', Type: 'All', RetentionEnabled: true, AgeLimitForRetention: '730.00:00:00', RetentionAction: 'MoveToArchive' }, { Name: 'Deleted Items', Type: 'DeletedItems', RetentionEnabled: true, AgeLimitForRetention: '30.00:00:00', RetentionAction: 'DeleteAndAllowRecovery' }, { Name: 'Delete after 2 years', Type: 'All', RetentionEnabled: true, AgeLimitForRetention: '730.00:00:00', RetentionAction: 'DeleteAndAllowRecovery' }]),
    ] },
    ipps: { ok: true, commands: [
      ok('policies', [
        { Name: 'Keep all mail 7 years', Guid: '5c1a2b3c-0000-4000-8000-000000000a01', Enabled: true, Mode: 'Enforce', DistributionStatus: 'Success', ExchangeLocation: ['All'], RestrictiveRetention: false },
        { Name: 'Groups 3 years', Guid: '7d2e4f5a-0000-4000-8000-000000000b02', Enabled: true, Mode: 'Enforce', DistributionStatus: 'Success', ModernGroupLocation: ['All'], SharePointLocation: ['https://contoso.sharepoint.com/sites/legal'] },
        { Name: 'Publish HR labels', Guid: '5c1a2b3c-0000-4000-8000-000000000a02', Enabled: true, Mode: 'Enforce', DistributionStatus: 'Success', ExchangeLocation: ['All'], SharePointLocation: ['All'], OneDriveLocation: ['All'] },
      ]),
      ok('rules', [
        { Name: 'Keep all mail 7 years', Policy: 'Keep all mail 7 years', RetentionDuration: '2555', RetentionComplianceAction: 'Keep', ExpirationDateOption: 'CreationAgeInDays' },
        { Name: 'Groups 3 years', Policy: 'Groups 3 years', RetentionDuration: '1095', RetentionComplianceAction: 'KeepAndDelete', ExpirationDateOption: 'ModificationAgeInDays' },
        { Name: 'Publish HR labels rule', Policy: 'Publish HR labels', PublishComplianceTag: ['HR record,false'] },
      ]),
      ok('appPolicies', []), ok('appRules', []),
      ok('labels', [{ Name: 'HR record', RetentionAction: 'Keep', RetentionDuration: '2555', RetentionType: 'TaggedAgeInDays', IsRecordLabel: true }, { Name: 'Unused draft label', RetentionAction: 'Delete', RetentionDuration: '365' }]),
      ok('scopes', []),
      ok('caseHolds', [{ Name: 'Contoso v. Fabrikam hold', Guid: '9f3c1b2a-0000-4000-8000-00000000c001', CaseId: 'case1', Enabled: true, DistributionStatus: 'Success', ExchangeLocation: ['megan.bowen@contoso.com'] }]),
      ok('caseHoldRules', [{ Policy: 'Contoso v. Fabrikam hold', ContentMatchQuery: '' }]),
      ok('cases', [{ Identity: 'case1', Name: 'Contoso v. Fabrikam' }]),
      ok('premiumCases', []),
    ] },
    graph: {
      groupExpiry: { ok: true, value: [{ groupLifetimeInDays: 180, managedGroupTypes: 'All' }] },
      organization: { ok: true, value: [{ id: 'aaaaaaaa-0000-4000-8000-00000000c0de', displayName: 'Contoso', verifiedDomains: [{ name: 'contoso.com', isDefault: true }, { name: 'contoso.onmicrosoft.com', isDefault: false }] }] },
      skus: { ok: true, value: [{ skuPartNumber: 'SPE_E5', capabilityStatus: 'Enabled', consumedUnits: 7, prepaidUnits: { enabled: 10 } }] },
    },
  };
}

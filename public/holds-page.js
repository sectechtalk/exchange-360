// Organization > Compliance > Holds and recovery. One read-only report over every place hold and recovery data lives:
// every mailbox (active, group, inactive, soft-deleted) with every hold named, Entra deleted users and groups, the
// organization-wide holds, Purview retention policies and eDiscovery holds, restore requests, and findings. Every value
// says which read it came from. Restore and recover commands are shown for the admin to run; Ex360 never runs them.
import { SOURCES, CONTENT_PLACES, PORTAL_PAGES, STATE_WORDS, ACTION_WORDS, SOFT_DELETE_DAYS, FOLDER_CHOICES, FOLDER_ORDER, FOLDER_TIERS, MAX_FOLDER_READS, restoreCommands, sizeWords, holdsCommands, holdsHeadings, holdWords, keptByWords, holdsNote, holdsStatusWords, LABEL_HOLD_WORDS } from '/lib/holds.js';
import { savedRunsPane, historyPane } from './holds-runs-page.js';

const DASH = '—';
const TONE = { high: ['high', 'HIGH'], medium: ['medium', 'CHECK'], info: ['info', 'INFO'] };
const AREA = { exo: 'Exchange Online PowerShell', ipps: 'Security & Compliance PowerShell', graph: 'Microsoft Graph', none: 'Not read by this page' };
// Kept for the visit, so leaving the page and coming back keeps the last report.
const view = { data: null, folders: MAX_FOLDER_READS };

async function getJson(url) {
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  return res.json();
}
const when = iso => {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return DASH;
  const d = new Date(t);
  return { show: d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }), text: d.toLocaleString(), sort: d.toISOString() };
};
const yesNo = v => (v === true ? 'On' : v === false ? 'Off' : DASH);
const holdName = h => `${h.name || `Unnamed ${h.kind.toLowerCase()}`}${h.case ? ` (case ${h.case})` : ''}`;
const days = n => (n == null ? DASH : { show: `${n} day${n === 1 ? '' : 's'}`, text: `${n} days`, sort: n });

export function renderHolds(ctx) {
  const { el, panel, h2, p, note, table, busy, flash, callout, denied, openDetails, pageEl } = ctx;
  const root = el('div', { class: 'stack' });
  pageEl.replaceChildren(root);
  const src = id => SOURCES.find(s => s.id === id);
  const fromLine = id => { const s = src(id); return s ? `${s.command} (${AREA[s.read]})` : ''; };
  const tag = sev => { const [cls, words] = TONE[sev] || TONE.info; return { show: el('span', { class: `report-tag ${cls}`, text: words }), text: words, sort: ['high', 'medium', 'info'].indexOf(sev) }; };
  const portalLink = page => (page ? { show: el('a', { class: 'obj-link', href: page.url, target: '_blank', rel: 'noopener noreferrer', text: page.name }), text: page.name, sort: page.name } : DASH);
  const copyBox = (title, command, kind) => {
    const pre = el('pre', { class: 'report-pre', text: command });
    const copy = el('button', { class: 'btn sm', type: 'button', text: 'Copy', onclick: async e => {
      const b = e.currentTarget;
      try { await navigator.clipboard.writeText(command); flash(b, 'Copied'); } catch { flash(b, 'Copy blocked: select the text'); }
    } });
    return el('div', { class: 'stack' }, el('div', { class: 'spread' }, el('strong', { text: `${title}${kind === 'change' ? ' (changes the tenant: Ex360 never runs this)' : ''}` }), copy), pre);
  };

  // ------------------------------------------------------------------ Run
  const runBody = el('div', { class: 'stack' });
  const runPane = panel(h2('Run the holds and recovery report'), runBody);
  root.append(
    p('Every mailbox in the tenant with every kind of hold on it, named, plus every mailbox and user that is deleted but still recoverable, and for how long. It reads every place this data lives (listed under Where this data lives) and says which read each value came from. Ex360 only reads; restore commands are shown for you to run.'),
    runPane,
    savedRunsPane(ctx),
    historyPane(ctx));
  const status = el('div', { class: 'stack', role: 'status', 'aria-live': 'polite' });
  const run = el('button', { class: 'btn primary', type: 'button', text: view.data ? 'Run the report again' : 'Run the report', onclick: e => busy(e.currentTarget, 'Reading every hold location…', async () => {
    status.replaceChildren(el('p', { class: 'loading', text: 'Reading mailboxes, inactive and soft-deleted mailboxes, Recoverable Items folders, Purview policies and Entra deleted users. This takes about a minute, longer on a big tenant.' }));
    const res = await getJson(`/api/holds?folders=${view.folders}${ctx.demo ? '&demo=1' : ''}`).catch(err => ({ ok: false, message: String(err.message || err) }));
    view.data = res;
    ctx.rerender();
  }) });
  const choose = el('select', { id: 'holds-folders', 'aria-label': 'Recoverable Items subfolders' }, ...FOLDER_CHOICES.map(c => el('option', { value: String(c.value), text: c.label, ...(c.value === view.folders ? { selected: '' } : {}) })));
  choose.addEventListener('change', () => { view.folders = Number(choose.value); });
  runBody.append(
    el('label', { class: 'stack', for: 'holds-folders' }, el('span', { text: 'Read the Recoverable Items subfolders for' }), choose),
    p('The Recoverable Items total is read for every mailbox. The subfolders (Deletions, Purges, DiscoveryHolds, Versions) can only be read one mailbox at a time, about a second each (an estimate), so you choose how many. They are read in this order, so you know ahead of time who is included:', 'muted'),
    el('ol', { class: 'steps' }, ...FOLDER_ORDER.map(t => el('li', { text: t }))),
    el('div', { class: 'row' }, run), status,
    el('h3', { text: 'What it runs (all reads)' }),
    el('pre', { class: 'report-pre', text: holdsCommands().join('\n') }));

  const data = view.data;
  if (!data) {
    status.replaceChildren(note('No report yet. Select Run the report.'));
    appendStatic();
    return;
  }
  const block = denied(data);
  if (data.ok === false || block) {
    status.replaceChildren(callout(block || { label: data.label || 'The report did not run', message: data.message || 'Exchange Online PowerShell did not return a result.', authorized: true }));
    appendStatic();
    return;
  }
  const r = data.report;
  const failed = r.reads.filter(x => !x.ok);
  // A pane heading never shows 0 for a read that failed: it says Not read (sections start collapsed, so the heading is
  // all most people see).
  const heads = holdsHeadings(r, data.compliance);
  const { notRead, notReadWhy, purviewOff, caseGap, holdsNotRead } = heads;
  status.replaceChildren(...[
    data.source === 'demo' ? note('Demo data (fictional Contoso), not your tenant.') : null,
    p(holdsStatusWords(r, heads, data.seconds)),
    data.compliance && data.compliance !== true ? callout({ label: data.compliance.label || 'Purview not read', message: data.compliance.message || 'Hold GUIDs are shown without names.', authorized: data.compliance.authorized !== false }) : null,
    failed.length ? callout({ label: `${failed.length} read${failed.length === 1 ? '' : 's'} failed`, message: failed.map(f => `${src(f.id)?.command || f.id}: ${f.error}`).join(' | '), authorized: true }) : null,
    r.truncated ? note(`Recoverable Items subfolders were read for ${r.folderLimit} of ${r.plan?.total ?? 'all'} mailboxes. The ones skipped are listed by name under Recoverable Items subfolders.`) : null,
  ].filter(Boolean));


  // ------------------------------------------------------------------ Findings
  const findingsPane = panel(h2(`Findings: ${r.findings.length}`));
  if (!r.findings.length) findingsPane.append(note('Nothing to flag.'));
  else findingsPane.append(table(['Severity', 'Finding', 'Details', 'Fix it in'], r.findings.map(f => [tag(f.severity), f.title, f.detail, portalLink(f.portal)]), {
    countLabel: ['finding', 'findings'],
    onRowClick: i => { const f = r.findings[i]; openDetails(f.title, p(f.detail), f.portal ? el('p', {}, el('a', { class: 'obj-link', href: f.portal.url, target: '_blank', rel: 'noopener noreferrer', text: `Open ${f.portal.name}` })) : null, f.command ? copyBox('Command', f.command, f.commandKind === 'read' ? 'read' : 'change') : null); },
  }));
  root.append(findingsPane);

  // ------------------------------------------------------------------ Every mailbox
  const boxPane = panel(h2(`Every mailbox and its holds: ${heads.mailboxes}`));
  if (heads.boxGap.length) boxPane.append(callout({ label: 'Some mailboxes were not read', message: `${heads.boxGap.map(id => `${src(id)?.where || id}: ${r.reads.find(x => x.id === id)?.error || 'the read failed'}`).join(' | ')}. Mailboxes from those reads are missing from this list.`, authorized: true }));
  boxPane.append(p('Display name, Email address, Recipient type and Archive status are the Exchange admin center Mailboxes columns. The hold columns are what the admin center does not show. Select a row for every value, where it came from, and the commands to recover it.', 'muted'));
  const holdsCell = row => {
    const list = row.holds.map(holdName);
    return list.length ? list.join('; ') : DASH;
  };
  boxPane.append(table(['Display name', 'Email address', 'Recipient type', 'Archive status', 'State', 'On hold', 'Litigation hold', 'Holds (named)', 'Organization-wide retention', 'Retention label hold', 'Delay hold', 'Recoverable Items', 'Days left'], r.rows.map(row => [
    row.displayName || DASH, row.email || DASH, row.type || DASH, row.archive || DASH, STATE_WORDS[row.state] || row.state,
    holdWords(row), yesNo(row.litigation), holdsCell(row), row.orgUnread ? 'Not read' : row.orgHolds.length ? row.orgHolds.map(holdName).join('; ') : (row.excluded.length ? `Excluded from ${row.excluded.length}` : DASH),
    yesNo(row.tagHold), row.delayHold || row.delayReleaseHold ? 'On' : 'Off',
    Number.isFinite(row.deletedBytes) ? { show: `${sizeWords(row.deletedBytes)}${Number.isFinite(row.quotaBytes) ? ` of ${sizeWords(row.quotaBytes)}` : ''}`, text: sizeWords(row.deletedBytes), sort: row.deletedBytes } : DASH,
    days(row.daysLeft),
  ]), { countLabel: ['mailbox', 'mailboxes'], onRowClick: i => openMailbox(r.rows[i]) }));
  root.append(boxPane);

  // ------------------------------------------------------------------ Inactive
  const inactive = r.rows.filter(x => x.state === 'inactive');
  const inactivePane = panel(h2(`Inactive mailboxes: ${heads.inactive}`));
  inactivePane.append(p('Name, Email address and Inactive since are the Purview Inactive mailboxes columns. Kept by is every hold that keeps the mailbox; when the last one ends, the mailbox is permanently deleted.', 'muted'));
  inactivePane.append(inactive.length ? table(['Name', 'Email address', 'Inactive since', 'Kept by'], inactive.map(row => [row.displayName, row.email || DASH, when(row.deletedAt), keptByWords(row, holdName)])  , { countLabel: ['inactive mailbox', 'inactive mailboxes'], onRowClick: i => openMailbox(inactive[i]) }) : note(notRead('inactive') ? notReadWhy('inactive') : 'No inactive mailboxes.'));
  root.append(inactivePane);

  // ------------------------------------------------------------------ Deleted users / soft-deleted
  const soft = r.rows.filter(x => x.state === 'softDeleted');
  const deletedPane = panel(h2(`Deleted users and soft-deleted mailboxes: ${heads.deletedUsers} / ${heads.softDeleted}`));
  deletedPane.append(p(`Display name, Username and Deleted on are the Microsoft 365 admin center Deleted users columns. Entra keeps a deleted user, and Exchange its mailbox, for ${SOFT_DELETE_DAYS} days. Restoring the user brings the mailbox back intact.`, 'muted'));
  deletedPane.append(r.deletedUsers.length ? table(['Display name', 'Username', 'Deleted on', 'Days left', 'Mailbox'], r.deletedUsers.map(u => [u.name || DASH, u.mail || u.upn || DASH, when(u.deletedAt), days(u.daysLeft), u.mailbox === 'none' ? 'None found' : u.mailbox === 'notChecked' ? `Not checked (${u.notRead.join(', ')} not read): check Exchange before the deadline` : `${STATE_WORDS[u.mailbox] || u.mailbox}${u.mailboxName ? ` (${u.mailboxName})` : ''}`]), { countLabel: ['deleted user', 'deleted users'] }) : note(notRead('deletedUsers') ? notReadWhy('deletedUsers') : 'No deleted users in the Entra recycle bin.'));
  deletedPane.append(el('h3', { text: 'Soft-deleted mailboxes (Exchange)' }));
  deletedPane.append(soft.length ? table(['Display name', 'Email address', 'Deleted on', 'Days left', 'On hold'], soft.map(row => [row.displayName, row.email || DASH, when(row.deletedAt), days(row.daysLeft), holdWords(row)]), { countLabel: ['mailbox', 'mailboxes'], onRowClick: i => openMailbox(soft[i]) }) : note(notRead('softDeleted') ? notReadWhy('softDeleted') : 'No soft-deleted mailboxes.'));
  root.append(deletedPane);

  const groupsPane = panel(h2(`Deleted groups: ${heads.deletedGroups}`));
  groupsPane.append(notRead('deletedGroups') ? note(`Not read: ${r.reads.find(x => x.id === 'deletedGroups')?.error || 'the read failed'}`) : r.deletedGroups.length ? table(['Group name', 'Group email', 'Type', 'Deleted on', 'Restore deadline'], r.deletedGroups.map(g => [g.name, g.mail || DASH, g.type, when(g.deletedAt), days(g.daysLeft)]), { countLabel: ['group', 'groups'] }) : note('No deleted Microsoft 365 groups.'));
  root.append(groupsPane);

  // ------------------------------------------------------------------ Organization-wide holds
  const orgPane = panel(h2(`Organization-wide holds: ${heads.org}`));
  orgPane.append(p('From Get-OrganizationConfig InPlaceHolds. These apply to every mailbox (mbx, skp) or every group (grp) and do not appear on the mailbox itself, unless the mailbox is excluded (then the mailbox shows the GUID with a minus sign).', 'muted'));
  orgPane.append(notRead('org') ? note(`Not read: ${r.reads.find(x => x.id === 'org')?.error || 'the read failed'}`) : r.orgHolds.length ? table(['Name', 'Kind', 'Action', 'Value'], r.orgHolds.map(h => [h.name || 'Not named (see Findings)', h.kind, h.actionWords || DASH, h.value]), { countLabel: ['hold', 'holds'] }) : note('No organization-wide holds.'));
  root.append(orgPane);

  // ------------------------------------------------------------------ Retention policies
  // Not read is never shown as none: a failed read says so, with its reason.
  const notReadWords = (id, none) => {
    if (data.compliance && data.compliance !== true) return 'Not read: Compliance PowerShell is not connected.';
    const rd = r.reads.find(x => x.id === id);
    return rd && !rd.ok ? `Not read: ${rd.error}` : none;
  };
  const polPane = panel(h2(`Retention policies: ${heads.policies}`));
  polPane.append(r.policies.length && !notRead('retentionPolicies') ? table(['Name', 'Status', 'Distribution', 'Exchange locations', 'Excluded', 'Groups', 'Keep', 'Preservation Lock'], r.policies.map(x => [x.name, x.enabled ? 'On' : 'Off', `${x.distribution || DASH}${x.detailError ? ' (locations unverified)' : ''}`, x.exchange.join(', ') || (x.adaptive.length ? `Adaptive: ${x.adaptive.join(', ')}` : DASH), x.exceptions.join(', ') || DASH, x.groups.join(', ') || DASH, x.rulesRead === false ? 'Not read: the retention settings read failed' : x.keep || DASH, x.locked ? 'Yes' : 'No']), { countLabel: ['policy', 'policies'] }) : note(notReadWords('retentionPolicies', 'No Purview retention policies.')));
  root.append(polPane);

  // Holds are read case by case: a failed standard or Premium case read means holds are missing, never that there are none.
  const ediPane = panel(h2(`eDiscovery holds: ${heads.caseHolds}`));
  ediPane.append(p('Case name, Hold name, Location and Policy status follow the Purview Hold report (preview) columns.', 'muted'));
  if (caseGap.length) ediPane.append(callout({ label: 'Some eDiscovery cases were not read', message: `${caseGap.map(x => `${x.id === 'premiumCases' ? 'eDiscovery Premium cases' : 'eDiscovery (standard) cases'}: ${x.error || 'the read failed'}`).join(' | ')}. Holds in those cases are not listed here. Check them in Purview > eDiscovery.`, authorized: true }));
  ediPane.append(r.caseHolds.length && !holdsNotRead ? table(['Case name', 'Hold name', 'Location', 'Policy status', 'Query'], r.caseHolds.map(h => [h.case || DASH, h.name, `${h.exchange.join(', ') || DASH}${h.detailError ? ' (locations unverified)' : ''}`, `${h.enabled ? 'On' : 'Off'}${h.distribution ? `, ${h.distribution}` : ''}`, !h.queryRead ? 'Not read: the hold rule read failed' : h.query || 'Everything (no query)']), { countLabel: ['hold', 'holds'] }) : note(holdsNotRead ? notReadWords(notRead('cases') && !purviewOff ? 'cases' : 'caseHolds', '') : caseGap.length ? 'None listed, but some cases were not read (see above): this does not mean there are no eDiscovery holds.' : 'No eDiscovery holds.'));
  root.append(ediPane);

  const restorePane = panel(h2(`Mailbox restore requests: ${heads.restores}`));
  restorePane.append(notRead('restores') ? note(`Not read: ${r.reads.find(x => x.id === 'restores')?.error || 'the read failed'}`) : r.restores.length ? table(['Name', 'Status', 'Source mailbox', 'Target mailbox'], r.restores.map(x => [x.name, x.status || DASH, x.source || DASH, x.target || DASH]), { countLabel: ['request', 'requests'] }) : note('No restore requests.'));
  root.append(restorePane);

  const readRows = r.rows.filter(x => x.folderStatus === 'read' || x.folderStatus === 'error');
  const skipped = r.rows.filter(x => x.folderStatus === 'skipped');
  const folderPane = panel(h2(`Recoverable Items subfolders: read for ${readRows.length} of ${r.plan?.total ?? readRows.length + skipped.length} mailboxes`));
  folderPane.append(p(`Order used: ${FOLDER_ORDER.join(' ')}`, 'muted'));
  if (r.plan?.tiers?.length) folderPane.append(table(['Group', 'Mailboxes'], r.plan.tiers.map(t => [FOLDER_TIERS[t.tier] || String(t.tier), t.count]), { countLabel: ['group', 'groups'] }));
  folderPane.append(el('h3', { text: `Skipped: ${skipped.length}` }));
  folderPane.append(skipped.length ? table(['Display name', 'Email address', 'On hold', 'Recoverable Items'], skipped.map(x => [x.displayName, x.email || DASH, holdWords(x), Number.isFinite(x.deletedBytes) ? { show: sizeWords(x.deletedBytes), text: sizeWords(x.deletedBytes), sort: x.deletedBytes } : DASH]), { countLabel: ['mailbox', 'mailboxes'], onRowClick: i => openMailbox(skipped[i]) }) : note('None. Every active and inactive mailbox had its subfolders read.'));
  root.append(folderPane);

  appendStatic(r);


  function openMailbox(row) {
    const mbx = fromLine('mailboxes');
    const from = row.state === 'inactive' ? fromLine('inactive') : row.state === 'softDeleted' ? fromLine('softDeleted') : row.state === 'group' ? fromLine('groupMailboxes') : mbx;
    const facts = [
      ['State', STATE_WORDS[row.state], from],
      ['Recipient type', row.type || DASH, from],
      ['Litigation hold', yesNo(row.litigation), `${from}: LitigationHoldEnabled`],
      ['Litigation hold since', row.litigationDate ? when(row.litigationDate).text || row.litigationDate : DASH, 'LitigationHoldDate'],
      ['Litigation hold owner', row.litigationOwner || DASH, 'LitigationHoldOwner'],
      ['Litigation hold duration', row.litigation ? (row.litigationDays ? `${row.litigationDays} days from when each item was received` : 'Unlimited') : DASH, 'LitigationHoldDuration'],
      ['Retention label hold', yesNo(row.tagHold), 'ComplianceTagHoldApplied'],
      ['Delay hold', yesNo(row.delayHold), 'DelayHoldApplied'],
      ['Delay release hold', yesNo(row.delayReleaseHold), 'DelayReleaseHoldApplied'],
      ['Retention hold (MRM paused)', yesNo(row.retentionHold), 'RetentionHoldEnabled'],
      ['MRM retention policy', row.mrm || DASH, 'RetentionPolicy'],
      ['Retention processing off', row.elcOff ? 'Yes' : 'No', 'ElcProcessingDisabled'],
      ['Single item recovery', yesNo(row.singleItemRecovery), 'SingleItemRecoveryEnabled'],
      ['Deleted items kept for', row.retainDays != null ? `${row.retainDays} days` : DASH, 'RetainDeletedItemsFor'],
      ['Archive', `${row.archive || DASH}${row.autoExpanding ? ', auto-expanding' : ''}`, 'ArchiveStatus, AutoExpandingArchiveEnabled'],
      ['Recoverable Items size', Number.isFinite(row.deletedBytes) ? sizeWords(row.deletedBytes) : 'Not read', `${fromLine('stats')}: TotalDeletedItemSize`],
      ['Recoverable Items quota', Number.isFinite(row.quotaBytes) ? sizeWords(row.quotaBytes) : DASH, 'RecoverableItemsQuota'],
      ['Deleted on', row.deletedAt ? when(row.deletedAt).text : DASH, 'WhenSoftDeleted'],
      ['Days left before permanent deletion', row.daysLeft != null ? String(row.daysLeft) : DASH, `WhenSoftDeleted + ${SOFT_DELETE_DAYS} days`],
    ].map(([k, v, s]) => [k, typeof v === 'object' && v ? v.text || DASH : v, /^[A-Z][A-Za-z, ]+$/.test(s) ? `${from}: ${s}` : s]);
    const holdRows = [
      ...row.holds.map(h => [holdName(h), h.kind, h.actionWords || (h.keeps ? 'Keeps content' : DASH), h.value, `${from}: InPlaceHolds; name from ${h.prefix === 'UniH' || h.prefix === 'cld' ? 'Get-CaseHoldPolicy' : 'Get-RetentionCompliancePolicy'}`]),
      ...row.orgHolds.map(h => [holdName(h), `${h.kind}, organization-wide`, h.actionWords || DASH, h.value, `${fromLine('org')}; name from Get-RetentionCompliancePolicy`]),
      ...row.excluded.map(h => [holdName(h), `Excluded from: ${h.kind}`, DASH, h.value, `${from}: InPlaceHolds (minus sign)`]),
    ];
    const parts = row.folders?.parts || [];
    openDetails(row.displayName || row.email,
      p(row.email || row.upn || ''),
      el('h3', { text: 'Every value and where it came from' }),
      table(['Setting', 'Value', 'Came from'], facts, { countLabel: ['setting', 'settings'] }),
      el('h3', { text: 'Holds on this mailbox' }),
      holdRows.length ? table(['Hold', 'Kind', 'Action', 'Value', 'Came from'], holdRows, { countLabel: ['hold', 'holds'] }) : note(holdsNote(row)),
      holdRows.length && row.orgUnread ? note('Organization-wide holds were not read, so one may also apply.') : null,
      row.tagHold ? note(LABEL_HOLD_WORDS) : null,
      el('h3', { text: 'Recoverable Items folders' }),
      parts.length ? table(['Folder', 'Size', 'Items'], parts.map(f => [f.name, Number.isFinite(f.bytes) ? { show: sizeWords(f.bytes), text: sizeWords(f.bytes), sort: f.bytes } : DASH, Number.isFinite(f.items) ? f.items : DASH]), { countLabel: ['folder', 'folders'] }) : note(row.folderError ? `Not read: ${row.folderError}` : (row.folderStatus === 'skipped' ? `Skipped: past the ${r.folderLimit}-mailbox choice for this run. Choose a larger number under Run the report to include it.` : 'Not read for this kind of mailbox (group and soft-deleted mailboxes).')),
      note(`From ${fromLine('recoverable')}: FolderSize, ItemsInFolder.`),
      el('h3', { text: 'Recover or keep it' }),
      ...restoreCommands(row).map(c => copyBox(c.title, c.command, c.kind)),
      p('Ex360 only reads. Run these yourself in Exchange Online PowerShell after checking them.', 'muted'));
  }

  // Panes that need no report: the recovery scenarios and where the data lives.
  function appendStatic(report) {
    const scen = panel(h2('Recovery scenarios'));
    scen.append(table(['Situation', 'Where the content is', 'How to get it back', 'Fix it in'], [
      ['A user deleted email (Deleted Items)', 'Deleted Items folder', 'The user restores it in Outlook.', DASH],
      ['A user emptied Deleted Items or Shift+Deleted', 'Recoverable Items > Deletions', 'Outlook: Deleted Items > Recover items deleted from this folder. Admin: Get-RecoverableItems, then Restore-RecoverableItems.', DASH],
      ['Past the deleted items window, mailbox on hold', 'Recoverable Items > Purges or DiscoveryHolds', 'eDiscovery search and export, or Restore-RecoverableItems if still listed.', portalLink(PORTAL_PAGES.cases)],
      ['User deleted less than 30 days ago, no hold', 'Soft-deleted mailbox', 'Restore the user; the mailbox comes back intact. Or New-MailboxRestoreRequest into another mailbox.', portalLink(PORTAL_PAGES.deletedUsers)],
      ['User deleted while on hold', 'Inactive mailbox (kept as long as the hold)', 'eDiscovery search; New-Mailbox -InactiveMailbox to recover; New-MailboxRestoreRequest to restore into another mailbox.', portalLink(PORTAL_PAGES.inactive)],
      ['User deleted more than 30 days ago, no hold', 'Nowhere: permanently deleted', 'Cannot be recovered. Place a hold or retention policy before offboarding.', portalLink(PORTAL_PAGES.retention)],
      ['Archive content', 'The archive\'s own Recoverable Items', 'The same ways as the primary mailbox; holds cover the archive.', DASH],
      ['Microsoft 365 group deleted', 'Deleted group and its group mailbox', 'Restore the group within 30 days.', portalLink(PORTAL_PAGES.deletedGroups)],
    ], { countLabel: ['scenario', 'scenarios'] }));
    root.append(scen);

    const where = panel(h2('Where this data lives'));
    const result = id => {
      if (!report) return 'Run the report';
      const rd = report.reads.find(x => x.id === id);
      if (!rd) return 'Command shown only';
      return rd.ok ? `Read: ${rd.count} row${rd.count === 1 ? '' : 's'}` : `Failed: ${rd.error}`;
    };
    where.append(p('Every place hold and recovery data is kept, the read that returns it, and the portal page that shows it. Sources marked Not read by this page are item-level, per-mailbox, or come from a cmdlet that can also change holds; run their command yourself.', 'muted'));
    where.append(table(['Where', 'What it tells you', 'Command or API', 'Read with', 'Properties', 'Portal page', 'This run'], SOURCES.map(s => [s.where, s.tells, s.command, AREA[s.read], s.fields, portalLink(PORTAL_PAGES[s.portal]), result(s.id)]), { countLabel: ['source', 'sources'] }));
    where.append(el('h3', { text: 'Where the content itself is kept' }));
    where.append(table(['Place', 'What is in it', 'How long', 'How it comes back'], CONTENT_PLACES, { countLabel: ['place', 'places'] }));
    where.append(el('h3', { text: 'Portal pages' }));
    where.append(table(['Portal page', 'Columns', 'Checked'], Object.values(PORTAL_PAGES).map(pg => [portalLink(pg), pg.columns || DASH, pg.checked ? 'Opened live 30 Nov 2026 (look only)' : 'Not opened live: unconfirmed']), { countLabel: ['page', 'pages'] }));
    where.append(el('h3', { text: 'InPlaceHolds values, decoded' }));
    where.append(table(['Starts with', 'Hold', 'Named by'], [
      ['mbx', 'Purview retention policy for Exchange mailboxes (on the mailbox, or organization-wide in Get-OrganizationConfig)', 'Get-RetentionCompliancePolicy'],
      ['skp', 'Purview retention policy for Teams or Skype chats kept in the mailbox', 'Get-RetentionCompliancePolicy'],
      ['grp', 'Purview retention policy for Microsoft 365 groups and Teams channel messages', 'Get-RetentionCompliancePolicy'],
      ['UniH', 'eDiscovery case hold', 'Get-CaseHoldPolicy, Get-ComplianceCase'],
      ['cld', 'Cloud attachment hold', 'Get-CaseHoldPolicy'],
      ['- (minus)', 'The mailbox is excluded from that organization-wide policy', 'Get-RetentionCompliancePolicy'],
      ['no prefix', 'In-Place Hold from retired eDiscovery tools', 'Cannot be named any more'],
      ...Object.entries(ACTION_WORDS).map(([k, v]) => [`:${k} at the end`, v, 'The retention action of the policy']),
    ], { countLabel: ['value', 'values'] }));
    root.append(where);
    root.append(ctx.portals('holds'));
  }
}

// Organization > Threat policies: the pages under Policies and Rules, laid out like Microsoft Defender portal >
// Email & collaboration > Policies & rules > Threat policies. Each page reads GET /api/threat?area=... once per visit
// (Read again reads it again), draws the portal's list with a Health column, and opens a flyout for the selected row:
// the settings the portal shows, what only PowerShell has, related policies and rules, admin audit log changes and the
// PowerShell, with Copy PowerShell. Read-only: nothing here changes the tenant.
import {
  THREAT_PAGES, TABL_TABS, threatCommands, policyRows, tablRows, tablSummary, dkimRows, arcRows, advancedRows,
  enhancedRows, quarantineRows, quarantineGlobal, portalRows, hiddenRows, cmdValue, AUDIT_DAYS,
} from '/lib/threat.js';

const DASH = '—';
// Kept for the visit, so moving between the six Tenant Allow/Block List tabs reads the lists once.
const cache = {};
const key = (area, demo) => `${area}:${demo ? 1 : 0}`;

const toTime = v => { const t = Date.parse(v || ''); return Number.isFinite(t) ? t : null; };
const local = v => { const t = toTime(v); return t == null ? (v ? String(v) : DASH) : new Date(t).toLocaleString(); };
const timeCell = v => ({ show: local(v), text: local(v), sort: toTime(v) || 0 });
const isoLike = v => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(v);
const shown = v => (isoLike(v) ? local(v) : v);

function load(ctx, area, { force = false } = {}) {
  const k = key(area, ctx.demo);
  if (!force && cache[k] && cache[k].state !== 'error') return cache[k].promise || Promise.resolve();
  const entry = { state: 'loading', data: null };
  cache[k] = entry;
  entry.promise = fetch(`/api/threat?area=${encodeURIComponent(area)}${ctx.demo ? '&demo=1' : ''}`, { headers: { accept: 'application/json' } })
    .then(r => r.json())
    .then(data => { entry.data = data; entry.state = data?.ok === false && !data?.commands ? 'error' : 'ready'; })
    .catch(error => { entry.state = 'error'; entry.data = { ok: false, message: `Ex360 could not reach its own server: ${error?.message || error}` }; });
  return entry.promise;
}
const entryOf = (ctx, area) => cache[key(area, ctx.demo)] || { state: 'none', data: null };

function healthCell(ctx, warnings) {
  return warnings.length
    ? { show: ctx.el('span', { class: 'report-tag medium', text: `${warnings.length} to check` }), text: warnings.join(' '), sort: warnings.length }
    : { show: ctx.el('span', { class: 'report-tag ok', text: 'OK' }), text: 'OK', sort: 0 };
}
function copyButton(ctx, text, label = 'Copy PowerShell') {
  const b = ctx.el('button', { class: 'btn sm', type: 'button', text: label });
  b.addEventListener('click', async () => { try { await navigator.clipboard.writeText(text); ctx.flash(b, 'Copied'); } catch { ctx.flash(b, 'Copy failed'); } });
  return b;
}
function openPortal(ctx, url, text) {
  return ctx.el('a', { class: 'btn primary', href: url, target: '_blank', rel: 'noopener noreferrer', text });
}
// The PowerShell the page ran, with who ran it.
function ranBlock(ctx, area, data) {
  const cmds = (data?.query?.commands || threatCommands(area)).join('\n\n');
  return ctx.el('div', { class: 'stack' },
    ctx.el('div', { class: 'spread' }, ctx.el('h3', { text: 'The PowerShell Ex360 ran for this page' }), copyButton(ctx, cmds)),
    data?.source === 'demo' ? ctx.note('Demo data (fictional Contoso), not your tenant.') : data?.query?.account ? ctx.note(`Run as ${data.query.account}. Paste it into Exchange Online PowerShell (Connect-ExchangeOnline first) to see the same answer.`) : null,
    ctx.el('pre', { class: 'report-pre', text: cmds }));
}
// A read that did not run at all (signed out, no Exchange token) or one command inside it that failed.
function failure(ctx, entry, error) {
  if (entry.state === 'error') return ctx.callout(ctx.denied(entry.data) || { label: entry.data?.signedOut ? 'Signed out' : 'Not read', message: entry.data?.message || 'The read did not run.', authorized: true });
  if (error) return ctx.callout({ label: /not recognized|isn't recognized|not authorized|access denied|permission/i.test(error) ? 'Not authorized or not licensed' : 'Could not read', message: error, authorized: true });
  return null;
}

// The flyout for one row: what the portal shows, what only PowerShell has, related objects, changes and the PowerShell.
export function threatFlyout(ctx, row, page) {
  const { el, note, table } = ctx;
  const body = el('div', { class: 'stack' });
  const kv = rows => table(['Setting', 'Value'], rows.map(([k, v]) => [k, shown(v)]));
  const cmds = row.commands.join('\n');
  body.append(
    row.warnings.length ? el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: 'To check' }), el('ul', { class: 'plain' }, ...row.warnings.map(t => el('li', { text: t })))) : el('p', {}, el('span', { class: 'report-tag ok', text: 'OK' }), ' Nothing on this item stands out.'),
    el('h3', { text: 'Settings the Defender portal shows' }),
    row.portal.length ? kv(row.portal) : note('The portal shows no settings for this item beyond its name.'),
    el('h3', { text: 'Also in PowerShell (not shown in the portal)' }),
    row.hidden.length ? kv(row.hidden) : note('Nothing more.'));
  for (const r of row.related || []) {
    body.append(el('h3', { text: r.title }));
    if (r.rows.length) body.append(table(r.columns, r.rows.map(cells => cells.map(shown))));
    else body.append(note(r.empty || 'None.'));
    if (r.hidden?.length) body.append(el('details', { class: 'stack' }, el('summary', { text: 'Also in PowerShell for this rule' }), kv(r.hidden)));
    if (r.link) body.append(el('a', { class: 'btn', href: r.link, text: `Open ${r.link === '#connectors' ? 'Connectors' : 'Quarantine policies'} in Ex360` }));
  }
  body.append(el('h3', { text: `Changes (admin audit log, last ${AUDIT_DAYS} days)` }),
    row.changes.length
      ? table(['Date', 'Who', 'What', 'Parameters'], row.changes.map(a => [timeCell(a.RunDate), a.Caller || DASH, `${a.CmdletName}${a.Succeeded === false ? ' (failed)' : ''}`, a.Parameters || DASH]))
      : note(page.auditError ? `The admin audit log was not read: ${page.auditError}` : `No changes in ${AUDIT_DAYS} days.${row.obj?.WhenChanged ? ` Last changed ${local(row.obj.WhenChanged)}.` : ''}`),
    openPortal(ctx, page.url, `Edit in the Microsoft Defender portal (${page.portalName})`),
    el('div', { class: 'spread' }, el('h3', { text: 'The PowerShell behind this flyout' }), copyButton(ctx, cmds)),
    el('pre', { class: 'report-pre', text: cmds }));
  ctx.openDetails(row.name || '(no name)', body).classList?.add('flyout-wide');
}

function rowTable(ctx, columns, rows, cells, page, opts = {}) {
  return ctx.table(columns, rows.map(cells), {
    onRowClick: i => threatFlyout(ctx, rows[i], page), rowLabel: i => `Open details for ${rows[i].name}`,
    search: true, searchLabel: opts.searchLabel || 'Search', countLabel: opts.countLabel || ['item', 'items'],
  });
}

// Each page: its panes. A pane is { heading, columns, build(data) → { rows, error }, cells(row) }.
function panesFor(ctx, id, data) {
  const name = r => ctx.xc(r.kind === 'enhanced' ? 'connector' : r.kind, r.name);
  // Defender's policy lists (read live 2026-11-29): Anti-spam Name, Status, Priority, Type; Anti-phishing Name, Status,
  // Priority, Last modified; Anti-malware, Safe Attachments, Safe Links Name, Status, Priority. Health goes after Status.
  const POLICY_COLS = {
    antiSpam: ['Name', 'Status', 'Health', 'Priority', 'Type'],
    antiPhish: ['Name', 'Status', 'Health', 'Priority', 'Last modified'],
    other: ['Name', 'Status', 'Health', 'Priority'],
  };
  const policyPane = (heading, kind, extra = {}) => {
    const cols = ['antiSpam', 'connectionFilter', 'outbound'].includes(kind) ? 'antiSpam' : kind === 'antiPhish' ? 'antiPhish' : 'other';
    return {
      heading, ...policyRows(kind, data, extra),
      columns: POLICY_COLS[cols],
      cells: r => [name(r), r.status, healthCell(ctx, r.warnings), { show: r.priority, text: r.priority, sort: r.prioritySort },
        ...(cols === 'antiSpam' ? [r.type] : cols === 'antiPhish' ? [r.lastChanged ? timeCell(r.lastChanged) : DASH] : [])],
      countLabel: ['policy', 'policies'], searchLabel: 'Search policies',
    };
  };
  const tablPane = tab => {
    const t = TABL_TABS.find(x => x.tab === tab);
    const r = tablRows(tab, data);
    if (tab === 'spoof') return { heading: t.title, ...r, columns: ['Spoofed user', 'Sending infrastructure', 'Spoof type', 'Action', 'Health'], cells: x => [x.obj.SpoofedUser || DASH, x.obj.SendingInfrastructure || DASH, x.obj.SpoofType || DASH, x.obj.Action || DASH, healthCell(ctx, x.warnings)], countLabel: ['entry', 'entries'], searchLabel: 'Search spoofed senders' };
    // Read live 2026-11-29: Domains & addresses, URLs and Files show Override verdicts and Last used date; IP addresses shows neither.
    const ips = tab === 'ips';
    const cols = ips ? ['Value', 'Action', 'Health', 'Modified by', 'Last updated', 'Remove on', 'Notes'] : ['Value', 'Action', 'Health', 'Override verdicts', 'Modified by', 'Last updated', 'Last used date', 'Remove on', 'Notes'];
    return { heading: t.title, ...r, columns: cols, countLabel: ['entry', 'entries'], searchLabel: `Search ${t.title}`,
      cells: x => [x.name || DASH, x.obj.Action || DASH, healthCell(ctx, x.warnings), ...(ips ? [] : ['']), x.obj.ModifiedBy || DASH, x.obj.LastModifiedDateTime ? timeCell(x.obj.LastModifiedDateTime) : DASH, ...(ips ? [] : [x.obj.LastUsedDate ? timeCell(x.obj.LastUsedDate) : DASH]), x.obj.ExpirationDate ? timeCell(x.obj.ExpirationDate) : 'Never', x.obj.Notes || DASH] };
  };
  // Advanced delivery lists one row per mailbox (SecOps) or per value (Phishing simulation), as the portal does.
  const perValue = rows => rows.flatMap(r => r.values.map(v => ({ ...r, key: `${r.key}:${v.type}:${v.value}`, value: v })));
  switch (id) {
    case 'sec-antiphish': return [policyPane('Anti-phishing policies', 'antiPhish')];
    case 'sec-antispam': return [policyPane('Anti-spam inbound policies', 'antiSpam'), policyPane('Connection filter policy', 'connectionFilter'), policyPane('Anti-spam outbound policies', 'outbound')];
    case 'sec-antimalware': return [policyPane('Anti-malware policies', 'antiMalware')];
    case 'sec-safeattach': return [policyPane('Safe Attachments policies', 'safeAttachments')];
    case 'sec-safelinks': return [policyPane('Safe Links policies', 'safeLinks')];
    case 'tabl-senders': return [tablPane('senders')];
    case 'tabl-spoof': return [tablPane('spoof')];
    case 'tabl-urls': return [tablPane('urls')];
    case 'tabl-files': return [tablPane('files')];
    case 'tabl-ips': return [tablPane('ips')];
    case 'sec-emailauth': return [
      { heading: 'DKIM', ...dkimRows(data), columns: ['Name', 'Accepted domain', 'Domain Type', 'Status', 'Health', 'Toggle'], cells: r => [r.defaultSigning ? ctx.el('span', {}, name(r), ' (default signing domain)') : name(r), r.acceptedDomain || DASH, r.domainType || DASH, r.obj.Status || DASH, healthCell(ctx, r.warnings), r.status], countLabel: ['domain', 'domains'], searchLabel: 'Search domains' },
      { heading: 'ARC', ...arcRows(data), columns: ['Trusted sealers', 'Health'], cells: r => [r.name, healthCell(ctx, r.warnings)], countLabel: ['sealer', 'sealers'], searchLabel: 'Search sealers', empty: 'No trusted ARC sealers. Add one only when a service in front of Exchange Online changes messages and seals them with ARC.' },
    ];
    case 'sec-advdelivery': return [
      (() => { const a = advancedRows('secops', data); return { heading: 'SecOps mailbox', error: a.error, rows: perValue(a.rows), columns: ['Display name', 'Email', 'Health'], cells: r => [r.value.display || DASH, r.value.value, healthCell(ctx, r.warnings)], countLabel: ['item', 'items'], searchLabel: 'Search', empty: 'No SecOps mailboxes configured.' }; })(),
      (() => { const a = advancedRows('phish', data); return { heading: 'Phishing simulation', error: a.error, rows: perValue(a.rows), columns: ['Value', 'Type', 'Health', 'Date'], cells: r => [r.value.value, r.value.type, healthCell(ctx, r.warnings), r.value.date ? timeCell(r.value.date) : DASH], countLabel: ['item', 'items'], searchLabel: 'Search', empty: 'No third-party phishing simulation configured.' }; })(),
    ];
    case 'sec-enhanced': return [{ heading: 'Enhanced filtering for connectors', ...enhancedRows(data, { mxNotExo: ctx.mxNotExo?.() || [] }), columns: ['Connector Name', 'Enhanced filtering', 'Health', 'Applies To'], cells: r => [name(r), r.efStatus, healthCell(ctx, r.warnings), r.efOn ? r.applyTo : ''], countLabel: ['connector', 'connectors'], searchLabel: 'Search connectors', empty: 'No inbound connectors. Enhanced filtering applies only to mail that arrives through an inbound connector.' }];
    case 'sec-quarantine': return [{ heading: 'Quarantine policies', ...quarantineRows(data), columns: ['Policy name', 'Health', 'Last updated'], cells: r => [name(r), healthCell(ctx, r.warnings), r.lastChanged ? timeCell(r.lastChanged) : DASH], countLabel: ['policy', 'policies'], searchLabel: 'Search quarantine policies' }];
    default: return [];
  }
}

const PANE_NOTES = {
  'sec-antispam': 'Name, Status, Priority and Type are the Defender portal\'s columns, with Health added. Defender lists the inbound, connection filter and outbound policies in one table; Exchange 360 gives each its own pane. Who a policy applies to and when it last changed are in the flyout.',
  'sec-quarantine': 'These are the quarantine policies (Defender > Email & collaboration > Policies & rules > Threat policies > Quarantine policies), not the messages held for one recipient. Click a policy to see which anti-spam, anti-phishing, anti-malware and Safe Attachments settings use it and whether it sends notifications.',
  'tabl-senders': 'Override verdicts stays blank, as Exchange Online PowerShell does not return it.',
  'tabl-urls': 'Override verdicts stays blank, as Exchange Online PowerShell does not return it.',
  'tabl-files': 'Override verdicts stays blank, as Exchange Online PowerShell does not return it.',
  'sec-enhanced': 'Defender lists inbound connectors here. Click a connector to see which IP addresses it skips. Turning skip-listing on lets Defender see the real sender IP behind a gateway or relay.',
};

// One page under Threat policies.
export function renderThreatPage(ctx, id) {
  const { el, panel, h2, note, pageEl } = ctx;
  const page = THREAT_PAGES[id];
  const root = el('div', { class: 'stack' });
  if (id === 'tabl-teams') { renderTeams(ctx, root, page); pageEl.replaceChildren(root); return; }
  if (id === 'sec-tabl') { renderTablHome(ctx, root, page); pageEl.replaceChildren(root); return; }
  const entry = entryOf(ctx, page.area);
  const again = el('button', { class: 'btn', type: 'button', text: entry.state === 'ready' ? 'Read again' : 'Read' });
  const view = ctx.current();
  again.addEventListener('click', () => ctx.busy(again, 'Reading…', () => load(ctx, page.area, { force: true })).then(() => { if (ctx.current() === view) ctx.rerender(); }));
  const head = el('div', { class: 'row' }, openPortal(ctx, page.url, `Open ${page.portalName} in the Defender portal`), again);
  if (entry.state === 'none' || entry.state === 'loading') {
    root.append(panel(h2(page.portalName), head, note(`Reading ${THREAT_PAGES[id].portalName} with Exchange Online PowerShell…`)));
    pageEl.replaceChildren(root);
    load(ctx, page.area).then(() => { if (ctx.current() === view) ctx.rerender(); });
    return;
  }
  const data = entry.data;
  const auditError = cmdValue(data, 'audit').ok ? '' : cmdValue(data, 'audit').error;
  const pageInfo = { ...page, auditError };
  if (entry.state === 'error') root.append(panel(h2(page.portalName), head, failure(ctx, entry)));
  else {
    const panes = panesFor(ctx, id, data);
    panes.forEach((pane, i) => {
      const body = pane.error ? failure(ctx, entry, pane.error)
        : pane.rows.length ? rowTable(ctx, pane.columns, pane.rows, pane.cells, pageInfo, pane)
          : note(pane.empty || 'None.');
      root.append(panel(h2(`${pane.heading}: ${pane.error ? DASH : pane.rows.length}`), i === 0 ? head : null, body,
        i === 0 && PANE_NOTES[id] ? note(PANE_NOTES[id]) : null,
        i === 0 ? note('Health lists what to check in plain words. Select a row for every setting the portal shows, what only PowerShell has, related rules and policies, changes from the admin audit log and the PowerShell.') : null));
    });
    if (id === 'sec-safeattach') root.append(globalPane(ctx, 'Global settings (Safe Attachments for SharePoint, OneDrive and Microsoft Teams)', cmdValue(data, 'global'), 'atpGlobal', 'Get-AtpPolicyForO365 | Format-List *'));
    if (id === 'sec-quarantine') {
      const g = quarantineGlobal(data);
      root.append(globalPane(ctx, 'Global settings (quarantine notifications)', g.error ? { ok: false, error: g.error } : { ok: true, value: g.obj ? [g.obj] : [] }, 'quarantineGlobal', 'Get-QuarantinePolicy -QuarantinePolicyType GlobalQuarantinePolicy | Format-List *'));
      root.append(panel(h2('Messages held now'), el('p', { text: 'What is in quarantine right now lives on other pages.' }), el('div', { class: 'row' }, el('a', { class: 'btn', href: '#quarantine', text: 'Troubleshoot > Quarantine' }), el('a', { class: 'btn', href: '#mb-quarantine', text: 'Single recipient > Quarantine' }))));
    }
  }
  root.append(panel(h2('The PowerShell Ex360 ran'), ranBlock(ctx, page.area, data)));
  root.append(el('div', { class: 'row' }, el('a', { class: 'btn', href: '#security', text: 'Threat policies: which policy wins' })));
  root.append(ctx.portals(page.portal));
  pageEl.replaceChildren(root);
}

function globalPane(ctx, heading, read, kind, command) {
  const { el, panel, h2, note, table } = ctx;
  const obj = read.ok ? read.value[0] : null;
  return panel(h2(heading),
    !read.ok ? failure(ctx, { state: 'ready' }, read.error) : obj ? table(['Setting', 'Value'], [...portalRows(kind, obj), ...hiddenRows(kind, obj)].map(([k, v]) => [k, shown(v)])) : note('Not returned.'),
    el('div', { class: 'spread' }, el('h3', { text: 'PowerShell' }), copyButton(ctx, command)), el('pre', { class: 'report-pre', text: command }));
}

// Tenant Allow/Block Lists: one row per tab, each opening its own page.
function renderTablHome(ctx, root, page) {
  const { el, panel, h2, note, table } = ctx;
  const entry = entryOf(ctx, 'tabl');
  const view = ctx.current();
  const again = el('button', { class: 'btn', type: 'button', text: entry.state === 'ready' ? 'Read again' : 'Read' });
  again.addEventListener('click', () => ctx.busy(again, 'Reading…', () => load(ctx, 'tabl', { force: true })).then(() => { if (ctx.current() === view) ctx.rerender(); }));
  const head = el('div', { class: 'row' }, openPortal(ctx, page.url, 'Open Tenant Allow/Block Lists in the Defender portal'), again);
  if (entry.state === 'none' || entry.state === 'loading') {
    root.append(panel(h2('Tenant Allow/Block Lists'), head, note('Reading every list with Exchange Online PowerShell…')));
    load(ctx, 'tabl').then(() => { if (ctx.current() === view) ctx.rerender(); });
    return;
  }
  if (entry.state === 'error') root.append(panel(h2('Tenant Allow/Block Lists'), head, failure(ctx, entry)));
  else {
    const tabs = tablSummary(entry.data);
    const n = v => (v == null ? DASH : String(v));
    root.append(panel(h2('Tenant Allow/Block Lists'), head,
      table(['Tab', 'Entries', 'Allow', 'Block', 'To check'], tabs.map(t => [
        { show: el('a', { class: 'obj-link', href: `#${t.id}`, text: t.title }), text: t.title, sort: t.title },
        t.error ? `Not read: ${t.error}` : t.note || n(t.count), n(t.allow), n(t.block),
        t.check ? { show: el('span', { class: 'report-tag medium', text: `${t.check} to check` }), text: String(t.check), sort: t.check } : n(t.check)]), { countLabel: ['tab', 'tabs'] }),
      note('The same six tabs as the Defender portal. Select a tab for its entries; select an entry there for every property, related entries, changes and the PowerShell.')));
  }
  root.append(panel(h2('The PowerShell Ex360 ran'), ranBlock(ctx, 'tabl', entry.data)));
  root.append(ctx.portals('tabl'));
}

function renderTeams(ctx, root, page) {
  const { el, panel, h2, p, note } = ctx;
  const cmd = 'Connect-MicrosoftTeams\nGet-CsTenantFederationConfiguration | Format-List AllowFederatedUsers, AllowedDomains, BlockedDomains, AllowTeamsConsumer';
  root.append(panel(h2('Teams senders'),
    el('div', { class: 'row' }, openPortal(ctx, page.url, 'Open Teams senders in the Defender portal'), el('a', { class: 'btn', href: 'https://admin.teams.microsoft.com/company-wide-settings/external-communications', target: '_blank', rel: 'noopener noreferrer', text: 'Open External access in the Teams admin center' })),
    p('Domains and email addresses blocked in Microsoft Teams. The portal shows one column, Value. Block entries never expire, and they also appear in the Teams admin center under External access.'),
    note('Exchange Online PowerShell has no read for this tab, and Ex360 does not sign in to Teams PowerShell, so the list is not shown here. The PowerShell below reads the same blocked domains from Teams PowerShell.'),
    el('div', { class: 'spread' }, el('h3', { text: 'Teams PowerShell (run it yourself)' }), copyButton(ctx, cmd)), el('pre', { class: 'report-pre', text: cmd })));
  root.append(ctx.portals('tabl-teams'));
}

// Kept for tests: the page ids this module draws.
export const THREAT_PAGE_IDS = Object.keys(THREAT_PAGES);

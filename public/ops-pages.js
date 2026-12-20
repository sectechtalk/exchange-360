// Read-only operations pages and panes: Legacy Protocol Retirement, Defender operations, DMARC reports,
// Plan a change, Hybrid (cloud side), plus extra panes on Domains (DKIM keys), Migrations (users and moves)
// and Trace a message (historical searches). Reads go to GET /api/ops?area=...; DMARC files are read in this
// browser only. Nothing here changes the tenant; Plan a change only writes text for a change ticket.
import { legacyView, dkimKeyRows, defenderView, migrationUserRows, hybridView, historyRows, historicalSearchCommand, LEGACY_TIMELINE } from '/lib/ops.js';
import { parseDmarcReport, summarizeDmarc, dmarcFileTexts, DMARC_SAMPLE } from '/lib/dmarc.js';
import { CHANGE_TYPES, changeType, buildPlan, planMarkdown } from '/lib/change-plan.js';

const DASH = '—';
const RISK_WORDS = { high: 'ACT NOW', medium: 'PLAN', low: 'TIDY', info: 'CHECK', ok: 'OK' };
// Kept for the visit, so moving between pages keeps what was read.
const cache = {};
const dmarc = { reports: [], errors: [] };
const plan = { id: CHANGE_TYPES[0].id, values: {} };

async function getJson(url) {
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  return res.json();
}
const key = (area, demo) => `${area}:${demo ? 1 : 0}`;
const date = v => { const t = Date.parse(v || ''); return Number.isFinite(t) ? { show: new Date(t).toISOString().slice(0, 16).replace('T', ' '), text: new Date(t).toISOString(), sort: t } : DASH; };
const yn = v => (v === true || v === 'True' ? 'Yes' : v === false || v === 'False' ? 'No' : DASH);
const list = v => (Array.isArray(v) ? v.join(', ') : v || '') || DASH;

function tag(ctx, risk, text) {
  return { show: ctx.el('span', { class: `report-tag ${risk}`, text: text || RISK_WORDS[risk] || risk }), text: text || RISK_WORDS[risk] || risk };
}
// The pane's Read button. A click reads, keeps the answer for the visit and redraws the page.
function readButton(ctx, area, label, busyLabel) {
  const k = key(area, ctx.demo);
  const button = ctx.el('button', { class: 'btn primary', type: 'button', text: cache[k] ? 'Read again' : label });
  const page = ctx.current();
  button.addEventListener('click', () => ctx.busy(button, busyLabel, async () => { cache[k] = await getJson(`/api/ops?area=${area}${ctx.demo ? '&demo=1' : ''}`); })
    .then(() => { if (ctx.current() === page) ctx.rerender(); }));
  return button;
}
const result = (ctx, area) => cache[key(area, ctx.demo)];
// A bundle that did not run at all (not signed in, no consent, PowerShell missing).
function bundleBlock(ctx, bundle) {
  if (!bundle || bundle.ok !== false) return null;
  return ctx.callout(ctx.denied(bundle) || { label: bundle.label || 'Could not read', message: bundle.message || 'The read did not run.', detail: bundle.detail, authorized: true });
}
// One read inside a bundle that failed. Never shown as an empty list.
function readBlock(ctx, r) {
  if (!r || r.ok !== false) return null;
  if (r.bundle) return bundleBlock(ctx, r.bundle);
  return ctx.callout({ label: r.authorized === false ? 'Not authorized' : 'Could not read', message: r.error, authorized: r.authorized !== false, permission: r.authorized === false ? 'Exchange.Manage' : undefined, role: r.authorized === false ? 'View-Only Organization Management' : undefined });
}
const sourceNote = (ctx, res) => (res?.source === 'demo' ? ctx.note('Demo data (fictional Contoso tenant).') : null);
const pane = (ctx, title, ...kids) => ctx.panel(ctx.h2(title), ...kids.filter(Boolean));

// ---------------------------------------------------------------- 1. Legacy Protocol Retirement

export function renderLegacy(ctx) {
  const { el, p, note, table } = ctx;
  const root = el('div', { class: 'stack' });
  root.append(pane(ctx, 'Retirement dates',
    p('EWS, SMTP AUTH with Basic auth and Direct Send are the three ways into Exchange Online that are going away or should be closed. These are the dates this page checks your settings against.', 'muted'),
    table(['When', 'What changes', 'Source'], LEGACY_TIMELINE.map(t => [t.when, t.what, el('a', { href: t.source, target: '_blank', rel: 'noopener noreferrer', text: /learn\.microsoft/.test(t.source) ? 'Microsoft Learn' : 'Exchange Team blog' })]))));
  const res = result(ctx, 'legacy');
  root.append(pane(ctx, 'Read your settings',
    p('Reads Get-OrganizationConfig (EWS and Direct Send), Get-TransportConfig (SMTP AUTH), authentication policies, mailboxes with their own SMTP AUTH, EWS, POP or IMAP setting, and on-premises (relay) inbound connectors. Read-only.', 'muted'),
    el('div', { class: 'row' }, readButton(ctx, 'legacy', 'Read legacy protocol settings', 'Reading settings…')), sourceNote(ctx, res)));
  if (res) {
    const block = bundleBlock(ctx, res.bundle);
    if (block) root.append(pane(ctx, 'Where you stand', block));
    else {
      const v = legacyView(res.bundle);
      root.append(pane(ctx, 'Where you stand',
        v.rows.length ? table(['Area', 'Setting now', 'Action', 'What it means'], v.rows.map(r => [r.area, r.state, tag(ctx, r.risk), r.words])) : null,
        readBlock(ctx, v.org), readBlock(ctx, v.transport)));
      root.append(pane(ctx, `EWS allowed apps: ${v.allowedApps.length}`,
        v.allowedApps.length ? table(['App ID'], v.allowedApps.map(a => [a])) : note('No EWS allow list. If EWS is on, every app can use it until 1 April 2027.'),
        note('Find each App ID in Microsoft Entra admin center > Enterprise applications to see its name and owner. Microsoft pre-filled this list from usage for tenants that had none before September 2026.')));
      root.append(pane(ctx, `Mailboxes with their own protocol settings: ${v.mailboxRows.length}`,
        readBlock(ctx, v.mailboxes) || (v.mailboxRows.length ? table(['Display name', 'Email address', 'Authenticated SMTP', 'Exchange Web Services', 'POP', 'IMAP'], v.mailboxRows.map(m => [m.Name || DASH, m.PrimarySmtpAddress || DASH, m.SmtpClientAuthenticationDisabled === false ? 'On (overrides org)' : m.SmtpClientAuthenticationDisabled === true ? 'Off' : 'Follows org', yn(m.EwsEnabled), yn(m.PopEnabled), yn(m.ImapEnabled)]), { countLabel: ['mailbox', 'mailboxes'] }) : note('Every mailbox follows the organization settings.')),
        note('Same switches as Microsoft 365 admin center > Users > a user > Mail > Manage email apps. At most 500 are listed.')));
      root.append(pane(ctx, 'Authentication policies',
        readBlock(ctx, v.auth) || (v.auth.value.length ? table(['Name', 'Basic SMTP', 'Basic POP', 'Basic IMAP', 'Basic EWS'], v.auth.value.map(a => [a.Name, yn(a.AllowBasicAuthSmtp), yn(a.AllowBasicAuthPop), yn(a.AllowBasicAuthImap), yn(a.AllowBasicAuthWebServices)])) : note('No authentication policies.'))));
      root.append(pane(ctx, 'Relay connectors (where devices go instead)',
        readBlock(ctx, v.relay) || (v.relay.value.length ? table(['Name', 'Status', 'Require TLS', 'Sender IP addresses', 'Certificate name'], v.relay.value.map(c => [c.Name, c.Enabled === false ? 'Off' : 'On', yn(c.RequireTls), list(c.SenderIPAddresses), c.TlsSenderCertificateName || DASH])) : note('No on-premises inbound connector. Devices that stop using SMTP AUTH or Direct Send need one, or High Volume Email for internal-only mail.'))));
    }
  }
  root.append(ctx.portals('legacy'));
  ctx.pageEl.replaceChildren(root);
}

// ---------------------------------------------------------------- 4. DKIM keys (pane on Domains and DNS)

export function dkimPanes(ctx) {
  const { el, p, note, table } = ctx;
  const res = result(ctx, 'dkim');
  const out = [pane(ctx, 'DKIM key size and rotation',
    p('Reads Get-DkimSigningConfig for the key size of both selectors and the last rotation. 1024-bit keys should move to 2048-bit. Read-only: Plan a change writes the rotation steps.', 'muted'),
    el('div', { class: 'row' }, readButton(ctx, 'dkim', 'Read DKIM keys', 'Reading DKIM keys…'), el('a', { class: 'btn', href: '#plan-change?type=dkim-rotate', text: 'Plan a rotation' })), sourceNote(ctx, res))];
  if (res) {
    const block = bundleBlock(ctx, res.bundle);
    const { ok, value, error } = (res.bundle?.commands || []).find(c => c.name === 'dkim') || { ok: true, value: [] };
    const rows = ok ? dkimKeyRows(Array.isArray(value) ? value : [value].filter(Boolean)) : [];
    out.push(pane(ctx, `DKIM keys: ${rows.length}`, block || (!ok ? readBlock(ctx, { ok: false, error }) : rows.length ? table(['Domain', 'Signing', 'Key size', 'Active selector', 'Last rotated', 'Action', 'What it means'], rows.map(r => [r.domain, r.enabled, r.keySize, r.selector, r.rotated, tag(ctx, r.risk), r.words])) : note('No DKIM signing configuration.'))));
  }
  return out;
}

// ---------------------------------------------------------------- 6. Defender operations

export function renderDefenderOps(ctx) {
  const { el, p, note, table } = ctx;
  const root = el('div', { class: 'stack' });
  const res = result(ctx, 'defender');
  root.append(pane(ctx, 'Read Defender operations',
    p('Reads the Tenant Allow/Block List (domains and addresses, URLs, files, spoofed senders), the user reported settings, restricted entities (users blocked from sending), and alert policies. Read-only: allow, block, release and unblock stay in the Defender portal.', 'muted'),
    el('div', { class: 'row' }, readButton(ctx, 'defender', 'Read Defender operations', 'Reading Defender…')), sourceNote(ctx, res)));
  if (res) {
    const block = bundleBlock(ctx, res.bundle);
    if (block) root.append(pane(ctx, 'Tenant Allow/Block List', block));
    else {
      const v = defenderView(res.bundle, res.alerts);
      const live = v.tabl.filter(r => !r.failed);
      const failed = v.tabl.filter(r => r.failed);
      root.append(pane(ctx, `Tenant Allow/Block List: ${live.length}`,
        el('ul', { class: 'plain' }, ...v.tablFindings.map(t => el('li', { text: t }))),
        ...failed.map(f => readBlock(ctx, f.failed)),
        live.length ? table(['Tab', 'Value', 'Action', 'Modified by', 'Last updated', 'Remove on', 'Last used', 'Notes'], live.map(r => [r.tab, r.Value || DASH, r.Action, r.ModifiedBy || DASH, date(r.LastModifiedDateTime), r.ExpirationDate ? date(r.ExpirationDate) : 'Never', date(r.LastUsedDate), r.Notes || DASH]), { countLabel: ['entry', 'entries'] }) : null));
      root.append(pane(ctx, 'Spoofed senders',
        readBlock(ctx, v.spoof) || (v.spoof.value.length ? table(['Spoofed user', 'Sending infrastructure', 'Spoof type', 'Action'], v.spoof.value.map(s => [s.SpoofedUser || DASH, s.SendingInfrastructure || DASH, s.SpoofType || DASH, s.Action || DASH])) : note('No spoofed sender entries.'))));
      root.append(pane(ctx, 'User reported settings',
        readBlock(ctx, v.submissionRead) || el('ul', { class: 'plain' }, ...(v.submission || []).map(t => el('li', { text: t })))));
      root.append(pane(ctx, `Restricted entities: ${v.restricted.ok ? v.restricted.value.length : DASH}`,
        readBlock(ctx, v.restricted) || (v.restricted.value.length ? table(['User', 'Reason', 'Date'], v.restricted.value.map(r => [r.SenderAddress || DASH, r.Reason || DASH, date(r.CreatedDatetime)])) : note('No user is blocked from sending.')),
        note('A user lands here after going over the outbound spam limits, usually because the account was taken over. Reset the password and revoke sessions before you unblock in the Defender portal.')));
      if (v.alerts) {
        const ab = bundleBlock(ctx, res.alerts);
        root.append(pane(ctx, `Alert policies: ${v.alerts.ok ? v.alerts.value.length : DASH}`,
          ab || readBlock(ctx, v.alerts) || table(['Name', 'Severity', 'Category', 'Status', 'Type', 'Email recipients'], v.alerts.value.map(a => [a.name, a.severity, a.category, a.status, a.type, a.notify]), { countLabel: ['policy', 'policies'] }),
          note('Read with Security & Compliance PowerShell (Get-ProtectionAlert).')));
      }
    }
  }
  root.append(ctx.portals('defender-ops'));
  ctx.pageEl.replaceChildren(root);
}

// ---------------------------------------------------------------- 2. DMARC reports

export function renderDmarc(ctx) {
  const { el, p, note, table, flash } = ctx;
  const root = el('div', { class: 'stack' });
  const file = el('input', { type: 'file', multiple: true, accept: '.xml,.gz,.zip,application/xml,application/gzip,application/zip' });
  const status = el('p', { class: 'muted', role: 'status', text: dmarc.reports.length ? `${dmarc.reports.length} report${dmarc.reports.length === 1 ? '' : 's'} loaded.` : 'No reports loaded yet.' });
  file.addEventListener('change', async () => {
    const chosen = [...(file.files || [])];
    if (!chosen.length) return;
    status.textContent = `Reading ${chosen.length} file${chosen.length === 1 ? '' : 's'}…`;
    for (const f of chosen) {
      try {
        for (const t of await dmarcFileTexts(f.name, new Uint8Array(await f.arrayBuffer()))) dmarc.reports.push(parseDmarcReport(t.xml));
      } catch (error) { dmarc.errors.push(`${f.name}: ${error.message}`); }
    }
    ctx.rerender();
  });
  const sample = el('button', { class: 'btn', type: 'button', text: 'Load a sample report', onclick: e => { flash(e.currentTarget, 'Loaded'); dmarc.reports.push(parseDmarcReport(DMARC_SAMPLE)); ctx.rerender(); } });
  const clear = el('button', { class: 'btn', type: 'button', text: 'Clear reports', onclick: e => { flash(e.currentTarget, 'Cleared'); dmarc.reports = []; dmarc.errors = []; ctx.rerender(); } });
  root.append(pane(ctx, 'Add reports',
    p('Choose the aggregate (rua) reports your DMARC mailbox received: .xml, .xml.gz or .zip, as many as you like. They are read in this browser. Nothing is uploaded, and Ex360 does not read your mailbox for them.', 'muted'),
    file, el('div', { class: 'row' }, sample, clear), status,
    dmarc.errors.length ? el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: 'Some files could not be read' }), el('ul', { class: 'plain' }, ...dmarc.errors.map(t => el('li', { text: t })))) : null));
  if (dmarc.reports.length) {
    const s = summarizeDmarc(dmarc.reports);
    root.append(pane(ctx, `Summary: ${s.passRate}% pass`,
      table(['Measure', 'Value'], [['Reports', s.reports], ['Reporters', s.reporters.join(', ')], ['Dates', s.from && s.to ? `${s.from} to ${s.to}` : DASH], ['Messages', s.total], ['Passed DMARC', s.passing], ['Failed DMARC', s.failing], ['Quarantined by receivers', s.quarantined], ['Rejected by receivers', s.rejected], ['Published policy', s.policies.map(x => `${x.domain}: p=${x.p}${x.sp ? ` sp=${x.sp}` : ''} pct=${x.pct} adkim=${x.adkim} aspf=${x.aspf}`).join('; ') || DASH]])));
    root.append(pane(ctx, 'Next steps', el('ol', { class: 'steps' }, ...s.steps.map(t => el('li', { text: t }))), el('a', { class: 'btn', href: '#plan-change?type=dmarc-step', text: 'Plan a DMARC policy change' })));
    root.append(pane(ctx, `Sending sources: ${s.sources.length}`,
      table(['Source IP', 'From domain', 'Messages', 'DMARC pass', 'DKIM aligned', 'SPF aligned', 'Disposition', 'What to do'], s.sources.map(r => [r.sourceIp, r.headerFrom, r.count, r.pass, r.dkimAligned, r.spfAligned, Object.entries(r.dispositions).map(([d, n]) => `${d} ${n}`).join(', '), r.verdict]), {
        onRowClick: i => { const r = s.sources[i]; ctx.openDetails(`${r.sourceIp} as ${r.headerFrom}`, table(['Setting', 'Value'], [['Messages', r.count], ['DKIM results', r.dkimDomains.join(', ') || 'None'], ['SPF results', r.spfDomains.join(', ') || 'None'], ['Override reasons', r.reasons.join(', ') || 'None'], ['Reported by', r.reporters.join(', ')], ['What to do', r.verdict]])); },
        rowLabel: i => `Open ${s.sources[i].sourceIp}`, countLabel: ['source', 'sources'],
      }),
      note('Aligned means the domain that passed DKIM or SPF matches the From domain (relaxed: same organizational domain). DMARC passes when either one is aligned.')));
    root.append(pane(ctx, `Reports read: ${dmarc.reports.length}`, table(['Reporter', 'Report ID', 'From', 'To', 'Domain', 'Policy'], dmarc.reports.map(r => [r.reporter, r.reportId || DASH, r.from || DASH, r.to || DASH, r.policy.domain || DASH, `p=${r.policy.p}`]))));
  }
  root.append(ctx.portals('dmarc-reports'));
  ctx.pageEl.replaceChildren(root);
}

// ---------------------------------------------------------------- 3. Plan a change

export function renderPlanChange(ctx, query = {}) {
  const { el, p, note, flash } = ctx;
  if (query.type && CHANGE_TYPES.some(t => t.id === query.type) && plan.fromLink !== query.type) { plan.id = query.type; plan.values = {}; plan.fromLink = query.type; }
  const type = changeType(plan.id);
  const root = el('div', { class: 'stack' });
  const select = el('select', { 'aria-label': 'Change' }, ...CHANGE_TYPES.map(t => el('option', { value: t.id, text: `${t.title} (risk: ${t.risk})`, selected: t.id === type.id })));
  select.addEventListener('change', () => { plan.id = select.value; plan.values = {}; ctx.rerender(); });
  const out = el('div', { class: 'stack' });
  const draw = () => {
    const built = buildPlan(type.id, plan.values);
    const section = (title, items, numbered) => [el('h3', { text: title }), el(numbered ? 'ol' : 'ul', { class: numbered ? 'steps' : 'plain' }, ...items.map(t => el('li', {}, /^(Get|Set|New|Rotate|Disable|Resolve|Remove)-[A-Za-z]+/.test(t) ? el('code', { text: t }) : t)))];
    out.replaceChildren(
      el('p', {}, el('strong', { text: 'Why: ' }), built.why),
      ...section('Before', built.before), ...section('Steps (run these yourself after approval)', built.steps, true), ...section('Verify', built.verify), ...section('After', built.after), ...section('Roll back', built.rollback),
      el('p', {}, el('strong', { text: 'Who to tell: ' }), built.comms));
    return built;
  };
  const fields = type.fields.map(f => {
    const input = el('input', { type: 'text', value: plan.values[f.id] ?? f.value, 'aria-label': f.label });
    input.addEventListener('input', () => { plan.values[f.id] = input.value; draw(); });
    return el('label', { class: 'stack' }, el('span', { text: f.label }), input);
  });
  const copy = el('button', { class: 'btn primary', type: 'button', text: 'Copy as Markdown', onclick: async e => {
    const button = e.currentTarget;
    try { await navigator.clipboard.writeText(planMarkdown(buildPlan(type.id, plan.values))); flash(button, 'Copied'); } catch { flash(button, 'Copy blocked: use Download'); }
  } });
  const download = el('button', { class: 'btn', type: 'button', text: 'Download .md', onclick: e => {
    flash(e.currentTarget, 'Downloaded');
    const blob = new Blob([planMarkdown(buildPlan(type.id, plan.values))], { type: 'text/markdown' });
    el('a', { href: URL.createObjectURL(blob), download: `ex360-change-plan-${type.id}.md`, text: 'plan' }).click();
  } });
  root.append(pane(ctx, 'Choose the change',
    p('Ex360 never runs these commands. It writes the plan a change ticket needs: a snapshot first, the exact steps, how to check them, how to roll back, and who to tell. Copy it into your ticket and run the steps yourself after approval.', 'muted'),
    select, ...fields));
  draw();
  root.append(pane(ctx, `Plan: ${type.title}`, out, el('div', { class: 'row' }, copy, download, el('a', { class: 'btn', href: '#snapshots', text: 'Open Config snapshots' }))));
  root.append(ctx.portals('plan-change'));
  ctx.pageEl.replaceChildren(root);
}

// ---------------------------------------------------------------- 7. Migration users and moves (panes on Migrations)

export function migrationPanes(ctx) {
  const { el, p, note, table } = ctx;
  const res = result(ctx, 'migration');
  const out = [pane(ctx, 'Migration users and move statistics',
    p('Reads Get-MigrationUser with Get-MigrationUserStatistics (up to 200 users) and Get-MoveRequestStatistics: status, items synced and skipped, data consistency score, the last good sync and the error, with what to do next. Read-only: resume, complete and remove stay in the Exchange admin center.', 'muted'),
    el('div', { class: 'row' }, readButton(ctx, 'migration', 'Read migration users', 'Reading migration users…')), sourceNote(ctx, res))];
  if (res) {
    const block = bundleBlock(ctx, res.bundle);
    if (block) { out.push(pane(ctx, 'Migration users', block)); return out; }
    const v = migrationUserRows(res.bundle);
    out.push(pane(ctx, `Migration users: ${v.users.ok ? v.users.value.length : DASH}`,
      readBlock(ctx, v.users) || (v.users.value.length ? table(['Identity', 'Batch', 'Status', 'Items synced', 'Skipped', 'Data consistency score', 'Last successful sync', 'Next step'], v.users.value.map(u => [u.identity, u.batch, u.status === u.summary || u.summary === DASH ? u.status : `${u.status} (${u.summary})`, u.items, u.skipped, u.score, date(u.lastSync), u.next]), {
        onRowClick: i => { const u = v.users.value[i]; ctx.openDetails(u.identity, table(['Setting', 'Value'], [['Batch', u.batch], ['Status', u.status], ['Status detail', u.summary], ['Error', u.error || 'None'], ['Next step', u.next]])); },
        rowLabel: i => `Open ${v.users.value[i].identity}`, countLabel: ['user', 'users'],
      }) : note('No migration users.'))));
    out.push(pane(ctx, `Move request statistics: ${v.moves.ok ? v.moves.value.length : DASH}`,
      readBlock(ctx, v.moves) || (v.moves.value.length ? table(['Display name', 'Status detail', 'Percent complete', 'Bad items', 'Large items', 'Mailbox size', 'Message'], v.moves.value.map(m => [m.name, m.status, m.percent, m.bad, m.large, m.size, m.message || DASH]), { countLabel: ['move', 'moves'] }) : note('No move requests.'))));
  }
  return out;
}

// ---------------------------------------------------------------- 8. Hybrid, cloud side (the On-premises page)

export function renderHybrid(ctx, onprem) {
  const { el, p, note, table } = ctx;
  const root = el('div', { class: 'stack' });
  const res = result(ctx, 'hybrid');
  root.append(pane(ctx, 'Read the cloud side of hybrid',
    p('Reads what Exchange Online knows about a hybrid deployment: the Hybrid Configuration Wizard object, organization relationships (free/busy), the OAuth intra-organization connector, on-premises connectors and centralized mail transport, the hybrid routing domain and migration endpoints. Read-only.', 'muted'),
    el('div', { class: 'row' }, readButton(ctx, 'hybrid', 'Read hybrid settings', 'Reading hybrid…')), sourceNote(ctx, res)));
  if (res) {
    const block = bundleBlock(ctx, res.bundle);
    if (block) root.append(pane(ctx, 'Hybrid checks', block));
    else {
      const v = hybridView(res.bundle);
      root.append(pane(ctx, v.hybrid ? 'Hybrid checks: hybrid is set up' : 'Hybrid checks: no hybrid found',
        table(['Check', 'Result', 'What it means'], v.checks.map(c => [c.check, c.result, c.words]))));
      root.append(pane(ctx, 'Organization relationships',
        readBlock(ctx, v.rel) || (v.rel.value.length ? table(['Name', 'Status', 'Domains', 'Free/busy', 'Access level', 'Mailbox moves'], v.rel.value.map(r => [r.Name, r.Enabled === false ? 'Off' : 'On', list(r.DomainNames), yn(r.FreeBusyAccessEnabled), r.FreeBusyAccessLevel || DASH, r.MailboxMoveEnabled ? r.MailboxMoveCapability || 'On' : 'Off']), { onRowClick: i => { const r = v.rel.value[i]; ctx.openDetails(r.Name, table(['Setting', 'Value'], [['Target application URI', r.TargetApplicationUri || DASH], ['Target Autodiscover endpoint', r.TargetAutodiscoverEpr || DASH]])); }, rowLabel: i => `Open ${v.rel.value[i].Name}` }) : note('No organization relationships.'))));
      root.append(pane(ctx, 'Hybrid connectors',
        readBlock(ctx, v.inbound) || readBlock(ctx, v.outbound) || ((v.inbound.value.length + v.outbound.value.length) ? table(['Name', 'Direction', 'Status', 'TLS', 'Smart hosts or sender domains'], [
          ...v.inbound.value.map(c => [c.Name, 'From your organization\'s email server', c.Enabled === false ? 'Off' : 'On', c.RequireTls ? `Required, certificate ${c.TlsSenderCertificateName || 'not checked'}` : 'Not required', list(c.SenderDomains)]),
          ...v.outbound.value.map(c => [c.Name, 'To your organization\'s email server', c.Enabled === false ? 'Off' : 'On', `${c.TlsSettings || 'Opportunistic'}${c.TlsDomain ? ` (${c.TlsDomain})` : ''}`, list(c.SmartHosts)]),
        ]) : note('No on-premises connectors.'))));
      root.append(pane(ctx, 'Migration endpoints',
        readBlock(ctx, v.endpoints) || (v.endpoints.value.length ? table(['Name', 'Type', 'Remote server'], v.endpoints.value.map(e => [e.Identity, e.EndpointType || DASH, e.RemoteServer || DASH])) : note('No migration endpoints.'))));
    }
  }
  root.append(pane(ctx, onprem.title,
    el('p', { class: 'badge', text: onprem.status }), p(onprem.body),
    el('ul', { class: 'plain' }, ...onprem.later.map(item => el('li', { text: item })))));
  root.append(ctx.portals('hybrid'));
  ctx.pageEl.replaceChildren(root);
}

// ---------------------------------------------------------------- 5. Historical searches (panes on Trace a message)

export function historyPanes(ctx) {
  const { el, p, note, table, flash } = ctx;
  const res = result(ctx, 'history');
  const sender = el('input', { type: 'search', placeholder: 'Sender (optional)', 'aria-label': 'Sender' });
  const recipient = el('input', { type: 'search', placeholder: 'Recipient (optional)', 'aria-label': 'Recipient' });
  const days = el('select', { 'aria-label': 'Days' }, ...[30, 60, 90].map(d => el('option', { value: String(d), text: `${d} days` })));
  const cmd = el('pre', {});
  const draw = () => { cmd.textContent = historicalSearchCommand({ sender: sender.value.trim(), recipient: recipient.value.trim(), days: Number(days.value) }); };
  [sender, recipient].forEach(i => i.addEventListener('input', draw));
  days.addEventListener('change', draw);
  draw();
  const copy = el('button', { class: 'btn', type: 'button', text: 'Copy command', onclick: async e => {
    const button = e.currentTarget;
    try { await navigator.clipboard.writeText(cmd.textContent); flash(button, 'Copied'); } catch { flash(button, 'Copy blocked: select the text'); }
  } });
  const out = [pane(ctx, 'Historical searches (a report by email)',
    p('Message trace above reads up to 90 days live, in 10-day windows, and stops at 1,000 rows. For a bigger set, or a report you can hand to someone, a historical search runs in the background and emails a CSV. Ex360 lists your searches and writes the command; it never starts one, because starting a search is a change.', 'muted'),
    el('div', { class: 'row' }, sender, recipient, days), cmd, el('div', { class: 'row' }, copy, readButton(ctx, 'history', 'List historical searches', 'Reading searches…')), sourceNote(ctx, res),
    note('A tenant can submit up to 250 historical searches in 24 hours (cancelled ones count), and each CSV holds up to 100,000 rows.'))];
  if (res) {
    const block = bundleBlock(ctx, res.bundle);
    const rows = block ? null : historyRows(res.bundle);
    out.push(pane(ctx, `Historical searches: ${rows?.ok ? rows.value.length : DASH}`, block || readBlock(ctx, rows) || (rows.value.length ? table(['Report title', 'Report type', 'Status', 'Submitted', 'Start date', 'End date', 'Rows'], rows.value.map(r => [r.title, r.type, r.status, date(r.submitted), date(r.from), date(r.to), r.rows]), { countLabel: ['search', 'searches'] }) : note('Get-HistoricalSearch listed no searches.'))));
  }
  return out;
}

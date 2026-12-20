// Single recipient > Group and DL Memberships: four pages from one list of scenarios (lib/group-membership.js).
//   Memberships      every group the open recipient is in: direct, nested, dynamic, owned, hidden, synced
//   Scenario matrix  every way to manage those memberships: portal (checked live), PowerShell, role, elevation
//   Wizard           runs each scenario end to end in the UI, with elevation through Entity 360
//   PowerShell only  every scenario end to end in PowerShell, elevation included
// The wizard is the only place Ex360 changes the tenant. It runs as you, after you tick the confirmation, and by
// default only on objects whose names start with LAB- (EX360_GROUP_WRITE_PREFIX).
import {
  GROUP_TYPES, SCENARIOS, scenario, scenariosFor, MATRIX_HEADERS, matrixRows, MEMBERSHIP_HEADERS, membershipRows,
  WIZARD_OPS, NEEDS, needFor, psForOp, psEndToEnd, psModule, psElevate, psDeactivate, checkChange, usefulElevations,
  groupTypeOf, CONFIRM_WORD, CHECKED_ON, LIVE, MEMBERSHIP_LEARN, ENTRA_ROLES,
} from '/lib/group-membership.js';
import { queryFromHash } from './router.js';

const DASH = '—';
const cache = { memberships: {}, groups: {} };
const wiz = { found: {}, group: '', detail: null, type: '', op: '', member: '', from: '', value: '', filter: '', rule: '', rights: null, eligible: null, elevation: '', confirm: false, result: null, forRecipient: '' };
const ps = { id: 'dl-add', group: '', member: '', upn: '', reason: '' };

async function getJson(url) {
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  try { return await res.json(); } catch { return { ok: false, authorized: true, label: 'Could not read', message: `Ex360 answered HTTP ${res.status} without JSON.` }; }
}
// The one request that changes the tenant, only after the confirmation box is ticked.
const sendChange = (url, body) => fetch(url, { method: 'POST', headers: { 'x-ex360-request': '1', 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) }).then(r => r.json());

function pre(ctx, text) { return ctx.el('pre', { class: 'ps-block', text }); }
function copyButton(ctx, text, label = 'Copy PowerShell') {
  const b = ctx.el('button', { type: 'button', class: 'btn', text: label });
  b.addEventListener('click', async () => { try { await navigator.clipboard.writeText(text); ctx.flash(b, 'Copied'); } catch { ctx.flash(b, 'Select the text and copy it'); } });
  return b;
}
function download(ctx, name, text, label) {
  const b = ctx.el('button', { type: 'button', class: 'btn primary', text: label });
  b.addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    ctx.flash(b, 'Downloaded');
  });
  return b;
}
const tag = (ctx, tone, text) => ctx.el('span', { class: `report-tag ${tone}`, text });
const openWizard = params => { location.hash = `#gm-wizard?${new URLSearchParams(params)}`; };

// ---- Memberships ---------------------------------------------------------------------------------------------
export function renderMemberships(ctx, root, box) {
  const { el, panel, h2, p, note, table, busy, callout } = ctx;
  const address = box.primary || box.upn || box.address;
  const key = `${ctx.demo ? 'demo:' : ''}${address}`;
  const data = cache.memberships[key];
  const read = el('button', { type: 'button', class: 'btn primary', text: data ? 'Read again' : 'Read memberships' });
  const status = el('p', { class: 'muted', role: 'status', text: data ? `Read ${new Date(data.readAt || Date.now()).toLocaleString()}.` : 'Reads every group this recipient is in. Takes up to a minute.' });
  const load = () => busy(read, 'Reading memberships…', async () => {
    cache.memberships[key] = await getJson(`/api/group-memberships?${new URLSearchParams({ address, id: box.id || '' })}${ctx.demo ? '&demo=1' : ''}`);
  }).then(() => ctx.rerender());
  read.addEventListener('click', load);
  ctx.openPane('Group and DL memberships');
  const pane = panel(h2('Group and DL memberships'), p(`Every distribution list, mail-enabled security group, Microsoft 365 group and dynamic list ${box.name || address} is in, how (direct, nested through another group, or dynamic), and the groups it owns. Select a row for what you can do with it.`, 'muted'), el('div', { class: 'row' }, read), status);
  root.append(pane);
  if (!data) { if (cache.loading !== key) { cache.loading = key; setTimeout(() => load().finally(() => { if (cache.loading === key) cache.loading = ''; }), 0); } return; }
  if (data.ok === false) { pane.append(callout(data)); return; }
  const rows = data.value || [];
  if (data.problems?.length) pane.append(callout({ ok: false, authorized: true, label: 'Part of the read failed', message: data.problems.map(x => `${x.read}: ${x.message}`).join(' · ') }));
  if (!rows.length) { pane.append(note('This recipient is not in any group, and owns none.')); return; }
  pane.append(table(MEMBERSHIP_HEADERS, membershipRows(rows), {
    search: true, searchLabel: 'Search memberships', countLabel: ['group', 'groups'], choices: [2, 3, 5, 6, 7],
    onRowClick: i => ctx.openDetails(rows[i].name, membershipActions(ctx, rows[i], address)),
    rowLabel: i => `Open ${rows[i].name}`,
  }));
  pane.append(note('Nested: the recipient is in a group that is itself a member of this one. Dynamic: a filter or rule puts it there, so nobody adds or removes it by hand. Synced: the group\'s master copy is in sec.local, so change it there.'));
}

function membershipActions(ctx, row, address) {
  const { el, p, note } = ctx;
  const list = scenariosFor(row.type).filter(s => s.wizard && s.wizard !== 'read');
  const box = el('div', { class: 'stack' }, p(`${GROUP_TYPES[row.type]?.label || row.type}. ${row.via?.length ? `Nested via ${row.via.join(' > ')}: change the membership of ${row.via[0]} instead, or remove ${row.via[0]} from this group.` : ''}`));
  if (row.type === 'synced') box.append(note('Synced from on-premises AD. The cloud copy is read-only.'), pre(ctx, psEndToEnd('synced', { group: row.name, member: address })));
  for (const s of list) {
    const b = el('button', { type: 'button', class: 'btn', text: s.title });
    b.addEventListener('click', () => openWizard({ op: s.wizard, group: row.email || row.name, member: address }));
    box.append(b);
  }
  return box;
}

// ---- Scenario matrix ------------------------------------------------------------------------------------------
export function renderMatrix(ctx) {
  const { el, panel, h2, p, note, table, pageEl } = ctx;
  const root = el('div', { class: 'stack' });
  const rows = matrixRows().map(r => r.map(c => (c && typeof c === 'object' && 'code' in c ? { show: pre(ctx, c.code), text: c.text } : c)));
  ctx.openPane('Every scenario');
  root.append(panel(h2('Every scenario'),
    p(`Every way to manage one recipient's group and DL memberships: whether the portal can do it (and the exact clicks, checked live on ${CHECKED_ON}), the PowerShell, the role it needs and whether you must elevate. Select a row for the whole thing in PowerShell, elevation included.`, 'muted'),
    table(MATRIX_HEADERS, rows, {
      search: true, searchLabel: 'Search scenarios', countLabel: ['scenario', 'scenarios'], choices: [1, 2, 6, 7],
      onRowClick: i => ctx.openDetails(SCENARIOS[i].title, scenarioDetails(ctx, SCENARIOS[i])), rowLabel: i => `Open ${SCENARIOS[i].title}`,
    }),
    note('"Checked live" means the portal clicks were opened in example.com as an admin, look only. The PowerShell is marked "Not confirmed live" until the wizard runs it against a LAB- test group.')));
  root.append(ctx.portals());
  pageEl.replaceChildren(root);
}

function scenarioDetails(ctx, s) {
  const { el, p, note } = ctx;
  const out = el('div', { class: 'stack' },
    p(`Applies to: ${s.types.map(t => GROUP_TYPES[t].label).join(', ')}.`),
    el('h3', { text: `Portal: ${s.portal.can} (${s.portal.where}, ${s.portal.live ? LIVE : 'not checked live'})` }),
    el('ol', {}, ...s.portal.steps.map(t => el('li', { text: t }))),
    el('h3', { text: 'Role' }), p(NEEDS[s.need].words),
    el('h3', { text: 'Elevation' }), p(s.elevation),
    ...(s.note ? [note(s.note)] : []),
    el('h3', { text: 'PowerShell only, end to end' }), pre(ctx, psEndToEnd(s.id)), copyButton(ctx, psEndToEnd(s.id)));
  if (s.wizard && s.wizard !== 'read') {
    const b = el('button', { type: 'button', class: 'btn primary', text: 'Do it in the wizard' });
    b.addEventListener('click', () => openWizard({ op: s.wizard }));
    out.append(b);
  }
  return out;
}

// ---- PowerShell only ------------------------------------------------------------------------------------------
export function renderPowerShell(ctx) {
  const { el, panel, h2, p, note, pageEl } = ctx;
  const root = el('div', { class: 'stack' });
  if (!ps.member && ctx.recipient) ps.member = ctx.recipient;
  if (!ps.upn && ctx.me) ps.upn = ctx.me;
  const select = el('select', { 'aria-label': 'Scenario' }, ...SCENARIOS.map(s => el('option', { value: s.id, text: s.title, ...(s.id === ps.id ? { selected: '' } : {}) })));
  const field = (label, k, placeholder) => {
    const i = el('input', { type: 'text', value: ps[k], placeholder, 'aria-label': label });
    i.addEventListener('change', () => { ps[k] = i.value.trim(); ctx.rerender(); });
    return el('label', { class: 'stack' }, el('span', { text: label }), i);
  };
  select.addEventListener('change', () => { ps.id = select.value; ctx.rerender(); });
  const text = psEndToEnd(ps.id, ps);
  ctx.openPane('One scenario, start to finish');
  root.append(panel(h2('One scenario, start to finish'),
    p('Pick a scenario and fill in the names. The script connects as you, checks whether your Exchange role allows the change, elevates in PIM only if it does not (Microsoft Graph PIM cmdlets, your MFA and your reason), makes the change, checks it, shows the undo and deactivates the role.', 'muted'),
    el('label', { class: 'stack' }, el('span', { text: 'Scenario' }), select),
    el('div', { class: 'row' }, field('Group', 'group', 'LAB-Sales or lab-sales@yourdomain.com'), field('Recipient', 'member', 'lab.user1@yourdomain.com'), field('Your sign-in', 'upn', 'you@yourdomain.com'), field('Reason for elevation', 'reason', 'Ticket 1234: add user to LAB-Sales')),
    pre(ctx, text), el('div', { class: 'row' }, copyButton(ctx, text), download(ctx, `ex360-${ps.id}.ps1`, text, 'Download this script'))));
  root.append(panel(h2('Every scenario in one file'),
    p(`All ${SCENARIOS.length} scenarios as regions of one script, with the names above filled in. Run one region at a time.`, 'muted'),
    el('div', { class: 'row' }, download(ctx, 'ex360-group-memberships.ps1', psModule(ps), 'Download all scenarios (.ps1)'))));
  root.append(panel(h2('Elevation on its own'),
    p('Activate an Entra role in PIM as yourself, then deactivate it when you are done. Entity 360 shows the same commands on its Elevation API page.', 'muted'),
    pre(ctx, `${psElevate({ role: ENTRA_ROLES.exchange, reason: ps.reason })}\n\n${psDeactivate(ENTRA_ROLES.exchange)}`),
    note('Exchange Administrator is the role that includes -BypassSecurityGroupManagerCheck, needed when you are not an owner of the list. For Microsoft 365 groups only, Exchange Recipient Administrator or Groups Administrator is enough.')));
  root.append(panel(h2('Microsoft Learn'), note('A hint only. The live checks win where they differ.'), el('ul', {}, ...MEMBERSHIP_LEARN.map(([t, u]) => el('li', {}, el('a', { href: u, target: '_blank', rel: 'noopener noreferrer', text: t }))))));
  pageEl.replaceChildren(root);
}

// ---- Wizard ---------------------------------------------------------------------------------------------------
function resetFrom(step) {
  if (step <= 1) Object.assign(wiz, { detail: null, type: '' });
  if (step <= 2) Object.assign(wiz, { rights: null, eligible: null, elevation: '', confirm: false, result: null });
}

export function renderWizard(ctx) {
  const { el, panel, h2, p, note, table, busy, callout, pageEl } = ctx;
  const q = queryFromHash(location.hash);
  if (q.op && WIZARD_OPS[q.op] && (q.op !== wiz.op || (q.group && q.group !== wiz.group))) {
    resetFrom(1);
    Object.assign(wiz, { op: q.op, group: q.group || wiz.group, member: q.member || wiz.member, autoRead: Boolean(q.group) });
    history.replaceState(null, '', '#gm-wizard');
  }
  if (!wiz.member && ctx.recipient) wiz.member = ctx.recipient;
  if (wiz.forRecipient !== ctx.recipient) { wiz.forRecipient = ctx.recipient; if (ctx.recipient) wiz.member = ctx.recipient; }
  const root = el('div', { class: 'stack' });
  const def = WIZARD_OPS[wiz.op] || null;
  const bulk = Boolean(def?.bulk);

  ctx.openPane('How the wizard works');
  root.append(panel(h2('How the wizard works'),
    el('ol', { class: 'steps' },
      el('li', { text: 'Pick the group (or "every group at once" for a leaver or a copy).' }),
      el('li', { text: 'Pick what to do. Only the changes that apply to that kind of group are offered.' }),
      el('li', { text: 'Check your rights. If your role does not allow it, elevate through Entity 360 (PIM, your MFA, your reason) and check again.' }),
      el('li', { text: 'Review the exact PowerShell, tick the confirmation and run it. Ex360 reads the group before and after.' })),
    note('This is the only page where Ex360 changes your tenant. It runs as you, with your own Exchange role. By default it only changes objects whose names start with LAB-.')));

  // Step 1: group
  const s1 = 'Step 1: The group';
  ctx.openPane(s1);
  const gIn = el('input', { type: 'text', value: wiz.group, placeholder: 'Group name or email, for example LAB-Sales', 'aria-label': 'Group' });
  const readG = el('button', { type: 'button', class: 'btn primary', text: 'Read the group' });
  const bulkB = el('button', { type: 'button', class: `btn${bulk ? ' primary' : ''}`, text: 'Every group at once (leaver or copy)' });
  readG.addEventListener('click', () => {
    wiz.group = gIn.value.trim();
    if (!wiz.group) { ctx.flash(readG, 'Type a group first'); return; }
    resetFrom(1);
    busy(readG, 'Reading the group…', async () => {
      const r = await getJson(`/api/group-detail?group=${encodeURIComponent(wiz.group)}${ctx.demo ? '&demo=1' : ''}`);
      wiz.detail = r;
      wiz.type = r.ok ? groupTypeOf(r.value) : '';
      if (wiz.op && def?.bulk) wiz.op = '';
      if (wiz.op && WIZARD_OPS[wiz.op] && !WIZARD_OPS[wiz.op].types.includes(wiz.type)) wiz.op = '';
    }).then(() => { ctx.openPane('Step 2: What to do'); ctx.rerender(); });
  });
  bulkB.addEventListener('click', () => { resetFrom(1); wiz.group = ''; wiz.op = 'remove-all'; ctx.openPane('Step 2: What to do'); ctx.rerender(); });
  const mine = Object.entries(cache.memberships).find(([k]) => ctx.recipient && k.endsWith(ctx.recipient))?.[1];
  const known = (mine?.value || []).filter(r => !r.dynamic && r.type !== 'synced').map(r => r.email || r.name).filter(Boolean);
  const pick = known.length ? el('select', { 'aria-label': 'Groups this recipient is in' }, el('option', { value: '', text: 'Or pick one this recipient is in…' }), ...known.map(v => el('option', { value: v, text: v }))) : null;
  pick?.addEventListener('change', () => { gIn.value = pick.value; });
  const step1 = panel(h2(s1), el('div', { class: 'row' }, gIn, ...(pick ? [pick] : []), readG, bulkB));
  if (wiz.autoRead && wiz.group && !wiz.detail) { wiz.autoRead = false; setTimeout(() => readG.click(), 0); }
  if (wiz.detail?.ok === false) step1.append(callout(wiz.detail));
  else if (wiz.detail?.value) {
    const d = wiz.detail.value;
    step1.append(table(['Setting', 'Value'], [
      ['Group name', d.DisplayName], ['Group email', d.PrimarySmtpAddress || DASH], ['Group type', GROUP_TYPES[wiz.type]?.label || d.RecipientTypeDetails],
      ['Sync status', d.IsDirSynced ? 'Synced from on-premises' : 'Cloud'], ['Hidden from GAL', d.HiddenFromAddressListsEnabled ? 'Yes' : 'No'],
      ...(d.MemberJoinRestriction ? [['Joining the group', d.MemberJoinRestriction], ['Leaving the group', d.MemberDepartRestriction]] : []),
      ...(d.AccessType ? [['Privacy', d.AccessType]] : []),
      ...(d.RecipientFilter ? [['Recipient filter', d.RecipientFilter]] : []),
      ['Owners', (d.Owners || []).map(o => o.DisplayName).join(', ') || 'None'],
      ['Members', d.Members ? `${d.Members.length}${d.Members.length >= 500 ? '+' : ''}: ${(d.Members || []).slice(0, 8).map(m => m.DisplayName).join(', ')}${d.Members.length > 8 ? ', …' : ''}` : 'Set by the filter'],
    ], { firstIsHeader: true }));
    if (wiz.type === 'synced') step1.append(callout({ ok: false, authorized: true, label: 'Read-only in the cloud', message: 'This group is synced from on-premises AD (sec.local). Change it there; Entra Connect copies the change up within 30 minutes, or run a delta sync.' }), pre(ctx, psEndToEnd('synced', { group: d.DisplayName, member: wiz.member })));
  }
  root.append(step1);
  if (!wiz.type && !bulk) { root.append(ctx.portals()); pageEl.replaceChildren(root); return; }
  if (wiz.type === 'synced') { pageEl.replaceChildren(root); return; }

  // Step 2: what to do
  const s2 = 'Step 2: What to do';
  const options = bulk ? ['remove-all', 'copy'] : Object.keys(WIZARD_OPS).filter(op => WIZARD_OPS[op].types.includes(wiz.type) && !WIZARD_OPS[op].bulk);
  const choose = el('select', { 'aria-label': 'Change' }, el('option', { value: '', text: 'Pick a change…' }), ...options.map(op => {
    const s = SCENARIOS.find(x => x.wizard === op && (bulk || x.types.includes(wiz.type)));
    return el('option', { value: op, text: s?.title || op, ...(op === wiz.op ? { selected: '' } : {}) });
  }));
  choose.addEventListener('change', () => { wiz.op = choose.value; resetFrom(2); ctx.openPane('Step 3: Check your rights'); ctx.rerender(); });
  ctx.openPane(s2);
  const step2 = panel(h2(s2), el('label', { class: 'stack' }, el('span', { text: 'Change' }), choose));
  const cur = WIZARD_OPS[wiz.op];
  if (cur) {
    const input = (label, k, placeholder, area = false) => {
      const i = el(area ? 'textarea' : 'input', { ...(area ? { rows: 3 } : { type: 'text' }), placeholder, 'aria-label': label });
      i.value = wiz[k] || '';
      i.addEventListener('change', () => { wiz[k] = i.value.trim(); wiz.confirm = false; wiz.result = null; ctx.rerender(); });
      return el('label', { class: 'stack' }, el('span', { text: label }), i);
    };
    const choice = (label, values) => {
      const sel = el('select', { 'aria-label': label }, ...values.map(([v, t]) => el('option', { value: v, text: t, ...(String(v) === String(wiz.value) ? { selected: '' } : {}) })));
      if (wiz.value === '' || !values.some(([v]) => String(v) === String(wiz.value))) wiz.value = values[0][0];
      sel.addEventListener('change', () => { wiz.value = sel.value === 'true' ? true : sel.value === 'false' ? false : sel.value; wiz.confirm = false; ctx.rerender(); });
      return el('label', { class: 'stack' }, el('span', { text: label }), sel);
    };
    // A recipient box with Find (the Single recipient search) and, for a removal, the group's own members or owners.
    // Owner report, 5 December 2026: the box was empty with no way to pick, so the wizard said "Pick the recipient".
    const recipientField = (label, k) => {
      const box = el('input', { type: 'text', value: wiz[k] || '', placeholder: 'Type a name or email, then Find', 'aria-label': label });
      const set = v => { wiz[k] = String(v || '').trim(); wiz.confirm = false; wiz.result = null; ctx.rerender(); };
      box.addEventListener('change', () => set(box.value));
      const find = el('button', { type: 'button', class: 'btn primary', text: 'Find' });
      find.addEventListener('click', () => {
        const q = box.value.trim();
        if (!q) { ctx.flash(find, 'Type part of a name first'); return; }
        busy(find, 'Finding…', async () => {
          const r = await getJson(`/api/mailboxes?q=${encodeURIComponent(q)}${ctx.demo ? '&demo=1' : ''}`);
          wiz.found[k] = { q, ok: r.ok !== false, rows: (r.value || []).slice(0, 25), message: r.message || '' };
        }).then(() => ctx.rerender());
      });
      const d = wiz.detail?.value || {};
      const own = wiz.op.endsWith('remove-owner') ? (d.Owners || []) : wiz.op.endsWith('remove-member') ? (d.Members || []) : [];
      const options = [];
      if (ctx.recipient && k === 'member') options.push([ctx.recipient, `${ctx.recipient} (the recipient open now)`]);
      for (const m of own) { const v = m.PrimarySmtpAddress || m.DisplayName; if (v) options.push([v, `${m.DisplayName || v}${m.PrimarySmtpAddress ? ` (${m.PrimarySmtpAddress})` : ''}`]); }
      const f = wiz.found[k];
      for (const m of f?.rows || []) if (m.primary) options.push([m.primary, `${m.displayName} (${m.primary}, ${m.typeLabel || m.type || ''})`]);
      const parts = [el('div', { class: 'row' }, box, find)];
      if (options.length) {
        const sel = el('select', { 'aria-label': `Pick the ${label.toLowerCase()}` }, el('option', { value: '', text: own.length ? `Pick one (${own.length} in the group now)…` : 'Pick one…' }),
          ...options.map(([v, t]) => el('option', { value: v, text: t, ...(v === wiz[k] ? { selected: '' } : {}) })));
        sel.addEventListener('change', () => { if (sel.value) set(sel.value); });
        parts.push(sel);
      }
      if (f && !f.ok) parts.push(callout({ ok: false, authorized: true, label: 'Find did not work', message: f.message || 'The search failed.' }));
      else if (f && !f.rows.length) parts.push(note(`Nothing matched "${f.q}".`));
      parts.push(note(wiz[k] ? `Selected: ${wiz[k]}` : 'Type part of a name or address and click Find, or open the recipient under Single recipient first and it fills in here.'));
      return el('div', { class: 'stack' }, el('span', { text: label }), ...parts);
    };
    if (['hide'].includes(wiz.op)) step2.append(choice('Hide this group from the global address list', [[true, 'Hide'], [false, 'Show']]));
    else if (wiz.op === 'join') step2.append(choice('Joining the group', [['Open', 'Open'], ['Closed', 'Closed'], ['ApprovalRequired', 'Owner approval']]));
    else if (wiz.op === 'depart') step2.append(choice('Leaving the group', [['Open', 'Open'], ['Closed', 'Closed']]));
    else if (wiz.op === 'privacy') step2.append(choice('Privacy', [['Private', 'Private'], ['Public', 'Public']]));
    else if (wiz.op === 'ddl-filter') { if (!wiz.filter && wiz.detail?.value?.RecipientFilter) wiz.filter = wiz.detail.value.RecipientFilter; step2.append(input('New recipient filter (OPATH)', 'filter', "(RecipientTypeDetails -eq 'UserMailbox') -and (Department -eq 'Sales')", true)); }
    else if (wiz.op === 'dynm365-rule') step2.append(input('New membership rule', 'rule', '(user.department -eq "Sales") -and (user.accountEnabled -eq true)', true));
    else step2.append(recipientField(wiz.op.includes('owner') ? 'Owner' : 'Recipient', 'member'));
    if (wiz.op === 'copy') step2.append(recipientField('Copy the memberships of', 'from'));
    const sc = SCENARIOS.find(x => x.wizard === wiz.op);
    if (sc?.note) step2.append(note(sc.note));
  }
  root.append(step2);
  if (!cur) { pageEl.replaceChildren(root); return; }
  const params = { op: wiz.op, group: wiz.group, member: wiz.member, from: wiz.from, value: wiz.value, filter: wiz.filter, rule: wiz.rule };
  const problem = checkChange(params, { prefix: '' });

  // Step 3: rights and elevation
  const s3 = 'Step 3: Check your rights';
  const need = needFor(wiz.op, wiz.type);
  const check = el('button', { type: 'button', class: 'btn primary', text: wiz.rights ? 'Check my rights again' : 'Check my rights' });
  check.addEventListener('click', () => busy(check, 'Checking your Exchange role…', async () => {
    wiz.rights = await getJson(`/api/group-rights?${new URLSearchParams({ op: wiz.op, type: wiz.type })}${ctx.demo ? '&demo=1' : ''}`);
  }).then(() => { ctx.openPane(s3); ctx.rerender(); }));
  ctx.openPane(s3);
  const step3 = panel(h2(s3), p(NEEDS[need].words, 'muted'), el('div', { class: 'row' }, check));
  const r = wiz.rights;
  let allowed = need === 'read';
  if (r) {
    if (r.ok === false && !r.value) step3.append(callout(r));
    const rows = r.value || [];
    allowed = need === 'read' || (need === 'dynm365' ? Boolean(r.graphWrite) : rows.length > 0 && rows.every(x => x.available));
    const bypassMissing = rows.some(x => x.available && (x.missing || []).length);
    if (rows.length) step3.append(table(['Cmdlet', 'In your Exchange role', 'Missing parameters'], rows.map(x => [x.cmdlet, x.available ? 'Yes' : 'No', (x.missing || []).join(', ') || DASH])));
    if (need === 'dynm365') step3.append(r.graphWrite
      ? p('Your Ex360 sign-in carries Group.ReadWrite.All, so Ex360 can save the rule. Microsoft still checks that you are a Groups Administrator or an owner of the group.')
      : el('div', { class: 'stack' }, callout({ ok: false, authorized: false, label: 'One more permission', message: 'Saving a membership rule needs the delegated Microsoft Graph permission Group.ReadWrite.All, which Ex360 asks for only here. An admin grants it once for the organization; then you sign in for it.' }),
        el('div', { class: 'row' }, el('a', { class: 'btn primary', href: '/auth/login?resource=groupwrite&return=gm-wizard', text: 'Sign in for group changes' }), el('a', { class: 'btn', href: '/auth/login?resource=groupwrite&return=gm-wizard&consent=1', text: 'Grant for the organization (admin)' }))));
    step3.append(el('p', {}, tag(ctx, allowed ? 'ok' : 'high', allowed ? 'ALLOWED' : 'NOT ALLOWED YET'), ' ',
      allowed ? (bypassMissing ? 'Your role has the cmdlet but not -BypassSecurityGroupManagerCheck: this works only on groups you own. To change a group you do not own, elevate to Exchange Administrator.' : 'Your role allows this change.') : 'Your role does not allow this change. Elevate below, then check again.'));
    if (!allowed || bypassMissing) step3.append(elevationBlock(ctx, need, r));
  }
  root.append(step3);

  // Step 4: review and run
  const s4 = 'Step 4: Review and run';
  const command = psForOp(wiz.op, params, wiz.type);
  ctx.openPane(s4);
  const step4 = panel(h2(s4), p(cur.words(params)), pre(ctx, command));
  if (problem) step4.append(callout({ ok: false, authorized: true, label: 'Not ready', message: problem }));
  else if (cur.read) {
    const run = el('button', { type: 'button', class: 'btn primary', text: 'Check now' });
    run.addEventListener('click', () => busy(run, 'Testing the filter…', async () => { wiz.result = await sendChange(`/api/group-change${ctx.demo ? '?demo=1' : ''}`, { ...params, confirm: CONFIRM_WORD }); }).then(() => { ctx.openPane(s4); ctx.rerender(); }));
    step4.append(note('Reads only. Nothing changes.'), el('div', { class: 'row' }, run));
  } else {
    const box = el('input', { type: 'checkbox', id: 'gm-confirm', ...(wiz.confirm ? { checked: '' } : {}) });
    const run = el('button', { type: 'button', class: 'btn primary', text: 'Make the change', ...(wiz.confirm ? {} : { disabled: '' }) });
    box.addEventListener('change', () => { wiz.confirm = box.checked; run.disabled = !box.checked; });
    run.addEventListener('click', () => busy(run, 'Changing it in Exchange Online…', async () => {
      wiz.result = await sendChange(`/api/group-change${ctx.demo ? '?demo=1' : ''}`, { ...params, confirm: CONFIRM_WORD });
      wiz.confirm = false;
      if (wiz.result?.ok) for (const k of Object.keys(cache.memberships)) delete cache.memberships[k];
    }).then(() => { ctx.openPane(s4); ctx.rerender(); }));
    step4.append(
      ...(r && !allowed ? [note('Step 3 says your role does not allow this yet. You can still run it: Exchange will refuse it if your role is missing.')] : []),
      el('label', { class: 'row' }, box, el('span', { text: `I want to make this change in the tenant, as ${ctx.me || 'me'}.` })),
      el('div', { class: 'row' }, run, copyButton(ctx, command)));
  }
  if (wiz.result) step4.append(resultBlock(ctx, wiz.result));
  root.append(step4);
  root.append(ctx.portals());
  pageEl.replaceChildren(root);
}

function elevationBlock(ctx, need, rights) {
  const { el, p, note, busy, callout } = ctx;
  const base = rights.e360Url || 'http://localhost:3600';
  const roles = (rights.activate || NEEDS[need].activate || []);
  const out = el('div', { class: 'stack' }, el('h3', { text: 'Elevate through Entity 360' }),
    p(`Roles that allow this, least first: ${roles.map(x => x.name).join(', ') || 'none in the cloud'}. Entity 360 activates them in PIM as you, with your MFA and your reason. Ex360 never activates anything itself.`, 'muted'));
  const read = el('button', { type: 'button', class: 'btn primary', text: wiz.eligible ? 'Read again from Entity 360' : 'What can I activate?' });
  read.addEventListener('click', () => busy(read, 'Asking Entity 360…', async () => {
    try {
      const res = await fetch(`${base}/api/elevation/eligible?user=me`, { credentials: 'include', headers: { accept: 'application/json' } });
      wiz.eligible = res.ok ? await res.json() : { error: res.status === 401 ? 'Not signed in to Entity 360.' : `Entity 360 answered HTTP ${res.status}.` };
    } catch { wiz.eligible = { error: `Entity 360 did not answer at ${base}. Start it on this PC (Start-Entity360.ps1), sign in there, then try again.` }; }
  }).then(() => ctx.rerender()));
  out.append(el('div', { class: 'row' }, read, el('a', { class: 'btn', href: `${base}/`, target: '_blank', rel: 'noopener noreferrer', text: 'Open Entity 360 to sign in' })));
  if (wiz.elevation) out.append(p(wiz.elevation));
  const e = wiz.eligible;
  if (e?.error) out.append(callout({ ok: false, authorized: true, label: 'Entity 360', message: e.error }));
  else if (e) {
    const useful = usefulElevations(need, e.rows);
    if (!useful.length) out.append(note(`Entity 360 shows no eligible ${roles.map(x => x.name).join(' or ')} for you. Ask a Privileged Role Administrator for an eligible assignment, or ask an owner of the group.`));
    for (const row of useful) {
      const b = el('button', { type: 'button', class: 'btn primary', text: row.activeNow ? `${row.name} is active` : `Activate ${row.name}` , ...(row.canActivate && !row.activeNow ? {} : { disabled: '' }) });
      b.addEventListener('click', () => {
        const w = window.open(row.activateUrl, 'e360-elevate', 'popup,width=600,height=760');
        if (!w) { ctx.flash(b, 'Allow pop-ups for Ex360'); return; }
        ctx.flash(b, 'Finish in the Entity 360 window', 4000);
        const origin = new URL(base).origin;
        const onMsg = ev => {
          if (ev.origin !== origin || ev.data?.source !== 'entity-360' || ev.data?.kind !== 'elevation') return;
          window.removeEventListener('message', onMsg);
          wiz.elevation = `Entity 360: ${ev.data.name || row.name} ${String(ev.data.status || '').toLowerCase() === 'active' ? 'is active' : `status ${ev.data.status}`}. Exchange Online can take a few minutes to see a new role: choose "Check my rights again".`;
          wiz.rights = null;
          ctx.rerender();
        };
        window.addEventListener('message', onMsg);
      });
      out.append(el('div', { class: 'row' }, b, el('span', { class: 'muted', text: row.activeNow ? `Active${row.end ? ` until ${new Date(row.end).toLocaleString()}` : ''}` : `Eligible${row.eligibleUntil ? ` until ${new Date(row.eligibleUntil).toLocaleDateString()}` : ''}` })));
    }
  }
  if (roles[0]) out.append(el('details', {}, el('summary', { text: 'The same elevation in PowerShell' }), pre(ctx, `${psElevate({ role: roles[0] })}\n\n${psDeactivate(roles[0])}`)));
  return out;
}

function resultBlock(ctx, res) {
  const { el, p, note, table, callout } = ctx;
  const out = el('div', { class: 'stack' }, el('h3', { text: 'Result' }));
  if (res.demo) { out.append(note(res.message || 'Demo: nothing was changed.')); return out; }
  if (res.ok === false) { out.append(callout(res)); if (res.ran?.length) out.append(p('These ran before it stopped:'), pre(ctx, res.ran.join('\n'))); return out; }
  if ('inList' in res) {
    out.append(el('p', {}, tag(ctx, res.inList ? 'ok' : 'info', res.inList ? 'IN THE LIST' : 'NOT IN THE LIST'), ' ', `Filter: ${res.filter}`));
    if (res.preview?.length) out.append(table(['Display name', 'Email', 'Type'], res.preview.map(x => [x.DisplayName, x.PrimarySmtpAddress, x.RecipientTypeDetails]), { countLabel: ['recipient', 'recipients (first 50)'] }));
    return out;
  }
  out.append(el('p', {}, tag(ctx, 'ok', 'DONE'), ' ', 'Exchange Online accepted the change. What ran:'), pre(ctx, (res.ran || []).join('\n')));
  if (res.results) out.append(table(['Group', 'Type', 'Result', 'Command'], res.results.map(x => [x.group, GROUP_TYPES[x.type]?.label || x.type, x.ok ? x.message : `Not changed: ${x.message}`, x.command || DASH]), { countLabel: ['group', 'groups'] }));
  const fmt = v => (Array.isArray(v) ? v.map(x => (typeof x === 'object' ? x.DisplayName || x.PrimarySmtpAddress : x)).join(', ') || 'None' : v === true ? 'Yes' : v === false ? 'No' : v ?? DASH);
  if (res.before || res.after) {
    const keys = [...new Set([...Object.keys(res.before || {}), ...Object.keys(res.after || {})])];
    out.append(table(['Setting', 'Before', 'After'], keys.map(k => [k, fmt(res.before?.[k]), fmt(res.after?.[k])])));
  }
  const s = SCENARIOS.find(x => x.wizard === res.op);
  if (s?.undo) out.append(el('details', {}, el('summary', { text: 'How to undo it' }), pre(ctx, s.undo({ group: wiz.group, member: wiz.member }))));
  return out;
}

export const _test = { wiz, cache };

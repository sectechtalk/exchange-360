// Organization > Access and assignments > PIM elevation to Exchange roles (owner request, 2026-12-06).
// Renders the static runbook in lib/pim-exchange.js. Reads nothing from the tenant and changes nothing.
import { PIM_MATRIX_HEADERS, pimMatrixRows, PIM_MATRIX_LEGEND, PIM_SCENARIOS, PIM_MATRIX_POWERSHELL_ONLY, LIVE as M_LIVE, ASSUMED as M_ASSUMED, REFUSED as M_REFUSED } from '/lib/pim-matrix.js';
import { PIM_EX_HOW, PIM_EX_PARTS, PIM_EX_STATUS_HEADERS, PIM_EX_STATUS, PIM_EX_NOT_USED, PIM_EX_RUNBOOK, CONFIRMED, UNCONFIRMED, ACCEPTED, pimExAllPowerShell } from '/lib/pim-exchange.js';

// "**label**" becomes <strong>label</strong>, "*text*" becomes <em>, and https:// links become clickable.
export function rich(el, text) {
  const node = el('span', {});
  for (const part of String(text).split(/(\*\*[^*]+\*\*|\*[^*]+\*|https:\/\/\S+[^\s.,)])/)) {
    if (!part) continue;
    if (part.startsWith('**')) node.append(el('strong', { text: part.slice(2, -2) }));
    else if (part.startsWith('*')) node.append(el('em', { text: part.slice(1, -1) }));
    else if (part.startsWith('https://')) node.append(el('a', { href: part, target: '_blank', rel: 'noopener noreferrer', text: part }));
    else node.append(part);
  }
  return node;
}

function copyButton(ctx, text, label = 'Copy PowerShell') {
  const b = ctx.el('button', { type: 'button', class: 'btn', text: label });
  b.addEventListener('click', async () => { try { await navigator.clipboard.writeText(text); ctx.flash(b, 'Copied'); } catch { ctx.flash(b, 'Select the text and copy it'); } });
  return b;
}

function stepItem(ctx, step) {
  const { el } = ctx;
  const li = el('li', { class: 'stack' }, el('div', {}, rich(el, step.text)));
  if (step.sub?.length) li.append(el('ul', {}, ...step.sub.map(t => el('li', {}, rich(el, t)))));
  if (step.code) li.append(el('pre', { class: 'ps-block', text: step.code }), el('div', { class: 'row' }, copyButton(ctx, step.code)));
  return li;
}

const statusTag = (el, s) => ({ show: el('span', { class: `report-tag ${s === CONFIRMED || s === M_LIVE ? 'ok' : s === M_REFUSED ? 'high' : s === UNCONFIRMED || s === M_ASSUMED ? 'medium' : s === ACCEPTED ? 'low' : 'info'}`, text: s }), text: s, sort: s });

export function renderPimExchange(ctx) {
  const { el, panel, h2, p, note, table, pageEl, portals } = ctx;
  const root = el('div', { class: 'stack' });
  root.append(panel(h2('How it works'),
    el('p', {}, rich(el, PIM_EX_HOW.lead)),
    el('ol', { class: 'steps' }, ...PIM_EX_HOW.chain.map(t => el('li', {}, rich(el, t)))),
    el('p', {}, rich(el, PIM_EX_HOW.records)),
    note('Same content as the runbook doc, kept up to date with the lab results.'),
    el('a', { href: PIM_EX_RUNBOOK, target: '_blank', rel: 'noopener noreferrer', text: 'Open the runbook doc' })));
  for (const part of PIM_EX_PARTS) {
    const kids = [h2(part.title)];
    if (part.intro) kids.push(el('p', {}, rich(el, part.intro)));
    kids.push(el('ol', { class: 'steps' }, ...part.steps.map(s => stepItem(ctx, s))));
    if (part.success) kids.push(el('p', {}, el('strong', { text: 'Success: ' }), rich(el, part.success)));
    for (const n of part.notes || []) kids.push(el('p', { class: 'muted' }, rich(el, n)));
    root.append(panel(...kids));
  }
  const all = pimExAllPowerShell();
  root.append(panel(h2('All the PowerShell on this page'), note('Every command from Parts 0 to 6, in order. Run one part at a time; nothing here runs from ex360.'),
    el('pre', { class: 'ps-block', text: all }), el('div', { class: 'row' }, copyButton(ctx, all, 'Copy all PowerShell'))));
  root.append(panel(h2('What\'s confirmed and what isn\'t'),
    p('The PIM-to-Exchange link and the activation and approval are proven. Exchange handing the rights to the activated person was accepted on 2026-12-07 without a passing check being seen; allow up to an hour after approval. Every way of giving access, side by side: PIM access matrix (#pim-matrix).'),
    table(PIM_EX_STATUS_HEADERS, PIM_EX_STATUS.map(([item, s, how]) => [item, statusTag(el, s), how]), { countLabel: ['item', 'items'] }),
    el('p', { class: 'muted' }, rich(el, PIM_EX_NOT_USED))));
  root.append(portals('pim-groups'));
  pageEl.replaceChildren(root);
}

// Organization > Access and assignments > PIM access matrix (owner request, 2026-12-02). One table, then each
// scenario with its portal steps and a PowerShell-only version. The role group runbook stays on #pim-exchange.
export function renderPimMatrix(ctx) {
  const { el, panel, h2, p, note, table, pageEl, portals } = ctx;
  const root = el('div', { class: 'stack' });
  root.append(panel(h2('Every way a PIM group can unlock Exchange Online'),
    p('One row per kind of access. A plain Entra security group managed by PIM for Groups is the PIM group in every row except the Microsoft 365 group row.'),
    table(PIM_MATRIX_HEADERS, pimMatrixRows().map(([what, portal, ps, link, rights, how]) => [what, portal, ps, statusTag(el, link), statusTag(el, rights), how]), { countLabel: ['row', 'rows'] }),
    el('ul', {}, ...PIM_MATRIX_LEGEND.map(([k, v]) => el('li', {}, el('strong', { text: `${k}: ` }), v))),
    el('p', {}, 'Step-by-step role group setup, from a new tenant to removing standing access: ', el('a', { href: '#pim-exchange', text: 'PIM elevation to Exchange roles' }), '.')));
  root.append(panel(h2('Steps that need PowerShell'), el('ul', {}, ...PIM_MATRIX_POWERSHELL_ONLY.map(t => el('li', { text: t })))));
  for (const sc of PIM_SCENARIOS) {
    root.append(panel(h2(sc.title), el('p', {}, el('strong', { text: 'Goal: ' }), sc.goal),
      el('h3', { text: 'In the portal' }), el('ol', { class: 'steps' }, ...sc.portal.map(t => el('li', {}, rich(el, t)))),
      el('p', { class: 'muted' }, el('strong', { text: 'Verified: ' }), sc.status),
      el('h3', { text: 'PowerShell only' }), el('pre', { class: 'ps-block', text: sc.ps }), el('div', { class: 'row' }, copyButton(ctx, sc.ps)),
      el('p', { class: 'muted' }, el('strong', { text: 'Verified: ' }), sc.psStatus)));
  }
  root.append(portals('pim-groups'));
  pageEl.replaceChildren(root);
}

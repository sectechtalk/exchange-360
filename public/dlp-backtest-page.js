// DLP backtest (Single recipient, next to NextHop): draft up to six DLP rules and see which mail already in a mailbox
// would have matched each one. Each rule can use any sensitive info type in the tenant (Get-DlpSensitiveInformationType).
// Engine 1 (default) reads recent mail and classifies it with Test-DataClassification; it creates nothing in the tenant.
// Engine 2 (opt-in, after a confirmation tick) runs one compliance search per rule, named ex360-backtest-*-a to -f,
// and removes it after the preview is read. Ex360 never sends mail: Seed test data is text and an .eml the person
// sends themselves.
import {
  COMMON_TYPES, CONFIDENCE, DEFAULT_MESSAGES, MAX_MESSAGES, MAX_RULES, LIMITS, SEED_TEXT, SEED_SUBJECT, seedEml, ruleLetter,
  normalizeRule, kqlFor, matchedBy, ruleFromDlpRule, classifyPowerShell, searchPowerShell,
} from '/lib/dlp-backtest.js';

const DASH = '—';
const CONFIRM = 'create-ex360-backtest-searches';
const blankRule = (name, types = []) => ({ name, types, keywords: '', match: 'any' });
// Kept for the visit, so leaving the page and coming back keeps the drafts and the last result.
const draft = {
  mailbox: '', start: '', end: '', top: DEFAULT_MESSAGES,
  rules: [blankRule('Rule A', [{ name: 'Credit Card Number', min: 1, confidence: 'high' }]), blankRule('Rule B', [{ name: 'Credit Card Number', min: 2, confidence: 'medium' }])],
  result: null, dlpRules: null, types: null, typesNote: null,
};

async function getJson(url, options = {}) {
  const res = await fetch(url, { headers: { accept: 'application/json', ...(options.headers || {}) }, ...options });
  return res.json();
}
const activeRules = () => draft.rules.map(normalizeRule).filter(r => r.types.length);
const ruleNames = () => activeRules().map(r => r.name);
const range = () => ({ start: draft.start, end: draft.end });
const when = v => { const t = Date.parse(v || ''); return Number.isFinite(t) ? { show: new Date(t).toISOString().slice(0, 16).replace('T', ' '), text: new Date(t).toISOString(), sort: t } : (v || DASH); };
// Every type the picker offers: the tenant's list once read, otherwise the common built-in ones.
const typeList = () => draft.types || COMMON_TYPES.map(name => ({ name, id: '', custom: false }));

function field(ctx, label, input) {
  return ctx.el('label', { class: 'stack' }, ctx.el('span', { text: label }), input);
}
function input(ctx, attrs, onChange) {
  const node = ctx.el('input', attrs);
  node.addEventListener('input', () => onChange(node.type === 'checkbox' ? node.checked : node.value));
  node.addEventListener('change', () => onChange(node.type === 'checkbox' ? node.checked : node.value));
  return node;
}
function select(ctx, options, value, onChange, label) {
  const node = ctx.el('select', { 'aria-label': label }, ...options.map(o => ctx.el('option', { value: o.id, text: o.label, ...(o.id === value ? { selected: '' } : {}) })));
  node.addEventListener('change', () => onChange(node.value));
  return node;
}

// One rule, laid out like the Purview rule editor's "Content contains > Sensitive info types": the chosen types,
// each with its instance count and confidence level, and a search box to add any type the tenant has.
function ruleEditor(ctx, index, onChange) {
  const { el, table, note, flash } = ctx;
  const rule = draft.rules[index];
  const letter = ruleLetter(index).toUpperCase();
  const listId = `dlp-types-${index}`;
  const pickBox = el('input', { type: 'text', list: listId, placeholder: `Search ${typeList().length} sensitive info types`, 'aria-label': `Add a sensitive info type to Rule ${letter}` });
  const options = el('datalist', { id: listId }, ...typeList().map(t => el('option', { value: t.name, text: t.custom ? 'Custom' : '' })));
  const add = el('button', { class: 'btn', type: 'button', text: 'Add type', onclick: e => {
    const name = pickBox.value.trim();
    if (!name) return flash(e.currentTarget, 'Pick a type first');
    if (rule.types.some(t => t.name.toLowerCase() === name.toLowerCase())) return flash(e.currentTarget, 'Already in this rule');
    const known = typeList().find(t => t.name.toLowerCase() === name.toLowerCase());
    rule.types.push({ name: known ? known.name : name, id: known?.id || '', custom: Boolean(known?.custom), min: 1, confidence: 'medium' });
    flash(e.currentTarget, 'Added');
    setTimeout(() => onChange(true), 300);
  } });
  const rows = rule.types.map((t, i) => {
    const min = input(ctx, { type: 'number', min: '1', max: '500', value: t.min, 'aria-label': `${t.name} minimum instance count` }, v => { t.min = v; onChange(); });
    const conf = select(ctx, CONFIDENCE, t.confidence, v => { t.confidence = v; onChange(); }, `${t.name} confidence`);
    const remove = el('button', { class: 'btn sm', type: 'button', text: 'Remove', onclick: e => { rule.types.splice(i, 1); flash(e.currentTarget, 'Removed'); setTimeout(() => onChange(true), 300); } });
    return [t.custom ? `${t.name} (custom)` : t.name, min, conf, remove];
  });
  const removeRule = draft.rules.length > 1 ? el('button', { class: 'btn', type: 'button', text: `Remove Rule ${letter}`, onclick: e => {
    draft.rules.splice(index, 1);
    flash(e.currentTarget, 'Removed');
    setTimeout(() => onChange(true), 300);
  } }) : null;
  return el('div', { class: 'stack' },
    field(ctx, 'Rule name', input(ctx, { type: 'text', value: rule.name, 'aria-label': `Rule ${letter} name` }, v => { rule.name = v; onChange(); })),
    rows.length ? table(['Sensitive info type', 'Instance count (at least)', 'Confidence level', ''], rows) : note('No sensitive info type yet. Add at least one; a rule without one is left out of the backtest.'),
    el('div', { class: 'row' }, pickBox, options, add),
    field(ctx, 'When more than one type is listed', select(ctx, [{ id: 'any', label: 'Any of these' }, { id: 'all', label: 'All of these' }], rule.match, v => { rule.match = v; onChange(); }, `Rule ${letter} any or all`)),
    field(ctx, 'Keywords (optional, comma separated; at least one must also be in the message)', input(ctx, { type: 'text', value: rule.keywords, placeholder: 'invoice, payroll', 'aria-label': `Rule ${letter} keywords` }, v => { rule.keywords = v; onChange(); })),
    removeRule ? el('div', { class: 'row' }, removeRule) : null,
  );
}

function resultBlock(ctx, res) {
  const { el, p, note, table, callout, denied } = ctx;
  if (!res) return note('No backtest run yet.');
  if (res.ok === false) return el('div', { class: 'stack' }, callout(denied(res) || { label: res.label || 'The backtest did not run', message: res.message || 'Ex360 could not run the backtest.', detail: res.detail, authorized: true }), cleanupBlock(ctx, res.cleanup));
  const s = res.summary || { perRule: [] };
  const names = res.ruleNames || ruleNames();
  const kids = [
    res.source === 'demo' ? note('Demo data (fictional Contoso tenant), not your mailbox.') : null,
    p(res.engine === 'classify'
      ? `Classified ${res.read} message${res.read === 1 ? '' : 's'} in ${res.mailbox} with Test-DataClassification. Nothing was created in your tenant.`
      : `Ran ${res.searches?.length || 0} compliance search${res.searches?.length === 1 ? '' : 'es'} on ${res.mailbox}.`),
    table(['Rule', 'Messages matched', 'Matched only by this rule'], (s.perRule || []).map((r, i) => [names[i] || `Rule ${ruleLetter(i).toUpperCase()}`, String(r.matched), String(r.only)])),
    p(`Matched by at least one rule: ${s.any ?? 0}. Matched by every rule: ${s.all ?? 0}. Matched by none: ${s.none ?? 0}.`, 'muted'),
  ];
  const rows = (res.rows || []).filter(r => (r.matched || []).some(Boolean));
  kids.push(rows.length
    ? table(['Received', 'From', 'Subject', 'Matched by', 'Sensitive info types found'], rows.map(r => [when(r.received), r.from || DASH, r.subject || DASH, matchedBy(r, names), (r.found || []).filter(f => f.count).map(f => `${f.name} ×${f.count} (${f.confidence}%)`).join('; ') || (res.engine === 'search' ? 'See the search query' : DASH)]), { countLabel: ['message', 'messages'] })
    : note(res.engine === 'classify' ? 'No message matched. Try a lower instance count or confidence, a longer date range, or send yourself the seed test data.' : 'No message matched. A compliance search only finds mail indexed after the sensitive info type was published.'));
  if (res.failed?.length) kids.push(note(`${res.failed.length} message${res.failed.length === 1 ? '' : 's'} could not be classified: ${res.failed[0].error || 'no detail'}`));
  if (res.searches?.length) kids.push(table(['Search', 'Status', 'Items', 'Removed afterwards', 'Query'], res.searches.map(x => [x.name, x.ok === false ? `Failed: ${x.error}` : x.status || DASH, x.items == null ? DASH : String(x.items), x.cleanup || DASH, x.query])));
  kids.push(cleanupBlock(ctx, res.searches?.filter(x => !/^removed/.test(x.cleanup || ''))));
  return el('div', { class: 'stack' }, ...kids.filter(Boolean));
}
// A search that could not be removed stays in the tenant: say so and give the exact command.
function cleanupBlock(ctx, left) {
  const list = (left || []).filter(x => x && x.name && !/^removed/.test(x.cleanup || ''));
  if (!list.length) return null;
  return ctx.callout({ label: 'Remove these searches yourself', message: `Ex360 could not remove ${list.map(x => x.name).join(', ')}. In Security & Compliance PowerShell run: ${list.map(x => `Remove-ComplianceSearch -Identity '${x.name}' -Confirm:$false`).join('; ')}`, authorized: true });
}

export function renderDlpBacktest(ctx) {
  const { el, p, note, h2, panel, busy, flash } = ctx;
  if (!draft.mailbox) draft.mailbox = ctx.mailbox || '';
  const root = el('div', { class: 'stack' });
  const demoQ = ctx.demo ? '&demo=1' : '';

  root.append(panel(h2('How this backtest works'),
    el('ol', { class: 'steps' },
      el('li', { text: `Draft up to ${MAX_RULES} rules: any sensitive info types your tenant has, how many instances, how sure (confidence), and optional keywords.` }),
      el('li', { text: 'Pick the mailbox and the dates.' }),
      el('li', { text: 'Classify recent mail (default) reads the latest messages and runs each body through Test-DataClassification, the classifier DLP uses. Nothing is created in your tenant.' }),
      el('li', { text: 'Compliance search (optional) covers the whole mailbox. It creates a search per rule named ex360-backtest-… in your tenant and removes it when the preview is read.' }),
      el('li', { text: 'See which messages each rule would have matched, and which only one rule matched. Nothing is enforced and no mail is sent.' })),
    el('h3', { text: 'Limits' }),
    el('ul', { class: 'plain' }, ...LIMITS.map(t => el('li', { text: t })))));

  const kqlOut = el('pre', { class: 'report-pre' });
  const psOut = el('pre', { class: 'report-pre' });
  const drawText = () => {
    const rules = activeRules();
    kqlOut.textContent = rules.map(r => `${r.name}: ${kqlFor(r, range()) || 'pick at least one type'}`).join('\n') || 'Add at least one sensitive info type to a rule.';
    psOut.textContent = draft.result?.powershell || `${classifyPowerShell(rules, draft.mailbox, draft.top)}\n\n${searchPowerShell(rules, draft.mailbox, range())}`;
  };
  // Adding or removing a type or a rule redraws the page; plain edits only refresh the text.
  const changed = redraw => (redraw ? ctx.rerender() : drawText());

  root.append(panel(h2('Mailbox and dates'),
    p('The mailbox must be yours or one shared with you (Graph Mail.Read and Mail.Read.Shared). It starts with the recipient open on Recipient.', 'muted'),
    el('div', { class: 'row' },
      field(ctx, 'Mailbox', input(ctx, { type: 'email', value: draft.mailbox, placeholder: 'name@contoso.com', 'aria-label': 'Mailbox' }, v => { draft.mailbox = v.trim(); drawText(); })),
      field(ctx, 'Received from', input(ctx, { type: 'date', value: draft.start, 'aria-label': 'Received from' }, v => { draft.start = v; drawText(); })),
      field(ctx, 'Received to', input(ctx, { type: 'date', value: draft.end, 'aria-label': 'Received to' }, v => { draft.end = v; drawText(); })),
      field(ctx, `Messages to classify (1-${MAX_MESSAGES})`, input(ctx, { type: 'number', min: '1', max: String(MAX_MESSAGES), value: draft.top, 'aria-label': 'Messages to classify' }, v => { draft.top = v; drawText(); })))));

  // Sensitive info types the picker offers: read once from the tenant, then kept for the visit.
  const typesStatus = el('div', { class: 'stack' });
  const drawTypes = () => {
    const t = draft.typesNote;
    typesStatus.replaceChildren(t && t.ok === false
      ? ctx.callout(ctx.denied(t) || { label: t.label || 'Could not read sensitive info types', message: `${t.message || 'The read did not run.'} The picker offers the ${COMMON_TYPES.length} common built-in types until it can read yours.`, detail: t.detail, authorized: true })
      : note(draft.types ? `${draft.types.length} sensitive info types ${t?.source === 'demo' ? '(demo list)' : 'read from your tenant'}, ${draft.types.filter(x => x.custom).length} of them custom. Type in a rule's search box to find one.` : 'Reading the sensitive info types in your tenant…'));
  };
  const readTypes = () => getJson(`/api/dlp-backtest/types${ctx.demo ? '?demo=1' : ''}`)
    .catch(err => ({ ok: false, message: String(err.message || err) }))
    .then(res => { draft.typesNote = res; if (res?.ok && Array.isArray(res.types)) draft.types = res.types; });
  const readAgain = el('button', { class: 'btn', type: 'button', text: 'Read sensitive info types again', onclick: e => busy(e.currentTarget, 'Reading sensitive info types…', async () => { await readTypes(); ctx.rerender(); }) });
  root.append(panel(h2('Sensitive info types'),
    p('Every built-in and custom sensitive info type in your tenant, from Get-DlpSensitiveInformationType (read-only). Custom types are searched by their ID in a compliance search, as Microsoft requires.', 'muted'),
    typesStatus, el('div', { class: 'row' }, readAgain)));
  drawTypes();
  if (!draft.typesNote) {
    const page = ctx.current();
    readTypes().then(() => { if (ctx.current() === page) ctx.rerender(); });
  }

  draft.rules.forEach((_, i) => root.append(panel(h2(`Rule ${ruleLetter(i).toUpperCase()}`), ruleEditor(ctx, i, changed))));
  const addRule = el('button', { class: 'btn primary', type: 'button', text: 'Add rule', ...(draft.rules.length >= MAX_RULES ? { disabled: '' } : {}), onclick: e => {
    if (draft.rules.length >= MAX_RULES) return flash(e.currentTarget, `At most ${MAX_RULES} rules`);
    draft.rules.push(blankRule(`Rule ${ruleLetter(draft.rules.length).toUpperCase()}`));
    flash(e.currentTarget, 'Added');
    setTimeout(() => ctx.rerender(), 300);
  } });
  root.append(panel(h2('Add a rule'),
    p(`${draft.rules.length} of ${MAX_RULES} rules. Each rule is tested on its own and compared with the others.`, 'muted'),
    el('div', { class: 'row' }, addRule)));

  // Start from an existing DLP rule.
  const picker = el('div', { class: 'stack' });
  const drawPicker = () => {
    const list = draft.dlpRules;
    if (!list) return picker.replaceChildren(note('Read your DLP rules to pick one.'));
    if (!Array.isArray(list)) return picker.replaceChildren(ctx.callout(ctx.denied(list) || { label: 'Could not read DLP rules', message: list?.message || 'The read did not run.', authorized: true }));
    if (!list.length) return picker.replaceChildren(note('No DLP rules in this tenant.'));
    const choose = select(ctx, list.map((r, i) => ({ id: String(i), label: `${r.policy ? `${r.policy} > ` : ''}${r.name}` })), '0', () => {}, 'DLP rule');
    const target = select(ctx, [...draft.rules.map((r, i) => ({ id: String(i), label: `Replace Rule ${ruleLetter(i).toUpperCase()}` })), ...(draft.rules.length < MAX_RULES ? [{ id: 'new', label: 'Add as a new rule' }] : [])], draft.rules.length < MAX_RULES ? 'new' : '0', () => {}, 'Load into');
    const load = el('button', { class: 'btn', type: 'button', text: 'Load', onclick: e => {
      const rule = ruleFromDlpRule(list[Number(choose.value)]);
      if (!rule?.types.length) return flash(e.currentTarget, 'That rule has no sensitive info types');
      const known = name => typeList().find(t => t.name.toLowerCase() === name.toLowerCase());
      const loaded = { ...rule, types: rule.types.map(t => ({ ...t, id: known(t.name)?.id || t.id, custom: Boolean(known(t.name)?.custom) })), keywords: '' };
      if (target.value === 'new') draft.rules.push(loaded); else draft.rules[Number(target.value)] = loaded;
      flash(e.currentTarget, 'Loaded');
      setTimeout(() => ctx.rerender(), 400);
    } });
    picker.replaceChildren(el('div', { class: 'row' }, choose, target, load), note('Loads the rule\'s sensitive info types, instance counts and confidence. Conditions that are not content (recipients, outside the organization) are not loaded.'));
  };
  const readRules = el('button', { class: 'btn', type: 'button', text: draft.dlpRules ? 'Read DLP rules again' : 'Read DLP rules', onclick: e => busy(e.currentTarget, 'Reading DLP rules…', async () => {
    const data = await getJson(`/api/compliance${ctx.demo ? '?demo=1' : ''}`);
    draft.dlpRules = Array.isArray(data?.dlpRules) ? data.dlpRules : (data?.dlpRules || data);
    drawPicker();
  }) });
  drawPicker();
  root.append(panel(h2('Start from an existing DLP policy'), el('div', { class: 'row' }, readRules), picker));

  // Run.
  const out = el('div', { class: 'stack' }, resultBlock(ctx, draft.result));
  const show = res => { draft.result = res?.ok === false ? res : { ...res, ruleNames: ruleNames() }; out.replaceChildren(resultBlock(ctx, draft.result)); drawText(); };
  const classify = el('button', { class: 'btn primary', type: 'button', text: 'Classify recent mail', onclick: e => busy(e.currentTarget, 'Classifying messages…', async () => {
    const q = new URLSearchParams({ mailbox: draft.mailbox, top: String(draft.top), start: draft.start, end: draft.end, rules: JSON.stringify(activeRules()) });
    show(await getJson(`/api/dlp-backtest/classify?${q}${demoQ}`).catch(err => ({ ok: false, message: String(err.message || err) })));
  }) });
  const tick = el('input', { type: 'checkbox', 'aria-label': 'I understand this creates compliance searches in my tenant' });
  const search = el('button', { class: 'btn', type: 'button', text: 'Run compliance search', disabled: '', onclick: e => busy(e.currentTarget, 'Searching… (can take a few minutes)', async () => {
    const body = { confirm: CONFIRM, mailbox: draft.mailbox, start: draft.start, end: draft.end, rules: activeRules() };
    show(await getJson(`/api/dlp-backtest/search${ctx.demo ? '?demo=1' : ''}`, { method: 'POST', headers: { 'x-ex360-request': '1', 'content-type': 'application/json' }, body: JSON.stringify(body) }).catch(err => ({ ok: false, message: String(err.message || err) })));
  }) });
  tick.addEventListener('change', () => { if (tick.checked) search.removeAttribute('disabled'); else search.setAttribute('disabled', ''); });
  root.append(panel(h2('Run the backtest'),
    el('div', { class: 'row' }, classify),
    note('Reads only. Needs the Graph and Compliance PowerShell connections.'),
    el('h3', { text: 'Compliance search (creates tenant objects)' }),
    p('Covers the whole mailbox, not only recent mail. Ex360 creates one compliance search per rule, named ex360-backtest-<date>-a to -f (they show under Purview > eDiscovery > Cases > Content Search while it runs), reads a preview of what it found, then removes the search. Needs the eDiscovery Manager role. Microsoft documents SensitiveType for mailboxes on one page and says it is not supported on another, so compare it with Classify recent mail.', 'muted'),
    el('label', { class: 'row' }, tick, el('span', { text: 'I understand this creates compliance searches in my tenant, which Ex360 removes when it is done.' })),
    el('div', { class: 'row' }, search),
    out));

  const copyPs = el('button', { class: 'btn primary', type: 'button', text: 'Copy PowerShell', onclick: async e => {
    const button = e.currentTarget;
    try { await navigator.clipboard.writeText(psOut.textContent); flash(button, 'Copied'); } catch { flash(button, 'Copy blocked: select the text'); }
  } });
  root.append(panel(h2('Search query and PowerShell'),
    el('h3', { text: 'KQL for each rule' }), kqlOut,
    el('div', { class: 'spread' }, el('h3', { text: 'PowerShell' }), copyPs), psOut));

  // Seed test data: text and an .eml. Ex360 never sends it.
  const copySeed = el('button', { class: 'btn primary', type: 'button', text: 'Copy test text', onclick: async e => {
    const button = e.currentTarget;
    try { await navigator.clipboard.writeText(`${SEED_SUBJECT}\n\n${SEED_TEXT}`); flash(button, 'Copied'); } catch { flash(button, 'Copy blocked: select the text'); }
  } });
  const downloadEml = el('button', { class: 'btn', type: 'button', text: 'Download .eml', onclick: e => {
    flash(e.currentTarget, 'Downloaded');
    const blob = new Blob([seedEml(draft.mailbox)], { type: 'message/rfc822' });
    el('a', { href: URL.createObjectURL(blob), download: 'ex360-dlp-seed.eml', text: 'eml' }).click();
  } });
  root.append(panel(h2('Seed test data'),
    p('Fake test card numbers with the words DLP looks for near them, so a rule has something to find. Send it to the mailbox yourself: paste the text into a new message, or open the .eml in Outlook (it opens as a draft) and press Send. Ex360 never sends mail. Wait about 15 minutes before a compliance search, so the message is indexed.', 'muted'),
    el('div', { class: 'row' }, copySeed, downloadEml),
    el('pre', { class: 'report-pre', text: `Subject: ${SEED_SUBJECT}\n\n${SEED_TEXT}` })));

  drawText();
  root.append(ctx.portals('dlp-backtest'));
  ctx.pageEl.replaceChildren(root);
}

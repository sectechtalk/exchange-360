// Rule test (Organization > Mail-Flow, under Mail Flow Rules): prove what one mail flow rule does to real mail. Pick a rule, put it
// in Test mode (click path checked live in the Exchange admin center), send the test messages with a script you run,
// then score the run from message trace and the Exchange Transport Rule report. Test-Message is offered as the
// no-delivery alternative. Ex360 never changes the rule and never sends mail.
import { TAG, SUBJECT_PREFIX, MODE_WORDS, TEST_MODE_STEPS, ENFORCE_STEPS, OUTCOMES, DEMO_RULE, modeAdvice, buildPack, newRunId, sendScript, testMessageCommand, emlOf, recipientOf, scoreRun, runIds, ruleTestCommands } from '/lib/rule-test.js';
import { queryFromHash } from './router.js';

const DASH = '—';
const VERDICT = { pass: ['ok', 'AS EXPECTED'], fail: ['high', 'NOT EXPECTED'], wait: ['info', 'NOT YET'] };
const kit = { rule: '', from: '', externalTo: '', internalTo: '', runId: '', days: 2, messages: null, packFor: '', score: null };

async function getJson(url) {
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  return res.json();
}
function field(ctx, label, attrs, onChange) {
  const node = ctx.el('input', attrs);
  node.addEventListener('input', () => onChange(node.value.trim()));
  return ctx.el('label', { class: 'stack' }, ctx.el('span', { text: label }), node);
}
const outcomeWords = id => OUTCOMES[id]?.label || (id === 'missing' ? 'Not found in trace' : id === 'pending' ? 'Still in transit' : id);
const toWords = m => (m.to === 'custom' ? m.address || 'Recipient the rule names' : m.to === 'internal' ? 'Inside recipient' : 'Outside recipient');

export function renderRuleTest(ctx) {
  const { el, p, note, h2, panel, table, busy, flash, callout, denied } = ctx;
  if (!kit.from) kit.from = ctx.mailbox || '';
  const raw = ctx.rules;
  const rules = Array.isArray(raw) ? [...raw].sort((a, b) => Number(a.Priority ?? 0) - Number(b.Priority ?? 0)) : [];
  if (ctx.demo && !rules.some(r => r.Name === DEMO_RULE.Name)) rules.unshift(DEMO_RULE);
  const wanted = String(queryFromHash(location.hash).rule || '').trim();
  if (wanted && rules.some(r => r.Name === wanted)) kit.rule = wanted;
  if (!rules.some(r => r.Name === kit.rule)) kit.rule = rules[0]?.Name || '';
  const rule = rules.find(r => r.Name === kit.rule) || null;
  if (rule && kit.packFor !== rule.Name) { kit.messages = buildPack(rule, kit).messages; kit.packFor = rule.Name; kit.score = null; }
  const pack = rule ? buildPack(rule, kit) : { messages: [], notes: [], conditions: [] };
  const root = el('div', { class: 'stack' });

  root.append(panel(h2('How the rule test works'),
    el('ol', { class: 'steps' },
      el('li', { text: 'Pick a rule. Ex360 shows its mode and, if it is in Enforce, the steps to put it in Test mode first, so test mail is not acted on.' }),
      el('li', { text: 'Ex360 writes test messages from the rule\'s own conditions: one that should match and, where it can tell what makes the rule match, one that should not. You can edit them.' }),
      el('li', { text: 'You run the send script on your PC (it sends as you), or run Test-Message, which checks the rules without delivering.' }),
      el('li', { text: 'About 10 minutes later, Score the run reads message trace, the trace details and the Exchange Transport Rule report, and marks each message as expected or not.' }),
      el('li', { text: 'When the score is right, switch the rule to Enforce in the Exchange admin center.' })),
    note('Ex360 never changes the rule and never sends mail.')));

  // Step 1: the rule.
  const step1 = panel(h2('Step 1: Pick the rule and put it in Test mode'));
  if (!Array.isArray(raw) && !ctx.demo) {
    step1.append(raw ? callout(raw) : note('Mail flow rules were not read. Select Sign in at the top, then open this page again.'));
  } else if (!rules.length) step1.append(note('This tenant has no mail flow rules.'));
  else {
    const select = el('select', { 'aria-label': 'Rule' }, ...rules.map(r => el('option', { value: r.Name, text: `${r.Priority ?? DASH}  ${r.Name}`, ...(r.Name === kit.rule ? { selected: '' } : {}) })));
    select.addEventListener('change', () => { kit.rule = select.value; ctx.rerender(); });
    const advice = modeAdvice(rule);
    step1.append(el('label', { class: 'stack' }, el('span', { text: 'Rule' }), select),
      table(['Setting', 'Value'], [['Status', rule.State || DASH], ['Mode', MODE_WORDS[rule.Mode] || rule.Mode || DASH], ['Priority', rule.Priority ?? DASH]]),
      el('p', {}, el('span', { class: `report-tag ${advice.tone === 'ok' ? 'ok' : 'high'}`, text: advice.safe ? 'SAFE TO TEST' : 'CHANGE FIRST' }), ' ', advice.message),
      el('h3', { text: 'Conditions, as Exchange describes them' }),
      pack.conditions.length ? el('ul', {}, ...pack.conditions.map(c => el('li', { text: c }))) : note('Exchange returned no condition lines for this rule.'),
      el('h3', { text: 'Put the rule in Test mode (Exchange admin center)' }),
      el('ol', { class: 'steps' }, ...TEST_MODE_STEPS.map(t => el('li', { text: t }))),
      el('a', { class: 'btn primary', href: ctx.eacRules || 'https://admin.cloud.microsoft/exchange#/transportrules', target: '_blank', rel: 'noopener noreferrer', text: 'Open Mail flow > Rules in the Exchange admin center' }),
      note('Click path opened live in the Exchange admin center on 30 November 2026 (look only). After you change the mode, select Read again at the top of Ex360 so this page shows the new mode.'));
  }
  root.append(step1);

  // Step 2: the messages and the script.
  if (rule) {
    if (!kit.runId) kit.runId = newRunId();
    const msgs = kit.messages || [];
    const editors = msgs.map((m, i) => {
      const subject = el('input', { type: 'text', value: m.subject, 'aria-label': `${m.id} subject` });
      subject.addEventListener('input', () => { msgs[i].subject = subject.value; });
      const body = el('textarea', { rows: '3', 'aria-label': `${m.id} body`, text: m.body });
      body.value = m.body;
      body.addEventListener('input', () => { msgs[i].body = body.value; });
      const address = m.to === 'custom' ? field(ctx, 'Recipient', { type: 'email', value: m.address, 'aria-label': `${m.id} recipient` }, v => { msgs[i].address = v; }) : null;
      return el('div', { class: 'stack' },
        el('h3', { text: `${m.id}: ${m.expect === 'match' ? 'should match' : 'should not match'} (to ${toWords(m)})` }),
        p(m.why, 'muted'), address,
        el('label', { class: 'stack' }, el('span', { text: `Subject (sent as ${SUBJECT_PREFIX} ${m.id} ${kit.runId}] …)` }), subject),
        el('label', { class: 'stack' }, el('span', { text: 'Body' }), body));
    });
    const download = el('button', { class: 'btn primary', type: 'button', text: 'Download send script', onclick: e => {
      flash(e.currentTarget, 'Downloaded');
      const blob = new Blob([sendScript({ ...kit, messages: msgs, ruleName: rule.Name })], { type: 'text/plain' });
      el('a', { href: URL.createObjectURL(blob), download: 'Send-Ex360RuleTestPack.ps1', text: 'ps1' }).click();
    } });
    const fresh = el('button', { class: 'btn', type: 'button', text: 'New run ID', onclick: e => { kit.runId = newRunId(); kit.score = null; flash(e.currentTarget, `Run ${kit.runId}`); setTimeout(() => ctx.rerender(), 400); } });
    const reset = el('button', { class: 'btn', type: 'button', text: 'Rewrite the messages from the rule', onclick: e => { kit.messages = buildPack(rule, kit).messages; flash(e.currentTarget, 'Rewritten'); setTimeout(() => ctx.rerender(), 400); } });
    const emls = msgs.map(m => el('button', { class: 'btn', type: 'button', text: `Download ${m.id} .eml`, onclick: e => {
      flash(e.currentTarget, 'Downloaded');
      const blob = new Blob([emlOf(m, { from: kit.from, to: recipientOf(m, kit), runId: kit.runId })], { type: 'message/rfc822' });
      el('a', { href: URL.createObjectURL(blob), download: `ex360-ruletest-${m.id}.eml`, text: 'eml' }).click();
    } }));
    root.append(panel(h2('Step 2: Send the test messages'),
      p('Fill in the addresses, check the messages, download the script, then in PowerShell 7 on your PC run it once without -Send to see the list, and again with -Send. Or open an .eml in Outlook (it opens as a draft) and press Send yourself.', 'muted'),
      el('div', { class: 'row' },
        field(ctx, 'From (your mailbox here)', { type: 'email', value: kit.from, placeholder: 'you@contoso.com', 'aria-label': 'From' }, v => { kit.from = v; }),
        field(ctx, 'Outside recipient', { type: 'email', value: kit.externalTo, placeholder: 'you@gmail.com', 'aria-label': 'Outside recipient' }, v => { kit.externalTo = v; }),
        field(ctx, 'Inside recipient (this tenant)', { type: 'email', value: kit.internalTo, placeholder: 'shared@contoso.com', 'aria-label': 'Inside recipient' }, v => { kit.internalTo = v; })),
      ...pack.notes.map(n => callout({ label: 'Check before sending', message: n, authorized: true })),
      ...editors,
      el('div', { class: 'row' }, download, ...emls, fresh, reset),
      el('pre', { class: 'report-pre', text: '.\\Send-Ex360RuleTestPack.ps1\n.\\Send-Ex360RuleTestPack.ps1 -Send' }),
      note(`Run ID ${kit.runId}. Every subject starts with ${SUBJECT_PREFIX} M1 ${kit.runId}], so Score the run finds only this run. A rule that looks at the subject sees the tag too.`)));

    // Test-Message: no delivery.
    const m1 = msgs[0];
    const tmText = m1 ? testMessageCommand(m1, { from: kit.from, to: recipientOf(m1, kit), reportTo: kit.from, runId: kit.runId }) : '';
    const copyTm = el('button', { class: 'btn primary', type: 'button', text: 'Copy Test-Message command', onclick: async e => {
      const button = e.currentTarget;
      const text = testMessageCommand(m1, { from: kit.from, to: recipientOf(m1, kit), reportTo: kit.from, runId: kit.runId });
      try { await navigator.clipboard.writeText(text); flash(button, 'Copied'); } catch { flash(button, 'Copy blocked: select the text'); }
    } });
    root.append(panel(h2('Or: Test-Message (no delivery)'),
      p('Test-Message runs M1 through your mail flow rules and emails a report of which rules matched to the From address. The message is not delivered, so it works even while the rule is in Enforce. Run it yourself in Exchange Online PowerShell. Microsoft notes that DLP rules can also act on the test message.', 'muted'),
      el('div', { class: 'row' }, copyTm,
        el('a', { class: 'btn', href: 'https://learn.microsoft.com/powershell/module/exchangepowershell/test-message', target: '_blank', rel: 'noopener noreferrer', text: 'Test-Message on Microsoft Learn' })),
      el('pre', { class: 'report-pre', text: tmText })));

    // Step 3: score.
    const out = el('div', { class: 'stack' });
    const drawScore = () => {
      const s = kit.score;
      if (!s) return out.replaceChildren(note('No run scored yet.'));
      if (s.ok === false) return out.replaceChildren(callout(denied(s) || { label: s.label || 'Could not read message trace', message: s.message || 'The read did not run.', detail: s.detail, authorized: true }));
      out.replaceChildren(...[
        s.demo ? note('Demo data (fictional Contoso and Fabrikam), not your tenant.') : null,
        p(`Run ${s.runId}: ${s.pass} as expected, ${s.fail} not as expected, ${s.wait} not in message trace yet.`),
        table(['Test', 'Result', 'Expected', 'Actual', 'Recipient', 'Status', 'In the rule report', 'Transport rule events'], s.rows.map(r => [r.id, { show: el('span', { class: `report-tag ${VERDICT[r.verdict][0]}`, text: VERDICT[r.verdict][1] }), text: VERDICT[r.verdict][1] }, outcomeWords(r.expect), outcomeWords(r.actual), r.recipient || DASH, r.status || DASH, r.inReport ? 'Yes' : 'No', r.ruleEvents || DASH]), { countLabel: ['message', 'messages'] }),
        s.hitsError ? callout({ label: 'Transport rule report not read', message: s.hitsError, authorized: true }) : null,
        p(`The Exchange Transport Rule report has ${s.hitCount} match${s.hitCount === 1 ? '' : 'es'} for this rule in the last ${kit.days} days, test mail and real mail together.`, 'muted'),
        note('Message trace can take 5 to 10 minutes to show a message, and the rule report can take longer. Read again if some say Not yet. ' + Object.values(OUTCOMES).map(o => `${o.label} = ${o.trace}`).join('. ') + '.')].filter(Boolean));
    };
    const read = el('button', { class: 'btn primary', type: 'button', text: kit.score ? 'Read message trace again' : 'Read message trace', onclick: e => busy(e.currentTarget, 'Reading message trace and the rule report…', async () => {
      const q = new URLSearchParams({ sender: kit.from, rule: rule.Name, days: String(kit.days) });
      const res = await getJson(`/api/rule-test?${q}${ctx.demo ? '&demo=1' : ''}`).catch(err => ({ ok: false, message: String(err.message || err) }));
      if (!res || res.ok === false) { kit.score = res; return drawScore(); }
      const pick = name => (res.commands || []).find(c => c.name === name);
      const trace = pick('trace');
      if (trace && trace.ok === false) { kit.score = { ok: false, authorized: true, message: trace.error || trace.message }; return drawScore(); }
      const rows = trace?.value || [];
      const ids = runIds(rows);
      const runId = ids.includes(kit.runId) ? kit.runId : ids[0] || kit.runId;
      const hits = pick('hits');
      const scoreRule = res.source === 'demo' ? DEMO_RULE : rule;
      const scoreMsgs = res.source === 'demo' ? buildPack(DEMO_RULE, kit).messages : msgs;
      kit.score = { ...scoreRun({ runId, rule: scoreRule, messages: scoreMsgs, trace: rows, details: (pick('details')?.value || []).filter(d => d.ok !== false), hits: hits?.ok ? hits.value || [] : [] }), demo: res.source === 'demo', hitCount: hits?.ok ? (hits.value || []).length : 0, hitsError: hits && hits.ok === false ? (hits.error || hits.message || 'The read failed.') : '' };
      drawScore();
    }) });
    root.append(panel(h2('Step 3: Score the run'),
      p(`Reads mail from the From address whose subject starts with ${SUBJECT_PREFIX} in the last ${kit.days} days, the trace details of the first 20, and the Exchange Transport Rule report for this rule. Read-only. If this run ID is not found, the newest run in the trace is scored.`, 'muted'),
      el('pre', { class: 'report-pre', text: ruleTestCommands({ sender: kit.from || '<From>', rule: rule.Name, days: kit.days }).join('\n') }),
      el('div', { class: 'row' }, read), out));
    drawScore();

    root.append(panel(h2('Step 4: Turn the rule on'),
      el('ol', { class: 'steps' }, ...ENFORCE_STEPS.map(t => el('li', { text: t }))),
      note('Nothing was created in your tenant, so there is nothing to clean up. The test messages stay in your Sent Items as proof of what the rule did in test.')));
  }

  root.append(ctx.portals('rule-test'));
  ctx.pageEl.replaceChildren(root);
}

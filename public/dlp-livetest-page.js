// DLP live test (Single recipient, under DLP backtest): prove what a DLP policy does to mail in transit, between a
// mailbox in this tenant and an outside tenant. The page gives the policy click path (checked live in Purview), a test
// pack with the expected result for every message, and a send script the person runs. Then it scores the run from
// message trace. Ex360 never creates the policy and never sends mail.
import { PACK, POLICY, OUTCOMES, TAG, SUBJECT_PREFIX, newRunId, sendScript, scoreRun, runIds, demoTrace } from '/lib/dlp-livetest.js';

const DASH = '—';
const VERDICT = { pass: ['ok', 'AS EXPECTED'], fail: ['high', 'NOT EXPECTED'], wait: ['info', 'NOT YET'] };
const kit = { from: '', externalTo: '', internalTo: '', runId: '', days: 2, score: null, trace: null };

async function getJson(url) {
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  return res.json();
}
function field(ctx, label, attrs, onChange) {
  const node = ctx.el('input', attrs);
  node.addEventListener('input', () => onChange(node.value.trim()));
  return ctx.el('label', { class: 'stack' }, ctx.el('span', { text: label }), node);
}
const outcomeWords = id => OUTCOMES[id]?.label || (id === 'missing' ? 'Not found in trace' : id === 'pending' ? 'Still in transit' : id === 'failed' ? 'Failed (no DLP event)' : id);

export function renderDlpLiveTest(ctx) {
  const { el, p, note, h2, panel, table, busy, flash, callout, denied } = ctx;
  if (!kit.from) kit.from = ctx.mailbox || '';
  const root = el('div', { class: 'stack' });

  root.append(panel(h2('How the live test works'),
    el('ol', { class: 'steps' },
      el('li', { text: 'You create one test DLP policy in Purview with the steps below. Its rules only act on mail whose subject has the test tag, so normal mail is not touched.' }),
      el('li', { text: `You run the send script on your PC. It sends ${PACK.length} messages with fake test values from your mailbox to an outside mailbox (your other tenant) and to one inside mailbox.` }),
      el('li', { text: 'Each message already has the result the policy should give: blocked, delivered with DLP acting, or delivered untouched.' }),
      el('li', { text: 'About 10 minutes later, Score a run reads message trace and marks each message as expected or not.' })),
    note('Ex360 never creates the policy and never sends mail. Delete the test policy when you are done (Purview > Data loss prevention > Policies > select it > Delete).')));

  // Policy click path. Checked live in the Purview portal (look only) on 2026-11-29.
  const ruleSteps = r => el('ol', { class: 'steps' },
    el('li', { text: `Name: ${r.name}` }),
    el('li', { text: `Conditions > Add condition > Content contains > Add > Sensitive info types > ${r.type} > Add. Set ${r.confidence}, Instance count ${r.count}.` }),
    el('li', { text: 'Add condition > Content is shared from Microsoft 365 > with people outside my organization.' }),
    el('li', { text: `Add condition > Subject contains words or phrases > ${TAG}. (Keeps the rule on test mail only.)` }),
    el('li', { text: `Actions > Add an action > ${r.action}.` }),
    el('li', { text: 'User notifications: On (shows the sender a policy tip). Save.' }));
  root.append(panel(h2('Step 1: Create the test policy in Purview'),
    el('ol', { class: 'steps' },
      el('li', {}, 'Open ', el('a', { href: 'https://purview.microsoft.com/datalossprevention/policies', target: '_blank', rel: 'noopener noreferrer', text: 'Microsoft Purview > Data loss prevention > Policies' }), ' signed in with your admin account.'),
      el('li', { text: 'Select + Create policy > Enterprise applications & devices.' }),
      el('li', { text: 'Categories: Custom > Regulations: Custom policy > Next.' }),
      el('li', { text: `Name: ${POLICY.name} > Next. Assign admin units: leave Full directory > Next.` }),
      el('li', { text: 'Choose where to apply the policy: tick only Exchange email (Scope: All groups; the subject condition limits it). Untick SharePoint sites, OneDrive accounts, Teams chat and channel messages, Devices, Instances, On-premises repositories > Next.' }),
      el('li', { text: 'Define policy settings: Create or customize advanced DLP rules > Next.' }),
      el('li', { text: 'Customize advanced DLP rules > + Create rule, twice, one rule each:' })),
    el('h3', { text: `Rule 1: ${POLICY.rules[0].name}` }), ruleSteps(POLICY.rules[0]),
    el('h3', { text: `Rule 2: ${POLICY.rules[1].name}` }), ruleSteps(POLICY.rules[1]),
    el('ol', { class: 'steps', start: '8' },
      el('li', { text: 'Next > Policy mode: turn the policy on (the block test needs it on; simulation mode only reports). Next > Submit.' }),
      el('li', { text: 'Wait about an hour for Policy sync status to show Sync completed on the Policies list before sending.' })),
    note('Checked live in your Purview portal on 29 November 2026 up to the condition and action lists in the rule editor. Not opened live: the choices inside Restrict access or encrypt (Block everyone) and the Policy mode wording.'),
    callout({ label: 'Other DLP policies that are On act on test mail too', message: 'Any policy already On for Exchange email (for example the Default Office 365 DLP policy, which looks for credit cards) can act on the same test mail. A row that shows DLP acting where none was expected may be one of them: the DLP column names the rule. The DLP page lists every policy and its mode.', authorized: true })));

  // Step 2: test pack and script.
  if (!kit.runId) kit.runId = newRunId();
  const scriptText = () => sendScript(kit);
  const download = el('button', { class: 'btn primary', type: 'button', text: 'Download send script', onclick: e => {
    flash(e.currentTarget, 'Downloaded');
    const blob = new Blob([scriptText()], { type: 'text/plain' });
    el('a', { href: URL.createObjectURL(blob), download: 'Send-Ex360DlpTestPack.ps1', text: 'ps1' }).click();
  } });
  const fresh = el('button', { class: 'btn', type: 'button', text: 'New run ID', onclick: e => { kit.runId = newRunId(); flash(e.currentTarget, `Run ${kit.runId}`); setTimeout(() => ctx.rerender(), 400); } });
  root.append(panel(h2('Step 2: Send the test pack'),
    p('Fill in the three addresses, download the script, then in PowerShell 7 on your PC run it once without -Send to see the list, and again with -Send. It signs in as you and asks to consent to Mail.Send for Microsoft Graph Command Line Tools the first time.', 'muted'),
    el('div', { class: 'row' },
      field(ctx, 'From (your mailbox here)', { type: 'email', value: kit.from, placeholder: 'you@contoso.com', 'aria-label': 'From' }, v => { kit.from = v; }),
      field(ctx, 'Outside recipient (other tenant)', { type: 'email', value: kit.externalTo, placeholder: 'you@your-other-tenant.com', 'aria-label': 'Outside recipient' }, v => { kit.externalTo = v; }),
      field(ctx, 'Inside recipient (this tenant)', { type: 'email', value: kit.internalTo, placeholder: 'shared@contoso.com', 'aria-label': 'Inside recipient' }, v => { kit.internalTo = v; })),
    el('div', { class: 'row' }, download, fresh, el('span', { class: 'muted', text: `Run ID ${kit.runId}: every subject starts with ${SUBJECT_PREFIX} T01 ${kit.runId}].` })),
    el('pre', { class: 'report-pre', text: '.\\Send-Ex360DlpTestPack.ps1\n.\\Send-Ex360DlpTestPack.ps1 -Send' }),
    table(['Test', 'Sent to', 'Expected', 'Why'], PACK.map(m => [m.id, m.to === 'both' ? 'Outside and inside' : m.to === 'internal' ? 'Inside' : 'Outside', OUTCOMES[m.expect].label, m.why]), { countLabel: ['message', 'messages'] })));

  // Step 3: score.
  const out = el('div', { class: 'stack' });
  const drawScore = () => {
    const s = kit.score;
    if (!s) return out.replaceChildren(note('No run scored yet.'));
    if (s.ok === false) return out.replaceChildren(callout(denied(s) || { label: s.label || 'Could not read message trace', message: s.message || 'The read did not run.', detail: s.detail, authorized: true }));
    out.replaceChildren(
      s.demo ? note('Demo data (fictional Contoso and Fabrikam), not your tenant.') : null,
      p(`Run ${s.runId}: ${s.pass} as expected, ${s.fail} not as expected, ${s.wait} not in message trace yet.`),
      table(['Test', 'Result', 'Expected', 'Actual', 'Recipient', 'Status', 'DLP in the trace events'], s.rows.map(r => [r.id, { show: el('span', { class: `report-tag ${VERDICT[r.verdict][0]}`, text: VERDICT[r.verdict][1] }), text: VERDICT[r.verdict][1] }, outcomeWords(r.expect), outcomeWords(r.actual), r.recipient || DASH, r.status || DASH, r.dlpDetail || DASH]), { countLabel: ['message', 'messages'] }),
      note('Message trace can take 5 to 10 minutes to show a message. Read again if some say Not yet. What each result looks like in trace: ' + Object.values(OUTCOMES).map(o => `${o.label} = ${o.trace}`).join('. ') + '.'));
  };
  const read = el('button', { class: 'btn primary', type: 'button', text: kit.score ? 'Read message trace again' : 'Read message trace', onclick: e => busy(e.currentTarget, 'Reading message trace…', async () => {
    if (ctx.demo) {
      const d = demoTrace(kit.runId);
      kit.score = { ...scoreRun({ runId: kit.runId, ...d }), demo: true };
      return drawScore();
    }
    if (!kit.from) { kit.score = { ok: false, authorized: true, label: 'Sender needed', message: 'Fill in From in Step 2.' }; return drawScore(); }
    const q = new URLSearchParams({ sender: kit.from, subject: SUBJECT_PREFIX, subjectFilter: 'StartsWith', days: String(kit.days) });
    const res = await getJson(`/api/trace?${q}`).catch(err => ({ ok: false, message: String(err.message || err) }));
    if (!res || res.ok === false) { kit.score = res; return drawScore(); }
    const pick = name => (res.commands || []).find(c => c.name === name);
    const trace = pick('trace');
    if (trace && trace.ok === false) { kit.score = { ok: false, authorized: true, message: trace.error }; return drawScore(); }
    const rows = trace?.value || [];
    const ids = runIds(rows);
    const runId = ids.includes(kit.runId) ? kit.runId : ids[0] || kit.runId;
    kit.score = scoreRun({ runId, trace: rows, details: (pick('details')?.value || []).filter(d => d.ok !== false), externalTo: kit.externalTo, internalTo: kit.internalTo });
    drawScore();
  }) });
  root.append(panel(h2('Step 3: Score a run'),
    p(`Reads Get-MessageTraceV2 for mail from the From address whose subject starts with ${SUBJECT_PREFIX}, in the last ${kit.days} days, plus the detail events of the first 20 rows. Read-only. If the run ID above is not found, the newest run in the trace is scored.`, 'muted'),
    el('div', { class: 'row' }, read), out));
  drawScore();

  root.append(ctx.portals('dlp-livetest'));
  ctx.pageEl.replaceChildren(root);
}

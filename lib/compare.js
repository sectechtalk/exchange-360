// NextHop compared with message trace: what NextHop predicts from today's configuration, set beside what Exchange
// Online actually did with the same real message (Get-MessageTraceV2 + Get-MessageTraceDetailV2). Pure functions, so
// the page, the tests and the trace page all read the same answer. Read-only: nothing here sends or changes anything.
import { explainEvent, rulesHit, traceWalkthroughSteps, parseRuleDetail } from './trace.js';

const low = v => String(v || '').trim().toLowerCase();
const stripAngles = v => String(v || '').trim().replace(/^<|>$/g, '');

// Outcome buckets both sides can be put in. words: what the bucket means to an engineer.
export const OUTCOMES = {
  inbox: 'Delivered to the Inbox',
  junk: 'Delivered to the Junk Email folder',
  sent: 'Sent out of Exchange Online',
  quarantined: 'Quarantined',
  rejected: 'Rejected, with a non-delivery report',
  dropped: 'Deleted or dropped, with no report',
  held: 'Held for approval (moderation)',
  redirected: 'Redirected to another recipient',
  pending: 'Delivery delayed, still being retried',
  expanded: 'Sent to a group and expanded to its members',
  unknown: 'Not known yet',
};

// The prediction's outcome as a bucket.
export function predictedOutcome(result = {}) {
  const where = String(result.where || '');
  let key = 'unknown';
  if (result.ndr) key = 'rejected';
  else if (/^quarantine/i.test(where)) key = 'quarantined';
  else if (/junk/i.test(where)) key = 'junk';
  else if (/^inbox$/i.test(where)) key = 'inbox';
  else if (/left exchange online/i.test(where)) key = 'sent';
  else if (/deleted|dropped/i.test(where)) key = 'dropped';
  else if (/moderation/i.test(where)) key = 'held';
  else if (/redirect/i.test(where)) key = 'redirected';
  return { key, words: OUTCOMES[key], detail: result.outcome || '' };
}

// What message trace says happened, as a bucket. The detail events refine the row's Status: Delivered includes
// the Junk Email folder, and Failed can be a rejection or a silent drop.
export function actualOutcome(row = {}, events = []) {
  const status = low(row.Status).replace(/[^a-z]/g, '');
  const ev = (events || []).map(explainEvent);
  const has = re => ev.some(e => re.test(e.name));
  const folder = ev.map(e => e.folder).find(Boolean) || '';
  let key = 'unknown';
  if (has(/moderat/i)) key = 'held';
  else if (status === 'quarantined' || has(/quarantine/i)) key = 'quarantined';
  else if (status === 'failed') key = has(/^drop/i) ? 'dropped' : 'rejected';
  else if (status === 'filteredasspam') key = 'rejected';
  else if (status === 'pending') key = 'pending';
  else if (status === 'expanded') key = 'expanded';
  else if (has(/^redirect/i)) key = 'redirected';
  else if (status === 'delivered') {
    if (has(/send external|^send$/i) || (String(row.ToIP || '').trim() && !has(/^deliver/i))) key = 'sent';
    else key = /junk/i.test(folder) ? 'junk' : 'inbox';
  }
  const code = ev.map(e => e.code).find(Boolean) || '';
  return { key, words: OUTCOMES[key], detail: [row.Status, folder ? `folder ${folder}` : '', code].filter(Boolean).join(', ') };
}

// Mail flow rules and DLP rules the prediction says match. Steps are written by lib/nexthop.js:
//   Mail flow rule: "Name" (priority 0) matches because ...      Mail flow rule (test mode): "Name" matches because ...
//   Data loss prevention: "Policy" rule "Rule" matches because ...
export function predictedRules(result = {}) {
  const rules = [];
  const dlp = [];
  for (const s of result.steps || []) {
    const comp = String(s.component || '');
    const text = String(s.text || '');
    if (/^Mail flow rule\b/.test(comp) && !/^Mail flow rules$/.test(comp)) {
      const m = text.match(/^"(.+?)"(?: \(priority [^)]*\))? matches/);
      if (m) rules.push({ name: m[1], testMode: /test mode/i.test(comp) });
    } else if (/^Data loss prevention\b/.test(comp)) {
      const m = text.match(/^"(.+?)" rule "(.+?)" matches/);
      if (m) dlp.push({ policy: m[1], rule: m[2], testMode: /test mode/i.test(comp) });
    }
  }
  return { rules, dlp };
}

// The record to compare: the one for this recipient (a message to several people has a record per recipient),
// newest first.
export function pickTraceRow(rows = [], recipient = '') {
  const list = (rows || []).filter(r => r && typeof r === 'object');
  const mine = list.filter(r => low(r.RecipientAddress) === low(recipient));
  const pool = mine.length ? mine : list;
  return pool.slice().sort((a, b) => (Date.parse(b.Received) || 0) - (Date.parse(a.Received) || 0))[0] || null;
}

// The recipient whose trace record matches the prediction: the mailbox for inbound, the outside address for outbound.
export function compareRecipient(result = {}) {
  return String(result.message?.to || '');
}

// The trace query for one real message, as /api/trace takes it.
export function compareQuery({ messageId = '', recipient = '', days = 10 } = {}) {
  return { messageId: `<${stripAngles(messageId)}>`, recipient: String(recipient || '').trim(), days: String(Math.min(90, Math.max(1, Number(days) || 10))) };
}

// The stage of mail flow a step belongs to, so both sides can be lined up: NextHop names its steps by setting,
// message trace by the transport agent that wrote the event.
const STAGES = [
  ['receive', /front door|the internet|inbound connector|exchange online transport|submission|connection filter|enhanced filtering|message size/i],
  ['malware', /malware|safe attachments/i],
  ['rules', /mail flow rule|journaling|retention|sensitivity label|auto-label|external tag/i],
  ['dlp', /data loss prevention/i],
  ['spam', /spam|phish|tenant allow|advanced delivery/i],
  ['links', /safe links/i],
  ['quarantine', /quarantine/i],
  ['moderation', /moderation/i],
  ['recipient', /recipient|forward|inbox rule|automatic reply/i],
  ['deliver', /mailbox delivery|junk email|mailbox quota|^outlook$|outbound|remote domain|dkim/i],
];
export function stageOf(step = {}) {
  const comp = String(step.component || '');
  return (STAGES.find(([, re]) => re.test(comp)) || [comp.toLowerCase()])[0];
}

// Both step lists as rows, so a stage on one side sits beside the same stage on the other. Each side keeps its own
// order (a longest common subsequence of stages); a step with no partner gets a row with the other side empty.
export function alignSteps(left = [], right = []) {
  const a = left.map(stageOf);
  const b = right.map(stageOf);
  const L = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const rows = [];
  let i = 0, j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) { rows.push({ stage: a[i], left: left[i++], right: right[j++] }); continue; }
    if (j >= b.length || (i < a.length && L[i + 1][j] >= L[i][j + 1])) rows.push({ stage: a[i], left: left[i++], right: null });
    else rows.push({ stage: b[j], left: null, right: right[j++] });
  }
  return rows;
}

// The whole comparison. result: predict(); row: one Get-MessageTraceV2 record; events: its Get-MessageTraceDetailV2.
export function compareRun(result = {}, row = {}, events = []) {
  const predicted = predictedOutcome(result);
  const actual = actualOutcome(row, events);
  const known = actual.key !== 'unknown' && predicted.key !== 'unknown';
  const outcomeMatch = known ? predicted.key === actual.key : null;
  const pr = predictedRules(result);
  const hits = rulesHit(events);
  const actualRules = hits.filter(h => h.kind === 'Mail flow rule').map(h => h.name).filter(Boolean);
  const actualDlp = hits.filter(h => h.kind === 'DLP policy').map(h => h.name).filter(Boolean);
  const rows = [];
  const names = [...new Set([...pr.rules.map(r => r.name), ...actualRules])];
  for (const name of names) {
    const p = pr.rules.find(r => low(r.name) === low(name));
    const a = actualRules.some(n => low(n) === low(name));
    rows.push({ kind: 'Mail flow rule', name, predicted: p ? (p.testMode ? 'Matches (test mode)' : 'Matches') : 'Does not match', actual: a ? 'Ran' : 'Did not run', match: Boolean(p) === a });
  }
  const policies = [...new Set([...pr.dlp.map(d => d.policy), ...actualDlp])];
  for (const policy of policies) {
    const p = pr.dlp.find(d => low(d.policy) === low(policy));
    const a = actualDlp.some(n => low(n) === low(policy));
    rows.push({ kind: 'DLP policy', name: p?.rule ? `${policy} (rule ${p.rule})` : policy, predicted: p ? (p.testMode ? 'Matches (test mode)' : 'Matches') : 'Does not match', actual: a ? 'Matched' : 'Did not match', match: Boolean(p) === a });
  }
  const differences = [];
  if (outcomeMatch === false) differences.push(`Outcome: NextHop predicts "${predicted.words}", but message trace shows "${actual.words}".`);
  for (const r of rows.filter(x => !x.match)) {
    differences.push(r.actual === 'Ran' || r.actual === 'Matched'
      ? `${r.kind} "${r.name}" acted on the real message, but NextHop does not predict it. Its conditions may use something NextHop cannot see (a header, a group, an attachment's content), or it changed since the message was sent.`
      : `NextHop predicts ${r.kind.toLowerCase()} "${r.name}" matches, but message trace shows it did not act. It may have been added or changed since the message was sent, or a value NextHop guessed (sender authentication, spam verdict, IP) differs from the real one.`);
  }
  const notes = [];
  if (!(events || []).length) notes.push('Message trace returned no detail events for this record yet. Detail can lag 5 to 10 minutes after the message.');
  if (actual.key === 'unknown') notes.push(`Message trace status "${row.Status || 'none'}" does not say where the message ended up, so the outcome is not compared.`);
  notes.push('NextHop uses today\'s configuration; message trace shows what happened when the message was sent. A rule or policy changed in between explains a difference.');
  return {
    predicted, actual, outcomeMatch, rules: rows, differences, notes,
    predictedSteps: (result.steps || []).map(s => ({ n: s.n, component: s.component, text: s.text, tone: s.tone })),
    actualSteps: traceWalkthroughSteps(row, events),
    record: { received: row.Received || '', status: row.Status || '', messageId: row.MessageId || '', messageTraceId: row.MessageTraceId || '', sender: row.SenderAddress || '', recipient: row.RecipientAddress || '' },
  };
}

// A trace record turned into NextHop test message values, for "Compare with NextHop" on Trace a message. Only what
// the record holds: the direction (from the From and To IPs), the addresses, the subject and the sending IP. Sender
// authentication and the spam verdict are not in a trace record, so the spam filter's own verdict is read from the
// detail when it is there.
export function inputFromTrace(row = {}, events = [], mailbox = '') {
  const from = String(row.FromIP || '').trim();
  const to = String(row.ToIP || '').trim();
  const box = low(mailbox);
  const outbound = (to && !from) || (box && low(row.SenderAddress) === box && low(row.RecipientAddress) !== box);
  const direction = outbound ? 'outbound' : 'inbound';
  const input = { direction, externalAddress: outbound ? String(row.RecipientAddress || '') : String(row.SenderAddress || ''), subject: String(row.Subject || '') };
  if (!outbound && /^\d{1,3}(\.\d{1,3}){3}$/.test(from)) input.ip = from;
  const spam = (events || []).map(e => `${e.Detail || ''} ${e.Data || ''}`).join(' ');
  const cat = (spam.match(/\bCAT[=:]([A-Z]+)/i) || [])[1] || '';
  const verdict = { HPHSH: 'hcphish', PHSH: 'phish', HSPM: 'hcspam', SPM: 'spam', BULK: 'bulk', NONE: 'clean' }[cat.toUpperCase()];
  if (!outbound && verdict) input.verdict = verdict;
  const notes = [];
  const self = outbound ? row.SenderAddress : row.RecipientAddress;
  if (box && low(self) !== box) notes.push(`This message is for ${self}, but the configuration holds ${mailbox}. NextHop uses ${mailbox}'s inbox rules, forwarding and junk settings.`);
  if (from && to) notes.push('This record was relayed (it came in from outside and went back out). NextHop predicts it as inbound.');
  if (!outbound) notes.push(`Sender authentication (SPF, DKIM, DMARC) is not in a trace record, so NextHop uses "pass"${verdict ? '' : ' and a clean spam verdict'}. Paste the message headers instead for the real values.`);
  return { input, notes, folder: parseRuleDetail((events || []).map(e => e.Detail || '').join(' ')).folder || '' };
}

// Rule test (Organization > Mail-Flow > Rule test): prove what one mail flow rule does to real mail, the same way
// DLP live test proves a DLP policy. The page names the rule's mode (and the click path to Test mode, checked live in the
// Exchange admin center on 2026-11-30), writes test messages that should and should not match the rule, a send script the
// person runs, and the Test-Message command. Then it scores the run from message trace and the transport rule report.
// Ex360 never changes the rule and never sends mail. Pure functions so the page and the tests share them.

export const TAG = 'EX360-RULETEST';
export const SUBJECT_PREFIX = `[${TAG}`;

// Rule modes, in the portal's words (Edit rule settings > Rule mode).
export const MODE_WORDS = { Enforce: 'Enforce', Audit: 'Test without Policy Tips', AuditAndNotify: 'Test with Policy Tips' };

// Exchange admin center click path to put a rule in a test mode. Opened live in the SecTechTalk tenant on 2026-11-30
// (look only): Rules > select the rule > Edit rule settings > Rule mode: Enforce / Test with Policy Tips / Test without
// Policy Tips > Save.
export const TEST_MODE_STEPS = [
  'Open Exchange admin center > Mail flow > Rules.',
  'Select the rule name. The rule pane opens.',
  'Select Edit rule settings.',
  'Under Rule mode, choose Test without Policy Tips (or Test with Policy Tips if the rule shows senders a tip).',
  'Select Save. The rule stays Enabled; in test mode it logs matches but does not act on mail.',
];
export const ENFORCE_STEPS = [
  'When the score is what you expect: Mail flow > Rules > select the rule > Edit rule settings.',
  'Under Rule mode, choose Enforce, then Save. From then on the rule acts on mail.',
];

const list = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : String(v).split(/[,;]\s*/)).map(x => String(x).trim()).filter(Boolean);
const first = v => list(v)[0] || '';
const domainOf = addr => String(addr || '').split('@')[1] || '';

// Condition lines from the rule's Description that the pack writer understands. Anything else is listed so the person
// edits the test message by hand.
const KNOWN_CONDITION = /subject|body|sent to|is sent to|recipient|sender|from|domain|inside the organization|outside the organization|member of/i;

// The rule's mode, in words, and what to do about it before testing.
export function modeAdvice(rule = {}) {
  const mode = rule.Mode || 'Enforce';
  const words = MODE_WORDS[mode] || mode;
  const off = rule.State && rule.State !== 'Enabled';
  if (off) return { tone: 'high', mode, words, safe: false, message: 'This rule is turned off, so it matches nothing. Turn it on in test mode first: Mail flow > Rules > select the rule > set the Status toggle to Enabled, then follow the test mode steps.' };
  if (mode === 'Enforce') return { tone: 'high', mode, words, safe: false, message: 'This rule is in Enforce mode: test mail gets the rule\'s real actions. Put it in Test without Policy Tips first, or test with Test-Message below, which does not deliver.' };
  return { tone: 'ok', mode, words, safe: true, message: `This rule is in ${words}: it logs matches without acting on mail, so it is safe to send the test pack.` };
}

// Test messages for one rule: one that should match and, when Ex360 can tell what makes the rule match, one that should
// not. Values come from the rule's own conditions; every subject gets the test tag at send time.
export function buildPack(rule = {}, { from = '', externalTo = '', internalTo = '' } = {}) {
  const subjectWord = first(rule.SubjectContainsWords);
  const bodyWord = first(rule.SubjectOrBodyContainsWords);
  const notes = [];
  const fromList = list(rule.From);
  const senderDomains = list(rule.SenderDomainIs);
  const sentTo = list(rule.SentTo);
  const recipDomains = list(rule.RecipientDomainIs);

  if (fromList.length && from && !fromList.some(a => a.toLowerCase() === from.toLowerCase())) notes.push(`The rule only matches mail from ${fromList.join(', ')}. Send from one of those addresses, or the match message will not match.`);
  if (senderDomains.length && from && !senderDomains.some(d => d.toLowerCase() === domainOf(from).toLowerCase())) notes.push(`The rule only matches senders in ${senderDomains.join(', ')}. Send from that domain.`);
  if (list(rule.FromMemberOf).length) notes.push(`The rule only matches senders in ${list(rule.FromMemberOf).join(', ')}. Send from a member.`);
  if (list(rule.SentToMemberOf).length) notes.push(`The rule only matches mail to members of ${list(rule.SentToMemberOf).join(', ')}. Use a member as the recipient.`);

  // Who the match message goes to.
  let matchTo = 'external';
  let matchAddress = '';
  if (sentTo.length) { matchTo = 'custom'; matchAddress = sentTo[0]; }
  else if (recipDomains.length) {
    const fit = [externalTo, internalTo].find(a => a && recipDomains.some(d => d.toLowerCase() === domainOf(a).toLowerCase()));
    if (fit) matchTo = fit === internalTo ? 'internal' : 'external';
    else notes.push(`The rule only matches recipients in ${recipDomains.join(', ')}. Put an address in that domain as the recipient.`);
  } else if (rule.SentToScope === 'InOrganization') matchTo = 'internal';

  const matchSubject = ['Rule test', subjectWord].filter(Boolean).join(' ');
  const matchBody = ['This is a test message from Exchange 360 for one mail flow rule.', bodyWord ? `It contains the words the rule looks for: ${bodyWord}.` : ''].filter(Boolean).join(' ');
  const messages = [{
    id: 'M1', expect: 'match', to: matchTo, address: matchAddress, subject: matchSubject, body: matchBody,
    why: ['Meets the rule\'s conditions', subjectWord ? `subject contains "${subjectWord}"` : '', bodyWord ? `body contains "${bodyWord}"` : '', matchTo === 'internal' ? 'sent inside the organization' : matchTo === 'custom' ? `sent to ${matchAddress}` : 'sent outside the organization'].filter(Boolean).join(', ') + '.',
  }];

  // The no-match message changes one thing the rule depends on.
  if (subjectWord || bodyWord) {
    messages.push({ id: 'M2', expect: 'nomatch', to: matchTo, address: matchAddress, subject: 'Rule test without the words', body: 'This is a test message from Exchange 360. It leaves out the words the rule looks for.', why: 'Same recipient, without the words the rule looks for.' });
  } else if (rule.SentToScope === 'NotInOrganization') {
    messages.push({ id: 'M2', expect: 'nomatch', to: 'internal', address: '', subject: 'Rule test inside the organization', body: 'This is a test message from Exchange 360, sent inside the organization.', why: 'The rule only matches mail sent outside the organization; this one stays inside.' });
  } else if (rule.SentToScope === 'InOrganization') {
    messages.push({ id: 'M2', expect: 'nomatch', to: 'external', address: '', subject: 'Rule test outside the organization', body: 'This is a test message from Exchange 360, sent outside the organization.', why: 'The rule only matches mail sent inside the organization; this one goes outside.' });
  } else notes.push('Ex360 could not tell which condition to leave out, so there is no "should not match" message. Add one by editing M2 below if you want it.');

  // Condition lines Ex360 did not write the messages for.
  const conditions = describeConditions(rule.Description);
  const unknown = conditions.filter(line => !KNOWN_CONDITION.test(line));
  if (unknown.length) notes.push(`Ex360 did not write the messages for these conditions; edit the test messages so they meet them: ${unknown.join('; ')}.`);
  return { messages, notes, conditions };
}

// "If the message: ..." lines of the rule's Description.
export function describeConditions(description) {
  const out = [];
  let inside = false;
  for (const raw of String(description || '').replace(/\r/g, '').split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    if (/^If the message:?$/i.test(line)) { inside = true; continue; }
    if (/^(Take the following actions?|Except if the message):?$/i.test(line)) { inside = false; continue; }
    if (inside && !/^and$/i.test(line)) out.push(line.replace(/^and\s+/i, ''));
  }
  return out;
}

export const newRunId = (when = Date.now()) => new Date(when).toISOString().replace(/[-:]/g, '').slice(2, 13).replace('T', '');
export const subjectOf = (m, runId) => `[${TAG} ${m.id} ${runId}] ${m.subject}`;
export function parseSubject(subject) {
  const m = /^\[EX360-RULETEST (M\d{1,2}) (\d{10})\]/.exec(String(subject || ''));
  return m ? { id: m[1], runId: m[2] } : null;
}
const safeAddress = v => (/^[^@\s'"`$;]+@[^@\s'"`$;]+$/.test(String(v || '')) ? String(v) : '');
export const recipientOf = (m, { externalTo = '', internalTo = '' } = {}) => (m.to === 'custom' ? m.address : m.to === 'internal' ? internalTo : externalTo);

// The script the person runs on their PC. Without -Send it only lists what it would send.
export function sendScript({ from, externalTo, internalTo, runId, messages = [], ruleName = '' }) {
  const pack = messages.map(m => ({ id: m.id, expect: m.expect, to: safeAddress(recipientOf(m, { externalTo, internalTo })), subject: subjectOf(m, runId), body: m.body }));
  const json = JSON.stringify(pack).replace(/'/g, "''");
  const rule = String(ruleName).replace(/[\r\n#]/g, ' ');
  return `# Send-Ex360RuleTestPack.ps1 (run ${runId}, rule: ${rule})
# Sends ${pack.length} test message(s) for one mail flow rule from your own mailbox with your own sign-in.
# Exchange 360 never sends mail; you run this yourself. Without -Send it only lists what it would send.
#   .\\Send-Ex360RuleTestPack.ps1          # list only
#   .\\Send-Ex360RuleTestPack.ps1 -Send    # send
# Needs the Microsoft.Graph.Users.Actions module (Install-Module Microsoft.Graph -Scope CurrentUser).
# The first Connect-MgGraph asks you to consent to Mail.Send for Microsoft Graph Command Line Tools (send as yourself only).
[CmdletBinding()]
param(
    [string]$From = '${safeAddress(from)}',
    [switch]$Send
)
$ErrorActionPreference = 'Stop'
if ($From -notmatch '^[^@\\s]+@[^@\\s]+$') { throw "Set -From to your email address (got '$From')." }
$pack = '${json}' | ConvertFrom-Json
foreach ($m in $pack) { if ($m.to -notmatch '^[^@\\s]+@[^@\\s]+$') { throw "Test $($m.id) has no recipient. Fill in the recipients in Exchange 360 and download the script again." } }
$pack | Select-Object id, expect, to, subject | Format-Table -AutoSize
if (-not $Send) { Write-Host 'List only. Run again with -Send to send these messages.'; return }
Import-Module Microsoft.Graph.Users.Actions
Connect-MgGraph -Scopes 'Mail.Send' -NoWelcome
try {
    foreach ($m in $pack) {
        $message = @{
            subject = $m.subject
            body = @{ contentType = 'Text'; content = $m.body }
            toRecipients = @(@{ emailAddress = @{ address = $m.to } })
        }
        Send-MgUserMail -UserId $From -BodyParameter @{ message = $message; saveToSentItems = $true }
        Write-Host "Sent $($m.id) to $($m.to)"
        Start-Sleep -Seconds 2
    }
} finally {
    Disconnect-MgGraph | Out-Null
}
Write-Host 'Done. Wait about 10 minutes, then open Exchange 360 > Rule test > Score the run.'
`;
}

// A plain-text .eml for one test message (used by Test-Message, and by Outlook to open it as a draft).
export function emlOf(m, { from = '', to = '', runId = '' } = {}) {
  const subject = subjectOf(m, runId || newRunId());
  return [`From: ${from}`, `To: ${to}`, `Subject: ${subject}`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'X-Unsent: 1', '', m.body, ''].join('\r\n');
}

// Test-Message: Exchange runs the message through mail flow rules and emails a report of which rules fired, without
// delivering it. Microsoft notes it also enters DLP evaluation, so DLP actions can run on it.
export function testMessageCommand(m, { from = '', to = '', reportTo = '', runId = '' } = {}) {
  const eml = emlOf(m, { from: safeAddress(from), to: safeAddress(to), runId }).replace(/'/g, "''");
  return `# Test-Message (Exchange Online PowerShell): runs this message through your mail flow rules and emails a report of
# which rules matched. The message is not delivered. Microsoft notes DLP rules can also act on it.
Connect-ExchangeOnline -UserPrincipalName '${safeAddress(reportTo || from)}'
$eml = @'
${eml}
'@
Test-Message -MessageFileData ([System.Text.Encoding]::UTF8.GetBytes($eml)) -Sender '${safeAddress(from)}' -Recipients '${safeAddress(to)}' -SendReportTo '${safeAddress(reportTo || from)}' -TransportRules
`;
}

// What message trace and the rule report say happened to one message.
const ruleHitIn = (events, rule) => (events || []).some(e => {
  const text = `${e.Event} ${e.Action} ${e.Detail} ${e.Data}`;
  return /transport rule|\bETR\b|TRA=/i.test(text) && ((rule.Name && text.toLowerCase().includes(String(rule.Name).toLowerCase())) || (rule.Guid && text.toLowerCase().includes(String(rule.Guid).toLowerCase())));
});
const hitFor = (hits, row, rule) => (hits || []).some(h => {
  if (rule.Name && h.TransportRule && String(h.TransportRule).toLowerCase() !== String(rule.Name).toLowerCase()) return false;
  if (h.MessageTraceId && row.MessageTraceId) return String(h.MessageTraceId).toLowerCase() === String(row.MessageTraceId).toLowerCase();
  if (h.MessageId && row.MessageId) return h.MessageId === row.MessageId;
  return h.Subject && row.Subject && h.Subject === row.Subject && (!h.RecipientAddress || String(h.RecipientAddress).toLowerCase() === String(row.RecipientAddress || '').toLowerCase());
});

export function actualOutcome(row, { events = [], hits = [], rule = {} } = {}) {
  if (!row) return 'missing';
  const status = String(row.Status || '');
  if (/pending|getting/i.test(status) && !ruleHitIn(events, rule) && !hitFor(hits, row, rule)) return 'pending';
  return ruleHitIn(events, rule) || hitFor(hits, row, rule) ? 'match' : 'nomatch';
}

// Score a run: each test message against its trace row.
export function scoreRun({ runId, rule = {}, messages = [], trace = [], details = [], hits = [] }) {
  const eventsFor = id => (details.find(d => d.MessageTraceId === id)?.events) || [];
  const rows = messages.map(m => {
    const mine = trace.filter(r => { const s = parseSubject(r.Subject); return s && s.id === m.id && s.runId === runId; });
    const row = mine[0];
    const actual = actualOutcome(row, { events: row ? eventsFor(row.MessageTraceId) : [], hits, rule });
    const verdict = actual === m.expect ? 'pass' : actual === 'pending' || actual === 'missing' ? 'wait' : 'fail';
    const ruleEvents = row ? eventsFor(row.MessageTraceId).filter(e => /transport rule|\bETR\b|TRA=/i.test(`${e.Event} ${e.Detail}`)).map(e => [e.Event, e.Detail].filter(Boolean).join(': ')).join('; ') : '';
    return { id: m.id, expect: m.expect, actual, verdict, why: m.why, recipient: row?.RecipientAddress || '', status: row?.Status || '', received: row?.Received || '', inReport: row ? hitFor(hits, row, rule) : false, ruleEvents };
  });
  const count = v => rows.filter(r => r.verdict === v).length;
  return { runId, rows, pass: count('pass'), fail: count('fail'), wait: count('wait') };
}

export const OUTCOMES = {
  match: { label: 'Rule matched', trace: 'a Transport rule event naming the rule in the trace details, or a row in the Exchange Transport Rule report' },
  nomatch: { label: 'Rule did not match', trace: 'delivered with no event for this rule' },
};

export function runIds(trace) {
  return [...new Set(trace.map(r => parseSubject(r.Subject)?.runId).filter(Boolean))].sort().reverse();
}

// Demo rule and run, so the page can be tried without a tenant.
export const DEMO_RULE = {
  Name: 'Tag external project mail', Guid: '00000000-0000-0000-0000-0000000000a1', State: 'Enabled', Mode: 'Audit', Priority: 0,
  SubjectOrBodyContainsWords: ['Project Falcon'], SentToScope: 'NotInOrganization',
  Description: 'If the message:\n\tIs sent to \'NotInOrganization\'\n\tand Includes these words in the message subject or body: \'Project Falcon\'\nTake the following actions:\n\tPrepend the subject of the message with \'[EXTERNAL PROJECT]\'',
};
export function demoRun(runId = '2611301200', rule = DEMO_RULE) {
  const { messages } = buildPack(rule, { from: 'megan.bowen@contoso.com', externalTo: 'alex@fabrikam.com', internalTo: 'adele.vance@contoso.com' });
  const trace = messages.map((m, i) => ({
    Received: `2026-11-30T12:0${i}:00Z`, SenderAddress: 'megan.bowen@contoso.com', RecipientAddress: recipientOf(m, { externalTo: 'alex@fabrikam.com', internalTo: 'adele.vance@contoso.com' }),
    Subject: subjectOf(m, runId), Status: 'Delivered', MessageId: `<demo${i}@contoso.com>`, MessageTraceId: `00000000-0000-0000-0000-00000000000${i}`,
  }));
  const details = trace.map((r, i) => ({ MessageTraceId: r.MessageTraceId, events: i === 0 ? [{ Event: 'Transport rule', Detail: `Transport rule: '${rule.Name}', ID: ({${rule.Guid}}), message matched (Mode: Audit).` }, { Event: 'Deliver' }] : [{ Event: 'Deliver' }] }));
  const hits = [{ Date: trace[0].Received, TransportRule: rule.Name, Subject: trace[0].Subject, SenderAddress: trace[0].SenderAddress, RecipientAddress: trace[0].RecipientAddress, MessageTraceId: trace[0].MessageTraceId, Direction: 'Outbound' }];
  return { trace, details, hits, messages };
}

// The read-only commands the Score step runs, shown on the page.
export function ruleTestCommands({ sender = '', rule = '', days = 2 } = {}) {
  const q = v => String(v).replace(/'/g, "''");
  return [
    `Get-MessageTraceV2 -SenderAddress '${q(sender)}' -Subject '[${TAG}' -SubjectFilterType StartsWith -StartDate (Get-Date).AddDays(-${days}) -EndDate (Get-Date)`,
    'Get-MessageTraceDetailV2 -MessageTraceId <id> -RecipientAddress <recipient>   # first 20 messages',
    rule ? `Get-MailDetailTransportRuleReport -TransportRule '${q(rule)}' -EventType TransportRuleHits -StartDate (Get-Date).AddDays(-${days}) -EndDate (Get-Date)` : '',
  ].filter(Boolean);
}

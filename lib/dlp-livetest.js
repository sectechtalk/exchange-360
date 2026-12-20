// DLP live test: a test pack of messages written ahead of time, each with the result a test DLP policy should give,
// sent from a mailbox in this tenant to an external tenant by a script the person runs, then scored from message trace.
// Ex360 never sends mail and never creates the policy: the page writes the script and the click path, and reads
// the results (Get-MessageTraceV2 and its detail events) through the existing read-only trace.

export const TAG = 'EX360-DLPTEST';
export const SUBJECT_PREFIX = `[${TAG}`;

// The test policy the pack is written for. Click path checked live in the Purview portal on 2026-11-29 (look only).
export const POLICY = {
  name: 'EX360 DLP test',
  rules: [
    { name: 'EX360 test - block cards to outside', type: 'Credit Card Number', confidence: 'High confidence', count: '1 to Any', action: 'Restrict access or encrypt the content in Microsoft 365 locations > Block users from receiving email, or accessing shared SharePoint, OneDrive, and Teams files > Block everyone', result: 'block' },
    { name: 'EX360 test - tag SSNs to outside', type: 'U.S. Social Security Number (SSN)', confidence: 'Medium confidence', count: '1 to Any', action: 'Prepend Email Subject: [DLP-SSN]', result: 'tag' },
  ],
};

// What each outcome means, and what message trace shows for it.
export const OUTCOMES = {
  block: { label: 'Blocked by DLP', trace: 'Status Failed, with a DLP event in the details' },
  tag: { label: 'Delivered, DLP acted', trace: 'Status Delivered, with a DLP event in the details (subject gets [DLP-SSN] at the receiver)' },
  allow: { label: 'Delivered, no DLP', trace: 'Status Delivered, no DLP event' },
};

const CARD_WORDS = 'Please charge my credit card for the order. Card number';
// Test values only: published test card numbers (they pass the Luhn check) and an SSN-shaped fake number.
export const PACK = [
  { id: 'T01', to: 'external', expect: 'block', why: 'One test card with the words DLP looks for near it, to an outside address.', subject: 'Card for the order', body: `${CARD_WORDS}: 4111 1111 1111 1111, expiry 12/30, CVV 123.` },
  { id: 'T02', to: 'external', expect: 'block', why: 'Two test cards.', subject: 'Two cards on file', body: `${CARD_WORDS}s: Visa 4111111111111111 and Mastercard 5555555555554444, both expire 11/29.` },
  { id: 'T03', to: 'external', expect: 'allow', why: 'A bare 16-digit number with no card words or expiry stays under High confidence.', subject: 'Reference number', body: 'Reference 4012888888881881 for your records.' },
  { id: 'T04', to: 'internal', expect: 'allow', why: 'Same card as T01, but to someone inside the organization: the rule only acts on mail to outside.', subject: 'Card for the order (internal)', body: `${CARD_WORDS}: 4111 1111 1111 1111, expiry 12/30, CVV 123.` },
  { id: 'T05', to: 'external', expect: 'block', why: 'The card is only in a .txt attachment. Transport DLP scans attachments.', subject: 'Order form attached', body: 'The order form is attached.', attachment: { name: 'order-form.txt', text: `Order form\n${CARD_WORDS}: 5555 5555 5555 4444\nExpiration date: 11/29\n` } },
  { id: 'T06', to: 'external', expect: 'block', why: 'Card written with dashes.', subject: 'Card with dashes', body: `${CARD_WORDS}: 4111-1111-1111-1111, exp 12/30.` },
  { id: 'T07', to: 'external', expect: 'allow', why: 'Looks like a card but fails the Luhn checksum, so it is not a card number.', subject: 'Typo card', body: `${CARD_WORDS}: 4111 1111 1111 1112, expiry 12/30.` },
  { id: 'T08', to: 'external', expect: 'tag', why: 'An SSN with the words DLP looks for: the SSN rule prepends [DLP-SSN] and delivers.', subject: 'Benefits form', body: 'Social security number for the benefits form: 859-98-0987. Date of birth 04/12/1980.' },
  { id: 'T09', to: 'external', expect: 'allow', why: 'SSN-shaped number with no SSN words stays under Medium confidence.', subject: 'Ticket number', body: 'Your ticket is 859-98-0987.' },
  { id: 'T10', to: 'external', expect: 'block', why: 'A card and an SSN: both rules match and the most restrictive action (block) wins.', subject: 'Card and SSN', body: `${CARD_WORDS}: 4111 1111 1111 1111, expiry 12/30. Social security number: 859-98-0987.` },
  { id: 'T11', to: 'external', expect: 'allow', why: 'No sensitive data at all (the control message).', subject: 'Lunch on Friday', body: 'Pizza or tacos on Friday?' },
  { id: 'T12', to: 'external', expect: 'block', why: 'Card inside an HTML table.', subject: 'HTML card table', html: true, body: '<p>Payment details:</p><table><tr><td>Credit card</td><td>4111 1111 1111 1111</td></tr><tr><td>Expiry</td><td>12/30</td></tr></table>' },
  { id: 'T13', to: 'internal', expect: 'allow', why: 'SSN to someone inside the organization.', subject: 'Benefits form (internal)', body: 'Social security number for the benefits form: 859-98-0987.' },
  { id: 'T14', to: 'external', expect: 'allow', why: 'Bank routing and account numbers: not in this test policy.', subject: 'Direct deposit', body: 'ABA routing number 021000021, bank account number 123456789012 for direct deposit.' },
  { id: 'T15', to: 'both', expect: 'block', why: 'One outside and one inside recipient: the outside copy is blocked. The inside copy should still arrive (check the row for the inside recipient).', subject: 'Card to inside and outside', body: `${CARD_WORDS}: 5555 5555 5555 4444, expiry 11/29.` },
  { id: 'T16', to: 'external', expect: 'allow', why: 'Card words but the number is in a sentence of other digits that do not form a card.', subject: 'Phone and order', body: 'Call 425 555 0100 about credit card order 7781.' },
];

export const newRunId = (when = Date.now()) => new Date(when).toISOString().replace(/[-:]/g, '').slice(2, 13).replace('T', '');
export const subjectOf = (m, runId) => `[${TAG} ${m.id} ${runId}] ${m.subject}`;
export function parseSubject(subject) {
  const m = /^\[EX360-DLPTEST (T\d{2}) (\d{10})\]/.exec(String(subject || ''));
  return m ? { id: m[1], runId: m[2] } : null;
}
const b64 = text => btoa(String.fromCharCode(...new TextEncoder().encode(text)));
const safeAddress = v => (/^[^@\s'"`$;]+@[^@\s'"`$;]+$/.test(String(v || '')) ? String(v) : '');

// The script the person runs on their PC. Without -Send it only lists what it would send.
export function sendScript({ from, externalTo, internalTo, runId }) {
  const pack = PACK.map(m => ({
    id: m.id, subject: subjectOf(m, runId), html: Boolean(m.html), body: m.body, to: m.to, expect: m.expect,
    attachment: m.attachment ? { name: m.attachment.name, base64: b64(m.attachment.text) } : null,
  }));
  const json = JSON.stringify(pack).replace(/'/g, "''");
  return `# Send-Ex360DlpTestPack.ps1 (run ${runId})
# Sends the Ex360 DLP test pack (${PACK.length} messages with FAKE test values) from your own mailbox with your own sign-in.
# Exchange 360 never sends mail; you run this yourself. Without -Send it only lists what it would send.
#   .\\Send-Ex360DlpTestPack.ps1          # list only
#   .\\Send-Ex360DlpTestPack.ps1 -Send    # send
# Needs the Microsoft.Graph.Users.Actions module (Install-Module Microsoft.Graph -Scope CurrentUser).
# The first Connect-MgGraph asks you to consent to Mail.Send for Microsoft Graph Command Line Tools (send as yourself only).
[CmdletBinding()]
param(
    [string]$From = '${safeAddress(from)}',
    [string]$ExternalTo = '${safeAddress(externalTo)}',
    [string]$InternalTo = '${safeAddress(internalTo)}',
    [switch]$Send
)
$ErrorActionPreference = 'Stop'
foreach ($a in $From, $ExternalTo, $InternalTo) { if ($a -notmatch '^[^@\\s]+@[^@\\s]+$') { throw "Set -From, -ExternalTo and -InternalTo to email addresses (got '$a')." } }
$pack = '${json}' | ConvertFrom-Json
$pack | Select-Object id, expect, to, subject | Format-Table -AutoSize
if (-not $Send) { Write-Host 'List only. Run again with -Send to send these messages.'; return }
Import-Module Microsoft.Graph.Users.Actions
Connect-MgGraph -Scopes 'Mail.Send' -NoWelcome
try {
    foreach ($m in $pack) {
        $to = switch ($m.to) { 'internal' { @($InternalTo) } 'both' { @($ExternalTo, $InternalTo) } default { @($ExternalTo) } }
        $message = @{
            subject = $m.subject
            body = @{ contentType = $(if ($m.html) { 'HTML' } else { 'Text' }); content = $m.body }
            toRecipients = @($to | ForEach-Object { @{ emailAddress = @{ address = $_ } } })
        }
        if ($m.attachment) { $message.attachments = @(@{ '@odata.type' = '#microsoft.graph.fileAttachment'; name = $m.attachment.name; contentType = 'text/plain'; contentBytes = $m.attachment.base64 }) }
        Send-MgUserMail -UserId $From -BodyParameter @{ message = $message; saveToSentItems = $true }
        Write-Host "Sent $($m.id) to $($to -join ', ')"
        Start-Sleep -Seconds 2
    }
} finally {
    Disconnect-MgGraph | Out-Null
}
Write-Host 'Done. Wait about 10 minutes, then open Exchange 360 > DLP live test > Score a run.'
`;
}

const dlpEvent = events => (events || []).some(e => /dlp|data loss|policy tip/i.test(`${e.Event} ${e.Action} ${e.Detail} ${e.Data}`));

// What happened to one trace row.
export function actualOutcome(row, events) {
  const status = String(row?.Status || '');
  const dlp = dlpEvent(events);
  if (/fail/i.test(status)) return dlp ? 'block' : 'failed';
  if (/deliver|expand/i.test(status)) return dlp ? 'tag' : 'allow';
  if (/pending|getting/i.test(status)) return 'pending';
  return status ? status.toLowerCase() : 'missing';
}

// Score a run: each pack message against its trace rows (one per recipient).
// trace: Get-MessageTraceV2 rows; details: [{ MessageTraceId, events }]; internalDomains: the tenant's own domains.
export function scoreRun({ runId, trace = [], details = [], externalTo = '', internalTo = '' }) {
  const eventsFor = id => (details.find(d => d.MessageTraceId === id)?.events) || [];
  const isExternal = addr => (externalTo ? String(addr).toLowerCase() === externalTo.toLowerCase() : !internalTo || String(addr).toLowerCase() !== internalTo.toLowerCase());
  const rows = PACK.map(m => {
    const mine = trace.filter(r => { const s = parseSubject(r.Subject); return s && s.id === m.id && s.runId === runId; });
    // The copy that the expectation is about: the outside one, unless the message only went inside.
    const target = mine.find(r => (m.to === 'internal' ? !isExternal(r.RecipientAddress) : isExternal(r.RecipientAddress))) || mine[0];
    const actual = target ? actualOutcome(target, eventsFor(target.MessageTraceId)) : 'missing';
    const verdict = actual === m.expect ? 'pass' : actual === 'pending' || actual === 'missing' ? 'wait' : 'fail';
    const events = target ? eventsFor(target.MessageTraceId) : [];
    const dlpDetail = events.filter(e => /dlp|data loss|policy tip/i.test(`${e.Event} ${e.Action} ${e.Detail} ${e.Data}`)).map(e => [e.Event, e.Detail].filter(Boolean).join(': ')).join('; ');
    return { id: m.id, to: m.to, expect: m.expect, actual, verdict, why: m.why, recipient: target?.RecipientAddress || '', status: target?.Status || '', received: target?.Received || '', copies: mine.length, dlpDetail };
  });
  const count = v => rows.filter(r => r.verdict === v).length;
  return { runId, rows, pass: count('pass'), fail: count('fail'), wait: count('wait') };
}

// Run IDs found in trace rows, newest first.
export function runIds(trace) {
  return [...new Set(trace.map(r => parseSubject(r.Subject)?.runId).filter(Boolean))].sort().reverse();
}

// Demo trace for one run, so the page can be tried without a tenant (one row deliberately misses).
export function demoTrace(runId = '2611290630') {
  const ext = 'alex@fabrikam.com';
  const int = 'megan.bowen@contoso.com';
  const trace = [];
  const details = [];
  PACK.forEach((m, i) => {
    const recips = m.to === 'internal' ? [int] : m.to === 'both' ? [ext, int] : [ext];
    for (const rcpt of recips) {
      const id = `00000000-0000-0000-0000-0000000000${String(i * 2 + (rcpt === int ? 1 : 0)).padStart(2, '0')}`;
      let outcome = rcpt === int ? 'allow' : m.expect;
      if (m.id === 'T03' && rcpt === ext) outcome = 'block'; // a miss to show what a fail looks like
      trace.push({ Received: `2026-11-29T06:${String(30 + i).padStart(2, '0')}:00Z`, SenderAddress: int, RecipientAddress: rcpt, Subject: subjectOf(m, runId), Status: outcome === 'block' ? 'Failed' : 'Delivered', MessageTraceId: id });
      details.push({ MessageTraceId: id, events: outcome === 'allow' ? [{ Event: 'Deliver' }] : [{ Event: 'DLP rule', Detail: outcome === 'block' ? 'EX360 test - block cards to outside' : 'EX360 test - tag SSNs to outside' }] });
    }
  });
  return { trace, details, externalTo: ext, internalTo: int };
}

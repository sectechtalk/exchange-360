// Connectors > Queued messages. Read-only.
//
// What Microsoft exposes (Microsoft Learn, checked 2026-11-29):
// - The Queued messages report (EAC > Reports > Mail flow) lists mail held more than one hour on connectors.
//   It has no PowerShell or Graph read, so Ex360 cannot pull that exact report.
// - Get-MessageTraceV2 -Status Pending returns messages that are still being delivered or retried
//   ("Delivery is underway or was deferred and is being retried"). ToIP is where the service tried to deliver.
// - Get-MessageTraceDetailV2 Defer events carry the remote server's answer, often as
//   Reason: [{LED=...};{MSG=...};{FQDN=...};{IP=...};{LRT=...}].
// - Trace keeps 90 days, one call covers at most 10 days. Exchange Online retries for 24 hours, then bounces.
//
// Which connector a pending message is going to is not in the trace summary. Ex360 reads it from the
// detail Data when Exchange wrote it there, and otherwise predicts it from the outbound connectors and the
// recipient's domain. A predicted value is always labelled Predicted.

export const QUEUE_RANGES = [
  { value: '1', hours: 1, label: 'Queued less than an hour' },
  { value: '4', hours: 4, label: 'Queued less than 4 hours' },
  { value: '8', hours: 8, label: 'Queued less than 8 hours' },
  { value: '72', hours: 72, label: 'Queued less than 3 days' },
  { value: 'all', hours: 90 * 24, label: 'All (90 days, the message trace limit)' },
];
export const QUEUE_DETAIL_LIMIT = 20;

export function normalizeQueueArgs(get) {
  const raw = String(get('range') || '1').trim().toLowerCase();
  const range = QUEUE_RANGES.find(r => r.value === raw) || QUEUE_RANGES[0];
  return { range: range.value, hours: range.hours };
}

// The same commands Ex360 runs, filled in, to paste into Exchange Online PowerShell and compare.
export function queueCommand(args = {}) {
  const hours = Number(args.hours) || 1;
  if (hours <= 240) return `Get-MessageTraceV2 -Status Pending -StartDate (Get-Date).AddHours(-${hours}) -EndDate (Get-Date) -ResultSize 1000`;
  const windows = Math.ceil(hours / 240);
  return `$end = Get-Date; foreach ($w in 0..${windows - 1}) { Get-MessageTraceV2 -Status Pending -StartDate $end.AddDays(-[math]::Min(10 * ($w + 1), ${hours / 24})) -EndDate $end.AddDays(-10 * $w) -ResultSize 1000 }`;
}
export function queueDetailCommand() {
  return 'Get-MessageTraceDetailV2 -MessageTraceId <MessageTraceId> -RecipientAddress <recipient> | Where-Object Event -eq Defer | Format-List Date,Event,Detail,Data';
}

// "Reason: [{LED=451 4.4.0 ...};{MSG=};{FQDN=mx.example.com};{IP=192.0.2.25};{LRT=11/28/2026 9:01:00 PM}]"
export function parseDeferDetail(detail) {
  const text = String(detail || '');
  const pick = key => {
    const m = text.match(new RegExp(`\\{${key}=([^}]*)\\}`, 'i'));
    return m ? m[1].trim() : '';
  };
  const led = pick('LED');
  const reply = led || text.replace(/^Reason:\s*/i, '').replace(/^\[|\]$/g, '').trim();
  const code = (reply.match(/\b([45]\d\d[ -][245]\.\d{1,3}\.\d{1,3})\b/) || [])[1] || (reply.match(/\b([45]\d\d)\b/) || [])[1] || '';
  return { reply, code, host: pick('FQDN'), ip: pick('IP'), lastRetry: pick('LRT'), message: pick('MSG') };
}

// The connector Exchange Online recorded on the event, if it did.
export function connectorFromData(data) {
  const m = String(data || '').match(/<MEP Name="(?:OutboundConnector(?:Name)?|ConnectorName|ConnectorId|Connector)" String="([^"]+)"/i);
  return m ? m[1].trim() : '';
}

export function summarizeDefers(events) {
  const list = (Array.isArray(events) ? events : []).filter(e => /^defer/i.test(String(e?.Event || '')));
  const defers = list.map(e => ({ date: String(e.Date || ''), ...parseDeferDetail(e.Detail), connector: connectorFromData(e.Data) }));
  const any = (Array.isArray(events) ? events : []).map(e => connectorFromData(e?.Data)).find(Boolean) || '';
  const last = defers[defers.length - 1] || null;
  return { defers, last, connector: defers.map(d => d.connector).find(Boolean) || any };
}

const domainOf = address => String(address || '').split('@').pop().trim().toLowerCase();
const list = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : String(v).split(/[,;]\s*/)).map(x => String(x).trim()).filter(Boolean);

function domainMatch(pattern, domain) {
  const pat = String(pattern).toLowerCase().replace(/^smtp:/, '').replace(/;\d+$/, '');
  if (pat === '*') return 1;
  if (pat.startsWith('*.')) return domain.endsWith(pat.slice(1)) || domain === pat.slice(2) ? pat.length : 0;
  return pat === domain ? pat.length + 1000 : 0;
}

// Predict which outbound connector, smart host or MX a recipient's mail goes to, from configuration only.
// Mail flow rules can still route a message through a rule-scoped connector; that is said, never guessed.
export function predictNextHop(recipient, outbound = [], accepted = []) {
  const domain = domainOf(recipient);
  const acc = (Array.isArray(accepted) ? accepted : []).find(a => String(a.DomainName || '').toLowerCase() === domain);
  const enabled = (Array.isArray(outbound) ? outbound : []).filter(c => c && c.Enabled !== false);
  const scoped = enabled.filter(c => c.IsTransportRuleScoped);
  const candidates = enabled.filter(c => !c.IsTransportRuleScoped).map(c => {
    const score = c.AllAcceptedDomains ? (acc ? 2000 : 0) : Math.max(0, ...list(c.RecipientDomains).map(p => domainMatch(p, domain)));
    return { c, score };
  }).filter(x => x.score > 0).sort((a, b) => b.score - a.score);
  const ruleNote = scoped.length ? `A mail flow rule can send it through ${scoped.map(c => c.Name).join(', ')} instead.` : '';
  const hit = candidates[0]?.c;
  if (hit) {
    const route = hit.UseMXRecord || !list(hit.SmartHosts).length ? `MX record of ${domain}` : `Smart host ${list(hit.SmartHosts).join(', ')}`;
    return { predicted: true, domain, connector: hit.Name, route, text: `Connector ${hit.Name}, then ${route}`, ruleNote };
  }
  if (acc && !/internalrelay/i.test(acc.DomainType || '')) return { predicted: true, domain, connector: '', route: 'A mailbox in this organization', text: `${domain} is an accepted domain here, so no outbound connector applies`, ruleNote };
  return { predicted: true, domain, connector: '', route: `MX record of ${domain}`, text: `No connector matches ${domain}, so the recipient's MX record`, ruleNote };
}

// One row per queued message with what trace says and what Ex360 predicts.
export function queueRows(trace = [], details = {}, outbound = [], accepted = []) {
  return (Array.isArray(trace) ? trace : []).filter(r => r && typeof r === 'object').map(r => {
    const read = details[r.MessageTraceId];
    const d = Array.isArray(read) ? summarizeDefers(read) : null;
    const predicted = predictNextHop(r.RecipientAddress, outbound, accepted);
    const actualConnector = d?.connector || '';
    return {
      ...r,
      detailRead: Array.isArray(read),
      defers: d?.defers || [],
      lastDefer: d?.last || null,
      connector: actualConnector || predicted.connector || '',
      connectorSource: actualConnector ? 'trace' : predicted.connector ? 'predicted' : 'none',
      predicted,
    };
  });
}

// Per-connector count, the way the Queued messages report groups mail. Mail that no connector matches is
// counted under the recipient's MX so every queued message is in exactly one row.
export function queueByConnector(rows = []) {
  const groups = new Map();
  for (const r of rows) {
    const key = r.connector || 'No connector (recipient MX)';
    const g = groups.get(key) || { connector: key, source: r.connectorSource, count: 0, oldest: '', lastError: '', domains: new Set() };
    g.count += 1;
    if (r.connectorSource === 'trace') g.source = 'trace';
    if (!g.oldest || Date.parse(r.Received) < Date.parse(g.oldest)) g.oldest = r.Received;
    if (r.lastDefer?.reply && !g.lastError) g.lastError = r.lastDefer.reply;
    if (r.predicted?.domain) g.domains.add(r.predicted.domain);
    groups.set(key, g);
  }
  return [...groups.values()].map(g => ({ ...g, domains: [...g.domains].sort() })).sort((a, b) => b.count - a.count || a.connector.localeCompare(b.connector));
}

// MX health for every accepted domain, from the DNS check Ex360 already runs for Domains.
export function mxHealth(domains = []) {
  return (Array.isArray(domains) ? domains : []).filter(d => d && d.name && !/onmicrosoft\.com$/i.test(d.name)).map(d => {
    const mx = d.dns?.mx;
    if (!mx) return { domain: d.name, status: d.dnsError ? 'Not checked' : 'Not checked', records: [], exo: false, problems: d.dnsError ? [String(d.dnsError)] : [] };
    const problems = mx.problems || [];
    const exo = mx.exo === true || (Array.isArray(mx.exo) && mx.exo.length > 0) || (mx.records || []).some(r => /\.mail\.protection\.outlook\.com$/i.test(String(r.exchange || '')));
    const status = !mx.records?.length ? 'No MX' : exo ? (problems.length ? 'Check' : 'Healthy') : 'Not Exchange Online';
    return { domain: d.name, status, records: mx.records || [], exo, problems };
  });
}

// Fictional Contoso rows, shaped like the cmdlet output, for demo mode only.
export function demoQueue(args = {}) {
  const now = Date.now();
  const at = minutes => new Date(now - minutes * 60000).toISOString().replace(/\.\d+Z$/, 'Z');
  const rows = [
    { Received: at(25), SenderAddress: 'megan.bowen@contoso.com', RecipientAddress: 'orders@fabrikam.example', Subject: 'PO 4471', Status: 'Pending', MessageId: '<q-1@contoso.com>', MessageTraceId: 'aaaaaaaa-0000-4000-8000-0000000000c1', FromIP: '', ToIP: '192.0.2.25', Size: 5120 },
    { Received: at(40), SenderAddress: 'adele.vance@contoso.com', RecipientAddress: 'ap@fabrikam.example', Subject: 'Invoice 88', Status: 'Pending', MessageId: '<q-2@contoso.com>', MessageTraceId: 'aaaaaaaa-0000-4000-8000-0000000000c2', FromIP: '', ToIP: '192.0.2.25', Size: 20480 },
    { Received: at(190), SenderAddress: 'alex.wilber@contoso.com', RecipientAddress: 'team@slow.example', Subject: 'Weekly notes', Status: 'Pending', MessageId: '<q-3@contoso.com>', MessageTraceId: 'aaaaaaaa-0000-4000-8000-0000000000c3', FromIP: '', ToIP: '198.51.100.9', Size: 9120 },
  ].filter(r => now - Date.parse(r.Received) <= (Number(args.hours) || 1) * 3600000);
  const detail = {
    'aaaaaaaa-0000-4000-8000-0000000000c1': [{ Date: at(20), Event: 'Defer', Detail: 'Reason: [{LED=451 4.4.0 Primary target IP address responded with: "421 4.4.2 Connection dropped due to SocketError."};{MSG=};{FQDN=smtp.fabrikam.example};{IP=192.0.2.25};{LRT=}]', Data: '' }],
    'aaaaaaaa-0000-4000-8000-0000000000c2': [{ Date: at(35), Event: 'Defer', Detail: 'Reason: [{LED=451 4.4.0 Primary target IP address responded with: "421 4.4.2 Connection dropped due to SocketError."};{MSG=};{FQDN=smtp.fabrikam.example};{IP=192.0.2.25};{LRT=}]', Data: '' }],
    'aaaaaaaa-0000-4000-8000-0000000000c3': [{ Date: at(180), Event: 'Defer', Detail: 'Reason: [{LED=450 4.7.1 Greylisted, try again later};{MSG=};{FQDN=mx.slow.example};{IP=198.51.100.9};{LRT=}]', Data: '' }],
  };
  return { ok: true, source: 'demo', mode: 'queue', commands: [{ ok: true, name: 'trace', value: rows }, { ok: true, name: 'details', value: rows.map(r => ({ MessageTraceId: r.MessageTraceId, ok: true, events: detail[r.MessageTraceId] || [] })) }] };
}

// Turn the server answer into { kind, rows, details } so a failed read never looks like "nothing queued".
export function queueOutcome(data) {
  if (!data || typeof data !== 'object') return { kind: 'error', message: 'Ex360 got no answer from its server.' };
  if (data.authorized === false || data.label === 'Not authorized') return { kind: 'denied', value: data };
  if (data.ok === false && !Array.isArray(data.commands)) return { kind: 'error', message: data.detail || data.message || 'Message trace did not answer.' };
  const trace = (data.commands || []).find(c => c && c.name === 'trace');
  if (!trace) return { kind: 'error', message: 'Exchange Online PowerShell finished without returning the message trace. Nothing was searched, so this is not an empty queue.' };
  if (trace.ok === false) {
    const error = String(trace.error || 'Get-MessageTraceV2 failed without a message.');
    return /not authorized|access denied|forbidden|does not have permission/i.test(error) ? { kind: 'denied', value: { label: 'Not authorized', authorized: false, message: error } } : { kind: 'error', message: error };
  }
  const rows = (Array.isArray(trace.value) ? trace.value : []).filter(r => r && typeof r === 'object');
  const details = {};
  const d = (data.commands || []).find(c => c && c.name === 'details');
  for (const item of (d?.ok && Array.isArray(d.value) ? d.value : [])) if (item?.MessageTraceId && item.ok !== false) details[item.MessageTraceId] = Array.isArray(item.events) ? item.events : [];
  return { kind: rows.length ? 'rows' : 'empty', rows, details };
}

// DLP backtest: draft one or two DLP rule settings and see which mail already in a mailbox would have matched.
// Pure helpers shared by the page, the server and the tests.
//
// Two engines:
//  - classify (default): Graph reads recent messages, Test-DataClassification (Security & Compliance PowerShell)
//    classifies each body with the same engine DLP uses. Creates nothing in the tenant.
//  - search (opt-in): a compliance search per rule with a SensitiveType KQL query. Creates tenant objects named
//    ex360-backtest-*, which Ex360 removes when the results are read.
// Microsoft Learn contradicts itself on SensitiveType for Exchange mailboxes (edisc-search-sites says it is not
// supported, edisc-search-mailboxes says it is), so the search engine is offered only next to the classify engine.

// Confidence levels as the Purview DLP rule editor shows them (Low / Medium / High).
export const CONFIDENCE = [
  { id: 'low', label: 'Low confidence', value: 65 },
  { id: 'medium', label: 'Medium confidence', value: 75 },
  { id: 'high', label: 'High confidence', value: 85 },
];
export const confidenceValue = id => (CONFIDENCE.find(c => c.id === id) || CONFIDENCE[1]).value;
export function confidenceId(value) {
  if (CONFIDENCE.some(c => c.id === value)) return value;
  const n = Number(value);
  if (!Number.isFinite(n)) return 'medium';
  if (n >= 85) return 'high';
  if (n >= 75) return 'medium';
  return 'low';
}

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const clean = v => String(v ?? '').replace(/[\u0000-\u001f"|\\]/g, ' ').replace(/\s+/g, ' ').trim();

// Built-in sensitive info types offered as checkboxes. Any other name (or a custom type's ID) can be typed in.
export const COMMON_TYPES = [
  'Credit Card Number',
  'U.S. Social Security Number (SSN)',
  'U.S. Bank Account Number',
  'ABA Routing Number',
  'U.S. Individual Taxpayer Identification Number (ITIN)',
  'International Banking Account Number (IBAN)',
  'U.S. / U.K. Passport Number',
  'U.S. Driver\'s License Number',
];

// Every sensitive info type in the tenant (Get-DlpSensitiveInformationType), sorted, built-in first by name.
export function shapeTypes(list) {
  return (Array.isArray(list) ? list : []).map(t => ({
    name: clean(t.Name ?? t.name).slice(0, 120),
    id: GUID_RE.test(String(t.Id ?? t.id ?? '')) ? String(t.Id ?? t.id).toLowerCase() : '',
    publisher: String(t.Publisher ?? t.publisher ?? ''),
    custom: String(t.Publisher ?? t.publisher ?? '') !== 'Microsoft Corporation',
  })).filter(t => t.name).sort((a, b) => a.name.localeCompare(b.name));
}
export const DEMO_TYPES = shapeTypes([...COMMON_TYPES, 'Azure Storage Account Key', 'EU Debit Card Number', 'U.K. National Insurance Number (NINO)', 'Australia Tax File Number', 'Canada Social Insurance Number', 'IP Address', 'All Full Names']
  .map(name => ({ Name: name, Publisher: 'Microsoft Corporation' }))
  .concat([{ Name: 'Contoso Employee ID', Publisher: 'Contoso' }]));

export const BACKTEST_PREFIX = 'ex360-backtest-';
export const MAX_MESSAGES = 200;
export const DEFAULT_MESSAGES = 50;
// Up to six draft rules, lettered A-F. Compliance searches carry the rule's letter.
export const MAX_RULES = 6;
export const LETTERS = 'abcdef';
export const ruleLetter = i => LETTERS[i] || 'a';
export const isBacktestName = name => /^ex360-backtest-\d{8}-\d{6}-[a-f]$/.test(String(name || ''));
export function backtestName(when, which) {
  const d = new Date(when);
  const pad = n => String(n).padStart(2, '0');
  const stamp = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
  return `${BACKTEST_PREFIX}${stamp}-${LETTERS.includes(which) && which.length === 1 ? which : 'a'}`;
}

const isDay = v => /^\d{4}-\d\d-\d\d$/.test(String(v || ''));

// A rule as the page edits it, made safe: names without quotes or pipes, counts 1-500, a known confidence.
export function normalizeRule(rule = {}) {
  const types = (Array.isArray(rule.types) ? rule.types : [])
    .map(t => (typeof t === 'string' ? { name: t } : t || {}))
    .map(t => ({ name: clean(t.name).slice(0, 120), id: GUID_RE.test(String(t.id || '')) ? String(t.id).toLowerCase() : '', custom: t.custom === true, min: Math.min(500, Math.max(1, Math.round(Number(t.min) || 1))), confidence: confidenceId(t.confidence ?? t.level) }))
    .filter(t => t.name);
  const seen = new Set();
  const unique = types.filter(t => !seen.has(t.name.toLowerCase()) && seen.add(t.name.toLowerCase())).slice(0, 10);
  const keywords = (Array.isArray(rule.keywords) ? rule.keywords : String(rule.keywords || '').split(','))
    .map(k => clean(k).slice(0, 60)).filter(Boolean).slice(0, 10);
  return { name: clean(rule.name).slice(0, 60) || 'Rule', types: unique, keywords, match: rule.match === 'all' ? 'all' : 'any' };
}

export function normalizeRange(range = {}) {
  return { start: isDay(range.start) ? range.start : '', end: isDay(range.end) ? range.end : '' };
}

// KQL for a compliance search, in the SensitiveType:"name|count range|confidence range" form.
export function kqlFor(ruleIn, rangeIn = {}) {
  const rule = normalizeRule(ruleIn);
  const range = normalizeRange(rangeIn);
  if (!rule.types.length) return '';
  // A custom type is searched by its ID: its name returns nothing in a compliance search (Learn, edisc-search-sites).
  const parts = rule.types.map(t => `SensitiveType:"${t.custom && t.id ? t.id : t.name}|${t.min}..|${confidenceValue(t.confidence)}..100"`);
  const types = parts.length > 1 ? `(${parts.join(rule.match === 'all' ? ' AND ' : ' OR ')})` : parts[0];
  const clauses = [types];
  if (rule.keywords.length) clauses.push(`(${rule.keywords.map(k => `"${k}"`).join(' OR ')})`);
  if (range.start) clauses.push(`received>=${range.start}`);
  if (range.end) clauses.push(`received<=${range.end}`);
  return clauses.join(' AND ');
}

// Test-DataClassification output differs a little by module version; read the fields defensively.
export function readClassification(list) {
  return (Array.isArray(list) ? list : list ? [list] : []).map(r => ({
    name: String(r.ClassificationName ?? r.Name ?? r.name ?? ''),
    id: String(r.ClassificationId ?? r.Id ?? r.id ?? ''),
    count: Number(r.Count ?? r.count ?? 0) || 0,
    confidence: Number(r.ConfidenceLevel ?? r.Confidence ?? r.confidence ?? 0) || 0,
  })).filter(r => r.name || r.id);
}

const sameType = (found, name) => found.name.toLowerCase() === name.toLowerCase() || (found.id && found.id.toLowerCase() === name.toLowerCase());

// Whether one classified message matches a rule. found: readClassification() rows; text: subject + body for keywords.
export function evaluate(ruleIn, found, text = '') {
  const rule = normalizeRule(ruleIn);
  if (!rule.types.length) return { matched: false, hits: [] };
  const hits = rule.types.map(t => {
    const f = found.find(x => sameType(x, t.name));
    const ok = Boolean(f) && f.count >= t.min && f.confidence >= confidenceValue(t.confidence);
    return { type: t.name, ok, count: f ? f.count : 0, confidence: f ? f.confidence : 0 };
  });
  const typesOk = rule.match === 'all' ? hits.every(h => h.ok) : hits.some(h => h.ok);
  const lower = String(text || '').toLowerCase();
  const keywordsOk = !rule.keywords.length || rule.keywords.some(k => lower.includes(k.toLowerCase()));
  return { matched: typesOk && keywordsOk, hits, keywordsOk };
}

// Side by side: for each rule, how many messages it matched and how many only it matched.
// rows[].matched is one true/false per rule, in rule order.
export function compare(rows, ruleCount = Math.max(0, ...rows.map(r => (r.matched || []).length))) {
  const perRule = Array.from({ length: ruleCount }, () => ({ matched: 0, only: 0 }));
  const out = { perRule, any: 0, all: 0, none: 0 };
  for (const r of rows) {
    const m = r.matched || [];
    const hits = m.filter(Boolean).length;
    m.forEach((on, i) => { if (on && perRule[i]) { perRule[i].matched += 1; if (hits === 1) perRule[i].only += 1; } });
    if (hits) out.any += 1; else out.none += 1;
    if (ruleCount && hits === ruleCount) out.all += 1;
  }
  return out;
}
export function matchedBy(r, names = []) {
  const on = (r.matched || []).map((v, i) => (v ? names[i] || `Rule ${ruleLetter(i).toUpperCase()}` : null)).filter(Boolean);
  if (!on.length) return 'None';
  if (on.length === (r.matched || []).length && on.length > 1) return `All (${on.join(', ')})`;
  return on.join(', ');
}

// Every type name either rule needs, so Test-DataClassification can be limited to them.
export function typeNames(rules) {
  const names = new Set();
  for (const r of rules) for (const t of normalizeRule(r).types) names.add(t.name);
  return [...names];
}

// Engine 1 result: one row per message with every rule's verdict.
export function classifyRows(messages, results, rules) {
  return messages.map(m => {
    const found = readClassification(results[m.id]);
    const text = `${m.subject || ''}\n${m.text || ''}`;
    return { id: m.id, received: m.received || '', from: m.from || '', subject: m.subject || '', matched: rules.map(r => evaluate(r, found, text).matched), found };
  });
}

// Engine 2 result: New-ComplianceSearchAction -Preview puts the items in one Results string,
// "{Location: x; Sender: y; Subject: z; Type: Email; Size: n; Received Time: t; Data Link: d,Location: ...}".
export function parsePreview(results) {
  const text = String(results || '').replace(/^\s*\{|\}\s*$/g, '');
  if (!text.trim()) return [];
  return text.split(/,(?=\s*Location:)/).map(item => {
    const fields = {};
    for (const part of item.split(/;\s*(?=[A-Z][A-Za-z ]+:)/)) {
      const i = part.indexOf(':');
      if (i > 0) fields[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
    }
    return { location: fields.location || '', from: fields.sender || '', subject: fields.subject || '', received: fields['received time'] || '', link: fields['data link'] || '' };
  }).filter(r => r.subject || r.from || r.received);
}

// Joins every search's preview into one list of rows (same message = same received time, sender and subject).
export function searchRows(previews) {
  const rows = new Map();
  const keyOf = r => `${r.received}|${r.from}|${r.subject}`;
  previews.forEach((list, i) => {
    for (const item of list || []) {
      const k = keyOf(item);
      const row = rows.get(k) || { id: k, received: item.received, from: item.from, subject: item.subject, matched: previews.map(() => false), found: [] };
      row.matched[i] = true;
      rows.set(k, row);
    }
  });
  return [...rows.values()];
}

const psQuote = v => `'${String(v ?? '').replace(/'/g, "''")}'`;

// The PowerShell each engine runs, for Copy PowerShell. Same commands the server runs.
export function classifyPowerShell(rules, mailbox, top = DEFAULT_MESSAGES) {
  const names = typeNames(rules);
  return [
    '# Engine 1: classify recent mail. Reads only; creates nothing in the tenant.',
    '# Microsoft Graph (Mail.Read / Mail.Read.Shared) reads the messages:',
    `GET https://graph.microsoft.com/v1.0/users/${mailbox || '<mailbox>'}/messages?$top=${top}&$select=id,subject,from,receivedDateTime,body`,
    '# Security & Compliance PowerShell classifies each body:',
    'Connect-IPPSSession',
    `$names = @(${names.map(psQuote).join(', ')})`,
    '$r = Test-DataClassification -TextToClassify $messageBody -ClassificationNames $names',
    '$r.ClassificationResults',
  ].join('\n');
}

export function searchPowerShell(rules, mailbox, range, when = Date.now()) {
  const lines = ['# Engine 2: compliance search. Creates a search per rule, reads a preview, then removes it.', 'Connect-IPPSSession'];
  rules.forEach((rule, i) => {
    const which = ruleLetter(i);
    const name = backtestName(when, which);
    const kql = kqlFor(rule, range);
    if (!kql) return;
    lines.push(
      `# Rule ${which.toUpperCase()}`,
      `New-ComplianceSearch -Name ${psQuote(name)} -ExchangeLocation ${psQuote(mailbox || '<mailbox>')} -ContentMatchQuery ${psQuote(kql)}`,
      `Start-ComplianceSearch -Identity ${psQuote(name)}`,
      `Get-ComplianceSearch -Identity ${psQuote(name)} | Format-List Status, Items, Size`,
      `New-ComplianceSearchAction -SearchName ${psQuote(name)} -Preview`,
      `(Get-ComplianceSearchAction -Identity ${psQuote(`${name}_Preview`)}).Results`,
      `Remove-ComplianceSearchAction -Identity ${psQuote(`${name}_Preview`)} -Confirm:$false`,
      `Remove-ComplianceSearch -Identity ${psQuote(name)} -Confirm:$false`,
    );
  });
  return lines.join('\n');
}

// Draft rules from an existing DLP rule (ex360 reads SensitiveTypeDetails from Get-DlpComplianceRule).
export function ruleFromDlpRule(dlpRule) {
  if (!dlpRule) return null;
  const details = Array.isArray(dlpRule.sensitiveTypeDetails) ? dlpRule.sensitiveTypeDetails : [];
  const names = Array.isArray(dlpRule.sensitiveTypes) ? dlpRule.sensitiveTypes : [];
  const types = details.length
    ? details.map(d => {
      const level = String(d.confidenceLevel || '').toLowerCase();
      return { name: d.name, min: d.minCount, confidence: CONFIDENCE.some(c => c.id === level) ? confidenceValue(level) : (d.minConfidence || 75) };
    })
    : names.map(name => ({ name, min: 1, confidence: 75 }));
  return normalizeRule({ name: dlpRule.name, types });
}

// Seed test data: test card numbers that pass the Luhn check, with the words DLP looks for near them.
// The person sends this to themselves. Ex360 never sends mail.
export const SEED_SUBJECT = 'Ex360 DLP backtest seed (fake test data)';
export const SEED_TEXT = [
  'This message holds FAKE test values for an Ex360 DLP backtest. None of them is a real account.',
  '',
  'Credit card (Visa test number): 4111 1111 1111 1111, expiry 12/30, CVV 123',
  'Credit card (Mastercard test number): 5555 5555 5555 4444, expiration 11/29',
  'Card number for the hotel booking: 4012888888881881',
  '',
  'Send this to your own mailbox, wait about 15 minutes for it to be indexed, then run the backtest.',
].join('\n');

// An .eml the person opens in Outlook (X-Unsent: 1 opens it as a draft to send), never sent by Ex360.
export function seedEml(to = '') {
  return [
    `To: ${String(to).replace(/[\r\n]/g, '')}`,
    `Subject: ${SEED_SUBJECT}`,
    'X-Unsent: 1',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    SEED_TEXT,
    '',
  ].join('\r\n');
}

export const LIMITS = [
  'Content conditions only: sensitive info types, how many, how sure, and keywords. Sender, recipient, "shared outside my organization" and other conditions are not tested.',
  'No trainable classifiers and no exact data match (EDM) types.',
  'Classify recent mail reads the message body (not attachments) of up to 200 messages in your own mailbox or one shared with you.',
  'Compliance search needs the eDiscovery Manager role, creates a search named ex360-backtest-… in your tenant and removes it once the preview is read. It only finds mail indexed after a sensitive info type was published.',
  'Results are close to what transport DLP would do, not identical: transport DLP also scans attachments and headers, and acts on mail in transit.',
];

// Demo (fictional Contoso) messages with classification results, so the page works without a tenant.
export const DEMO_MESSAGES = [
  { id: 'd1', received: '2026-11-20T15:02:00Z', from: 'megan.bowen@contoso.com', subject: 'Card for the conference booking', text: 'Use my credit card 4111 1111 1111 1111, expiry 12/30.' },
  { id: 'd2', received: '2026-11-21T09:40:00Z', from: 'alex.wilber@contoso.com', subject: 'Payroll change', text: 'New routing number and bank account for direct deposit.' },
  { id: 'd3', received: '2026-11-22T11:15:00Z', from: 'adele.vance@contoso.com', subject: 'Two cards on file', text: 'Visa 4111111111111111 and Mastercard 5555555555554444.' },
  { id: 'd4', received: '2026-11-24T17:30:00Z', from: 'diego.siciliani@contoso.com', subject: 'Lunch on Friday', text: 'Pizza or tacos?' },
  { id: 'd5', received: '2026-11-25T08:05:00Z', from: 'lynne.robbins@contoso.com', subject: 'SSN for the benefits form', text: 'Social security number 859-98-0987 for the benefits enrolment.' },
];
export const DEMO_RESULTS = {
  d1: [{ ClassificationName: 'Credit Card Number', Count: 1, ConfidenceLevel: 85 }],
  d2: [{ ClassificationName: 'ABA Routing Number', Count: 1, ConfidenceLevel: 75 }, { ClassificationName: 'U.S. Bank Account Number', Count: 1, ConfidenceLevel: 65 }],
  d3: [{ ClassificationName: 'Credit Card Number', Count: 2, ConfidenceLevel: 85 }],
  d4: [],
  d5: [{ ClassificationName: 'U.S. Social Security Number (SSN)', Count: 1, ConfidenceLevel: 85 }],
};

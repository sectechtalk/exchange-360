// Troubleshoot > DANE and MTA-STS. Owner ask, 2026-11-30: "Can you add a DANE and MTA-STS connection/dataflow diagram
// to ex360?" A step-by-step sequence diagram of one server-to-server SMTP delivery: the MX lookup, the DANE (TLSA with
// DNSSEC) lookup, the MTA-STS TXT lookup and HTTPS policy fetch, STARTTLS and the certificate check, deliver or queue,
// and the daily TLS-RPT report. Pure model, used by public/tls-flow-page.js and tests/tls-flow.test.mjs.
// The diagram can be set by hand (what if) or from a live DNS read of a domain (GET /api/sender-dns?to=<domain>).
// Read-only: DNS queries and one HTTPS read of the MTA-STS policy file. No mail is sent and no TLS handshake is made.
import { mxMatchesPattern } from './sender-dns.js';

// The five places a delivery touches, left to right in the diagram.
export const ACTORS = [
  { id: 'sender', title: 'Sending server', sub: { out: 'Exchange Online', in: 'Their mail server' } },
  { id: 'dns', title: 'DNS', sub: { out: 'Resolver, checks DNSSEC', in: 'Resolver, checks DNSSEC' } },
  { id: 'web', title: 'Policy web server', sub: { out: 'https://mta-sts.<domain>', in: 'https://mta-sts.<domain>' } },
  { id: 'mx', title: 'Receiving MX', sub: { out: 'Their MX host', in: 'Our MX (Exchange Online)' } },
  { id: 'rpt', title: 'TLS-RPT mailbox', sub: { out: 'Their rua= address', in: 'Our rua= address' } },
];

export const DIRECTIONS = { out: 'Outgoing: Exchange Online sends to another domain', in: 'Incoming: another server sends to our domain' };
export const DANE_STATES = { none: 'No TLSA record', secure: 'TLSA record, DNSSEC-validated', insecure: 'TLSA record, DNSSEC not validated' };
export const STS_STATES = { none: 'No MTA-STS', testing: 'MTA-STS mode testing', enforce: 'MTA-STS mode enforce', off: 'MTA-STS mode none', broken: 'MTA-STS TXT, policy file cannot be read' };
export const TLS_STATES = { good: 'Receiving MX offers STARTTLS with a good certificate', badcert: 'Certificate does not match (wrong name, expired, self-signed or not the TLSA key)', nostarttls: 'No STARTTLS (not offered, or stripped by something in the path)' };

export const DEFAULT_SCENARIO = { direction: 'out', domain: '', dane: 'none', sts: 'testing', mxInPolicy: true, tls: 'good', tlsRpt: true };

// Presets for the buttons over the diagram.
export const PRESETS = [
  { id: 'sts-testing', title: 'MTA-STS testing (where most domains start)', set: { dane: 'none', sts: 'testing', mxInPolicy: true, tls: 'good', tlsRpt: true } },
  { id: 'sts-enforce-fail', title: 'MTA-STS enforce, bad certificate', set: { dane: 'none', sts: 'enforce', mxInPolicy: true, tls: 'badcert', tlsRpt: true } },
  { id: 'dane-good', title: 'DANE with DNSSEC', set: { dane: 'secure', sts: 'enforce', mxInPolicy: true, tls: 'good', tlsRpt: true } },
  { id: 'dane-fail', title: 'DANE, certificate not the TLSA key', set: { dane: 'secure', sts: 'none', mxInPolicy: true, tls: 'badcert', tlsRpt: true } },
  { id: 'neither', title: 'Neither (opportunistic TLS)', set: { dane: 'none', sts: 'none', mxInPolicy: true, tls: 'nostarttls', tlsRpt: false } },
];

// Exchange Online non-delivery codes for TLS failures, from Microsoft's SMTP DANE article. Not seen live in this tenant.
export const NDR_CODES = [
  ['4.4.317 / 5.4.317', 'Exchange Online could not connect over TLS to the receiving MX (cannot-connect-tls), shown while it retries and then in the NDR.'],
  ['5.7.321', 'starttls-not-supported: the receiving MX did not offer STARTTLS while DANE or MTA-STS enforce requires it.'],
  ['5.7.322', 'certificate-expired: the receiving MX presented an expired certificate.'],
  ['5.7.323', 'tlsa-invalid: the certificate does not match any TLSA record (DANE validation failed).'],
  ['5.7.324', 'dnssec-invalid: the DNS answers for the MX or TLSA records failed DNSSEC validation.'],
  ['5.7.325', 'certificate-host-mismatch: the certificate name does not match the MX host name.'],
];

// Every DNS name and file the diagram mentions, for the Records involved pane.
export function recordsFor(domain = 'contoso.com', mxHost = '') {
  const d = domain || 'contoso.com';
  const mx = mxHost || `mail.${d}`;
  return [
    ['MX', d, `10 ${mx}`, 'Where to deliver. With DNSSEC the answer carries the AD (authenticated data) flag, which DANE needs.'],
    ['TLSA (DANE)', `_25._tcp.${mx}`, '3 1 1 <SHA-256 of the MX certificate public key>', 'Pins the key the MX must present. Only trusted when the zone is DNSSEC-signed and the answer validates.'],
    ['TXT (MTA-STS)', `_mta-sts.${d}`, 'v=STSv1; id=20261120060000', 'Says a policy exists. A new id tells senders to fetch the policy again.'],
    ['Policy file (MTA-STS)', `https://mta-sts.${d}/.well-known/mta-sts.txt`, `version: STSv1\nmode: testing\nmx: ${mx}\nmax_age: 604800`, 'Mode, the MX names allowed, and how long senders cache it. Served over HTTPS with a publicly trusted certificate.'],
    ['TXT (TLS-RPT)', `_smtp._tls.${d}`, `v=TLSRPTv1; rua=mailto:tlsrpt@${d}`, 'Where senders mail a daily JSON report of TLS successes and failures to this domain.'],
  ];
}

const isTls = s => s.tls === 'good';

// Which policy decides this delivery. RFC 8461 section 2: a sender that supports both uses DANE when it validates.
export function policyUsed(s) {
  if (s.dane === 'secure') return 'DANE';
  if (s.sts === 'testing' || s.sts === 'enforce') return 'MTA-STS';
  return 'none';
}

// The outcome of one delivery attempt for a scenario.
export function outcome(s) {
  const used = policyUsed(s);
  const sender = s.direction === 'in' ? 'Their server' : 'Exchange Online';
  const notMatched = used === 'MTA-STS' && !s.mxInPolicy;
  if (used === 'DANE') {
    if (isTls(s)) return { tone: 'ok', result: 'Delivered over TLS', text: 'The MX presented a certificate whose key matches the TLSA record, so the connection is encrypted and the server is the right one. DANE ignores the certificate authority and the name when the record is 3 1 1 (DANE-EE).' };
    return { tone: 'fail', result: 'Queued, then bounced', text: `DANE validation failed (${s.tls === 'nostarttls' ? 'no STARTTLS' : 'certificate is not the TLSA key'}). ${sender} does not fall back to plain text: it queues the message and retries. If it still fails when the retry window ends, the sender gets a non-delivery report (Exchange Online: 5.7.321 to 5.7.325).` };
  }
  if (used === 'MTA-STS') {
    const failed = !isTls(s) || notMatched;
    const why = notMatched ? 'the MX host is not listed in the policy mx: lines' : s.tls === 'nostarttls' ? 'the MX did not offer STARTTLS' : 'the certificate is not publicly trusted or does not match the MX name';
    if (!failed) return { tone: 'ok', result: 'Delivered over TLS', text: `The MX is listed in the policy and presented a publicly trusted certificate for its own name, so the connection is encrypted and authenticated. Mode ${s.sts}${s.sts === 'testing' ? ': nothing would have been blocked anyway, but the report counts a success.' : '.'}` };
    if (s.sts === 'testing') return { tone: 'warn', result: 'Delivered anyway, failure reported', text: `MTA-STS failed because ${why}. In mode testing the sender delivers anyway (encrypted if it can, otherwise in plain text) and counts the failure in the next TLS-RPT report. This is why you start in testing: you see failures before they block mail.` };
    return { tone: 'fail', result: 'Queued, then bounced', text: `MTA-STS failed because ${why}. In mode enforce the sender must not deliver to that MX: it tries the next MX, then queues and retries. If it still fails when the retry window ends, the sender gets a non-delivery report.` };
  }
  if (isTls(s)) return { tone: 'info', result: 'Delivered, encrypted but not authenticated', text: 'No DANE and no MTA-STS policy applies, so the sender uses opportunistic TLS: it encrypts because STARTTLS was offered, but accepts any certificate. Someone in the path could still pose as the MX.' };
  return { tone: 'warn', result: 'Delivered in plain text', text: 'No DANE and no MTA-STS policy applies, so the sender uses opportunistic TLS. STARTTLS was not offered (or was stripped), so the message crossed the internet unencrypted and nobody is told.' };
}

// The steps of one delivery, in order. Every step is always present so the diagram keeps its shape; a step that does
// not happen in this scenario has state 'skip' and says why.
export function walk(input = {}) {
  const s = { ...DEFAULT_SCENARIO, ...input };
  const d = s.domain || 'contoso.com';
  const mx = s.mxHost || `mail.${d}`;
  const used = policyUsed(s);
  const sender = s.direction === 'in' ? 'Their server' : 'Exchange Online';
  const o = outcome(s);
  const steps = [];
  const add = (from, to, title, what, why, state = 'run', result = '') => steps.push({ n: steps.length + 1, from, to, title, what, why, state, result });

  add('sender', 'dns', `MX lookup for ${d}`,
    `${sender} asks DNS for the MX records of ${d} and asks for DNSSEC (the DO bit).`,
    'The MX says which host to deliver to. Whether the answer is DNSSEC-validated (the AD flag) decides if DANE can be used at all.',
    'run', `${mx}${s.dane === 'secure' ? ', DNSSEC-validated' : ', not DNSSEC-validated'}`);

  add('sender', 'dns', `DANE: TLSA _25._tcp.${mx}`,
    `${sender} asks for the TLSA record of the MX host on port 25.`,
    'A TLSA record pins the certificate or key the MX must present. It counts only when the zone is DNSSEC-signed and the answer validates, otherwise an attacker could forge it.',
    'run', s.dane === 'secure' ? 'Found and validated: DANE applies, and it wins over MTA-STS' : s.dane === 'insecure' ? 'Found but not DNSSEC-validated: ignored' : 'No TLSA record: DANE does not apply');

  const stsSkip = used === 'DANE' ? 'Skipped: DANE validated, and DANE takes precedence over MTA-STS (RFC 8461 section 2).' : '';
  add('sender', 'dns', `MTA-STS: TXT _mta-sts.${d}`,
    `${sender} looks for v=STSv1 at _mta-sts.${d}. The id= value tells it whether a cached policy is still current.`,
    'The TXT record only says a policy exists. The policy itself is on a web server, because DNS without DNSSEC can be forged, while HTTPS has a certificate.',
    stsSkip ? 'skip' : 'run', stsSkip || (s.sts === 'none' ? 'No v=STSv1 record: MTA-STS does not apply' : 'v=STSv1; id=… found'));

  const fetchSkip = stsSkip || (s.sts === 'none' ? 'Skipped: no MTA-STS TXT record.' : '');
  add('sender', 'web', `MTA-STS: GET https://mta-sts.${d}/.well-known/mta-sts.txt`,
    `${sender} fetches the policy file over HTTPS. The web server must present a publicly trusted certificate for mta-sts.${d}. The policy is cached for max_age seconds and fetched again when the TXT id changes.`,
    'The file gives the mode (enforce, testing or none) and the mx: names the sender may deliver to over authenticated TLS.',
    fetchSkip ? 'skip' : 'run', fetchSkip || (s.sts === 'broken' ? 'Cannot be read: the sender treats it as no policy (and reports sts-policy-fetch-error)' : s.sts === 'off' ? 'mode: none (policy switched off)' : `mode: ${s.sts}, mx: ${mx}`));

  const matchSkip = used !== 'MTA-STS' ? (stsSkip || fetchSkip || 'Skipped: no usable MTA-STS policy (mode none or file not readable).') : '';
  add('sender', 'sender', 'MTA-STS: is the MX in the policy?',
    `${sender} checks the MX host against the policy mx: lines (*.${d} matches exactly one label).`,
    'This stops a forged MX record from sending mail to the wrong host: the policy, fetched over HTTPS, lists the only hosts allowed.',
    matchSkip ? 'skip' : 'run', matchSkip || (s.mxInPolicy ? `${mx} is listed` : `${mx} is not listed: policy failure`));

  add('sender', 'mx', `SMTP to ${mx}:25, EHLO, STARTTLS`,
    `${sender} connects to the MX on port 25, says EHLO and looks for STARTTLS in the reply.`,
    'SMTP between servers starts in plain text. STARTTLS upgrades the same connection to TLS. Without DANE or MTA-STS a man in the middle can remove STARTTLS and the sender would not know.',
    'run', s.tls === 'nostarttls' ? 'STARTTLS not offered' : 'STARTTLS offered');

  const check = used === 'DANE' ? 'the certificate key must match the TLSA record (3 1 1: SHA-256 of the public key; the CA and the name are not checked)'
    : used === 'MTA-STS' ? 'the certificate must chain to a publicly trusted CA, be in date and name the MX host'
      : 'any certificate is accepted (opportunistic TLS)';
  add('sender', 'mx', 'TLS handshake and certificate check',
    `The MX presents its certificate. With ${used === 'none' ? 'no policy' : used}, ${check}.`,
    'This is the step that proves the server is the real MX, not just that the line is encrypted.',
    s.tls === 'nostarttls' ? 'skip' : 'run', s.tls === 'nostarttls' ? 'Skipped: no STARTTLS, so no TLS handshake.' : s.tls === 'good' ? 'Certificate passes' : used === 'none' ? 'Certificate is wrong, but accepted anyway' : 'Certificate fails the check');

  add('sender', 'mx', o.result,
    o.text,
    used === 'none' ? 'Without a policy the sender always delivers; the only question is whether the line was encrypted.' : `${used} decides what happens when TLS cannot be proven: deliver, or queue and bounce.`,
    'run', o.result);

  add('sender', 'rpt', 'Daily TLS-RPT report',
    `Once a day ${s.direction === 'in' ? 'each sending organization' : 'Exchange Online and other senders'} mail a JSON report (often .json.gz) to the rua= address in _smtp._tls.${d}: total successful and failed sessions, the policy type (sts, tlsa or no-policy-found) and each failure reason.`,
    'The report is how the receiving domain sees failures it would otherwise never hear about, and it tells you when it is safe to move MTA-STS from testing to enforce.',
    s.tlsRpt ? 'run' : 'skip', s.tlsRpt ? (o.tone === 'ok' || o.tone === 'info' ? 'Counted as a success' : 'Counted as a failure, with the reason') : 'Skipped: no TLS-RPT record, so failures are never reported.');

  return { scenario: s, policy: used, outcome: o, steps };
}

// Sets the scenario from a live DNS read (the receiving half of GET /api/sender-dns). TLS cannot be seen from DNS,
// so the tls field keeps what the person chose.
export function scenarioFromDns(receiving, base = DEFAULT_SCENARIO) {
  const R = receiving || {};
  const mxList = (R.mx || []).filter(m => m.exchange);
  const mxHost = mxList[0]?.exchange || '';
  const withTlsa = mxList.filter(m => m.tlsa?.records?.length);
  const dane = !withTlsa.length ? 'none' : withTlsa.every(m => m.tlsa.secure) ? 'secure' : 'insecure';
  const sts = R.mtaSts || {};
  let stsState = 'none';
  if (sts.record) {
    if (sts.policyError || !sts.policy || !sts.policy.valid) stsState = 'broken';
    else stsState = sts.policy.mode === 'enforce' ? 'enforce' : sts.policy.mode === 'testing' ? 'testing' : 'off';
  }
  const patterns = sts.policy?.mx || [];
  const mxInPolicy = !patterns.length || mxList.every(m => patterns.some(p => mxMatchesPattern(m.exchange, p)));
  return { ...base, domain: R.domain || base.domain, mxHost, dane, sts: stsState, mxInPolicy, tlsRpt: Boolean(R.tlsRpt?.record) };
}

// What was read, one line per record, for the page and the tests.
export function liveFacts(receiving) {
  const R = receiving || {};
  const mx = (R.mx || []).filter(m => m.exchange);
  const sts = R.mtaSts || {};
  return [
    ['MX', mx.map(m => `${m.preference} ${m.exchange}`).join(', ') || (R.nullMx ? 'Null MX (accepts no mail)' : '(none)')],
    ['DNSSEC on the MX answer', R.dnssec ? 'Validated (AD flag set)' : 'Not validated'],
    ['TLSA (DANE)', mx.map(m => `${m.exchange}: ${m.tlsa?.records?.length ? `${m.tlsa.records.join(' | ')}${m.tlsa.secure ? ' (DNSSEC)' : ' (not validated, ignored)'}` : m.tlsa?.error ? `not read (${m.tlsa.error})` : 'none'}`).join('; ') || '(no MX)'],
    ['MTA-STS TXT', sts.record || '(none)'],
    ['MTA-STS policy', !sts.record ? '(not fetched: no TXT)' : sts.policyError || (sts.policy ? `mode ${sts.policy.mode}, mx ${sts.policy.mx.join(' ') || '(none)'}, max_age ${sts.policy.maxAge ?? '?'}` : '(not read)')],
    ['TLS-RPT', R.tlsRpt?.record || '(none)'],
  ];
}

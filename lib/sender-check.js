// Troubleshoot > DNS check. Pure functions shared by the browser and the tests.
//
// Two directions:
//   Incoming (they send to us): their sending records (SPF, the sending IP against SPF, DKIM, DMARC, PTR, BIMI) and
//     our receiving records (MX, MTA-STS, TLS-RPT, DANE), judged by our tenant: anti-phishing (honor DMARC, spoof
//     intelligence), Tenant Allow/Block List, anti-spam allow and block lists, the connection filter, inbound
//     connectors and enhanced filtering, accepted domains and trusted ARC sealers.
//   Outgoing (we send to them): our sending records as their server will see them, our DKIM signing in Exchange
//     Online, and their receiving records (MX, MTA-STS, DANE, TLS-RPT) against our outbound connectors.
// Every finding says what it checked, what breaks, and who fixes it: Them, Us, or nobody.
// Inputs: the DNS read by lib/sender-dns.js (GET /api/sender-dns), optionally a pasted message header, and
// optionally the tenant read GET /api/threat?area=sender. Nothing here sends or changes anything.
import { parseHeaderBlock, first, values, parseAuthentication, parsePairs, explainCompauth } from './analyzer.js';
import { aligned, orgDomain } from './dmarc.js';
import { ipInCidr, parseIp, isIp } from './spf-eval.js';
import { escapeHtml, quotedPrintable } from './nexthop-report.js';
import { mxMatchesPattern } from './sender-dns.js';

export const DIRECTIONS = { in: 'Incoming (they send to us)', out: 'Outgoing (we send to them)' };
export const STATUS = { fail: 'Fails', warn: 'Check', info: 'Info', ok: 'OK' };
export const STATUS_ORDER = ['fail', 'warn', 'info', 'ok'];
const lc = v => String(v ?? '').trim().toLowerCase().replace(/\.$/, '');
const list = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : String(v).split(/[,;]\s*/)).map(x => String(x).trim()).filter(Boolean);
const isOn = v => v === true || v === 'True' || v === 'true';
const isOff = v => v === false || v === 'False' || v === 'false';
const domainOf = addr => { const m = /@([^>\s;"]+)/.exec(String(addr || '')); return lc((m?.[1] || '').replace(/[>;].*$/, '')); };
const addressOf = v => { const m = /<([^>]+)>/.exec(String(v || '')); return lc(m ? m[1] : String(v || '').split(/\s/).find(x => x.includes('@')) || ''); };

// ---------------------------------------------------------------- the pasted message header

export function parseSenderHeaders(raw) {
  const headers = parseHeaderBlock(raw);
  if (!headers.length) return null;
  const auth = parseAuthentication(headers);
  // Authentication-Results written without a space after ';' leaves the next method on the value; cut it off.
  const cut = v => lc(String(v || '').split(';')[0]);
  auth.headerFrom = cut(auth.headerFrom);
  auth.mailFrom = cut(auth.mailFrom);
  auth.dkim = auth.dkim.map(d => ({ ...d, domain: cut(d.domain) }));
  if (auth.dmarc) auth.dmarc.from = cut(auth.dmarc.from);
  const ff = parsePairs(first(headers, 'X-Forefront-Antispam-Report'));
  const fromHeader = first(headers, 'From');
  const from = addressOf(fromHeader);
  const returnPath = addressOf(first(headers, 'Return-Path'));
  const mailFrom = lc(auth.mailFrom) || returnPath;
  const spfIp = /sender IP is ([0-9a-f.:]+)/i.exec(auth.spf?.detail || '')?.[1]
    || /designates ([0-9a-f.:]+) as/i.exec(first(headers, 'Received-SPF'))?.[1]
    || /client-ip=([0-9a-f.:]+)/i.exec(first(headers, 'Received-SPF'))?.[1] || '';
  const ip = [ff.CIP, spfIp].find(x => x && isIp(x)) || '';
  const selectors = values(headers, 'DKIM-Signature').map(v => {
    const t = Object.fromEntries(v.split(';').map(p => p.trim()).filter(Boolean).map(p => { const i = p.indexOf('='); return [p.slice(0, i).trim().toLowerCase(), p.slice(i + 1).replace(/\s+/g, '')]; }));
    return { selector: t.s || '', domain: lc(t.d) };
  }).filter(s => s.selector && s.domain);
  const arcSealers = values(headers, 'ARC-Seal').map(v => lc(/\bd=([^;\s]+)/i.exec(v)?.[1])).filter(Boolean);
  return {
    from, fromDomain: lc(auth.headerFrom) || domainOf(from), fromHeader,
    mailFrom, mailFromDomain: mailFrom.includes('@') ? domainOf(mailFrom) : lc(mailFrom),
    to: addressOf(first(headers, 'To')), toDomain: domainOf(first(headers, 'To')),
    subject: first(headers, 'Subject'), messageId: first(headers, 'Message-ID'), date: first(headers, 'Date'),
    ip, selectors, arcSealers, auth, cat: ff.CAT || '', sfv: ff.SFV || '', scl: ff.SCL || '',
    receivedByMicrosoft: Boolean(first(headers, 'X-Forefront-Antispam-Report') || first(headers, 'X-MS-Exchange-Organization-AuthAs')),
  };
}

// Which domain sends and which receives, from the direction, the fields and the pasted header.
export function planCheck({ direction, theirs, ours, ip, mailFrom, msg }) {
  const clean = v => String(v || '').trim().toLowerCase().replace(/^.*@/, '').replace(/\.$/, '');
  let from = direction === 'in' ? clean(theirs) : clean(ours);
  let to = direction === 'in' ? clean(ours) : clean(theirs);
  let mf = clean(mailFrom);
  let sendIp = String(ip || '').trim();
  const selectors = [];
  if (msg) {
    if (msg.fromDomain) from = msg.fromDomain;
    if (msg.toDomain && !to) to = msg.toDomain;
    if (msg.mailFromDomain && !mf) mf = msg.mailFromDomain;
    if (msg.ip && !sendIp) sendIp = msg.ip;
    selectors.push(...msg.selectors);
  }
  return { from, to, mailFrom: mf && mf !== from ? mf : '', ip: sendIp, selectors };
}

// ---------------------------------------------------------------- tenant matching helpers

export function domainMatches(entry, domain) {
  const e = lc(entry).replace(/^\*@/, ''); const d = lc(domain);
  if (!e || !d) return false;
  if (e === '*') return true;
  if (e.startsWith('*.')) return d.endsWith(e.slice(1)) || d === e.slice(2);
  return e === d;
}
// Connection filter entries: a single IP, a CIDR, or a range "a-b" (IPv4).
export function ipEntryMatches(entry, ip) {
  const e = String(entry || '').trim();
  if (!e || !isIp(ip)) return false;
  if (e.includes('-')) {
    const [lo, hi] = e.split('-').map(x => parseIp(x.trim()));
    const a = parseIp(ip);
    return Boolean(lo && hi && a && a.family === lo.family && a.value >= lo.value && a.value <= hi.value);
  }
  return ipInCidr(ip, e);
}

function read(tenant, name) {
  const c = (tenant?.commands || []).find(x => x && x.name === name);
  if (!c) return { ok: false, value: [], error: 'Not read.' };
  if (c.ok === false) return { ok: false, value: [], error: c.error || 'The read failed.' };
  return { ok: true, value: Array.isArray(c.value) ? c.value.filter(Boolean) : c.value ? [c.value] : [] };
}

// ---------------------------------------------------------------- findings

const SPF_WORDS = {
  pass: 'passes', fail: 'hard fails (-all)', softfail: 'soft fails (~all)', neutral: 'is neutral (?all or no match)', none: 'has no SPF record to check',
  permerror: 'is a permanent error', temperror: 'is a temporary DNS error', unknown: 'could not be decided',
};
const PORTAL_PAGE = {
  'anti-phish': '#sec-antiphish', 'tabl-senders': '#tabl-senders', 'tabl-ips': '#tabl-ips', 'tabl-spoof': '#tabl-spoof', 'anti-spam': '#sec-antispam',
  connectors: '#connectors', 'enhanced-filtering': '#sec-enhanced', 'email-auth': '#sec-emailauth', 'accepted-domains': '#domains', dkim: '#sec-emailauth', 'spf-dmarc': '#domains', 'remote-domains': '#domains',
};

function dmarcActionWords(policy, phish) {
  const honor = isOn(phish?.HonorDmarcPolicy);
  if (!honor) return null;
  if (policy === 'reject') return { Reject: 'reject it (the sender gets a bounce, NDR 5.7.509)', Quarantine: 'quarantine it' }[phish.DmarcRejectAction] || `apply ${phish.DmarcRejectAction || 'the reject action'}`;
  if (policy === 'quarantine') return { Quarantine: 'quarantine it', MoveToJmf: 'deliver it to Junk Email' }[phish.DmarcQuarantineAction] || `apply ${phish.DmarcQuarantineAction || 'the quarantine action'}`;
  return null;
}
const spoofActionWords = a => ({ MoveToJmf: 'deliver it to Junk Email', Quarantine: 'quarantine it' }[a] || (a ? `apply ${a}` : 'deliver it to Junk Email (the default)'));

export function defaultPhishPolicy(tenant) {
  const all = read(tenant, 'antiphish').value;
  return all.find(p => isOn(p.IsDefault)) || all.find(p => /Office365 AntiPhish Default/i.test(String(p.Name || ''))) || all[0] || null;
}

// The heart of the page. dns: the /api/sender-dns answer. msg: parseSenderHeaders() or null. tenant: /api/threat?area=sender or null.
export function senderFindings({ direction = 'in', dns = {}, msg = null, tenant = null, ourDomain = '' } = {}) {
  const out = [];
  const S = dns.sending || null;
  const R = dns.receiving || null;
  const sender = direction === 'in' ? 'Them' : 'Us';
  const receiver = direction === 'in' ? 'Us' : 'Them';
  const add = (f) => out.push({ owner: 'Nobody', fix: '', portal: '', ...f, page: f.page || PORTAL_PAGE[f.portal] || '' });
  const ok = (side, area, check, result) => add({ side, area, check, result, status: 'ok', breaks: 'Nothing.', owner: 'Nobody' });
  const fromDomain = S?.domain || msg?.fromDomain || '';
  const mfDomain = S?.mailFromDomain || fromDomain;
  const dm = S?.dmarc || { present: false };
  const ip = dns.ip || msg?.ip || '';
  const tenantRead = Boolean(tenant && tenant.ok !== false && Array.isArray(tenant.commands));

  // ---------- sending side: SPF
  if (S) {
    const walk = S.spfWalk || {};
    const recs = S.mailFromSpfRecords || [];
    if (!recs.length) add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: 'No SPF record', status: 'warn', breaks: 'SPF returns none for every message. DMARC can then pass only through DKIM, and many receivers score unauthenticated mail as spam.', owner: sender, fix: `Publish one TXT record at ${mfDomain} that starts with v=spf1 and lists every service that sends as this domain, ending in -all or ~all.`, portal: direction === 'out' ? 'spf-dmarc' : '' });
    else if (recs.length > 1) add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: `${recs.length} SPF records`, status: 'fail', breaks: 'Two or more v=spf1 records is a permanent error (permerror). Every receiver treats SPF as failed for this domain.', owner: sender, fix: 'Merge them into one TXT record.', portal: direction === 'out' ? 'spf-dmarc' : '' });
    else if (walk.result === 'permerror') add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: 'Permanent error', status: 'fail', breaks: `${walk.reason} SPF fails for every message from this domain.`, owner: sender, fix: 'Remove includes that are no longer used, or replace nested includes with ip4/ip6 ranges, until the record needs 10 lookups or fewer.', evidence: recs[0], portal: direction === 'out' ? 'spf-dmarc' : '' });
    else if (walk.result === 'unknown') add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: 'Uses macros', status: 'info', breaks: walk.reason, owner: 'Nobody', evidence: recs[0] });
    else {
      const all = / ([+\-~?]?)all\b/i.exec(` ${recs[0]}`)?.[1] ?? null;
      const lookups = `${walk.lookups ?? 0} of 10 DNS lookups`;
      if (all === '+' || all === '') add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: `+all (${lookups})`, status: 'fail', breaks: '+all authorizes every server on the internet, so SPF proves nothing and anyone can pass it.', owner: sender, fix: 'Change +all to -all or ~all.', evidence: recs[0] });
      else if (all === '?') add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: `?all (${lookups})`, status: 'warn', breaks: '?all tells receivers nothing about servers that are not listed.', owner: sender, fix: 'End the record in -all or ~all.', evidence: recs[0] });
      else if (all === null) add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: `No "all" (${lookups})`, status: 'warn', breaks: 'Servers that are not listed get neutral, not fail.', owner: sender, fix: 'End the record in -all or ~all.', evidence: recs[0] });
      else if (walk.lookups > 8) add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: `${lookups}`, status: 'warn', breaks: 'Close to the limit of 10. One more include from a vendor and SPF fails for every message.', owner: sender, fix: 'Flatten or remove includes you no longer use.', evidence: recs[0] });
      else add({ side: sender, area: 'SPF', check: `SPF record for ${mfDomain}`, result: `One record, ends in ${all}all, ${lookups}`, status: 'ok', breaks: all === '~' ? 'Nothing. ~all (soft fail) is common; DMARC decides what happens to mail that fails.' : 'Nothing.', evidence: recs[0] });
    }

    // the sending IP against SPF
    if (ip && S.spfForIp) {
      const r = S.spfForIp.result;
      const status = r === 'pass' ? 'ok' : r === 'fail' || r === 'permerror' ? 'fail' : r === 'unknown' ? 'info' : 'warn';
      add({ side: sender, area: 'SPF', check: `Does ${ip} pass ${mfDomain}'s SPF?`, result: `SPF ${r}`, status,
        breaks: r === 'pass' ? 'Nothing.' : `SPF ${SPF_WORDS[r] || r} for this IP. ${S.spfForIp.reason || ''} DMARC can then pass only through an aligned DKIM signature.`,
        owner: r === 'pass' ? 'Nobody' : sender, fix: r === 'pass' ? '' : `Add the service that sends from ${ip} to ${mfDomain}'s SPF record (its include or ip4/ip6), or have it sign with DKIM for ${fromDomain}.`, evidence: S.spfForIp.mechanism ? `Matched: ${S.spfForIp.mechanism}${S.spfForIp.domain && S.spfForIp.domain !== mfDomain ? ` in ${S.spfForIp.domain}` : ''}` : '' });
    } else if (direction === 'out' && S.spfForExo && recs.length === 1) {
      const r = S.spfForExo.result;
      if (r === 'pass') ok('Us', 'SPF', `Do Exchange Online's outbound servers pass ${mfDomain}'s SPF?`, `Yes (tested ${S.spfForExo ? '40.107.22.51' : ''}, ${S.spfForExo.mechanism || 'matched'})`);
      else add({ side: 'Us', area: 'SPF', check: `Do Exchange Online's outbound servers pass ${mfDomain}'s SPF?`, result: `SPF ${r}`, status: 'fail', breaks: 'Mail Exchange Online sends for us fails SPF at their server. DMARC then depends on DKIM alone.', owner: 'Us', fix: `Add include:spf.protection.outlook.com to ${mfDomain}'s SPF record.`, portal: 'spf-dmarc' });
    } else if (direction === 'in') {
      add({ side: 'Them', area: 'SPF', check: 'Does their sending IP pass their SPF?', result: 'Not tested', status: 'info', breaks: 'Enter the sending IP, or paste a message header, to test the real server against their SPF.', owner: 'Nobody' });
    }

    // SPF alignment
    if (fromDomain && mfDomain && fromDomain !== mfDomain) {
      if (aligned(mfDomain, fromDomain, dm.aspf || 'r')) ok(sender, 'DMARC', 'SPF alignment', `MAIL FROM ${mfDomain} aligns with From ${fromDomain} (${dm.aspf === 's' ? 'strict' : 'relaxed'})`);
      else add({ side: sender, area: 'DMARC', check: 'SPF alignment', result: `MAIL FROM ${mfDomain} is not ${fromDomain}`, status: 'info', breaks: `SPF can pass, but it does not count for DMARC, because the bounce domain (${mfDomain}) is not the domain people see (${fromDomain}). DMARC then depends on DKIM.`, owner: sender, fix: `Use a bounce (Return-Path) domain under ${orgDomain(fromDomain)}, or make sure the service signs with DKIM as ${fromDomain}.` });
    }

    // DKIM
    const keys = S.dkim || [];
    if (S.dkimSource === 'header') {
      for (const k of keys) {
        const label = `DKIM key ${k.selector}._domainkey.${k.domain}`;
        const align = fromDomain ? aligned(k.domain, fromDomain, dm.adkim || 'r') : true;
        if (!k.found) add({ side: sender, area: 'DKIM', check: label, result: k.error ? 'DNS read failed' : 'No key published', status: k.error ? 'warn' : 'fail', breaks: k.error || 'Messages signed with this selector fail DKIM at every receiver: the public key is not in DNS.', owner: sender, fix: 'Publish the selector record the sending service gives you (a CNAME or TXT), or turn signing back on in that service.', portal: direction === 'out' ? 'email-auth' : '' });
        else if (k.revoked) add({ side: sender, area: 'DKIM', check: label, result: 'Key revoked (empty p=)', status: 'fail', breaks: 'The key was revoked, so signatures with this selector fail.', owner: sender, fix: 'Sign with the current selector, or publish a key again.' });
        else if (k.bits && k.bits < 1024) add({ side: sender, area: 'DKIM', check: label, result: `${k.bits}-bit key`, status: 'fail', breaks: 'Keys shorter than 1024 bits are not accepted (RFC 8301), so DKIM fails.', owner: sender, fix: 'Rotate to a 2048-bit key.' });
        else add({ side: sender, area: 'DKIM', check: label, result: `${k.bits || '?'}-bit ${k.k.toUpperCase()} key${k.testing ? ', test mode (t=y)' : ''}`, status: k.testing || k.bits === 1024 ? 'info' : 'ok', breaks: k.testing ? 'Test mode asks receivers to treat a failure like no signature.' : k.bits === 1024 ? 'Nothing today. 2048-bit keys are the current recommendation.' : 'Nothing.', owner: k.testing || k.bits === 1024 ? sender : 'Nobody', fix: k.bits === 1024 ? 'Rotate to 2048 bits when convenient.' : '' });
        if (k.found && !k.revoked && fromDomain && !align) add({ side: sender, area: 'DMARC', check: `DKIM alignment (d=${k.domain})`, result: `Signed as ${k.domain}, From is ${fromDomain}`, status: 'warn', breaks: 'This signature can pass DKIM but does not count for DMARC, because the signing domain is not the From domain.', owner: sender, fix: `Set up DKIM for ${fromDomain} in the sending service so it signs as d=${fromDomain}.` });
      }
    } else if (keys.length) {
      ok(sender, 'DKIM', `DKIM keys for ${fromDomain} (common selectors)`, `Found: ${keys.map(k => `${k.selector} (${k.bits || '?'}-bit${k.revoked ? ', revoked' : ''})`).join(', ')}`);
    } else {
      add({ side: sender, area: 'DKIM', check: `DKIM keys for ${fromDomain} (common selectors)`, result: 'None found at the common selectors', status: direction === 'out' ? 'warn' : 'info', breaks: 'Selectors are chosen freely, so this does not prove there is no DKIM. Paste a message header to read the real selector from DKIM-Signature.', owner: 'Nobody' });
    }
    if (direction === 'out' && tenantRead) {
      const cfg = read(tenant, 'dkim').value.find(c => lc(c.Domain || c.Name) === fromDomain);
      if (!cfg) add({ side: 'Us', area: 'DKIM', check: `Exchange Online DKIM signing for ${fromDomain}`, result: 'No signing configuration', status: 'warn', breaks: `Exchange Online signs as the onmicrosoft.com domain, which does not align with ${fromDomain}. DMARC then depends on SPF alone, and forwarding breaks it.`, owner: 'Us', fix: `Create the two selector CNAMEs and enable DKIM for ${fromDomain}.`, portal: 'email-auth' });
      else if (!isOn(cfg.Enabled)) add({ side: 'Us', area: 'DKIM', check: `Exchange Online DKIM signing for ${fromDomain}`, result: `Disabled (${cfg.Status || 'no status'})`, status: 'fail', breaks: `Mail from ${fromDomain} is not signed as ${fromDomain}. DMARC depends on SPF alone, and forwarding breaks it.`, owner: 'Us', fix: `Enable DKIM signing for ${fromDomain}.`, portal: 'email-auth' });
      else ok('Us', 'DKIM', `Exchange Online DKIM signing for ${fromDomain}`, `Enabled${cfg.Status ? ` (${cfg.Status})` : ''}`);
    }

    // DMARC
    if (!dm.present) add({ side: sender, area: 'DMARC', check: `DMARC for ${fromDomain}`, result: 'No DMARC record', status: 'warn', breaks: direction === 'in' ? 'There is no policy for us to honor. Microsoft decides from composite authentication (compauth): mail that fails it is treated as spoofed and goes to Junk Email or quarantine.' : `Receivers have no policy for ${fromDomain}. Gmail and Yahoo require DMARC from bulk senders, and anyone can spoof the domain.`, owner: sender, fix: `Publish TXT _dmarc.${fromDomain}: v=DMARC1; p=none; rua=mailto:<a mailbox you read>, then move to quarantine and reject once reports are clean.`, portal: direction === 'out' ? 'spf-dmarc' : '' });
    else if (dm.count > 1 || !dm.valid) add({ side: sender, area: 'DMARC', check: `DMARC for ${fromDomain}`, result: dm.count > 1 ? `${dm.count} DMARC records` : 'Invalid record', status: 'fail', breaks: 'Receivers ignore DMARC when there is more than one record or no valid p= tag.', owner: sender, fix: 'Keep exactly one v=DMARC1 record with p=none, quarantine or reject.', evidence: dm.record });
    else {
      const where = dm.inherited ? ` (from ${dm.foundAt}${dm.sp ? ', sp=' : ', p='}${dm.applied})` : '';
      if (dm.applied === 'none') add({ side: sender, area: 'DMARC', check: `DMARC for ${fromDomain}`, result: `p=none${where}`, status: 'info', breaks: 'Monitoring only: receivers send reports but do not quarantine or reject failing mail because of DMARC.', owner: sender, fix: 'Move to p=quarantine, then p=reject, once the reports show every real source passing.', evidence: dm.record });
      else ok(sender, 'DMARC', `DMARC for ${fromDomain}`, `p=${dm.applied}${dm.pct < 100 ? ` pct=${dm.pct}` : ''}${where}, adkim=${dm.adkim}, aspf=${dm.aspf}`);
      if (dm.pct < 100) add({ side: sender, area: 'DMARC', check: 'DMARC pct', result: `pct=${dm.pct}`, status: 'info', breaks: `Only ${dm.pct}% of failing mail gets the policy; the rest is treated one step softer.`, owner: sender, fix: 'Raise pct to 100.' });
      if (!dm.rua) add({ side: sender, area: 'DMARC', check: 'DMARC reports (rua)', result: 'No rua address', status: 'info', breaks: `Nobody at ${direction === 'in' ? 'their side' : 'our side'} sees which servers fail. Problems like this one go unnoticed.`, owner: sender, fix: 'Add rua=mailto:<a mailbox that is read>.' });
    }

    // PTR
    if (ip && S.ptr) {
      if (!S.ptr.names.length) add({ side: sender, area: 'PTR', check: `Reverse DNS of ${ip}`, result: S.ptr.error ? 'DNS read failed' : 'No PTR record', status: 'warn', breaks: 'Many receivers distrust or refuse mail from an IP with no reverse DNS name.', owner: sender, fix: 'Whoever owns the IP (the mail provider or ISP) sets a PTR record that names the sending server.' });
      else if (!S.ptr.confirmed.length) add({ side: sender, area: 'PTR', check: `Reverse DNS of ${ip}`, result: `${S.ptr.names[0]} (does not resolve back)`, status: 'warn', breaks: 'The PTR name does not resolve back to this IP (no forward-confirmed reverse DNS). Some receivers score that as spam.', owner: sender, fix: `Add an A record for ${S.ptr.names[0]} pointing at ${ip}, or fix the PTR.` });
      else ok(sender, 'PTR', `Reverse DNS of ${ip}`, `${S.ptr.confirmed[0]} (resolves back)`);
    }

    // BIMI
    if (S.bimi?.record) add({ side: sender, area: 'BIMI', check: `BIMI for ${fromDomain}`, result: 'Published', status: dm.applied === 'quarantine' || dm.applied === 'reject' ? 'ok' : 'info', breaks: dm.applied === 'quarantine' || dm.applied === 'reject' ? 'Nothing. BIMI only adds a logo in mail apps that support it.' : 'BIMI needs DMARC at quarantine or reject; with this policy no logo is shown.', owner: 'Nobody', evidence: S.bimi.record });
  }

  // ---------- predicted DMARC result for this message
  if (S && dm.present && dm.valid && (ip || msg)) {
    const spfOk = S.spfForIp?.result === 'pass' && aligned(mfDomain, fromDomain, dm.aspf);
    const sigs = msg?.auth?.dkim || [];
    const dkimOk = sigs.some(d => d.result === 'pass' && aligned(d.domain, fromDomain, dm.adkim));
    const dkimKnown = sigs.length > 0;
    let verdict; let status;
    if (spfOk || dkimOk) { verdict = `Passes (${[spfOk && 'aligned SPF', dkimOk && 'aligned DKIM'].filter(Boolean).join(' and ')})`; status = 'ok'; }
    else if (!dkimKnown) { verdict = 'Passes only with an aligned DKIM signature'; status = 'warn'; }
    else { verdict = 'Fails: neither SPF nor DKIM is aligned and passing'; status = 'fail'; }
    add({ side: sender, area: 'DMARC', check: 'Predicted DMARC result for this message', result: verdict, status,
      breaks: status === 'ok' ? 'Nothing.' : `Aligned SPF ${spfOk ? 'passes' : 'does not pass'} for ${ip || 'the sending IP'}. ${dkimKnown ? `No passing DKIM signature is aligned with ${fromDomain}.` : 'Without the header Ex360 cannot see whether the message carries a DKIM signature.'} With p=${dm.applied}, ${dm.applied === 'none' ? 'nothing happens because of DMARC; spoof intelligence still judges it.' : 'the receiver is asked to ' + dm.applied + ' it.'}`,
      owner: status === 'ok' ? 'Nobody' : sender, fix: status === 'ok' ? '' : `Fix SPF for ${ip || 'the sending server'} or turn on DKIM signing as ${fromDomain} in the sending service.` });
  }

  // ---------- receiving side
  if (R) {
    const rdom = R.domain;
    const mx = R.mx || [];
    if (R.nullMx) add({ side: receiver, area: 'MX', check: `MX for ${rdom}`, result: 'Null MX (0 .)', status: 'fail', breaks: `${rdom} says it accepts no mail. Every message to it bounces.`, owner: receiver, fix: 'Remove the null MX and publish the real mail servers, if this domain should receive mail.' });
    else if (!mx.length) add({ side: receiver, area: 'MX', check: `MX for ${rdom}`, result: R.mxError ? 'DNS read failed' : 'No MX record', status: R.mxError ? 'warn' : 'fail', breaks: R.mxError || `No MX record. Senders fall back to ${rdom}'s own address (its A record), which usually does not accept mail, so messages queue and bounce.`, owner: receiver, fix: 'Publish MX records for the mail service.', portal: direction === 'in' ? 'accepted-domains' : '' });
    else {
      const dead = mx.filter(m => !m.addresses);
      if (dead.length) add({ side: receiver, area: 'MX', check: `MX hosts for ${rdom}`, result: `${dead.map(m => m.exchange).join(', ')} has no address`, status: dead.length === mx.length ? 'fail' : 'warn', breaks: 'An MX host with no A record cannot be reached. Senders try the next one, or bounce when none is left.', owner: receiver, fix: 'Fix or remove the MX host.' });
      else ok(receiver, 'MX', `MX for ${rdom}`, mx.map(m => `${m.preference} ${m.exchange}`).join(', '));
      const exo = mx.filter(m => /\.mail\.protection\.outlook\.com$/i.test(m.exchange));
      if (direction === 'in' && !exo.length) {
        const inbound = tenantRead ? read(tenant, 'inbound').value : [];
        const efOff = inbound.filter(c => !isOn(c.EFSkipLastIP) && !list(c.EFSkipIPs).length && !isOff(c.Enabled));
        add({ side: 'Us', area: 'MX', check: `Our MX for ${rdom}`, result: `Points at ${mx[0].exchange}, not Exchange Online`, status: 'warn', breaks: `A gateway or another service receives our mail first and passes it on. Without Enhanced Filtering, Exchange Online checks the sender's SPF against the gateway's IP, so their SPF fails here even when it is right.${tenantRead ? ` Inbound connectors with Enhanced Filtering off: ${efOff.length ? efOff.map(c => c.Name).join(', ') : 'none'}.` : ''}`, owner: 'Us', fix: 'Turn on Enhanced Filtering for Connectors on the inbound connector from the gateway (skip its IPs).', portal: 'enhanced-filtering' });
      }
    }
    // MTA-STS
    const sts = R.mtaSts || {};
    const stsFix = `Publish TXT _mta-sts.${rdom} (v=STSv1; id=...) and https://mta-sts.${rdom}/.well-known/mta-sts.txt, start in mode testing.`;
    if (!sts.record) add({ side: receiver, area: 'MTA-STS', check: `MTA-STS for ${rdom}`, result: 'Not published', status: 'info', breaks: `Senders are not told to require TLS to ${rdom}. Encryption is opportunistic, and a downgrade attack could read mail in transit.`, owner: receiver, fix: stsFix });
    else if (sts.policyError) add({ side: receiver, area: 'MTA-STS', check: `MTA-STS policy for ${rdom}`, result: 'Policy file cannot be fetched', status: 'warn', breaks: `The TXT record exists but ${sts.policyError}. Senders without a cached policy deliver as if there were none; senders with an old cached policy keep enforcing it.`, owner: receiver, fix: 'Fix the HTTPS site (certificate for mta-sts.' + rdom + ', no redirect) or remove the TXT record.' });
    else if (sts.policy && !sts.policy.valid) add({ side: receiver, area: 'MTA-STS', check: `MTA-STS policy for ${rdom}`, result: 'Policy file is not valid', status: 'warn', breaks: 'Senders ignore a policy without version: STSv1, a mode, and mx lines.', owner: receiver, fix: 'Correct the policy file.', evidence: sts.policyText });
    else if (sts.policy) {
      const uncovered = (R.mx || []).filter(m => !sts.policy.mx.some(p => mxMatchesPattern(m.exchange, p)));
      const mode = sts.policy.mode;
      if (mode === 'enforce' && uncovered.length) add({ side: receiver, area: 'MTA-STS', check: `MTA-STS policy for ${rdom}`, result: `enforce, but ${uncovered.map(m => m.exchange).join(', ')} is not listed`, status: 'fail', breaks: `Senders that honor MTA-STS, Exchange Online among them, refuse to deliver to an MX host the policy does not list. Mail to ${rdom} queues and then bounces.`, owner: receiver, fix: 'Add the MX host to the policy file (mx: lines), then change the id in the TXT record.', evidence: sts.policyText });
      else if (mode === 'testing' && uncovered.length) add({ side: receiver, area: 'MTA-STS', check: `MTA-STS policy for ${rdom}`, result: `testing, ${uncovered.map(m => m.exchange).join(', ')} not listed`, status: 'warn', breaks: 'Nothing is blocked in testing mode, but switching to enforce now would make senders refuse that MX host.', owner: receiver, fix: 'Add the MX host to the policy before switching to enforce.' });
      else if (mode === 'testing') add({ side: receiver, area: 'MTA-STS', check: `MTA-STS policy for ${rdom}`, result: 'mode testing, every MX listed', status: 'info', breaks: 'Senders report TLS failures (to TLS-RPT) but still deliver without TLS.', owner: receiver, fix: 'Move to mode enforce (with a new id) after a week or two of clean TLS reports.' });
      else if (mode === 'none') add({ side: receiver, area: 'MTA-STS', check: `MTA-STS policy for ${rdom}`, result: 'mode none', status: 'info', breaks: 'The policy is switched off.', owner: receiver });
      else ok(receiver, 'MTA-STS', `MTA-STS policy for ${rdom}`, `enforce, every MX listed (max_age ${sts.policy.maxAge ?? '?'})`);
      if (!sts.id) add({ side: receiver, area: 'MTA-STS', check: 'MTA-STS TXT id', result: 'No id=', status: 'warn', breaks: 'Senders use id= to notice a new policy. Without it they never refresh.', owner: receiver, fix: 'Add id=<date-time> to the TXT record.' });
    }
    // TLS-RPT
    if (!R.tlsRpt?.record) add({ side: receiver, area: 'TLS-RPT', check: `TLS-RPT for ${rdom}`, result: 'Not published', status: 'info', breaks: `When TLS to ${rdom} fails, senders have nowhere to report it, so ${receiver === 'Us' ? 'we' : 'they'} find out only when mail goes missing.`, owner: receiver, fix: `Publish TXT _smtp._tls.${rdom}: v=TLSRPTv1; rua=mailto:<a mailbox>.` });
    else ok(receiver, 'TLS-RPT', `TLS-RPT for ${rdom}`, R.tlsRpt.rua || R.tlsRpt.record);
    // DANE and DNSSEC
    const withTlsa = (R.mx || []).filter(m => m.tlsa?.records?.length);
    if (withTlsa.length) {
      const insecure = withTlsa.filter(m => !m.tlsa.secure);
      if (insecure.length) add({ side: receiver, area: 'DANE', check: `DANE for ${rdom}`, result: 'TLSA published without DNSSEC', status: 'warn', breaks: 'TLSA records only count when the answer is DNSSEC-validated. Senders ignore them here.', owner: receiver, fix: 'Sign the MX host zone with DNSSEC, or remove the TLSA records.' });
      else ok(receiver, 'DANE', `DANE for ${rdom}`, `TLSA on ${withTlsa.map(m => m.exchange).join(', ')}, DNSSEC-validated. Exchange Online checks it when it sends.`);
    } else if ((R.mx || []).length) {
      add({ side: receiver, area: 'DANE', check: `DANE for ${rdom}`, result: R.dnssec ? 'DNSSEC signed, no TLSA' : 'Not published', status: 'info', breaks: 'Nothing is broken. Without DANE (or MTA-STS in enforce), senders cannot prove they reached the real server over TLS.', owner: 'Nobody' });
    }
  }

  // ---------- our tenant
  if (tenant && tenant.ok === false) add({ side: 'Us', area: 'Tenant', check: 'Our tenant settings', result: tenant.label || 'Not read', status: 'info', breaks: tenant.message || 'Sign in to compare their records with our settings.', owner: 'Nobody' });
  if (tenantRead && fromDomain) {
    const accepted = read(tenant, 'accepted').value.map(d => lc(d.DomainName || d.Name));
    const ours = accepted.some(d => d === fromDomain || d === orgDomain(fromDomain));
    if (direction === 'in' && ours) add({ side: 'Us', area: 'Accepted domains', check: `Is ${fromDomain} one of our domains?`, result: 'Yes', status: 'warn', breaks: 'Mail from outside that uses our own domain is checked as spoofing of us. If a service we use sends as us (a CRM, a newsletter tool, a scanner), it fails unless our SPF or DKIM covers it.', owner: 'Us', fix: `Add that service to ${fromDomain}'s SPF, or set up DKIM for ${fromDomain} in it. Use Outgoing for the full check of our domain.`, portal: 'accepted-domains' });
    if (direction === 'out' && !ours) add({ side: 'Us', area: 'Accepted domains', check: `Is ${fromDomain} one of our domains?`, result: 'No', status: 'warn', breaks: `Exchange Online cannot send as ${fromDomain}: it is not an accepted domain in this tenant. Outgoing checks our side, so pick one of ours.`, owner: 'Us', portal: 'accepted-domains' });
  }
  if (tenantRead && direction === 'in' && fromDomain) {
    const phish = defaultPhishPolicy(tenant);
    const policy = dm.present && dm.valid ? dm.applied : '';
    if (phish) {
      if (isOff(phish.EnableSpoofIntelligence)) add({ side: 'Us', area: 'Anti-phishing', check: `Spoof intelligence (${phish.Name})`, result: 'Off', status: 'warn', breaks: 'Spoofed senders are not detected by Microsoft spoof intelligence for recipients covered by this policy.', owner: 'Us', fix: 'Turn on spoof intelligence in the anti-phishing policy.', portal: 'anti-phish' });
      const act = dmarcActionWords(policy, phish);
      if (policy === 'quarantine' || policy === 'reject') {
        if (act) add({ side: 'Us', area: 'Anti-phishing', check: `Do we honor their p=${policy}? (${phish.Name})`, result: 'Yes', status: 'ok', breaks: `When their DMARC fails, we ${act}. That is what they asked for.`, owner: 'Nobody', portal: 'anti-phish' });
        else add({ side: 'Us', area: 'Anti-phishing', check: `Do we honor their p=${policy}? (${phish.Name})`, result: 'No (Honor DMARC record policy is off)', status: 'warn', breaks: `Their p=${policy} is ignored. Mail that fails their DMARC is judged by spoof intelligence instead, which will ${spoofActionWords(phish.AuthenticationFailAction)}.`, owner: 'Us', fix: 'Turn on "Honor DMARC record policy when the message is detected as spoof" in the anti-phishing policy.', portal: 'anti-phish' });
      } else {
        add({ side: 'Us', area: 'Anti-phishing', check: `What we do when their mail looks spoofed (${phish.Name})`, result: `Spoof action: ${phish.AuthenticationFailAction || 'MoveToJmf'}`, status: 'info', breaks: `Their DMARC asks for nothing, so if composite authentication fails we ${spoofActionWords(phish.AuthenticationFailAction)}.`, owner: 'Nobody', portal: 'anti-phish' });
      }
      const others = read(tenant, 'antiphish').value.filter(p => p !== phish && (String(p.HonorDmarcPolicy) !== String(phish.HonorDmarcPolicy) || String(p.EnableSpoofIntelligence) !== String(phish.EnableSpoofIntelligence)));
      if (others.length) add({ side: 'Us', area: 'Anti-phishing', check: 'Other anti-phishing policies', result: others.map(p => p.Name).join(', '), status: 'info', breaks: `Recipients covered by ${others.length === 1 ? 'this policy' : 'these policies'} get different spoof or DMARC handling. Single recipient > Policies that apply shows which one wins for a person.`, owner: 'Nobody', portal: 'anti-phish' });
    } else add({ side: 'Us', area: 'Anti-phishing', check: 'Anti-phishing policy', result: read(tenant, 'antiphish').error || 'None read', status: 'info', breaks: 'Ex360 could not read the anti-phishing policies, so it cannot say how we treat a DMARC failure.', owner: 'Nobody', portal: 'anti-phish' });

    const addr = msg?.from || '';
    const senderHits = read(tenant, 'tablSenders').value.filter(e => domainMatches(e.Value, fromDomain) || (addr && lc(e.Value) === addr) || lc(e.Value).endsWith(`@${fromDomain}`));
    for (const e of senderHits) add({ side: 'Us', area: 'Tenant Allow/Block List', check: `Domains & addresses: ${e.Value}`, result: e.Action || '?', status: /block/i.test(e.Action) ? 'fail' : 'warn', breaks: /block/i.test(e.Action) ? 'Mail from this sender is blocked by our Tenant Allow/Block List, whatever their DNS says.' : `An Allow entry overrides our spam and bulk verdicts for this sender. It does not fix their SPF, DKIM or DMARC.${e.ExpirationDate ? '' : ' It never expires.'}`, owner: 'Us', fix: /block/i.test(e.Action) ? 'Remove the entry if this sender is now wanted.' : 'Keep allow entries short-lived, and ask the sender to fix authentication instead.', portal: 'tabl-senders' });
    if (ip) for (const e of read(tenant, 'tablIps').value.filter(x => ipEntryMatches(x.Value, ip))) add({ side: 'Us', area: 'Tenant Allow/Block List', check: `IP addresses: ${e.Value}`, result: e.Action || '?', status: /block/i.test(e.Action) ? 'fail' : 'warn', breaks: /block/i.test(e.Action) ? `Mail from ${ip} is blocked by our Tenant Allow/Block List.` : `Mail from ${ip} skips our IP-based filtering.`, owner: 'Us', portal: 'tabl-ips' });
    for (const e of read(tenant, 'tablSpoof').value.filter(x => domainMatches(x.SpoofedUser, fromDomain) || lc(x.SpoofedUser).endsWith(`@${fromDomain}`))) {
      const infra = lc(e.SendingInfrastructure);
      const infraHit = !infra || infra === '*' || (ip && ipEntryMatches(infra.includes('/') ? infra : `${infra}/24`, ip)) || domainMatches(infra, orgDomain(mfDomain)) || infra === orgDomain(mfDomain);
      add({ side: 'Us', area: 'Tenant Allow/Block List', check: `Spoofed senders: ${e.SpoofedUser}, ${e.SendingInfrastructure}`, result: `${e.Action || '?'}${infraHit ? '' : ' (different sending infrastructure)'}`, status: /block/i.test(e.Action) ? 'fail' : infraHit ? 'info' : 'info', breaks: /block/i.test(e.Action) ? 'Spoofed mail from this pair is blocked.' : infraHit ? 'A spoof failure from this pair is delivered anyway. This is the supported way to accept a sender whose authentication we cannot get fixed.' : 'This entry is for another sending infrastructure, so it does not cover this message.', owner: 'Us', portal: 'tabl-spoof' });
    }
    for (const pol of read(tenant, 'antispam').value) {
      const allowD = list(pol.AllowedSenderDomains).filter(d => domainMatches(d, fromDomain));
      const allowA = list(pol.AllowedSenders).filter(a => addr && lc(a) === addr);
      const blockD = list(pol.BlockedSenderDomains).filter(d => domainMatches(d, fromDomain));
      const blockA = list(pol.BlockedSenders).filter(a => addr && lc(a) === addr);
      if (allowD.length || allowA.length) add({ side: 'Us', area: 'Anti-spam', check: `Allowed senders in ${pol.Name}`, result: [...allowD, ...allowA].join(', '), status: 'warn', breaks: 'Allowed sender lists in anti-spam policies skip most filtering, which is exactly what a spoofer of this domain wants. Microsoft recommends the Tenant Allow/Block List instead.', owner: 'Us', fix: 'Remove it from the anti-spam policy; use a time-limited Tenant Allow/Block List entry if needed.', portal: 'anti-spam' });
      if (blockD.length || blockA.length) add({ side: 'Us', area: 'Anti-spam', check: `Blocked senders in ${pol.Name}`, result: [...blockD, ...blockA].join(', '), status: 'fail', breaks: 'Mail from this sender is marked as spam by our anti-spam policy.', owner: 'Us', portal: 'anti-spam' });
    }
    if (ip) for (const c of read(tenant, 'connection').value) {
      const allow = list(c.IPAllowList).filter(x => ipEntryMatches(x, ip));
      const block = list(c.IPBlockList).filter(x => ipEntryMatches(x, ip));
      if (allow.length) add({ side: 'Us', area: 'Connection filter', check: `IP Allow List (${c.Name})`, result: allow.join(', '), status: 'warn', breaks: `Mail from ${ip} skips spam filtering. It is still checked for spoofing and malware.`, owner: 'Us', portal: 'anti-spam' });
      if (block.length) add({ side: 'Us', area: 'Connection filter', check: `IP Block List (${c.Name})`, result: block.join(', '), status: 'fail', breaks: `Mail from ${ip} is rejected at connection.`, owner: 'Us', portal: 'anti-spam' });
    }
    const inbound = read(tenant, 'inbound').value.filter(c => !isOff(c.Enabled));
    const hits = inbound.filter(c => list(c.SenderDomains).some(d => domainMatches(String(d).replace(/^smtp:/i, '').replace(/;\d+$/, ''), fromDomain)) || (ip && list(c.SenderIPAddresses).some(x => ipEntryMatches(x, ip))));
    for (const c of hits) {
      const ipOk = !ip || !list(c.SenderIPAddresses).length || list(c.SenderIPAddresses).some(x => ipEntryMatches(x, ip));
      if (isOn(c.RestrictDomainsToIPAddresses) && !ipOk) add({ side: 'Us', area: 'Connectors', check: `Inbound connector ${c.Name}`, result: `Requires their IPs; ${ip} is not listed`, status: 'fail', breaks: `This connector accepts ${fromDomain} only from its listed IPs, so mail from ${ip} is rejected.`, owner: 'Us', fix: `Add ${ip} to the connector's sender IP addresses if it is theirs.`, portal: 'connectors' });
      else add({ side: 'Us', area: 'Connectors', check: `Inbound connector ${c.Name}`, result: `Matches${isOn(c.RequireTls) ? ', TLS required' : ''}`, status: 'info', breaks: `Mail from them is handled by this ${c.ConnectorType || ''} connector${isOn(c.RequireTls) ? ', which rejects it without TLS' : ''}.`, owner: 'Nobody', portal: 'connectors' });
    }
    const trusted = read(tenant, 'arc').value.flatMap(a => list(a.ArcTrustedSealers)).map(lc);
    const sealedBy = (msg?.arcSealers || []).filter(s => trusted.includes(s));
    if (sealedBy.length) add({ side: 'Us', area: 'ARC', check: 'Trusted ARC sealers', result: sealedBy.join(', '), status: 'info', breaks: 'A trusted sealer handled this message, so an authentication failure caused by that hop can be overridden (compauth reason 130).', owner: 'Nobody', portal: 'email-auth' });
  }
  if (tenantRead && direction === 'out' && R) {
    const rdom = R.domain;
    const outbound = read(tenant, 'outbound').value.filter(c => !isOff(c.Enabled) && list(c.RecipientDomains).some(d => domainMatches(d, rdom)));
    for (const c of outbound) {
      const tls = String(c.TlsSettings || '');
      add({ side: 'Us', area: 'Connectors', check: `Outbound connector ${c.Name}`, result: `${isOn(c.UseMXRecord) ? 'Uses their MX' : `Smart host ${list(c.SmartHosts).join(', ')}`}, TLS ${tls || 'opportunistic'}`, status: tls && R.mx?.length && !R.mtaSts?.record && /Validation/.test(tls) ? 'info' : 'info', breaks: `Mail to ${rdom} goes through this connector, not straight to their MX${isOn(c.UseMXRecord) ? ' lookup with the connector\'s TLS rules' : ''}.${/Validation/.test(tls) ? ' It requires a valid certificate; if their certificate is wrong, mail queues.' : ''}`, owner: 'Nobody', portal: 'connectors' });
    }
    if (!outbound.length) ok('Us', 'Connectors', `Outbound connector for ${rdom}`, 'None: Exchange Online delivers to their MX directly, with TLS when they offer it (required when their MTA-STS is enforce or DANE is published).');
    const remote = read(tenant, 'remote').value.find(d => lc(d.DomainName) === rdom);
    if (remote) add({ side: 'Us', area: 'Remote domains', check: `Remote domain ${remote.Name || rdom}`, result: `Automatic forwarding ${isOff(remote.AutoForwardEnabled) ? 'off' : 'on'}, auto replies ${isOff(remote.AutoReplyEnabled) ? 'off' : 'on'}`, status: 'info', breaks: 'Our message format and forwarding settings for this domain come from this entry, not the Default one.', owner: 'Nobody', portal: 'remote-domains' });
  }

  // ---------- what our tenant decided when the message arrived (pasted header)
  if (msg?.auth && msg.receivedByMicrosoft && direction === 'in') {
    const a = msg.auth;
    if (a.spf && S?.spfForIp && a.spf.result !== S.spfForIp.result && S.spfForIp.result !== 'unknown') add({ side: 'Us', area: 'At delivery', check: 'SPF then and now', result: `Stamped ${a.spf.result}, DNS now gives ${S.spfForIp.result}`, status: 'warn', breaks: 'Their SPF record changed since the message arrived, or the IP Exchange Online evaluated was a gateway in front of us (see Our MX and Enhanced Filtering).', owner: 'Nobody' });
    for (const d of a.dkim.filter(x => x.result !== 'pass')) {
      const key = (S?.dkim || []).find(k => k.domain === lc(d.domain) && k.found && !k.revoked);
      add({ side: 'Them', area: 'At delivery', check: `DKIM ${d.domain || ''} at delivery`, result: `${d.result}${d.detail ? ` (${d.detail})` : ''}`, status: 'warn', breaks: key ? 'The key is in DNS now, so the signature was broken in transit: a forwarder, mailing list or gateway changed the message after it was signed.' : 'The signing key was missing or wrong when it arrived.', owner: key ? 'Nobody' : 'Them' });
    }
    if (a.dmarc) add({ side: 'Us', area: 'At delivery', check: 'DMARC at delivery', result: `${a.dmarc.result}${a.dmarc.action ? ` action=${a.dmarc.action}` : ''}`, status: a.dmarc.result === 'pass' || a.dmarc.result === 'bestguesspass' ? 'ok' : 'warn', breaks: a.dmarc.result === 'pass' ? 'Nothing.' : 'Our tenant recorded a DMARC failure for this message.', owner: a.dmarc.result === 'pass' ? 'Nobody' : 'Them' });
    if (a.compauth) add({ side: 'Us', area: 'At delivery', check: 'Composite authentication (compauth)', result: `${a.compauth.result}${a.compauth.reason ? ` reason ${a.compauth.reason}` : ''}`, status: a.compauth.result === 'pass' ? 'ok' : a.compauth.result === 'fail' ? 'fail' : 'info', breaks: explainCompauth(a.compauth, { dmarc: a.dmarc, arc: a.auth?.arc || a.arc }), owner: a.compauth.result === 'fail' ? 'Them' : 'Nobody' });
    if (msg.cat && msg.cat !== 'NONE') add({ side: 'Us', area: 'At delivery', check: 'Verdict (X-Forefront-Antispam-Report CAT)', result: `CAT:${msg.cat}${msg.sfv ? ` SFV:${msg.sfv}` : ''}${msg.scl ? ` SCL:${msg.scl}` : ''}`, status: /SPOOF|PHSH|MALW/.test(msg.cat) ? 'fail' : 'warn', breaks: 'This is the verdict our tenant gave the message. Message hops explains every stamp.', owner: 'Nobody', page: '#hops' });
  }

  return out.sort((x, y) => STATUS_ORDER.indexOf(x.status) - STATUS_ORDER.indexOf(y.status));
}


export function findingSummary(findings) {
  const n = s => findings.filter(f => f.status === s).length;
  const owners = o => findings.filter(f => f.owner === o && (f.status === 'fail' || f.status === 'warn')).length;
  return { fail: n('fail'), warn: n('warn'), info: n('info'), ok: n('ok'), them: owners('Them'), us: owners('Us') };
}

export function summaryLine(findings, direction) {
  const s = findingSummary(findings);
  if (!s.fail && !s.warn) return direction === 'in' ? 'Nothing here should stop their mail reaching us.' : 'Nothing here should stop our mail reaching them.';
  const who = [s.them && `${s.them} for them to fix`, s.us && `${s.us} for us to fix`].filter(Boolean).join(' and ');
  return `${s.fail} failing and ${s.warn} to check${who ? `: ${who}` : ''}.`;
}

// ---------------------------------------------------------------- the .mhtml report

const TAG = { fail: 'FAILS', warn: 'CHECK', info: 'INFO', ok: 'OK' };
const CSS = `body{font-family:"Segoe UI",-apple-system,Arial,sans-serif;color:#323130;background:#faf9f8;margin:0;padding:24px 16px;line-height:1.45;font-size:14px}
main{max-width:1100px;margin:0 auto;background:#fff;padding:24px 28px;box-shadow:0 1.6px 3.6px rgba(0,0,0,.13);border-radius:2px}
h1{font-size:24px;font-weight:600;margin:0 0 4px}h2{font-size:18px;font-weight:600;margin:28px 0 8px;padding-bottom:4px;border-bottom:1px solid #edebe9}
.meta{color:#605e5c}table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}th,td{border-bottom:1px solid #edebe9;padding:6px 8px;text-align:left;vertical-align:top}
thead th{background:#f3f2f1;font-weight:600}.tag{font-size:11px;font-weight:600;padding:1px 6px;border-radius:2px;background:#edebe9}
.tag.ok{background:#dff6dd;color:#0b5a0b}.tag.warn{background:#fff4ce;color:#5c4700}.tag.fail{background:#fde7e9;color:#a4262c}.tag.info{background:#eff6fc;color:#004578}
.outcome{border-left:6px solid #0078d4;background:#eff6fc;padding:12px 16px;margin:12px 0;font-size:16px}code,pre{font-family:Consolas,monospace;font-size:12px}pre{background:#f3f2f1;padding:8px;white-space:pre-wrap}
.foot{margin-top:28px;color:#605e5c;font-size:12px}`;

export function senderReportHtml({ direction, dns, msg, findings, generatedAt, tenantRead }) {
  const S = dns?.sending; const R = dns?.receiving;
  const rows = findings.map(f => `<tr><td><span class="tag ${f.status}">${TAG[f.status]}</span></td><td>${escapeHtml(f.side)}</td><td>${escapeHtml(f.area)}</td><td>${escapeHtml(f.check)}</td><td>${escapeHtml(f.result)}</td><td>${escapeHtml(f.breaks)}</td><td>${escapeHtml(f.owner)}</td><td>${escapeHtml(f.fix)}</td></tr>`).join('');
  const records = [
    S && ['SPF', S.mailFromSpfRecords?.[0] || '(none)'], S && ['DMARC', S.dmarc?.record ? `${S.dmarc.foundAt}: ${S.dmarc.record}` : '(none)'],
    S && ['DKIM', (S.dkim || []).map(k => `${k.selector}._domainkey.${k.domain}: ${k.found ? `${k.bits || '?'}-bit${k.revoked ? ' revoked' : ''}` : 'not found'}`).join('; ') || '(none found)'],
    S?.ptr && ['PTR', S.ptr.names.join(', ') || '(none)'], S && ['BIMI', S.bimi?.record || '(none)'],
    R && ['MX', R.nullMx ? 'Null MX' : (R.mx || []).map(m => `${m.preference} ${m.exchange}`).join(', ') || '(none)'],
    R && ['MTA-STS', R.mtaSts?.record ? `${R.mtaSts.record}${R.mtaSts.policy ? ` / mode ${R.mtaSts.policy.mode}, mx ${R.mtaSts.policy.mx.join(' ')}` : ''}` : '(none)'],
    R && ['TLS-RPT', R.tlsRpt?.record || '(none)'], R && ['DANE', (R.mx || []).filter(m => m.tlsa?.records?.length).map(m => `${m.exchange} (${m.tlsa.secure ? 'DNSSEC' : 'not validated'})`).join(', ') || '(none)'],
  ].filter(Boolean);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>DNS check</title><style>${CSS}</style></head><body><main>`
    + `<h1>DNS check: ${escapeHtml(S?.domain || '')}${R ? ` to ${escapeHtml(R.domain)}` : ''}</h1>`
    + `<p class="meta">${escapeHtml(DIRECTIONS[direction])}. ${dns?.ip ? `Sending IP ${escapeHtml(dns.ip)}. ` : ''}Generated ${escapeHtml(new Date(generatedAt).toUTCString())}. DNS read live${tenantRead ? '; our tenant settings read live' : '; our tenant settings not read'}.</p>`
    + `<div class="outcome">${escapeHtml(summaryLine(findings, direction))}</div>`
    + (msg ? `<h2>Message</h2><table><tbody><tr><th>From</th><td>${escapeHtml(msg.fromHeader || msg.from)}</td></tr><tr><th>MAIL FROM</th><td>${escapeHtml(msg.mailFrom)}</td></tr><tr><th>Subject</th><td>${escapeHtml(msg.subject)}</td></tr><tr><th>Message-ID</th><td>${escapeHtml(msg.messageId)}</td></tr></tbody></table>` : '')
    + `<h2>Findings</h2><table><thead><tr><th>Status</th><th>Side</th><th>Area</th><th>Check</th><th>Result</th><th>What breaks</th><th>Who fixes it</th><th>Fix</th></tr></thead><tbody>${rows}</tbody></table>`
    + `<h2>Records read</h2><table><tbody>${records.map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td><code>${escapeHtml(v)}</code></td></tr>`).join('')}</tbody></table>`
    + '<p class="foot">Exchange 360 DNS check. Read-only: DNS queries, one HTTPS read of the MTA-STS policy file, and Get- cmdlets in our tenant. No mail was sent and nothing was changed. IP blocklists are not checked.</p>'
    + '</main></body></html>';
}

export function senderReportMhtml(args, { boundary = `----=_SenderCheck_${Date.now().toString(36)}` } = {}) {
  const at = args.generatedAt || new Date().toISOString();
  return [
    'From: <Saved by Exchange 360>',
    `Subject: DNS check ${String(args.dns?.sending?.domain || args.dns?.receiving?.domain || '').replace(/[^\x20-\x7e]/g, '?')}`,
    `Date: ${new Date(at).toUTCString()}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/related; type="text/html"; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset="utf-8"',
    'Content-Transfer-Encoding: quoted-printable',
    'Content-Location: https://ex360.local/dns-check/report.html',
    '',
    quotedPrintable(senderReportHtml({ ...args, generatedAt: at })),
    '',
    `--${boundary}--`,
    '',
  ].join('\r\n');
}

export function senderReportFileName({ direction, dns }, at = new Date().toISOString()) {
  const d = String(dns?.sending?.domain || dns?.receiving?.domain || 'domain').replace(/[^A-Za-z0-9.-]+/g, '-').slice(0, 50);
  return `Ex360-dns-check-${direction === 'out' ? 'outgoing' : 'incoming'}-${d}-${at.slice(0, 10)}.mhtml`;
}

// ---------------------------------------------------------------- demo (fictional, tests only)

export const DEMO_HEADERS = `Received: from mail.fabrikam.example (198.51.100.24) by AM0PR01MB0001.mail.protection.outlook.com with Microsoft SMTP Server; Sat, 28 Nov 2026 14:02:11 +0000
Authentication-Results: spf=fail (sender IP is 198.51.100.24) smtp.mailfrom=bounce.fabrikam.example; dkim=pass (signature was verified) header.d=mailer.fabrikammail.example; dmarc=fail action=quarantine header.from=fabrikam.example; compauth=fail reason=000
DKIM-Signature: v=1; a=rsa-sha256; d=mailer.fabrikammail.example; s=s1; h=from:to:subject; bh=abc=; b=def=
X-Forefront-Antispam-Report: CIP:198.51.100.24;CTRY:US;LANG:en;SCL:5;SRV:;IPV:NLI;SFV:SPM;H:mail.fabrikam.example;CAT:SPOOF;SFS:;DIR:INB;
Return-Path: bounce@bounce.fabrikam.example
From: Fabrikam Invoices <invoices@fabrikam.example>
To: megan.bowen@contoso.com
Subject: Invoice 4471
Message-ID: <4471@fabrikam.example>
Date: Sat, 28 Nov 2026 14:02:09 +0000
`;

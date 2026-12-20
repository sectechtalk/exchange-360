// Troubleshoot > DNS check: the public DNS on both ends of one message, read live.
//   sending side   (the From domain and the MAIL FROM domain): SPF, does the sending IP pass it, DKIM keys,
//                  DMARC (with the organizational-domain fallback), BIMI, and reverse DNS (PTR) of the sending IP.
//   receiving side (the domain mail is delivered to): MX (and null MX), MTA-STS (the TXT record and the policy
//                  file), TLS-RPT, DNSSEC and DANE (TLSA on each MX host).
// The DNS reads are passed in (deps), so the server uses live DNS and the tests use fixed records. Read-only:
// DNS queries and one HTTPS GET of https://mta-sts.<domain>/.well-known/mta-sts.txt. Nothing is sent to anyone.
import { evaluateSpf, spfRecords, parseIp, isIp } from './spf-eval.js';
import { orgDomain } from './dmarc.js';

// Selectors tried when no message header names one. Exchange Online uses selector1 and selector2.
export const COMMON_SELECTORS = ['selector1', 'selector2', 'google', 'k1', 'k2', 's1', 's2', 'default', 'dkim', 'mail', 'smtp', 'mxvault'];
// One address inside Exchange Online's outbound range (40.107.0.0/16, from Microsoft's published endpoints), used to
// test whether "our" SPF lets Exchange Online send for us. Any Exchange Online outbound IP gives the same answer.
export const EXO_SAMPLE_IP = '40.107.22.51';
// TEST-NET-1 (RFC 5737): never a real sender, so evaluating it walks the whole record and counts every lookup.
export const WALK_IP = '192.0.2.1';

export const isDomain = v => /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i.test(String(v || '').trim().replace(/\.$/, ''));
export const isSelector = v => /^[a-z0-9][a-z0-9._-]{0,62}$/i.test(String(v || ''));
const clean = v => String(v || '').trim().toLowerCase().replace(/\.$/, '');

export function tagList(record) {
  return Object.fromEntries(String(record || '').split(';').map(p => p.trim()).filter(Boolean).map(p => {
    const i = p.indexOf('=');
    return i === -1 ? [p.toLowerCase(), ''] : [p.slice(0, i).trim().toLowerCase(), p.slice(i + 1).trim()];
  }));
}

export function parseDmarcFull(txts, foundAt, inherited) {
  const records = (txts || []).filter(t => /^v=DMARC1(\s*;|$)/i.test(String(t).trim()));
  if (!records.length) return { present: false, foundAt, inherited, count: 0 };
  const t = tagList(records[0]);
  const p = String(t.p || '').toLowerCase();
  const sp = String(t.sp || '').toLowerCase();
  return {
    present: true, foundAt, inherited, count: records.length, record: records[0],
    p, sp, applied: inherited && sp ? sp : p, pct: t.pct ? Number(t.pct) : 100,
    adkim: String(t.adkim || 'r').toLowerCase(), aspf: String(t.aspf || 'r').toLowerCase(),
    rua: t.rua || '', ruf: t.ruf || '', valid: ['none', 'quarantine', 'reject'].includes(p) && records.length === 1,
  };
}

// RSA SubjectPublicKeyInfo size to key bits: 1024 is about 162 bytes, 2048 about 294. Rounded to the usual sizes.
export function dkimKeyBits(p, k = 'rsa') {
  if (!p) return 0;
  if (/ed25519/i.test(k)) return 256;
  let bytes = 0;
  try { bytes = atob(String(p).replace(/\s+/g, '')).length; } catch { return 0; }
  const est = Math.max(0, (bytes - 38) * 8);
  return [512, 768, 1024, 1536, 2048, 3072, 4096].reduce((best, n) => (Math.abs(n - est) < Math.abs(best - est) ? n : best), 1024);
}

export function parseDkimKey(txts) {
  const record = (txts || []).map(String).find(t => /(^|;)\s*p=/i.test(t) || /^v=DKIM1/i.test(t.trim())) || '';
  if (!record) return { found: false };
  const t = tagList(record);
  const k = String(t.k || 'rsa').toLowerCase();
  const key = String(t.p || '').replace(/\s+/g, '');
  return { found: true, record, version: t.v || '', k, revoked: !key, testing: /(^|:)y(:|$)/i.test(String(t.t || '')), bits: dkimKeyBits(key, k) };
}

export function parseMtaStsPolicy(text) {
  const lines = String(text || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const out = { version: '', mode: '', mx: [], maxAge: null };
  for (const line of lines) {
    const i = line.indexOf(':');
    if (i === -1) continue;
    const key = line.slice(0, i).trim().toLowerCase();
    const value = line.slice(i + 1).trim();
    if (key === 'version') out.version = value;
    else if (key === 'mode') out.mode = value.toLowerCase();
    else if (key === 'mx') out.mx.push(value.toLowerCase());
    else if (key === 'max_age') out.maxAge = Number(value);
  }
  out.valid = out.version === 'STSv1' && ['enforce', 'testing', 'none'].includes(out.mode) && (out.mode === 'none' || out.mx.length > 0);
  return out;
}

// RFC 8461 3.2: "*.example.com" matches exactly one label in front of example.com.
export function mxMatchesPattern(host, pattern) {
  const h = clean(host); const p = clean(pattern);
  if (p.startsWith('*.')) { const rest = p.slice(2); return h.endsWith(`.${rest}`) && !h.slice(0, -rest.length - 1).includes('.'); }
  return h === p;
}

export function reverseName(ip) {
  const a = parseIp(ip);
  if (!a) return '';
  if (a.family === 4) return `${String(ip).trim().split('.').reverse().join('.')}.in-addr.arpa`;
  return `${a.value.toString(16).padStart(32, '0').split('').reverse().join('.')}.ip6.arpa`;
}

const safe = async (fn, fallback) => { try { return await fn(); } catch (err) { return { ...fallback, error: err.message || String(err) }; } };

// deps: { lookup(type, name) -> array, secure(type, name) -> { records, ad }, fetchText(url) -> string }
export async function readSenderDns({ from, mailFrom, ip, selectors = [], to }, deps) {
  const { lookup, secure, fetchText } = deps;
  const fromDomain = clean(from);
  const mfDomain = clean(mailFrom) || fromDomain;
  const toDomain = clean(to);
  const errors = [];
  if (fromDomain && !isDomain(fromDomain)) return { ok: false, message: `"${from}" is not a domain name.` };
  if (mfDomain && !isDomain(mfDomain)) return { ok: false, message: `"${mailFrom}" is not a domain name.` };
  if (toDomain && !isDomain(toDomain)) return { ok: false, message: `"${to}" is not a domain name.` };
  if (ip && !isIp(ip)) return { ok: false, message: `"${ip}" is not an IPv4 or IPv6 address.` };
  if (!fromDomain && !toDomain) return { ok: false, message: 'Enter the sending domain, the receiving domain, or both.' };
  const resolve = {
    txt: n => lookup('TXT', n), a: n => lookup('A', n), aaaa: n => lookup('AAAA', n), mx: n => lookup('MX', n),
  };
  const out = { ok: true, live: true, ip: ip || '', errors };

  if (fromDomain) {
    const org = orgDomain(fromDomain);
    const sending = { domain: fromDomain, orgDomain: org, mailFromDomain: mfDomain };
    const fromTxt = await safe(() => lookup('TXT', fromDomain), { list: [] });
    sending.spfRecords = Array.isArray(fromTxt) ? spfRecords(fromTxt) : [];
    if (!Array.isArray(fromTxt)) errors.push(`TXT ${fromDomain}: ${fromTxt.error}`);
    if (mfDomain !== fromDomain) {
      const mfTxt = await safe(() => lookup('TXT', mfDomain), { list: [] });
      sending.mailFromSpfRecords = Array.isArray(mfTxt) ? spfRecords(mfTxt) : [];
    } else sending.mailFromSpfRecords = sending.spfRecords;
    // Walk the whole MAIL FROM record once with an address that is never listed: this counts every DNS lookup.
    sending.spfWalk = await evaluateSpf(mfDomain, WALK_IP, resolve);
    if (ip) sending.spfForIp = await evaluateSpf(mfDomain, ip, resolve);
    sending.spfForExo = await evaluateSpf(mfDomain, EXO_SAMPLE_IP, resolve);

    let dmarcTxt = await safe(() => lookup('TXT', `_dmarc.${fromDomain}`), {});
    sending.dmarc = parseDmarcFull(Array.isArray(dmarcTxt) ? dmarcTxt : [], `_dmarc.${fromDomain}`, false);
    if (!sending.dmarc.present && org !== fromDomain) {
      dmarcTxt = await safe(() => lookup('TXT', `_dmarc.${org}`), {});
      const parent = parseDmarcFull(Array.isArray(dmarcTxt) ? dmarcTxt : [], `_dmarc.${org}`, true);
      if (parent.present) sending.dmarc = parent;
    }

    const wanted = [...new Map(selectors.filter(s => s && isSelector(s.selector) && isDomain(s.domain || fromDomain)).map(s => [`${s.selector}|${clean(s.domain || fromDomain)}`, { selector: s.selector, domain: clean(s.domain || fromDomain), source: 'header' }])).values()];
    const guesses = wanted.length ? [] : COMMON_SELECTORS.map(s => ({ selector: s, domain: fromDomain, source: 'guess' }));
    sending.dkimSource = wanted.length ? 'header' : 'guess';
    sending.dkim = await Promise.all([...wanted, ...guesses].map(async s => {
      const txt = await safe(() => lookup('TXT', `${s.selector}._domainkey.${s.domain}`), {});
      return { ...s, ...(Array.isArray(txt) ? parseDkimKey(txt) : { found: false, error: txt.error }) };
    }));
    if (!wanted.length) sending.dkim = sending.dkim.filter(d => d.found);

    const bimi = await safe(() => lookup('TXT', `default._bimi.${fromDomain}`), {});
    sending.bimi = { record: (Array.isArray(bimi) ? bimi : []).find(t => /^v=BIMI1/i.test(t)) || '' };

    if (ip) {
      const names = await safe(() => lookup('PTR', reverseName(ip)), {});
      const list = (Array.isArray(names) ? names : []).map(clean);
      const fam = parseIp(ip).family;
      const confirmed = [];
      for (const n of list.slice(0, 3)) {
        const back = await safe(() => lookup(fam === 4 ? 'A' : 'AAAA', n), {});
        if (Array.isArray(back) && back.some(x => parseIp(String(x))?.value === parseIp(ip).value)) confirmed.push(n);
      }
      sending.ptr = { names: list, confirmed, error: Array.isArray(names) ? '' : names.error };
    }
    out.sending = sending;
  }

  if (toDomain) {
    const receiving = { domain: toDomain };
    const mx = await safe(() => secure('MX', toDomain), { records: [], ad: false });
    const records = (mx.records || []).map(r => ({ preference: Number(r.preference ?? r.priority), exchange: clean(r.exchange) })).sort((a, b) => a.preference - b.preference);
    receiving.dnssec = Boolean(mx.ad);
    receiving.mxError = mx.error || '';
    receiving.nullMx = records.length === 1 && (records[0].exchange === '' || records[0].exchange === '.');
    receiving.mx = await Promise.all(records.filter(r => r.exchange).slice(0, 6).map(async r => {
      const a = await safe(() => lookup('A', r.exchange), {});
      const tlsa = await safe(() => secure('TLSA', `_25._tcp.${r.exchange}`), { records: [], ad: false });
      return { ...r, addresses: Array.isArray(a) ? a.length : 0, tlsa: { records: tlsa.records || [], secure: Boolean(tlsa.ad), error: tlsa.error || '' } };
    }));
    const stsTxt = await safe(() => lookup('TXT', `_mta-sts.${toDomain}`), {});
    const stsRecord = (Array.isArray(stsTxt) ? stsTxt : []).find(t => /^v=STSv1/i.test(t)) || '';
    receiving.mtaSts = { record: stsRecord, id: tagList(stsRecord).id || '' };
    if (stsRecord) {
      const url = `https://mta-sts.${toDomain}/.well-known/mta-sts.txt`;
      try {
        const text = await fetchText(url);
        receiving.mtaSts.policy = parseMtaStsPolicy(text);
        receiving.mtaSts.policyText = String(text).slice(0, 2000);
      } catch (err) { receiving.mtaSts.policyError = `${url}: ${err.message}`; }
      receiving.mtaSts.url = url;
    }
    const tls = await safe(() => lookup('TXT', `_smtp._tls.${toDomain}`), {});
    const tlsRecord = (Array.isArray(tls) ? tls : []).find(t => /^v=TLSRPTv1/i.test(t)) || '';
    receiving.tlsRpt = { record: tlsRecord, rua: tagList(tlsRecord).rua || '' };
    out.receiving = receiving;
  }
  return out;
}

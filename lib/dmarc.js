// DMARC aggregate (rua) report reader. Runs in the browser: the person drops the .xml, .xml.gz or .zip files
// their rua mailbox received, and nothing is uploaded or sent anywhere. Pure functions so tests can share them.
// Format: RFC 7489 appendix C (<feedback> with <report_metadata>, <policy_published> and <record> rows).

const tag = (xml, name) => {
  const m = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'i').exec(xml);
  return m ? m[1].trim() : '';
};
const tags = (xml, name) => {
  const out = [];
  const re = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'gi');
  let m;
  while ((m = re.exec(xml))) out.push(m[1]);
  return out;
};
const text = v => String(v || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&').trim();
const lower = v => text(v).toLowerCase();
const isoDay = secs => { const n = Number(secs); return Number.isFinite(n) && n > 0 ? new Date(n * 1000).toISOString().slice(0, 10) : ''; };

// Relaxed alignment: same organizational domain. Without the Public Suffix List this compares the last two
// labels, or the last three when the second-to-last label is short (co.uk, com.au). Strict needs an exact match.
export function orgDomain(domain) {
  const parts = lower(domain).replace(/\.$/, '').split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const take = parts[parts.length - 2].length <= 3 && parts[parts.length - 1].length === 2 ? 3 : 2;
  return parts.slice(-take).join('.');
}
export function aligned(authDomain, fromDomain, mode = 'r') {
  const a = lower(authDomain); const f = lower(fromDomain);
  if (!a || !f) return false;
  return mode === 's' ? a === f : orgDomain(a) === orgDomain(f);
}

export function parseDmarcReport(xml) {
  const source = String(xml || '');
  if (!/<feedback[\s>]/i.test(source)) throw new Error('This file is not a DMARC aggregate report (no <feedback> element).');
  const meta = tag(source, 'report_metadata');
  const pol = tag(source, 'policy_published');
  const range = tag(meta, 'date_range');
  const policy = { domain: lower(tag(pol, 'domain')), adkim: lower(tag(pol, 'adkim')) || 'r', aspf: lower(tag(pol, 'aspf')) || 'r', p: lower(tag(pol, 'p')) || 'none', sp: lower(tag(pol, 'sp')), pct: Number(text(tag(pol, 'pct'))) || 100 };
  const records = tags(source, 'record').map(rec => {
    const row = tag(rec, 'row');
    const ev = tag(row, 'policy_evaluated');
    const ids = tag(rec, 'identifiers');
    const auth = tag(rec, 'auth_results');
    const headerFrom = lower(tag(ids, 'header_from'));
    const dkim = tags(auth, 'dkim').map(d => ({ domain: lower(tag(d, 'domain')), selector: text(tag(d, 'selector')), result: lower(tag(d, 'result')) }));
    const spf = tags(auth, 'spf').map(s => ({ domain: lower(tag(s, 'domain')), result: lower(tag(s, 'result')) }));
    const dkimAligned = dkim.some(d => d.result === 'pass' && aligned(d.domain, headerFrom, policy.adkim));
    const spfAligned = spf.some(s => s.result === 'pass' && aligned(s.domain, headerFrom, policy.aspf));
    return {
      sourceIp: text(tag(row, 'source_ip')),
      count: Number(text(tag(row, 'count'))) || 0,
      disposition: lower(tag(ev, 'disposition')) || 'none',
      evaluatedDkim: lower(tag(ev, 'dkim')),
      evaluatedSpf: lower(tag(ev, 'spf')),
      reasons: tags(ev, 'reason').map(r => lower(tag(r, 'type'))).filter(Boolean),
      headerFrom,
      envelopeFrom: lower(tag(ids, 'envelope_from')),
      dkim, spf, dkimAligned, spfAligned,
      pass: dkimAligned || spfAligned || lower(tag(ev, 'dkim')) === 'pass' || lower(tag(ev, 'spf')) === 'pass',
    };
  });
  return {
    reporter: text(tag(meta, 'org_name')) || 'Unknown reporter',
    reportId: text(tag(meta, 'report_id')),
    from: isoDay(text(tag(range, 'begin'))),
    to: isoDay(text(tag(range, 'end'))),
    policy, records,
  };
}

// Combine many reports into one view: totals, one row per source IP and From domain, and plain next steps.
export function summarizeDmarc(reports = []) {
  const bySource = new Map();
  let total = 0; let passing = 0; let quarantined = 0; let rejected = 0;
  const policies = new Map();
  const reporters = new Set();
  let from = ''; let to = '';
  for (const r of reports) {
    reporters.add(r.reporter);
    if (r.policy.domain) policies.set(r.policy.domain, r.policy);
    if (r.from && (!from || r.from < from)) from = r.from;
    if (r.to && (!to || r.to > to)) to = r.to;
    for (const rec of r.records) {
      total += rec.count;
      if (rec.pass) passing += rec.count;
      if (rec.disposition === 'quarantine') quarantined += rec.count;
      if (rec.disposition === 'reject') rejected += rec.count;
      const key = `${rec.sourceIp}|${rec.headerFrom}`;
      const row = bySource.get(key) || { sourceIp: rec.sourceIp, headerFrom: rec.headerFrom, count: 0, pass: 0, dkimAligned: 0, spfAligned: 0, dispositions: {}, reporters: new Set(), dkimDomains: new Set(), spfDomains: new Set(), reasons: new Set(), authPass: 0 };
      row.count += rec.count;
      if (rec.pass) row.pass += rec.count;
      if (rec.dkimAligned) row.dkimAligned += rec.count;
      if (rec.spfAligned) row.spfAligned += rec.count;
      if ([...rec.dkim, ...rec.spf].some(x => x.result === 'pass')) row.authPass += rec.count;
      row.dispositions[rec.disposition] = (row.dispositions[rec.disposition] || 0) + rec.count;
      row.reporters.add(r.reporter);
      rec.dkim.forEach(d => d.domain && row.dkimDomains.add(`${d.domain} (${d.result || '?'})`));
      rec.spf.forEach(s => s.domain && row.spfDomains.add(`${s.domain} (${s.result || '?'})`));
      rec.reasons.forEach(x => row.reasons.add(x));
      bySource.set(key, row);
    }
  }
  const sources = [...bySource.values()].map(row => ({
    ...row,
    reporters: [...row.reporters], dkimDomains: [...row.dkimDomains], spfDomains: [...row.spfDomains], reasons: [...row.reasons],
    verdict: sourceVerdict(row),
  })).sort((a, b) => b.count - a.count);
  return { reports: reports.length, reporters: [...reporters], from, to, total, passing, failing: total - passing, quarantined, rejected, passRate: total ? Math.round((passing / total) * 1000) / 10 : 0, policies: [...policies.values()], sources, steps: nextSteps({ total, passing, sources, policies: [...policies.values()] }) };
}

export function sourceVerdict(row) {
  if (row.reasons.has?.('forwarded') || row.reasons.includes?.('forwarded')) return 'Forwarded: a forwarder broke SPF. DKIM usually survives forwarding, so make sure the original sender signs.';
  if (row.pass === row.count && row.dkimAligned === row.count) return 'Passes with aligned DKIM. Nothing to do.';
  if (row.pass === row.count) return 'Passes on aligned SPF only. Turn on DKIM signing for this sender so it survives forwarding.';
  if (row.pass === 0 && !row.authPass) return 'Fails, and nothing about it authenticated. If you do not recognize this IP, it is spoofing your domain: the policy is doing its job.';
  if (row.pass === 0) return 'Fails DMARC. If this is a service you use (a CRM, a newsletter tool, a ticketing system), add DKIM for your domain in that service, or add it to SPF and use your domain as the bounce address. If you do not use it, it is spoofing.';
  return 'Passes some of the time. Look for a second sending path from the same service that is not signed.';
}

function nextSteps({ total, passing, sources, policies }) {
  if (!total) return ['The files held no message rows.'];
  const steps = [];
  const legitFails = sources.filter(s => s.pass < s.count && s.authPass > 0);
  const rate = passing / total;
  for (const p of policies) {
    if (p.p === 'none') steps.push(`${p.domain} is at p=none: receivers report but do nothing. When every source you recognize passes, move to p=quarantine (start with pct=25 if you are cautious).`);
    else if (p.p === 'quarantine' && p.pct < 100) steps.push(`${p.domain} is at p=quarantine pct=${p.pct}. Raise pct to 100 when the reports stay clean.`);
    else if (p.p === 'quarantine') steps.push(`${p.domain} is at p=quarantine. After one to two weeks of clean reports, move to p=reject.`);
    else if (p.p === 'reject') steps.push(`${p.domain} is at p=reject, the strongest policy. Keep reading reports for new services that start sending as you.`);
    if (!p.sp && p.p !== 'none') steps.push(`${p.domain} has no sp= tag, so subdomains inherit p=${p.p}.`);
  }
  if (legitFails.length) steps.push(`${legitFails.length} source${legitFails.length === 1 ? '' : 's'} authenticate${legitFails.length === 1 ? 's' : ''} but not as your domain. Fix these before you tighten the policy: they are usually real services you pay for.`);
  steps.push(`${Math.round(rate * 1000) / 10}% of ${total.toLocaleString('en-US')} messages passed DMARC.`);
  return steps;
}

// ---------------------------------------------------------------- files: .xml, .gz and .zip

// Read a .zip in memory using its central directory. Returns entries with the raw (still compressed) bytes;
// the caller inflates method 8 with DecompressionStream('deflate-raw'). Method 0 is stored.
export function zipEntries(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 22 - 65535); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('This .zip file is damaged (no end of central directory).');
  const count = dv.getUint16(eocd + 10, true);
  let p = dv.getUint32(eocd + 16, true);
  const out = [];
  for (let n = 0; n < count; n++) {
    if (dv.getUint32(p, true) !== 0x02014b50) throw new Error('This .zip file is damaged (bad central directory).');
    const method = dv.getUint16(p + 10, true);
    const size = dv.getUint32(p + 20, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const commentLen = dv.getUint16(p + 32, true);
    const local = dv.getUint32(p + 42, true);
    const name = new TextDecoder().decode(b.subarray(p + 46, p + 46 + nameLen));
    const lNameLen = dv.getUint16(local + 26, true);
    const lExtraLen = dv.getUint16(local + 28, true);
    const start = local + 30 + lNameLen + lExtraLen;
    if (!name.endsWith('/')) out.push({ name, method, data: b.subarray(start, start + size) });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

async function inflate(data, format) {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream(format));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// One dropped file → [{ name, xml }]. Handles .xml, .gz (gzip) and .zip (stored or deflate).
export async function dmarcFileTexts(name, bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const dec = d => new TextDecoder().decode(d);
  if (b[0] === 0x1f && b[1] === 0x8b) return [{ name, xml: dec(await inflate(b, 'gzip')) }];
  if (b[0] === 0x50 && b[1] === 0x4b) {
    const out = [];
    for (const e of zipEntries(b)) {
      if (!/\.xml$/i.test(e.name)) continue;
      if (e.method === 0) out.push({ name: e.name, xml: dec(e.data) });
      else if (e.method === 8) out.push({ name: e.name, xml: dec(await inflate(e.data, 'deflate-raw')) });
      else throw new Error(`${e.name} uses a .zip compression method Ex360 cannot read (${e.method}).`);
    }
    return out;
  }
  return [{ name, xml: dec(b) }];
}

export const DMARC_SAMPLE = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata><org_name>receiver.example</org_name><email>noreply-dmarc@receiver.example</email><report_id>sample-20261127</report_id><date_range><begin>1795737600</begin><end>1795823999</end></date_range></report_metadata>
  <policy_published><domain>contoso.com</domain><adkim>r</adkim><aspf>r</aspf><p>quarantine</p><sp>quarantine</sp><pct>100</pct></policy_published>
  <record><row><source_ip>40.107.22.51</source_ip><count>412</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>contoso.com</header_from></identifiers><auth_results><dkim><domain>contoso.com</domain><result>pass</result><selector>selector1</selector></dkim><spf><domain>contoso.com</domain><result>pass</result></spf></auth_results></record>
  <record><row><source_ip>198.51.100.24</source_ip><count>37</count><policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>contoso.com</header_from></identifiers><auth_results><dkim><domain>mailer.fabrikam.example</domain><result>pass</result><selector>s1</selector></dkim><spf><domain>bounce.fabrikam.example</domain><result>pass</result></spf></auth_results></record>
  <record><row><source_ip>203.0.113.77</source_ip><count>9</count><policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>contoso.com</header_from></identifiers><auth_results><spf><domain>contoso.com</domain><result>fail</result></spf></auth_results></record>
</feedback>`;

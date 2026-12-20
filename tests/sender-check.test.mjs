// Troubleshoot > Sender check: SPF evaluation, the DNS read on both ends, the findings (incoming and outgoing),
// the header parser, the report and the page wiring.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { evaluateSpf, ipInCidr, parseIpv6, parseTerms } from '../lib/spf-eval.js';
import { readSenderDns, parseMtaStsPolicy, mxMatchesPattern, parseDkimKey, reverseName, isDomain } from '../lib/sender-dns.js';
import { parseSenderHeaders, senderFindings, findingSummary, summaryLine, senderReportMhtml, senderReportFileName, domainMatches, ipEntryMatches, planCheck, DEMO_HEADERS } from '../lib/sender-check.js';
import { demoThreat, threatCommands, isThreatArea } from '../lib/threat.js';
import { PAGES } from '../lib/pages.js';

const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
// A stand-in public key: 294 bytes, the size of a 2048-bit RSA SubjectPublicKeyInfo. Not a real key.
const KEY2048 = btoa('\0'.repeat(294));

// A small fake internet.
function zone(records) {
  const get = (type, name) => records[`${type} ${String(name).toLowerCase()}`] || [];
  return {
    resolve: { txt: n => get('TXT', n), a: n => get('A', n), aaaa: n => get('AAAA', n), mx: n => get('MX', n) },
    deps: {
      lookup: async (type, name) => get(type, name),
      secure: async (type, name) => ({ records: get(type, name), ad: Boolean(records[`AD ${String(name).toLowerCase()}`]) }),
      fetchText: async url => { const t = records[`HTTP ${url}`]; if (t == null) throw new Error('HTTP 404'); return t; },
    },
  };
}

test('IP ranges: IPv4 and IPv6 CIDR, ranges for the connection filter', () => {
  assert.ok(ipInCidr('198.51.100.24', '198.51.100.0/24'));
  assert.ok(!ipInCidr('198.51.101.24', '198.51.100.0/24'));
  assert.ok(ipInCidr('2001:db8::25', '2001:db8::/32'));
  assert.ok(!ipInCidr('2001:db9::25', '2001:db8::/32'));
  assert.equal(parseIpv6('::ffff:192.0.2.1'), (0xffffn << 32n) | (192n << 24n) | (2n << 8n) | 1n);
  assert.ok(ipEntryMatches('203.0.113.1-203.0.113.9', '203.0.113.5'));
  assert.ok(!ipEntryMatches('203.0.113.1-203.0.113.9', '203.0.113.10'));
  assert.equal(parseTerms('v=spf1 ip4:1.2.3.0/24 -all redirect=x.example')[2].modifier, 'redirect');
});

test('SPF: include chain, a/mx, redirect, hard fail, the 10-lookup limit, two records and macros', async () => {
  const z = zone({
    'TXT fabrikam.example': ['v=spf1 include:_spf.vendor.example mx -all'],
    'TXT _spf.vendor.example': ['v=spf1 ip4:198.51.100.0/24 ip6:2001:db8::/32 ~all'],
    'MX fabrikam.example': [{ exchange: 'mx.fabrikam.example' }],
    'A mx.fabrikam.example': ['203.0.113.7'],
    'TXT redir.example': ['v=spf1 redirect=fabrikam.example'],
    'TXT two.example': ['v=spf1 -all', 'v=spf1 ~all'],
    'TXT macro.example': ['v=spf1 exists:%{i}._spf.macro.example -all'],
    'TXT deep.example': [`v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:i${i}.example`).join(' ')} -all`],
    ...Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`TXT i${i}.example`, ['v=spf1 ?all']])),
  });
  const pass = await evaluateSpf('fabrikam.example', '198.51.100.24', z.resolve);
  assert.equal(pass.result, 'pass');
  assert.match(pass.mechanism, /include:_spf\.vendor\.example/);
  assert.equal((await evaluateSpf('fabrikam.example', '2001:db8::1', z.resolve)).result, 'pass');
  assert.equal((await evaluateSpf('fabrikam.example', '203.0.113.7', z.resolve)).result, 'pass');
  const fail = await evaluateSpf('fabrikam.example', '192.0.2.1', z.resolve);
  assert.equal(fail.result, 'fail');
  assert.equal(fail.lookups, 2);
  assert.equal((await evaluateSpf('redir.example', '198.51.100.24', z.resolve)).result, 'pass');
  assert.equal((await evaluateSpf('two.example', '192.0.2.1', z.resolve)).result, 'permerror');
  assert.equal((await evaluateSpf('macro.example', '192.0.2.1', z.resolve)).result, 'unknown');
  const deep = await evaluateSpf('deep.example', '192.0.2.1', z.resolve);
  assert.equal(deep.result, 'permerror');
  assert.match(deep.reason, /more than 10 DNS lookups/);
  assert.equal((await evaluateSpf('none.example', '192.0.2.1', z.resolve)).result, 'none');
});

test('MTA-STS policy, MX patterns, DKIM keys, reverse names and domain checks', () => {
  const pol = parseMtaStsPolicy('version: STSv1\nmode: enforce\nmx: *.mail.protection.outlook.com\nmax_age: 604800\n');
  assert.deepEqual([pol.valid, pol.mode, pol.mx, pol.maxAge], [true, 'enforce', ['*.mail.protection.outlook.com'], 604800]);
  assert.ok(mxMatchesPattern('contoso-com.mail.protection.outlook.com', '*.mail.protection.outlook.com'));
  assert.ok(!mxMatchesPattern('a.b.mail.protection.outlook.com', '*.mail.protection.outlook.com'));
  const k = parseDkimKey([`v=DKIM1; k=rsa; p=${KEY2048}`]);
  assert.deepEqual([k.found, k.bits, k.revoked], [true, 2048, false]);
  assert.equal(parseDkimKey(['v=DKIM1; p=']).revoked, true);
  assert.equal(reverseName('198.51.100.24'), '24.100.51.198.in-addr.arpa');
  assert.ok(reverseName('2001:db8::1').endsWith('.8.b.d.0.1.0.0.2.ip6.arpa'));
  assert.ok(isDomain('mail.fabrikam.example'));
  assert.ok(!isDomain('bad domain'));
});

const FABRIKAM = {
  'TXT fabrikam.example': ['v=spf1 include:_spf.vendor.example -all'],
  'TXT bounce.fabrikam.example': ['v=spf1 ip4:203.0.113.0/24 -all'],
  'TXT _spf.vendor.example': ['v=spf1 ip4:203.0.113.0/24 -all'],
  'TXT _dmarc.fabrikam.example': ['v=DMARC1; p=reject; rua=mailto:d@fabrikam.example'],
  'TXT s1._domainkey.mailer.fabrikammail.example': [`v=DKIM1; k=rsa; p=${KEY2048}`],
  'PTR 24.100.51.198.in-addr.arpa': ['mail.fabrikam.example'],
  'A mail.fabrikam.example': ['198.51.100.99'],
  'MX contoso.com': [{ preference: 0, exchange: 'contoso-com.mail.protection.outlook.com' }],
  'A contoso-com.mail.protection.outlook.com': ['52.101.0.1'],
  'TXT _mta-sts.contoso.com': ['v=STSv1; id=20261130'],
  'HTTP https://mta-sts.contoso.com/.well-known/mta-sts.txt': 'version: STSv1\nmode: enforce\nmx: *.mail.protection.outlook.com\nmax_age: 604800',
  'TXT _smtp._tls.contoso.com': ['v=TLSRPTv1; rua=mailto:tls@contoso.com'],
};

test('incoming: their DNS, the pasted header and our demo tenant give findings with an owner', async () => {
  const msg = parseSenderHeaders(DEMO_HEADERS);
  assert.deepEqual([msg.fromDomain, msg.mailFromDomain, msg.ip, msg.selectors[0].selector, msg.toDomain], ['fabrikam.example', 'bounce.fabrikam.example', '198.51.100.24', 's1', 'contoso.com']);
  const plan = planCheck({ direction: 'in', theirs: '', ours: 'contoso.com', ip: '', mailFrom: '', msg });
  assert.deepEqual([plan.from, plan.to, plan.mailFrom, plan.ip], ['fabrikam.example', 'contoso.com', 'bounce.fabrikam.example', '198.51.100.24']);
  const dns = await readSenderDns(plan, zone(FABRIKAM).deps);
  assert.equal(dns.ok, true);
  assert.equal(dns.sending.spfForIp.result, 'fail');
  assert.equal(dns.sending.dkim[0].bits, 2048);
  assert.deepEqual(dns.sending.ptr.confirmed, []);
  assert.equal(dns.receiving.mtaSts.policy.mode, 'enforce');
  const tenant = demoThreat('sender');
  const f = senderFindings({ direction: 'in', dns, msg, tenant });
  const find = re => f.find(x => re.test(`${x.area} ${x.check} ${x.result}`));
  assert.equal(find(/Does 198\.51\.100\.24 pass/).status, 'fail');
  assert.equal(find(/Does 198\.51\.100\.24 pass/).owner, 'Them');
  assert.equal(find(/DKIM alignment/).owner, 'Them');
  assert.equal(find(/Predicted DMARC/).status, 'fail');
  assert.equal(find(/Reverse DNS/).status, 'warn');
  assert.match(find(/honor their p=reject/).result, /Yes/);
  assert.equal(find(/IP addresses: 198\.51\.100\.0\/24/).status, 'fail');
  assert.equal(find(/Composite authentication/).status, 'fail');
  assert.equal(find(/MTA-STS policy for contoso\.com/).status, 'ok');
  assert.ok(f.every(x => ['Them', 'Us', 'Nobody'].includes(x.owner) && x.breaks && x.check && x.status));
  assert.deepEqual(f.map(x => x.status), [...f.map(x => x.status)].sort((a, b) => ['fail', 'warn', 'info', 'ok'].indexOf(a) - ['fail', 'warn', 'info', 'ok'].indexOf(b)));
  const s = findingSummary(f);
  assert.ok(s.fail > 0 && s.them > 0 && s.us > 0);
  assert.match(summaryLine(f, 'in'), /for them to fix and \d+ for us to fix/);
  // Honor DMARC off: our side owns it.
  const off = structuredClone(tenant);
  off.commands.find(c => c.name === 'antiphish').value.forEach(p => { p.HonorDmarcPolicy = false; });
  const f2 = senderFindings({ direction: 'in', dns, msg, tenant: off });
  assert.equal(f2.find(x => /honor their p=reject/.test(x.check)).owner, 'Us');
});

test('outgoing: their MX, MTA-STS that leaves an MX out, no DANE, and our DKIM signing', async () => {
  const z = zone({
    'TXT contoso.com': ['v=spf1 include:spf.protection.outlook.com -all'],
    'TXT spf.protection.outlook.com': ['v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 -all'],
    'TXT _dmarc.contoso.com': ['v=DMARC1; p=none'],
    'TXT selector1._domainkey.contoso.com': [`v=DKIM1; k=rsa; p=${KEY2048}`],
    'MX fabrikam.example': [{ preference: 10, exchange: 'mx1.fabrikam.example' }, { preference: 20, exchange: 'mx2.fabrikam.example' }],
    'A mx1.fabrikam.example': ['198.51.100.1'], 'A mx2.fabrikam.example': ['198.51.100.2'],
    'TXT _mta-sts.fabrikam.example': ['v=STSv1; id=1'],
    'HTTP https://mta-sts.fabrikam.example/.well-known/mta-sts.txt': 'version: STSv1\nmode: enforce\nmx: mx1.fabrikam.example\nmax_age: 86400',
    'TLSA _25._tcp.mx1.fabrikam.example': ['3 1 1 abcd'],
  });
  const dns = await readSenderDns(planCheck({ direction: 'out', theirs: 'fabrikam.example', ours: 'contoso.com' }), z.deps);
  const f = senderFindings({ direction: 'out', dns, tenant: demoThreat('sender') });
  const find = re => f.find(x => re.test(`${x.area} ${x.check} ${x.result}`));
  assert.equal(find(/Exchange Online's outbound servers/).status, 'ok');
  const sts = find(/MTA-STS policy for fabrikam/);
  assert.deepEqual([sts.status, sts.owner], ['fail', 'Them']);
  assert.match(sts.result, /mx2\.fabrikam\.example is not listed/);
  assert.equal(find(/DANE for fabrikam/).status, 'warn');
  assert.equal(find(/DMARC for contoso\.com/).owner, 'Us');
  assert.equal(find(/Exchange Online DKIM signing for contoso\.com/).status, 'ok');
  assert.match(find(/Outbound connector To Fabrikam/).result, /DomainValidation/);
  // Null MX
  const nul = await readSenderDns({ to: 'nomail.example' }, zone({ 'MX nomail.example': [{ preference: 0, exchange: '.' }] }).deps);
  assert.equal(senderFindings({ direction: 'out', dns: nul }).find(x => x.area === 'MX').result, 'Null MX (0 .)');
});

test('DMARC falls back to the organizational domain, and bad input is refused', async () => {
  const dns = await readSenderDns({ from: 'news.fabrikam.example' }, zone({ 'TXT _dmarc.fabrikam.example': ['v=DMARC1; p=reject; sp=quarantine'] }).deps);
  assert.deepEqual([dns.sending.dmarc.inherited, dns.sending.dmarc.applied], [true, 'quarantine']);
  assert.equal((await readSenderDns({ from: 'a b' }, zone({}).deps)).ok, false);
  assert.equal((await readSenderDns({ from: 'x.example', ip: '999.1.1.1' }, zone({}).deps)).ok, false);
  assert.equal((await readSenderDns({}, zone({}).deps)).ok, false);
});

test('tenant matching helpers and the signed-out tenant note', () => {
  assert.ok(domainMatches('*.fabrikam.example', 'mail.fabrikam.example'));
  assert.ok(domainMatches('fabrikam.example', 'fabrikam.example'));
  assert.ok(!domainMatches('fabrikam.example', 'evilfabrikam.example'));
  const f = senderFindings({ direction: 'in', dns: { sending: { domain: 'x.example', dmarc: { present: false }, spfWalk: { result: 'none', lookups: 0 }, mailFromSpfRecords: [], dkim: [] } }, tenant: { ok: false, label: 'Not signed in', message: 'Sign in.' } });
  assert.ok(f.some(x => x.area === 'Tenant' && x.result === 'Not signed in'));
});

test('the .mhtml report holds the findings and the records, and is named for the direction', async () => {
  const msg = parseSenderHeaders(DEMO_HEADERS);
  const dns = await readSenderDns(planCheck({ direction: 'in', ours: 'contoso.com', msg }), zone(FABRIKAM).deps);
  const findings = senderFindings({ direction: 'in', dns, msg, tenant: demoThreat('sender') });
  const m = senderReportMhtml({ direction: 'in', dns, msg, findings, tenantRead: true, generatedAt: '2026-11-30T05:00:00Z' });
  assert.match(m, /^From: <Saved by Exchange 360>/);
  assert.match(m, /multipart\/related/);
  assert.ok(m.replace(/=\r\n/g, '').includes('Who fixes it'));
  assert.equal(senderReportFileName({ direction: 'in', dns }, '2026-11-30T05:00:00Z'), 'Ex360-dns-check-incoming-fabrikam.example-2026-11-30.mhtml');
});

test('the tenant read is Get- only and has a demo; the page is wired, signed-out safe and gives button feedback', () => {
  assert.ok(isThreatArea('sender'));
  assert.ok(threatCommands('sender').every(c => /^Get-/.test(c)));
  assert.equal(demoThreat('sender').commands.some(c => c.name === 'audit'), false);
  const ps = read('server/Invoke-Ex360Command.ps1');
  const block = ps.slice(ps.indexOf("$area -eq 'sender'"), ps.indexOf("$area -eq 'quarantine'"));
  for (const name of ['antiphish', 'antispam', 'connection', 'tablSenders', 'tablIps', 'tablSpoof', 'inbound', 'outbound', 'accepted', 'arc', 'dkim', 'remote']) assert.ok(block.includes(`'${name}'`), name);
  assert.doesNotMatch(block, /\b(Set|New|Remove|Enable|Disable|Update|Rotate)-[A-Za-z]+/);
  assert.ok(PAGES.find(p => p.id === 'dns-check' && p.section === 'Troubleshoot'));
  const app = read('public/app.js');
  assert.match(app, /'dns-check': \(\) => renderSenderCheck\(/);
  assert.match(app, /SIGNED_OUT_VIEWS = new Set\(\[[^\]]*'dns-check'/);
  const page = read('public/sender-check-page.js');
  assert.match(page, /busy\(run, 'Checking DNS and our settings…'/);
  assert.match(page, /busy\(save, 'Building…'/);
  assert.match(page, /flash\(clear, 'Cleared'\)/);
  assert.match(page, /flash\(copy, 'Copied'\)/);
  assert.equal((page.match(/el\('button'/g) || []).length, 4, 'every button here has busy() or flash()');
  assert.doesNotMatch(page, /method:\s*'(POST|PUT|PATCH|DELETE)'/);
  const server = read('server/index.mjs');
  assert.match(server, /url\.pathname === '\/api\/sender-dns'/);
  assert.match(read('server/dns.mjs'), /redirect: 'error'/);
});

test('the page is named DNS check, and the old #sender-check link still lands on it', () => {
  const page = PAGES.find(p => p.id === 'dns-check');
  assert.equal(page.title, 'DNS check');
  assert.equal(PAGES.some(p => p.id === 'sender-check'), false);
  assert.match(read('public/index.html'), /<a href="#dns-check" data-view="dns-check" class="nav-item"><span data-nav-icon="scale"><\/span>DNS check<\/a>/);
  assert.match(read('public/app.js'), /LEGACY_VIEWS = \{[^}]*'sender-check': 'dns-check'/);
});

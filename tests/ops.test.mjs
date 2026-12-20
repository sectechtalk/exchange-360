import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { gzipSync, deflateRawSync } from 'node:zlib';
import { legacyView, ewsWords, smtpAuthWords, directSendWords, dkimKeyRows, defenderView, tablFindings, migrationUserRows, hybridView, historyRows, historicalSearchCommand, readOf, OPS_AREAS } from '../lib/ops.js';
import { DEMO_OPS } from '../lib/demo-ops.js';
import { parseDmarcReport, summarizeDmarc, dmarcFileTexts, zipEntries, aligned, orgDomain, DMARC_SAMPLE } from '../lib/dmarc.js';
import { CHANGE_TYPES, buildPlan, planMarkdown } from '../lib/change-plan.js';
import { normalizeTraceArgs, traceCommand, traceWindows } from '../lib/trace.js';
import { loadOps } from '../server/ops.mjs';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';

const root = path.resolve(import.meta.dirname, '..');
const read = f => readFileSync(path.join(root, f), 'utf8');
const NOW = Date.parse('2026-11-28T12:00:00Z');

test('every operations area has demo data and a PowerShell branch that only reads', () => {
  const ps = read('server/Invoke-Ex360Command.ps1');
  const mode = ps.slice(ps.indexOf("$Mode -eq 'ops'"), ps.indexOf("$Mode -eq 'alerts'"));
  for (const area of OPS_AREAS) {
    assert.ok(DEMO_OPS[area]?.commands?.length, `demo ${area}`);
    assert.match(mode, new RegExp(`\\$area -eq '${area}'`), `PowerShell ${area}`);
  }
  assert.doesNotMatch(mode, /\b(Set|New|Remove|Enable|Disable|Update|Start|Stop|Rotate|Resume|Complete)-[A-Za-z]+/);
  assert.match(ps.slice(ps.indexOf("$Mode -eq 'alerts'")), /Get-ProtectionAlert/);
});

test('GET /api/ops: demo answers from demo data, unknown areas are refused, signed out is Not authorized', async () => {
  const demo = await loadOps({ demo: true, area: 'defender' });
  assert.equal(demo.source, 'demo');
  assert.ok(demo.alerts.commands.length, 'defender also returns alert policies');
  assert.equal((await loadOps({ demo: true, area: 'nope' })).ok, false);
  const out = await loadOps({ demo: false, area: 'legacy' });
  assert.equal(out.bundle.ok, false);
  assert.equal(out.bundle.authorized, false);
  assert.match(read('server/index.mjs'), /url\.pathname === '\/api\/ops'/);
});

test('Legacy Protocol Retirement reads EWS, SMTP AUTH and Direct Send in plain words', () => {
  const v = legacyView(DEMO_OPS.legacy);
  assert.deepEqual(v.rows.map(r => r.area), ['EWS', 'SMTP AUTH', 'Direct Send', 'Authentication policies']);
  assert.equal(v.allowedApps.length, 2);
  assert.match(ewsWords({ EwsEnabled: null }).words, /1 October 2026/);
  assert.equal(ewsWords({ EwsEnabled: false }).risk, 'ok');
  assert.equal(ewsWords({ EwsEnabled: true }).risk, 'high');
  const smtp = smtpAuthWords({ SmtpClientAuthenticationDisabled: true }, [{ AllowBasicAuthSmtp: true }], [{ SmtpClientAuthenticationDisabled: false }]);
  assert.equal(smtp.exceptions.length, 1);
  assert.match(smtp.words, /end of December 2026/);
  assert.equal(directSendWords({ RejectDirectSend: false }).state, 'Allowed');
  assert.equal(directSendWords({}).state, 'Unknown');
});

test('a failed read is reported as failed, never as empty', () => {
  const bundle = { ok: true, commands: [{ name: 'org', ok: false, error: 'Access denied' }] };
  const r = readOf(bundle, 'org');
  assert.equal(r.ok, false);
  assert.equal(r.authorized, false);
  assert.equal(readOf({ ok: false, message: 'Not signed in' }, 'org').ok, false);
  assert.ok(!legacyView(bundle).rows.some(r => r.area === 'EWS' || r.area === 'Direct Send'), 'no EWS or Direct Send verdict from a failed read');
});

test('DKIM: 1024-bit keys, signing off and old rotations are flagged', () => {
  const rows = dkimKeyRows(DEMO_OPS.dkim.commands[0].value, NOW);
  const fab = rows.find(r => r.domain === 'fabrikam.example');
  assert.equal(fab.keySize, '1024-bit');
  assert.equal(fab.risk, 'medium');
  assert.match(fab.words, /Rotate-DkimSigningConfig -KeySize 2048/);
  assert.match(fab.words, /days ago/);
  assert.equal(rows.find(r => r.domain === 'contoso.com').risk, 'ok');
  assert.equal(dkimKeyRows([{ Domain: 'x.example', Enabled: false, Selector1KeySize: 2048 }], NOW)[0].risk, 'high');
});

test('Defender operations: never-expiring and stale allow entries, user reported settings, alert policies', () => {
  const v = defenderView(DEMO_OPS.defender, DEMO_OPS.alerts);
  assert.equal(v.tabl.length, 3);
  assert.match(v.tablFindings.join(' '), /1 allow entry never expires/);
  assert.match(v.submission.join(' '), /phish@contoso\.com/);
  assert.equal(v.restricted.value.length, 1);
  assert.equal(v.alerts.value.find(a => a.name === 'Mail flow rule changed').status, 'Off');
  assert.match(tablFindings([], NOW)[0], /empty/);
});

test('Migration users get a plain next step for failed, stalled and skipped items', () => {
  const v = migrationUserRows(DEMO_OPS.migration);
  const by = id => v.users.value.find(u => u.identity.startsWith(id));
  assert.match(by('li.chen').next, /Read the error/);
  assert.match(by('raj.patel').next, /Stalled/);
  assert.match(by('sam.ortiz').next, /14 items were skipped/);
  assert.match(by('ana.gomez').next, /Complete the batch/);
  assert.equal(v.moves.value[1].bad, 14);
});

test('Hybrid cloud side: finds the wizard object, OAuth and certificate-checked connectors', () => {
  const v = hybridView(DEMO_OPS.hybrid);
  assert.equal(v.hybrid, true);
  const check = name => v.checks.find(c => c.check === name);
  assert.match(check('Centralized mail transport').result, /Off/);
  assert.match(check('Hybrid connector TLS').result, /Certificate checks on/);
  assert.match(check('OAuth to on premises').result, /1 intra-organization connector/);
  const cloudOnly = hybridView({ ok: true, commands: [] });
  assert.equal(cloudOnly.hybrid, false);
});

test('Historical searches are listed and the command is written, never started', () => {
  assert.equal(historyRows(DEMO_OPS.history).value.length, 2);
  const cmd = historicalSearchCommand({ sender: "o'neil@contoso.com", days: 400 });
  assert.match(cmd, /^Start-HistoricalSearch /);
  assert.match(cmd, /AddDays\(-90\)/);
  assert.match(cmd, /'o''neil@contoso\.com'/);
  assert.doesNotMatch(read('server/Invoke-Ex360Command.ps1'), /Start-HistoricalSearch/);
});

test('Message trace reaches 90 days in 10-day windows', () => {
  const args = normalizeTraceArgs(n => ({ sender: 'a@contoso.com', days: '120' })[n]);
  assert.equal(Number(args.days), 90);
  assert.equal(traceWindows(90), 9);
  assert.equal(traceWindows(30), 3);
  assert.match(traceCommand({ ...args, days: '30' }), /foreach \(\$w in 0\.\.2\)/);
  assert.doesNotMatch(traceCommand({ ...args, days: '10' }), /foreach/);
  assert.match(read('server/Invoke-Ex360Command.ps1'), /AddDays\(-10\)/);
});

test('DMARC reports: parse, align, summarize and suggest the next policy step', () => {
  const r = parseDmarcReport(DMARC_SAMPLE);
  assert.equal(r.policy.p, 'quarantine');
  assert.equal(r.records.length, 3);
  const s = summarizeDmarc([r]);
  assert.equal(s.total, 458);
  assert.equal(s.passing, 412);
  assert.match(s.steps.join(' '), /p=reject/);
  assert.match(s.steps.join(' '), /1 source authenticates but not as your domain/);
  assert.equal(orgDomain('mail.contoso.co.uk'), 'contoso.co.uk');
  assert.equal(aligned('mail.contoso.com', 'contoso.com', 'r'), true);
  assert.equal(aligned('mail.contoso.com', 'contoso.com', 's'), false);
  assert.throws(() => parseDmarcReport('<html></html>'), /not a DMARC aggregate report/);
});

function zipOf(name, data, method) {
  const nameBytes = Buffer.from(name);
  const body = method === 8 ? deflateRawSync(data) : Buffer.from(data);
  const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(method, 8); local.writeUInt32LE(body.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(nameBytes.length, 26);
  const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(method, 10); central.writeUInt32LE(body.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(nameBytes.length, 28); central.writeUInt32LE(0, 42);
  const cdStart = local.length + nameBytes.length + body.length;
  const cdLen = central.length + nameBytes.length;
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10); end.writeUInt32LE(cdLen, 12); end.writeUInt32LE(cdStart, 16);
  return new Uint8Array(Buffer.concat([local, nameBytes, body, central, nameBytes, end]));
}

test('DMARC files: plain .xml, .xml.gz and .zip (stored and deflate) are read in the browser', async () => {
  const xml = Buffer.from(DMARC_SAMPLE);
  for (const [name, bytes] of [['r.xml', new Uint8Array(xml)], ['r.xml.gz', new Uint8Array(gzipSync(xml))], ['r.zip', zipOf('r.xml', xml, 8)], ['s.zip', zipOf('r.xml', xml, 0)]]) {
    const texts = await dmarcFileTexts(name, bytes);
    assert.equal(texts.length, 1, name);
    assert.equal(parseDmarcReport(texts[0].xml).records.length, 3, name);
  }
  assert.equal(zipEntries(zipOf('a.xml', xml, 0))[0].name, 'a.xml');
  assert.throws(() => zipEntries(new Uint8Array([0x50, 0x4b, 1, 2])), /damaged/);
});

test('Plan a change: every plan has snapshot, steps, verify, rollback and comms, and says Ex360 runs nothing', () => {
  assert.ok(CHANGE_TYPES.length >= 8);
  for (const t of CHANGE_TYPES) {
    const plan = buildPlan(t.id);
    for (const part of ['why', 'steps', 'verify', 'rollback', 'comms', 'before', 'after']) assert.ok(plan[part]?.length, `${t.id} ${part}`);
    const md = planMarkdown(plan);
    assert.match(md, /never runs these commands/);
    assert.match(md, /## Roll back/);
    assert.match(md, /Config snapshots/);
  }
  assert.match(planMarkdown(buildPlan('rule-new')), /-Mode AuditAndNotify/);
  assert.match(planMarkdown(buildPlan('smtp-auth-off', { keep: 'a@contoso.com, b@contoso.com' })), /'b@contoso\.com'/);
  assert.match(buildPlan('dkim-rotate').rollback[0], /cannot be undone/);
});

test('the new pages are wired: page list, rail, portals, icons, and every button gives feedback', () => {
  const html = read('public/index.html');
  const icons = read('public/360-icons.js');
  for (const id of ['legacy', 'defender-ops', 'dmarc-reports', 'plan-change']) {
    const page = PAGES.find(p => p.id === id);
    assert.ok(page, id);
    assert.match(html, new RegExp(`data-view="${id}"`));
    assert.match(icons, new RegExp(`'${page.icon}':`));
    assert.ok(portalsFor(PANE_PORTALS[id])?.links.length, `portal for ${id}`);
  }
  assert.equal(PAGES.find(p => p.id === 'defender-ops').group, undefined, 'Defender operations sits right under Threat policies, not inside its Policies or Rules groups');
  assert.equal(PAGES.find(p => p.id === 'plan-change').group, 'Auditing/Logging');
  const ops = read('public/ops-pages.js');
  const buttons = (ops.match(/el\('button'/g) || []).length;
  const fed = (ops.match(/ctx\.busy\(button|flash\(e\.currentTarget|flash\(button/g) || []).length;
  assert.equal(buttons, 6, 'a new button in ops-pages.js needs busy() or flash(), then update this count');
  assert.ok(fed >= buttons, 'every button uses busy() or flash()');
  assert.doesNotMatch(ops, /method:\s*['"](POST|PUT|PATCH|DELETE)/);
});

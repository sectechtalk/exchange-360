import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KINDS, MAP_PORTALS, MAP_SOURCES, mapCommands, shapeMap, demoMap } from '../lib/retention-map.js';
import { PAGES } from '../lib/pages.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

test('Retention and hold policies lists every kind of policy object, each with a portal', () => {
  for (const id of ['retentionPolicy', 'appPolicy', 'labelPolicy', 'autoLabelPolicy', 'label', 'adaptiveScope', 'caseHold', 'litigation', 'inPlace', 'mrmPolicy', 'mrmTag', 'setting', 'groupExpiry']) {
    const kind = KINDS.find(k => k.id === id);
    assert.ok(kind, id);
    assert.ok(MAP_PORTALS[kind.portal]?.url.startsWith('https://'), `portal for ${id}`);
  }
  assert.equal(PAGES.find(p => p.id === 'retention-map').group, 'Compliance');
});

test('every command it runs is a read', () => {
  for (const line of mapCommands()) for (const cmd of line.split(';').map(s => s.trim().split(' ')[0])) assert.match(cmd, /^(Get-|GET$)/, cmd);
  for (const s of MAP_SOURCES) assert.match(s.command, /^(Get-|GET )/, s.command);
  const ps = read('server/Invoke-Ex360Command.ps1');
  const start = ps.indexOf("$Mode -eq 'retentionmap'");
  const end = ps.indexOf("$Mode -eq 'holds'", start);
  assert.ok(start > 0 && end > start);
  assert.doesNotMatch(ps.slice(start, end), /\b(Set|New|Remove|Enable|Disable|Update|Start|Stop)-[A-Z]/);
});

test('impact is counted from the mailboxes, with organization-wide exclusions taken off', () => {
  const r = shapeMap(demoMap());
  const row = name => r.rows.find(x => x.name === name);
  const org = row('Keep all mail 7 years');
  assert.equal(org.impactedCount, 5);
  assert.match(org.impacted, /organization-wide.*1 excluded/);
  assert.equal(org.excludedNames.length, 1);
  assert.ok(!org.impactedNames.some(n => org.excludedNames.includes(n)));
  assert.equal(row('Litigation hold').impactedCount, 2);
  assert.equal(row('Contoso v. Fabrikam hold').impactedCount, 1);
  assert.ok(row('Deleted items kept less than the 14-day default'));
  assert.equal(r.mailboxCount + r.groupCount > 0, true);
  assert.ok(r.reads.every(x => x.ok));
});

test('locations no policy covers show as None, and covered ones name their policies', () => {
  const { coverage } = shapeMap(demoMap());
  const loc = name => coverage.find(c => c.location === name);
  assert.deepEqual(loc('Exchange mailboxes').policies, ['Keep all mail 7 years']);
  assert.deepEqual(loc('Exchange mailboxes').labels, ['Publish HR labels']);
  assert.deepEqual(loc('Teams chats').policies, []);
});

const withRead = (input, side, name, value) => {
  const out = structuredClone(input);
  out[side].commands = out[side].commands.map(c => (c.name === name ? value : c));
  return out;
};
const failRead = (input, side, name) => withRead(input, side, name, { name, ok: false, error: 'Access denied.' });

test('Purview not connected: every location says Not read, never None', () => {
  const input = demoMap();
  input.ipps = { ok: false, label: 'Not authorized', message: 'Compliance PowerShell is not connected.', authorized: false };
  const r = shapeMap(input);
  assert.ok(r.coverage.every(c => c.notRead));
  assert.ok(r.reads.filter(x => ['policies', 'rules', 'caseHolds', 'caseHoldRules', 'cases', 'appRules'].includes(x.id)).every(x => !x.ok));
  assert.ok(r.rows.some(x => x.kind === 'litigation'));
  assert.match(read('public/retention-map-page.js'), /c\.notRead \? 'Not read'/);
});

test('every mailbox read failed: litigation hold and policy counts say Not read, not Not used or 0', () => {
  let input = demoMap();
  for (const n of ['mailboxes', 'inactive', 'groupMailboxes']) input = failRead(input, 'exo', n);
  const r = shapeMap(input);
  const lit = r.rows.find(x => x.kind === 'litigation');
  assert.equal(lit.status, 'Not read');
  assert.equal(lit.impactedCount, null);
  assert.match(lit.impacted, /Not read/);
  const pol = r.rows.find(x => x.name === 'Keep all mail 7 years');
  assert.equal(pol.impactedCount, null);
  assert.match(pol.impacted, /Not read/);
  assert.equal(r.rows.find(x => x.name === 'Contoso v. Fabrikam hold').impactedCount, null);
});

test('a smaller mailbox read failed: counts say they are a minimum and what was not read', () => {
  const r = shapeMap(failRead(demoMap(), 'exo', 'inactive'));
  assert.match(r.rows.find(x => x.kind === 'litigation').impacted, /at least; inactive mailboxes not read/);
  assert.match(r.rows.find(x => x.name === 'Keep all mail 7 years').impacted, /at least/);
});

test('every read is listed with its result, including the dependent and smaller ones', () => {
  const ids = shapeMap(demoMap()).reads.map(x => x.id);
  for (const id of ['inactive', 'groupMailboxes', 'appRules', 'caseHoldRules', 'cases']) assert.ok(ids.includes(id), id);
  for (const id of ids) assert.ok(MAP_SOURCES.some(s => s.id === id), `source row for ${id}`);
});

test('the hold rule read failed: a hold never shows Keep everything', () => {
  const hold = shapeMap(failRead(demoMap(), 'ipps', 'caseHoldRules')).rows.find(x => x.kind === 'caseHold');
  assert.doesNotMatch(hold.action, /Keep everything/);
  assert.match(hold.action, /Not read/);
});

test('Teams and Copilot rules match their policy by GUID as well as by name', () => {
  let input = withRead(demoMap(), 'ipps', 'appPolicies', { name: 'appPolicies', ok: true, value: [{ Name: 'Teams chats 1 year', Guid: '5c1a2b3c-0000-4000-8000-000000000a01', Enabled: true, Applications: ['User:Teams'] }] });
  input = withRead(input, 'ipps', 'appRules', { name: 'appRules', ok: true, value: [{ Name: 'r', Policy: '5c1a2b3c-0000-4000-8000-000000000a01', RetentionDuration: '365', RetentionComplianceAction: 'Keep' }] });
  assert.match(shapeMap(input).rows.find(x => x.kind === 'appPolicy').action, /Keep 1 year/);
});

test('a policy that is off counts no mailboxes and no coverage; label policies are not coverage', () => {
  const input = structuredClone(demoMap());
  input.exo.commands.find(c => c.name === 'org').value[0].InPlaceHolds = [];
  for (const b of input.exo.commands.find(c => c.name === 'mailboxes').value) b.InPlaceHolds = [];
  input.ipps.commands.find(c => c.name === 'policies').value[0].Enabled = false;
  const r = shapeMap(input);
  const off = r.rows.find(x => x.name === 'Keep all mail 7 years');
  assert.equal(off.impactedCount, 0);
  assert.match(off.impacted, /off/);
  const exch = r.coverage.find(c => c.location === 'Exchange mailboxes');
  assert.deepEqual(exch.policies, []);
  assert.deepEqual(exch.labels, ['Publish HR labels']);
  assert.match(r.rows.find(x => x.name === 'Publish HR labels').impacted, /nothing is kept until an item is labelled/);
});

test('a policy read without -DistributionDetail is marked unverified, not trusted', () => {
  const input = structuredClone(demoMap());
  input.ipps.commands.find(c => c.name === 'policies').value[0].DetailError = 'Not supported.';
  const r = shapeMap(input);
  const row = r.rows.find(x => x.name === 'Keep all mail 7 years');
  assert.match(row.status, /locations unverified/);
  assert.match(row.appliesTo, /may be incomplete/);
  assert.deepEqual(r.unverified, ['Keep all mail 7 years']);
  assert.ok(r.coverage.every(c => c.unverified));
});

test('the Purview reads use -DistributionDetail, read holds by case, and keep one value per location', () => {
  const ps = read('server/Invoke-Ex360Command.ps1');
  const seg = ps.slice(ps.indexOf("$Mode -eq 'retentionmapipps'"), ps.indexOf("$Mode -eq 'holds'", ps.indexOf("$Mode -eq 'retentionmapipps'")));
  assert.match(seg, /Get-RetentionCompliancePolicy -Identity \$g -DistributionDetail/);
  assert.match(seg, /Get-AppRetentionCompliancePolicy -Identity \$g -DistributionDetail/);
  assert.match(seg, /Get-CaseHoldPolicy -Case \$c\.Identity -DistributionDetail/);
  assert.match(seg, /Get-CaseHoldRule -Policy \$h\.Guid/);
  assert.doesNotMatch(seg, /Get-CaseHoldPolicy \|/);
  assert.doesNotMatch(seg, /\$_\.Name; \$_\.DisplayName/);
  assert.match(seg, /elseif \(\$_\.Name\) \{ \$_\.Name \} elseif \(\$_\.DisplayName\)/);
});

test('the page is wired and its one button gives feedback', () => {
  assert.match(read('public/app.js'), /'retention-map': \(\) => renderRetentionMap\(opsCtx\(\)\)/);
  assert.match(read('public/index.html'), /data-view="retention-map"/);
  assert.match(read('public/retention-map-page.js'), /busy\(e\.currentTarget, 'Reading every policy…'/);
});

test('the running server answers signed out, refuses POST, and gives demo only when asked', async () => {
  const { spawn } = await import('node:child_process');
  const port = 20000 + Math.floor(Math.random() * 1000);
  const child = spawn(process.execPath, ['server/index.mjs'], { cwd: new URL('..', import.meta.url), env: { ...process.env, PORT: String(port), EX360_DEMO: '' }, stdio: 'ignore' });
  try {
    let res;
    for (let i = 0; i < 50; i += 1) { try { res = await fetch(`http://127.0.0.1:${port}/api/retention-map`); break; } catch { await new Promise(r => setTimeout(r, 100)); } }
    assert.equal(res.status, 200);
    const out = await res.json();
    assert.equal(out.signedOut, true);
    assert.equal(out.report, undefined);
    const post = await fetch(`http://127.0.0.1:${port}/api/retention-map`, { method: 'POST', headers: { 'x-ex360-request': '1' } });
    assert.equal(post.status, 405);
    const demo = await (await fetch(`http://127.0.0.1:${port}/api/retention-map?demo=1`)).json();
    assert.equal(demo.source, 'demo');
    assert.ok(demo.report.rows.length > 10);
  } finally { child.kill(); }
});

test('an off policy or hold whose ID is still on mailboxes says so, never None', () => {
  const input = structuredClone(demoMap());
  input.ipps.commands.find(c => c.name === 'policies').value[0].Enabled = false;
  input.ipps.commands.find(c => c.name === 'caseHolds').value[0].Enabled = false;
  const r = shapeMap(input);
  const pol = r.rows.find(x => x.name === 'Keep all mail 7 years');
  assert.match(pol.impacted, /^Off, but its ID is still organization-wide and on 5 mailboxes: check it in Purview/);
  assert.equal(pol.impactedCount, 5);
  const hold = r.rows.find(x => x.name === 'Contoso v. Fabrikam hold');
  assert.match(hold.impacted, /^Off, but its ID is still on 1 mailbox/);
  assert.deepEqual(r.coverage.find(c => c.location === 'Exchange mailboxes').policies, []);
});

test('policies in test mode or pending deletion are not coverage', () => {
  for (const mode of ['TestWithoutNotifications', 'PendingDeletion']) {
    const input = structuredClone(demoMap());
    input.ipps.commands.find(c => c.name === 'policies').value[0].Mode = mode;
    const r = shapeMap(input);
    assert.deepEqual(r.coverage.find(c => c.location === 'Exchange mailboxes').policies, [], mode);
    assert.match(r.rows.find(x => x.name === 'Keep all mail 7 years').impacted, new RegExp(`Not enforced \\(${mode}\\)`));
  }
});

test('the rule read failed: policy kinds are unknown, coverage and labels say Not read', () => {
  const r = shapeMap(failRead(demoMap(), 'ipps', 'rules'));
  assert.ok(r.coverage.every(c => c.notRead));
  assert.equal(r.rows.find(x => x.name === 'Publish HR labels').kindName, 'Retention or label policy (rules not read)');
  const label = r.rows.find(x => x.name === 'Unused draft label');
  assert.match(label.status, /Not read/);
  assert.doesNotMatch(label.impacted, /Nothing until published/);
});

test('the policy read failed: adaptive scopes and labels say Not read', () => {
  let input = withRead(demoMap(), 'ipps', 'scopes', { name: 'scopes', ok: true, value: [{ Name: 'Finance users', LocationType: 'User', RawQuery: "Department -eq 'Finance'" }] });
  input = failRead(input, 'ipps', 'policies');
  const r = shapeMap(input);
  assert.match(r.rows.find(x => x.name === 'Finance users').impacted, /Not read/);
  assert.match(r.rows.find(x => x.name === 'Unused draft label').status, /Not read/);
});

test('MRM and group reads failed: tags, tag counts and group expiration say Not read', () => {
  assert.match(shapeMap(failRead(demoMap(), 'exo', 'mrmPolicies')).rows.find(x => x.name === 'Deleted Items').appliesTo, /Not read/);
  assert.match(shapeMap(failRead(demoMap(), 'exo', 'mrmTags')).rows.find(x => x.name === 'Finance 2 years').action, /tag settings not read/);
  const g = shapeMap(failRead(demoMap(), 'exo', 'groupMailboxes'));
  assert.match(g.rows.find(x => x.kind === 'groupExpiry').impacted, /Not read/);
  assert.equal(g.groupCount, null);
  let input = demoMap();
  for (const n of ['mailboxes', 'inactive', 'groupMailboxes']) input = failRead(input, 'exo', n);
  assert.equal(shapeMap(input).mailboxCount, null);
  assert.match(read('public/retention-map-page.js'), /mailboxes not read/);
});

test('a refused Premium case read is listed as failed', () => {
  const r = shapeMap(failRead(demoMap(), 'ipps', 'premiumCases'));
  assert.ok(r.reads.some(x => x.id === 'premiumCases' && !x.ok));
  assert.match(read('server/Invoke-Ex360Command.ps1'), /\$premiumCases = Invoke-Read 'premiumCases' \{ Get-ComplianceCase -CaseType AdvancedEdiscovery \|/);
  const ps = read('server/Invoke-Ex360Command.ps1');
  const seg = ps.slice(ps.indexOf("$Mode -eq 'retentionmapipps'"), ps.indexOf("$Mode -eq 'holds'", ps.indexOf("$Mode -eq 'retentionmapipps'")));
  assert.doesNotMatch(seg, /SilentlyContinue/);
});

test('off items never say None when sites, failed reads or an organization-wide ID could still keep data', () => {
  // A SharePoint and OneDrive policy, and a SharePoint-only hold, both off.
  const sites = structuredClone(demoMap());
  sites.ipps.commands.find(c => c.name === 'policies').value.push({ Name: 'Sites 5 years', Guid: '7d2e4f5a-0000-4000-8000-000000000b02', Enabled: false, Mode: 'Enforce', SharePointLocation: ['All'], OneDriveLocation: ['All'] });
  sites.exo.commands.find(c => c.name === 'org').value[0].InPlaceHolds = ['mbx5c1a2b3c000040008000000000000a01:2'];
  sites.ipps.commands.find(c => c.name === 'caseHolds').value.push({ Name: 'Site hold', Guid: '5c1a2b3c-0000-4000-8000-000000000a02', Enabled: false, SharePointLocation: ['https://contoso.sharepoint.com/sites/legal'] });
  let r = shapeMap(sites);
  assert.match(r.rows.find(x => x.name === 'Sites 5 years').impacted, /not checked \(Exchange 360 reads mailboxes only\): SharePoint sites, OneDrive accounts/);
  assert.equal(r.rows.find(x => x.name === 'Sites 5 years').impactedCount, null);
  assert.match(r.rows.find(x => x.name === 'Site hold').impacted, /not checked \(Exchange 360 reads mailboxes only\): SharePoint sites/);
  for (const row of r.rows.filter(x => x.on === false)) assert.doesNotMatch(row.impacted, /^None/, row.name);

  // Organization-wide holds not read.
  const noOrg = structuredClone(demoMap());
  noOrg.ipps.commands.find(c => c.name === 'policies').value[0].Enabled = false;
  noOrg.exo.commands = noOrg.exo.commands.map(c => (c.name === 'org' ? { name: 'org', ok: false, error: 'Denied.' } : c));
  for (const b of noOrg.exo.commands.find(c => c.name === 'mailboxes').value) b.InPlaceHolds = [];
  r = shapeMap(noOrg);
  const keep = r.rows.find(x => x.name === 'Keep all mail 7 years');
  assert.match(keep.impacted, /not read: organization-wide holds/);
  assert.equal(keep.impactedCount, null);

  // ID still organization-wide although every mailbox read is excluded.
  const allOut = structuredClone(demoMap());
  allOut.ipps.commands.find(c => c.name === 'policies').value[0].Enabled = false;
  for (const b of allOut.exo.commands.find(c => c.name === 'mailboxes').value) b.InPlaceHolds = ['-mbx5c1a2b3c000040008000000000000a01'];
  for (const n of ['inactive', 'groupMailboxes']) allOut.exo.commands.find(c => c.name === n).value = [];
  r = shapeMap(allOut);
  assert.match(r.rows.find(x => x.name === 'Keep all mail 7 years').impacted, /^Off, but its ID is still organization-wide/);
});

test('rules not read: a policy of unknown kind has no mailbox count', () => {
  const row = shapeMap(failRead(demoMap(), 'ipps', 'rules')).rows.find(x => x.name === 'Publish HR labels');
  assert.equal(row.impactedCount, null);
  assert.match(row.impacted, /may be a label policy/);
});

test('an empty detailed read gives its own reason, not "refused"', () => {
  const input = structuredClone(demoMap());
  input.ipps.commands.find(c => c.name === 'policies').value[0].DetailError = 'The read with -DistributionDetail returned nothing.';
  const row = shapeMap(input).rows.find(x => x.name === 'Keep all mail 7 years');
  assert.match(row.appliesTo, /returned nothing/);
  assert.doesNotMatch(row.appliesTo, /refused/);
});

test('None only when locations are verified, mailbox-only, every read worked and no ID is found: every location type', async () => {
  const { LOCATIONS, MAILBOX_ONLY } = await import('../lib/retention-map.js');
  const offWith = (extra, edit) => {
    const input = structuredClone(demoMap());
    input.exo.commands.find(c => c.name === 'org').value[0].InPlaceHolds = [];
    for (const b of input.exo.commands.find(c => c.name === 'mailboxes').value) b.InPlaceHolds = [];
    input.ipps.commands.find(c => c.name === 'policies').value.push({ Name: 'Probe', Guid: '9a9a9a9a-0000-4000-8000-000000000c03', Enabled: false, Mode: 'Enforce', ...extra });
    if (edit) edit(input);
    return shapeMap(input).rows.find(x => x.name === 'Probe');
  };
  for (const [prop, words] of LOCATIONS) {
    const row = offWith({ [prop]: ['All'] });
    if (MAILBOX_ONLY.has(prop)) { assert.match(row.impacted, /^None while off/, prop); assert.equal(row.impactedCount, 0); }
    else { assert.doesNotMatch(row.impacted, /^None/, prop); assert.equal(row.impactedCount, null, prop); assert.ok(row.impacted.includes(words), prop); }
  }
  const scoped = offWith({ AdaptiveScopeLocation: ['Finance sites'] });
  assert.match(scoped.impacted, /not checked \(Exchange 360 reads mailboxes only\): adaptive scope Finance sites/);
  const unverified = offWith({ DetailError: 'Refused.' });
  assert.match(unverified.impacted, /its locations are unknown \(Refused\)/);
  assert.equal(unverified.impactedCount, null);
  // Off Teams/Copilot policies are never None either.
  const app = structuredClone(demoMap());
  app.ipps.commands = app.ipps.commands.map(c => (c.name === 'appPolicies' ? { name: 'appPolicies', ok: true, value: [{ Name: 'Copilot off', Guid: '9a9a9a9a-0000-4000-8000-000000000c03', Enabled: false, Applications: ['User:M365Copilot'] }] } : c));
  assert.doesNotMatch(shapeMap(app).rows.find(x => x.name === 'Copilot off').impacted, /^None/);
});

test('active mailboxes not read but the ID is on an inactive one: at least that many, and says what was not read', () => {
  const input = structuredClone(demoMap());
  input.ipps.commands.find(c => c.name === 'caseHolds').value[0].Enabled = false;
  input.exo.commands = input.exo.commands.map(c => (c.name === 'mailboxes' ? { name: 'mailboxes', ok: false, error: 'Denied.' } : c));
  input.exo.commands.find(c => c.name === 'inactive').value[0].InPlaceHolds = ['UniH9f3c1b2a00004000800000000000c001'];
  const hold = shapeMap(input).rows.find(x => x.name === 'Contoso v. Fabrikam hold');
  assert.match(hold.impacted, /^Off, but its ID is still on at least 1 mailbox: check it in Purview before relying on it\. Also: active mailboxes were not read/);
  assert.doesNotMatch(hold.impacted, /on Not read/);
});

test('an off policy or hold with no locations returned is never None', () => {
  const input = structuredClone(demoMap());
  input.exo.commands.find(c => c.name === 'org').value[0].InPlaceHolds = [];
  for (const b of input.exo.commands.find(c => c.name === 'mailboxes').value) b.InPlaceHolds = [];
  input.ipps.commands.find(c => c.name === 'policies').value.push({ Name: 'No locations', Guid: '9a9a9a9a-0000-4000-8000-000000000c03', Enabled: false, Mode: 'Enforce' });
  input.ipps.commands.find(c => c.name === 'caseHolds').value.push({ Name: 'Empty hold', Guid: '11111111-0000-4000-8000-000000000d04', Enabled: false });
  const r = shapeMap(input);
  for (const name of ['No locations', 'Empty hold']) {
    const row = r.rows.find(x => x.name === name);
    assert.doesNotMatch(row.impacted, /^None/, name);
    assert.match(row.impacted, /no locations were returned/, name);
    assert.equal(row.impactedCount, null, name);
  }
});

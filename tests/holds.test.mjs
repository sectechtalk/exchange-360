// Organization > Compliance > Holds and recovery (owner ask, 2026-11-30): every mailbox on hold and why, every place
// the data lives, findings, and recovery commands shown but never run.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS, panePortal } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';
import { decodeHold, shapeHolds, demoHolds, restoreCommands, SOURCES, PORTAL_PAGES, bytesOf, daysOf, holdsCommands, holdsHeadings } from '../lib/holds.js';

const root = path.resolve(import.meta.dirname, '..');
const read = f => readFileSync(path.join(root, f), 'utf8');
const NOW = Date.parse('2026-11-30T12:00:00Z');

test('Holds and recovery sits in Organization > Compliance after eDiscovery and Retention and hold policies, with its portals', () => {
  const ids = PAGES.map(p => p.id);
  assert.deepEqual(ids.slice(ids.indexOf('ediscovery'), ids.indexOf('ediscovery') + 3), ['ediscovery', 'retention-map', 'holds']);
  assert.equal(PAGES.find(p => p.id === 'holds').group, 'Compliance');
  assert.equal(PANE_PORTALS.holds, 'holds');
  assert.equal(panePortal('holds', 'Inactive mailboxes: 1'), 'holds-inactive');
  assert.equal(panePortal('holds', 'Deleted groups: 0'), 'holds-deleted');
  assert.equal(panePortal('holds', 'eDiscovery holds: 2'), 'holds-ediscovery');
  for (const id of ['holds', 'holds-inactive', 'holds-deleted', 'holds-ediscovery']) assert.ok(portalsFor(id).links.length, id);
  assert.match(read('public/app.js'), /holds: \(\) => renderHolds\(opsCtx\(\)\)/);
});

test('InPlaceHolds values decode to the documented hold kinds and are named from Purview', () => {
  const names = { policies: new Map([['5c1a2b3c000040008000000000000a01', { name: 'Keep 7 years' }]]), holds: new Map([['9f3c1b2a00004000800000000000c001', { name: 'Case hold', case: 'Case A' }]]) };
  const mbx = decodeHold('mbx5c1a2b3c000040008000000000000a01:2', names);
  assert.deepEqual([mbx.kind, mbx.name, mbx.action, mbx.keeps], ['Purview retention policy (Exchange)', 'Keep 7 years', 2, true]);
  assert.equal(decodeHold('mbx5c1a2b3c000040008000000000000a01:1', names).keeps, false, ':1 deletes or publishes labels, keeps nothing');
  const uni = decodeHold('UniH9f3c1b2a-0000-4000-8000-00000000c001', names);
  assert.deepEqual([uni.kind, uni.name, uni.case], ['eDiscovery case hold', 'Case hold', 'Case A']);
  assert.equal(decodeHold('-mbx5c1a2b3c000040008000000000000a01', names).excluded, true);
  assert.equal(decodeHold('grp1a0a132ee8944501a4bb6a452ec31171:3').kind, 'Purview retention policy (Microsoft 365 groups)');
  assert.equal(decodeHold('skp127d7cf1076947929bf136b7a2a8c36f:1').kind, 'Purview retention policy (Teams or Skype chats)');
  assert.equal(decodeHold('cld1234').kind, 'Cloud attachment hold');
  assert.equal(decodeHold('c0ba3ce811b6432a8751430937152491').kind, 'In-Place Hold (retired eDiscovery)');
});

test('sizes and durations from Exchange text', () => {
  assert.equal(bytesOf('1.2 GB (1,288,490,188 bytes)'), 1288490188);
  assert.equal(daysOf('14.00:00:00'), 14);
  assert.equal(daysOf('Unlimited'), null);
  assert.equal(daysOf('2555'), 2555);
});

test('the demo report: every state, organization-wide holds, exclusions and the findings that matter', () => {
  const r = shapeHolds({ ...demoHolds(NOW), now: NOW });
  const by = name => r.rows.find(x => x.displayName === name);
  assert.equal(by('Lee Gu').state, 'inactive');
  assert.equal(by('Johanna Lorenz').state, 'softDeleted');
  assert.equal(by('Johanna Lorenz').daysLeft, 5);
  assert.equal(by('Johanna Lorenz').orgHolds.length, 0, 'organization-wide holds are not counted for a soft-deleted mailbox');
  assert.equal(by('Project Falcon').state, 'group');
  assert.deepEqual(by('Project Falcon').orgHolds.map(h => h.name), ['Groups 3 years'], 'groups get only grp holds');
  assert.deepEqual(by('Megan Bowen').holds.map(h => h.name), ['Contoso v. Fabrikam hold']);
  assert.equal(by('Sales').orgHolds.length, 0, 'excluded from the organization-wide policy');
  assert.equal(by('Sales').onHold, false);
  assert.equal(by('Megan Bowen').folders.parts.find(p => p.name === 'DiscoveryHolds').items, 49000);
  const titles = r.findings.map(f => `${f.severity}: ${f.title}`);
  assert.equal(r.findings[0].severity, 'high');
  assert.match(titles[0], /Johanna Lorenz: deleted 25 days ago with no hold/);
  assert.ok(titles.some(t => /Isaiah Langer: inactive, kept only by an organization-wide retention policy/.test(t)));
  assert.ok(titles.some(t => /Alex Wilber: Recoverable Items 90% full/.test(t)));
  assert.ok(titles.some(t => /Delay hold on 1 mailbox/.test(t)));
  assert.ok(titles.some(t => /distribution Pending/.test(t)));
  assert.ok(titles.some(t => /Temp Contractor: deleted user with no mailbox found/.test(t)));
  assert.equal(r.deletedUsers.find(u => u.name === 'Johanna Lorenz').mailbox, 'softDeleted');
  assert.ok(r.reads.every(x => x.ok));
});

test('a refused Purview read leaves holds unnamed and says so, instead of hiding them', () => {
  const d = demoHolds(NOW);
  const r = shapeHolds({ exo: d.exo, ipps: { ok: false, authorized: false, label: 'Not authorized', message: 'No compliance token.' }, graph: d.graph, now: NOW });
  assert.equal(r.rows.find(x => x.displayName === 'Megan Bowen').holds[0].name, '');
  assert.ok(r.findings.some(f => /could not be named/.test(f.title)));
  assert.equal(r.reads.find(x => x.id === 'retentionPolicies').ok, false);
  assert.match(r.reads.find(x => x.id === 'retentionPolicies').error, /No compliance token/);
});

test('every place the data lives is listed, with a command and a portal page', () => {
  for (const id of ['mailboxes', 'groupMailboxes', 'inactive', 'softDeleted', 'org', 'stats', 'recoverable', 'restores', 'retentionPolicies', 'retentionRules', 'caseHolds', 'caseHoldRules', 'cases', 'labels', 'deletedUsers', 'deletedGroups', 'items', 'archive', 'holdChanges', 'holdRemovals']) {
    const s = SOURCES.find(x => x.id === id);
    assert.ok(s, id);
    assert.ok(s.command && s.where && s.tells, id);
    assert.ok(PORTAL_PAGES[s.portal], `${id} portal`);
  }
  assert.ok(holdsCommands().includes('Get-Mailbox -InactiveMailboxOnly -ResultSize Unlimited'));
  // Portal facts opened live on 2026-11-30.
  assert.equal(PORTAL_PAGES.inactive.columns, 'Name, Email address, Inactive since');
  assert.equal(PORTAL_PAGES.holdReport.columns, 'Case name, Hold name, Location, Location type, Policy status, Location error');
  assert.equal(PORTAL_PAGES.deletedUsers.columns, 'Display name, Username, Deleted on');
});

test('recovery commands are shown per state and marked when they change the tenant', () => {
  const inactive = restoreCommands({ state: 'inactive', exchangeGuid: 'g1', displayName: 'Lee Gu' });
  assert.ok(inactive.some(c => c.kind === 'change' && /^New-Mailbox -InactiveMailbox 'g1'/.test(c.command)));
  assert.ok(inactive.some(c => c.kind === 'change' && /^New-MailboxRestoreRequest -SourceMailbox 'g1'/.test(c.command)));
  const soft = restoreCommands({ state: 'softDeleted', exchangeGuid: 'g2', displayName: 'J' });
  assert.ok(soft.some(c => /Deleted users/.test(c.command)));
  const active = restoreCommands({ state: 'active', email: 'a@contoso.com' });
  assert.ok(active.some(c => c.kind === 'read' && /FolderScope RecoverableItems/.test(c.command)));
  assert.ok(active.some(c => c.kind === 'change' && /^Restore-RecoverableItems/.test(c.command)));
});

test('the reads are Get- only, and the server never runs a restore', () => {
  const ps = read('server/Invoke-Ex360Command.ps1');
  const exo = ps.slice(ps.indexOf("$Mode -eq 'holds'"), ps.indexOf("$Mode -eq 'holdsipps'"));
  const ipps = ps.slice(ps.indexOf("$Mode -eq 'holdsipps'"), ps.indexOf("$Mode -eq 'queue'"));
  for (const cmd of ['Get-Mailbox -ResultSize Unlimited', 'Get-Mailbox -GroupMailbox', 'Get-Mailbox -InactiveMailboxOnly', 'Get-Mailbox -SoftDeletedMailbox', 'Get-OrganizationConfig', 'Get-MailboxRestoreRequest', 'Get-MailboxStatistics', "FolderScope = 'RecoverableItems'", 'IncludeSoftDeletedRecipients']) assert.ok(exo.includes(cmd), cmd);
  for (const cmd of ['Get-RetentionCompliancePolicy', 'Get-RetentionComplianceRule', 'Get-CaseHoldPolicy', 'Get-CaseHoldRule', 'Get-ComplianceCase', 'Get-ComplianceTag']) assert.ok(ipps.includes(cmd), cmd);
  for (const block of [exo, ipps]) { assert.doesNotMatch(block, /\b(Set|New|Remove|Restore|Undo|Enable|Disable|Update)-[A-Za-z]+/); assert.doesNotMatch(block, /Invoke-HoldRemovalAction/); }
  assert.match(ps, /if \(\$Mode -in 'ipps', 'govern', 'alerts', 'dlpclassify', 'dlptypes', 'holdsipps', 'retentionmapipps'\)/);
  const server = read('server/index.mjs');
  assert.match(server, /url\.pathname === '\/api\/holds'/);
  assert.match(server, /mode: 'holds'/);
  assert.match(server, /mode: 'holdsipps'/);
  assert.doesNotMatch(server, /Restore-RecoverableItems|New-MailboxRestoreRequest|InactiveMailbox/);
});

test('the page: busy feedback on Run, copy buttons flash, every value says where it came from', () => {
  const page = read('public/holds-page.js');
  assert.match(page, /busy\(e\.currentTarget, 'Reading every hold location…'/);
  assert.match(page, /flash\(b, 'Copied'\)/);
  assert.equal((page.match(/el\('button'/g) || []).length, 2, 'Run and Copy only');
  assert.match(page, /'Every value and where it came from'/);
  assert.match(page, /h2\('Where this data lives'\)/);
  assert.match(page, /Ex360 never runs this/);
  assert.doesNotMatch(page, /method:/);
});

test('/api/holds: signed out says so, demo returns the shaped report', async () => {
  const { spawn } = await import('node:child_process');
  const port = 18000 + Math.floor(Math.random() * 1000);
  const child = spawn(process.execPath, ['server/index.mjs'], { cwd: root, env: { ...process.env, PORT: String(port), EX360_DEMO: '' }, stdio: 'ignore' });
  try {
    let res;
    for (let i = 0; i < 50; i += 1) { try { res = await fetch(`http://127.0.0.1:${port}/api/holds`); break; } catch { await new Promise(r => setTimeout(r, 100)); } }
    const signedOut = await res.json();
    assert.equal(signedOut.ok, false);
    assert.ok(signedOut.query.commands.length > 10);
    const demo = await (await fetch(`http://127.0.0.1:${port}/api/holds?demo=1`)).json();
    assert.equal(demo.source, 'demo');
    assert.ok(demo.report.rows.length >= 8);
  } finally { child.kill(); }
});

test('Recoverable Items subfolders: a chosen limit, a fixed order known ahead of time, and skipped mailboxes by name', async () => {
  const { FOLDER_CHOICES, FOLDER_ORDER, folderLimit } = await import('../lib/holds.js');
  assert.deepEqual(FOLDER_CHOICES.map(c => c.value), [250, 500, 1000, 10000]);
  assert.equal(folderLimit('1000'), 1000);
  assert.equal(folderLimit('99999'), 250, 'anything else falls back to the default');
  assert.match(FOLDER_ORDER.join(' '), /Inactive mailboxes first[\s\S]*on a hold[\s\S]*every other mailbox[\s\S]*largest Recoverable Items/);
  const r = shapeHolds({ ...demoHolds(NOW), now: NOW });
  assert.deepEqual(r.rows.filter(x => x.folderStatus === 'skipped').map(x => x.displayName), ['Sales', 'Diego Siciliani']);
  assert.equal(r.plan.total, 6);
  const ps = read('server/Invoke-Ex360Command.ps1');
  assert.match(ps, /Get-EXOMailboxStatistics -ErrorAction Stop/, 'statistics for every active mailbox in one pipeline');
  assert.match(ps, /Sort-Object Tier, @\{ e = \{ -1 \* \[double\]\$_\.Size \} \}/);
  assert.match(ps, /\$out\.recoverablePlan = /);
  assert.match(read('server/index.mjs'), /const limit = folderLimit\(url\.searchParams\.get\('folders'\)\)/);
  const page = read('public/holds-page.js');
  assert.match(page, /\/api\/holds\?folders=\$\{view\.folders\}/);
  assert.match(page, /Skipped: \$\{skipped\.length\}/);
});

const holdsWith = (name, value) => {
  const d = structuredClone(demoHolds(NOW));
  d.ipps.commands = d.ipps.commands.map(c => (c.name === name ? value(c) : c));
  return shapeHolds({ ...d, now: NOW });
};

test('the Purview half reads holds by case with -DistributionDetail, rules by hold, one value per location', () => {
  const ps = read('server/Invoke-Ex360Command.ps1');
  const start = ps.indexOf("$Mode -eq 'holdsipps'");
  const seg = ps.slice(start, ps.indexOf("$Mode -eq 'queue'", start));
  assert.match(seg, /Get-RetentionCompliancePolicy -Identity \(\[string\]\$p\.Guid\) -DistributionDetail/);
  assert.match(seg, /Get-CaseHoldPolicy -Case \$c\.Identity -DistributionDetail/);
  assert.match(seg, /Get-CaseHoldRule -Policy \$h\.Guid/);
  assert.doesNotMatch(seg, /Get-CaseHoldPolicy \|/);
  assert.doesNotMatch(seg, /Get-CaseHoldRule \|/);
  assert.doesNotMatch(seg, /\$_\.Name; \$_\.DisplayName/);
});

test('a failed hold rule read shows Not read for the query, never Everything', () => {
  const r = holdsWith('caseHoldRules', () => ({ name: 'caseHoldRules', ok: false, error: 'Denied.' }));
  assert.equal(r.caseHolds[0].queryRead, false);
  assert.ok(r.reads.some(x => x.id === 'caseHoldRules' && !x.ok));
  assert.match(read('public/holds-page.js'), /!h\.queryRead \? 'Not read: the hold rule read failed'/);
});

test('a hold rule that names its policy by GUID still gives the query', () => {
  const r = holdsWith('caseHoldRules', c => ({ ...c, value: [{ Policy: '9f3c1b2a-0000-4000-8000-00000000c001', ContentMatchQuery: 'subject:merger' }] }));
  assert.equal(r.caseHolds[0].query, 'subject:merger');
});

test('a failed eDiscovery hold read is listed as failed and the page says Not read, not No eDiscovery holds', () => {
  const r = holdsWith('caseHolds', () => ({ name: 'caseHolds', ok: false, error: 'eDiscovery cases were not read.' }));
  assert.ok(r.reads.some(x => x.id === 'caseHolds' && !x.ok && /cases were not read/.test(x.error)));
  assert.equal(holdsHeadings(r, true).caseHolds, 'Not read');
  assert.match(read('public/holds-page.js'), /holdsNotRead \? notReadWords\(/);
});

test('a policy read without -DistributionDetail is flagged as locations unverified', () => {
  const r = holdsWith('retentionPolicies', c => ({ ...c, value: c.value.map((p, i) => (i === 0 ? { ...p, DetailError: 'Refused.' } : p)) }));
  assert.ok(r.policies[0].detailError);
  assert.ok(r.findings.some(f => /Locations unverified/.test(f.title || f.text || JSON.stringify(f))));
});

test('a refused Premium case read is its own failed read, not hidden', () => {
  const r = holdsWith('premiumCases', () => ({ name: 'premiumCases', ok: false, error: 'Not licensed.' }));
  assert.ok(r.reads.some(x => x.id === 'premiumCases' && !x.ok));
  const ps = read('server/Invoke-Ex360Command.ps1');
  const seg = ps.slice(ps.indexOf("$Mode -eq 'holdsipps'"), ps.indexOf("$Mode -eq 'queue'", ps.indexOf("$Mode -eq 'holdsipps'")));
  assert.doesNotMatch(seg, /SilentlyContinue/);
  assert.match(seg, /returned nothing/);
});

test('a failed Premium case read: the page says some cases were not read, never No eDiscovery holds', () => {
  const r = holdsWith('premiumCases', () => ({ name: 'premiumCases', ok: false, error: 'Not licensed.' }));
  assert.match(holdsHeadings(r, true).caseHolds, /^at least \d+ \(some cases not read\)$/);
  assert.match(read('public/holds-page.js'), /caseGap\.length \? 'None listed, but some cases were not read/);
});

test('every pane heading says Not read for its failed read, never 0', () => {
  const cases = [
    ['retentionPolicies', 'policies'], ['caseHolds', 'caseHolds'], ['cases', 'caseHolds'], ['org', 'org'], ['restores', 'restores'],
  ];
  for (const [id, head] of cases) {
    const d = structuredClone(demoHolds(NOW));
    for (const part of [d.ipps, d.exo]) if (part?.commands) part.commands = part.commands.map(c => (c.name === id ? { name: id, ok: false, error: 'Denied.' } : c));
    const h = holdsHeadings(shapeHolds({ ...d, now: NOW }), true);
    assert.equal(h[head], 'Not read', `${id} -> ${head}`);
  }
  const good = holdsHeadings(shapeHolds({ ...demoHolds(NOW), now: NOW }), true);
  for (const head of ['policies', 'caseHolds', 'org', 'restores', 'deletedGroups']) assert.match(good[head], /^\d+$/, head);
});

test('with Purview not connected, the Purview headings say Not read, not "at least 0" or 0', () => {
  const r = shapeHolds({ ...demoHolds(NOW), ipps: null, now: NOW });
  const h = holdsHeadings(r, { label: 'Purview not read', message: 'Compliance PowerShell is not connected.' });
  assert.equal(h.policies, 'Not read');
  assert.equal(h.caseHolds, 'Not read');
  assert.match(h.org, /^\d+$/);
});

test('a failed retention settings read shows Not read in Keep, not a dash', () => {
  const r = holdsWith('retentionRules', () => ({ name: 'retentionRules', ok: false, error: 'Denied.' }));
  assert.ok(r.policies.every(p => p.rulesRead === false));
  assert.match(read('public/holds-page.js'), /x\.rulesRead === false \? 'Not read: the retention settings read failed'/);
});

test('holds with unverified locations are marked in the eDiscovery table, and an empty detailed read is not called refused', () => {
  assert.match(read('public/holds-page.js'), /h\.detailError \? ' \(locations unverified\)'/);
  const empty = holdsWith('retentionPolicies', c => ({ ...c, value: c.value.map((p, i) => (i === 0 ? { ...p, DetailError: 'The read with -DistributionDetail returned nothing.' } : p)) }));
  const f = empty.findings.find(x => /Locations unverified/.test(JSON.stringify(x)));
  assert.ok(f);
  assert.doesNotMatch(JSON.stringify(f), /refused/);
  assert.match(JSON.stringify(f), /returned nothing/);
});

test('each eDiscovery hold carries its case type: standard or Premium', () => {
  const d = structuredClone(demoHolds(NOW));
  d.ipps.commands = d.ipps.commands.map(c => {
    if (c.name === 'cases') return { ...c, value: [{ Name: 'Std case', Identity: 'case-s', Status: 'Active', CaseType: 'eDiscovery' }] };
    if (c.name === 'premiumCases') return { ...c, value: [{ Name: 'Prem case', Identity: 'case-p', Status: 'Active', CaseType: 'AdvancedEdiscovery' }] };
    if (c.name === 'caseHolds') return { ...c, value: [{ Name: 'S', Guid: 'hold-a1', CaseId: 'case-s', Enabled: true }, { Name: 'P', Guid: 'hold-a2', CaseId: 'case-p', Enabled: true }, { Name: 'X', Guid: 'hold-a3', CaseId: 'case-gone', CaseSource: 'premium', Enabled: true }] };
    return c;
  });
  const r = shapeHolds({ ...d, now: NOW });
  assert.deepEqual(r.caseHolds.map(h => [h.name, h.caseType]), [['S', 'standard'], ['P', 'premium'], ['X', 'premium']]);
});

test('mailbox and Entra reads: a failed read says Not read in the heading and the section, and the mailbox list says at least N', () => {
  for (const [id, head] of [['inactive', 'inactive'], ['softDeleted', 'softDeleted'], ['deletedUsers', 'deletedUsers'], ['deletedGroups', 'deletedGroups']]) {
    const d = structuredClone(demoHolds(NOW));
    for (const part of [d.exo]) part.commands = part.commands.map(c => (c.name === id ? { name: id, ok: false, error: 'Denied.' } : c));
    if (id === 'deletedUsers' || id === 'deletedGroups') d.graph = { ...d.graph, [id]: { ok: false, message: 'Denied.' } };
    const r = shapeHolds({ ...d, now: NOW });
    assert.ok(r.reads.some(x => x.id === id && !x.ok), `${id} failed`);
    const h = holdsHeadings(r, true);
    assert.equal(h[head], 'Not read', id);
    assert.equal(h.notReadWhy(id), 'Not read: Denied.');
    if (id !== 'deletedUsers' && id !== 'deletedGroups') assert.match(h.mailboxes, /^at least \d+ \(some mailbox reads failed\)$/, id);
  }
  const good = holdsHeadings(shapeHolds({ ...demoHolds(NOW), now: NOW }), true);
  for (const head of ['mailboxes', 'inactive', 'softDeleted', 'deletedUsers']) assert.match(good[head], /^\d+$/, head);
  const page = read('public/holds-page.js');
  for (const id of ['inactive', 'softDeleted', 'deletedUsers', 'deletedGroups']) assert.match(page, new RegExp(`notRead\\('${id}'\\) \\? `), id);
  for (const head of ['mailboxes', 'inactive', 'deletedUsers', 'softDeleted']) assert.match(page, new RegExp(`heads\\.${head}`), head);
});

// Recovery answers when a read failed (review of PR #99): never "gone" or "no hold" without the reads that prove it.
const failExo = (...ids) => { const d = structuredClone(demoHolds(NOW)); d.exo.commands = d.exo.commands.map(c => (ids.includes(c.name) ? { name: c.name, ok: false, error: 'Denied.' } : c)); return shapeHolds({ ...d, now: NOW }); };

test('a deleted user is "mailbox not checked", never "None found", when any mailbox read it needs failed', async () => {
  const { holdWords } = await import('../lib/holds.js');
  const good = shapeHolds({ ...demoHolds(NOW), now: NOW });
  const target = good.deletedUsers.find(u => u.mailbox === 'softDeleted' || u.mailbox === 'inactive');
  assert.ok(target, 'demo has a deleted user with a soft-deleted or inactive mailbox');
  for (const id of ['softDeleted', 'inactive', 'mailboxes']) {
    const r = failExo(id);
    for (const u of r.deletedUsers) assert.notEqual(u.mailbox, 'none', `${id}: ${u.name}`);
    const unmatched = r.deletedUsers.filter(u => u.mailbox === 'notChecked');
    for (const u of unmatched) {
      assert.deepEqual(u.notRead, [id]);
      const f = r.findings.find(x => x.title === `${u.name}: deleted user, mailbox not checked`);
      assert.ok(f, `${id}: finding for ${u.name}`);
      if (u.daysLeft != null && u.daysLeft <= 7) assert.equal(f.severity, 'high');
      assert.match(f.detail, new RegExp(`reads failed: ${id}`));
    }
    assert.ok(!r.findings.some(x => /deleted user with no mailbox found/.test(x.title)), id);
  }
  const both = failExo('softDeleted', 'inactive');
  const u = both.deletedUsers.find(x => x.id === target.id);
  assert.equal(u.mailbox, 'notChecked');
  assert.match(read('public/holds-page.js'), /u\.mailbox === 'notChecked' \? `Not checked/);
  assert.equal(typeof holdWords, 'function');
});

test('organization-wide holds not read: no "no hold" or "Nothing that keeps content"; known holds still show', async () => {
  const { holdWords } = await import('../lib/holds.js');
  const good = shapeHolds({ ...demoHolds(NOW), now: NOW });
  const r = failExo('org');
  // Mailboxes with a hold of their own are still on hold.
  for (const row of r.rows.filter(x => x.litigation || x.holds.some(h => h.keeps))) { assert.equal(row.onHold, true, row.displayName); assert.equal(holdWords(row), 'Yes'); }
  // Mailboxes that only an organization-wide hold kept are unknown, not "No".
  const orgOnly = good.rows.filter(x => x.onHold && !x.litigation && !x.holds.some(h => h.keeps) && !x.tagHold && !x.delayHold && !x.delayReleaseHold).map(x => x.displayName);
  assert.ok(orgOnly.length, 'demo has a mailbox kept only by an organization-wide hold');
  for (const name of orgOnly) { const row = r.rows.find(x => x.displayName === name); assert.equal(row.holdUnknown, true, name); assert.equal(holdWords(row), 'Unknown: organization-wide holds not read'); }
  assert.ok(!r.rows.some(x => !x.onHold && !x.holdUnknown), 'nothing is "No" without the organization-wide read');
  // Findings: no false HIGH "no hold that keeps content", no "with no hold" list; an unknown finding instead.
  assert.ok(!r.findings.some(f => /inactive mailbox with no hold that keeps content/.test(f.title)), JSON.stringify(r.findings.map(f => f.title)));
  assert.ok(!r.findings.some(f => /with no hold$/.test(f.title)));
  assert.ok(r.findings.some(f => /hold status unknown/i.test(f.title)));
  for (const f of r.findings.filter(x => /: deleted .*hold status unknown/.test(x.title))) assert.match(f.detail, /Treat the deadline as real/);
  const { keptByWords } = await import('../lib/holds.js');
  for (const name of orgOnly) assert.equal(keptByWords(r.rows.find(x => x.displayName === name)), 'organization-wide holds not read');
  const page = read('public/holds-page.js');
  assert.equal((page.match(/holdWords\(/g) || []).length, 3, 'every On hold cell');
  // Saved runs keep the unknown status and do not count it as on hold.
  const { summarizeRun } = await import('../lib/holds-runs.js');
  const run = summarizeRun(r, { at: '2026-11-30T06:00:00Z' });
  assert.equal(run.counts.holdUnknown, r.rows.filter(x => x.holdUnknown).length);
  assert.equal(run.counts.onHold, r.rows.filter(x => x.onHold).length, "unknown is not counted as on hold");
  for (const name of orgOnly) assert.equal(Object.values(run.mailboxes).find(m => m.name === name).holdUnknown, true);
});

// ---- Review of PR #99, round 5: what keeps a mailbox when organization-wide holds were not read; recovery commands.
const withIsaiah = (extra, failOrg) => {
  const d = structuredClone(demoHolds(NOW));
  d.exo.commands = d.exo.commands.map(c => {
    if (c.name === 'inactive') return { ...c, value: c.value.map(m => (m.DisplayName === 'Isaiah Langer' ? { ...m, ...extra } : m)) };
    if (failOrg && c.name === 'org') return { name: 'org', ok: false, error: 'Denied.' };
    return c;
  });
  const r = shapeHolds({ ...d, now: NOW });
  return { r, row: r.rows.find(x => x.displayName === 'Isaiah Langer'), finds: r.findings.filter(f => f.title.startsWith('Isaiah Langer')) };
};

test('an inactive mailbox with its own delay, delay release or label hold: never "no hold that keeps content" when org fails', async () => {
  const { keptByWords, holdsNote, holdWords } = await import('../lib/holds.js');
  for (const extra of [{ DelayHoldApplied: true }, { DelayReleaseHoldApplied: true }, { ComplianceTagHoldApplied: true }]) {
    const key = Object.keys(extra)[0];
    const bad = withIsaiah(extra, true);
    assert.equal(bad.row.onHold, true, key);
    assert.equal(holdWords(bad.row), 'Yes', key);
    assert.ok(!bad.finds.some(f => /no hold that keeps content|only/i.test(f.title)), `${key}: ${bad.finds.map(f => f.title)}`);
    assert.ok(bad.finds.some(f => f.title === 'Isaiah Langer: inactive mailbox, organization-wide holds not read'), key);
    assert.match(keptByWords(bad.row), /organization-wide holds not read$/, key);
    assert.match(keptByWords(bad.row), key === 'ComplianceTagHoldApplied' ? /Retention label hold \(keeps labelled items only\)/ : /Delay hold/, key);
    assert.match(holdsNote(bad.row), /Organization-wide holds were not read, so one may still apply\.$/, key);
    // With org read, the organization-wide policy is named again.
    const good = withIsaiah(extra, false);
    assert.match(keptByWords(good.row), /Keep all mail 7 years \(organization-wide\)/, key);
    assert.doesNotMatch(keptByWords(good.row), /not read/, key);
  }
});

test('a label hold: on hold, keeps labelled items only, may stay set after the last one; never "nothing keeps it"', async () => {
  const { keptByWords, LABEL_HOLD_WORDS, holdsNote, holdWords } = await import('../lib/holds.js');
  const d = structuredClone(demoHolds(NOW));
  d.exo.commands = d.exo.commands.map(c => {
    if (c.name === 'inactive') return { ...c, value: c.value.map(m => (m.DisplayName === 'Isaiah Langer' ? { ...m, ComplianceTagHoldApplied: true } : m)) };
    if (c.name === 'org') return { ...c, value: [{ InPlaceHolds: [] }] };
    return c;
  });
  const r = shapeHolds({ ...d, now: NOW });
  const row = r.rows.find(x => x.displayName === 'Isaiah Langer');
  const f = r.findings.find(x => x.title.startsWith('Isaiah Langer'));
  assert.equal(f.title, 'Isaiah Langer: inactive mailbox, retention label hold is its only hold');
  assert.equal(f.detail, LABEL_HOLD_WORDS);
  assert.match(LABEL_HOLD_WORDS, /Microsoft treats the mailbox as on hold/);
  assert.match(LABEL_HOLD_WORDS, /unlabelled items are not kept by this hold/);
  assert.match(LABEL_HOLD_WORDS, /can stay on after the last labelled item is gone/);
  assert.equal(holdWords(row), 'Yes');
  assert.equal(keptByWords(row), 'Retention label hold (keeps labelled items only)');
  assert.match(holdsNote(row), /retention label hold \(keeps labelled items only\)/);
  assert.match(read('public/holds-page.js'), /row\.tagHold \? note\(LABEL_HOLD_WORDS\)/);
  // And with the organization-wide policy as well.
  const both = withIsaiah({ ComplianceTagHoldApplied: true }, false);
  assert.match(both.finds[0].detail, /A retention label hold is also set: it keeps labelled items only, and can stay set after the last labelled item is gone/);
  // The old claims are gone everywhere.
  for (const file of ['lib/holds.js', 'public/holds-page.js']) assert.doesNotMatch(read(file), /at least one item|kept only by retention label|when the labels expire or are removed/, file);
});

test('Holds on this mailbox: found holds, then organization-wide not read; never a bare "No holds." without the read', async () => {
  const { holdsNote } = await import('../lib/holds.js');
  assert.equal(holdsNote({ orgUnread: false }), 'No holds.');
  assert.equal(holdsNote({ orgUnread: true }), 'No holds found on the mailbox itself. Organization-wide holds were not read, so one may still apply.');
  assert.equal(holdsNote({ litigation: true, orgUnread: true }), 'No policy or case holds are listed. On it: litigation hold. Organization-wide holds were not read, so one may still apply.');
  assert.equal(holdsNote({ litigation: true, orgUnread: false }), 'No policy or case holds are listed. On it: litigation hold.');
  const page = read('public/holds-page.js');
  assert.match(page, /note\(holdsNote\(row\)\)/);
  assert.match(page, /row\.orgUnread \? 'Not read' : row\.orgHolds\.length/);
  assert.doesNotMatch(page, /'Only litigation hold\.'|'No holds\.'/);
});

test('the status line says Not read for inactive and soft-deleted and "at least" for totals that may miss mailboxes', async () => {
  const { holdsStatusWords } = await import('../lib/holds.js');
  const good = shapeHolds({ ...demoHolds(NOW), now: NOW });
  assert.match(holdsStatusWords(good, holdsHeadings(good, true), 3), /^Read \d+ mailboxes in 3 seconds: \d+ on hold, \d+ inactive, \d+ soft-deleted\. \d+ findings?\.$/);
  const r = failExo('inactive', 'softDeleted');
  const words = holdsStatusWords(r, holdsHeadings(r, true));
  assert.match(words, /^Read at least \d+ mailboxes: at least \d+ on hold, inactive not read, soft-deleted not read\./);
  assert.doesNotMatch(words, /\b0 inactive|\b0 soft-deleted/);
});

test('deleted user not checked: one read-only command per failed read, address without the ID prefix, quoted safely', async () => {
  const { notCheckedCommands, psQuote } = await import('../lib/holds.js');
  assert.equal(psQuote("pat.o'brien@contoso.com"), "'pat.o''brien@contoso.com'");
  assert.equal(psQuote('pat.o’brien'), "'pat.o’’brien'");
  assert.equal(psQuote("a‘b‚c‛d"), "'a‘‘b‚‚c‛‛d'");
  for (const [id, flag] of [['softDeleted', /-SoftDeletedMailbox/], ['inactive', /-InactiveMailboxOnly/], ['mailboxes', /^Get-Mailbox -Identity/]]) {
    const cmds = notCheckedCommands({ notRead: [id], address: 'johanna.lorenz@contoso.com', name: 'Johanna Lorenz' }).split('\n');
    assert.equal(cmds.length, 2, id);
    assert.ok(cmds.every(c => /^Get-Mailbox /.test(c)), id);
    assert.match(cmds[0], flag, id);
    if (id !== 'mailboxes') assert.ok(cmds.every(c => flag.test(c)), id);
    else assert.ok(cmds.every(c => !/-SoftDeletedMailbox|-InactiveMailboxOnly/.test(c)), id);
  }
  // No mail address: the sign-in name without the 32-character prefix the directory adds on deletion.
  const d = structuredClone(demoHolds(NOW));
  d.exo.commands = d.exo.commands.map(c => (c.name === 'softDeleted' ? { name: 'softDeleted', ok: false, error: 'Denied.' } : c));
  d.graph = { ...d.graph, deletedUsers: { ok: true, value: [{ id: 'u9', displayName: "Pat O'Brien", userPrincipalName: "0123456789abcdef0123456789abcdefpat.o'brien@contoso.com", mail: null, deletedDateTime: new Date(NOW - 25 * 86400000).toISOString() }] } };
  const r = shapeHolds({ ...d, now: NOW });
  const u = r.deletedUsers[0];
  assert.equal(u.mailbox, 'notChecked');
  assert.equal(u.address, "pat.o'brien@contoso.com");
  const f = r.findings.find(x => x.title === "Pat O'Brien: deleted user, mailbox not checked");
  assert.ok(f);
  assert.match(f.command, /-Identity 'pat\.o''brien@contoso\.com'/);
  assert.doesNotMatch(f.command, /0123456789abcdef/);
  assert.match(f.detail, /does not prove the mailbox is gone/);
});

// ---- Round 6: every command built from directory or tenant text quotes it as a single value.
const NASTY = ["Pat $(Get-Date)", 'Pat `whoami` "x"', "Pat O'Brien ‘a’ “b” ‚c‛", 'Line\nbreak\r\nname'];

test('restore and finding commands put every name through psQuote: no double-quoted directory text, no line breaks', async () => {
  const { restoreCommands, psQuote, oneLine } = await import('../lib/holds.js');
  for (const name of NASTY) for (const state of ['softDeleted', 'inactive', 'active']) {
    for (const c of restoreCommands({ state, displayName: name, exchangeGuid: `g'${name}`, email: `x'${name}@contoso.com` })) {
      for (const line of c.command.split('\n')) {
        assert.doesNotMatch(line, /"(Pat|Line|Restored|Inactive|g'|x')/, `${state}: ${line}`);
        // A line break in a name never starts a new line of code: every line is a comment or an expected command.
        assert.match(line, /^(#|Get-Mailbox |Get-MailboxFolderStatistics |Get-RecoverableItems |Restore-RecoverableItems |Restore-MgDirectoryDeletedItem |New-MailboxRestoreRequest |New-Mailbox |Set-Mailbox )/, `${state}: ${line}`);
      }
      if (/-TargetRootFolder/.test(c.command)) assert.ok(c.command.includes(`-TargetRootFolder ${psQuote(`${state === 'inactive' ? 'Inactive' : 'Restored'} ${oneLine(name)}`)}`), c.command);
      if (/-DisplayName/.test(c.command)) assert.ok(c.command.includes(`-DisplayName ${psQuote(oneLine(name))}`), c.command);
    }
  }
  assert.equal(oneLine('a\nb\r\nc d'), 'a b c d');
});

test('a finding command is marked read or change by the command itself, not by a leading #', () => {
  const r = shapeHolds({ ...demoHolds(NOW), now: NOW });
  for (const f of r.findings.filter(x => x.command)) assert.ok(['read', 'change'].includes(f.commandKind), f.title);
  const soft = r.findings.find(f => /Restore-MgDirectoryDeletedItem/.test(f.command));
  if (soft) assert.equal(soft.commandKind, 'change');
  assert.ok(r.findings.filter(x => /^Get-/.test(x.command)).every(x => x.commandKind === 'read'));
  assert.match(read('public/holds-page.js'), /f\.commandKind === 'read' \? 'read' : 'change'/);
  assert.doesNotMatch(read('lib/holds.js'), /the command below/);
});


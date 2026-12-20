// Single recipient > Group and DL Memberships (owner request, 2026-12-02): ONLY group and DL membership for one
// recipient. A scenario matrix, a wizard that runs each scenario in the UI, and a PowerShell-only path with elevation.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import path from 'node:path';
import {
  SCENARIOS, GROUP_TYPES, NEEDS, WIZARD_OPS, MATRIX_HEADERS, matrixRows, MEMBERSHIP_HEADERS, membershipRows, mergeMemberships,
  PS, scenario, psq, psEndToEnd, psModule, psForOp, checkChange, groupTypeOf, usefulElevations, needFor, demoMemberships, ENTRA_ROLES, CONFIRM_WORD,
} from '../lib/group-membership.js';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';

const root = path.resolve(import.meta.dirname, '..');
const read = f => readFileSync(path.join(root, f), 'utf8');

test('the rail has Single recipient > Group and DL Memberships with four pages, and nothing about admin access', () => {
  const html = read('public/index.html');
  const start = html.indexOf('data-group="group-and-dl-memberships"');
  assert.ok(start > html.indexOf('data-section="single-recipient"') && start < html.indexOf('data-section="troubleshoot"'));
  const kids = [...html.slice(start).matchAll(/<a [^>]*data-view="([\w-]+)" class="nav-item( nav-child)?"/g)];
  const children = [];
  for (const k of kids) { if (!k[2]) break; children.push(k[1]); }
  assert.deepEqual(children, ['mb-groups', 'gm-matrix', 'gm-wizard', 'gm-powershell']);
  const grouped = PAGES.filter(p => p.group === 'Group and DL Memberships').map(p => p.id);
  assert.deepEqual(grouped, children);
  for (const id of grouped) assert.ok(PANE_PORTALS[id], id);
  // Out of scope by the owner's words: admin roles, eDiscovery cases, mailbox access, pending approvals, groups I can join.
  const text = [read('lib/group-membership.js'), read('public/group-membership-page.js')].join('\n');
  assert.doesNotMatch(text, /eDiscovery case|groups I can join|Pending approvals|Mailbox access/i);
});

test('every scenario has portal steps, PowerShell, a role and an elevation answer', () => {
  assert.ok(SCENARIOS.length >= 25);
  const ids = new Set();
  for (const s of SCENARIOS) {
    assert.ok(!ids.has(s.id), s.id); ids.add(s.id);
    assert.ok(s.types.length && s.types.every(t => GROUP_TYPES[t]), s.id);
    assert.ok(['Yes', 'No', 'Partly'].includes(s.portal.can), s.id);
    assert.ok(s.portal.steps.length, s.id);
    assert.ok(NEEDS[s.need], s.id);
    assert.ok(s.elevation, s.id);
    assert.ok(s.ps({}).length > 20, s.id);
    if (s.wizard && s.wizard !== 'read') assert.ok(WIZARD_OPS[s.wizard], `${s.id} -> ${s.wizard}`);
  }
  // Every group type in scope has scenarios.
  for (const t of Object.keys(GROUP_TYPES)) assert.ok(SCENARIOS.some(s => s.types.includes(t)), t);
  for (const row of matrixRows()) assert.equal(row.length, MATRIX_HEADERS.length);
});

test('the matrix covers the scenarios the owner named', () => {
  const titles = SCENARIOS.map(s => s.title.toLowerCase()).join('\n');
  for (const words of ['add this recipient to a distribution list', 'remove this person from a microsoft 365 group', 'owner of a distribution list', 'owner of a microsoft 365 group', 'nesting', 'change the filter', 'change the rule', 'synced from on-premises', 'global address list', 'join', 'leave']) assert.match(titles, new RegExp(words), words);
  const dynamic = SCENARIOS.find(s => s.id === 'ddl-filter');
  assert.match(dynamic.note, /never add a person to a dynamic list/);
  const synced = SCENARIOS.find(s => s.id === 'synced');
  assert.equal(synced.wizard, null);
  assert.match(synced.ps({}), /Add-ADGroupMember/);
  assert.match(synced.ps({}), /Start-ADSyncSyncCycle -PolicyType Delta/);
});

test('PowerShell quoting doubles single quotes and never lets a name break out', () => {
  assert.equal(psq("O'Neil"), "'O''Neil'");
  assert.equal(psq('a\nb'), "'a b'");
  const text = psForOp('add-member', { group: "LAB-Sales'; Remove-Mailbox x", member: 'lab.user1@contoso.com' });
  assert.equal(text, "Add-DistributionGroupMember -Identity 'LAB-Sales''; Remove-Mailbox x' -Member 'lab.user1@contoso.com'");
  assert.match(psForOp('hide', { group: 'LAB-T', value: false }, 'm365'), /^Set-UnifiedGroup -Identity 'LAB-T' -HiddenFromAddressListsEnabled \$false$/);
  assert.match(psForOp('hide', { group: 'LAB-D', value: true }, 'ddl'), /^Set-DynamicDistributionGroup /);
  assert.match(psForOp('join', { group: 'LAB-D', value: 'ApprovalRequired' }), /-MemberJoinRestriction 'ApprovalRequired'/);
});

test('PowerShell only: connect, check rights, elevate with the Graph PIM cmdlets, change, verify, undo, deactivate', () => {
  const text = psEndToEnd('dl-add', { group: 'LAB-Sales', member: 'lab.user1@contoso.com', upn: 'admin@contoso.com', reason: 'Ticket 1' });
  const order = ['Connect-ExchangeOnline', 'Get-Command $c.Cmdlet', 'Connect-MgGraph', 'New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -BodyParameter $params', 'Add-DistributionGroupMember', 'Get-DistributionGroupMember', 'Remove-DistributionGroupMember', 'selfDeactivate'];
  let at = -1;
  for (const step of order) { const i = text.indexOf(step, at + 1); assert.ok(i > at, step); at = i; }
  assert.match(text, new RegExp(ENTRA_ROLES.exchange.id));
  assert.match(text, /justification {4}= 'Ticket 1'/);
  const dyn = psEndToEnd('dynm365-rule', { group: 'LAB-Dyn' });
  assert.match(dyn, /Update-MgGroup -GroupId \$g\.Id -MembershipRule/);
  assert.match(dyn, new RegExp(ENTRA_ROLES.groups.id));
  assert.doesNotMatch(psEndToEnd('synced'), /Connect-MgGraph/);
  const all = psModule();
  for (const s of SCENARIOS) assert.match(all, new RegExp(`#region ${s.id}\\n`));
});

test('the wizard refuses wrong group types, synced groups and names outside the LAB- prefix', () => {
  const ok = { op: 'add-member', group: 'LAB-Sales', member: 'LAB-User1' };
  assert.equal(checkChange(ok, { type: 'dl', groupName: 'LAB-Sales', memberName: 'LAB-User1' }), '');
  assert.match(checkChange(ok, { type: 'm365', groupName: 'LAB-Sales', memberName: 'LAB-User1' }), /does not apply to a Microsoft 365 group/);
  assert.match(checkChange(ok, { type: 'synced', groupName: 'LAB-Sales', memberName: 'LAB-User1' }), /on-premises AD/);
  assert.match(checkChange(ok, { type: 'dl', groupName: 'IVLAB Sales', memberName: 'LAB-User1' }), /start with LAB-.*IVLAB Sales/);
  assert.equal(checkChange(ok, { prefix: '', type: 'dl', groupName: 'IVLAB Sales', memberName: 'x' }), '');
  assert.match(checkChange({ op: 'join', group: 'LAB-Sales', value: 'Maybe' }), /Open, Closed, ApprovalRequired/);
  assert.match(checkChange({ op: 'hide', group: 'LAB-Sales', value: 'yes' }), /hide or show/);
  assert.match(checkChange({ op: 'nope' }), /Pick a change/);
  assert.match(checkChange({ op: 'add-member', group: 'a\nb', member: 'x' }), /Pick the group/);
});

test('the write script runs only the listed operations, as parameters, with the same guards', () => {
  const ps = read('server/Invoke-Ex360GroupChange.ps1');
  const listed = ps.match(/\$ops = (.+)/)[1].match(/'([a-z0-9-]+)'/g).map(s => s.slice(1, -1)).sort();
  assert.deepEqual(listed, Object.keys(WIZARD_OPS).filter(op => !WIZARD_OPS[op].graph).sort());
  assert.match(ps, /if \(\$op -notin \$ops\)/);
  assert.match(ps, /& \$cmdlet @splat -ErrorAction Stop/);
  assert.doesNotMatch(ps, /Invoke-Expression|iex /);
  assert.match(ps, /synced from on-premises AD \(sec\.local\)/);
  assert.match(ps, /Test-Ex360Prefix \$g\.DisplayName \$prefix/);
  // The read script stays read-only.
  assert.doesNotMatch(read('server/Invoke-Ex360Command.ps1'), /\b(Set|New|Remove|Update)-(DistributionGroup|UnifiedGroup|DynamicDistributionGroup)/);
  assert.doesNotMatch(read('server/Invoke-Ex360Command.ps1'), /\b(Add|Remove)-(DistributionGroupMember|UnifiedGroupLinks)/);
  const server = read('server/index.mjs');
  assert.match(server, /process\.env\.EX360_GROUP_WRITE_PREFIX \?\? DEFAULT_WRITE_PREFIX/);
  assert.match(server, /prefix: GROUP_WRITE_PREFIX, types: def\.types/);
});

test('memberships merge direct, nested, dynamic and owned groups, with synced and hidden flags', () => {
  const rows = demoMemberships();
  const by = name => rows.find(r => r.name === name);
  assert.deepEqual(by('All Staff').via, ['Sales']);
  assert.equal(by('Sales').owner, true);
  assert.equal(by('Sales').via.length, 0);
  assert.equal(by('Seattle Office').dynamic, true);
  assert.equal(by('HQ Staff (sec.local)').type, 'synced');
  assert.equal(by('File Share Readers').hidden, true);
  const table = membershipRows(rows);
  for (const r of table) assert.equal(r.length, MEMBERSHIP_HEADERS.length);
  assert.equal(table.find(r => r[0] === 'All Staff')[3], 'Nested via Sales');
  assert.equal(groupTypeOf({ RecipientTypeDetails: 'GroupMailbox', groupTypes: ['Unified', 'DynamicMembership'] }), 'dynm365');
  const m = mergeMemberships({ direct: [{ DisplayName: 'G', ExternalDirectoryObjectId: 'abc', RecipientTypeDetails: 'GroupMailbox' }] }, [{ id: 'ABC', groupTypes: ['DynamicMembership'] }]);
  assert.equal(m[0].type, 'dynm365');
});

test('elevation: the roles that allow each change, and only those from Entity 360 are offered', () => {
  assert.equal(needFor('hide', 'm365'), 'm365Settings');
  assert.equal(needFor('hide', 'ddl'), 'ddl');
  assert.equal(NEEDS.dlMembers.activate[0].name, 'Exchange Administrator');
  assert.equal(NEEDS.synced.activate.length, 0);
  const rows = [{ type: 'Entra role', name: 'Global Administrator' }, { type: 'Group', name: 'PIM-Exchange Data Recovery' }, { type: 'Entra role', name: 'Exchange Administrator' }, { type: 'Entra role', name: 'Teams Administrator' }];
  assert.deepEqual(usefulElevations('dlMembers', rows).map(r => r.name), ['Exchange Administrator', 'Global Administrator']);
  const page = read('public/group-membership-page.js');
  assert.match(page, /\/api\/elevation\/eligible\?user=me/);
  assert.match(page, /ev\.origin !== origin \|\| ev\.data\?\.source !== 'entity-360'/);
  assert.match(page, /window\.open\(row\.activateUrl, 'e360-elevate'/);
});

const port = 8397;
function start() {
  const child = spawn(process.execPath, ['server/index.mjs'], { cwd: root, env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', EX360_DEMO: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server did not start')), 8000);
    child.stdout.on('data', chunk => { if (String(chunk).includes('listening')) { clearTimeout(timer); resolve(child); } });
    child.on('exit', code => { clearTimeout(timer); reject(new Error(`exited ${code}`)); });
  });
}
test('server: demo reads, and the change refuses anything unconfirmed or not JSON', async () => {
  const child = await start();
  try {
    const base = `http://127.0.0.1:${port}`;
    const m = await (await fetch(`${base}/api/group-memberships?address=megan.bowen@contoso.com&demo=1`)).json();
    assert.equal(m.source, 'demo');
    assert.ok(m.value.some(r => r.via?.length));
    const d = await (await fetch(`${base}/api/group-detail?group=Sales&demo=1`)).json();
    assert.equal(d.value.MemberJoinRestriction, 'Closed');
    const r = await (await fetch(`${base}/api/group-rights?op=add-member&type=dl&demo=1`)).json();
    assert.equal(r.prefix, 'LAB-');
    assert.match(r.e360Url, /^http:\/\/localhost:3600$/);
    const post = body => fetch(`${base}/api/group-change?demo=1`, { method: 'POST', headers: { 'x-ex360-request': '1', 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal((await post({ op: 'add-member', group: 'LAB-Sales', member: 'LAB-User1' })).status, 400);
    assert.equal((await post({ op: 'nope', confirm: CONFIRM_WORD })).status, 400);
    const ok = await (await post({ op: 'add-member', group: 'LAB-Sales', member: 'LAB-User1', confirm: CONFIRM_WORD })).json();
    assert.equal(ok.demo, true);
    const form = await fetch(`${base}/api/group-change?demo=1`, { method: 'POST', headers: { 'x-ex360-request': '1', 'content-type': 'application/x-www-form-urlencoded' }, body: 'op=add-member' });
    assert.equal(form.status, 415);
    const evil = await fetch(`${base}/api/group-change?demo=1`, { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://evil.example' }, body: JSON.stringify({ op: 'add-member', group: 'LAB-Sales', member: 'LAB-User1', confirm: CONFIRM_WORD }) });
    assert.equal(evil.status, 403);
    assert.equal((await fetch(`${base}/api/anything`, { method: 'DELETE', headers: { 'x-ex360-request': '1' } })).status, 405);
    // Without X-Ex360-Request (a cross-site form or fetch cannot add it) the request guard refuses first.
    assert.equal(((await fetch(`${base}/api/group-change?demo=1`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ op: 'add-member', group: 'LAB-Sales', member: 'LAB-User1', confirm: CONFIRM_WORD }) })).status), 403);
  } finally { child.kill(); }
});

test('fixes from the live run of 5 December 2026', () => {
  // ddl-filter keeps the filter's own single quotes (doubling them gave "Invalid filter syntax").
  const f = PS.ddlFilter({ group: 'LAB-DDL1', filter: "Name -like 'LAB-Member1'" });
  assert.match(f, /-RecipientFilter "Name -like 'LAB-Member1'"$/);
  // dl-replace takes a real list, no placeholder left behind.
  const r = PS.replaceMembers({ group: 'LAB-DL1', members: 'LAB-Member1, LAB-Member2' });
  assert.match(r, /-Members 'LAB-Member1','LAB-Member2' /);
  assert.doesNotMatch(r, /<recipient2>/);
  // A dynamic M365 group gets only the owner line.
  const dyn = psForOp('m365-add-owner', { group: 'LAB-DynM365-1', member: 'x@y' }, 'dynm365');
  assert.doesNotMatch(dyn, /-LinkType Members/);
  assert.match(dyn, /-LinkType Owners/);
  assert.match(psForOp('m365-add-owner', { group: 'LAB-M365-1', member: 'x@y' }, 'm365'), /-LinkType Members/);
  // Bulk writers report success only after the command works, and skip dynamic groups.
  for (const w of [PS.removeAll, PS.copy]) {
    const t = w({ member: 'a@b', from: 'c@d' });
    assert.match(t, /-ErrorAction Stop/);
    assert.match(t, /managed automatically by using a rule/);
    assert.doesNotMatch(t, /-ErrorAction Continue/);
  }
  // view-dynamic skips Graph for contacts and groups.
  assert.match(PS.dynamic({ member: 'a@b' }), /notmatch 'Contact\|Group'/);
  // ddl-owner has an undo.
  assert.equal(typeof scenario('ddl-owner').undo, 'function');
  assert.match(scenario('ddl-owner').undo({ group: 'LAB-DDL1' }), /-ManagedBy \$null/);
  // Every scenario except the synced ones is now checked live.
  for (const s of SCENARIOS) assert.equal(s.live, !['synced', 'hide-synced'].includes(s.id), s.id);
});

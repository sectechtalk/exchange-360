// Organization > Mail-enabled groups > Group types and PIM (owner request, 2026-12-02).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';
import { GROUP_AUTHORITY, GROUP_AUTHORITY_HEADERS, groupAuthorityRows, GROUP_AUTHORITY_LIVE, GROUP_AUTHORITY_UNCONFIRMED, LIVE, UNCONFIRMED } from '../lib/group-authority.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

test('the page sits last under Organization > Mail-enabled groups and works signed out', () => {
  const page = PAGES.find(p => p.id === 'group-authority');
  assert.equal(page.section, 'Organization');
  assert.equal(page.group, 'Mail-enabled groups');
  const ids = PAGES.map(p => p.id);
  assert.equal(ids.indexOf('group-authority'), ids.indexOf('rcp-m365') + 1);
  assert.match(read('public/app.js'), /SIGNED_OUT_VIEWS = new Set\(\[[^\]]*'group-authority'/);
  assert.ok(portalsFor(PANE_PORTALS['group-authority']).links[0].url.includes('Microsoft_Azure_PIMCommon'));
});

test('only cloud security groups and Microsoft 365 groups can be PIM-managed', () => {
  const yes = GROUP_AUTHORITY.filter(g => g.pim === 'Yes').map(g => g.type);
  assert.deepEqual(yes, ['Security group (cloud)', 'Microsoft 365 group']);
  for (const g of GROUP_AUTHORITY.filter(g => g.pim === 'Yes')) assert.equal(g.master, 'Microsoft Entra ID');
  for (const t of ['Mail-enabled security group', 'Distribution list']) assert.equal(GROUP_AUTHORITY.find(g => g.type === t).master, 'Exchange Online');
  assert.match(GROUP_AUTHORITY.find(g => /On-premises/.test(g.type)).master, /sec\.local/);
});

test('every row says how we know it, and the live checks are the ones seen in the portal', () => {
  for (const row of groupAuthorityRows()) assert.equal(row.length, GROUP_AUTHORITY_HEADERS.length);
  for (const g of GROUP_AUTHORITY) assert.ok([LIVE, UNCONFIRMED].includes(g.source), g.type);
  const live = GROUP_AUTHORITY_LIVE.map(c => c.seen).join(' ');
  assert.match(live, /no "Discover groups" or "Manage groups"/);
  assert.match(live, /does not offer plain \(not mail-enabled\) security groups/);
  assert.match(live, /Add-RoleGroupMember "Exchange Data Recovery role" -Member "PIM-Exchange Data Recovery" succeeded/);
  assert.match(live, /PowerShell is the only way/);
  assert.ok(!GROUP_AUTHORITY_UNCONFIRMED.some(t => /Add-RoleGroupMember/.test(t)));
  assert.match(GROUP_AUTHORITY.find(g => /Exchange role group/.test(g.type)).membership, /both checked live/);
  assert.ok(GROUP_AUTHORITY_UNCONFIRMED.some(t => /mail-enabled security group cannot be turned on in PIM/.test(t)));
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { BUILTIN_ROLE_GROUPS, roleGroupType, splitMembers, isGroupMember } from '../lib/purview-role-groups.js';
import { shapeCompliance } from '../lib/compliance-shape.js';

test('the built-in list is the 79 role groups read live from the portal, with no repeats', () => {
  assert.equal(BUILTIN_ROLE_GROUPS.length, 79);
  assert.equal(new Set(BUILTIN_ROLE_GROUPS).size, 79);
});

test('Type is Built-in for a listed name in any spelling PowerShell uses, Custom otherwise, blank with no name', () => {
  assert.equal(roleGroupType('Organization Management'), 'Built-in');
  assert.equal(roleGroupType('', 'OrganizationManagement'), 'Built-in');
  assert.equal(roleGroupType('OrganizationManagement_4f2a9c1e'), 'Built-in');
  assert.equal(roleGroupType('MailFlowAdministrator'), 'Built-in');
  assert.equal(roleGroupType('ediscoverymanager'), 'Built-in');
  assert.equal(roleGroupType('Contoso Records Reviewers'), 'Custom');
  assert.equal(roleGroupType(), '');
  assert.equal(roleGroupType('', null), '');
});

test('members split into users and security groups by recipient type', () => {
  assert.equal(isGroupMember({ RecipientType: 'MailUniversalSecurityGroup' }), true);
  assert.equal(isGroupMember({ RecipientType: 'Group', RecipientTypeDetails: 'RoleGroup' }), true);
  assert.equal(isGroupMember({ RecipientType: 'UserMailbox' }), false);
  assert.equal(isGroupMember({ RecipientType: 'User' }), false);
  const split = splitMembers({ MemberTypes: [{ DisplayName: 'Adele Vance', RecipientType: 'UserMailbox' }, { Name: 'Legal reviewers', RecipientType: 'MailUniversalSecurityGroup' }] });
  assert.deepEqual(split, { users: ['Adele Vance'], groups: ['Legal reviewers'] });
  assert.deepEqual(splitMembers({ MemberTypes: [] }), { users: [], groups: [] });
  assert.deepEqual(splitMembers({ MemberTypes: { DisplayName: 'Solo', RecipientType: 'User' } }), { users: ['Solo'], groups: [] });
});

test('a failed or missing member-type read is unknown, never 0', () => {
  assert.deepEqual(splitMembers({ MemberTypes: null }), { users: null, groups: null });
  assert.deepEqual(splitMembers({}), { users: null, groups: null });
});

test('the compliance shape fills type, users and securityGroups', () => {
  const shaped = shapeCompliance({ commands: [{ ok: true, name: 'purviewRoles', value: [
    { Name: 'eDiscoveryManager', DisplayName: 'eDiscovery Manager', Roles: ['Hold'], Members: ['Megan', 'Legal'], MemberTypes: [{ DisplayName: 'Megan Bowen', RecipientType: 'UserMailbox' }, { DisplayName: 'Legal', RecipientType: 'MailUniversalSecurityGroup' }] },
    { Name: 'Custom Group', DisplayName: 'Custom Group', Roles: [], Members: ['x'], MemberTypes: null },
  ] }] });
  const [ed, custom] = shaped.purviewRoles;
  assert.equal(ed.type, 'Built-in');
  assert.deepEqual(ed.users, ['Megan Bowen']);
  assert.deepEqual(ed.securityGroups, ['Legal']);
  assert.equal(custom.type, 'Custom');
  assert.equal(custom.users, null);
  assert.equal(custom.securityGroups, null);
});

test('the page fills Type, Users and Security groups and never shows a failed read as 0', () => {
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  const line = app.split('\n').find(l => l.includes("['Name', 'Type', 'Roles', 'Users', 'Security groups']"));
  assert.ok(line.includes('memberCount(r.users)') && line.includes('memberCount(r.securityGroups)'));
  assert.ok(!line.includes("objLinks(r.members"));
  assert.match(app, /const memberCount = list => \(Array\.isArray\(list\) \? String\(list\.length\) : 'Not read'\)/);
});

test('the PowerShell read stays Get-only and leaves MemberTypes null when the member read fails', () => {
  const ps = readFileSync(new URL('../server/Invoke-Ex360Command.ps1', import.meta.url), 'utf8');
  const start = ps.indexOf("(Invoke-Read 'purviewRoles'");
  const block = ps.slice(start, ps.indexOf("(Invoke-Read 'audit'", start));
  const cmdlets = [...block.matchAll(/\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b/g)].map(m => m[1]);
  assert.ok(cmdlets.length > 0);
  for (const c of cmdlets) assert.ok(/^(Get|Select|ForEach|Invoke)-/.test(c), c);
  assert.match(block, /catch \{ \$types = \$null \}/);
});

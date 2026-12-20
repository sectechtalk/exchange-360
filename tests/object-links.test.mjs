import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { portalLinks, linkTitle, recipientKind, FIND_PAGES, HOME_PORTAL } from '../lib/object-links.js';
import { matchesRecipient } from '../lib/recipients.js';

const ID = 'aaaaaaaa-0000-4000-8000-000000000001';
const urls = out => out.links.map(l => l.url);

test('a mailbox links to every portal that changes it, at least Microsoft 365 admin center and Entra', () => {
  const out = portalLinks('mailbox', { id: ID, upn: 'megan.bowen@contoso.com' });
  assert.ok(urls(out).includes(`https://admin.cloud.microsoft/#/users/:/UserDetails/${ID}`));
  assert.ok(urls(out).includes(`https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${ID}`));
  assert.ok(out.links.some(l => l.short === 'Azure portal' && l.direct));
  assert.ok(out.links.some(l => l.short === 'Intune' && l.direct));
  assert.ok(out.links.some(l => l.short === 'Defender' && l.direct));
  assert.ok(out.links.some(l => l.short === 'Exchange admin center' && !l.direct));
});

test('no link goes to Graph', () => {
  for (const kind of ['mailbox', 'resource', 'group', 'm365group', 'contact', 'domain', 'sku', 'servicePrincipal', 'caPolicy', 'entraRole', 'signIn', 'alert', 'incident', 'healthIssue', ...Object.keys(FIND_PAGES)]) {
    for (const l of portalLinks(kind, { id: ID, name: 'contoso.com', skuId: ID }).links) assert.doesNotMatch(l.url, /graph/i, `${kind} ${l.url}`);
  }
});

test('a portal that cannot open the object says find it here and names it', () => {
  const rule = portalLinks('transportRule').links[0];
  assert.equal(rule.direct, false);
  assert.equal(rule.url, 'https://admin.exchange.microsoft.com/#/transportrules');
  assert.equal(linkTitle(rule, 'Flag external spoof'), 'Exchange admin center: find "Flag external spoof" here, under Mail flow > Rules');
});

test('groups link by object ID; Microsoft 365 groups add Teams; dynamic lists are Exchange only', () => {
  assert.ok(urls(portalLinks('group', { id: ID })).some(u => u.endsWith(`GroupDetailsMenuBlade/~/Overview/groupId/${ID}`)));
  assert.ok(urls(portalLinks('m365group', { id: ID })).includes(`https://admin.teams.microsoft.com/teams/manage/${ID}`));
  assert.ok(portalLinks('dynamicGroup').links.every(l => l.url.startsWith('https://admin.exchange.microsoft.com')));
});

test('missing IDs fall back to find-it pages, PowerShell-only settings say so', () => {
  const out = portalLinks('mailbox', { id: 'megan.bowen@contoso.com' });
  assert.ok(out.links.length >= 1 && out.links.every(l => !l.direct));
  assert.match(portalLinks('authPolicy').note, /Set-AuthenticationPolicy/);
  assert.equal(portalLinks('authPolicy').links.length, 0);
});

test('domains, licenses and service health open the one object', () => {
  assert.equal(portalLinks('domain', { name: 'Contoso.com' }).links[0].url, 'https://admin.cloud.microsoft/#/Domains/Details/contoso.com');
  assert.match(portalLinks('sku', { skuId: ID }).links[0].url, new RegExp(`licensedetailpage\\?skuid=${ID}$`));
  assert.equal(portalLinks('healthIssue', { id: 'EX123456' }).links[0].url, 'https://admin.cloud.microsoft/#/servicehealth/:/alerts/EX123456');
});

test('recipient kinds follow the Exchange recipient type', () => {
  assert.equal(recipientKind({ source: 'user', type: 'UserMailbox' }), 'mailbox');
  assert.equal(recipientKind({ source: 'exo', type: 'RoomMailbox' }), 'resource');
  assert.equal(recipientKind({ source: 'group', type: 'GroupMailbox' }), 'm365group');
  assert.equal(recipientKind({ source: 'exo', type: 'DynamicDistributionGroup' }), 'dynamicGroup');
  assert.equal(recipientKind({ source: 'contact', type: 'MailContact' }), 'contact');
  assert.equal(recipientKind({ source: 'exo', type: 'PublicFolder' }), 'publicFolder');
});

test('recipient lists wait for a search; an empty search lists everything', () => {
  const row = { DisplayName: 'Board Room', PrimarySmtpAddress: 'boardroom@contoso.com' };
  assert.equal(matchesRecipient(row, ''), true);
  assert.equal(matchesRecipient(row, 'board'), true);
  assert.equal(matchesRecipient(row, 'ROOM@'), true);
  assert.equal(matchesRecipient(row, 'projector'), false);
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  const list = app.slice(app.indexOf('function renderRecipientList'), app.indexOf('function statusCell'));
  assert.ok(list.indexOf('recipientsData()') > list.indexOf("addEventListener('submit'"), 'recipients are read only after Search');
});

test('every object table names its object with objCell, and nothing links to Graph', () => {
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.doesNotMatch(app, /graph-explorer|graphExplorer|exoCell\(/);
  for (const header of ["['Display name', 'Email address', 'Recipient type']", "['Name', 'Status', 'Health', 'From', 'To'", "['Name', 'Remote domain']", "['Name', 'Available licenses', 'Assigned licenses', 'Account type']", "['Name', 'Application ID', 'Object ID'"]) {
    const at = app.indexOf(header);
    assert.ok(at > 0, header);
    assert.match(app.slice(at, at + 400), /objCell\(|xc\('|pickCell\(/, header);
  }
});

test('Microsoft 365 admin center group links open the one group under its own tab', () => {
  const m365 = l => urls(l).find(u => u.startsWith('https://admin.cloud.microsoft/'));
  assert.equal(m365(portalLinks('group', { id: ID, type: 'MailUniversalDistributionGroup' })), `https://admin.cloud.microsoft/#/groups/_/DistributionList/:/GroupDetails/${ID}/2`);
  assert.equal(m365(portalLinks('group', { id: ID, type: 'MailUniversalSecurityGroup' })), `https://admin.cloud.microsoft/#/groups/_/CombinedSecurityGroup/:/GroupDetails/${ID}/1`);
  assert.equal(m365(portalLinks('group', { id: ID, type: 'security' })), `https://admin.cloud.microsoft/#/groups/_/CombinedSecurityGroup/:/GroupDetails/${ID}/1`);
  assert.equal(m365(portalLinks('m365group', { id: ID })), `https://admin.cloud.microsoft/#/groups/_/UnifiedGroup/:/GroupDetails/${ID}/0`);
  assert.ok(urls(portalLinks('group', { id: ID, type: 'MailUniversalDistributionGroup' })).includes(`https://admin.exchange.microsoft.com/#/groups/:/GroupDetails/${ID}/2`));
  // Unknown kind: never a details link that would show another tab's settings, only the list page.
  const unknown = portalLinks('group', { id: ID }).links.find(l => l.url.startsWith('https://admin.cloud.microsoft/'));
  assert.equal(unknown.direct, false);
  assert.equal(unknown.url, 'https://admin.cloud.microsoft/#/groups');
});

test('a recipient search result selects the recipient; its portal chips still open the portals', () => {
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  const at = app.indexOf('function pickCell(r)');
  assert.ok(at > 0);
  const body = app.slice(at, at + 700);
  assert.match(body, /objCell\(r\.displayName/);
  assert.match(body, /href: '#mb-recipient'/);
  assert.match(body, /openRecipient\(r\)/);
  assert.match(body, /name\.replaceWith\(select\)/);
  assert.equal((app.match(/h2\('Pick a recipient'\)/g) || []).length, 1, '"Pick a recipient" shows once');
});

// Route patterns read from the Exchange admin center's route table and opened in a signed-in browser on 2026-11-25.
test('Exchange admin center opens each object\'s own properties flyout by ID', () => {
  const eac = 'https://admin.exchange.microsoft.com';
  assert.equal(portalLinks('resource', { id: ID }).links[0].url, `${eac}/#/resources/:/ResourceDetails/${ID}`);
  assert.equal(portalLinks('mailbox', { id: ID }).links[0].url, `${eac}/#/mailboxes/:/MailboxDetails/${ID}`);
  assert.equal(portalLinks('dynamicGroup', { id: ID }).links[0].url, `${eac}/#/groups/:/GroupDetails/${ID}/7`);
  assert.equal(portalLinks('transportRule', { id: ID }).links[0].url, `${eac}/#/transportrules/:/ruleDetails/${ID}/viewinflyoutpanel`);
  assert.equal(portalLinks('userRolePolicy', { id: ID }).links[0].url, `${eac}/#/userroles/:/userroledetails/${ID}`);
  assert.equal(portalLinks('contact', { id: ID, type: 'MailContact' }).links[0].url, `${eac}/#/contacts/:/ContactDetails/mailContact/${ID}`);
  assert.equal(portalLinks('mailuser', { id: ID, type: 'MailUser' }).links[0].url, `${eac}/#/contacts/:/ContactDetails/mailUser/${ID}`);
  for (const kind of ['resource', 'mailbox', 'dynamicGroup', 'transportRule', 'userRolePolicy', 'contact']) assert.equal(portalLinks(kind, { id: ID }).links[0].direct, true, kind);
  // Without an ID the same kinds fall back to the list page, never a broken flyout.
  for (const kind of ['resource', 'dynamicGroup', 'transportRule', 'userRolePolicy', 'contact']) assert.ok(portalLinks(kind, {}).links.every(l => !l.direct), kind);
  assert.equal(recipientKind({ source: 'user', type: 'GuestMailUser' }), 'mailuser');
});

// A guest mail user's flyout URL opens blank when opened fresh (checked live 2026-11-29); only a click in Contacts opens it.
test('a guest mail user\'s home is Entra and the Exchange admin center link is its Contacts list, never the blank flyout', () => {
  const out = portalLinks('mailuser', { id: ID, type: 'GuestMailUser' });
  assert.equal(out.links[0].home, true);
  assert.match(out.links[0].name, /Entra/);
  assert.ok(out.links.every(l => !/ContactDetails/.test(l.url)));
  const eac = out.links.find(l => /Exchange admin center/.test(l.short));
  assert.equal(eac.direct, false);
  assert.equal(eac.url, 'https://admin.exchange.microsoft.com/#/contacts');
  assert.match(out.note, /managed in Entra/);
});

test('an eDiscovery case opens its own Purview case page with its name', () => {
  assert.equal(portalLinks('ediscovery', { id: ID, name: 'Lab case 2' }).links[0].url, `https://purview.microsoft.com/ediscovery/casespage/${ID}?casename=Lab%20case%202`);
  assert.equal(portalLinks('ediscovery', { name: 'Lab case 2' }).links[0].direct, false);
});

test('every returned object is a link: names fall back to the list page, addresses and members are links too', () => {
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /function nameLink\(text, links/);
  for (const needle of ["objLink(r.SenderAddress, 'address')", "objLink(r.RecipientAddress, 'address')", "cells[1] = objLink(cells[1], spec.kind, obj)", "objLinks(list, 'address')", "xc('transportRule', x.name, { id: r.Guid })", "xc('userRolePolicy', r.Name, { id: r.Guid })"]) assert.ok(app.includes(needle), needle);
  const ps = readFileSync(new URL('../server/Invoke-Ex360Command.ps1', import.meta.url), 'utf8');
  assert.match(ps, /Get-TransportRule \| Select-Object Name, @\{n = 'Guid'/);
  assert.match(ps, /Get-RoleAssignmentPolicy \| Select-Object Name, @\{n = 'Guid'/);
  assert.match(ps, /Get-DynamicDistributionGroup -ResultSize 500 \| Select-Object DisplayName, PrimarySmtpAddress, @\{n = 'Guid'/);
});

test('the home portal (where the object is stored) comes first, with the PowerShell that reads every setting', () => {
  const rule = portalLinks('transportRule', { name: 'Block exe', id: 'aaaaaaaa-0000-4000-8000-000000000001' });
  assert.equal(rule.links[0].home, true);
  assert.match(rule.links[0].short, /Exchange admin center/);
  assert.equal(rule.links.filter(l => l.home).length, 1);
  assert.deepEqual(rule.command.lines, ["Get-TransportRule -Identity 'aaaaaaaa-0000-4000-8000-000000000001' | Format-List *"]);
  const spam = portalLinks('antiSpam', { name: "Bob's policy" });
  assert.match(spam.links[0].short, /Defender/);
  assert.equal(spam.command.lines[0], "Get-HostedContentFilterPolicy -Identity 'Bob''s policy' | Format-List *");
  const dlp = portalLinks('dlp', { name: 'U.S. Financial Data > Block cards' });
  assert.match(dlp.links[0].short, /Purview/);
  assert.match(dlp.command.shell, /Security & Compliance/);
  assert.equal(portalLinks('domain', { name: 'contoso.com' }).links[0].home, true);
  for (const kind of Object.keys(HOME_PORTAL)) assert.ok(Array.isArray(portalLinks(kind, { name: 'x' }).links), kind);
});

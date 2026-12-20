import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { portalLinks, setTenantHint, withTenant } from '../lib/object-links.js';
import { incidentsForMailbox, alertsForMailbox } from '../lib/compliance.js';

const GROUP = 'aaaaaaaa-0000-4000-8000-000000000001';

test('Entra, Azure and Intune links open in this tenant once the hint is set', () => {
  setTenantHint('');
  const before = portalLinks('m365group', { id: GROUP }).links.find(l => l.short === 'Entra');
  assert.equal(before.url, `https://entra.microsoft.com/#view/Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/${GROUP}`);
  setTenantHint('contoso.onmicrosoft.com');
  const links = portalLinks('m365group', { id: GROUP }).links;
  assert.equal(links.find(l => l.short === 'Entra').url, `https://entra.microsoft.com/#@contoso.onmicrosoft.com/view/Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/${GROUP}`);
  assert.ok(links.find(l => l.short === 'Azure portal').url.startsWith('https://portal.azure.com/#@contoso.onmicrosoft.com/view/'));
  // Other portals are left alone.
  assert.equal(withTenant('https://admin.exchange.microsoft.com/#/groups'), 'https://admin.exchange.microsoft.com/#/groups');
  setTenantHint('not a tenant <script>');
  assert.equal(withTenant('https://entra.microsoft.com/#view/X'), 'https://entra.microsoft.com/#view/X');
  setTenantHint('');
});

const who = { primary: 'megan.bowen@contoso.com', id: 'aaaaaaaa-0000-4000-8000-000000000001', upn: 'Megan.Bowen@contoso.com', aliases: ['SMTP:Megan.Bowen@contoso.com'] };

test('Defender incidents are only the ones whose alerts name this recipient', () => {
  const incidents = [
    { id: '8', displayName: 'Compromised device', priorityScore: 100, alerts: [{ evidence: [{ userAccount: { azureAdUserId: who.id } }] }, { evidence: [] }] },
    { id: '6', displayName: 'Exfiltration incident involving one user', priorityScore: 10, alerts: [{ evidence: [{ userAccount: { userPrincipalName: 'someone.else@contoso.com' } }] }] },
    { id: '7', displayName: 'DLP policy matched', alerts: [{ evidence: [{ '@odata.type': '#microsoft.graph.security.analyzedMessageEvidence', recipientEmailAddress: 'MEGAN.BOWEN@contoso.com' }] }] },
  ];
  const rows = incidentsForMailbox(incidents, who);
  assert.deepEqual(rows.map(r => r.id), ['8', '7']);
  assert.equal(rows[0].matchedAlerts, 1);
  assert.equal(rows[0].totalAlerts, 2);
  assert.equal(rows[0].alerts, undefined);
});

test('Defender alerts with no user field are matched on evidence, not shown to everyone', () => {
  const alerts = [{ title: 'a', evidence: [{ mailboxEvidence: { primaryAddress: 'megan.bowen@contoso.com' } }] }, { title: 'b', evidence: [] }, { title: 'c', user: 'megan.bowen@contoso.com' }];
  assert.deepEqual(alertsForMailbox(alerts, who).map(a => a.title), ['a', 'c']);
});

test('Single recipient rail: Findings, NextHop, Message trace, who it is and access, the Mailbox group, then protection', () => {
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  const start = html.indexOf('data-section="single-recipient"');
  const views = [...html.slice(start, html.indexOf('data-section=', start + 40)).matchAll(/data-view="([\w-]+)"/g)].map(m => m[1]);
  assert.deepEqual(views, ['mb-recipient', 'mb-licenses', 'mb-signins', 'mb-ca', 'mb-protocols', 'mb-devices', 'mb-changes', 'mb-groups', 'gm-matrix', 'gm-wizard', 'gm-powershell', 'mb-findings', 'nexthop', 'mb-messages', 'dlp-backtest', 'dlp-livetest', 'mb-clients', 'mb-forward', 'mb-rules', 'mb-delegation', 'mb-folders', 'mb-quarantine', 'mb-policies', 'mb-compliance', 'mb-xdr']);
  const pages = readFileSync(new URL('../lib/pages.js', import.meta.url), 'utf8');
  const order = [...pages.matchAll(/\{ id: '([\w-]+)', title: [^\n]*section: 'Single recipient'/g)].map(m => m[1]);
  assert.deepEqual(order, views);
});

// Request 2026-11-28: "Create a 'SINGLE RECIPIENT' -> 'Mailbox' the put 'Forwarding', 'Inbox rules', 'Delegation',
// 'Calendar and folder permissions' under 'Mailbox'."
test('Single recipient > Mailbox is a collapsible group holding Forwarding, Inbox rules, Delegation and folder permissions', () => {
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  const start = html.indexOf('data-group="mailbox"');
  assert.ok(start > html.indexOf('data-section="single-recipient"') && start < html.indexOf('data-section="troubleshoot"'));
  assert.match(html, /<button type="button" class="nav-group nav-item" aria-expanded="true" data-group="mailbox">.*Mailbox<\/span>/);
  const kids = [...html.slice(start).matchAll(/<a [^>]*data-view="([\w-]+)" class="nav-item( nav-child)?"/g)];
  const children = [];
  for (const k of kids) { if (!k[2]) break; children.push(k[1]); }
  assert.deepEqual(children, ['mb-forward', 'mb-rules', 'mb-delegation', 'mb-folders']);
  const pages = readFileSync(new URL('../lib/pages.js', import.meta.url), 'utf8');
  const grouped = [...pages.matchAll(/\{ id: '([\w-]+)', title: [^\n]*section: 'Single recipient', group: 'Mailbox'/g)].map(m => m[1]);
  assert.deepEqual(grouped, children);
});

// Request 2026-11-29: "Put 'Licenses and service plans', 'Member of', 'Sign-ins', 'Conditional Access', 'Protocols',
// 'Mobile devices', 'Admin changes', all under 'Recipient'."
// 2026-12-02: Member of moved out of Recipient into its own group, Group and DL Memberships (see group-membership.test.mjs).
test('Single recipient > Recipient is a page and a collapsible group holding the six recipient pages', () => {
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  const start = html.indexOf('data-group="recipient"');
  assert.ok(start > html.indexOf('data-section="single-recipient"') && start < html.indexOf('data-section="troubleshoot"'));
  assert.match(html, /<a data-group="recipient" href="#mb-recipient" data-view="mb-recipient" class="nav-item nav-group">.*Recipient<\/span>.*nav-chevron/);
  const kids = [...html.slice(start + 40).matchAll(/<(?:a [^>]*data-view="([\w-]+)"|button [^>]*data-group="([\w-]+)")[^>]*class="nav-item( nav-child)?"|<button type="button" class="nav-group nav-item"[^>]*data-group="([\w-]+)"/g)];
  const children = [];
  for (const k of kids) { if (!k[1] || !k[3]) break; children.push(k[1]); }
  assert.deepEqual(children, ['mb-licenses', 'mb-signins', 'mb-ca', 'mb-protocols', 'mb-devices', 'mb-changes']);
  // The Group and DL Memberships group comes straight after.
  assert.equal(kids[children.length][4], 'group-and-dl-memberships');
  const pages = readFileSync(new URL('../lib/pages.js', import.meta.url), 'utf8');
  const grouped = [...pages.matchAll(/\{ id: '([\w-]+)', title: [^\n]*section: 'Single recipient', group: 'Recipient'/g)].map(m => m[1]);
  assert.deepEqual(grouped, children);
});

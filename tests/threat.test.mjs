// Organization > Threat policies (owner, 2026-11-29): Security policies renamed to Threat policies, Policies and Rules
// groups of 5 pages each like the Defender portal, a page per Tenant Allow/Block Lists tab, and every page enriched the
// way Connectors was: portal columns plus Health, and a flyout with portal settings, PowerShell-only settings, related
// rules and policies, audit log changes and the PowerShell with Copy PowerShell. Read-only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import path from 'node:path';
import {
  AREA_NAMES, THREAT_PAGES, TABL_TABS, threatCommands, demoThreat, policyRows, tablRows, tablSummary, dkimRows, arcRows,
  advancedRows, enhancedRows, quarantineRows, portalRows, hiddenRows, auditFor, tablWarnings, isThreatArea,
} from '../lib/threat.js';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';
import { setTenantId, withTenant } from '../lib/object-links.js';
import { installNavSections } from '../public/nav-sections.js';

const root = path.resolve(import.meta.dirname, '..');
const read = f => readFileSync(path.join(root, f), 'utf8');

test('every Threat policies page is a rail page with a portal, and every area has a read and demo data', () => {
  for (const [id, page] of Object.entries(THREAT_PAGES)) {
    assert.ok(PAGES.find(p => p.id === id), id);
    assert.ok(portalsFor(PANE_PORTALS[id])?.links.length, `portal for ${id}`);
    assert.match(page.url, /^https:\/\/security\.microsoft\.com\//, id);
    if (page.area) assert.ok(isThreatArea(page.area), id);
  }
  for (const area of AREA_NAMES) {
    assert.equal(demoThreat(area).ok, true, area);
    assert.ok(threatCommands(area).every(c => /^(Get|Search)-/.test(c)), `${area} runs only Get- and Search-`);
  }
  assert.equal(isThreatArea('nope'), false);
  assert.equal(isThreatArea('constructor'), false);
});

test('the Exchange script reads every area with Get- cmdlets only', () => {
  const ps = read('server/Invoke-Ex360Command.ps1');
  assert.match(ps, /'connectors', 'threat', 'dlpclassify', 'dlptypes', 'ruletest', 'holds', 'holdsipps', 'retentionmap', 'retentionmapipps', 'memberships', 'groupdetail', 'quotas'\)\]\[string\]\$Mode/);
  for (const area of AREA_NAMES) assert.match(ps, new RegExp(`\\$area -eq '${area}'`), area);
  const block = ps.slice(ps.indexOf("$Mode -eq 'threat'"), ps.indexOf("$Mode -eq 'adminaudit'"));
  for (const cmd of ['Get-AntiPhishPolicy', 'Get-HostedContentFilterPolicy', 'Get-HostedConnectionFilterPolicy', 'Get-HostedOutboundSpamFilterPolicy', 'Get-MalwareFilterPolicy', 'Get-SafeAttachmentPolicy', 'Get-AtpPolicyForO365', 'Get-SafeLinksPolicy', 'Get-TenantAllowBlockListSpoofItems', 'Get-DkimSigningConfig', 'Get-ArcConfig', 'Get-SecOpsOverridePolicy', 'Get-ExoPhishSimOverrideRule', 'Get-InboundConnector', 'Get-QuarantinePolicy -QuarantinePolicyType GlobalQuarantinePolicy', 'Search-Ex360AdminChanges']) assert.ok(block.includes(cmd), cmd);
  for (const t of ['Sender', 'Url', 'FileHash', 'IP']) assert.match(block, new RegExp(`\\$tabl '${t}'`));
  assert.doesNotMatch(block, /\b(Set|New|Remove|Enable|Disable|Update|Rotate)-[A-Za-z]+/);
  assert.match(read('server/exo.mjs'), /'connectors', 'threat', 'dlpclassify', 'dlptypes', 'ruletest', 'holds', 'holdsipps', 'retentionmap', 'retentionmapipps', 'memberships', 'groupdetail', 'quotas'\]/);
  assert.match(read('server/index.mjs'), /if \(!isThreatArea\(area\)\) return json/);
});

test('anti-spam lists inbound, connection filter and outbound policies, with Health, rules and quarantine policies', () => {
  const data = demoThreat('antispam');
  const inbound = policyRows('antiSpam', data).rows;
  assert.equal(inbound[0].status, 'Always on');
  assert.equal(inbound[0].priority, 'Lowest');
  assert.match(inbound[0].warnings.join(' '), /Allowed domains skip spam filtering/);
  assert.ok(inbound[0].portal.some(([k, v]) => k === 'Bulk email threshold' && v === '7'));
  assert.ok(inbound[0].related.some(r => r.title === 'Quarantine policies it uses' && r.rows.some(x => x[1] === 'AdminOnlyAccessPolicy')));
  assert.ok(inbound[0].commands[0].startsWith("Get-HostedContentFilterPolicy -Identity 'Default'"));
  assert.ok(inbound[0].changes.length, 'the admin audit log change to Default is matched');
  assert.match(policyRows('connectionFilter', data).rows[0].warnings[0], /IP allow list/);
  assert.equal(policyRows('outbound', data).rows[0].type, 'Anti-spam outbound policy (Default)');
});

test('anti-phishing: a custom policy shows its rule, scope and PowerShell-only settings', () => {
  const rows = policyRows('antiPhish', demoThreat('antiphish')).rows;
  const exec = rows.find(r => r.name === 'Executives');
  assert.equal(exec.status, 'On');
  assert.equal(exec.priority, '0');
  assert.equal(exec.scope, 'Groups: Executives');
  assert.match(exec.warnings.join(' '), /DMARC/);
  assert.match(exec.related[0].title, /^Rule: who this policy covers \(Get-AntiPhishRule\)/);
  assert.ok(exec.hidden.some(([k]) => k === 'Enabled'), 'Enabled is not a portal field, so it is under Also in PowerShell');
  assert.ok(!exec.hidden.some(([k]) => k === 'Name'));
  assert.deepEqual(rows.map(r => r.name), ['Executives', 'Office365 AntiPhish Default'], 'priority order, default last');
  const orphan = policyRows('antiPhish', { commands: [{ ok: true, name: 'policies', value: [{ Name: 'Orphan' }] }, { ok: true, name: 'rules', value: [] }] }).rows[0];
  assert.equal(orphan.status, 'Off');
  assert.match(orphan.warnings.join(' '), /protects nobody/);
  assert.match(policyRows('antiPhish', { commands: [{ ok: false, name: 'policies', error: 'denied' }] }).error, /denied/);
});

test('Tenant Allow/Block Lists: six tabs, Teams has no read, entries carry Health and related entries', () => {
  assert.deepEqual(TABL_TABS.map(t => t.title), ['Domains & addresses', 'Spoofed senders', 'URLs', 'Files', 'IP addresses', 'Teams senders']);
  const data = demoThreat('tabl');
  const now = Date.parse('2026-11-29T00:00:00Z');
  const senders = tablRows('senders', data, now).rows;
  const partner = senders.find(r => r.name === 'partner.example');
  assert.match(partner.warnings.join(' '), /never expires/);
  assert.ok(partner.related[0].rows.some(r => r[0] === 'URLs'), 'the URL entry for the same domain is related');
  assert.match(partner.commands[0], /^Get-TenantAllowBlockListItems -ListType Sender/);
  const spoof = tablRows('spoof', data, now).rows[0];
  assert.match(spoof.warnings.join(' '), /send as one of your own domains/);
  assert.equal(tablSummary(data, now).find(t => t.tab === 'teams').count, null);
  assert.deepEqual(tablRows('teams', data).rows, []);
  assert.match(tablWarnings({ Action: 'Block', ExpirationDate: '2026-12-01T00:00:00Z', LastModifiedDateTime: '2026-11-28T00:00:00Z' }, 'urls', now).join(' '), /Expires in 2 day/);
});

test('email authentication, advanced delivery, enhanced filtering and quarantine policies', () => {
  const dkim = dkimRows(demoThreat('emailauth')).rows;
  assert.match(dkim[0].warnings.join(' '), /1024-bit/);
  assert.equal(arcRows(demoThreat('emailauth')).rows[0].name, 'gateway.fabrikam.example');
  assert.equal(advancedRows('secops', demoThreat('advdelivery')).rows[0].name, 'secops@contoso.com');
  assert.deepEqual(advancedRows('phish', demoThreat('advdelivery')).rows, []);
  const ef = enhancedRows(demoThreat('enhanced'), { mxNotExo: ['contoso.com'] }).rows[0];
  assert.match(ef.warnings[0], /Enhanced Filtering is off/);
  assert.equal(ef.skip, 'Disable Enhanced Filtering for Connectors');
  const qp = quarantineRows(demoThreat('quarantine')).rows;
  const full = qp.find(r => r.name === 'DefaultFullAccessPolicy');
  assert.match(full.warnings.join(' '), /never told/);
  assert.ok(full.related[0].rows.some(r => r[0] === 'Anti-spam' && r[2] === 'SpamQuarantineTag'));
  assert.ok(!qp.some(r => r.name === 'DefaultGlobalTag'), 'the global settings are not a policy row');
});

test('portal and PowerShell-only settings split, and audit entries match by name or value', () => {
  assert.deepEqual(portalRows('connectionFilter', { IPAllowList: ['1.2.3.4'], EnableSafeList: false }), [['Always allow messages from the following IP addresses or address range', '1.2.3.4'], ['Turn on safe list', 'No']]);
  assert.deepEqual(hiddenRows('connectionFilter', { Name: 'x', Guid: 'g', IPAllowList: [], DirectoryBasedEdgeBlockMode: 'Default' }), [['DirectoryBasedEdgeBlockMode', 'Default']]);
  const audit = [{ RunDate: '2026-01-01', ObjectModified: 'contoso\\Default', Parameters: '' }, { RunDate: '2026-02-01', ObjectModified: 'x', Parameters: 'Entries=bad.example' }];
  assert.equal(auditFor(audit, { names: ['Default'] }).length, 1);
  assert.equal(auditFor(audit, { values: ['bad.example'] }).length, 1);
});

test('the pages draw Health, a flyout with Copy PowerShell and busy feedback on every button', () => {
  const src = read('public/threat-pages.js');
  assert.match(src, /'Settings the Defender portal shows'/);
  assert.match(src, /'Also in PowerShell \(not shown in the portal\)'/);
  assert.match(src, /Changes \(admin audit log, last \$\{AUDIT_DAYS\} days\)/);
  assert.match(src, /'The PowerShell behind this flyout'/);
  assert.match(src, /Edit in the Microsoft Defender portal/);
  const buttons = (src.match(/el\('button'/g) || []).length;
  const fed = (src.match(/ctx\.busy\(again|ctx\.flash\(b,/g) || []).length;
  assert.equal(buttons, 3, 'a new button in threat-pages.js needs busy() or flash(), then update this count');
  assert.ok(fed >= buttons);
  assert.doesNotMatch(src, /method:\s*['"](POST|PUT|PATCH|DELETE)/);
  assert.match(src, /Exchange Online PowerShell has no read for this tab/);
  // Panes go through the shared panel(), which folds every pane closed by default.
  assert.doesNotMatch(src, /el\('section'/);
});

test('Defender links open in this tenant (?tid=), keeping any hash', () => {
  setTenantId('12345678-9abc-4def-8123-456789abcdef');
  try {
    assert.equal(withTenant('https://security.microsoft.com/quarantinePolicies'), 'https://security.microsoft.com/quarantinePolicies?tid=12345678-9abc-4def-8123-456789abcdef');
    assert.equal(withTenant('https://security.microsoft.com/tenantAllowBlockList?viewid=Url'), 'https://security.microsoft.com/tenantAllowBlockList?viewid=Url&tid=12345678-9abc-4def-8123-456789abcdef');
    assert.equal(withTenant('https://security.microsoft.com/x?tid=abc'), 'https://security.microsoft.com/x?tid=abc');
    assert.equal(withTenant('https://admin.exchange.microsoft.com/#/connectors'), 'https://admin.exchange.microsoft.com/#/connectors');
  } finally { setTenantId(''); }
  assert.equal(withTenant('https://security.microsoft.com/antispam'), 'https://security.microsoft.com/antispam');
  assert.match(read('server/index.mjs'), /tenantId: session\?\.account\?\.tenant \|\| TENANT \|\| null,/);
  assert.match(read('public/app.js'), /setTenantId\(state\.session\.tenantId \|\| state\.session\.account\?\.tenant\);/);
});

// A fake rail: Threat policies (0) > Rules (1) > Tenant Allow/Block Lists (2) > URLs (3).
function fakeRail() {
  const mk = (cls, data = {}, tag = 'BUTTON') => {
    const classes = new Set(cls.split(' '));
    const attrs = {};
    return { tagName: tag, dataset: { ...data }, textContent: data.group || data.view || data.section || 'x', title: '',
      classList: { contains: c => classes.has(c), toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), add: c => classes.add(c) },
      setAttribute: (k, v) => { attrs[k] = v; }, getAttribute: k => attrs[k], querySelector: () => true, insertAdjacentHTML() {}, addEventListener() {}, closest: () => null, attrs, classes };
  };
  const org = mk('nav-label', { section: 'organization' });
  const threat = mk('nav-item nav-group', { group: 'threat-policies', view: 'security' }, 'A');
  const policies = mk('nav-group nav-item nav-child', { group: 'threat-policies-policies', depth: '1' });
  const phish = mk('nav-item nav-child', { view: 'sec-antiphish', depth: '2' }, 'A');
  const rules = mk('nav-group nav-item nav-child', { group: 'threat-policies-rules', depth: '1' });
  const tabl = mk('nav-item nav-child nav-group', { group: 'tenant-allow-block-lists', view: 'sec-tabl', depth: '2' }, 'A');
  const urls = mk('nav-item nav-child', { view: 'tabl-urls', depth: '3' }, 'A');
  const quarantine = mk('nav-item nav-child', { view: 'sec-quarantine', depth: '2' }, 'A');
  const after = mk('nav-item', { view: 'defender-ops' }, 'A');
  const items = [org, threat, policies, phish, rules, tabl, urls, quarantine, after];
  items.forEach((n, i) => { n.nextElementSibling = items[i + 1] || null; n.previousElementSibling = items[i - 1] || null; });
  const groups = [threat, policies, rules, tabl];
  return { nav: { querySelectorAll: sel => (sel === '.nav-label' ? [org] : sel === '.nav-group' ? groups : []), querySelector: () => null }, threat, policies, phish, rules, tabl, urls, quarantine, after };
}

test('the rail nests groups: opening a tab opens Threat policies, Rules and Tenant Allow/Block Lists only', () => {
  const r = fakeRail();
  const sections = installNavSections(r.nav, null, 'k', { startCollapsed: true });
  for (const n of [r.policies, r.phish, r.rules, r.tabl, r.urls, r.quarantine]) assert.ok(n.classes.has('nav-group-collapsed'));
  assert.ok(!r.after.classes.has('nav-group-collapsed'), 'Defender operations is not inside the group');
  sections.expandItem(r.urls);
  for (const g of [r.threat, r.rules, r.tabl]) assert.equal(g.attrs['aria-expanded'], 'true');
  assert.equal(r.policies.attrs['aria-expanded'], 'false', 'Policies stays closed');
  for (const n of [r.rules, r.tabl, r.urls, r.quarantine, r.policies]) assert.ok(!n.classes.has('nav-group-collapsed'));
  assert.ok(r.phish.classes.has('nav-group-collapsed'), 'pages under the closed Policies group stay hidden');
});

test('the demo server answers /api/threat for every area and refuses unknown ones', async () => {
  const port = 8397;
  const child = spawn(process.execPath, ['server/index.mjs'], { cwd: root, env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', EX360_DEMO: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server did not start')), 8000);
    child.stdout.on('data', c => { if (String(c).includes('listening')) { clearTimeout(timer); resolve(); } });
    child.on('exit', code => { clearTimeout(timer); reject(new Error(`exited ${code}`)); });
  });
  try {
    for (const area of AREA_NAMES) {
      const data = await (await fetch(`http://127.0.0.1:${port}/api/threat?area=${area}&demo=1`)).json();
      assert.equal(data.source, 'demo', area);
      assert.deepEqual(data.query.commands, threatCommands(area));
    }
    const bad = await (await fetch(`http://127.0.0.1:${port}/api/threat?area=__proto__&demo=1`)).json();
    assert.equal(bad.ok, false);
  } finally { child.kill(); }
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { hiddenSettings, connectorWarnings, rulesForConnector, ipInRange, trafficByConnector, auditForConnector, healthRows, validSmartHost, smartHostsOf, certDays, connectorCommands, demoConnectors } from '../lib/connectors.js';
import { checkSmartHost } from '../server/smarthost.mjs';

test('the flyout lists the settings only PowerShell has', () => {
  const inbound = hiddenSettings({ EFSkipLastIP: true, EFSkipIPs: ['198.51.100.1'], EFUsers: [], TreatMessagesAsInternal: false, ConnectorSource: 'HybridWizard' }, 'inbound').map(r => r[0]);
  for (const k of ['EFSkipLastIP', 'EFSkipIPs', 'EFUsers', 'TreatMessagesAsInternal', 'RestrictDomainsToIPAddresses', 'RestrictDomainsToCertificate', 'TlsSenderCertificateName', 'CloudServicesMailEnabled', 'ConnectorSource', 'WhenCreated', 'WhenChanged']) assert.ok(inbound.some(x => x.startsWith(k)), k);
  const outbound = hiddenSettings({}, 'outbound').map(r => r[0]);
  for (const k of ['IsTransportRuleScoped', 'RouteAllMessagesViaOnPremises', 'TlsDomain', 'IsValidated', 'LastValidationTimestamp', 'ValidationRecipients']) assert.ok(outbound.some(x => x.startsWith(k)), k);
});

test('warnings: Enhanced Filtering off behind a gateway, unvalidated, rule-only connector no rule uses', () => {
  assert.match(connectorWarnings({ ConnectorType: 'Partner', RequireTls: true }, 'inbound', { mxNotExo: ['contoso.com'] }).join(' '), /Enhanced Filtering is off/);
  assert.equal(connectorWarnings({ ConnectorType: 'Partner', RequireTls: true, EFSkipLastIP: true }, 'inbound', { mxNotExo: ['contoso.com'] }).length, 0);
  const w = connectorWarnings({ IsValidated: false, IsTransportRuleScoped: true, UseMXRecord: true, TlsSettings: 'DomainValidation' }, 'outbound', { rules: [] }).join(' ');
  assert.match(w, /Not validated/);
  assert.match(w, /no rule routes to it/);
});

test('rules, audit and traffic attach to the right connector', () => {
  assert.equal(rulesForConnector('To X', [{ Name: 'r1', RouteMessageOutboundConnector: 'To X' }, { Name: 'r2' }]).length, 1);
  assert.ok(ipInRange('203.0.113.20', '203.0.113.0/24'));
  assert.ok(!ipInRange('203.0.114.20', '203.0.113.0/24'));
  assert.ok(ipInRange('10.0.0.5', '10.0.0.1-10.0.0.9'));
  const d = demoConnectors();
  const v = n => d.commands.find(c => c.name === n).value;
  const traffic = trafficByConnector(v('traffic'), v('inbound'), v('outbound'), [{ DomainName: 'contoso.com' }]);
  assert.deepEqual(traffic['outbound:To the journaling service'], { total: 2, delivered: 1, failed: 1, pending: 0, other: 0 });
  assert.equal(traffic['inbound:From Northwind gateway'].total, 1);
  assert.equal(auditForConnector('To the journaling service', v('audit')).length, 1);
  const rows = healthRows({ inbound: v('inbound'), outbound: v('outbound'), audit: v('audit'), traffic });
  assert.equal(rows.length, 2);
  assert.match(rows.find(r => r.dir === 'outbound').lastChanged, /admin@contoso\.com/);
});

test('smart host checks accept only host names and IPv4, and never send mail', async () => {
  assert.equal(validSmartHost('smtp.fabrikam.example'), 'smtp.fabrikam.example');
  assert.equal(validSmartHost('[192.0.2.1]'), '192.0.2.1');
  assert.equal(validSmartHost('bad host; rm'), '');
  assert.equal(validSmartHost('999.1.1.1'), '');
  assert.deepEqual(smartHostsOf([{ SmartHosts: ['a.example'], UseMXRecord: false }, { SmartHosts: ['b.example'], UseMXRecord: true }]), ['a.example']);
  assert.equal(certDays('2026-01-11T00:00:00Z', Date.parse('2026-01-01T00:00:00Z')), 10);
  const r = await checkSmartHost('smtp.fabrikam.example', { lookup: async () => [], checkStartTls: async () => { throw new Error('must not connect'); } });
  assert.equal(r.dns.ok, false);
  const src = readFileSync(new URL('../server/smarthost.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /MAIL FROM|RCPT TO|DATA\\r/);
});

test('the connectors read is read-only and its PowerShell is shown', () => {
  const ps = readFileSync(new URL('../server/Invoke-Ex360Command.ps1', import.meta.url), 'utf8');
  const start = ps.indexOf("$Mode -eq 'connectors'");
  const block = ps.slice(start, ps.indexOf("$Mode -eq 'adminaudit'", start));
  for (const verb of block.match(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g) || []) assert.match(verb, /^(Get|Search|Invoke|Select|Where|ForEach)-/, verb);
  assert.match(block, /Search-Ex360AdminChanges -Operations \$changeCmdlets/);
  assert.doesNotMatch(ps, /Search-AdminAuditLog -/, 'Search-AdminAuditLog is retired in Exchange Online');
  assert.match(ps, /Search-UnifiedAuditLog @p/);
  assert.equal(connectorCommands().length, 5);
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /h2\('Connector health'\)/);
  assert.match(app, /table\(\['Name', 'Status', 'Health', 'From', 'To', 'TLS'/);
  assert.doesNotMatch(app, /'Direction', 'TLS'/);
  assert.match(app, /'Also in PowerShell \(not shown in the portal\)'/);
});

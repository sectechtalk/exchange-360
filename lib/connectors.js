// Connectors page enrichment. Pure functions shared by the browser, the server and the tests.
//
// Sources, all read-only and covered by the Exchange Online sign-in Ex360 already has:
// - Get-InboundConnector / Get-OutboundConnector: every setting, including the ones the portal does not show.
// - Get-TransportRule (already read for Mail flow rules): rules whose action routes to an outbound connector.
// - Search-UnifiedAuditLog -RecordType ExchangeAdmin -Operations New-/Set-/Remove-*Connector: who changed a connector and when (90 days).
// - Get-MessageTraceV2 for the last 7 days: traffic per connector. Trace does not name the connector, so
//   messages are matched to a connector by its domains and IP addresses and the count is labelled Predicted.
//   Trace has no TLS version either; the TLS split per connector is only in the Exchange admin center's
//   Inbound messages and Outbound messages reports, which have no PowerShell read.
// - Smart host: public DNS, then an SMTP STARTTLS handshake (EHLO, STARTTLS, QUIT; no message is sent).

import { predictNextHop } from './queue.js';

const list = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : String(v).split(/[,;]\s*/)).map(x => String(x).trim()).filter(Boolean);
const domainOf = a => String(a || '').split('@').pop().trim().toLowerCase();

export const TRAFFIC_DAYS = 7;

export function validSmartHost(host) {
  const h = String(host || '').trim().replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(h)) return h.split('.').every(n => Number(n) <= 255) ? h : '';
  return /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(h) ? h : '';
}

export function smartHostsOf(outbound = []) {
  return [...new Set((Array.isArray(outbound) ? outbound : []).flatMap(c => (c && !c.UseMXRecord ? list(c.SmartHosts) : [])).map(validSmartHost).filter(Boolean))];
}

// The PowerShell each read runs, shown on the page so it can be pasted and compared.
export function connectorCommands(days = TRAFFIC_DAYS) {
  return [
    'Get-InboundConnector | Format-List *',
    'Get-OutboundConnector | Format-List *',
    'Get-TransportRule | Where-Object RouteMessageOutboundConnector | Format-Table Name, State, Priority, RouteMessageOutboundConnector',
    'Search-UnifiedAuditLog -RecordType ExchangeAdmin -Operations New-InboundConnector,Set-InboundConnector,Remove-InboundConnector,New-OutboundConnector,Set-OutboundConnector,Remove-OutboundConnector -StartDate (Get-Date).AddDays(-90) -EndDate (Get-Date) -ResultSize 200',
    `Get-MessageTraceV2 -StartDate (Get-Date).AddDays(-${days}) -EndDate (Get-Date) -ResultSize 5000`,
  ];
}

// Settings PowerShell has that the Exchange admin center's connector flyout does not show.
export function hiddenSettings(c = {}, direction = 'inbound') {
  const yn = v => (v == null || v === '' ? '—' : v === true || v === 'True' ? 'Yes' : v === false || v === 'False' ? 'No' : String(v));
  const join = v => list(v).join(', ') || '—';
  const common = [
    ['ConnectorSource (who made it)', c.ConnectorSource ? `${c.ConnectorSource}${/hybrid/i.test(c.ConnectorSource) ? ' (Hybrid Configuration Wizard)' : /default/i.test(c.ConnectorSource) ? ' (made by hand)' : ''}` : '—'],
    ['CloudServicesMailEnabled', yn(c.CloudServicesMailEnabled)],
    ['WhenCreated', c.WhenCreated || '—'], ['WhenChanged', c.WhenChanged || '—'],
  ];
  if (direction === 'inbound') {
    return [
      ['EFSkipLastIP (Enhanced Filtering skips the last hop)', yn(c.EFSkipLastIP)],
      ['EFSkipIPs (Enhanced Filtering skips these IPs)', join(c.EFSkipIPs)],
      ['EFUsers (Enhanced Filtering applies only to these recipients; empty = everyone)', join(c.EFUsers)],
      ['EFTestMode', yn(c.EFTestMode)],
      ['TreatMessagesAsInternal', yn(c.TreatMessagesAsInternal)],
      ['RestrictDomainsToIPAddresses', yn(c.RestrictDomainsToIPAddresses)],
      ['RestrictDomainsToCertificate', yn(c.RestrictDomainsToCertificate)],
      ['TlsSenderCertificateName', c.TlsSenderCertificateName || '—'],
      ['TrustedOrganizations', join(c.TrustedOrganizations)],
      ['AssociatedAcceptedDomains', join(c.AssociatedAcceptedDomains)],
      ...common,
    ];
  }
  return [
    ['IsTransportRuleScoped (used only when a mail flow rule sends mail here)', yn(c.IsTransportRuleScoped)],
    ['RouteAllMessagesViaOnPremises', yn(c.RouteAllMessagesViaOnPremises)],
    ['AllAcceptedDomains', yn(c.AllAcceptedDomains)],
    ['TlsDomain (certificate name it must present)', c.TlsDomain || '—'],
    ['SenderRewritingEnabled', yn(c.SenderRewritingEnabled)],
    ['TestMode', yn(c.TestMode)],
    ['IsValidated', yn(c.IsValidated)],
    ['LastValidationTimestamp', c.LastValidationTimestamp || '—'],
    ['ValidationRecipients', join(c.ValidationRecipients)],
    ...common,
  ];
}

// Plain-words warnings a person would want on the front of the connector.
export function connectorWarnings(c = {}, direction = 'inbound', ctx = {}) {
  const w = [];
  if (c.Enabled === false) w.push('Turned off.');
  if (direction === 'inbound') {
    const gateway = (ctx.mxNotExo || []).length > 0;
    if (gateway && c.ConnectorType === 'Partner' && !c.EFSkipLastIP && !list(c.EFSkipIPs).length) w.push(`Enhanced Filtering is off while MX for ${ctx.mxNotExo.join(', ')} points somewhere other than Exchange Online. Defender then sees the gateway's IP, not the real sender, which weakens spam and SPF verdicts.`);
    if (c.ConnectorType === 'Partner' && !c.RequireTls && !c.RestrictDomainsToCertificate) w.push('TLS is not required from this partner.');
  } else {
    if (c.IsValidated === false) w.push('Not validated. Run Validate this connector in the Exchange admin center.');
    if (c.IsTransportRuleScoped && !(ctx.rules || []).length) w.push('Used only by mail flow rules, but no rule routes to it, so no mail uses it.');
    if (!c.UseMXRecord && !list(c.SmartHosts).length) w.push('No smart host and not using MX.');
    if (/^(EncryptionOnly)?$/i.test(String(c.TlsSettings || '')) && c.ConnectorType === 'Partner') w.push('TLS certificate is not checked (no CA or domain validation).');
  }
  return w;
}

// Mail flow rules that send mail through an outbound connector.
export function rulesForConnector(name, rules = []) {
  const n = String(name || '').toLowerCase();
  return (Array.isArray(rules) ? rules : []).filter(r => r && String(r.RouteMessageOutboundConnector || '').toLowerCase() === n && n);
}

function ipv4ToInt(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some(x => !Number.isInteger(x) || x < 0 || x > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
export function ipInRange(ip, range) {
  const r = String(range || '').trim();
  if (!ip || !r) return false;
  if (r.includes('/')) {
    const [base, bits] = r.split('/');
    const a = ipv4ToInt(ip); const b = ipv4ToInt(base); const n = Number(bits);
    if (a == null || b == null || !(n >= 0 && n <= 32)) return false;
    const mask = n === 0 ? 0 : (~0 << (32 - n)) >>> 0;
    return ((a & mask) >>> 0) === ((b & mask) >>> 0);
  }
  if (r.includes('-')) {
    const [lo, hi] = r.split('-').map(ipv4ToInt); const a = ipv4ToInt(ip);
    return a != null && lo != null && hi != null && a >= lo && a <= hi;
  }
  return String(ip).toLowerCase() === r.toLowerCase();
}

function senderMatchesInbound(row, c) {
  if (list(c.SenderIPAddresses).some(r => ipInRange(row.FromIP, r))) return true;
  const d = domainOf(row.SenderAddress);
  return list(c.SenderDomains).map(x => x.toLowerCase().replace(/^smtp:/, '').replace(/;\d+$/, '')).some(p => p !== '*' && (p === d || (p.startsWith('*.') && d.endsWith(p.slice(1)))));
}

// Traffic per connector over the trace window. Predicted: trace does not record the connector.
export function trafficByConnector(trace = [], inbound = [], outbound = [], accepted = []) {
  const acc = new Set((Array.isArray(accepted) ? accepted : []).map(a => String(a.DomainName || '').toLowerCase()));
  const out = {};
  const bump = (name, row) => {
    const t = out[name] || (out[name] = { total: 0, delivered: 0, failed: 0, pending: 0, other: 0 });
    t.total += 1;
    const s = String(row.Status || '').toLowerCase();
    if (s === 'delivered') t.delivered += 1; else if (s === 'failed') t.failed += 1; else if (s === 'pending') t.pending += 1; else t.other += 1;
  };
  for (const row of Array.isArray(trace) ? trace : []) {
    if (!row) continue;
    const fromHere = acc.has(domainOf(row.SenderAddress));
    const toHere = acc.has(domainOf(row.RecipientAddress));
    if (fromHere && !toHere) {
      const hop = predictNextHop(row.RecipientAddress, outbound, accepted);
      if (hop.connector) bump(`outbound:${hop.connector}`, row);
    } else if (!fromHere) {
      const c = (Array.isArray(inbound) ? inbound : []).find(x => x && x.Enabled !== false && senderMatchesInbound(row, x));
      if (c) bump(`inbound:${c.Name}`, row);
    }
  }
  return out;
}

export function auditForConnector(name, audit = []) {
  const n = String(name || '').toLowerCase();
  return (Array.isArray(audit) ? audit : []).filter(a => a && String(a.ObjectModified || '').toLowerCase().split('\\').pop() === n)
    .sort((a, b) => String(b.RunDate).localeCompare(String(a.RunDate)));
}

export function certDays(validTo, now = Date.now()) {
  const t = Date.parse(validTo);
  return Number.isFinite(t) ? Math.floor((t - now) / 86400000) : null;
}

// One row per connector for the Connector health pane.
export function healthRows({ inbound = [], outbound = [], rules = [], audit = [], traffic = {}, queue = {}, ctx = {} } = {}) {
  const rows = [];
  for (const [dir, items] of [['inbound', inbound], ['outbound', outbound]]) {
    for (const c of Array.isArray(items) ? items : []) {
      if (!c) continue;
      const routed = dir === 'outbound' ? rulesForConnector(c.Name, rules) : [];
      const changes = auditForConnector(c.Name, audit);
      const t = traffic[`${dir}:${c.Name}`] || null;
      rows.push({
        c, dir, name: c.Name,
        validated: dir === 'outbound' ? (c.IsValidated === true ? 'Yes' : c.IsValidated === false ? 'No' : '—') : 'Not applicable',
        lastValidated: dir === 'outbound' ? c.LastValidationTimestamp || '' : '',
        tls: dir === 'inbound' ? (c.RestrictDomainsToCertificate ? `Required, certificate ${c.TlsSenderCertificateName || ''}`.trim() : c.RequireTls ? 'Required' : 'Not required') : (c.TlsSettings || 'Opportunistic'),
        route: dir === 'outbound' ? (c.UseMXRecord ? 'MX record' : list(c.SmartHosts).join(', ') || '—') : (list(c.SenderIPAddresses).join(', ') || list(c.SenderDomains).join(', ') || '—'),
        rules: routed, changes, traffic: t, queued: queue[c.Name] || 0,
        lastChanged: changes[0] ? `${changes[0].RunDate} by ${changes[0].Caller || 'unknown'}` : c.WhenChanged || '',
        warnings: connectorWarnings(c, dir, { ...ctx, rules: routed }),
      });
    }
  }
  return rows;
}

// Fictional Contoso answer for demo mode only.
export function demoConnectors() {
  const inbound = [{ Name: 'From Northwind gateway', Enabled: true, ConnectorType: 'Partner', ConnectorSource: 'Default', SenderDomains: ['*'], SenderIPAddresses: ['203.0.113.0/24'], RequireTls: true, RestrictDomainsToIPAddresses: true, RestrictDomainsToCertificate: false, TlsSenderCertificateName: '', CloudServicesMailEnabled: false, TreatMessagesAsInternal: false, EFSkipLastIP: false, EFSkipIPs: [], EFUsers: [], WhenCreated: '2025-03-02T10:00:00Z', WhenChanged: '2026-10-12T16:20:00Z' }];
  const outbound = [{ Name: 'To the journaling service', Enabled: true, ConnectorType: 'Partner', ConnectorSource: 'Default', RecipientDomains: ['journal.fabrikam.example'], SmartHosts: ['smtp.journal.fabrikam.example'], UseMXRecord: false, TlsSettings: 'DomainValidation', TlsDomain: 'smtp.journal.fabrikam.example', IsTransportRuleScoped: false, RouteAllMessagesViaOnPremises: false, AllAcceptedDomains: false, IsValidated: true, LastValidationTimestamp: '2026-10-12T16:25:00Z', ValidationRecipients: ['test@journal.fabrikam.example'], WhenCreated: '2025-03-02T10:05:00Z', WhenChanged: '2026-10-12T16:24:00Z' }];
  const audit = [{ RunDate: '2026-10-12T16:24:00Z', Caller: 'admin@contoso.com', CmdletName: 'Set-OutboundConnector', ObjectModified: 'To the journaling service', Succeeded: true, Parameters: 'TlsSettings=DomainValidation; TlsDomain=smtp.journal.fabrikam.example' }];
  const traffic = [
    { SenderAddress: 'a@contoso.com', RecipientAddress: 'x@journal.fabrikam.example', Status: 'Delivered', FromIP: '', ToIP: '192.0.2.40' },
    { SenderAddress: 'b@contoso.com', RecipientAddress: 'y@journal.fabrikam.example', Status: 'Failed', FromIP: '', ToIP: '192.0.2.40' },
    { SenderAddress: 'p@northwind.example', RecipientAddress: 'megan.bowen@contoso.com', Status: 'Delivered', FromIP: '203.0.113.20', ToIP: '' },
  ];
  return { ok: true, source: 'demo', mode: 'connectors', window: { days: TRAFFIC_DAYS }, commands: [
    { ok: true, name: 'inbound', value: inbound }, { ok: true, name: 'outbound', value: outbound },
    { ok: true, name: 'audit', value: audit }, { ok: true, name: 'traffic', value: traffic },
  ] };
}

export function demoSmartHost(host) {
  return { ok: true, host, source: 'demo', dns: { ok: true, addresses: ['192.0.2.40'] }, tls: { ok: true, tls: true, protocol: 'TLSv1.3', authorized: true, subject: host, issuer: 'Fabrikam Example CA', names: [host], validFrom: '2026-06-01T00:00:00Z', validTo: '2027-01-15T00:00:00Z', banner: `220 ${host} ESMTP` } };
}

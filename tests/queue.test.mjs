import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseDeferDetail, predictNextHop, queueRows, queueByConnector, queueOutcome, normalizeQueueArgs, queueCommand, demoQueue, mxHealth, QUEUE_RANGES } from '../lib/queue.js';

test('time range: default is less than an hour; All is the 90-day trace limit', () => {
  assert.deepEqual(QUEUE_RANGES.map(r => r.value), ['1', '4', '8', '72', 'all']);
  assert.equal(normalizeQueueArgs(() => '').hours, 1);
  assert.equal(normalizeQueueArgs(() => 'bogus').hours, 1);
  assert.equal(normalizeQueueArgs(() => 'all').hours, 2160);
  assert.match(queueCommand({ hours: 1 }), /^Get-MessageTraceV2 -Status Pending -StartDate \(Get-Date\)\.AddHours\(-1\)/);
  assert.match(queueCommand({ hours: 72 }), /AddHours\(-72\)/);
  assert.match(queueCommand({ hours: 2160 }), /foreach \(\$w in 0\.\.8\)/);
});

test('defer reason gives the remote reply, host and IP', () => {
  const d = parseDeferDetail('Reason: [{LED=451 4.4.0 Primary target IP address responded with: "421 4.2.1 Unable to connect."};{MSG=};{FQDN=mx.fabrikam.example};{IP=192.0.2.25};{LRT=}]');
  assert.equal(d.code, '451 4.4.0');
  assert.equal(d.host, 'mx.fabrikam.example');
  assert.equal(d.ip, '192.0.2.25');
});

test('next hop is predicted from connectors and always labelled', () => {
  const outbound = [
    { Name: 'To Fabrikam', Enabled: true, RecipientDomains: ['fabrikam.example'], SmartHosts: ['smtp.fabrikam.example'], UseMXRecord: false },
    { Name: 'Wildcard', Enabled: true, RecipientDomains: ['*'], UseMXRecord: true },
    { Name: 'Rule only', Enabled: true, IsTransportRuleScoped: true, RecipientDomains: ['*'] },
  ];
  const a = predictNextHop('x@fabrikam.example', outbound);
  assert.equal(a.predicted, true);
  assert.equal(a.connector, 'To Fabrikam');
  assert.match(a.route, /Smart host smtp\.fabrikam\.example/);
  assert.match(a.ruleNote, /Rule only/);
  assert.equal(predictNextHop('x@other.example', outbound).connector, 'Wildcard');
  const none = predictNextHop('x@other.example', []);
  assert.equal(none.connector, '');
  assert.match(none.route, /MX record of other\.example/);
});

test('rows group by connector; a failed read is never an empty queue', () => {
  const data = demoQueue({ hours: 8 });
  const out = queueOutcome(data);
  assert.equal(out.kind, 'rows');
  const rows = queueRows(out.rows, out.details, [{ Name: 'To Fabrikam', Enabled: true, RecipientDomains: ['fabrikam.example'], SmartHosts: ['smtp.fabrikam.example'] }]);
  assert.equal(rows[0].lastDefer.host, 'smtp.fabrikam.example');
  const groups = queueByConnector(rows);
  assert.equal(groups[0].connector, 'To Fabrikam');
  assert.equal(groups[0].count, 2);
  assert.equal(groups[0].source, 'predicted');
  assert.equal(queueOutcome({ ok: true, commands: [{ ok: false, name: 'trace', error: 'boom' }] }).kind, 'error');
  assert.equal(queueOutcome({ ok: true, commands: [] }).kind, 'error');
  assert.equal(queueOutcome({ ok: true, commands: [{ ok: true, name: 'trace', value: [] }] }).kind, 'empty');
});

test('MX health skips onmicrosoft.com and flags MX that is not Exchange Online', () => {
  const rows = mxHealth([
    { name: 'contoso.onmicrosoft.com', dns: { mx: { records: [], exo: [], problems: [] } } },
    { name: 'contoso.com', dns: { mx: { records: [{ preference: 0, exchange: 'contoso-com.mail.protection.outlook.com' }], exo: [{}], problems: [] } } },
    { name: 'fabrikam.example', dns: { mx: { records: [{ preference: 10, exchange: 'mail.fabrikam.example' }], exo: [], problems: ['x'] } } },
  ]);
  assert.deepEqual(rows.map(r => [r.domain, r.status]), [['contoso.com', 'Healthy'], ['fabrikam.example', 'Not Exchange Online']]);
});

test('the queue read is read-only PowerShell and its panes start collapsed with copyable commands', () => {
  const ps = readFileSync(new URL('../server/Invoke-Ex360Command.ps1', import.meta.url), 'utf8');
  const block = ps.slice(ps.indexOf("$Mode -eq 'queue'"), ps.indexOf('Write-Result $out', ps.indexOf("$Mode -eq 'queue'")));
  assert.ok(block.length > 100);
  for (const verb of block.match(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g) || []) assert.match(verb, /^(Get|Invoke|Select|Where|ForEach)-/, verb);
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /panel\(h2\('Queued messages by connector'\)/);
  assert.match(app, /'Copy PowerShell'/);
});

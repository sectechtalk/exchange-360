// Holds and recovery: runs the real Purview block (holdsipps) of server/Invoke-Ex360Command.ps1 against the fake
// ExchangeOnlineManagement module in tests/fixtures. Needs PowerShell 7. Locally it is skipped without pwsh; the
// powershell job in .github/workflows/security.yml sets EX360_REQUIRE_PWSH=1 so there it must run.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pwsh = process.env.EX360_PWSH || 'pwsh';
const hasPwsh = spawnSync(pwsh, ['-NoProfile', '-Command', '1'], { encoding: 'utf8' }).status === 0;
const skip = !hasPwsh && process.env.EX360_REQUIRE_PWSH !== '1' && 'pwsh not installed';

function runHoldsIpps(shape = '') {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-holds-'));
  try {
    writeFileSync(path.join(dir, 'token'), 'fake-token');
    writeFileSync(path.join(dir, 'args.json'), '{}');
    const res = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', path.join(root, 'server', 'Invoke-Ex360Command.ps1'), '-TokenPath', path.join(dir, 'token'), '-Organization', 'contoso.onmicrosoft.com', '-UserPrincipalName', 'alex@contoso.com', '-Mode', 'holdsipps', '-ArgsPath', path.join(dir, 'args.json')], {
      encoding: 'utf8',
      env: { ...process.env, PSModulePath: path.join(root, 'tests', 'fixtures', 'fake-exo'), EX360_FAKE_IPPS: shape },
    });
    assert.ok(res.stdout, `no output; stderr: ${res.stderr}`);
    const out = JSON.parse(res.stdout);
    return name => out.commands.find(c => c.name === name);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const vals = c => (Array.isArray(c.value) ? c.value : c.value == null ? [] : [c.value]);
const list = v => (Array.isArray(v) ? v : v == null ? [] : [v]);

test('holds: every Purview read runs; policies use -DistributionDetail; one value per location', { skip }, () => {
  const read = runHoldsIpps();
  for (const name of ['retentionPolicies', 'retentionRules', 'cases', 'premiumCases', 'caseHolds', 'caseHoldRules', 'labels']) assert.equal(read(name)?.ok, true, `${name}: ${read(name)?.error}`);
  const keep = vals(read('retentionPolicies')).find(p => p.Name === 'Keep all mail 7 years');
  assert.deepEqual(list(keep.ExchangeLocation), ['All']);
  assert.deepEqual(list(keep.ExchangeLocationException), ['sales']);
  assert.ok(!keep.DetailError);
});

test('holds: eDiscovery holds are read for each standard and Premium case, each with its rule', { skip }, () => {
  const read = runHoldsIpps();
  assert.deepEqual(vals(read('caseHolds')).map(h => h.Name).sort(), ['Premium hold', 'Standard hold']);
  // Each hold says which case read found it, so a failed Premium read only affects Premium holds.
  assert.deepEqual(vals(read('caseHolds')).map(h => `${h.Name}:${h.CaseSource}`).sort(), ['Premium hold:premium', 'Standard hold:standard']);
  assert.equal(vals(read('caseHoldRules')).length, 2);
  assert.ok(vals(read('caseHoldRules')).every(r => r.PolicyGuid));
});

test('holds: a refused Premium read is listed as failed and standard holds are still read', { skip }, () => {
  const read = runHoldsIpps('premium-fails');
  assert.equal(read('premiumCases').ok, false);
  assert.deepEqual(vals(read('caseHolds')).map(h => h.Name), ['Standard hold']);
  assert.equal(vals(read('caseHolds'))[0].CaseSource, 'standard');
});

test('holds: an empty detailed read keeps the policy and says why', { skip }, () => {
  const read = runHoldsIpps('detail-empty');
  const keep = vals(read('retentionPolicies')).find(p => p.Name === 'Keep all mail 7 years');
  assert.ok(keep);
  assert.match(String(keep.DetailError), /returned nothing/);
});

test('holds: a case in both the standard and Premium lists is read once, as Premium', { skip }, () => {
  const read = runHoldsIpps('premium-in-both');
  assert.deepEqual(vals(read('caseHolds')).map(h => `${h.Name}:${h.CaseSource}`).sort(), ['Premium hold:premium', 'Standard hold:standard']);
  assert.equal(vals(read('caseHoldRules')).length, 2);
});

// Parses PowerShell text with the real parser (never runs it): errors, command names, single-quoted values, and any
// expression inside a double-quoted string.
function parsePs(items) {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-parse-'));
  try {
    writeFileSync(path.join(dir, 'cmds.json'), JSON.stringify(items.map(i => i.cmd)), 'utf8');
    const script = [
      '$cmds = @(Get-Content -Raw -Encoding utf8 $args[0] | ConvertFrom-Json)',
      '$out = foreach ($c in $cmds) {',
      '  $t = $null; $e = $null',
      '  $ast = [System.Management.Automation.Language.Parser]::ParseInput([string]$c, [ref]$t, [ref]$e)',
      '  $names = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })',
      "  $quoted = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -eq 'SingleQuoted' }, $true) | ForEach-Object { $_.Value })",
      '  $nested = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $n.NestedExpressions.Count -gt 0 }, $true)).Count',
      '  [pscustomobject]@{ errors = @($e).Count; names = $names; quoted = $quoted; nested = $nested }',
      '}',
      'ConvertTo-Json -InputObject @($out) -Depth 4',
    ].join('\n');
    writeFileSync(path.join(dir, 'parse.ps1'), script, 'utf8');
    const res = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', path.join(dir, 'parse.ps1'), path.join(dir, 'cmds.json')], { encoding: 'utf8' });
    assert.ok(res.stdout, `no output; stderr: ${res.stderr}`);
    const out = list(JSON.parse(res.stdout));
    assert.equal(out.length, items.length, res.stderr);
    return out;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const NASTY = ["Pat O'Brien", 'Pat O\u2019Brien \u2018x\u2019 \u201Ay\u201B', 'Pat $(Get-Date)', 'Pat `whoami` "quoted" \u201Ccurly\u201D', 'Line\nbreak\r\nname', "x'; Remove-Item C:\\ -Recurse; '"];

test('holds: not-checked commands parse as read-only Get-Mailbox lines with every value intact', { skip }, async () => {
  const { notCheckedCommands, oneLine } = await import('../lib/holds.js');
  const items = [];
  for (const name of NASTY) for (const cmd of notCheckedCommands({ notRead: ['softDeleted', 'inactive', 'mailboxes'], address: `${name}@contoso.com`, name }).split('\n')) items.push({ cmd, values: [oneLine(`${name}@contoso.com`), oneLine(name)] });
  parsePs(items).forEach((o, k) => {
    assert.equal(o.errors, 0, items[k].cmd);
    assert.equal(o.nested, 0, items[k].cmd);
    assert.ok(list(o.names).every(n => ['Get-Mailbox', 'Format-List', 'Where-Object'].includes(n)), `${items[k].cmd}: ${o.names}`);
    assert.ok(list(o.quoted).some(v => items[k].values.includes(v)), `${items[k].cmd}: ${o.quoted}`);
  });
});

test('holds: every restore command, placeholders filled, parses with only the expected commands and names kept whole', { skip }, async () => {
  const { restoreCommands, oneLine } = await import('../lib/holds.js');
  const allowed = ['Get-Mailbox', 'Format-List', 'Format-Table', 'Where-Object', 'Get-MailboxFolderStatistics', 'Get-RecoverableItems', 'Restore-RecoverableItems', 'Restore-MgDirectoryDeletedItem', 'New-MailboxRestoreRequest', 'New-Mailbox', 'Set-Mailbox', 'Get-Credential'];
  const items = [];
  for (const name of NASTY) for (const state of ['softDeleted', 'inactive', 'active']) {
    for (const c of restoreCommands({ state, displayName: name, exchangeGuid: `${name}-guid`, email: `${name}@contoso.com` })) {
      items.push({ cmd: c.command.replace(/<[^<>]+>/g, 'placeholder'), name: oneLine(name), state });
    }
  }
  parsePs(items).forEach((o, k) => {
    const { cmd, name } = items[k];
    assert.equal(o.errors, 0, cmd);
    assert.equal(o.nested, 0, `a double-quoted string runs code: ${cmd}`);
    assert.ok(list(o.names).every(n => allowed.includes(n)), `${cmd}: ${o.names}`);
    const quoted = list(o.quoted);
    if (/-TargetRootFolder/.test(cmd)) assert.ok(quoted.includes(`Restored ${name}`) || quoted.includes(`Inactive ${name}`), `${cmd}: ${quoted}`);
    if (/-DisplayName/.test(cmd)) assert.ok(quoted.includes(name), `${cmd}: ${quoted}`);
    if (/-Identity|-SourceMailbox|-InactiveMailbox /.test(cmd)) assert.ok(quoted.some(v => v === `${name}-guid` || v === `${name}@contoso.com`), `${cmd}: ${quoted}`);
  });
});

// The history's policy audit search (EXO 'holds' mode): runs the real $auditRow and policyHistory blocks of the script
// against the fake module, with the real Invoke-Read, so paging, both Parameters shapes and a failed search are tested.
function runPolicyHistory(shape = '', policyStart = '') {
  const ps = readFileSync(path.join(root, 'server', 'Invoke-Ex360Command.ps1'), 'utf8');
  const ir = ps.slice(ps.indexOf('function Invoke-Read('), ps.indexOf('\n}\n', ps.indexOf('function Invoke-Read(')) + 3);
  const a = ps.indexOf('        $auditRow = { param($r)');
  const b = ps.indexOf('        if ($request.audit -and @($request.audit.operations).Count) {');
  assert.ok(a > 0 && b > a, 'policy history block found');
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-polhist-'));
  try {
    writeFileSync(path.join(dir, 'args.json'), JSON.stringify({ audit: { policyOperations: ['Set-RetentionCompliancePolicy', 'New-ComplianceTag'], policyStart } }));
    writeFileSync(path.join(dir, 'run.ps1'), ['Import-Module ExchangeOnlineManagement -ErrorAction Stop', '$request = Get-Content -Raw $args[0] | ConvertFrom-Json', '$out = [ordered]@{ commands = @() }', ir, ps.slice(a, b), '$out | ConvertTo-Json -Depth 6 -Compress'].join('\n'), 'utf8');
    const res = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', path.join(dir, 'run.ps1'), path.join(dir, 'args.json')], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...process.env, PSModulePath: path.join(root, 'tests', 'fixtures', 'fake-exo'), EX360_FAKE_AUDIT: shape } });
    assert.ok(res.stdout, `no output; stderr: ${res.stderr}`);
    const out = JSON.parse(res.stdout);
    return { read: list(out.commands).find(c => c.name === 'policyHistory'), meta: out.policyHistoryMeta };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('history: the policy audit search keeps both Parameters shapes and each record id', { skip }, async () => {
  const { read, meta } = runPolicyHistory();
  assert.equal(read.ok, true, read.error);
  const rows = vals(read);
  assert.equal(rows.length, 2);
  assert.deepEqual(list(rows[0].Parameters), ['Identity=P', 'Enabled=False']);
  assert.equal(rows[0].ParametersText, '');
  assert.deepEqual(list(rows[1].Parameters), []);
  assert.equal(rows[1].ParametersText, '-Identity P -Enabled False');
  assert.deepEqual(rows.map(r => r.Id), ['id-0', 'id-1']);
  assert.equal(meta.count, 2);
  assert.equal(meta.truncated, false);
  assert.equal(meta.clipped, true, 'no start: searched from 90 days back');
  const { holdAuditRows } = await import('../lib/holds-runs.js');
  const { historyFromAudit } = await import('../lib/holds-history.js');
  const h = historyFromAudit(holdAuditRows(rows));
  assert.equal(new Set(h.map(e => e.id)).size, 2);
});

test('history: the policy audit search starts where asked and pages past 5,000 records', { skip }, () => {
  const start = new Date(Date.now() - 3 * 86400000).toISOString().replace(/\.\d+Z$/, 'Z');
  const { read, meta } = runPolicyHistory('big', start);
  assert.equal(read.ok, true, read.error);
  assert.equal(vals(read).length, 10000);
  assert.equal(meta.count, 10000);
  assert.equal(meta.clipped, false);
  assert.equal(meta.start, start);
});

test('history: a failed policy audit search is a failed read, never an empty one', { skip }, () => {
  const { read } = runPolicyHistory('fail');
  assert.equal(read.ok, false);
  assert.match(read.error, /timed out/);
});

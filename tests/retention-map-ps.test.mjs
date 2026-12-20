// Retention and hold policies: runs the real Purview block of server/Invoke-Ex360Command.ps1 against the fake
// ExchangeOnlineManagement module in tests/fixtures. Needs PowerShell 7. Locally it is skipped without pwsh; the
// powershell job in .github/workflows/security.yml sets EX360_REQUIRE_PWSH=1 so there it must run.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const pwsh = process.env.EX360_PWSH || 'pwsh';
const hasPwsh = spawnSync(pwsh, ['-NoProfile', '-Command', '1'], { encoding: 'utf8' }).status === 0;
const required = process.env.EX360_REQUIRE_PWSH === '1';
const skip = !hasPwsh && !required && 'pwsh not installed';

test('PowerShell 7 is present where the PowerShell tests are required', { skip: !required && 'not required here' }, () => {
  assert.ok(hasPwsh, `${pwsh} did not start`);
});

function runIpps(shape = '') {
  const dir = mkdtempSync(path.join(tmpdir(), 'ex360-rm-'));
  try {
    writeFileSync(path.join(dir, 'token'), 'fake-token');
    writeFileSync(path.join(dir, 'args.json'), '{}');
    const res = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', path.join(root, 'server', 'Invoke-Ex360Command.ps1'), '-TokenPath', path.join(dir, 'token'), '-Organization', 'contoso.onmicrosoft.com', '-UserPrincipalName', 'alex@contoso.com', '-Mode', 'retentionmapipps', '-ArgsPath', path.join(dir, 'args.json')], {
      encoding: 'utf8',
      env: { ...process.env, PSModulePath: path.join(root, 'tests', 'fixtures', 'fake-exo'), EX360_FAKE_IPPS: shape },
    });
    assert.ok(res.stdout, `no output; stderr: ${res.stderr}`);
    const out = JSON.parse(res.stdout);
    const read = name => out.commands.find(c => c.name === name);
    return { out, read };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const vals = c => (Array.isArray(c.value) ? c.value : c.value == null ? [] : [c.value]);
const list = v => (Array.isArray(v) ? v : v == null ? [] : [v]);

test('policy reads run, use -DistributionDetail locations, and keep one value per location object', { skip }, () => {
  const { read } = runIpps();
  for (const name of ['policies', 'appPolicies', 'rules', 'appRules', 'labels', 'cases', 'premiumCases', 'caseHolds', 'caseHoldRules']) assert.equal(read(name)?.ok, true, `${name}: ${read(name)?.error}`);
  const keep = vals(read('policies')).find(p => p.Name === 'Keep all mail 7 years');
  assert.deepEqual(list(keep.ExchangeLocation), ['All'], 'locations come from the -DistributionDetail read');
  assert.deepEqual(list(keep.ExchangeLocationException), ['sales'], 'one excluded mailbox is one entry');
  assert.ok(!keep.DetailError);
  assert.deepEqual(list(vals(read('appPolicies'))[0].ExchangeLocation), ['All']);
});

test('eDiscovery holds are read for each standard and Premium case, and each hold has its rule', { skip }, () => {
  const { read } = runIpps();
  assert.deepEqual(vals(read('caseHolds')).map(h => h.Name).sort(), ['Premium hold', 'Standard hold']);
  assert.deepEqual(list(vals(read('caseHolds'))[0].ExchangeLocation), ['megan']);
  assert.equal(vals(read('caseHoldRules')).length, 2);
  assert.ok(vals(read('caseHoldRules')).every(r => r.PolicyGuid && r.ContentMatchQuery === 'subject:merger'));
});

test('a refused Premium case read is listed as failed and the standard holds are still read', { skip }, () => {
  const { read } = runIpps('premium-fails');
  assert.equal(read('premiumCases').ok, false);
  assert.match(read('premiumCases').error, /not licensed/);
  assert.equal(read('cases').ok, true);
  assert.deepEqual(vals(read('caseHolds')).map(h => h.Name), ['Standard hold']);
});

test('a detailed read that returns nothing keeps the policy and marks its locations unverified', { skip }, () => {
  const { read } = runIpps('detail-empty');
  const pols = vals(read('policies'));
  assert.equal(pols.length, 2);
  const keep = pols.find(p => p.Name === 'Keep all mail 7 years');
  assert.match(String(keep.DetailError), /returned nothing/);
});

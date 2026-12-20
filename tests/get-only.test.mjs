import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
function files(dir, ext) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out.push(...files(full, ext));
    else if (full.endsWith(ext)) out.push(full);
  }
  return out;
}

const SNAPSHOT_POST = "getJson('/api/snapshots/start', { method: 'POST',";
// DLP backtest Engine 2: the one page request that creates tenant objects (compliance searches named ex360-backtest-*,
// removed by the same run), sent only after the person ticks the confirmation.
const BACKTEST_POST = "getJson(`/api/dlp-backtest/search${ctx.demo ? '?demo=1' : ''}`, { method: 'POST',";
// Outlook on this PC > Run it remotely: asks Intune to run the read-only ex360-outlook remediation on one device, sent
// only after the person ticks the confirmation (owner, 2026-11-29: "I want this implemented for ex360").
const INTUNE_RUN_POST = "fetch('/api/intune/outlook/run', { method: 'POST',";
// Holds and recovery > Saved runs: starts a read-only run saved as a file on the PC, and saves the schedule file on the
// PC (owner, 2026-11-30: "Baseline, daily diff, weekly full"). Neither changes the tenant.
const HOLDS_RUN_POST = "const postJson = (url, body) => fetch(url, { method: 'POST',";
// Single recipient > Group and DL Memberships > Wizard: the one page request that changes the tenant (group membership and
// group settings), as the signed-in person, sent only after they tick the confirmation (owner, 2026-12-02: "I want to be
// able to perform this end to end in the UI").
// Mailboxes > Weekly storage runs: the same helper, in quotas-page.js: starts a read-only run saved as a file on the PC
// and saves the weekly schedule file on the PC (owner, 2026-12-13: weekly, Saturday evening). Neither changes the tenant.
const GROUP_CHANGE_POST = "const sendChange = (url, body) => fetch(url, { method: 'POST',";
// New hire > Feature requests: files a feature request or bug report as a change request with the person's own sign-in
// (owner, 2026-12-04: the Feature requests page in every 360 app). It never touches the tenant.
const FEEDBACK_POST = "get('/api/feedback/tickets', { method: 'POST',";
const allowed = text => text.replace(FEEDBACK_POST, '').replace(SNAPSHOT_POST, '').replace(BACKTEST_POST, '').replace(INTUNE_RUN_POST, '').replace(HOLDS_RUN_POST, '').replace(GROUP_CHANGE_POST, '');

test('page scripts only GET', () => {
  const offenders = [];
  for (const file of [...files(path.join(root, 'public'), '.js'), ...files(path.join(root, 'lib'), '.js')]) {
    // The one POST a page may send: Config snapshots starting a read-only snapshot saved on the PC (never a tenant write).
    const text = allowed(readFileSync(file, 'utf8'));
    if (/\bfetch\s*\([^)]*method\s*:\s*['"](?!GET)/i.test(text) || /\bmethod:\s*['"](POST|PUT|PATCH|DELETE)['"]/i.test(text)) offenders.push(path.relative(root, file));
  }
  assert.deepEqual(offenders, []);
});

test('the server rejects tenant writes and allows one local collector POST', () => {
  const server = readFileSync(path.join(root, 'server', 'index.mjs'), 'utf8');
  // The only other POST: starting a config snapshot, which reads the tenant (Get- only) and writes a file on the PC.
  assert.match(server, /req\.method === 'POST' && url\.pathname === '\/api\/snapshots\/start'/);
  assert.match(server, /const backtestPost = req\.method === 'POST' && url\.pathname === '\/api\/dlp-backtest\/search'/);
  assert.match(server, /body\.confirm !== 'create-ex360-backtest-searches'/);
  assert.match(server, /const intuneRunPost = req\.method === 'POST' && url\.pathname === '\/api\/intune\/outlook\/run'/);
  assert.match(server, /const problem = validRun\(body\);/);
  assert.match(server, /const holdsRunPost = req\.method === 'POST' && url\.pathname === '\/api\/holds\/runs\/start'/);
  assert.match(server, /const holdsSchedulePost = req\.method === 'POST' && url\.pathname === '\/api\/holds\/schedule'/);
  assert.match(server, /const quotaRunPost = req\.method === 'POST' && url\.pathname === '\/api\/quotas\/runs\/start'/);
  assert.match(server, /const quotaSchedulePost = req\.method === 'POST' && url\.pathname === '\/api\/quotas\/schedule'/);
  assert.match(server, /const groupChangePost = req\.method === 'POST' && url\.pathname === '\/api\/group-change'/);
  assert.match(server, /if \(body\.confirm !== CONFIRM_WORD\)/);
  assert.match(server, /const feedbackPost = feedback && req\.method === 'POST' && url\.pathname === '\/api\/feedback\/tickets'/);
  assert.equal((server.match(/req\.method === 'POST'/g) || []).length, 10);
  assert.match(server, /pathname === '\/api\/outlook-client'/);
  assert.match(server, /req\.method !== 'GET'/);
  assert.doesNotMatch(server, /graph\.microsoft\.com[\s\S]{0,80}method:\s*['"]POST/i);
});

// The only requests the server sends that are not GETs. None changes the tenant:
// - advanced hunting runs a read-only KQL query (POST /security/runHuntingQuery, ThreatHunting.Read.All);
// - the sign-in redeems a code or refresh token at Entra's token endpoint;
// - the MCP bridge forwards a tool call to this app on 127.0.0.1;
// - Config snapshots saves a snapshot file to snapshotStore (the person's own backup service), never to Microsoft.
const SERVER_POSTS = {
  'graph.mjs': /fetch\('https:\/\/graph\.microsoft\.com\/v1\.0\/security\/runHuntingQuery', \{\s*method: 'POST',/,
  'index.mjs': /fetch\(tokenEndpoint\(TENANT\), \{ method: 'POST',/,
  'mcp-stdio.mjs': /fetch\(ENDPOINT, \{\s*method: 'POST',/,
  // Outlook on this PC > Run it remotely: Intune runs the read-only ex360-outlook remediation on one device (confirmed).
  'intune-run.mjs': /fetcher\(`\$\{BETA\}\/deviceManagement\/managedDevices\/\$\{encodeURIComponent\(deviceId\)\}\/initiateOnDemandProactiveRemediation`, \{\s*method: 'POST',/,
  // Group and DL Memberships > Wizard: a dynamic Microsoft 365 group's membership rule, as the signed-in person, confirmed.
  'group-change.mjs': /fetch\(`https:\/\/graph\.microsoft\.com\/v1\.0\/groups\/\$\{g\.id\}`, \{\s*method: 'PATCH',/,
  // New hire > Feature requests: sends the ticket to the person's own change-request service, never to Microsoft.
  'feedback.mjs': /fetcher\(`\$\{config\.url\}\/api\/tickets`, \{ method: 'POST',/,
  'snapshots.mjs': [/save: async text => call\('POST', '\/api\/ex360\/snapshots', text\),/, /fetcher\(`\$\{settings\.url\}\$\{p\}`, \{\s*method,/],
};

test('Graph is only read: every server request is a GET except hunting, sign-in and the local MCP bridge', () => {
  for (const file of files(path.join(root, 'server'), '.mjs')) {
    const name = path.basename(file);
    let text = readFileSync(file, 'utf8');
    for (const allowed of [SERVER_POSTS[name] || []].flat()) {
      assert.match(text, allowed, `${name}: the documented POST is still there`);
      text = text.replace(allowed, '');
    }
    assert.doesNotMatch(text, /method:\s*['"`](POST|PUT|PATCH|DELETE|MERGE)['"`]/i, `${name} sends no other write`);
    assert.doesNotMatch(text, /method:\s*[A-Za-z_$][\w$]*\s*[,}]/, `${name}: no request method taken from a variable`);
    assert.doesNotMatch(text, /[{,]\s*method\s*[,}]/, `${name}: no request method passed as shorthand`);
    assert.doesNotMatch(text, /\bcall\(\s*['"`](POST|PUT|PATCH|DELETE|MERGE)['"`]/i, `${name}: no write through a request helper`);
  }
  const graph = readFileSync(path.join(root, 'server', 'graph.mjs'), 'utf8');
  // The hunting body is the query alone, and the report download never carries the Graph token.
  assert.match(graph, /body: JSON\.stringify\(\{ Query: query \}\)/);
  assert.match(graph, /res = await fetch\(target, \{ redirect: 'follow' \}\)/);
  assert.match(readFileSync(path.join(root, 'server', 'mcp-stdio.mjs'), 'utf8'), /const ENDPOINT = process\.env\.EX360_MCP_URL \|\| `http:\/\/127\.0\.0\.1:/);
});

test('Exchange script is Get- only', () => {
  const text = readFileSync(path.join(root, 'server', 'Invoke-Ex360Command.ps1'), 'utf8');
  assert.match(text, /Get-MessageTraceV2/);
  assert.match(text, /Connect-ExchangeOnline -AccessToken/);
  assert.match(text, /Connect-ExchangeOnline -AccessToken \$token -UserPrincipalName/);
  assert.match(text, /Connect-IPPSSession -AccessToken \$token -UserPrincipalName/);
  assert.doesNotMatch(text, /\b(Set|New|Remove|Enable|Disable|Update)-[A-Za-z]+/);
});

for (const file of files(path.join(root, 'public'), '.js')) {
  test(`GET-only file ${path.basename(file)}`, () => {
    const text = allowed(readFileSync(file, 'utf8'));
    assert.doesNotMatch(text, /XMLHttpRequest|\.send\(|axios\.|method:\s*['"]POST/);
  });
}

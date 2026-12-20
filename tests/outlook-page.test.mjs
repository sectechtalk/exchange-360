// Troubleshoot > Outlook on this PC (owner, 2026-11-29): a Tier 2 technician runs the read-only collector on the
// user's PC, opens the saved report here and follows findings with exact next steps.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { outlookFindings, checkOutlookReport, loadBehaviorWords } from '../lib/outlook-findings.js';
import { DEMO_ORG } from '../lib/demo.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const GB = 1024 ** 3;

test('the demo report gives findings worst first, each with a next step', () => {
  const f = outlookFindings(DEMO_ORG.outlook);
  const order = { crit: 0, warn: 1, info: 2, ok: 3 };
  for (let i = 1; i < f.length; i++) assert.ok(order[f[i - 1].level] <= order[f[i].level]);
  for (const x of f) { assert.ok(x.title && x.detail && x.next, x.title); }
  assert.ok(f.some(x => /set to load but not loaded/.test(x.title)));
  assert.ok(f.some(x => /crashed or hung 2 times/.test(x.title) && /ContosoCRM\.dll/.test(x.detail)));
});

test('size limits, network PSTs, failed connections, missing PRT and crashes are called out', () => {
  const f = outlookFindings({
    computer: 'PC1', outlook: { version: '16.0.1', bitness: '32-bit', updatesEnabled: false },
    profiles: [{ name: 'Outlook' }],
    dataFiles: [{ name: 'a.ost', type: 'ost', bytes: 49.9 * GB }, { name: 'b.pst', type: 'pst', path: '\\\\fs01\\home\\b.pst', bytes: 1 }],
    identity: { dsregOk: true, azureAdJoined: 'YES', azureAdPrt: 'NO' },
    officeAccounts: [],
    network: { tcp: [{ target: 'outlook.office365.com:443', ok: false }], https: [] },
    crashes: { days: 7, events: [{ kind: 'Crash', module: 'x.dll' }, { kind: 'Crash' }, { kind: 'Hang' }] },
    errors: [{ section: 'dsregcmd /status', message: 'boom' }],
  });
  const t = f.map(x => `${x.level} ${x.title}`);
  for (const want of [/^crit a\.ost is at its size limit/, /^crit b\.pst is a PST on a network share/, /^crit Cannot reach outlook\.office365\.com:443/, /^warn No Primary Refresh Token/, /^crit Outlook crashed or hung 3 times/, /^warn Office updates are turned off/, /^info 32-bit Office/, /^warn Office is not signed in/, /^info Could not read: dsregcmd/]) assert.ok(t.some(x => want.test(x)), String(want));
});

test('version 1 reports (connectivity only) still open', () => {
  assert.equal(checkOutlookReport({ computer: 'OLD', outlook: { version: '16' }, connectivity: [{ target: 'outlook.office365.com:443', ok: false }] }).ok, true);
  assert.ok(outlookFindings({ computer: 'OLD', outlook: { version: '16' }, profiles: [{ name: 'p' }], connectivity: [{ target: 'outlook.office365.com:443', ok: false }] }).some(x => /Cannot reach/.test(x.title)));
  assert.equal(checkOutlookReport({ schema: 'sectechtalk.mailflow-config' }).ok, false);
  assert.equal(checkOutlookReport([]).ok, false);
  assert.equal(loadBehaviorWords(2), 'Should load at startup but is not loaded (turned off or failed)');
});

test('the page gives numbered Tier 2 steps with exact labels, and every button shows feedback', () => {
  const page = read('public/outlook-page.js');
  for (const label of ['Download Collect-Ex360Outlook.ps1', 'Open a report file (.json)', 'Show the last posted report', 'Copy the step 6 command', 'Windows PowerShell', 'Unblock-File .\\\\Collect-Ex360Outlook.ps1', 'powershell -ExecutionPolicy Bypass -File .\\\\Collect-Ex360Outlook.ps1', 'Done in N seconds', 'If a step fails']) assert.ok(page.includes(label), label);
  assert.equal((page.match(/el\('button'/g) || []).length, 7, 'a new button needs busy() or flash(), then update this count');
  assert.match(page, /busy\(openFile, 'Reading the file…'/);
  assert.match(page, /busy\(lastPosted, 'Reading…'/);
  assert.match(page, /flash\(copyLine, 'Copied'\)/);
  assert.match(page, /flash\(download, 'Downloaded'\)/);
  // Every pane goes through panel() (collapsed by default); opening a report opens Findings so the result shows.
  assert.doesNotMatch(page, /el\('section'/);
  assert.match(page, /if \(announce\) \{ openPane\(findingsPane\)/);
  // The one POST: Run it remotely, after the confirmation tick (tests/get-only.test.mjs allows exactly this call).
  assert.equal((page.match(/method:\s*'POST'/g) || []).length, 1);
  assert.match(page, /fetch\('\/api\/intune\/outlook\/run', \{ method: 'POST'/);
  assert.match(page, /tick\.addEventListener\('change', \(\) => \{ run\.disabled = !tick\.checked; \}\)/);
});

test('the collector saves a file, only reads, and posts only to Exchange 360', () => {
  const ps = read('public/Collect-Ex360Outlook.ps1');
  assert.match(ps, /\[IO\.File\]::WriteAllText\(\$path, \$json/);
  assert.match(ps, /GetFolderPath\('Desktop'\)/);
  assert.match(ps, /Ex360-Outlook-\{0\}-\{1\}\.json/);
  assert.equal((ps.match(/-Method Post/g) || []).length, 1);
  assert.match(ps, /-Method Post -Uri \(\$Server\.TrimEnd\('\/'\) \+ '\/api\/outlook-client'\)/);
  const verbs = [...ps.matchAll(/\b(Set|New|Remove|Add|Clear|Stop|Start|Restart|Enable|Disable|Install|Uninstall|Rename|Move|Copy)-[A-Z][A-Za-z]+/g)].map(m => m[0]);
  assert.deepEqual([...new Set(verbs)].sort(), ['New-Item', 'New-Object'], 'only New-Object (TcpClient, UTF8Encoding) and New-Item (the ProgramData\\Ex360 folder in -Intune mode)');
  assert.match(ps, /New-Item -ItemType Directory -Path \$dir -Force/);
});

test('remote run: the compact Intune line expands into a report and findings', async () => {
  const { parseCompactLine } = await import('../lib/outlook-findings.js');
  const c = { s: 'ex360ol', v: 1, at: '2026-11-29T15:00:00Z', pc: 'PC9', u: 'CONTOSO\\adele', fr: 2, tot: 250, up: 30,
    ol: { v: '16.0.1', ch: 'Current Channel', b: '64-bit', upd: true, cl: true, nw: false, un: null, run: true },
    pr: ['Outlook'], f: [{ n: 'a.ost', t: 'ost', g: 50, unc: false }], a: [{ n: 'CRM', lb: 2 }], di: 0,
    id: { ok: true, aj: 'YES', prt: 'NO' }, oa: ['adele@contoso.com'], ad: { d: 'contoso.com', h: 'autodiscover.outlook.com', e: 'adele@contoso.com', u: 'https://outlook.office365.com/autodiscover/autodiscover.xml' },
    t: [{ n: 'outlook.office365.com:443', ok: true }], h: [{ n: '', ok: true, st: 200 }], cr: { n: 1, m: ['crm.dll'] }, e: [] };
  const r = parseCompactLine(`some noise\nEX360OL1 ${JSON.stringify(c)}`);
  assert.equal(r.computer, 'PC9');
  const t = outlookFindings(r).map(f => f.title).join(' | ');
  for (const want of [/a\.ost is at its size limit/, /set to load but not loaded/, /No Primary Refresh Token/, /Low disk space/, /crashed or hung 1 time/, /Exchange Online Autodiscover found this mailbox/]) assert.match(t, want);
  assert.equal(parseCompactLine('no line here'), null);
  assert.equal(parseCompactLine('EX360OL1 {broken'), null);
  assert.match(outlookFindings({ ...r, user: 'WORKGROUP\\PC9$' })[0].title, /ran as SYSTEM/);
});

test('remote run: detect.ps1 is the collector with -Intune on, and the server only runs ex360-outlook', async () => {
  const { buildDetect } = await import('../tools/build-intune.mjs');
  assert.equal(read('public/intune/ex360-outlook/detect.ps1'), buildDetect(read('public/Collect-Ex360Outlook.ps1')), 'run node tools/build-intune.mjs');
  const ps = read('public/Collect-Ex360Outlook.ps1');
  assert.match(ps, /Write-Output \("EX360OL1 " \+ \$line\)/);
  assert.match(ps, /if \(\$line\.Length -le 1990\) \{ break \}/);
  const run = await import('../server/intune-run.mjs');
  assert.equal(run.validRun({}), 'Tick the confirmation first.');
  assert.equal(run.validRun({ confirm: run.RUN_CONFIRM, deviceId: 'x', scriptId: 'y' }), 'Pick a device from the list first.');
  const dev = 'aaaaaaaa-0000-4000-8000-000000000001';
  const mine = 'aaaaaaaa-0000-4000-8000-000000000002';
  const other = 'aaaaaaaa-0000-4000-8000-00000000c0de';
  const list = async () => ({ ok: true, value: [{ id: mine, displayName: 'ex360-outlook', lastModifiedDateTime: '2026-11-29' }, { id: other, displayName: 'Something else' }] });
  const calls = [];
  const fetcher = async (url, opts) => { calls.push([url, opts]); return { ok: true }; };
  const refused = await run.runOnDevice('t', { deviceId: dev, scriptId: other }, { list, fetcher });
  assert.equal(refused.ok, false);
  assert.equal(calls.length, 0, 'a package not named ex360-outlook is never sent');
  const sent = await run.runOnDevice('t', { deviceId: dev, scriptId: mine }, { list, fetcher });
  assert.equal(sent.ok, true);
  assert.match(calls[0][0], /\/managedDevices\/aaaaaaaa-0000-4000-8000-000000000001\/initiateOnDemandProactiveRemediation$/);
  assert.deepEqual(JSON.parse(calls[0][1].body), { scriptPolicyId: mine });
  assert.match(run.deviceSearchPath("o'brien"), /startswith\(deviceName%2C'o''brien'\)/);
  const got = await run.readResult('t', { deviceId: dev, scriptId: mine }, async () => ({ ok: true, json: { value: [{ managedDevice: { id: dev }, detectionState: 'success', lastStateUpdateDateTime: '2026-11-29T15:00:00Z', preRemediationDetectionScriptOutput: 'EX360OL1 {}' }] } }));
  assert.deepEqual([got.found, got.output], [true, 'EX360OL1 {}']);
});

test('fixes from the first real run on 2026-11-29: 64-bit relaunch, crash filter, work address, short add-in list', async () => {
  const ps = read('public/Collect-Ex360Outlook.ps1');
  assert.match(ps, /Is64BitOperatingSystem -and -not \[Environment\]::Is64BitProcess/);
  assert.match(ps, /Sysnative\\WindowsPowerShell\\v1\.0\\powershell\.exe/);
  assert.match(ps, /if \(\$Domain\) \{ \$again \+= @\('-Domain', \$Domain\) \}/);
  assert.match(ps, /ProviderName = 'Application Error', 'Application Hang'/);
  assert.match(ps, /\$consumer = '@\(gmail\|/);
  assert.match(ps, /whoami\.exe" \/upn/);
  assert.match(ps, /an = @\(\$addins\)\.Count/);
  const { parseCompactLine } = await import('../lib/outlook-findings.js');
  const r = parseCompactLine('EX360OL1 ' + JSON.stringify({ s: 'ex360ol', v: 1, pc: 'P', u: 'D\\u', ol: { v: '16' }, pr: ['O'], a: [], an: 9 }));
  assert.equal(r.addinCount, 9);
  assert.ok(!outlookFindings(r).some(f => /No COM add-ins/.test(f.title)), 'nine add-ins loading normally is not "none registered"');
});

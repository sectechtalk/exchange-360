// Troubleshoot > Outlook on this PC. A Tier 2 technician runs public/Collect-Ex360Outlook.ps1 on the user's PC
// (read-only, no admin), which saves a JSON report on the Desktop. Open that file here, or, on the PC that runs
// Exchange 360, the script also posts it and "Show the last posted report" reads it back. The file stays in this
// browser; nothing is sent anywhere. Findings come from lib/outlook-findings.js.
import { openDetails } from './grid.js';
import { outlookFindings, checkOutlookReport, loadBehaviorWords, gb, LEVELS, parseCompactLine } from '/lib/outlook-findings.js';

const DASH = '—';
// Kept for the visit: the report you opened stays when you come back to the page.
const view = { report: null, from: '', notice: null };
// Run it remotely: the device picked and the run sent, kept for the visit.
const remote = { query: '', device: null, sentAt: '', tries: 0, timer: 0 };

const RUN_STEPS = [
  ['Sign in to the user\'s PC as the user.', 'The script reads that person\'s Outlook settings (their registry and AppData folder). If you sign in as yourself, or choose "Run as administrator" with another account, you read the wrong profile. Remote help (Quick Assist or your remote tool) with the user signed in is fine.'],
  ['Get the script onto the user\'s PC.', 'On this page click "Download Collect-Ex360Outlook.ps1" (the blue button just above these steps). Copy the file to the user\'s Downloads folder (Teams chat, OneDrive or USB). Success: Collect-Ex360Outlook.ps1 is in C:\\Users\\<user>\\Downloads.'],
  ['Open Windows PowerShell as the user.', 'Click Start, type Windows PowerShell, then click "Windows PowerShell" (the app, not "Run as administrator"). Success: a blue or black window with a prompt like PS C:\\Users\\<user>>.'],
  ['Go to the Downloads folder.', 'Type: cd $HOME\\Downloads and press Enter. Success: the prompt ends in \\Downloads>.'],
  ['Unblock the downloaded file.', 'Type: Unblock-File .\\Collect-Ex360Outlook.ps1 and press Enter. Success: no message at all.'],
  ['Run the collector.', 'Type: powershell -ExecutionPolicy Bypass -File .\\Collect-Ex360Outlook.ps1 and press Enter. Bypass applies to this one run only and changes no setting on the PC. Success: lines such as "Reading Outlook..." and "Checking the network...", then in green "Done in N seconds. Nothing on this PC was changed." and "Saved: C:\\Users\\<user>\\Desktop\\Ex360-Outlook-<PC>-<date>-<time>.json". A yellow "Not posted" line is expected on a user\'s PC. It takes 10 to 40 seconds.'],
  ['Bring the report back.', 'Copy the Ex360-Outlook-....json file from the user\'s Desktop to the PC that runs Exchange 360 (Teams chat, OneDrive or USB). It holds the PC name, the user\'s sign-in name and work address, Outlook file paths, add-in names and network results. No passwords, tokens or mail content.'],
  ['Open it here.', 'On this page scroll to the "Open a report" pane, click "Expand" on its right, then click "Open a report file (.json)" and choose the file. Success: a green box says "Opened <file> from <PC>", and the Findings pane opens by itself.'],
  ['Work through Findings from the top.', 'Red "Fix this" first, then amber "Check this". Each finding says what was seen, why it matters and the exact next step. The panes under Findings hold the raw facts if you need them.'],
  ['After a fix, run it again.', 'Repeat step 6 on the user\'s PC and open the new file. The old finding should be gone.'],
];

const IF_IT_FAILS = [
  ['"running scripts is disabled on this system"', 'You typed .\\Collect-Ex360Outlook.ps1 on its own. Use the full line from step 6, starting with powershell -ExecutionPolicy Bypass. If the message still appears, a Group Policy or Intune policy blocks scripts on this PC. Ask your endpoint team, or wait for the remote option.'],
  ['"cannot be loaded. The file ... is not digitally signed"', 'Run step 5 (Unblock-File) and then step 6 again.'],
  ['"Cannot find path ...Collect-Ex360Outlook.ps1"', 'The file is not in Downloads. Type: dir $HOME\\Downloads\\Collect* to find it, or cd to the folder where you saved it.'],
  ['Red text that ends the script before "Saved:"', 'Take a screenshot of the red text and send it to the Exchange 360 owner. Every part the script cannot read is normally listed under "Could not read" instead, so a stop is a bug.'],
  ['No file on the Desktop', 'Read the "Saved:" line. When the Desktop is redirected or missing, the file goes to the user\'s home folder (C:\\Users\\<user>).'],
];

const READS = [
  ['This PC', 'Windows version, uptime, free space on the system drive', 'Win32_OperatingSystem and Win32_LogicalDisk', 'A full disk stops the OST syncing; long uptime delays Office fixes.'],
  ['Outlook', 'Build, update channel, 32 or 64-bit, updates on or off, classic or new Outlook, open or not', 'HKLM\\...\\ClickToRun\\Configuration, App Paths\\OUTLOOK.EXE, the new Outlook app package, the OUTLOOK process', 'Most fixes start with "is it current and which Outlook is it".'],
  ['Profiles and data files', 'Outlook profiles, default profile, every OST and PST with size and last write', 'HKCU\\...\\16.0\\Outlook\\Profiles and %LOCALAPPDATA%\\Microsoft\\Outlook, Documents\\Outlook Files', 'Full or huge OSTs, PSTs on network shares, extra profiles.'],
  ['Policies', 'Cached Exchange Mode policy, sync window, OST/PST size limit', 'HKCU\\Software\\Policies\\Microsoft\\Office\\16.0\\Outlook', 'Online-only mode and size caps set by Intune or Group Policy.'],
  ['Add-ins', 'COM add-ins, their LoadBehavior, items Outlook disabled after errors', 'HKCU and HKLM ...\\Office\\Outlook\\Addins, ...\\Outlook\\Resiliency\\DisabledItems', 'The most common cause of crashes and slow starts.'],
  ['Sign-in', 'Entra join, domain join, Primary Refresh Token, Office work accounts', 'dsregcmd /status and HKCU\\...\\Common\\Identity\\Identities', 'Password prompts that never stop.'],
  ['Autodiscover', 'autodiscover CNAME, Exchange Online Autodiscover answer for the work address, registry overrides', 'Resolve-DnsName, https://autodiscover-s.outlook.com (anonymous), HKCU\\...\\Outlook\\AutoDiscover', 'Profiles that will not set up or point at the wrong server.'],
  ['Network', 'TCP 443 to four Microsoft 365 hosts, two anonymous HTTPS checks, proxy settings', 'TcpClient, Invoke-WebRequest, Internet Settings, netsh winhttp show proxy', 'Disconnected Outlook, proxy and TLS inspection problems.'],
  ['Crashes and hangs', 'OUTLOOK.EXE crash (1000) and hang (1002) events, last 7 days, with the faulting module', 'Application event log (Get-WinEvent)', 'Shows which add-in or DLL keeps taking Outlook down.'],
];

const NEVER = 'It never changes a setting, never repairs or restarts Outlook, never opens a mailbox or reads mail, never signs in, needs no admin rights and installs nothing. The only network calls are anonymous checks to Microsoft 365 and, on the PC that runs Exchange 360, one post to http://localhost:8360.';

function fmtTime(iso) {
  const t = Date.parse(iso || '');
  return Number.isFinite(t) ? new Date(t).toLocaleString() : DASH;
}

export function renderOutlook(ctx) {
  const { el, panel, h2, p, note, table, busy, flash, pageEl, get, demoQuery } = ctx;
  const root = el('div', { class: 'stack' });
  const openPane = section => { if (section?.classList.contains('folded')) section.querySelector('.pane-fold')?.click(); };
  const val = v => (v === null || v === undefined || v === '' ? DASH : v);

  // ---------------------------------------------------------------- Run it remotely (Intune)
  // Owner, 2026-11-29: "I want this implemented for ex360." Intune runs the read-only ex360-outlook remediation on one
  // device on demand (a push to that device; it must be online), and Exchange 360 reads the detection output back.
  const remoteBody = el('div', { class: 'stack' }, el('p', { class: 'loading', text: 'Checking Intune…' }));
  const remotePane = panel(h2('Run it remotely (Intune)'),
    p('For an admin: run the same read-only check on a user\'s PC from here, without touching the PC. Intune pushes it to that one device, which runs it as the signed-in user within a few minutes and sends the result back. The device must be on and online when you click Run.'),
    remoteBody);
  root.append(remotePane);
  drawRemote();

  async function drawRemote() {
    let st;
    try { st = await get(`/api/intune/outlook/status${demoQuery()}`); } catch { st = null; }
    remoteBody.replaceChildren();
    if (!st) { remoteBody.append(note('Exchange 360 could not check Intune. Reload the page.')); return; }
    if (!st.signedIn) { remoteBody.append(note('Sign in first (Sign in at the bottom of the left menu). Then come back to this pane.')); return; }
    if (!st.remoteRun) {
      remoteBody.append(el('div', { class: 'callout warn' },
        el('strong', { text: 'One-time setup: Exchange 360 needs permission to run the check through Intune' }),
        p(`Missing from your sign-in: ${(st.missing || []).join(', ')}. DeviceManagementManagedDevices.PrivilegedOperations.All lets Exchange 360 ask Intune to run a remediation on a device. Exchange 360 only ever runs the read-only ex360-outlook one, and only after you tick a confirmation.`),
        el('ol', { class: 'steps' },
          el('li', { text: 'Click "Grant for the organization (admin)" below and sign in as a Global Administrator.' }),
          el('li', { text: 'On Microsoft\'s "Permissions requested" screen, tick "Consent on behalf of your organization", then click Accept.' }),
          el('li', { text: 'Success: you land back on this page and this box is replaced by "Find the device".' })),
        el('div', { class: 'row' },
          el('a', { class: 'btn primary', href: '/auth/login?resource=remoterun&return=outlook&consent=1', text: 'Grant for the organization (admin)' }),
          el('a', { class: 'btn', href: '/auth/login?resource=remoterun&return=outlook', text: 'Sign in for remote run' }))));
      return;
    }
    if (st.packageError) remoteBody.append(el('div', { class: 'callout warn' }, el('strong', { text: st.packageError.label || 'Could not read Intune remediations' }), p(st.packageError.message || '')));
    const pkg = (st.packages || [])[0];
    if (!pkg) {
      remoteBody.append(el('div', { class: 'callout warn' },
        el('strong', { text: 'The ex360-outlook remediation is not in Intune yet' }),
        p('Exchange 360 runs only a remediation whose name starts with ex360-outlook. Publish it once with these settings: Name ex360-outlook; Detection script detect.ps1; Remediation script remediate.ps1; Run this script using the logged-on credentials: Yes; Enforce script signature check: Yes if your pipeline signs it; Run script in 64-bit PowerShell: Yes. It does not need to be assigned to run on demand from here (Microsoft, not yet confirmed in this tenant). Remediations also need Windows license verification turned on: Intune admin center > Tenant administration > Connectors and tokens > Windows data.'),
        el('div', { class: 'row' },
          el('a', { class: 'btn', href: '/intune/ex360-outlook/detect.ps1', download: 'detect.ps1', text: 'Download detect.ps1' }),
          el('a', { class: 'btn', href: '/intune/ex360-outlook/remediate.ps1', download: 'remediate.ps1', text: 'Download remediate.ps1' }),
          el('a', { class: 'btn', href: 'https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/scripts', target: '_blank', rel: 'noopener noreferrer', text: 'Open Scripts and remediations' }))));
      for (const a of remoteBody.querySelectorAll('a[download]')) a.addEventListener('click', () => flash(a, 'Downloaded'));
      return;
    }
    if (pkg.runAsAccount && pkg.runAsAccount !== 'user') remoteBody.append(el('div', { class: 'callout warn' }, el('strong', { text: `${pkg.displayName} runs as ${pkg.runAsAccount}, not as the signed-in user` }), p('Outlook settings live in the user\'s profile, so a System run reads the wrong one. In Intune open the remediation > Properties > Settings > Edit and set "Run this script using the logged-on credentials" to Yes.')));
    remoteBody.append(p(`Package: ${pkg.displayName}${st.source === 'demo' ? ' (demo)' : ''}.`, 'muted'));

    // Step 1: find the device.
    const q = el('input', { type: 'search', placeholder: 'Device name, for example LAPTOP-123', 'aria-label': 'Device name', value: remote.query || '' });
    const find = el('button', { class: 'btn primary', type: 'button', text: 'Find devices' });
    const list = el('div', { class: 'stack' });
    const chosen = el('div', { class: 'stack' });
    remoteBody.append(el('h3', { text: '1. Find the device' }), el('div', { class: 'row' }, q, find), list, chosen);
    const search = () => busy(find, 'Searching…', async () => {
      remote.query = q.value.trim();
      const r = await get(`/api/intune/outlook/devices?q=${encodeURIComponent(remote.query)}${demoQuery() ? '&demo=1' : ''}`);
      list.replaceChildren();
      if (!r?.ok) { list.append(el('div', { class: 'callout warn' }, el('strong', { text: r?.label || 'Could not search Intune' }), p(r?.message || ''))); return; }
      if (!r.value.length) { list.append(note(`No Windows devices in Intune start with "${remote.query}".`)); return; }
      list.append(note('Select the device to check.'), table(['Device', 'User', 'Last check-in', 'Compliance'], r.value.map(d => [d.name, d.user || DASH, fmtTime(d.lastSync), d.compliance || DASH]), {
        onRowClick: i => { remote.device = r.value[i]; drawChosen(); }, rowLabel: i => `Select ${r.value[i].name}`,
      }));
    });
    find.addEventListener('click', search);
    q.addEventListener('keydown', e => { if (e.key === 'Enter') search(); });

    function drawChosen() {
      chosen.replaceChildren();
      const d = remote.device;
      if (!d) return;
      const tick = el('input', { type: 'checkbox', id: 'ol-run-ok' });
      const run = el('button', { class: 'btn primary', type: 'button', text: `Run the Outlook check on ${d.name}`, disabled: '' });
      const check = el('button', { class: 'btn', type: 'button', text: 'Check for the result now' });
      const stop = el('button', { class: 'btn', type: 'button', text: 'Stop waiting' });
      const wait = el('p', { class: 'muted', role: 'status' });
      tick.addEventListener('change', () => { run.disabled = !tick.checked; });
      chosen.append(el('h3', { text: `2. Run it on ${d.name}` }),
        p(`User: ${d.user || DASH}. Last check-in with Intune: ${fmtTime(d.lastSync)}. If the last check-in is old, the device is probably off: ask the user to turn it on and connect first.`),
        el('label', { class: 'row', for: 'ol-run-ok' }, tick, document.createTextNode(` I am running the read-only Outlook check on ${d.name}. It changes nothing on the device.`)),
        el('div', { class: 'row' }, run, check, stop), wait);
      const poll = async () => {
        remote.tries += 1;
        const r = await get(`/api/intune/outlook/result?deviceId=${encodeURIComponent(d.id)}&scriptId=${encodeURIComponent(pkg.id)}${demoQuery() ? '&demo=1' : ''}`);
        if (!r?.ok) { wait.textContent = `${r?.label || 'Could not read the result'}: ${r?.message || ''}`; return true; }
        if (r.report) { show(r.report, 'intune', { title: `Result from ${d.name} through Intune (demo)`, text: 'Demo data.' }); wait.textContent = 'Result received.'; return true; }
        const fresh = r.found && (!remote.sentAt || Date.parse(r.updated || 0) >= Date.parse(remote.sentAt) - 60000);
        if (fresh) {
          const report = parseCompactLine(r.output);
          if (report) { show(report, 'intune', { title: `Result from ${d.name} through Intune`, text: `Intune received it ${fmtTime(r.updated)}. This is the short form Intune keeps; the full report is on the device${report.deviceFile ? ` at ${report.deviceFile}` : ' under C:\\ProgramData\\Ex360\\outlook'}.` }); wait.textContent = 'Result received.'; return true; }
          wait.textContent = `Intune has a result from ${fmtTime(r.updated)} (state: ${r.state || DASH}) but it is not from the Exchange 360 check. Output: ${(r.output || r.error || 'empty').slice(0, 300)}`;
          return true;
        }
        wait.textContent = `Waiting for ${d.name}: checked ${remote.tries} time${remote.tries > 1 ? 's' : ''}, last at ${new Date().toLocaleTimeString()}. ${remote.sentAt ? 'It usually arrives within 5 to 15 minutes.' : 'No result yet for this device.'}`;
        return false;
      };
      const stopTimer = () => { clearInterval(remote.timer); remote.timer = 0; };
      run.addEventListener('click', () => busy(run, 'Sending to Intune…', async () => {
        const res = await fetch('/api/intune/outlook/run', { method: 'POST', headers: { 'x-ex360-request': '1', 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ deviceId: d.id, scriptId: pkg.id, confirm: 'run-ex360-outlook-check' }) });
        const r = await res.json().catch(() => ({ ok: false, message: `HTTP ${res.status}` }));
        if (!r.ok) { wait.textContent = `Not sent. ${r.label ? `${r.label}: ` : ''}${r.message || ''}${r.permission ? ` Needs ${r.permission}${r.role ? ` and ${r.role}` : ''}.` : ''}`; return; }
        remote.sentAt = r.sentAt;
        remote.tries = 0;
        tick.checked = false;
        run.disabled = true;
        wait.textContent = `Sent to Intune at ${new Date(r.sentAt).toLocaleTimeString()}. Exchange 360 checks for the result every 30 seconds for 20 minutes.`;
        stopTimer();
        const until = Date.now() + 20 * 60000;
        remote.timer = setInterval(async () => {
          if (!pageEl.contains(chosen) || Date.now() > until) { stopTimer(); if (Date.now() > until) wait.textContent += ' Stopped waiting after 20 minutes: the device was probably offline. Click "Check for the result now" later, or run it again when the device is online.'; return; }
          if (await poll()) stopTimer();
        }, 30000);
      }).then(() => { run.disabled = !tick.checked; }));
      check.addEventListener('click', () => busy(check, 'Reading from Intune…', poll));
      stop.addEventListener('click', () => { stopTimer(); flash(stop, 'Stopped'); wait.textContent = 'Stopped waiting. Click "Check for the result now" any time.'; });
    }
    if (remote.device) drawChosen();
  }

  // ---------------------------------------------------------------- How to run it
  const download = el('a', { class: 'btn primary', href: '/Collect-Ex360Outlook.ps1', download: 'Collect-Ex360Outlook.ps1', text: 'Download Collect-Ex360Outlook.ps1' });
  download.addEventListener('click', () => flash(download, 'Downloaded'));
  const copyLine = el('button', { class: 'btn', type: 'button', text: 'Copy the step 6 command' });
  copyLine.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText('powershell -ExecutionPolicy Bypass -File .\\Collect-Ex360Outlook.ps1'); flash(copyLine, 'Copied'); } catch { flash(copyLine, 'Copy blocked: select the text in step 6'); }
  });
  const stepList = el('ol', { class: 'steps' }, ...RUN_STEPS.map(([title, body]) => el('li', {}, el('strong', { text: title }), el('br'), document.createTextNode(body))));
  root.append(panel(
    h2('Run it on the user\'s PC (Tier 2 steps)'),
    p('Exchange 360 runs in a container on one PC, so it cannot see Outlook on anyone\'s PC. A small read-only script does that part on the user\'s PC and saves a report file you open here. About 5 minutes end to end.'),
    el('div', { class: 'row' }, download, copyLine),
    stepList,
    note('On the PC that runs Exchange 360 you can skip steps 7 and 8: the script also posts the report here, and "Show the last posted report" below reads it.'),
  ));
  root.append(panel(h2('If a step fails'), table(['What you see', 'What to do'], IF_IT_FAILS.map(([a, b]) => [a, b]))));

  // ---------------------------------------------------------------- Open a report
  const status = el('p', { class: 'muted', role: 'status' });
  const fileInput = el('input', { type: 'file', accept: '.json,application/json', class: 'visually-hidden', 'aria-label': 'Outlook report file' });
  const openFile = el('button', { class: 'btn primary', type: 'button', text: view.report && view.from.startsWith('file') ? 'Open another report file' : 'Open a report file (.json)' });
  const lastPosted = el('button', { class: 'btn', type: 'button', text: 'Show the last posted report' });
  openFile.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    busy(openFile, 'Reading the file…', async () => {
      let data;
      try { data = JSON.parse((await file.text()).replace(/^\uFEFF/, '')); } catch (error) { status.textContent = `${file.name} is not a JSON file: ${error.message}`; return; }
      const check = checkOutlookReport(data);
      if (!check.ok) { status.textContent = `${file.name} was not opened. ${check.message}`; return; }
      show(data, `file ${file.name}`, { title: `Opened ${file.name} from ${data.computer || 'a PC'}`, text: `Collected ${fmtTime(data.collectedAt)}${data.user ? ` as ${data.user}` : ''}. The file stays in this browser.` });
    });
    fileInput.value = '';
  });
  lastPosted.addEventListener('click', () => busy(lastPosted, 'Reading…', async () => {
    const data = await get(`/api/outlook-client${demoQuery()}`);
    if (!data?.report) { status.textContent = 'Nothing has been posted to this Exchange 360 since it last started. Run the script on this PC, or open a report file.'; return; }
    show(data.report, data.source === 'demo' ? 'demo' : 'posted', data.source === 'demo'
      ? { title: 'Showing the demo report (fictional CONTOSO-LAPTOP)', text: 'Sign in, or open a real report file, to see a real PC.' }
      : { title: `Showing the report posted from ${data.report.computer || 'this PC'}`, text: `Received ${fmtTime(data.report.receivedAt)}. Posted reports are kept in memory only and are cleared when Exchange 360 restarts.` });
  }));
  const openPanel = panel(h2('Open a report'), p('Choose the Ex360-Outlook-<PC>-<date>.json file the script saved, or show the last report posted to this Exchange 360.'), el('div', { class: 'row' }, openFile, lastPosted), fileInput, status);
  root.append(openPanel);

  const results = el('div', { class: 'stack' });
  root.append(results);

  root.append(panel(h2('What the script reads'), table(['Area', 'What', 'Where it comes from', 'Why it matters'], READS.map(r => [...r])), p(NEVER)));
  pageEl.replaceChildren(root);

  function show(report, from, notice) {
    view.report = report;
    view.from = from;
    view.notice = notice;
    status.textContent = '';
    openFile.textContent = from.startsWith('file') ? 'Open another report file' : 'Open a report file (.json)';
    drawReport({ announce: true });
  }

  function drawReport({ announce = false } = {}) {
    const r = view.report;
    results.replaceChildren();
    if (!r) return;
    if (view.notice) results.append(el('div', { class: 'callout ok', role: 'status' }, el('strong', { text: view.notice.title }), p(view.notice.text)));
    const findings = outlookFindings(r);
    const counts = Object.fromEntries(Object.keys(LEVELS).map(k => [k, findings.filter(f => f.level === k).length]));
    const tag = { crit: 'high', warn: 'medium', info: 'info', ok: 'ok' };
    const findingsPane = panel(
      h2(`Findings for ${r.computer || 'this PC'}`),
      p(`${counts.crit} to fix, ${counts.warn} to check, ${counts.info} good to know, ${counts.ok} fine. Select a row for the full detail and next step.`),
      findings.length ? table(['Status', 'Area', 'Finding', 'Next step'], findings.map(f => [
        { show: el('span', { class: `report-tag ${tag[f.level]}`, text: LEVELS[f.level].toUpperCase() }), text: LEVELS[f.level], sort: String(Object.keys(LEVELS).indexOf(f.level)) },
        f.area, f.title, f.next,
      ]), { onRowClick: i => openDetails(findings[i].title, p(findings[i].detail), el('h3', { text: 'Next step' }), p(findings[i].next)), rowLabel: i => `Open ${findings[i].title}` }) : note('No findings: the report is empty.'),
    );
    results.append(findingsPane);
    const o = r.outlook || {};
    const pc = r.pc || {};
    results.append(panel(h2('This PC and Outlook'), table(['Setting', 'Value'], [
      ['Computer', val(r.computer)], ['Collected as', val(r.user)], ['Collected', fmtTime(r.collectedAt || r.receivedAt)],
      ['Windows', [pc.os, pc.build].filter(Boolean).join(' ') || DASH], ['Up for', pc.uptimeHours != null ? `${Math.round(pc.uptimeHours / 24)} days` : DASH],
      ['Free disk', pc.freeBytes ? `${gb(pc.freeBytes)} of ${gb(pc.totalBytes)} on ${pc.systemDrive || 'C:'}` : DASH],
      ['Classic Outlook build', val(o.version)], ['Update channel', val(o.channel)], ['Bitness', val(o.bitness)],
      ['Office updates', o.updatesEnabled === false ? 'Off' : o.updatesEnabled === true ? 'On' : DASH],
      ['New Outlook installed', o.newOutlookInstalled === true ? 'Yes' : o.newOutlookInstalled === false ? 'No' : DASH],
      ['New Outlook toggle on', String(o.useNewOutlook) === '1' ? 'Yes' : o.useNewOutlook == null ? DASH : 'No'],
      ['Outlook open during the run', o.running === true ? 'Yes' : o.running === false ? 'No' : DASH],
    ])));
    const files = Array.isArray(r.dataFiles) ? r.dataFiles : [];
    const profiles = Array.isArray(r.profiles) ? r.profiles : [];
    results.append(panel(h2('Profiles and data files'),
      p(`Profiles: ${profiles.map(x => x.name).join(', ') || 'none'}. Default profile: ${r.defaultProfile || DASH}.`),
      files.length ? table(['File', 'Type', 'Size', 'Last written', 'Path'], files.map(f => [f.name, String(f.type || '').toUpperCase(), { show: gb(f.bytes), text: gb(f.bytes), sort: Number(f.bytes) || 0 }, fmtTime(f.lastWrite), f.path]))
        : profiles.some(x => x.ostBytes) ? table(['Profile', 'Cached', 'OST', 'Size'], profiles.map(x => [x.name, x.cached ? 'Yes' : 'No', val(x.ost), gb(x.ostBytes)])) : note('No OST or PST files were found.'),
      r.policies ? p(`Policy: Cached Exchange Mode ${r.policies.cachedModeEnabled === false ? 'off' : r.policies.cachedModeEnabled === true ? 'on' : 'not set'}; sync window ${r.policies.syncWindowMonths ? `${r.policies.syncWindowMonths} months` : 'not set'}; size limit ${r.policies.maxLargeFileSizeMB ? `${r.policies.maxLargeFileSizeMB} MB` : 'default (50 GB)'}.`, 'muted') : '',
    ));
    const addins = Array.isArray(r.addins) ? r.addins : [];
    results.append(panel(h2('Add-ins'),
      addins.length ? table(['Add-in', 'State', 'Registered in'], addins.map(a => [a.friendlyName || a.name, loadBehaviorWords(a.loadBehavior), val(a.location)])) : note(r.compact && Number(r.addinCount) ? 'Every registered add-in loads normally.' : 'No COM add-ins are registered.'),
      r.compact && Number(r.addinCount) > addins.length ? p(`${Number(r.addinCount) - addins.length} more add-in(s) load normally. Intune's short form lists only the ones that do not; the full list is in the report file on the device.`, 'muted') : '',
      p(`Items Outlook disabled after errors: ${r.resiliency?.disabledItems ?? DASH}.`, 'muted')));
    const id = r.identity || {};
    const accounts = Array.isArray(r.officeAccounts) ? r.officeAccounts : [];
    results.append(panel(h2('Sign-in'), table(['Setting', 'Value'], [
      ['Microsoft Entra joined', val(id.azureAdJoined)], ['Domain joined', val(id.domainJoined)], ['Workplace (registered)', val(id.workplaceJoined)],
      ['Primary Refresh Token', val(id.azureAdPrt)], ['Tenant', val(id.tenantName)],
      ['Office accounts', accounts.map(a => a.email).join(', ') || DASH],
    ])));
    const auto = r.autodiscover || {};
    results.append(panel(h2('Autodiscover'), table(['Setting', 'Value'], [
      ['Domain', val(auto.domain)], ['DNS', val(auto.dnsResult || auto.result)], ['Work address checked', val(auto.email)],
      ['Exchange Online answer', val(auto.jsonUrl || auto.jsonError)],
      ['Registry overrides', Object.entries(auto.registry || {}).map(([k, v]) => `${k}=${v}`).join(', ') || 'None'],
    ])));
    const net = r.network || { tcp: r.connectivity };
    results.append(panel(h2('Network'),
      table(['Check', 'Result', 'Detail'], [
        ...(net.tcp || []).map(t => [`TCP ${t.target}`, t.ok ? 'Reachable' : 'Not reachable', '']),
        ...(net.https || []).map(t => [`HTTPS ${t.url}`, t.ok ? `Answered${t.status ? ` (${t.status})` : ''}` : 'Failed', val(t.error)]),
      ]),
      net.proxy ? p(`Proxy: user ${net.proxy.userProxy || 'none'}; PAC ${net.proxy.autoConfigUrl || 'none'}; WinHTTP ${net.proxy.winhttp || DASH}.`, 'muted') : ''));
    const crashes = r.crashes?.events || [];
    results.append(panel(h2('Crashes and hangs'),
      crashes.length ? table(['When', 'Kind', 'Faulting module'], crashes.map(c => [fmtTime(c.time), c.kind, val(c.module)])) : note(r.crashes?.error ? `The event log could not be read: ${r.crashes.error}` : r.crashes ? `No Outlook crashes or hangs in the last ${r.crashes.days || 7} days.` : 'This report has no crash section (made by an older script). Download the script again.')));
    const errors = Array.isArray(r.errors) ? r.errors : [];
    if (errors.length) results.append(panel(h2('Could not read'), table(['Part', 'Error'], errors.map(e => [e.section, e.message]))));
    // Panes start collapsed; opening a report must visibly show its result (owner, 2026-11-27).
    if (announce) { openPane(findingsPane); results.scrollIntoView?.({ behavior: 'smooth', block: 'start' }); }
  }

  if (view.report) { drawReport(); return; }
  results.append(note('No report open yet. Follow the steps above, then click "Open a report file (.json)".'));
  // First visit: show the last posted report (live) or the fictional laptop (demo), without opening any pane.
  get(`/api/outlook-client${demoQuery()}`).then(data => {
    if (view.report || !data?.report) return;
    view.report = data.report;
    view.from = data.source === 'demo' ? 'demo' : 'posted';
    view.notice = data.source === 'demo'
      ? { title: 'Demo report (fictional CONTOSO-LAPTOP)', text: 'Sign in, or open a real report file, to see a real PC.' }
      : { title: `Last report posted from ${data.report.computer || 'this PC'}`, text: `Received ${fmtTime(data.report.receivedAt)}.` };
    drawReport();
  }).catch(() => {});
}

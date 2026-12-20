// Troubleshoot > Outlook on this PC: turns a report from public/Collect-Ex360Outlook.ps1 into findings a Tier 2
// technician can act on. Each finding says what was seen, why it matters and the next step. Pure function, no I/O,
// so the same rules run in the browser and in tests. Thresholds are Microsoft's documented defaults where one exists
// (OST/PST size cap 50 GB, MaxLargeFileSize 51200 MB); the rest are rules of thumb and are labelled as such.

export const LEVELS = { crit: 'Fix this', warn: 'Check this', info: 'Good to know', ok: 'Looks fine' };
const ORDER = { crit: 0, warn: 1, info: 2, ok: 3 };
const GB = 1024 ** 3;

export function gb(bytes) {
  const n = Number(bytes);
  return Number.isFinite(n) ? `${(n / GB).toFixed(n >= 10 * GB ? 0 : 1)} GB` : '—';
}

const list = v => (Array.isArray(v) ? v : v == null ? [] : [v]);
const yes = v => v === true || /^(yes|true|1)$/i.test(String(v ?? ''));

// LoadBehavior values Outlook writes for COM add-ins.
export function loadBehaviorWords(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return 'Not set';
  return ({
    0: 'Off (not loaded)',
    1: 'Loaded now, not at startup',
    2: 'Should load at startup but is not loaded (turned off or failed)',
    3: 'Loads at startup (on)',
    8: 'Loads on demand, not loaded yet',
    9: 'Loads on demand (on)',
    16: 'Loads the first time, then on demand',
  })[n] || `Value ${n}`;
}

export function outlookFindings(report) {
  const out = [];
  const add = (level, area, title, detail, next) => out.push({ level, area, title, detail, next });
  if (!report || typeof report !== 'object') return out;
  const o = report.outlook || {};
  // Version 1 reports (before 2026-11-29) had only connectivity: [{ target, ok }].
  const net = report.network || { tcp: report.connectivity };

  // ---- Who ran it. Outlook settings live in the user's profile, so a SYSTEM run reads the wrong one.
  if (/(^|\\)(SYSTEM|[^\\]+\$)$/i.test(String(report.user || ''))) add('crit', 'Collector', 'The check ran as SYSTEM, not as the signed-in user', `It ran as ${report.user}, so the Outlook settings below are the computer account's, not the user's.`, 'In Intune open the ex360-outlook remediation > Properties > Settings and set "Run this script using the logged-on credentials" to Yes, or run the script on the PC as the user.');

  // ---- Outlook itself
  if (!o.version && !o.classicPath && !o.newOutlookInstalled) {
    add('crit', 'Outlook', 'No Outlook was found on this PC', 'The Click-to-Run version is empty, OUTLOOK.EXE was not found, and the new Outlook app is not installed for this user.', 'Confirm Microsoft 365 Apps is installed: Settings > Apps > Installed apps > search "Microsoft 365". If it is missing, install it from https://portal.office.com > Install apps.');
  } else if (o.version) {
    add('ok', 'Outlook', `Classic Outlook ${o.version}${o.channel ? `, ${o.channel}` : ''}${o.bitness ? `, ${o.bitness}` : ''}`, 'Read from the Click-to-Run configuration in the registry.', 'Compare the build with the latest for that channel: in Outlook choose File > Office Account > Update Options > View Updates.');
  }
  if (o.updatesEnabled === false) add('warn', 'Outlook', 'Office updates are turned off', 'UpdatesEnabled is False in the Click-to-Run configuration, so this PC does not take Office fixes on its own.', 'If your organization did not turn updates off on purpose (Intune or Group Policy), in Outlook choose File > Office Account > Update Options > Enable Updates.');
  if (/32/.test(String(o.bitness || ''))) add('info', 'Outlook', '32-bit Office', '32-bit Outlook can use at most about 4 GB of memory, which large mailboxes, many shared mailboxes and heavy add-ins can hit.', 'If Outlook is slow or runs out of memory with large mailboxes, plan a move to 64-bit Microsoft 365 Apps (an uninstall and reinstall).');
  if (yes(o.useNewOutlook) || (o.newOutlookInstalled && !o.version)) add('info', 'Outlook', 'The user is on the new Outlook for Windows', 'The new Outlook does not use OST files, COM add-ins or MAPI profiles, so those sections below apply to classic Outlook only.', 'Ask which Outlook the user means. The new Outlook has a "New Outlook" toggle at the top right; turning it off goes back to classic Outlook.');
  if (o.running === false && o.version) add('info', 'Outlook', 'Outlook was not open when the report ran', 'Add-in load state is most accurate when Outlook has been opened at least once since the last change.', 'If add-ins matter for this case, open Outlook, wait one minute, close it and run the collector again.');

  // ---- Profiles and data files
  const profiles = list(report.profiles);
  if (o.version && !profiles.length) add('warn', 'Profiles', 'Classic Outlook has no mail profile for this user', 'Nothing under HKCU\\Software\\Microsoft\\Office\\16.0\\Outlook\\Profiles.', 'Open Control Panel > Mail (Microsoft Outlook) > Show Profiles > Add, or start Outlook and let it create one.');
  if (profiles.length > 1) add('info', 'Profiles', `${profiles.length} Outlook profiles`, `Profiles: ${profiles.map(p => p.name).join(', ')}. Default: ${report.defaultProfile || 'not set'}.`, 'Old profiles can point at old mailboxes. If the user sees the wrong mailbox, check which profile opens: Control Panel > Mail (Microsoft Outlook) > Show Profiles.');
  const capBytes = Number(report.policies?.maxLargeFileSizeMB) > 0 ? Number(report.policies.maxLargeFileSizeMB) * 1024 * 1024 : 50 * GB;
  for (const f of list(report.dataFiles)) {
    const size = Number(f.bytes) || 0;
    if (size >= capBytes * 0.95) add('crit', 'Data files', `${f.name} is at its size limit (${gb(size)} of ${gb(capBytes)})`, 'When an OST or PST reaches its limit Outlook stops syncing or saving to it.', f.type === 'ost' ? 'Shorten the cached mail window (File > Account Settings > Account Settings > select the account > Change > "Download email for the past") or archive old mail in the mailbox, then recreate the OST.' : 'Move old items out of this PST or split it. Microsoft recommends online archive over PST files.');
    else if (size >= 25 * GB) add('warn', 'Data files', `${f.name} is large (${gb(size)})`, 'Rule of thumb: OST files above about 25 GB make Outlook slower to start and search.', 'Consider a shorter cached mail window (File > Account Settings > Account Settings > Change > "Download email for the past").');
    if (f.type === 'pst' && /^\\\\/.test(String(f.path || ''))) add('crit', 'Data files', `${f.name} is a PST on a network share`, `Path: ${f.path}. Microsoft does not support PST files over a network; they corrupt and hang Outlook.`, 'Copy the PST to the local disk, or import it into the mailbox or online archive.');
    else if (f.type === 'pst') add('info', 'Data files', `PST file ${f.name} (${gb(size)})`, `Path: ${f.path}. Mail in a PST is only on this PC and is not in the mailbox.`, 'Confirm the user knows this mail is local. Back it up before any reinstall or profile rebuild.');
  }
  if (report.policies && report.policies.cachedModeEnabled === false) add('warn', 'Data files', 'A policy turns Cached Exchange Mode off', 'Outlook works online only, so every click waits for the network.', 'Check the Intune or Group Policy setting "Use Cached Exchange Mode for new and existing Outlook profiles".');

  // ---- Add-ins
  const addins = list(report.addins);
  const failed = addins.filter(a => Number(a.loadBehavior) === 2);
  if (failed.length) add('warn', 'Add-ins', `${failed.length} add-in${failed.length > 1 ? 's are' : ' is'} set to load but not loaded`, `${failed.map(a => a.friendlyName || a.name).join(', ')}. LoadBehavior 2 usually means Outlook turned it off after a crash or slow start, or the user turned it off.`, 'In Outlook choose File > Options > Add-ins > Manage: COM Add-ins > Go. Tick the add-in to turn it back on, or leave it off if Outlook crashes with it. Also check File > Manage COM Add-ins (shown only when Outlook disabled one).');
  if (Number(report.resiliency?.disabledItems) > 0) add('warn', 'Add-ins', `Outlook disabled ${report.resiliency.disabledItems} item${report.resiliency.disabledItems > 1 ? 's' : ''} after errors`, 'There are entries under Outlook\\Resiliency\\DisabledItems.', 'In Outlook choose File > Options > Add-ins > Manage: Disabled Items > Go, select the item and choose Enable. Watch whether the crash returns.');
  if (!addins.length && !Number(report.addinCount) && o.version) add('ok', 'Add-ins', 'No COM add-ins are registered', 'Add-ins are a common cause of crashes and slow starts; there are none here.', 'Nothing to do.');

  // ---- Sign-in and identity
  const id = report.identity || {};
  if (id.dsregOk) {
    if (!yes(id.azureAdJoined) && !yes(id.workplaceJoined) && !yes(id.domainJoined)) add('info', 'Sign-in', 'This PC is not joined to Microsoft Entra ID or a domain', 'dsregcmd /status shows no join. Single sign-on to Outlook relies on the account added in Windows (Settings > Accounts > Access work or school).', 'If the user is prompted for a password again and again, add the work account: Settings > Accounts > Access work or school > Connect.');
    if ((yes(id.azureAdJoined) || yes(id.workplaceJoined)) && id.azureAdPrt !== undefined && !yes(id.azureAdPrt)) add('warn', 'Sign-in', 'No Primary Refresh Token (AzureAdPrt: NO)', 'The PC is joined or registered but Windows holds no sign-in token, so Outlook and Teams can keep asking for a password.', 'Have the user lock the PC (Windows key + L) and unlock it with their password while online. If AzureAdPrt stays NO, run dsregcmd /status again and read the "Diagnostic Data" section.');
    if (yes(id.azureAdJoined) && yes(id.azureAdPrt)) add('ok', 'Sign-in', `Joined to Microsoft Entra ID${id.tenantName ? ` (${id.tenantName})` : ''} with a sign-in token`, 'dsregcmd /status shows AzureAdJoined YES and AzureAdPrt YES.', 'Nothing to do.');
  }
  const accounts = list(report.officeAccounts);
  if (o.version && !accounts.length) add('warn', 'Sign-in', 'Office is not signed in with a work account', 'No identities under Office\\16.0\\Common\\Identity\\Identities for this user.', 'In Outlook choose File > Office Account > Sign in, with the user\'s work address.');

  // ---- Autodiscover
  const auto = report.autodiscover || {};
  if (auto.dnsHost && !/autodiscover\.outlook\.com\.?$/i.test(auto.dnsHost)) add('warn', 'Autodiscover', `autodiscover.${auto.domain || 'domain'} points at ${auto.dnsHost}`, 'For a mailbox in Exchange Online the CNAME is normally autodiscover.outlook.com. Another target usually means an on-premises Exchange server answers first.', 'If every mailbox is in Exchange Online, fix the CNAME at your DNS host. In a hybrid organization this can be correct; confirm with the Exchange team.');
  else if (auto.domain && auto.dnsHost === null) add('warn', 'Autodiscover', `No autodiscover CNAME for ${auto.domain}`, auto.dnsResult || 'DNS did not return a CNAME.', 'Outlook still finds Exchange Online through its own direct lookup, but other mail apps may not. Add autodiscover CNAME autodiscover.outlook.com at your DNS host.');
  if (auto.jsonUrl && /outlook\.office365\.com/i.test(auto.jsonUrl)) add('ok', 'Autodiscover', 'Exchange Online Autodiscover found this mailbox', `Answer: ${auto.jsonUrl}`, 'Nothing to do.');
  else if (auto.email && auto.jsonError) add('crit', 'Autodiscover', 'Exchange Online Autodiscover could not be reached from this PC', auto.jsonError, 'Check the proxy and firewall (see Network). Outlook cannot set up or refresh the profile without Autodiscover.');
  else if (auto.email && auto.jsonUrl) add('warn', 'Autodiscover', 'Autodiscover sends this mailbox somewhere other than Exchange Online', `Answer: ${auto.jsonUrl}`, 'The mailbox may still be on-premises, or the address is not a mailbox in this tenant. Check the address in Exchange 360 > Single recipient.');
  const excl = auto.registry || {};
  if (Object.keys(excl).length) add('info', 'Autodiscover', 'Autodiscover registry overrides are set', Object.entries(excl).map(([k, v]) => `${k}=${v}`).join(', '), 'These change how Outlook finds the mailbox. Remove them unless someone set them on purpose: HKCU\\Software\\Microsoft\\Office\\16.0\\Outlook\\AutoDiscover.');

  // ---- Network
  const bad = list(net.tcp).filter(t => t.ok === false);
  if (bad.length) add('crit', 'Network', `Cannot reach ${bad.map(t => t.target).join(', ')}`, 'A TCP connection on port 443 did not open within 5 seconds.', 'Check the network, VPN and firewall. Microsoft 365 endpoints must be allowed: https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges');
  const badHttps = list(net.https).filter(t => t.ok === false);
  if (badHttps.length) add('crit', 'Network', `HTTPS to ${badHttps.map(t => t.url).join(', ')} failed`, badHttps.map(t => t.error).filter(Boolean).join(' | '), 'A failure here with TCP working usually means a proxy or TLS inspection is breaking the connection. Exclude Microsoft 365 Optimize endpoints from TLS inspection.');
  if (list(net.tcp).length && !bad.length && !badHttps.length) add('ok', 'Network', 'Exchange Online and sign-in endpoints are reachable', 'TCP 443 and HTTPS checks passed.', 'Nothing to do.');
  if (net.proxy?.userProxy || net.proxy?.autoConfigUrl || (net.proxy?.winhttp && !/Direct access/i.test(net.proxy.winhttp))) add('info', 'Network', 'A proxy is configured', [net.proxy.userProxy && `User proxy: ${net.proxy.userProxy}`, net.proxy.autoConfigUrl && `PAC file: ${net.proxy.autoConfigUrl}`, net.proxy.winhttp && `WinHTTP: ${net.proxy.winhttp}`].filter(Boolean).join(' | '), 'Microsoft recommends sending Microsoft 365 traffic direct, not through a proxy. If connection errors appear above, start here.');

  // ---- Crashes and the PC
  const crashes = list(report.crashes?.events);
  if (crashes.length) {
    const modules = [...new Set(crashes.map(c => c.module).filter(Boolean))];
    add(crashes.length >= 3 ? 'crit' : 'warn', 'Stability', `Outlook crashed or hung ${crashes.length} time${crashes.length > 1 ? 's' : ''} in the last ${report.crashes?.days || 7} days`, modules.length ? `Faulting module: ${modules.join(', ')}. An add-in DLL here points at that add-in.` : 'See the list under Crashes and hangs.', 'If the module is an add-in, turn the add-in off (File > Options > Add-ins). Otherwise start Outlook in safe mode: Windows key + R, type outlook.exe /safe, press Enter. If it is stable in safe mode, an add-in is the cause. Then run Repair: Settings > Apps > Installed apps > Microsoft 365 > ... > Modify > Quick Repair.');
  } else if (report.crashes && !report.crashes.error) add('ok', 'Stability', `No Outlook crashes or hangs in the last ${report.crashes.days || 7} days`, 'Application event log, events 1000 (crash) and 1002 (hang) for OUTLOOK.EXE.', 'Nothing to do.');
  const pc = report.pc || {};
  if (Number(pc.freeBytes) > 0 && (Number(pc.freeBytes) < 5 * GB || (Number(pc.totalBytes) > 0 && pc.freeBytes / pc.totalBytes < 0.1))) add('warn', 'This PC', `Low disk space on ${pc.systemDrive || 'C:'} (${gb(pc.freeBytes)} free)`, 'The OST grows as mail syncs; a full disk stops syncing and can corrupt it.', 'Free space: Settings > System > Storage > Cleanup recommendations.');
  if (Number(pc.uptimeHours) > 24 * 14) add('info', 'This PC', `Not restarted for ${Math.round(pc.uptimeHours / 24)} days`, 'Office updates and sign-in fixes often wait for a restart. Rule of thumb, not a Microsoft limit.', 'Restart the PC, then test again.');

  for (const e of list(report.errors)) add('info', 'Collector', `Could not read: ${e.section}`, e.message, 'This part of the report is missing. The rest is still valid.');
  return out.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
}

// A report is something the collector wrote: version 1 (posted only) or version 2 (posted or saved as a file).
export function checkOutlookReport(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { ok: false, message: 'The file is not a JSON object.' };
  if (value.schema && value.schema !== 'ex360.outlook-client') return { ok: false, message: `This is a "${value.schema}" file, not an Outlook report from Collect-Ex360Outlook.ps1.` };
  if (!value.computer && !value.outlook) return { ok: false, message: 'It has no computer or outlook section, so it was not made by Collect-Ex360Outlook.ps1.' };
  return { ok: true };
}

// The Intune detection output line: "EX360OL1 {compact JSON}" (Collect-Ex360Outlook.ps1 -Intune). Returns the
// report in the same shape as the file, or null when the text holds no such line.
export const COMPACT_PREFIX = 'EX360OL1 ';
export function parseCompactLine(text) {
  const s = String(text || '');
  const at = s.indexOf(COMPACT_PREFIX);
  if (at < 0) return null;
  const body = s.slice(at + COMPACT_PREFIX.length).trim();
  try { return expandCompact(JSON.parse(body)); } catch { return null; }
}
const GBYTES = g => (g == null ? null : Math.round(Number(g) * GB));
const arr = v => (Array.isArray(v) ? v : v == null ? [] : [v]);
export function expandCompact(c) {
  if (!c || c.s !== 'ex360ol') return null;
  const ol = c.ol || {};
  const id = c.id || {};
  const ad = c.ad || {};
  return {
    schema: 'ex360.outlook-client', version: 2, compact: true, collectedAt: c.at, computer: c.pc, user: c.u, deviceFile: c.file || null,
    pc: { os: c.os, uptimeHours: c.up, freeBytes: GBYTES(c.fr), totalBytes: GBYTES(c.tot), systemDrive: 'C:' },
    outlook: { version: ol.v, channel: ol.ch, bitness: ol.b, updatesEnabled: ol.upd, classicPath: ol.cl ? 'found' : null, newOutlookInstalled: ol.nw, useNewOutlook: ol.un, running: ol.run },
    profiles: arr(c.pr).map(name => ({ name })), defaultProfile: c.dp,
    dataFiles: arr(c.f).map(f => ({ name: f.n, type: f.t, bytes: GBYTES(f.g), path: f.unc ? `\\\\(network share)\\${f.n}` : '' })),
    policies: { cachedModeEnabled: c.cm ?? null, maxLargeFileSizeMB: c.mx ?? null },
    addins: arr(c.a).map(a => ({ name: a.n, friendlyName: a.n, loadBehavior: a.lb })),
    // The short form lists only add-ins that do not load normally; addinCount is how many are registered in all.
    addinCount: c.an ?? null,
    resiliency: { disabledItems: c.di ?? 0 },
    identity: { dsregOk: id.ok, azureAdJoined: id.aj, domainJoined: id.dj, workplaceJoined: id.wj, azureAdPrt: id.prt, tenantName: id.tn },
    officeAccounts: arr(c.oa).map(email => ({ email })),
    autodiscover: { domain: ad.d, dnsHost: ad.h ?? (ad.d ? null : undefined), dnsResult: ad.h ? `CNAME autodiscover.${ad.d} -> ${ad.h}` : ad.d ? `No CNAME for autodiscover.${ad.d}` : '', email: ad.e, jsonUrl: ad.u, jsonError: ad.er, registry: Object.fromEntries(arr(ad.r).map(k => [k, '(set)'])) },
    network: { tcp: arr(c.t).map(t => ({ target: t.n, ok: t.ok })), https: arr(c.h).map(h => ({ url: h.n || 'HTTPS check', ok: h.ok, status: h.st })), proxy: c.px ? { userProxy: c.px.u, autoConfigUrl: c.px.pac, winhttp: c.px.w } : null },
    crashes: c.cr ? { days: 7, error: c.cr.er || null, events: Array.from({ length: Number(c.cr.n) || 0 }, (_, i) => ({ kind: 'Crash or hang', module: arr(c.cr.m)[i] || null })) } : null,
    errors: arr(c.e).map(e => ({ section: e.n, message: e.m })),
  };
}

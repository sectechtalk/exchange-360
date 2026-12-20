// Lockouts and quarantine, Mail clients and devices, Messaging apps: pure shaping shared by the server, the browser,
// the demo and the tests. Owner ask (2026-11-28): one place that answers "is anything locking me out?" for the
// computer, the account, email and email on the phone, plus what an admin is responsible for getting other people
// out of. Everything here only reads.

import { isReleased } from './quarantine.js';

const ENTRA = 'https://entra.microsoft.com';
const INTUNE = 'https://intune.microsoft.com';
const DEFENDER = 'https://security.microsoft.com';
const EAC = 'https://admin.exchange.microsoft.com';
const M365 = 'https://admin.cloud.microsoft';
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SID = /^S-1-\d+(-\d+){1,14}$/i;
const DAY = 24 * 3600 * 1000;

export const EMAIL_APP_PERIODS = ['D7', 'D30', 'D90', 'D180'];
export const STATUS_WORDS = { blocked: 'BLOCKED', warn: 'CHECK', ok: 'OK', unknown: 'COULD NOT READ', none: 'NOT USED' };

const arr = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]);
const str = v => (v == null ? '' : String(v));
const lc = v => str(v).toLowerCase();
const failed = r => !r || r.ok === false;
const rows = r => (r && r.ok !== false ? arr(r.value) : []);
const why = r => str(r?.message || r?.label || 'The read failed.');
// A failed read as the page shows it; a read that is missing altogether is "not read", never nothing.
const NOT_READ = { ok: false, authorized: true, label: 'Could not read', message: 'Ex360 did not read this.' };
const notRead = r => (failed(r) ? r || NOT_READ : null);
const time = v => { const t = typeof v === 'number' ? v : v instanceof Date ? v.getTime() : Date.parse(str(v)); return Number.isFinite(t) ? t : NaN; };
const utc = v => (Number.isFinite(time(v)) ? `${new Date(time(v)).toISOString().slice(0, 16).replace('T', ' ')} UTC` : 'an unknown time');
const day = v => (Number.isFinite(time(v)) ? new Date(time(v)).toISOString().slice(0, 10) : 'an unknown date');
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const yes = v => v === true || /^true$/i.test(str(v));
const no = v => v === false || /^false$/i.test(str(v));
// Only for values already limited to safe characters (GUIDs, SIDs, account names): KQL string literal.
const kq = v => `"${v}"`;
// Any other text as a KQL double-quoted string literal: backslashes and quotes escaped, control characters dropped.
export const kqlString = v => `"${str(v).replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 256).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

// ---------- Who this is

// Shared, room, equipment and scheduling mailboxes are not people: Microsoft creates their accounts with sign-in
// blocked, and people open them with their own accounts.
const NO_SIGN_IN = /^(SharedMailbox|RoomMailbox|EquipmentMailbox|SchedulingMailbox)$/i;
const MAILBOX = /^(UserMailbox|SharedMailbox|RoomMailbox|EquipmentMailbox|SchedulingMailbox|LinkedMailbox)$/i;
const TYPE_WORDS = { SharedMailbox: 'shared mailbox', RoomMailbox: 'room mailbox', EquipmentMailbox: 'equipment mailbox', SchedulingMailbox: 'scheduling mailbox' };

// The account name Defender records for an account: the part of the UPN before @, safe characters only.
export function samOf(upn) {
  return str(upn).split('@')[0].replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64);
}
// Cloud-only accounts on Microsoft Entra joined Windows have the SID S-1-12-1- followed by the object ID's 16 bytes
// read as four little-endian 32-bit numbers (the byte order .NET uses for a GUID).
export function cloudSid(objectId) {
  const id = str(objectId);
  if (!GUID.test(id)) return '';
  const h = id.replace(/-/g, '');
  const hex = i => parseInt(h.slice(i, i + 2), 16);
  const b = [hex(6), hex(4), hex(2), hex(0), hex(10), hex(8), hex(14), hex(12)];
  for (let i = 16; i < 32; i += 2) b.push(hex(i));
  const u = k => (b[k] | (b[k + 1] << 8) | (b[k + 2] << 16) | (b[k + 3] << 24)) >>> 0;
  return `S-1-12-1-${u(0)}-${u(4)}-${u(8)}-${u(12)}`;
}
// Email addresses only: proxyAddresses also holds SIP:, X500: and other address types, which are not mail addresses.
function addressesOf(u = {}) {
  return new Set([u.userPrincipalName, u.mail, ...arr(u.proxyAddresses).filter(a => /^smtp:/i.test(str(a))).map(a => str(a).slice(5))].map(lc).filter(v => v.includes('@')));
}
// Every exact name Defender and Exchange use for this person: SIDs (on-premises and cloud), the account name, and
// every email address. Matching is always exact, never a substring or a search term.
export function accountKeys(user = {}, who = {}) {
  const id = user.id || who.id;
  // Graph's securityIdentifier is the account's SID in Windows; cloudSid() computes the same value when it is missing.
  const sids = [...new Set([user.securityIdentifier, user.onPremisesSecurityIdentifier, cloudSid(id)].map(str).filter(v => SID.test(v)).map(v => v.toUpperCase()))];
  const sam = samOf(user.onPremisesSamAccountName || user.userPrincipalName || who.upn || who.primary);
  const addresses = addressesOf({ ...user, userPrincipalName: user.userPrincipalName || who.upn, mail: user.mail || who.primary });
  for (const a of [who.upn, who.primary]) if (str(a).includes('@')) addresses.add(lc(a));
  return { id: lc(id), sids, sam, addresses };
}
function reportIndex(list) {
  const ids = new Set(), addresses = new Set(), sids = new Set(), names = new Map();
  for (const r of list) {
    if (r.id) ids.add(lc(r.id));
    for (const a of addressesOf(r)) addresses.add(a);
    for (const s of [r.securityIdentifier, r.onPremisesSecurityIdentifier, cloudSid(r.id)]) if (SID.test(str(s))) sids.add(lc(s));
    if (r.displayName) names.set(lc(r.displayName), (names.get(lc(r.displayName)) || 0) + 1);
  }
  return { ids, addresses, sids, names, size: list.length };
}

// ---------- Defender advanced hunting (read-only KQL, run through Graph POST /security/runHuntingQuery)

function whoClause({ sids = [], sam = '' } = {}, sidCol, nameCol) {
  const s = [...new Set(arr(sids).map(str).filter(v => SID.test(v)))].slice(0, 4);
  if (s.length) return `${sidCol} in~ (${s.map(kq).join(', ')})`;
  const a = samOf(sam);
  return a ? `${nameCol} =~ ${kq(a)}` : '';
}
// Windows logon types where a person sits at the device or remotes into it. Network logons (file shares, printers)
// are left out, so servers someone only browsed are not counted as their computers.
const PERSON_LOGONS = ['Interactive', 'RemoteInteractive', 'CachedInteractive', 'Unlock', 'CachedUnlock', 'CachedRemoteInteractive'].map(t => `"${t}"`).join(', ');
// The person's devices: every device they tried to sign in to in the last 30 days, successfully or not
// (DeviceLogonEvents, matched on the account's SID), plus the devices Entra and Intune list for them (AadDeviceId).
// Then the latest DeviceInfo row of each, which carries MitigationStatus (isolation or containment).
export function huntMineQuery({ sids = [], sam = '', aadIds = [] } = {}) {
  const ids = [...new Set(arr(aadIds).map(str).filter(v => GUID.test(v)))].slice(0, 50);
  const who = whoClause({ sids, sam }, 'AccountSid', 'AccountName');
  const parts = [];
  if (who) parts.push(`DeviceLogonEvents | where Timestamp > ago(30d) | where ${who} | where LogonType in~ (${PERSON_LOGONS}) | distinct DeviceId`);
  if (ids.length) parts.push(`DeviceInfo | where Timestamp > ago(30d) | where AadDeviceId in~ (${ids.map(kq).join(', ')}) | distinct DeviceId`);
  if (!parts.length) return '';
  return [
    `let mine = ${parts.length === 1 ? parts[0] : `union ${parts.map(p => `(${p})`).join(', ')} | distinct DeviceId`};`,
    'DeviceInfo',
    '| where Timestamp > ago(30d)',
    '| where DeviceId in (mine)',
    '| summarize arg_max(Timestamp, *) by DeviceId',
    '| project Timestamp, DeviceId, DeviceName, OSPlatform, DeviceType, AadDeviceId, LoggedOnUsers, MitigationStatus, OnboardingStatus, SensorHealthState',
    '| take 100',
  ].join('\n');
}
// Every device in the organization with a Defender mitigation in effect at its latest report (last 14 days).
// 201 rows are asked for so the page can say "more than 200".
export function huntIsolatedQuery() {
  return [
    'DeviceInfo',
    '| where Timestamp > ago(14d)',
    '| summarize arg_max(Timestamp, *) by DeviceId',
    '| where isnotempty(MitigationStatus) and MitigationStatus !in~ ("None", "[]", "{}")',
    // MitigationStatus is a JSON object such as {"Isolated":false}: one with no true value is not isolated.
    '| where not(MitigationStatus startswith "{" and MitigationStatus !contains "true")',
    '| project Timestamp, DeviceId, DeviceName, OSPlatform, AadDeviceId, LoggedOnUsers, MitigationStatus',
    '| take 201',
  ].join('\n');
}
// Old name kept for callers: the person's own devices.
export function huntDevicesQuery(sam, aadIds = []) { return huntMineQuery({ sam, aadIds }); }
// Failed Windows sign-ins (at the console, unlock or remote desktop) by this account in the last 7 days.
export function huntLogonFailuresQuery({ sids = [], sam = '' } = {}) {
  const who = whoClause({ sids, sam }, 'AccountSid', 'AccountName');
  if (!who) return '';
  return [
    'DeviceLogonEvents',
    '| where Timestamp > ago(7d)',
    '| where ActionType startswith "LogonFailed"',
    `| where ${who}`,
    `| where LogonType in~ (${PERSON_LOGONS})`,
    // With aggregated reporting on, one LogonFailedAggregatedReport row stands for several failures.
    '| extend N = iff(ActionType endswith "AggregatedReport", toint(todynamic(AdditionalFields).uniqueEventsAggregated), 1)',
    '| summarize Failures = sum(coalesce(N, 1)), Last = max(Timestamp), Reasons = make_set(FailureReason, 5), LogonTypes = make_set(LogonType, 4) by DeviceId, DeviceName',
    '| top 20 by Last desc',
  ].join('\n');
}
// Automatic attack disruption: what a contained user was blocked from in the last 30 days. Newest first, and 201 rows
// are asked for so the page can say "more than 200".
export function huntContainedQuery() {
  return [
    'DisruptionAndResponseEvents',
    '| where Timestamp > ago(30d)',
    '| where ActionType startswith "Contained"',
    '| summarize Events = count(), Last = max(Timestamp), Devices = make_set(DeviceName, 10) by ActionType, SourceUserSid, SourceUserName, SourceUserDomainName',
    '| top 201 by Last desc',
  ].join('\n');
}
// The same, for this person only (matched on the account's SIDs, or its account name), so their own answer never
// depends on where they fall in the organization-wide list.
export function huntContainedMineQuery({ sids = [], sam = '' } = {}) {
  const who = whoClause({ sids, sam }, 'SourceUserSid', 'SourceUserName');
  if (!who) return '';
  return [
    'DisruptionAndResponseEvents',
    '| where Timestamp > ago(30d)',
    '| where ActionType startswith "Contained"',
    `| where ${who}`,
    '| summarize Events = count(), Last = max(Timestamp), Devices = make_set(DeviceName, 10) by ActionType, SourceUserSid, SourceUserName, SourceUserDomainName',
    '| top 50 by Last desc',
  ].join('\n');
}
// On-premises Active Directory events Defender for Identity saw for this account in the last 7 days. Learn (Defender
// for Identity monitored activities) names the activities: Account Locked Changed, Account Disabled Changed (either
// way), Account Password Expired and Account Expired. Unlock, expiry-date and never-expires changes are left out.
// For each, the latest event, whose AdditionalFields say which way a "Changed" activity went.
export const AD_LOCKOUT_ACTIONS = ['Account Locked Changed', 'Account Disabled Changed', 'Account Password Expired', 'Account Expired'];
export function huntDirectoryQuery({ upn = '', sids = [] } = {}) {
  const s = [...new Set(arr(sids).map(str).filter(v => SID.test(v)))].slice(0, 4);
  // A row with a target account is about that account; without one, the Account columns are the subject. Matching
  // AccountSid alone would also list what this person did to other accounts.
  const who = [str(upn).includes('@') ? `TargetAccountUpn =~ ${kqlString(upn)}` : '', s.length ? `(isempty(TargetAccountUpn) and AccountSid in~ (${s.map(kq).join(', ')}))` : ''].filter(Boolean);
  if (!who.length) return '';
  return [
    'IdentityDirectoryEvents',
    '| where Timestamp > ago(7d)',
    `| where ActionType in~ (${AD_LOCKOUT_ACTIONS.map(a => `"${a}"`).join(', ')})`,
    `| where ${who.join(' or ')}`,
    '| summarize Events = count(), arg_max(Timestamp, AdditionalFields, TargetDeviceName) by ActionType',
    '| project ActionType, Events, Last = Timestamp, AdditionalFields, Device = TargetDeviceName',
    '| top 20 by Last desc',
  ].join('\n');
}
// Which way the latest "Account Locked Changed" or "Account Disabled Changed" went: true (now locked or disabled),
// false (unlocked or enabled again), or null when Defender for Identity did not say. AdditionalFields is JSON with
// keys such as "TO Account Disabled"; keys are matched without case.
export function adChangedTo(e = {}) {
  let f = e.AdditionalFields;
  if (typeof f === 'string') { try { f = JSON.parse(f); } catch { f = null; } }
  if (!f || typeof f !== 'object') return null;
  const want = /disabled/i.test(str(e.ActionType)) ? /^to\b.*\bdisabled\b/i : /^to\b.*\blocked\b/i;
  const k = Object.keys(f).find(x => want.test(x));
  if (!k) return null;
  return yes(f[k]) ? true : no(f[k]) ? false : null;
}
// DeviceInfo.MitigationStatus in words, or '' when nothing is applied. Microsoft documents the portal values
// (Contained, Isolated, or empty) but not the raw column, which can be JSON, so both are read.
const MITIGATION_WORDS = { isolated: 'Isolated', contained: 'Contained', restrictexecution: 'App execution restricted', restrictedexecution: 'App execution restricted' };
export function mitigationOf(v) {
  const s = str(v).trim();
  if (!s || /^(none|null|false|\[\]|\{\})$/i.test(s)) return '';
  let o = null;
  try { o = JSON.parse(s); } catch { o = null; }
  if (o && typeof o === 'object' && !Array.isArray(o)) {
    const on = Object.entries(o).filter(([, val]) => val === true || /^true$/i.test(str(val))).map(([k]) => MITIGATION_WORDS[lc(k)] || k);
    return on.join(', ');
  }
  if (Array.isArray(o)) return o.map(x => (x && typeof x === 'object' ? str(x.Name || x.Type || x.Action) : str(x))).filter(Boolean).map(k => MITIGATION_WORDS[lc(k)] || k).join(', ');
  return MITIGATION_WORDS[lc(s)] || s;
}
const mitigated = v => Boolean(mitigationOf(v));
// DeviceInfo.LoggedOnUsers is a JSON array as text. Microsoft documents only UserName; DomainName and Sid are read
// when present. Keys are matched in any case.
const pickKey = (o, name) => { const k = Object.keys(o || {}).find(x => lc(x) === lc(name)); return k ? str(o[k]) : ''; };
const loggedOn = v => { try { const list = typeof v === 'string' ? JSON.parse(v || '[]') : v; return arr(list).map(u => ({ name: pickKey(u, 'UserName'), domain: pickKey(u, 'DomainName'), sid: pickKey(u, 'Sid') })).filter(u => u.name || u.sid); } catch { return []; } };

// ---------- Sign-ins

// Microsoft Entra sign-in error codes (Microsoft Entra authentication and authorization error codes, Learn).
// blocked: the person cannot get in until something changes. warn: they must act (a new password, MFA) or typed
// something wrong. Codes in SIGNIN_INTERRUPTS are normal steps of a sign-in and are not failures.
export const SIGNIN_CODES = {
  50053: { status: 'blocked', text: 'Locked by smart lockout after too many failed sign-ins, or the sign-in came from an IP address Microsoft flags as malicious. Smart lockout lifts by itself after the lockout period, which grows with each lockout.' },
  50057: { status: 'blocked', text: 'The account is disabled.' },
  50055: { status: 'blocked', text: 'The password has expired.' },
  50144: { status: 'blocked', text: 'The on-premises Active Directory password has expired.' },
  50131: { status: 'blocked', text: 'Conditional Access failed (for example a device state it could not confirm, or a security policy decision).' },
  53000: { status: 'blocked', text: 'Conditional Access requires a compliant device, and this device is not compliant.' },
  53001: { status: 'blocked', text: 'Conditional Access requires a domain-joined (hybrid joined) device, and this device is not.' },
  53002: { status: 'blocked', text: 'Conditional Access requires an approved app, and this app is not one (a built-in phone mail app is the usual case).' },
  53003: { status: 'blocked', text: 'Blocked by a Conditional Access policy.' },
  53004: { status: 'blocked', text: 'Must register for MFA first, but registration is blocked because of risk.' },
  53010: { status: 'blocked', text: 'Cannot set up MFA methods here: the organization allows that only from specific locations or devices.' },
  53011: { status: 'blocked', text: 'Blocked because of risk on the home tenant.' },
  530003: { status: 'blocked', text: 'Conditional Access requires a managed device to reach this app.' },
  530032: { status: 'blocked', text: 'Blocked by a security policy the tenant set.' },
  530035: { status: 'blocked', text: 'Blocked by security defaults (legacy authentication, or a request security defaults treats as unsafe).' },
  135011: { status: 'blocked', text: 'The device used to sign in is disabled in Microsoft Entra ID.' },
  50155: { status: 'blocked', text: 'Device authentication failed.' },
  80001: { status: 'blocked', text: 'Pass-through authentication could not reach on-premises Active Directory.' },
  80002: { status: 'blocked', text: 'Pass-through authentication timed out checking the password with on-premises Active Directory.' },
  80012: { status: 'blocked', text: 'Signed in outside the logon hours allowed in Active Directory.' },
  7000112: { status: 'blocked', text: 'The application is disabled.' },
  50105: { status: 'blocked', text: 'Not assigned to this application, and the app requires assignment.' },
  50126: { status: 'warn', text: 'Wrong user name or password.' },
  50056: { status: 'warn', text: 'No password is set in the directory for this user, or the password was empty.' },
  50034: { status: 'warn', text: 'The account does not exist in this directory (a typo, or the wrong organization).' },
  500121: { status: 'warn', text: 'MFA did not complete.' },
  50142: { status: 'warn', text: 'Must change password: a Conditional Access policy requires it.' },
  50135: { status: 'warn', text: 'Must change password because of account risk.' },
  50132: { status: 'warn', text: 'The session is no longer valid after a password change or expiry; sign in again.' },
  50133: { status: 'warn', text: 'The session is no longer valid after a password change or expiry; sign in again.' },
  50173: { status: 'warn', text: 'The sign-in session was revoked (by an admin, a password change, or the person); sign in again.' },
};
export const SIGNIN_INTERRUPTS = new Set([50058, 50072, 50074, 50076, 50079, 50089, 50097, 50125, 50140, 50158, 50199, 81010, 81012, 16000, 16001, 16003]);
// Old name kept for callers.
export const SIGNIN_BLOCKS = SIGNIN_CODES;
// The codes the organization-wide "stopped in the last 24 hours" list asks Entra for.
export const ORG_BLOCK_CODES = [50053, 50057, 50055, 50144, 53000, 53001, 53002, 53003, 530003, 53004, 135011];

export function signInOutcome(s) {
  const code = Number(s?.status?.errorCode || 0);
  if (!code) return { kind: 'success', code };
  if (SIGNIN_INTERRUPTS.has(code)) return { kind: 'interrupt', code };
  const known = SIGNIN_CODES[code];
  if (known) return { kind: known.status === 'blocked' ? 'stop' : 'warn', code, text: known.text };
  return { kind: 'warn', code, text: `Sign-in failed (error ${code}).` };
}
const failedPolicies = s => arr(s?.appliedConditionalAccessPolicies).filter(p => lc(p?.result) === 'failure').map(p => str(p.displayName)).filter(Boolean);
const appOf = s => `${s.appDisplayName || 'an app'}${s.clientAppUsed ? ` (${s.clientAppUsed})` : ''}`;
// Newest first. For each app and client, the latest attempt that was not an interrupt says whether it is still stopped.
export function stoppedSignIns(list) {
  const all = arr(list).slice().sort((a, b) => (time(b.createdDateTime) || 0) - (time(a.createdDateTime) || 0));
  const latest = new Map();
  const succeeded = new Set();
  const failures = [];
  for (const s of all) {
    const o = signInOutcome(s);
    if (o.kind === 'interrupt') continue;
    const key = `${lc(s.appDisplayName)}|${lc(s.clientAppUsed)}`;
    // A failure older than the window Ex360 read in full cannot be checked against a later success: never "current".
    const isLatest = !latest.has(key) && !s.beyondWindow;
    if (!latest.has(key)) latest.set(key, { s, o, stale: Boolean(s.beyondWindow) });
    // Newest first, so `succeeded` holds the apps that signed in successfully after this attempt.
    if (o.kind !== 'success') failures.push({ s, o, isLatest, laterSuccess: succeeded.has(key) });
    else succeeded.add(key);
  }
  const last = [...latest.values()].filter(x => !x.stale);
  return { all, failures, current: last.filter(x => x.o.kind === 'stop'), currentWarn: last.filter(x => x.o.kind === 'warn'), past: failures.filter(f => !f.isLatest && f.o.kind === 'stop') };
}
// days: how far back the read went (interactive 30 days, background 7), so the empty answer says what was looked at.
function signInItem(check, res, fix, kindWords, days = 30) {
  if (failed(res)) return unread(check, res, fix);
  const v = stoppedSignIns(rows(res));
  const line = x => `${appOf(x.s)} on ${utc(x.s.createdDateTime)}: ${x.o.code === 50053 && x.s.status?.failureReason ? `${x.o.text} Entra says: ${x.s.status.failureReason}` : x.o.text}${failedPolicies(x.s).length ? ` Policies that failed: ${failedPolicies(x.s).join(', ')}.` : ''}`;
  if (v.current.length) return item(check, 'blocked', `The latest ${kindWords} to ${count(v.current.length, 'app')} was stopped. ${v.current.slice(0, 4).map(line).join(' ')}`, fix);
  if (v.currentWarn.length) return item(check, 'warn', `The latest ${kindWords} to ${count(v.currentWarn.length, 'app')} failed. ${v.currentWarn.slice(0, 4).map(line).join(' ')}`, fix);
  if (v.past.length) return item(check, 'warn', `${count(v.past.length, `${kindWords} was`, `${kindWords}s were`)} stopped earlier, and none of those apps has been stopped since. Latest stop: ${line(v.past[0])}`, fix);
  return item(check, v.all.length ? 'ok' : 'none', v.all.length ? `None of the last ${count(v.all.length, kindWords)} was stopped.` : `No ${kindWords}s in the last ${days} days.`, fix);
}
// "Still failing": Yes for an app's latest attempt; otherwise whether a later sign-in to the same app and client
// worked. A row older than the newest sign-ins Ex360 read in full was never compared with later ones.
function stillFailing({ s, isLatest, laterSuccess }) {
  if (isLatest) return 'Yes';
  if (laterSuccess) return 'No, a later sign-in worked';
  if (s.beyondWindow) return 'Unknown (older than the sign-ins Ex360 read)';
  return 'A later sign-in also failed';
}
function signInRows(res, kind) {
  return stoppedSignIns(rows(res)).failures.map(f => [f.s.createdDateTime || '', f.s.appDisplayName || '', f.s.clientAppUsed || '', f.s.deviceDetail?.displayName || f.s.deviceDetail?.operatingSystem || '', f.o.code, f.o.text, f.s.status?.failureReason || '', failedPolicies(f.s).join(', '), stillFailing(f), kind]);
}

// "123.4 MB (129,393,664 bytes)" -> 129393664; "Unlimited" -> Infinity.
export function sizeBytes(v) {
  const s = str(v);
  if (/unlimited/i.test(s)) return Infinity;
  const m = s.match(/\(([\d,.\s]+) bytes\)/i);
  return m ? Number(m[1].replace(/[,.\s]/g, '')) : NaN;
}

const item = (check, status, detail, fix) => ({ check, status, detail, fix: fix || null });
const unread = (check, res, fix) => ({ ...item(check, 'unknown', why(res), fix), refusal: res && typeof res === 'object' && (res.authorized === false || res.licensed === false) ? res : null });
const link = (label, url) => ({ label, url });
// Owner ask, 2026-11-29: the Quarantine table says what is held or blocked (Category: Account, Email, Teams message,
// File, Device) and which service holds it (Service: Microsoft Entra ID, Exchange Online (Outlook), Microsoft Teams,
// OneDrive and SharePoint, Microsoft Intune, Microsoft Defender, Microsoft 365), in two separate columns.
const SERVICE_RULES = [
  [/^Identity Protection/, 'Microsoft Entra ID Protection'],
  [/^Exchange Online licence/, 'Microsoft 365 admin center'],
  [/^Microsoft service incidents/, 'Microsoft 365 service health'],
  [/attack disruption/, 'Microsoft Defender XDR'],
  [/^Teams messages/, 'Microsoft Teams'],
  [/^Files held/, 'OneDrive and SharePoint'],
  [/^Intune/, 'Microsoft Intune'],
  [/^Microsoft Entra devices/, 'Microsoft Entra ID'],
  [/^(Defender for Endpoint|Windows sign-in failures)/, 'Microsoft Defender for Endpoint'],
];
export function checkCategory(areaId, check = '') {
  const c = String(check);
  const category = areaId === 'account' ? 'Account' : areaId === 'phone' || areaId === 'computer' ? 'Device'
    : /^Teams messages/.test(c) ? 'Teams message' : /^Files held/.test(c) ? 'File' : 'Email';
  const rule = SERVICE_RULES.find(([re]) => re.test(c));
  const service = rule ? rule[1] : areaId === 'account' ? 'Microsoft Entra ID' : areaId === 'computer' ? 'Microsoft Intune' : 'Exchange Online (Outlook)';
  return { category, service };
}
// Quarantine rows that name one of this person's addresses as sender or recipient.
export function quarantineRowsFor(list, addresses) {
  const has = a => addresses.has(lc(a));
  return arr(list).filter(m => has(m.SenderAddress) || has(m.UserName) || arr(m.RecipientAddress).some(has));
}

// Methods Microsoft Entra lists under userRegistrationDetails.methodsRegistered, in the portal's words.
const METHOD_WORDS = {
  microsoftAuthenticatorPush: 'Microsoft Authenticator (push)', microsoftAuthenticatorPasswordless: 'Microsoft Authenticator (passwordless)',
  softwareOneTimePasscode: 'authenticator app code', hardwareOneTimePasscode: 'hardware token', mobilePhone: 'mobile phone (text or call)',
  alternateMobilePhone: 'alternate mobile phone', officePhone: 'office phone', email: 'email (password reset only)', securityQuestion: 'security questions (password reset only)',
  windowsHelloForBusiness: 'Windows Hello for Business', fido2: 'FIDO2 security key', passKeyDeviceBound: 'passkey', passKeyDeviceBoundAuthenticator: 'passkey in Microsoft Authenticator',
  passKeyDeviceBoundWindowsHello: 'passkey in Windows Hello', temporaryAccessPass: 'Temporary Access Pass', macOsSecureEnclaveKey: 'macOS Platform SSO key', appPassword: 'app password', externalAuthMethod: 'external authentication method',
};

/**
 * data: what loadLockouts (or the demo) returned.
 * who: { id, upn, primary, displayName, type (RecipientTypeDetails), kind }.
 * quarantine: optional /api/quarantine answer for this recipient (30 days).
 * held: optional { teams, files }: Teams messages and SharePoint, OneDrive and Teams files in quarantine (30 days),
 *   each { ok, value } or a failed read. Files are matched on this person's addresses (sender or recipient).
 * Returns { areas: [{ id, title, items, tables }], responsible: { tables, count, reports, failedTables, truncated },
 *   summary: { blocked, warn, unknown, total }, kind: { type, signsIn, mailbox } }.
 */
export function buildLockouts(data = {}, who = {}, quarantine = null, held = {}) {
  const now = time(data.readAt) || Date.now();
  const user = failed(data.user) ? {} : data.user.value || {};
  const extra = failed(data.userExtra) ? {} : data.userExtra?.value || {};
  const id = str(user.id || who.id);
  const keys = accountKeys(user, who);
  const ex = data.exchange || {};
  const exOrg = data.exchangeOrg || data.exchange || {};
  const exPart = (bundle, name) => (bundle.error ? bundle.error : bundle[name] || { ok: false, authorized: true, label: 'Could not read', message: 'Exchange Online did not return this read.' });
  const mine = name => exPart(ex, name);
  const org = name => exPart(exOrg, name);
  // The app labels a recipient 'User' until Exchange Online says what it is (server/live.mjs), so 'User' from the page
  // is a placeholder, not an answer. Only the recipient type Exchange returned in this run, or a real type the page
  // already had, decides whether there is a mailbox. Unknown means: treat it as a mailbox, and say what is unknown.
  const hint = str(who.type) === 'User' ? '' : str(who.type);
  const rtype = str(rows(mine('recipient'))[0]?.RecipientTypeDetails) || hint;
  const typeKnown = Boolean(rtype);
  const signsIn = !NO_SIGN_IN.test(rtype);
  const hasMailbox = rtype ? MAILBOX.test(rtype) : who.kind !== 'mailuser';
  const typeWord = TYPE_WORDS[rtype] || '';
  const isGuest = rtype === 'GuestMailUser' || lc(user.userType) === 'guest' || /#ext#@/i.test(str(user.userPrincipalName || who.upn));
  const userPage = GUID.test(id) ? `${ENTRA}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${id}` : `${ENTRA}/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/AllUsers`;
  const userFix = link('Open the user in Entra', userPage);
  const reports = rows(data.reports);
  const reportsFailed = data.reports !== undefined && failed(data.reports) ? (data.reports || { ok: false, authorized: true, label: 'Could not read', message: 'Ex360 did not read the direct reports.' }) : null;
  const ri = reportIndex(reports);
  const boss = str(who.displayName || user.displayName || 'this person');
  // With the direct reports unread, a blank Relationship would read as "not a direct report".
  const tag = hit => (reportsFailed ? 'Not read' : hit ? `Direct report of ${boss}` : '');

  // ---- Account
  const account = [];
  if (failed(data.user)) account.push(unread('Account enabled in Microsoft Entra ID', data.user, userFix));
  else if (!signsIn) account.push(item('Account enabled in Microsoft Entra ID', 'ok', user.accountEnabled === false
    ? `Sign-in is blocked, as Microsoft recommends for a ${typeWord}. People open it with their own accounts, so this blocks nobody.`
    : `Sign-in is allowed. Microsoft recommends blocking sign-in for a ${typeWord}; people open it with their own accounts either way.`, userFix));
  else if (!typeKnown && user.accountEnabled === false) account.push(item('Account enabled in Microsoft Entra ID', 'warn', `The account is disabled. For a shared, room or equipment mailbox that is what Microsoft recommends and it blocks nobody; for a person, nothing that signs in as them works. Ex360 could not read the recipient type from Exchange Online to tell which: sign in to Exchange Online and check again.${user.onPremisesSyncEnabled ? ' The account is synced from on-premises Active Directory, so it is enabled or disabled there.' : ''}`, userFix));
  else account.push(user.accountEnabled === false
    ? item('Account enabled in Microsoft Entra ID', 'blocked', `The account is disabled. Nothing that signs in as this person works: Windows sign-in with this account, Outlook, the phone, Teams.${user.onPremisesSyncEnabled ? ' It is synced from on-premises Active Directory, so enable it there and wait for the next sync.' : ''}`, userFix)
    : item('Account enabled in Microsoft Entra ID', 'ok', 'The account is enabled.', userFix));

  const reg = failed(data.registration) ? null : data.registration?.value || null;
  const riskFix = link('Open Risky users in Entra', `${ENTRA}/#view/Microsoft_AAD_IAM/IdentityProtectionMenuBlade/~/RiskyUsers`);
  if (failed(data.risk)) account.push(unread('Identity Protection user risk', data.risk, riskFix));
  else {
    const r = data.risk.value || {};
    const level = lc(r.riskLevel), state = lc(r.riskState);
    const noReset = reg && reg.isSsprCapable === false && signsIn ? ' This person cannot reset their own password (not registered for self-service password reset), so a policy that requires a secure password change blocks them until an admin resets the password or dismisses the risk.' : '';
    account.push(state === 'confirmedcompromised' || (state === 'atrisk' && level === 'high')
      ? item('Identity Protection user risk', 'blocked', `User risk is ${r.riskLevel || 'high'} (${r.riskState}). A user risk policy or risk-based Conditional Access blocks sign-in, or forces a secure password change, until an admin dismisses or remediates the risk.${noReset}`, riskFix)
      : state === 'atrisk'
        ? item('Identity Protection user risk', 'warn', `User risk is ${r.riskLevel} (atRisk). It blocks sign-in only if a policy acts on this level.${noReset}`, riskFix)
        : item('Identity Protection user risk', 'ok', r.riskState ? `User risk is ${r.riskLevel || 'none'} (${r.riskState}).` : 'No user risk is recorded.', riskFix));
  }

  const mfaFix = GUID.test(id) ? link('Open Authentication methods for the user in Entra', `${ENTRA}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/UserAuthMethods/userId/${id}`) : link('Open Authentication methods in Entra', `${ENTRA}/#view/Microsoft_AAD_IAM/AuthenticationMethodsMenuBlade/~/UserRegistrationDetails`);
  // Microsoft Entra's registration report skips disabled accounts and can be up to 36 hours behind.
  if (signsIn && user.accountEnabled !== false && data.registration !== undefined) {
    if (failed(data.registration)) account.push(unread('MFA and password reset registration', data.registration, mfaFix));
    else if (!reg) account.push(item('MFA and password reset registration', 'unknown', 'Microsoft Entra has no registration record for this person. The report can be up to 36 hours behind for a new or newly enabled account; Authentication methods for the user shows what is registered now.', mfaFix));
    else {
      const methods = arr(reg.methodsRegistered).map(m => METHOD_WORDS[m] || m);
      const sspr = reg.isSsprEnabled === false ? '' : reg.isSsprCapable ? ' They can reset their own password.' : ' They cannot reset their own password (not registered for self-service password reset).';
      account.push(reg.isMfaCapable === false
        ? item('MFA and password reset registration', 'warn', `No MFA method that the authentication methods policy allows is registered${methods.length ? ` (registered: ${methods.join(', ')})` : ''}. The next sign-in that requires MFA asks them to register first; if registration is blocked (error 53004 or 53010), only an admin can get them in, for example with a Temporary Access Pass.${sspr}`, mfaFix)
        : item('MFA and password reset registration', 'ok', `MFA methods: ${methods.join(', ') || 'registered'}.${sspr}`, mfaFix));
    }
  }

  // A shared, room or equipment mailbox normally has sign-in blocked. When sign-in is allowed (a Teams Rooms device
  // signs in as its room mailbox), its own sign-ins and password matter like a person's.
  const checksSignIn = signsIn || user.accountEnabled === true;
  const signInFix = link('Open Sign-in logs in Entra', `${ENTRA}/#view/Microsoft_AAD_IAM/SignInLogsList.ReactView`);
  if (checksSignIn) account.push(signInItem('Recent sign-ins stopped', data.signIns, signInFix, 'sign-in'));
  // The background read covers 7 days (server/lockouts.mjs backgroundSignInsPaths).
  if (checksSignIn && data.backgroundSignIns !== undefined) account.push(signInItem('Background sign-ins stopped (apps signing in on their own, such as phone mail)', data.backgroundSignIns, signInFix, 'background sign-in', 7));

  if (checksSignIn && !failed(data.userExtra)) {
    const revoked = time(extra.signInSessionsValidFromDateTime);
    const created = time(user.createdDateTime);
    const pwd = time(extra.lastPasswordChangeDateTime);
    const withPassword = Number.isFinite(pwd) && Math.abs(revoked - pwd) < 10 * 60 * 1000 ? ', at the same time the password was last changed' : '';
    const atCreation = Number.isFinite(revoked) && Number.isFinite(created) && Math.abs(revoked - created) < 60 * 60 * 1000;
    if (Number.isFinite(revoked) && !atCreation && now - revoked < 7 * DAY) {
      account.push(item('Sign-in sessions revoked', 'warn', `Sign-in sessions were revoked on ${utc(revoked)}${withPassword}. Apps signed in before then, including mail on a phone, must sign in again; one that keeps asking for the password needs the person to sign in to it once.`, userFix));
    } else account.push(item('Sign-in sessions revoked', 'ok', atCreation || !Number.isFinite(revoked) ? 'Not revoked since the account was created.' : `Not in the last 7 days (last: ${day(revoked)}).`, userFix));
  }

  if (checksSignIn) account.push(passwordItem(user, extra, data, now, userFix, isGuest));

  // Licences: a person needs an enabled Exchange Online plan for the mailbox; a suspended subscription stops apps.
  const licFix = GUID.test(id) ? link('Open the user in the Microsoft 365 admin center, then Licenses and apps', `${M365}/#/users/:/UserDetails/${id}`) : link('Open Active users in the Microsoft 365 admin center', `${M365}/#/users`);
  if (signsIn && hasMailbox && rtype !== 'LinkedMailbox' && data.licenses !== undefined) account.push(licenceItem(extra, data, licFix, typeKnown));

  // DisruptionAndResponseEvents logs what a containment blocked (sign-ins, remote desktop, file shares), not the
  // containment itself. A block in the last 24 hours means the containment is almost certainly still on.
  const containFix = link('Open Action center history in Defender', `${DEFENDER}/action-center/history`);
  const contained = rows(data.containedHunt);
  const isMe = c => (keys.sids.length && c.SourceUserSid ? keys.sids.some(s => lc(s) === lc(c.SourceUserSid)) : lc(c.SourceUserName) === lc(keys.sam) && Boolean(keys.sam));
  // The person's own rows come from their own query when the server ran it; otherwise from the organization list,
  // which is cut at 201 rows, so a full list without them is no answer.
  const ownContained = data.containedMine !== undefined ? data.containedMine : data.containedHunt;
  const mineContained = rows(ownContained).filter(isMe);
  const orgCut = data.containedMine === undefined && contained.length > 200;
  const lastBlock = Math.max(0, ...mineContained.map(c => time(c.Last) || 0));
  const blockList = mineContained.map(c => `${c.ActionType} x${c.Events}`).join(', ');
  if (failed(ownContained)) account.push(unread('Contained by automatic attack disruption (30 days)', ownContained, containFix));
  else if (!mineContained.length && orgCut) account.push(item('Contained by automatic attack disruption (30 days)', 'unknown', 'Defender lists more than 200 contained-account rows, and this account is not in the first 200, so Ex360 could not confirm it is not contained. Open Action center > History in Defender to check.', containFix));
  else account.push(!mineContained.length
    ? item('Contained by automatic attack disruption (30 days)', 'ok', 'Defender logged no block against this account for being contained in the last 30 days.', containFix)
    : now - lastBlock < DAY
      ? item('Contained by automatic attack disruption (30 days)', 'blocked', `Defender is blocking this account because it is contained: ${blockList}, last at ${utc(lastBlock)}. Sign-ins, remote desktop and file shares are blocked on devices Defender protects until the containment is released in Defender (the incident, or Action center > History). Defender releases a contained user by itself within five days.`, containFix)
      : item('Contained by automatic attack disruption (30 days)', 'warn', `Defender blocked this account because it was contained: ${blockList}, last at ${utc(lastBlock)}. Nothing was blocked in the last 24 hours; check Action center > History that the containment was released.`, containFix));

  if (data.health !== undefined) account.push(healthItem(data.health));

  // ---- Email
  const email = [];
  const restrictedFix = link('Open Restricted entities in Defender', `${DEFENDER}/restrictedentities`);
  const noMailbox = check => item(check, 'none', rtype ? `A ${rtype === 'GuestMailUser' ? 'guest mail user' : rtype === 'MailUser' ? 'mail user' : rtype} has no Exchange Online mailbox here, so this does not apply.` : 'There is no Exchange Online mailbox here, so this does not apply.', null);
  const restricted = mine('restricted');
  // Learn (Restricted entities): a hosted mailbox is listed by its UPN, and a sender with no mailbox here (an
  // on-premises mailbox in hybrid, which Exchange Online sees as a MailUser) by the address it sends from. So a mail
  // user is checked too; a guest sends from its home organization.
  if (!hasMailbox && rtype !== 'MailUser') email.push(noMailbox('Restricted from sending email'));
  else if (failed(restricted)) email.push(unread('Restricted from sending email', restricted, restrictedFix));
  else {
    const hit = rows(restricted).filter(r => keys.addresses.has(lc(r.SenderAddress)) || !r.SenderAddress);
    email.push(hit.length
      ? item('Restricted from sending email', 'blocked', `Exchange Online blocked this person from sending (${hit[0].Reason || 'outbound spam policy'}, since ${utc(hit[0].CreatedDatetime)}). Mail they send bounces with 5.1.8 until an admin removes them from Restricted entities.`, restrictedFix)
      : item('Restricted from sending email', 'ok', 'Not on the restricted senders list.', restrictedFix));
  }
  const qFix = link('Open Quarantine in Defender', `${DEFENDER}/quarantine`);
  if (quarantine) {
    if (failed(quarantine)) email.push(unread('Email held in quarantine (30 days)', quarantine, qFix));
    else {
      const held = rows(quarantine).filter(m => !isReleased(m));
      email.push(held.length ? item('Email held in quarantine (30 days)', 'warn', `${held.length} message${held.length === 1 ? ' is' : 's are'} held. They are listed under "Quarantined messages" below; select one for who can release it.`, qFix) : item('Email held in quarantine (30 days)', 'ok', 'Nothing is held.', qFix));
    }
  }
  // Defender portal > Quarantine has an Email, a Files and a Teams messages tab; Get-QuarantineMessage -EntityType reads each.
  for (const [res, check, what, tab] of [[held.teams, 'Teams messages held in quarantine (30 days)', 'Teams message', 'Teams messages'], [held.files, 'Files held in quarantine (30 days)', 'file', 'Files']]) {
    if (!res) continue;
    const fix = link(`Open Quarantine > ${tab} in Defender`, `${DEFENDER}/quarantine?viewid=${tab === 'Files' ? 'Files' : 'Teams'}`);
    if (failed(res)) { email.push(unread(check, res, fix)); continue; }
    const mineRows = quarantineRowsFor(rows(res), keys.addresses).filter(m => !isReleased(m));
    email.push(mineRows.length
      ? item(check, 'warn', `${mineRows.length} ${what}${mineRows.length === 1 ? ' is' : 's are'} held. Listed under "${tab} held in quarantine" below.`, fix)
      : item(check, 'ok', `No ${what} for this person is held.`, fix));
  }
  const mbxFix = !GUID.test(id) ? link('Open Mailboxes in the Exchange admin center', `${EAC}/#/mailboxes`)
    : /^(RoomMailbox|EquipmentMailbox)$/i.test(rtype) ? link('Open the resource in the Exchange admin center', `${EAC}/#/resources/:/ResourceDetails/${id}`)
      : link('Open the mailbox in the Exchange admin center', `${EAC}/#/mailboxes/:/MailboxDetails/${id}`);
  const cas = mine('cas');
  const c = rows(cas)[0] || {};
  const orgCfg = rows(mine('orgConfig'))[0] || null;
  const devs = mine('devices');
  const devList = rows(devs);
  if (!hasMailbox) email.push(noMailbox('Email apps allowed on the mailbox'));
  else if (failed(cas)) email.push(unread('Email apps allowed on the mailbox', cas, mbxFix));
  else email.push(casAppsItem(c, ex.owaPolicy ? mine('owaPolicy') : null, mbxFix));
  if (hasMailbox) email.push(ewsItem(c, failed(cas) ? cas : null, orgCfg, failed(mine('orgConfig')) ? mine('orgConfig') : null, { now, outlookMobile: devList.some(d => /^outlook$/i.test(str(d.ClientType)) || /^outlook$/i.test(str(d.DeviceType))) }, mbxFix));
  if (hasMailbox && !failed(cas)) email.push(olderAppsItem(c, mine('transport'), mbxFix));
  const quota = mine('quota');
  if (!hasMailbox) email.push(noMailbox('Mailbox full'));
  else if (failed(quota)) email.push(unread('Mailbox full', quota, mbxFix));
  else email.push(...quotaItems(rows(quota)[0] || {}, mbxFix));
  // Always shown for a mailbox once Exchange answered: a missing part reads COULD NOT READ (exPart), never nothing.
  if (hasMailbox && data.exchange && !ex.error) email.push(failedMailItem(mine('failedOut'), keys));
  // The recipient read decides which checks apply; when it failed, say so instead of guessing quietly.
  if (data.exchange && !ex.error && failed(mine('recipient'))) email.push(unread('Recipient type in Exchange Online', mine('recipient'), mbxFix));

  // ---- Phone and email apps
  const phone = [];
  const easFix = link('Open Mobile device access in the Exchange admin center', `${EAC}/#/mobiledeviceaccess`);
  const blockedIds = new Set(arr(c.ActiveSyncBlockedDeviceIDs).map(lc));
  const rulesRes = mine('rules');
  const rulesFailed = failed(rulesRes);
  const rules = rows(rulesRes);
  const ruleHit = d => rules.filter(r => /block|quarantine/i.test(str(r.AccessLevel)) && ruleMatches(r, d));
  // Learn: a wipe is cancelled, and a device removed or unblocked, on the mailbox (Email apps & mobile devices > Manage
  // mobile devices). Quarantine and device access rules are organization-wide (Mobile device access).
  const mobileFix = GUID.test(id) && !/^(RoomMailbox|EquipmentMailbox)$/i.test(rtype) ? link('Open the mailbox, then Email apps & mobile devices > Manage mobile devices', `${EAC}/#/mailboxes/:/MailboxDetails/${id}`) : easFix;
  // When each partnership last tried to sync (Get-MobileDeviceStatistics LastSyncAttemptTime), by DeviceId.
  const statsRes = mine('stats');
  const lastTry = new Map(rows(statsRes).filter(s => s.DeviceId).map(s => [lc(s.DeviceId), time(s.LastSyncAttemptTime)]));
  const idle = d => { const t = lastTry.get(lc(d.DeviceId)); return Number.isFinite(t) && now - t > 30 * DAY; };
  const stuck = devList.filter(governed).filter(d => /quarantined|blocked/i.test(str(d.DeviceAccessState)) || blockedIds.has(lc(d.DeviceId)));
  // A quarantined partnership that has not tried to sync for over 30 days is most likely a phone no longer used.
  const stuckNow = stuck.filter(d => !idle(d)), stuckIdle = stuck.filter(idle);
  const stuckWord = d => `${d.FriendlyName || d.DeviceModel || 'device'} (${d.ClientType || 'app'}, ${blockedIds.has(lc(d.DeviceId)) ? 'on this mailbox\'s blocked device list' : d.DeviceAccessState}${d.DeviceAccessStateReason ? `, ${d.DeviceAccessStateReason}` : ''}${ruleHit(d).length ? `, rule ${ruleHit(d).map(r => r.Name).join(', ')}` : ''})`;
  const idleList = stuckIdle.map(d => `${stuckWord(d)}, no sync attempt since ${day(lastTry.get(lc(d.DeviceId)))}`).join('; ');
  const stuckFix = stuck.length && stuck.every(d => blockedIds.has(lc(d.DeviceId))) ? mobileFix : easFix;
  const rulesNote = rulesFailed && stuck.length ? ' Ex360 could not read the device access rules, so the rule behind each block is not named.' : '';
  if (!hasMailbox) phone.push(noMailbox('Email apps quarantined or blocked by Exchange'));
  else if (failed(devs)) phone.push(unread('Email apps quarantined or blocked by Exchange', devs, easFix));
  else phone.push(stuckNow.length
    ? item('Email apps quarantined or blocked by Exchange', 'blocked', `${stuckNow.length} of ${count(devList.length, 'phone or tablet mail app')} cannot sync: ${stuckNow.map(stuckWord).join('; ')}.${stuckIdle.length ? ` Also quarantined or blocked, but probably no longer used: ${idleList}.` : ''}${rulesNote}`, stuckFix)
    : stuckIdle.length ? item('Email apps quarantined or blocked by Exchange', 'warn', `Quarantined or blocked, but no sync attempt for over 30 days, so probably a phone no longer used: ${idleList}. If the person still uses it, allow it in Mobile device access or remove the partnership.${rulesNote}`, stuckFix)
      : item('Email apps quarantined or blocked by Exchange', devList.length ? 'ok' : 'none', devList.length ? `All ${count(devList.length, 'phone or tablet mail app')} ${devList.length === 1 ? 'is' : 'are'} allowed.` : 'No phone or tablet mail app has synced with this mailbox.', easFix));
  // Learn: in Exchange Online the result of a remote wipe is not always reported back, so a wipe that worked can still
  // read as pending. A wipe sent in the last 30 days is a lockout; an older one is something to check.
  const wipes = rows(statsRes).map(pendingWipe).filter(Boolean);
  const wipeName = w => w.DeviceFriendlyName || w.DeviceModel || w.DeviceId || 'A device';
  const freshWipe = w => Number.isFinite(time(w.sentAt)) && now - time(w.sentAt) < 30 * DAY;
  const liveWipes = wipes.filter(freshWipe), oldWipes = wipes.filter(w => !freshWipe(w));
  if (hasMailbox && !failed(statsRes)) phone.push(liveWipes.length
    ? item('Remote wipe sent to a phone', 'blocked', `${liveWipes.map(w => `${wipeName(w)}: ${w.wipeKind} sent ${utc(w.sentAt)}, not confirmed by the device yet`).join('; ')}. Mail on that device stops, and the device erases ${liveWipes.some(w => w.wipeKind === 'full wipe') ? 'itself (a full wipe) or ' : ''}the mail account when it next connects.${oldWipes.length ? ` Older: ${oldWipes.map(w => `${wipeName(w)} (${w.wipeKind}${w.sentAt ? ` ${day(w.sentAt)}` : ''})`).join(', ')}.` : ''}`, mobileFix)
    : oldWipes.length ? item('Remote wipe sent to a phone', 'warn', `${oldWipes.map(w => `${wipeName(w)}: ${w.wipeKind} ${w.sentAt ? `sent ${day(w.sentAt)}` : 'shown as pending'}`).join('; ')}. Exchange Online does not always learn that a wipe finished, so one that worked can still show as pending. If the person still uses this device for mail, the wipe did not reach it; check it under the mailbox's mobile devices.`, mobileFix)
      : item('Remote wipe sent to a phone', 'ok', 'No remote wipe is waiting on any of this person\'s phones or tablets.', mobileFix));
  // A pending wipe belongs to a device Get-MobileDevice lists, so with no devices there is nothing to miss.
  else if (hasMailbox && (failed(devs) || devList.length)) phone.push(unread('Remote wipe sent to a phone', statsRes, mobileFix));
  const abq = mine('abq');
  if (hasMailbox && failed(abq)) phone.push(unread('New phones and tablets', abq, easFix));
  else if (hasMailbox) {
    const level = str(rows(abq)[0]?.DefaultAccessLevel);
    const allowRules = rules.filter(r => /allow/i.test(str(r.AccessLevel)));
    const stopRules = rules.filter(r => /block|quarantine/i.test(str(r.AccessLevel)));
    // A failed rules read is never "no rules": a Block or Quarantine rule may match the person's next phone.
    const ruleText = rulesFailed ? ` Ex360 could not read the device access rules: ${why(rulesRes)}` : rules.length ? ` Device access rules: ${count(allowRules.length, 'Allow rule')}${stopRules.length ? `, ${stopRules.map(r => `${r.AccessLevel} ${r.Characteristic} "${r.QueryString}"`).join(', ')}` : ''}.` : ' There are no device access rules.';
    const rulesRefusal = rulesFailed && rulesRes && (rulesRes.authorized === false || rulesRes.licensed === false) ? rulesRes : null;
    if (/quarantine|block/i.test(level)) phone.push({ ...item('New phones and tablets', 'warn', `The organization's default access level is ${level}: every new phone mail app is ${/block/i.test(level) ? 'blocked' : 'quarantined until an admin allows it'}, unless a device access rule allows it.${ruleText}`, easFix), refusal: rulesRefusal });
    else if (rulesFailed) phone.push({ ...unread('New phones and tablets', rulesRes, easFix), detail: `The organization's default access level is ${level || 'Allow'}.${ruleText}` });
    else phone.push(item('New phones and tablets', stopRules.length ? 'warn' : 'ok', `The organization's default access level is ${level || 'Allow'}.${ruleText}`, easFix));
  }
  const mamFix = GUID.test(id) ? link('Open the user in Intune', `${INTUNE}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${id}`) : link('Open Intune', INTUNE);
  const regs = rows(data.apps);
  const flagged = regs.filter(r => arr(r.flaggedReasons).filter(f => lc(f) !== 'none').length);
  if (failed(data.apps)) phone.push(unread('Intune app protection (Outlook and other protected apps)', data.apps, mamFix));
  else phone.push(flagged.length
    ? item('Intune app protection (Outlook and other protected apps)', 'blocked', `Intune flagged ${flagged.map(r => `${appName(r)} on ${r.deviceName || 'a device'} (${arr(r.flaggedReasons).filter(f => lc(f) !== 'none').map(f => FLAG_WORDS[f] || f).join(', ')})`).join('; ')}. App protection can block access or wipe the app's work data.`, mamFix)
    : item('Intune app protection (Outlook and other protected apps)', regs.length ? 'ok' : 'none', regs.length ? `${count(regs.length, 'protected app registration')}, none flagged.` : 'No Intune app protection registrations for this person.', mamFix));
  const managed = rows(data.managed);
  const exAccess = managed.filter(d => /blocked|quarantined/i.test(str(d.exchangeAccessState)));
  if (exAccess.length) phone.push(item('Exchange access Intune reports for managed devices', 'blocked', exAccess.map(d => `${d.deviceName}: Exchange access ${d.exchangeAccessState}${d.exchangeAccessStateReason && d.exchangeAccessStateReason !== 'none' ? ` (${EXCHANGE_REASON[d.exchangeAccessStateReason] || d.exchangeAccessStateReason})` : ''}`).join('; ') + '.', link('Open Devices in Intune', `${INTUNE}/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/allDevices`)));

  // ---- Computer and devices
  const computer = [];
  const intuneFix = link('Open Devices in Intune', `${INTUNE}/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/allDevices`);
  if (failed(data.managed)) computer.push(unread('Intune: devices this person is primary user of', data.managed, intuneFix));
  else computer.push(intuneItem(managed, now, intuneFix));
  const entraDevices = dedupe([...rows(data.owned), ...rows(data.registered)], d => d.id);
  const entraFix = link('Open Devices in Entra', `${ENTRA}/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/Devices`);
  const ownedFail = failed(data.owned) ? data.owned : null, regFail = failed(data.registered) ? data.registered : null;
  if (ownedFail && regFail) computer.push(unread('Microsoft Entra devices this person owns or registered', data.owned, entraFix));
  else {
    const off = entraDevices.filter(d => d.accountEnabled === false);
    const recent = off.filter(d => !Number.isFinite(time(d.approximateLastSignInDateTime)) || now - time(d.approximateLastSignInDateTime) < 30 * DAY);
    const stale = off.filter(d => !recent.includes(d));
    // One of the two lists failed: what it would have shown is unknown, so only a disabled device found in the other
    // list is an answer; otherwise the check could not be read.
    const halfFail = ownedFail || regFail;
    const halfText = halfFail ? ` ${regFail ? 'Registered' : 'Owned'} devices could not be read: ${why(halfFail)}` : '';
    if (recent.length) computer.push({ ...item('Microsoft Entra devices this person owns or registered', 'blocked', `Disabled in Entra, so nobody can sign in to Microsoft 365 on ${recent.length === 1 ? 'it' : 'them'}: ${recent.map(d => `${d.displayName}${Number.isFinite(time(d.approximateLastSignInDateTime)) ? ` (last used ${day(d.approximateLastSignInDateTime)})` : ''}`).join(', ')}.${stale.length ? ` Also disabled but unused for over 30 days: ${stale.map(d => d.displayName).join(', ')}.` : ''}${halfText}`, entraFix), refusal: halfFail && halfFail.authorized === false ? halfFail : null });
    else if (halfFail) computer.push({ ...unread('Microsoft Entra devices this person owns or registered', halfFail, entraFix), detail: `${halfText.trim()}${entraDevices.length ? ` The other list has ${count(entraDevices.length, 'device')}${stale.length ? `; disabled but unused for over 30 days: ${stale.map(d => d.displayName).join(', ')}` : ', all enabled'}.` : ''}` });
    else computer.push(stale.length ? item('Microsoft Entra devices this person owns or registered', 'warn', `Disabled in Entra but not used for over 30 days, so probably retired (Entra's stale-device cleanup disables devices first): ${stale.map(d => `${d.displayName} (last used ${day(d.approximateLastSignInDateTime)})`).join(', ')}.`, entraFix)
      : item('Microsoft Entra devices this person owns or registered', entraDevices.length ? 'ok' : 'none', entraDevices.length ? `${count(entraDevices.length, 'device')}, all enabled.` : 'None.', entraFix));
  }
  const mineHunted = rows(data.devicesMine ?? data.devicesHunt).filter(d => data.devicesMine ? true : d.Mine === true || d.Mine === 'true');
  const isoFix = link('Open Device inventory in Defender', `${DEFENDER}/machines`);
  const huntRes = data.devicesMine ?? data.devicesHunt;
  if (failed(huntRes)) computer.push(unread('Defender for Endpoint: isolated or contained devices', huntRes, isoFix));
  else {
    const iso = mineHunted.filter(d => mitigated(d.MitigationStatus));
    computer.push(iso.length
      ? item('Defender for Endpoint: isolated or contained devices', 'blocked', `${iso.map(d => `${d.DeviceName}: ${mitigationOf(d.MitigationStatus)}`).join('; ')}. An isolated device reaches only Defender until an admin releases it (Device inventory > the device > Release from isolation, or the containment in Action center).`, isoFix)
      : item('Defender for Endpoint: isolated or contained devices', mineHunted.length ? 'ok' : 'none', mineHunted.length ? `${count(mineHunted.length, 'Defender device')} this person signed in to or owns; none isolated or contained.` : 'No Defender for Endpoint device recorded this person signing in, and none of their Entra or Intune devices is onboarded, in the last 30 days.', isoFix));
  }
  if (data.logonFailures !== undefined) {
    if (failed(data.logonFailures)) computer.push(unread('Windows sign-in failures on devices (7 days)', data.logonFailures, isoFix));
    else {
      const lf = rows(data.logonFailures);
      const total = lf.reduce((n, r) => n + Number(r.Failures || 0), 0);
      computer.push(lf.length
        ? item('Windows sign-in failures on devices (7 days)', 'warn', `${count(total, 'failed Windows sign-in')} on ${lf.map(r => `${r.DeviceName} (${r.Failures}, last ${utc(r.Last)}${arr(r.Reasons).filter(Boolean).length ? `: ${arr(r.Reasons).filter(Boolean).join(', ')}` : ''})`).join('; ')}. Repeated failures can lock the account (smart lockout in Entra, or the Active Directory lockout policy).`, isoFix)
        : item('Windows sign-in failures on devices (7 days)', 'ok', 'Defender recorded no failed Windows sign-in for this account in the last 7 days.', isoFix));
    }
  }

  if (data.directoryEvents !== undefined) {
    const adFix = link('Open the user in Defender (Identities)', `${DEFENDER}/identities`);
    const adCheck = 'On-premises Active Directory: locked out, disabled or password expired (7 days)';
    // Learn (IdentityDirectoryEvents): the table is filled by Defender for Identity; without it, queries on it fail.
    // That is no answer about Active Directory, so it is COULD NOT READ, never NOT USED.
    if (failed(data.directoryEvents)) computer.push(/Failed to resolve table/i.test(why(data.directoryEvents))
      ? { ...item(adCheck, 'unknown', 'Defender for Identity is not reporting Active Directory events in this tenant (the IdentityDirectoryEvents table is missing), so Ex360 cannot see Active Directory lockouts. Check the account in Active Directory Users and Computers.', adFix), refusal: { ...data.directoryEvents, licensed: false, label: 'Not licensed', message: 'Microsoft Defender for Identity is not deployed in this tenant, so advanced hunting has no Active Directory events (IdentityDirectoryEvents).' } }
      : unread(adCheck, data.directoryEvents, adFix));
    else {
      // Only the latest state counts: a lock or disable followed by an unlock or re-enable is fixed already.
      const ev = rows(data.directoryEvents).filter(e => !/Changed$/i.test(str(e.ActionType)) || adChangedTo(e) !== false);
      const unclear = ev.filter(e => /Changed$/i.test(str(e.ActionType)) && adChangedTo(e) === null);
      const words = e => `${e.ActionType}${/Changed$/i.test(str(e.ActionType)) && adChangedTo(e) === true ? (/disabled/i.test(e.ActionType) ? ' (last change: disabled)' : ' (last change: locked)') : ''} (${e.Events}, last ${utc(e.Last)})`;
      computer.push(ev.length
        ? item(adCheck, 'warn', `Defender for Identity saw ${ev.map(words).join('; ')}.${unclear.length ? ' It did not record which way the change went, so check the account.' : ''} A locked or disabled Active Directory account cannot sign in to domain-joined computers, and with pass-through or federated sign-in not to Microsoft 365 either. Unlock or enable it in Active Directory Users and Computers.`, adFix)
        : item(adCheck, 'ok', rows(data.directoryEvents).length ? 'Defender for Identity saw the account unlocked or enabled again after its last lock or disable in the last 7 days.' : 'Defender for Identity saw no Active Directory lockout, disable or password expiry for this account in the last 7 days.', adFix));
    }
  }

  const tagged = (areaId, list) => list.map(i => ({ ...i, ...checkCategory(areaId, i.check) }));
  const areas = [
    { id: 'account', title: 'Account (signing in anywhere)', items: tagged('account', account), tables: [] },
    { id: 'email', title: 'Email, Teams and files', items: tagged('email', email), tables: [] },
    { id: 'phone', title: 'Email on phones and tablets', items: tagged('phone', phone), tables: [] },
    { id: 'computer', title: 'Computers and other devices', items: tagged('computer', computer), tables: [] },
  ];
  const stopRows = [...signInRows(data.signIns, 'Interactive'), ...signInRows(data.backgroundSignIns, 'Background')];
  if (stopRows.length) areas[0].tables.push({ title: 'Sign-ins that were stopped or failed', headers: ['Date (UTC)', 'Application', 'Client app', 'Device', 'Error code', 'What it means', 'Failure reason', 'Conditional Access policies that failed', 'Still failing', 'Sign-in type'], rows: stopRows, links: stopRows.map(() => signInFix.url) });
  if (devList.length) areas[2].tables.push({ title: 'Phone and tablet mail apps', headers: ['Device', 'Device model', 'Device OS', 'App', 'Access state', 'Why', 'First sync'], rows: devList.map(d => [d.FriendlyName || d.DeviceId, d.DeviceModel, d.DeviceOS, d.ClientType, blockedIds.has(lc(d.DeviceId)) ? 'Blocked (mailbox list)' : governed(d) ? d.DeviceAccessState : `${d.DeviceAccessState} (Windows Mail: not governed by mobile device access)`, d.DeviceAccessStateReason, d.FirstSyncTime]), links: devList.map(() => easFix.url) });
  if (managed.length) areas[3].tables.push({ title: 'Intune devices', headers: ['Device name', 'Ownership', 'Compliance', 'OS', 'OS version', 'Last check-in', 'Device state', 'Device actions'], rows: managed.map(d => [d.deviceName, words(OWNER_WORDS, d.managedDeviceOwnerType), words(COMPLIANCE_WORDS, d.complianceState), d.operatingSystem, d.osVersion, d.lastSyncDateTime, words(STATE_WORDS, d.managementState), actionsText(d)]), links: managed.map(d => intuneDevice(d.id)) });
  if (mineHunted.length) areas[3].tables.push({ title: 'Defender for Endpoint devices', headers: ['Device name', 'OS', 'Isolation or containment', 'Onboarding', 'Sensor health', 'Last seen (UTC)'], rows: mineHunted.map(d => [d.DeviceName, d.OSPlatform, mitigationOf(d.MitigationStatus) || 'None', d.OnboardingStatus, d.SensorHealthState, d.Timestamp]), links: mineHunted.map(d => `${DEFENDER}/machines/${encodeURIComponent(d.DeviceId)}`) });
  if (entraDevices.length) areas[3].tables.push({ title: 'Microsoft Entra devices', headers: ['Name', 'Enabled', 'OS', 'Join type', 'Activity'], rows: entraDevices.map(d => [d.displayName, d.accountEnabled === false ? 'No' : 'Yes', d.operatingSystem, JOIN_WORDS[d.trustType] || d.trustType, d.approximateLastSignInDateTime]), links: entraDevices.map(entraDevice) });
  const lfRows = rows(data.logonFailures);
  if (lfRows.length) areas[3].tables.push({ title: 'Failed Windows sign-ins (7 days)', headers: ['Device name', 'Failures', 'Last (UTC)', 'Failure reasons', 'Logon types'], rows: lfRows.map(r => [r.DeviceName, r.Failures, r.Last, arr(r.Reasons).join(', '), arr(r.LogonTypes).join(', ')]), links: lfRows.map(r => `${DEFENDER}/machines/${encodeURIComponent(r.DeviceId)}`) });

  // ---- Things this admin may be responsible for: everyone else who is locked out.
  // Each list carries `truncated` when it was cut. A cut list never shows its "nobody" text: rows past the cut were
  // not read, so "none" would be a guess.
  const resp = [];
  const devicesOrg = data.devicesOrg ?? data.devicesHunt;
  if (!failed(devicesOrg)) {
    const raw = rows(devicesOrg);
    const capped = raw.length > 200 || Boolean(devicesOrg?.truncated);
    const others = raw.filter(d => mitigated(d.MitigationStatus) && !mineHunted.some(m => m.DeviceId === d.DeviceId));
    const shown = others.slice(0, 200);
    resp.push({ title: 'Devices isolated or contained by Defender', headers: ['Device name', 'Isolation or containment', 'Signed-in users', 'Relationship', 'Last seen (UTC)'], rows: shown.map(d => { const users = loggedOn(d.LoggedOnUsers); return [d.DeviceName, mitigationOf(d.MitigationStatus), users.map(u => (u.domain ? `${u.domain}\\${u.name}` : u.name)).join(', '), tag(users.some(u => ri.sids.has(lc(u.sid)))), d.Timestamp]; }), links: shown.map(d => `${DEFENDER}/machines/${encodeURIComponent(d.DeviceId)}`), empty: capped ? `None of the first ${raw.length} devices Defender returned is another device with isolation or containment in effect, and the list goes on. Open Device inventory for the full list.` : 'No other device is isolated or contained.', fix: isoFix, truncated: capped, note: capped && shown.length ? `Defender returned its first ${raw.length} devices; ${count(shown.length, 'is', 'are')} shown after leaving out this person's own devices and any with no mitigation in effect. The list goes on: open Device inventory for the full list.` : '' });
  } else resp.push({ title: 'Devices isolated or contained by Defender', failed: devicesOrg, fix: isoFix });
  const nonc = rows(data.orgNoncompliant).filter(d => !managed.some(m => m.id === d.id));
  if (!failed(data.orgNoncompliant)) {
    const capped = Boolean(data.orgNoncompliant?.truncated);
    resp.push({ title: 'Intune devices that are not compliant', headers: ['Device name', 'Primary user UPN', 'OS', 'Relationship', 'Last check-in'], rows: nonc.map(d => [d.deviceName, d.userPrincipalName, d.operatingSystem, tag(ri.ids.has(lc(d.userId))), d.lastSyncDateTime]), links: nonc.map(d => intuneDevice(d.id)), empty: capped ? `None of the first ${rows(data.orgNoncompliant).length} noncompliant devices Intune returned belongs to someone else, and the list goes on. Open Intune for the full list.` : 'No other Intune device is noncompliant.', fix: intuneFix, truncated: capped, note: capped && nonc.length ? `Only the first ${rows(data.orgNoncompliant).length} noncompliant devices were read. Open Intune for the full list.` : '' });
  } else resp.push({ title: 'Intune devices that are not compliant', failed: data.orgNoncompliant, fix: intuneFix });
  const orgDevs = org('orgDevices');
  if (!failed(orgDevs)) {
    // Exchange returns at most 201 rows (Get-MobileDevice -ResultSize 201). Windows Mail rows are left out afterwards,
    // because mobile device access does not govern Windows Mail.
    const raw = rows(orgDevs);
    const capped = raw.length > 200;
    const list = raw.filter(governed).filter(d => !devList.some(s => s.DeviceId === d.DeviceId));
    const shown = list.slice(0, 200);
    resp.push({ title: 'Phone mail apps quarantined or blocked by Exchange', headers: ['User', 'Device', 'App', 'Access state', 'Why', 'Relationship', 'First sync'], rows: shown.map(d => { const name = str(d.UserDisplayName).split('/').pop(); return [name, d.FriendlyName || d.DeviceModel, d.ClientType, d.DeviceAccessState, d.DeviceAccessStateReason, reportsFailed ? 'Not read' : ri.names.get(lc(name)) === 1 ? `${tag(true)} (matched by display name)` : '', d.FirstSyncTime]; }), links: shown.map(() => easFix.url), empty: capped ? `None of the first ${raw.length} partnerships Exchange returned is another person's phone mail app (the rest were Windows Mail or this person's own), and the list goes on. Open Mobile device access for the full list.` : 'No other phone mail app is quarantined or blocked.', fix: easFix, truncated: capped, note: capped && shown.length ? `Exchange returned its first ${raw.length} quarantined or blocked partnerships; ${count(shown.length, 'is', 'are')} shown after leaving out Windows Mail (not governed by mobile device access) and this person's own phones. The list goes on: open Mobile device access for the full list.` : '' });
  } else resp.push({ title: 'Phone mail apps quarantined or blocked by Exchange', failed: orgDevs, fix: easFix });
  const orgRes = org('orgRestricted');
  if (!failed(orgRes)) {
    // Exchange returns at most 201 rows, so more than 200 means the list goes on.
    const raw = rows(orgRes);
    const capped = raw.length > 200;
    const list = raw.filter(r => !keys.addresses.has(lc(r.SenderAddress))).slice(0, 200);
    resp.push({ title: 'People restricted from sending email', headers: ['Sender', 'Reason', 'Relationship', 'Since (UTC)'], rows: list.map(r => [r.SenderAddress, r.Reason, tag(ri.addresses.has(lc(r.SenderAddress))), r.CreatedDatetime]), links: list.map(() => restrictedFix.url), empty: 'Nobody else is restricted from sending.', fix: restrictedFix, truncated: capped, note: capped ? 'More than 200: the first 200 are shown. Open Restricted entities for the full list.' : '' });
  }
  else resp.push({ title: 'People restricted from sending email', failed: orgRes, fix: restrictedFix });
  const risky = rows(data.orgRisky).filter(r => lc(r.id) !== lc(id));
  if (!failed(data.orgRisky)) {
    const capped = Boolean(data.orgRisky?.truncated);
    resp.push({ title: 'Users at risk in Identity Protection', headers: ['User', 'Risk level', 'Risk state', 'Relationship', 'Risk last updated'], rows: risky.map(r => [r.userPrincipalName || r.userDisplayName, r.riskLevel, r.riskState, tag(ri.ids.has(lc(r.id))), r.riskLastUpdatedDateTime]), links: risky.map(r => (GUID.test(str(r.id)) ? `${ENTRA}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${r.id}` : riskFix.url)), empty: 'No other user is at risk.', fix: riskFix, truncated: capped, note: capped ? `Only the first ${rows(data.orgRisky).length} users at risk were read. Open Risky users for the full list.` : '' });
  } else resp.push({ title: 'Users at risk in Identity Protection', failed: data.orgRisky, fix: riskFix });
  if (data.orgSignInBlocks !== undefined) {
    if (!failed(data.orgSignInBlocks)) {
      const groups = new Map();
      for (const s of rows(data.orgSignInBlocks)) {
        if (lc(s.userId) === lc(id)) continue;
        const k = lc(s.userId || s.userPrincipalName);
        const g = groups.get(k) || { s, n: 0 };
        g.n += 1;
        if ((time(s.createdDateTime) || 0) > (time(g.s.createdDateTime) || 0)) g.s = s;
        groups.set(k, g);
      }
      const list = [...groups.values()].sort((a, b) => (time(b.s.createdDateTime) || 0) - (time(a.s.createdDateTime) || 0));
      const capped = Boolean(data.orgSignInBlocks?.truncated);
      resp.push({ title: 'People whose sign-ins were stopped in the last 24 hours', headers: ['User', 'Latest error', 'What it means', 'Application', 'Stopped sign-ins', 'Relationship', 'Latest (UTC)'], rows: list.map(({ s, n }) => [s.userPrincipalName || s.userDisplayName, Number(s.status?.errorCode || 0), signInOutcome(s).text || '', s.appDisplayName, n, tag(ri.ids.has(lc(s.userId))), s.createdDateTime]), links: list.map(({ s }) => (GUID.test(str(s.userId)) ? `${ENTRA}/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/${s.userId}` : signInFix.url)), empty: capped ? 'The newest stopped sign-ins Ex360 read were all this person\'s, and the list goes on. Open Sign-in logs for the full list.' : 'No other sign-in was stopped for a lockout, a disabled account, an expired password or Conditional Access in the last 24 hours.', fix: signInFix, truncated: capped, note: capped ? 'Only the newest stopped sign-ins were read. Open Sign-in logs for the full list.' : 'A later sign-in may have worked; open the person to check.' });
    } else resp.push({ title: 'People whose sign-ins were stopped in the last 24 hours', failed: data.orgSignInBlocks, fix: signInFix });
  }
  if (!failed(data.containedHunt)) {
    // The hunt asks for 201 rows, newest first, so more than 200 means the list goes on.
    const capped = contained.length > 200 || Boolean(data.containedHunt?.truncated);
    const contOthers = contained.filter(c => !isMe(c)).slice(0, 200);
    resp.push({ title: 'Accounts contained by automatic attack disruption (30 days)', headers: ['Account', 'Action', 'Events', 'Devices that blocked it', 'Relationship', 'Last (UTC)'], rows: contOthers.map(c => [`${c.SourceUserDomainName ? `${c.SourceUserDomainName}\\` : ''}${c.SourceUserName}`, c.ActionType, c.Events, arr(c.Devices).join(', '), tag(c.SourceUserSid ? ri.sids.has(lc(c.SourceUserSid)) : false), c.Last]), links: contOthers.map(() => containFix.url), empty: 'No other account was contained.', fix: containFix, truncated: capped, note: capped ? 'More than 200: the newest 200 are shown. Open Action center > History in Defender for the full list.' : '' });
  } else resp.push({ title: 'Accounts contained by automatic attack disruption (30 days)', failed: data.containedHunt, fix: containFix });

  const all = areas.flatMap(a => a.items);
  return {
    areas,
    responsible: { tables: resp, count: resp.reduce((n, t) => n + (t.rows?.length || 0), 0), lists: resp.filter(t => t.rows?.length).length, reports: reports.length, reportsFailed, failedTables: resp.filter(t => t.failed).length, truncated: resp.some(t => t.truncated) },
    summary: { blocked: all.filter(i => i.status === 'blocked').length, warn: all.filter(i => i.status === 'warn').length, unknown: all.filter(i => i.status === 'unknown').length, total: all.length },
    kind: { type: rtype, signsIn, mailbox: hasMailbox },
  };
}

// Headline for the summary pane. Every pane starts folded, so this line is all that shows: it must never say
// "nothing" when checks could not be read.
export function lockoutHeadline(summary = {}) {
  if (summary.blocked) return `Blocked in ${count(summary.blocked, 'place')}`;
  if (summary.unknown) return `No block found, but ${count(summary.unknown, 'check')} could not be read`;
  if (summary.warn) return `Nothing is blocking this person; ${count(summary.warn, 'thing')} to check`;
  return 'Nothing is blocking this person';
}
// It counts rows, not people: one person can be in several lists (a device, a phone, a sign-in), and the lists name
// people in different ways (SIDs, addresses, display names), so a count of people would be a guess.
export function responsibleHeadline(responsible = {}) {
  const n = responsible.count || 0;
  const base = n
    ? `Other people's lockouts: ${n}${responsible.truncated ? '+' : ''} ${n === 1 && !responsible.truncated ? 'item' : 'items'} in ${count(responsible.lists || 1, 'list')}`
    : `Other people's lockouts: none found${responsible.truncated ? ' in the rows Ex360 read' : ''}`;
  return responsible.failedTables ? `${base} (${count(responsible.failedTables, 'list')} could not be read)` : base;
}

// ---------- Check helpers

// Get-CASMailbox switches that turn one mail app off for this mailbox. OWAEnabled False also turns off the new Outlook
// for Windows; a blank OneWinNativeOutlookEnabled means on.
const CAS_APPS = [
  ['OWAEnabled', 'Outlook on the web and the new Outlook for Windows'], ['MAPIEnabled', 'classic Outlook for Windows (MAPI)'], ['OneWinNativeOutlookEnabled', 'the new Outlook for Windows'],
  ['MacOutlookEnabled', 'Outlook for Mac'], ['ActiveSyncEnabled', 'Exchange ActiveSync (phone mail apps)'], ['OutlookMobileEnabled', 'Outlook for iOS and Android'],
];
// Windows Mail (DeviceType UniversalOutlook) can show Blocked in Get-MobileDevice and still sync: mobile device access
// does not govern it (Learn), so it is never counted as quarantined or blocked.
const governed = d => !/^UniversalOutlook$/i.test(str(d?.DeviceType));
// Exchange Web Services (Learn: Deprecation of EWS in Exchange Online; Prepare for EWS retirement). The organization's
// EwsEnabled overrides the mailbox's. On 1 October 2026 Microsoft set a blank EwsEnabled to False for organizations
// that had not turned EWS on, and True now lets only the apps on the allowed app ID list (EwsAllowedAppIDs) call EWS.
// EWS stops for every organization on 1 April 2027. EwsApplicationAccessPolicy with EwsAllowList or EwsBlockList
// filters by user agent and also applies to REST, which Outlook for iOS and Android uses.
const EWS_END = Date.UTC(2027, 3, 1);
const EWS_APPS = 'Apps that still use EWS cannot reach this mailbox: Apple Mail and older Outlook for Mac with an Exchange account, older Outlook builds (free/busy, Out of Office and add-ins) and third-party apps. Outlook on the web, the new Outlook and Outlook mobile do not use EWS.';
function ewsItem(c, casFail, orgCfg, orgFail, ctx, fix) {
  const check = 'Exchange Web Services (EWS)';
  if (casFail) return unread(check, casFail, fix);
  if (ctx.now >= EWS_END) return item(check, 'warn', `Microsoft turned EWS off for every organization on 1 April 2027. ${EWS_APPS}`, fix);
  if (orgFail) return unread(check, orgFail, fix);
  if (!orgCfg) return item(check, 'unknown', 'Ex360 could not read the organization\'s EWS setting, which overrides this mailbox.', fix);
  if (no(orgCfg.EwsEnabled)) return item(check, 'warn', `EWS is off for the whole organization (EwsEnabled is False), which overrides this mailbox. Since 1 October 2026 that is Microsoft's setting for any organization that did not turn EWS on. ${EWS_APPS}`, fix);
  if (no(c.EwsEnabled)) return item(check, 'warn', `EWS is off for this mailbox (Get-CASMailbox EwsEnabled is False). ${EWS_APPS}`, fix);
  const policy = str(orgCfg.EwsApplicationAccessPolicy || c.EwsApplicationAccessPolicy);
  const allow = [...arr(orgCfg.EwsAllowList), ...arr(c.EwsAllowList)].map(str).filter(Boolean);
  const block = [...arr(orgCfg.EwsBlockList), ...arr(c.EwsBlockList)].map(str).filter(Boolean);
  if (/EnforceAllowList/i.test(policy)) {
    const listed = prefix => allow.some(a => a === '*' || lc(a).startsWith(prefix));
    const list = allow.length ? allow.join(', ') : 'the list is empty';
    if (ctx.outlookMobile && !(listed('outlook-ios') && listed('outlook-android'))) return item(check, 'blocked', `Only apps on the organization's EWS allow list can connect (${list}), and the list has no entry for Outlook for iOS and Android (Outlook-iOS/* and Outlook-Android/*). The list also applies to REST, so the Outlook mobile app this person uses is blocked.`, fix);
    return item(check, 'warn', `Only apps on the EWS allow list can connect (${list}). Any other app that uses EWS or REST is blocked.`, fix);
  }
  if (/EnforceBlockList/i.test(policy) && block.length) return item(check, 'warn', `Apps on the EWS block list cannot connect: ${block.join(', ')}. The list also applies to REST.`, fix);
  const ids = arr(orgCfg.EwsAllowedAppIDs).map(str).filter(Boolean);
  // Learn (Prepare for EWS retirement): with EwsEnabled True, starting October 2026 only applications on the allowed
  // App IDs list can call EWS. An empty list, or one Ex360 could not read, is therefore no "EWS is on".
  const idsRead = orgCfg.EwsAllowedAppIDsRead !== false;
  if (yes(orgCfg.EwsEnabled) && !ids.length) return item(check, 'warn', `EWS is on for this organization (EwsEnabled is True), and since October 2026 only apps on its allowed app ID list can use it. ${idsRead ? 'The list is empty' : 'Ex360 could not read the list (Get-OrganizationConfig -RetrieveEwsOperationAccessPolicy did not answer)'}, so apps that still use EWS (Apple Mail and older Outlook for Mac with an Exchange account, older Outlook builds for free/busy and add-ins, third-party apps) may already be blocked. Outlook on the web, the new Outlook and Outlook mobile do not use EWS.`, fix);
  if (yes(orgCfg.EwsEnabled)) return item(check, 'ok', `EWS is on for this organization, for the ${count(ids.length, 'app')} on its allowed app ID list; other apps are blocked. Microsoft turns EWS off for every organization on 1 April 2027, so apps that still use it need replacing.`, fix);
  return item(check, 'ok', 'The organization\'s EWS setting is blank, which Exchange treats as on. Microsoft is changing blank to False in the phased shutdown that began in October 2026, and EWS stops for every organization on 1 April 2027.', fix);
}
// Get-CASMailbox switches, plus the new Outlook for Windows setting of the mailbox's OWA mailbox policy. Learn (Enable
// or disable user access to Outlook for Windows): OneWinNativeOutlookEnabled is on both; blank means on, False on the
// policy turns the new Outlook off for every mailbox that uses the policy.
function casAppsItem(c, policyRes, fix) {
  const check = 'Email apps allowed on the mailbox';
  const off = CAS_APPS.filter(([k]) => no(c[k])).map(([, n]) => n);
  const policy = policyRes && !failed(policyRes) ? rows(policyRes)[0] || null : null;
  const ownBlank = c.OneWinNativeOutlookEnabled == null || c.OneWinNativeOutlookEnabled === '';
  const owaOff = no(c.OWAEnabled);
  const notes = [];
  if (policy && no(policy.OneWinNativeOutlookEnabled) && !owaOff) {
    if (ownBlank) off.push(`the new Outlook for Windows (OWA mailbox policy ${policy.Name || 'for this mailbox'})`);
    else if (yes(c.OneWinNativeOutlookEnabled)) notes.push(`The mailbox allows the new Outlook for Windows, but its OWA mailbox policy${policy.Name ? ` ${policy.Name}` : ''} turns it off; Microsoft does not document which wins, so check that it opens.`);
  }
  // Unread policy: no answer unless the mailbox itself turns the new Outlook off (then it is off either way).
  const unreadPolicy = policyRes && failed(policyRes) && !no(c.OneWinNativeOutlookEnabled) && !owaOff;
  if (off.length) return item(check, 'blocked', `Turned off for this mailbox: ${off.join(', ')}.${notes.length ? ` ${notes.join(' ')}` : ''}`, fix);
  if (unreadPolicy) return { ...item(check, 'unknown', `Every app is allowed on the mailbox itself, but Ex360 could not read its OWA mailbox policy, which may turn off the new Outlook for Windows: ${why(policyRes)}`, fix), refusal: policyRes.authorized === false ? policyRes : null };
  const listed = CAS_APPS.filter(([k]) => k in c).map(([, n]) => n);
  if (notes.length) return item(check, 'warn', `${listed.join(', ')} ${listed.length === 1 ? 'is' : 'are'} allowed. ${notes.join(' ')}`, fix);
  return item(check, 'ok', `${listed.join(', ') || 'Outlook on the web, Outlook desktop, ActiveSync, Outlook mobile'} ${listed.length === 1 ? 'is' : 'are'} allowed.`, fix);
}
// A blank mailbox SmtpClientAuthenticationDisabled means the organization setting (Get-TransportConfig) decides; when
// that read failed, SMTP AUTH has no answer and the check says so.
function olderAppsItem(c, transportRes, fix) {
  const check = 'Older mail apps, printers and scanners (POP, IMAP, SMTP AUTH)';
  const own = !(c.SmtpClientAuthenticationDisabled == null || c.SmtpClientAuthenticationDisabled === '');
  const pop = `POP ${no(c.PopEnabled) ? 'off' : 'on'}`, imap = `IMAP ${no(c.ImapEnabled) ? 'off' : 'on'}`;
  if (!own && failed(transportRes)) return { ...item(check, 'unknown', `${pop}, ${imap}. SMTP AUTH follows the organization setting, which Ex360 could not read: ${why(transportRes)}`, fix), refusal: transportRes && transportRes.authorized === false ? transportRes : null };
  const transport = rows(transportRes)[0] || null;
  const smtpOff = own ? yes(c.SmtpClientAuthenticationDisabled) : transport ? yes(transport.SmtpClientAuthenticationDisabled) : null;
  const parts = [pop, imap, `SMTP AUTH ${smtpOff == null ? 'unknown' : smtpOff ? 'off' : 'on'}${own ? '' : ' (organization setting)'}`];
  return item(check, 'ok', `${parts.join(', ')}. Outlook does not use these; a scanner, printer or older mail app that does cannot connect while its protocol is off.${smtpOff === false ? ' Security defaults, or an authentication policy that blocks Basic authentication for SMTP, can still stop SMTP AUTH.' : ''}`, fix);
}
function quotaItems(q, fix) {
  const out = [];
  const used = sizeBytes(q.TotalItemSize), send = sizeBytes(q.ProhibitSendQuota), all = sizeBytes(q.ProhibitSendReceiveQuota);
  out.push(used >= all ? item('Mailbox full', 'blocked', `${q.TotalItemSize} used of ${q.ProhibitSendReceiveQuota}: the mailbox can neither send nor receive.`, fix)
    : used >= send ? item('Mailbox full', 'blocked', `${q.TotalItemSize} used, over the ${q.ProhibitSendQuota} send limit: the mailbox can receive but not send.`, fix)
      : used >= send * 0.9 ? item('Mailbox full', 'warn', `${q.TotalItemSize} used, close to the ${q.ProhibitSendQuota} send limit.`, fix)
        : item('Mailbox full', 'ok', Number.isFinite(used) ? `${q.TotalItemSize} used of ${q.ProhibitSendQuota || 'the limit'}.` : 'Size not reported.', fix));
  const del = sizeBytes(q.TotalDeletedItemSize), delQuota = sizeBytes(q.RecoverableItemsQuota);
  if (Number.isFinite(del) && Number.isFinite(delQuota)) out.push(del >= delQuota
    ? item('Recoverable Items full', 'blocked', `${q.TotalDeletedItemSize} of ${q.RecoverableItemsQuota}: the person cannot delete or empty items, and Outlook says the message store has reached its maximum size.`, fix)
    : del >= delQuota * 0.9 ? item('Recoverable Items full', 'warn', `${q.TotalDeletedItemSize} of ${q.RecoverableItemsQuota}: close to the limit, after which deleting stops working.`, fix)
      : item('Recoverable Items full', 'ok', `${q.TotalDeletedItemSize} of ${q.RecoverableItemsQuota}.`, fix));
  if (yes(q.HasArchive) || /^active$/i.test(str(q.ArchiveStatus))) {
    const arc = sizeBytes(q.ArchiveSize), arcQuota = sizeBytes(q.ArchiveQuota);
    const auto = yes(q.AutoExpandingArchiveEnabled);
    if (Number.isFinite(arc) && Number.isFinite(arcQuota)) out.push(arc >= arcQuota && !auto
      ? item('Archive mailbox full', 'blocked', `${q.ArchiveSize} of ${q.ArchiveQuota}, and auto-expanding archiving is off: nothing more moves to the archive, so the main mailbox fills up.`, fix)
      : arc >= arcQuota * 0.9 && !auto ? item('Archive mailbox full', 'warn', `${q.ArchiveSize} of ${q.ArchiveQuota}, and auto-expanding archiving is off.`, fix)
        : item('Archive mailbox full', 'ok', `${q.ArchiveSize} of ${q.ArchiveQuota}${auto ? ' (auto-expanding archiving is on)' : ''}.`, fix));
  }
  return out;
}
function failedMailItem(res, keys) {
  const fix = link('Open Message trace', '#mb-messages');
  if (failed(res)) return unread('Mail this person sent that failed (2 days)', res, fix);
  const list = rows(res);
  return list.length
    ? item('Mail this person sent that failed (2 days)', 'warn', `${count(list.length, 'message')} failed, latest to ${list[0].RecipientAddress || 'a recipient'} on ${utc(list[0].Received)} ("${str(list[0].Subject).slice(0, 80)}"). Message trace shows why each one failed.`, fix)
    : item('Mail this person sent that failed (2 days)', 'ok', 'No message this person sent in the last 2 days failed.', fix);
}
// Get-MobileDeviceStatistics: a wipe was requested or sent and the device has not acknowledged it yet.
// Returns { ...row, wipeKind, sentAt } or null.
export function pendingWipe(s = {}) {
  const pairs = [['DeviceWipeSentTime', 'DeviceWipeRequestTime', 'DeviceWipeAckTime', 'full wipe'], ['AccountOnlyDeviceWipeSentTime', 'AccountOnlyDeviceWipeRequestTime', 'AccountOnlyDeviceWipeAckTime', 'account-only wipe']];
  for (const [sent, req, ack, kind] of pairs) {
    const at = Number.isFinite(time(s[sent])) ? time(s[sent]) : time(s[req]);
    if (Number.isFinite(at) && !(time(s[ack]) >= at)) return { ...s, wipeKind: kind, sentAt: s[sent] || s[req] };
  }
  if (/wipepending/i.test(str(s.Status))) return { ...s, wipeKind: /accountonly/i.test(str(s.Status)) ? 'account-only wipe' : 'full wipe', sentAt: '' };
  return null;
}
// Exchange ActiveSync device access rules match a device exactly on one characteristic.
function ruleMatches(rule, d = {}) {
  const v = lc(rule.QueryString);
  const field = { DeviceType: d.DeviceType, DeviceModel: d.DeviceModel, DeviceOS: d.DeviceOS, UserAgent: d.DeviceUserAgent }[str(rule.Characteristic)];
  return Boolean(v) && lc(field) === v;
}
function passwordItem(user, extra, data, now, fix, isGuest = false) {
  const check = 'Password expiry';
  // Learn (Entra password policies, Guest users): the guest's home organization manages its password expiry; the
  // tenant that invited the guest does not.
  if (isGuest) return item(check, 'none', 'A guest signs in with its home organization (or a Microsoft account), which decides when its password expires; this organization\'s password policy does not apply.', fix);
  if (failed(data.userExtra)) return unread(check, data.userExtra, fix);
  // Graph returns passwordProfile only to some callers; missing means unknown, never "not required".
  const force = data.passwordProfile && !failed(data.passwordProfile) ? data.passwordProfile.value?.passwordProfile?.forceChangePasswordNextSignIn === true : false;
  if (force) return item(check, 'warn', 'An admin set a new password and the person must change it at the next sign-in. Until they sign in once and change it, apps that sign in on their own, such as phone mail, keep asking for the password.', fix);
  if (user.onPremisesSyncEnabled) return item(check, 'ok', 'The password comes from on-premises Active Directory, so Active Directory decides when it expires. Sign-in error 50144 means it expired there.', fix);
  if (/DisablePasswordExpiration/i.test(str(extra.passwordPolicies))) return item(check, 'ok', 'Set never to expire for this user.', fix);
  // No domain answer (the read failed, or Ex360 could not tell which domain the account is in) means unknown.
  const dom = data.domain && !failed(data.domain) ? data.domain.value || null : null;
  if (!dom) return item(check, 'unknown', data.domain && failed(data.domain) ? why(data.domain) : 'Ex360 could not read which domain\'s password policy applies to this account.', fix);
  const raw = dom.passwordValidityPeriodInDays;
  const days = Number(raw);
  const changed = time(extra.lastPasswordChangeDateTime);
  // 2147483647 means never expire. The Microsoft 365 admin center accepts 14 to 730 days.
  if (raw != null && raw !== '' && Number.isFinite(days) && days > 730) return item(check, 'ok', `Passwords in ${dom.id || 'this domain'} never expire.`, fix);
  if (raw == null || raw === '' || !Number.isFinite(days) || days <= 0) {
    // Learn: Graph treats an unset value as 90 days, and the Entra FAQ says tenants created from about spring 2021
    // default to never expire instead. Ex360 cannot tell which, so a password near or past 90 days is a CHECK.
    const at90 = changed + 90 * DAY;
    const where = 'Settings > Org settings > Security & privacy > Password expiration policy in the Microsoft 365 admin center shows which applies.';
    if (Number.isFinite(changed) && at90 - now < 14 * DAY) return item(check, 'warn', `${dom.id || 'The domain'} has no password expiry set. Microsoft Graph treats that as 90 days (tenants created before about 2021; newer tenants default to never expire). Under 90 days the password ${at90 <= now ? 'expired' : 'expires'} on ${day(at90)} (last changed ${day(changed)}). ${where}`, fix);
    return item(check, 'ok', `${dom.id || 'The domain'} has no password expiry set. Microsoft documents 90 days for that case on older tenants and never expire for tenants created since 2021${Number.isFinite(changed) ? `; even under 90 days this password lasts until ${day(at90)}` : ''}. ${where}`, fix);
  }
  if (!Number.isFinite(changed)) return item(check, 'ok', `Passwords expire after ${days} days; the last change date is not recorded.`, fix);
  const expires = changed + days * DAY;
  if (expires <= now) return item(check, 'warn', `The password expired on ${day(expires)} (${days}-day policy, last changed ${day(changed)}). Apps already signed in keep working, but the next sign-in with the password asks for a new one, and a phone mail app stops once it has to sign in again.`, fix);
  if (expires - now < 14 * DAY) return item(check, 'warn', `The password expires on ${day(expires)}, in ${Math.ceil((expires - now) / DAY)} days.`, fix);
  return item(check, 'ok', `The password expires on ${day(expires)} (${days}-day policy).`, fix);
}
// Service plans that give a user an Exchange Online mailbox (Plan 1, Plan 2, Kiosk, Essentials, and their government
// versions). Exchange Foundation, archiving and Defender add-ons also list "exchange" but give no mailbox.
const MAILBOX_PLAN = /^EXCHANGE_[SLB]_(STANDARD|ENTERPRISE|DESKLESS|ESSENTIALS)/i;
const PROVISIONING = { Disabled: 'turned off for this user', PendingInput: 'waiting for a usage location', PendingActivation: 'being turned on', PendingProvisioning: 'being set up', Error: 'failed' };
// typeKnown false: Exchange did not say what the recipient is, so it may be a shared, room or equipment mailbox,
// which needs no licence.
function licenceItem(extra, data, fix, typeKnown = true) {
  const check = 'Exchange Online licence';
  if (failed(data.licenses)) return unread(check, data.licenses, fix);
  const skus = rows(data.skus);
  const sku = id => skus.find(k => lc(k.skuId) === lc(id));
  const errors = arr(extra.licenseAssignmentStates).filter(st => lc(st.state) === 'error');
  const errText = errors.length ? ` Licence assignment errors: ${errors.map(e => `${sku(e.skuId)?.skuPartNumber || e.skuId} (${LICENCE_ERRORS[e.error] || e.error}${e.assignedByGroup ? ', assigned by a group' : ''})`).join('; ')}.` : '';
  const plans = rows(data.licenses).flatMap(l => arr(l.servicePlans).filter(pl => MAILBOX_PLAN.test(str(pl.servicePlanName))).map(pl => ({ ...pl, skuId: l.skuId, sku: l.skuPartNumber })));
  const on = plans.filter(pl => lc(pl.provisioningStatus) === 'success');
  if (!plans.length) return typeKnown
    ? item(check, 'blocked', `No licence with an Exchange Online mailbox is assigned. A user mailbox without one cannot be used, and Exchange Online removes it 30 days after the licence is removed.${errText}`, fix)
    : item(check, 'warn', `No licence with an Exchange Online mailbox is assigned. A person's mailbox needs one; a shared, room or equipment mailbox does not. Ex360 could not read the recipient type from Exchange Online to tell which.${errText}`, fix);
  if (!on.length) {
    const pending = plans.filter(pl => /^pending(activation|provisioning)$/i.test(str(pl.provisioningStatus)));
    const words = plans.map(pl => `${pl.servicePlanName} in ${pl.sku} is ${PROVISIONING[pl.provisioningStatus] || pl.provisioningStatus}`).join('; ');
    return item(check, pending.length === plans.length ? 'warn' : 'blocked', `${words}. Until one is on, this person cannot use the mailbox.${errText}`, fix);
  }
  // Whether the subscription behind the plan is still active comes from subscribedSkus; without it, no answer.
  if (failed(data.skus)) return { ...item(check, 'unknown', `A mailbox licence is on (${on.map(pl => `${pl.servicePlanName} (${pl.sku})`).join(', ')}), but Ex360 could not read whether its subscription is still active: ${why(data.skus)}${errText}`, fix), refusal: data.skus && (data.skus.authorized === false || data.skus.licensed === false) ? data.skus : null };
  // A subscription past its grace period is Suspended (users lose access, admins keep the data), then LockedOut, then Deleted.
  const states = [...new Set(on.map(pl => pl.skuId))].map(sku).filter(Boolean);
  const live = states.filter(k => /^(enabled|warning)$/i.test(str(k.capabilityStatus)));
  if (states.length && !live.length) return item(check, 'blocked', `The subscription behind ${states.map(k => `${k.skuPartNumber} (${k.capabilityStatus})`).join(', ')} is no longer active, so its apps stop working until it is renewed or reactivated.${errText}`, fix);
  const grace = live.filter(k => /^warning$/i.test(str(k.capabilityStatus)));
  if (grace.length && grace.length === live.length) return item(check, 'warn', `The subscription behind ${grace.map(k => k.skuPartNumber).join(', ')} has expired and is in its grace period. Access continues until the grace period ends; renew it in Billing > Your products.${errText}`, fix);
  return item(check, errors.length ? 'warn' : 'ok', `On: ${on.map(pl => `${pl.servicePlanName} (${pl.sku})`).join(', ')}.${errText}`, fix);
}
const LICENCE_ERRORS = { CountViolation: 'no licences left to assign', MutuallyExclusiveViolation: 'conflicts with another licence the user has', DependencyViolation: 'needs another licence first', ProhibitedInUsageLocationViolation: 'not available in the user\'s usage location', UniquenessViolation: 'a unique property conflicts', Others: 'other error' };
function healthItem(res) {
  const check = 'Microsoft service incidents that look like a lockout';
  const fix = link('Open Service health in the Microsoft 365 admin center', `${M365}/#/servicehealth`);
  if (failed(res)) return unread(check, res, fix);
  const open = rows(res).filter(i => !i.isResolved && /exchange|entra|azure active directory|identity|intune|microsoft 365 suite/i.test(str(i.service)));
  const incidents = open.filter(i => lc(i.classification) === 'incident');
  return incidents.length
    ? item(check, 'warn', `Microsoft has ${count(incidents.length, 'open incident')} on services sign-in and mail depend on: ${incidents.slice(0, 4).map(i => `${i.service}: ${i.title} (${i.id})`).join('; ')}. If what the person sees matches, it is Microsoft's, not theirs.`, fix)
    : item(check, 'ok', open.length ? `No open incident; ${count(open.length, 'advisory', 'advisories')} on Exchange Online, Microsoft Entra or Intune.` : 'No open incident or advisory on Exchange Online, Microsoft Entra or Intune.', fix);
}
const EXCHANGE_REASON = { exchangeGlobalRule: 'the organization default', exchangeIndividualRule: 'a rule for this user', exchangeDeviceRule: 'a device access rule', exchangeUpgrade: 'an Exchange upgrade', exchangeMailboxPolicy: 'the mobile device mailbox policy', other: 'other', compliant: 'compliant', notCompliant: 'not compliant', notEnrolled: 'not enrolled', unknownLocation: 'unknown location', mfaRequired: 'MFA required', azureADBlockDueToAccessPolicy: 'blocked by a Microsoft Entra access policy', compromisedPassword: 'compromised password', deviceNotKnownWithManagedApp: 'device not known with a managed app' };
const ACTIVE_ACTION = /^(pending|active)$/i;
// Learn does not list the actionName values Intune writes, so names are matched by the words in them, without case.
// Wipe, retire, delete and Fresh Start remove company data or the whole device. A remote lock or passcode reset makes
// the person unlock the device again. Disable lost mode, bypass activation lock and recover passcode help them.
const HELPS = /^(disable|bypass|recover|cancel)/i;
const actionKind = name => {
  const n = str(name);
  if (!n || HELPS.test(n)) return '';
  if (/wipe|retire|^delete$|deletedevice|deleteuser|cleanwindows|freshstart|autopilotreset/i.test(n)) return 'remove';
  if (/remotelock|^lock$|resetpasscode|lostmode|logoutsharedapple/i.test(n)) return 'lock';
  return '';
};
// The words Intune > Devices > All devices shows: Ownership, Compliance, and Device state (a Columns picker column,
// Graph managementState).
const COMPLIANCE_WORDS = { compliant: 'Compliant', noncompliant: 'Not compliant', ingraceperiod: 'In grace period', unknown: 'Not evaluated', error: 'Error', conflict: 'Conflict', configmanager: 'See ConfigMgr' };
const OWNER_WORDS = { company: 'Corporate', personal: 'Personal', unknown: 'Unknown' };
const STATE_WORDS = { managed: 'Managed', retirepending: 'Retire pending', retirefailed: 'Retire failed', wipepending: 'Wipe pending', wipefailed: 'Wipe failed', unhealthy: 'Unhealthy', deletepending: 'Delete pending', retireissued: 'Retire issued', wipeissued: 'Wipe issued', wipecanceled: 'Wipe canceled', retirecanceled: 'Retire canceled', discovered: 'Discovered' };
const words = (map, v) => map[lc(v)] || str(v);
// managedAppRegistration.flaggedReasons (Intune app protection).
export const FLAG_WORDS = { rootedDevice: 'running on a rooted or jailbroken device', androidBootloaderUnlocked: 'running on an Android device with an unlocked bootloader', androidFactoryRomModified: 'running on an Android device with a modified factory ROM' };
function actionsText(d) {
  return arr(d.deviceActionResults).filter(a => /pending|active|failed/i.test(str(a.actionState))).map(a => `${a.actionName} ${a.actionState} since ${day(a.startDateTime)}`).join('; ');
}
function intuneItem(managed, now, fix) {
  const check = 'Intune: devices this person is primary user of';
  if (!managed.length) return item(check, 'none', 'No Intune-managed devices list this person as primary user.', fix);
  const blocked = [], warn = [];
  for (const d of managed) {
    const cs = lc(d.complianceState), ms = lc(d.managementState);
    const actions = arr(d.deviceActionResults).filter(a => actionKind(a.actionName));
    const live = actions.filter(a => ACTIVE_ACTION.test(str(a.actionState)));
    const bad = actions.filter(a => /^failed$/i.test(str(a.actionState)));
    const seen = Number.isFinite(time(d.lastSyncDateTime)) ? ` (last check-in ${day(d.lastSyncDateTime)})` : '';
    if (cs === 'noncompliant') blocked.push(`${d.deviceName}: not compliant, so Conditional Access that requires a compliant device blocks Microsoft 365 on it${yes(d.jailBroken) ? ' (Intune reports it jailbroken or rooted)' : ''}${/high|compromised|medium/i.test(str(d.partnerReportedThreatState)) ? ` (Defender or another threat partner reports ${d.partnerReportedThreatState})` : ''}`);
    else if (cs === 'ingraceperiod') warn.push(`${d.deviceName}: in the compliance grace period${Number.isFinite(time(d.complianceGracePeriodExpirationDateTime)) ? ` until ${utc(d.complianceGracePeriodExpirationDateTime)}` : ''}; then it is noncompliant and Conditional Access that requires a compliant device blocks it`);
    else if (cs === 'unknown') warn.push(`${d.deviceName}: compliance not evaluated yet (usual right after enrollment). Until Intune evaluates it, Conditional Access that requires a compliant device can block it`);
    else if (cs === 'error') warn.push(`${d.deviceName}: a compliance setting reports an error. The device keeps its previous compliance state for up to seven days; if the error is still there, it becomes not compliant (or enters the grace period) and Conditional Access that requires a compliant device blocks it`);
    else if (cs === 'conflict') warn.push(`${d.deviceName}: compliance policies conflict, so Intune cannot mark it compliant until the conflict is resolved`);
    if (/^(retirepending|wipepending|deletepending|retireissued|wipeissued)$/.test(ms)) blocked.push(`${d.deviceName}: ${words(STATE_WORDS, d.managementState)}, so company data${/wipe/.test(ms) ? ' and everything else on the device' : ''} is removed when it next checks in${seen}`);
    else if (/^(retirefailed|wipefailed|unhealthy)$/.test(ms)) warn.push(`${d.deviceName}: device state ${words(STATE_WORDS, d.managementState)}`);
    else if (ms === 'discovered') warn.push(`${d.deviceName}: discovered but not fully enrolled, so Intune cannot mark it compliant yet`);
    for (const a of live) (actionKind(a.actionName) === 'remove' ? blocked : warn).push(`${d.deviceName}: ${a.actionName} ${a.actionState} since ${utc(a.startDateTime)}${actionKind(a.actionName) === 'lock' ? ', so the person must unlock the device again' : ''}`);
    for (const a of bad) warn.push(`${d.deviceName}: ${a.actionName} failed on ${utc(a.lastUpdatedDateTime || a.startDateTime)}`);
  }
  if (blocked.length) return item(check, 'blocked', `${blocked.join('; ')}.${warn.length ? ` Also: ${warn.join('; ')}.` : ''}`, fix);
  if (warn.length) return item(check, 'warn', `${warn.join('; ')}.`, fix);
  const states = [...new Set(managed.map(d => d.complianceState).filter(Boolean).map(v => words(COMPLIANCE_WORDS, v)))];
  return item(check, 'ok', `${count(managed.length, 'device')}: ${states.join(', ') || 'compliance not reported'}.`, fix);
}
const intuneDevice = id => `${INTUNE}/#view/Microsoft_Intune_Devices/DeviceSettingsMenuBlade/~/overview/mdmDeviceId/${encodeURIComponent(id)}`;
const entraDevice = d => (GUID.test(str(d.id)) && GUID.test(str(d.deviceId)) ? `${ENTRA}/#view/Microsoft_AAD_Devices/DeviceDetailsMenuBlade/~/Properties/objectId/${d.id}/deviceId/${d.deviceId}` : `${ENTRA}/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/Devices`);
// Graph trustType in the words the Entra devices list uses.
const JOIN_WORDS = { AzureAd: 'Microsoft Entra joined', ServerAd: 'Microsoft Entra hybrid joined', Workplace: 'Microsoft Entra registered' };

function dedupe(list, key) { const seen = new Set(); return list.filter(x => { const k = key(x); if (seen.has(k)) return false; seen.add(k); return true; }); }
export function appName(reg = {}) {
  const idf = reg.appIdentifier || {};
  const raw = str(idf.bundleId || idf.packageId || idf.windowsAppId || reg.displayName);
  if (/outlook/i.test(raw)) return 'Outlook';
  if (/teams/i.test(raw)) return 'Teams';
  if (/edge|emmx/i.test(raw)) return 'Edge';
  return raw || 'an app';
}

// ---------- Mail clients and devices
const EXO_CLIENTS = /^(Exchange ActiveSync|IMAP4?|POP3?|Authenticated SMTP|Exchange Web Services|MAPI Over HTTP|Offline Address Book|Outlook Anywhere|Exchange Online PowerShell|Other clients)/i;
// Mail apps Intune can discover, by whole app name. Add-ins and plug-ins ("for Outlook", "Outlook add-in") are not mail
// apps. Microsoft 365 Apps and Office suites install classic Outlook, so they count, marked as such.
const MAIL_APP_NAMES = [
  /^microsoft outlook$/i, /^outlook$/i, /^outlook \(new\)$/i, /^microsoft\.outlookforwindows$/i, /^com\.microsoft\.office\.outlook$/i, /^outlook for (ios|android|mac)$/i,
  /^mail$/i, /^apple mail$/i, /^com\.apple\.mobilemail$/i, /^mozilla thunderbird/i, /^thunderbird/i, /^spark( mail)?/i, /^bluemail/i, /^gmail$/i, /^com\.google\.android\.gm$/i,
  /^edison mail/i, /^airmail/i, /^spike/i, /^em client/i, /^mailbird/i, /^postbox/i, /^evolution$/i, /^geary$/i, /^samsung email$/i, /^com\.samsung\.android\.email/i, /^nine/i,
];
const SUITE = /^(microsoft 365 apps|microsoft office (professional|standard|home)|office 16 click-to-run|microsoft office 365)/i;
const NOT_MAIL = /add-?in|plug-?in|for outlook|outlook (add|plug)|connector|canary|beta channel/i;
export function mailAppKind(name) {
  const n = str(name).trim();
  if (!n || NOT_MAIL.test(n)) return '';
  if (MAIL_APP_NAMES.some(r => r.test(n))) return 'mail app';
  if (SUITE.test(n)) return 'includes classic Outlook';
  return '';
}
// Old name kept for callers: true for any mail app.
export const MAIL_APP = { test: name => Boolean(mailAppKind(name)) };
export const USAGE_COLUMNS = [
  ['Mail For Mac', 'Mail for Mac'], ['Outlook For Mac', 'Outlook for Mac'], ['Outlook For Windows', 'Outlook for Windows'], ['Outlook For Mobile', 'Outlook for mobile'],
  ['Other For Mobile', 'Other for mobile'], ['Outlook For Web', 'Outlook on the web'], ['POP3 App', 'POP3 app'], ['IMAP4 App', 'IMAP4 app'], ['SMTP App', 'SMTP app'],
];
// A report cell names the app versions seen (for example "Outlook 2016" or "Undetermined"); empty means not used.
export const usageCell = v => { const s = str(v).trim(); return s && !/^(no|false)$/i.test(s) ? s : ''; };
// Reports hide names while Microsoft 365 admin center > Settings > Org settings > Services > Reports > "Conceal user,
// group, and site names in all reports" is ticked (the default). Graph reportSettings.displayConcealedNames is true
// while names are hidden. Returns true, false, or null when the setting could not be read.
export function namesConcealed(res) {
  if (failed(res) || !res.value || typeof res.value.displayConcealedNames !== 'boolean') return null;
  return res.value.displayConcealedNames;
}
// When the setting cannot be read, the report itself says: concealed rows carry a code, never an address with @.
export function looksConcealed(list) {
  const upns = arr(list).map(r => str(r['User Principal Name'])).filter(Boolean);
  return upns.length > 0 && upns.every(u => !u.includes('@'));
}
// true (hidden), false (shown) or null (the setting could not be read and the report has no rows to tell by).
export function concealedState(setting, list) {
  if (setting !== null) return setting;
  return arr(list).some(r => str(r['User Principal Name'])) ? looksConcealed(list) : null;
}

export function buildMailClients(data = {}, who = {}) {
  const keys = [who.upn, who.primary].map(lc).filter(Boolean);
  const signIns = rows(data.signIns).filter(s => /exchange|outlook/i.test(`${s.appDisplayName || ''} ${s.resourceDisplayName || ''}`) || EXO_CLIENTS.test(str(s.clientAppUsed)));
  const groups = new Map();
  for (const s of signIns) {
    const d = s.deviceDetail || {};
    const device = d.displayName || (d.deviceId ? `Device ${String(d.deviceId).slice(0, 8)}` : `${d.operatingSystem || 'Unknown OS'}${d.browser ? `, ${d.browser}` : ''}`);
    const k = [device, s.appDisplayName, s.clientAppUsed].join('|');
    const g = groups.get(k) || { device, os: d.operatingSystem || '', browser: d.browser || '', app: s.appDisplayName || '', client: s.clientAppUsed || '', count: 0, last: '', lastStatus: '', managed: d.isManaged ? 'Yes' : 'No', compliant: d.isCompliant ? 'Yes' : 'No', trust: d.trustType || '' };
    g.count += 1;
    if (!g.last || str(s.createdDateTime) > g.last) { g.last = str(s.createdDateTime); g.lastStatus = Number(s.status?.errorCode || 0) === 0 ? 'Success' : `Failed: ${s.status?.failureReason || s.status?.errorCode}`; }
    groups.set(k, g);
  }
  const usageRows = rows(data.usage);
  const mine = usageRows.find(r => keys.includes(lc(r['User Principal Name'])));
  const setting = namesConcealed(data.concealed);
  const concealed = concealedState(setting, usageRows);
  const usage = failed(data.usage) ? { failed: notRead(data.usage) } : mine
    ? { row: mine, apps: USAGE_COLUMNS.filter(([k]) => usageCell(mine[k])).map(([, label]) => label), versions: Object.fromEntries(USAGE_COLUMNS.map(([k, label]) => [label, usageCell(mine[k])])), last: mine['Last Activity Date'] || '' }
    : { missing: true, concealed, settingUnknown: setting === null, settingFailed: failed(data.concealed) ? data.concealed : null };
  const exo = data.devices && !failed(data.devices) ? rows(data.devices) : [];
  const detected = rows(data.detected).map(d => ({ ...d, url: GUID.test(str(d.id)) ? intuneDevice(d.id) : '', mailApps: arr(d.apps).map(a => ({ ...a, kind: mailAppKind(a.displayName) })).filter(a => a.kind) }));
  const mam = rows(data.apps).filter(r => /outlook|mail/i.test(appName(r)) || /outlook/i.test(JSON.stringify(r.appIdentifier || {})));
  return { signIns: [...groups.values()].sort((a, b) => (a.last < b.last ? 1 : -1)), usage, exo, exoFailed: data.devices && failed(data.devices) ? data.devices : null, managed: rows(data.managed), managedFailed: notRead(data.managed), detected, detectedFailed: notRead(data.detected), detectedPartial: Boolean(data.detected?.partial), detectedTruncated: Boolean(data.detected?.truncated), mam, mamFailed: notRead(data.apps), signInsFailed: notRead(data.signIns) };
}

// ---------- Messaging apps (organization)
const META = new Set(['Report Refresh Date', 'Report Period', 'Report Date']);
export function buildEmailApps(data = {}) {
  const counts = rows(data.apps)[0] || null;
  const apps = counts ? USAGE_COLUMNS.map(([k, label]) => ({ app: label, users: Number(counts[k] || 0) })) : [];
  const ver = rows(data.versions)[0] || null;
  const versions = ver ? Object.keys(ver).filter(k => !META.has(k)).map(k => ({ version: k, users: Number(ver[k] || 0) })) : [];
  const users = rows(data.users).map(r => ({ upn: r['User Principal Name'] || '', name: r['Display Name'] || '', last: r['Last Activity Date'] || '', deleted: /true/i.test(str(r['Is Deleted'])), apps: Object.fromEntries(USAGE_COLUMNS.map(([k, label]) => [label, usageCell(r[k])])) }));
  const setting = namesConcealed(data.concealed);
  return {
    period: data.period || 'D30',
    refreshed: (counts || rows(data.users)[0] || {})['Report Refresh Date'] || '',
    apps, versions, users,
    concealed: concealedState(setting, rows(data.users)),
    settingUnknown: setting === null,
    settingFailed: failed(data.concealed) ? data.concealed : null,
    failed: { apps: notRead(data.apps), versions: notRead(data.versions), users: notRead(data.users) },
    portal: `${M365}/#/reportsUsage/EmailAppsUsage`,
    concealSetting: `${M365}/#/Settings/Services/:/Settings/L1/Reports`,
  };
}

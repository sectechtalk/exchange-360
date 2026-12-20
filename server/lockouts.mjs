// Lockouts and quarantine, Mail clients and devices, Messaging apps: the live reads. Every Graph call is a GET, except
// advanced hunting, which POSTs a read-only KQL query (POST /security/runHuntingQuery). Shaping lives in
// lib/lockouts.js so the tests and the demo share it.
import { graphGet, graphList, graphHunt, graphCsv } from './graph.mjs';
import { signInsPath } from './live.mjs';
import { huntMineQuery, huntIsolatedQuery, huntContainedQuery, huntContainedMineQuery, huntLogonFailuresQuery, huntDirectoryQuery, accountKeys, EMAIL_APP_PERIODS, ORG_BLOCK_CODES } from '../lib/lockouts.js';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BETA = 'https://graph.microsoft.com/beta';
const DAY = 24 * 3600 * 1000;
const settle = p => p.catch(error => ({ ok: false, authorized: true, label: 'Could not read', message: String(error?.message || error) }));
const iso = ms => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const one = r => (r.ok ? { ok: true, value: r.json } : r);
const empty = { ok: true, value: [] };

// One Exchange Online read, in the shape the page uses. A cmdlet the signed-in admin's Exchange roles do not include
// is never loaded into their session, so PowerShell answers "is not recognized": that is a permission answer.
export function exoPart(c) {
  if (c?.ok) return { ok: true, value: c.value || [] };
  const text = String(c?.error || 'The read failed.');
  const missing = text.match(/The term '([^']+)' is not recognized as (?:a|the) name of a cmdlet/i);
  if (missing) {
    return { ok: false, authorized: false, label: 'Not authorized', cmdlet: missing[1], message: `Not authorized. Your Exchange Online roles do not include ${missing[1]}, so Exchange did not load it into your session. View-Only Organization Management (included with Global Reader) includes most Get- cmdlets; Get-ManagementRole -Cmdlet ${missing[1]} lists every role that includes it.` };
  }
  if (/not authorized|access denied|insufficient (access|permission)|isn't allowed|is not allowed|unauthorized/i.test(text)) return { ok: false, authorized: false, label: 'Not authorized', message: `Not authorized. ${text}` };
  return { ok: false, authorized: true, label: 'Could not read', message: text };
}

// What Exchange said, by command name ({ recipient, restricted, cas, quota, ... }), or { error } when the run failed.
export function exoParts(raw) {
  if (!raw) return null;
  if (raw.ok === false && !raw.commands) return { error: { ...raw, label: raw.label || (raw.authorized === false ? 'Not authorized' : 'Could not read'), authorized: raw.authorized !== false } };
  const out = {};
  for (const c of raw.commands || []) out[c.name] = exoPart(c);
  return out;
}

// Interactive sign-ins are on v1.0. Background (non-interactive) sign-ins, such as a phone mail app renewing its token,
// are only on beta, filtered by signInEventTypes. Failures are read on their own as well, so a busy phone's thousands
// of successful renewals cannot push them out of the page Ex360 reads.
export function backgroundSignInsPaths({ id = '', upn = '' } = {}, now = Date.now()) {
  const who = GUID.test(String(id)) ? `userId eq '${String(id).toLowerCase()}'` : `userPrincipalName eq '${String(upn).toLowerCase().replace(/'/g, "''")}'`;
  const base = `signInEventTypes/any(t: t eq 'nonInteractiveUser') and ${who} and createdDateTime ge ${iso(now - 7 * DAY)}`;
  return {
    recent: `${BETA}/auditLogs/signIns?$filter=${encodeURIComponent(base)}&$top=200`,
    failed: `${BETA}/auditLogs/signIns?$filter=${encodeURIComponent(`${base} and status/errorCode ne 0`)}&$top=100`,
  };
}
// Merge the two background reads. A failure older than the newest-200 window cannot be checked against a later
// success, so it is marked and never counted as "still failing".
export function mergeBackground(recent, failedOnly) {
  // Without the newest-200 read there is nothing to check a failure against: Could not read, never a guess.
  if (!recent.ok) return recent;
  const seen = new Set();
  const list = [];
  const r = recent.ok ? recent.value : [];
  const windowStart = recent.ok && (recent.truncated || r.length >= 200) ? Math.min(...r.map(s => Date.parse(s.createdDateTime)).filter(Number.isFinite)) : -Infinity;
  for (const s of [...r, ...(failedOnly.ok ? failedOnly.value : [])]) {
    if (seen.has(s.id)) continue;
    seen.add(s.id);
    list.push(Date.parse(s.createdDateTime) < windowStart ? { ...s, beyondWindow: true } : s);
  }
  return { ok: true, value: list, partial: !recent.ok || !failedOnly.ok };
}

// Everyone else whose sign-ins were stopped for a lockout, a disabled account, an expired password or Conditional
// Access in the last 24 hours.
export function orgSignInBlocksPath(now = Date.now()) {
  const codes = ORG_BLOCK_CODES.map(c => `status/errorCode eq ${c}`).join(' or ');
  return `/auditLogs/signIns?$filter=${encodeURIComponent(`createdDateTime ge ${iso(now - DAY)} and (${codes})`)}&$top=200`;
}

const USER_SELECT = 'id,displayName,userPrincipalName,mail,proxyAddresses,accountEnabled,userType,createdDateTime,securityIdentifier,onPremisesSyncEnabled,onPremisesSamAccountName,onPremisesDomainName,onPremisesSecurityIdentifier';
const USER_EXTRA = 'id,signInSessionsValidFromDateTime,lastPasswordChangeDateTime,passwordPolicies,assignedLicenses,licenseAssignmentStates,usageLocation';
const ENTRA_DEVICE = 'id,deviceId,displayName,operatingSystem,accountEnabled,trustType,approximateLastSignInDateTime';
const riskPath = oid => `/identityProtection/riskyUsers/${encodeURIComponent(oid)}`;
const registrationPath = oid => `/reports/authenticationMethods/userRegistrationDetails/${encodeURIComponent(oid)}`;
const NO_OBJECT_ID = { ok: false, authorized: true, label: 'Could not read', message: "Ex360 could not find this person's Microsoft Entra object ID, so it could not read this. Open the person in Microsoft Entra to check." };
const MANAGED = 'id,deviceName,operatingSystem,osVersion,complianceState,managementState,lastSyncDateTime,azureADDeviceId,userPrincipalName,userId,managedDeviceOwnerType,isEncrypted,jailBroken,partnerReportedThreatState,complianceGracePeriodExpirationDateTime,exchangeAccessState,exchangeAccessStateReason,deviceActionResults';

export async function loadLockouts({ token, id, upn, address, exo, exoOrg }) {
  const uid = GUID.test(id) ? id : '';
  const who = encodeURIComponent(uid || upn || address);
  const now = Date.now();
  const bg = backgroundSignInsPaths({ id: uid, upn: upn || address }, now);
  const [user, userExtra, passwordProfile, licenses, skus, riskFirst, registrationFirst, signIns, bgRecent, bgFailed, owned, registered, managed, apps, reports, orgNoncompliant, orgRisky, health, orgSignInBlocks, exoRaw, exoOrgRaw] = await Promise.all([
    settle(graphGet(token, `/users/${who}?$select=${USER_SELECT}`, 'users')),
    settle(graphGet(token, `/users/${who}?$select=${USER_EXTRA}`, 'users')),
    settle(graphGet(token, `/users/${who}?$select=id,passwordProfile`, 'users')),
    // The service plans in each licence, with whether each is on for this user (provisioningStatus).
    settle(graphList(token, `/users/${who}/licenseDetails`, 'users', 1)),
    settle(graphList(token, '/subscribedSkus?$select=skuId,skuPartNumber,capabilityStatus,appliesTo', 'skus', 1)),
    uid ? settle(graphGet(token, riskPath(uid), 'risk')) : Promise.resolve(null),
    uid ? settle(graphGet(token, registrationPath(uid), 'registration')) : Promise.resolve(null),
    settle(graphList(token, signInsPath({ id: uid, upn: upn || address, top: 100 }), 'signins', 1)),
    settle(graphList(token, bg.recent, 'signins', 1)),
    settle(graphList(token, bg.failed, 'signins', 1)),
    settle(graphList(token, `/users/${who}/ownedDevices?$select=${ENTRA_DEVICE}`, 'directory', 2)),
    settle(graphList(token, `/users/${who}/registeredDevices?$select=${ENTRA_DEVICE}`, 'directory', 2)),
    settle(graphList(token, `/users/${who}/managedDevices?$select=${MANAGED}`, 'intune', 2)),
    settle(graphList(token, `/users/${who}/managedAppRegistrations`, 'intuneApps', 2)),
    settle(graphList(token, `/users/${who}/directReports?$select=id,displayName,userPrincipalName,mail,proxyAddresses,securityIdentifier,onPremisesSecurityIdentifier`, 'directory', 2)),
    settle(graphList(token, `/deviceManagement/managedDevices?$filter=${encodeURIComponent("complianceState eq 'noncompliant'")}&$select=id,deviceName,operatingSystem,complianceState,managementState,lastSyncDateTime,userPrincipalName,userId,azureADDeviceId&$top=100`, 'intune', 2)),
    settle(graphList(token, `/identityProtection/riskyUsers?$filter=${encodeURIComponent("riskState eq 'atRisk' or riskState eq 'confirmedCompromised'")}&$top=100`, 'risk', 2)),
    settle(graphList(token, `/admin/serviceAnnouncement/issues?$filter=${encodeURIComponent('isResolved eq false')}&$select=id,title,service,feature,classification,status,isResolved,startDateTime,lastModifiedDateTime,impactDescription`, 'health', 2)),
    settle(graphList(token, orgSignInBlocksPath(now), 'signins', 1)),
    exo ? settle(exo()) : Promise.resolve(null),
    exoOrg ? settle(exoOrg()) : Promise.resolve(null),
  ]);
  const userJson = user.ok ? user.json : {};
  // The UPN's domain says how long passwords last (passwordValidityPeriodInDays).
  const domainName = String(userJson.userPrincipalName || upn || '').split('@')[1] || '';
  // Risk and MFA registration are read by object ID only. When the page sent none, use the one the user read returned;
  // with no ID at all the answer is "could not read", never "nothing recorded".
  const oid = uid || (GUID.test(String(userJson.id || '')) ? String(userJson.id) : '');
  const byId = (first, path, scope) => first || (oid ? settle(graphGet(token, path(oid), scope)) : Promise.resolve(NO_OBJECT_ID));
  const [domain, risk, registration] = await Promise.all([
    domainName ? settle(graphGet(token, `/domains/${encodeURIComponent(domainName)}?$select=id,passwordValidityPeriodInDays,passwordNotificationWindowInDays`, 'domains')) : Promise.resolve({ ok: true, json: null }),
    byId(riskFirst, riskPath, 'risk'),
    byId(registrationFirst, registrationPath, 'registration'),
  ]);
  const keys = accountKeys(userJson, { id: uid, upn, primary: address });
  const aadIds = [...(owned.ok ? owned.value : []), ...(registered.ok ? registered.value : [])].map(d => d.deviceId)
    .concat(managed.ok ? managed.value.map(d => d.azureADDeviceId) : []).filter(v => GUID.test(String(v || '')));
  const mineQuery = huntMineQuery({ sids: keys.sids, sam: keys.sam, aadIds });
  const failuresQuery = huntLogonFailuresQuery({ sids: keys.sids, sam: keys.sam });
  // The person's own containment rows, read on their own so a long organization list can never hide them.
  const containedMineQuery = huntContainedMineQuery({ sids: keys.sids, sam: keys.sam });
  // Active Directory lockouts matter only for accounts synced from on-premises Active Directory.
  const directoryQuery = userJson.onPremisesSyncEnabled ? huntDirectoryQuery({ upn: userJson.userPrincipalName || upn, sids: [userJson.onPremisesSecurityIdentifier].filter(Boolean) }) : '';
  const [devicesMine, devicesOrg, containedHunt, containedMine, logonFailures, directoryEvents] = await Promise.all([
    mineQuery ? settle(graphHunt(token, mineQuery)) : Promise.resolve(empty),
    settle(graphHunt(token, huntIsolatedQuery())),
    settle(graphHunt(token, huntContainedQuery())),
    containedMineQuery ? settle(graphHunt(token, containedMineQuery)) : Promise.resolve(undefined),
    failuresQuery ? settle(graphHunt(token, failuresQuery)) : Promise.resolve(empty),
    directoryQuery ? settle(graphHunt(token, directoryQuery)) : Promise.resolve(undefined),
  ]);
  return {
    ok: true,
    source: 'live',
    readAt: new Date(now).toISOString(),
    user: one(user),
    userExtra: one(userExtra),
    passwordProfile: one(passwordProfile),
    licenses,
    domain: one(domain),
    skus,
    // riskyUsers/{id} and userRegistrationDetails/{id} answer 404 for someone with no record: that is an answer.
    risk: risk.ok ? { ok: true, value: risk.json } : risk.status === 404 ? { ok: true, value: null } : risk,
    registration: registration.ok ? { ok: true, value: registration.json } : registration.status === 404 ? { ok: true, value: null } : registration,
    signIns,
    backgroundSignIns: mergeBackground(bgRecent, bgFailed),
    owned, registered, managed, apps, reports, orgNoncompliant, orgRisky, health, orgSignInBlocks,
    devicesMine, devicesOrg, containedHunt, containedMine, logonFailures, directoryEvents,
    exchange: exoParts(exoRaw),
    exchangeOrg: exoParts(exoOrgRaw),
  };
}

// Mail clients and devices for one person: sign-ins to Exchange, the Email apps usage row, Exchange mobile devices,
// and Intune devices with the mail apps Intune found on them.
export async function loadMailClients({ token, id, upn, address, exoDevices, period = 'D30' }) {
  const uid = GUID.test(id) ? id : '';
  const who = encodeURIComponent(uid || upn || address);
  const p = EMAIL_APP_PERIODS.includes(period) ? period : 'D30';
  const [signIns, usage, concealed, managed, apps, devices] = await Promise.all([
    settle(graphList(token, signInsPath({ id: uid, upn: upn || address, top: 200 }), 'signins', 2)),
    settle(graphCsv(token, `/reports/getEmailAppUsageUserDetail(period='${p}')`)),
    settle(graphGet(token, '/admin/reportSettings', 'reportSettings')),
    settle(graphList(token, `/users/${who}/managedDevices?$select=id,deviceName,operatingSystem,osVersion,complianceState,lastSyncDateTime,azureADDeviceId,managedDeviceOwnerType`, 'intune', 1)),
    settle(graphList(token, `/users/${who}/managedAppRegistrations`, 'intuneApps', 2)),
    exoDevices ? settle(exoDevices()) : Promise.resolve(null),
  ]);
  return { ok: true, source: 'live', period: p, signIns, usage, concealed: one(concealed), managed, detected: managed.ok ? await detectedApps(token, managed.value) : empty, apps, devices };
}

// Discovered apps per Intune device. v1.0 managedDevice has no detectedApps; the beta relationship is what the
// Intune admin center's Discovered apps page reads. First 15 devices.
export function detectedAppsPath(deviceId) {
  return `${BETA}/deviceManagement/managedDevices/${encodeURIComponent(deviceId)}?$select=id,deviceName&$expand=detectedApps`;
}
async function detectedApps(token, devices) {
  const found = await Promise.all(devices.slice(0, 15).map(d => settle(graphGet(token, detectedAppsPath(d.id), 'intune'))));
  if (found.length && found.every(r => !r.ok)) return found[0];
  return { ok: true, value: found.filter(r => r.ok).map(r => ({ id: r.json.id, deviceName: r.json.deviceName, apps: r.json.detectedApps || [] })), partial: found.some(r => !r.ok), truncated: devices.length > 15 };
}

// Messaging apps (organization): the three Email apps usage reports for one period, and the name-concealment setting.
export async function loadEmailApps({ token, period = 'D30' }) {
  const p = EMAIL_APP_PERIODS.includes(period) ? period : 'D30';
  const [apps, versions, users, concealed] = await Promise.all([
    settle(graphCsv(token, `/reports/getEmailAppUsageAppsUserCounts(period='${p}')`)),
    settle(graphCsv(token, `/reports/getEmailAppUsageVersionsUserCounts(period='${p}')`)),
    settle(graphCsv(token, `/reports/getEmailAppUsageUserDetail(period='${p}')`)),
    settle(graphGet(token, '/admin/reportSettings', 'reportSettings')),
  ]);
  return { ok: true, source: 'live', period: p, apps, versions, users, concealed: one(concealed) };
}

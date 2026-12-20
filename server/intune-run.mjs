// Troubleshoot > Outlook on this PC > Run it remotely (Intune). Exchange 360's one device action: it asks Intune to run
// the read-only "ex360-outlook" remediation (public/intune/ex360-outlook/detect.ps1) on one device now, then reads the
// detection output back. Owner asked for it on 2026-11-29 ("I want this implemented for ex360").
//
// Graph (beta; these endpoints are not in v1.0), delegated, with the signed-in person's Intune role:
//   GET  /deviceManagement/deviceHealthScripts                                   DeviceManagementConfiguration.Read.All
//   GET  /deviceManagement/managedDevices?$filter=...                            DeviceManagementManagedDevices.Read.All
//   POST /deviceManagement/managedDevices/{id}/initiateOnDemandProactiveRemediation  DeviceManagementManagedDevices.PrivilegedOperations.All
//   GET  /deviceManagement/deviceHealthScripts/{id}/deviceRunStates              DeviceManagementConfiguration.Read.All
// The POST runs only a package whose name starts with "ex360-outlook", only for a device id Intune returned, and
// only with the page's confirmation. Nothing else in the tenant is changed.
import { graphGet, graphList } from './graph.mjs';
import { classifyStatus } from '../lib/permissions.js';

const BETA = 'https://graph.microsoft.com/beta';
export const PACKAGE_PREFIX = 'ex360-outlook';
export const RUN_CONFIRM = 'run-ex360-outlook-check';
export const REMOTE_RUN_SCOPES = ['DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.PrivilegedOperations.All'];

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const odataText = v => String(v).replace(/'/g, "''");

export function isOurPackage(script) {
  return String(script?.displayName || '').toLowerCase().startsWith(PACKAGE_PREFIX);
}

// The script package(s) named ex360-outlook*, newest first.
export async function findPackage(token, list = graphList) {
  const r = await list(token, `${BETA}/deviceManagement/deviceHealthScripts?$select=id,displayName,description,runAsAccount,lastModifiedDateTime,publisher`, 'intuneScripts', 3);
  if (!r.ok) return r;
  const ours = r.value.filter(isOurPackage).sort((a, b) => String(b.lastModifiedDateTime).localeCompare(String(a.lastModifiedDateTime)));
  return { ok: true, value: ours };
}

export function deviceSearchPath(q) {
  const name = String(q || '').trim().slice(0, 63);
  const filter = name ? `operatingSystem eq 'Windows' and startswith(deviceName,'${odataText(name)}')` : "operatingSystem eq 'Windows'";
  return `${BETA}/deviceManagement/managedDevices?$filter=${encodeURIComponent(filter)}&$select=id,deviceName,userPrincipalName,userDisplayName,lastSyncDateTime,osVersion,complianceState,managementAgent&$top=50`;
}
export async function searchDevices(token, q, list = graphList) {
  const r = await list(token, deviceSearchPath(q), 'intuneDevices', 1);
  if (!r.ok) return r;
  return { ok: true, value: r.value.map(d => ({ id: d.id, name: d.deviceName, user: d.userPrincipalName || d.userDisplayName || '', lastSync: d.lastSyncDateTime, os: d.osVersion, compliance: d.complianceState })) };
}

export function validRun(body) {
  if (!body || body.confirm !== RUN_CONFIRM) return 'Tick the confirmation first.';
  if (!GUID.test(String(body.deviceId || ''))) return 'Pick a device from the list first.';
  if (!GUID.test(String(body.scriptId || ''))) return 'The ex360-outlook package was not found in Intune.';
  return '';
}

// Sends the on-demand run. The package id must be one findPackage returned (named ex360-outlook*).
export async function runOnDevice(token, { deviceId, scriptId }, { list = graphList, fetcher = fetch } = {}) {
  const pkg = await findPackage(token, list);
  if (!pkg.ok) return pkg;
  if (!pkg.value.some(p => p.id === scriptId)) return { ok: false, authorized: true, label: 'Not the Exchange 360 package', message: `Exchange 360 only runs a remediation named ${PACKAGE_PREFIX}.` };
  const res = await fetcher(`${BETA}/deviceManagement/managedDevices/${encodeURIComponent(deviceId)}/initiateOnDemandProactiveRemediation`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ scriptPolicyId: scriptId }),
  });
  if (res.ok) return { ok: true, sentAt: new Date().toISOString() };
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { ok: false, status: res.status, ...classifyStatus(res.status, json || text, 'intuneRun'), body: json };
}

// The latest run of the package on that device: detection output and when Intune last heard back.
export async function readResult(token, { deviceId, scriptId }, get = graphGet) {
  const path = `${BETA}/deviceManagement/deviceHealthScripts/${encodeURIComponent(scriptId)}/deviceRunStates?$filter=${encodeURIComponent(`managedDevice/id eq '${odataText(deviceId)}'`)}&$expand=managedDevice($select=id,deviceName)`;
  let r = await get(token, path, 'intuneScripts');
  // Some tenants refuse the filter on the expanded device; read the list and pick the device here.
  if (!r.ok && r.status === 400) r = await get(token, `${BETA}/deviceManagement/deviceHealthScripts/${encodeURIComponent(scriptId)}/deviceRunStates?$expand=managedDevice($select=id,deviceName)&$top=999`, 'intuneScripts');
  if (!r.ok) return r;
  const row = (r.json?.value || []).find(s => s.managedDevice?.id === deviceId || String(s.id || '').includes(deviceId));
  if (!row) return { ok: true, found: false };
  return {
    ok: true, found: true,
    state: row.detectionState, updated: row.lastStateUpdateDateTime || row.lastSyncDateTime,
    output: row.preRemediationDetectionScriptOutput || '', error: row.preRemediationDetectionScriptError || '',
  };
}

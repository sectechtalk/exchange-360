// The live loaders for Lockouts and quarantine, Mail clients and devices, and Messaging apps, run against a stubbed
// fetch: every request is a GET except advanced hunting, the report download never carries the Graph token, and the
// output feeds the page builders without throwing.
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { loadLockouts, loadMailClients, loadEmailApps } from '../server/lockouts.mjs';
import { buildLockouts, buildMailClients, buildEmailApps } from '../lib/lockouts.js';

const OID = '12345678-9abc-4def-8123-456789abcdef';
const DEVICE = 'aaaaaaaa-0000-4000-8000-000000000004';
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const CSV = {
  getEmailAppUsageUserDetail: 'Report Refresh Date,User Principal Name,Display Name,Is Deleted,Deleted Date,Last Activity Date,Mail For Mac,Outlook For Mac,Outlook For Windows,Outlook For Mobile,Other For Mobile,Outlook For Web,POP3 App,IMAP4 App,SMTP App,Report Period\n2026-11-26,alex@contoso.com,Alex Wilber,False,,2026-11-26,,,Outlook M365,Outlook M365,,,,,,30\n',
  getEmailAppUsageAppsUserCounts: 'Report Refresh Date,Mail For Mac,Outlook For Mac,Outlook For Windows,Outlook For Mobile,Other For Mobile,Outlook For Web,POP3 App,IMAP4 App,SMTP App,Report Period\n2026-11-26,0,1,12,9,2,7,0,1,3,30\n',
  getEmailAppUsageVersionsUserCounts: 'Report Refresh Date,Outlook 2016,Outlook 2019,Outlook M365,Undetermined,Report Period\n2026-11-26,0,1,11,2,30\n',
};

// Answers like Microsoft Graph for each path Ex360 reads. `user` replaces the /users/{id} answer.
function stub({ user = { id: OID, userPrincipalName: 'alex@contoso.com', mail: 'alex@contoso.com', accountEnabled: true, proxyAddresses: ['SMTP:alex@contoso.com'] }, userStatus = 200 } = {}) {
  const calls = [];
  globalThis.fetch = async (input, init = {}) => {
    const url = String(input instanceof URL ? input.href : input);
    const method = init.method || 'GET';
    const headers = init.headers || {};
    calls.push({ url, method, auth: Boolean(headers.Authorization || headers.authorization), body: init.body });
    const u = new URL(url);
    const path = decodeURIComponent(u.pathname);
    if (u.hostname === 'reports.office.com') {
      const name = u.searchParams.get('report');
      return new Response(`﻿${CSV[name]}`, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
    }
    assert.equal(u.hostname, 'graph.microsoft.com', `only Graph and the report download host are called: ${url}`);
    if (path.endsWith('/security/runHuntingQuery')) return json({ schema: [{ name: 'DeviceName', type: 'String' }], results: [] });
    const report = path.match(/\/reports\/(getEmailApp\w+)\(period='D\d+'\)/);
    if (report) return new Response(null, { status: 302, headers: { location: `https://reports.office.com/data/download?report=${report[1]}&sig=abc` } });
    if (/\/users\/[^/]+$/.test(path)) return userStatus === 200 ? json(user) : json({ error: { code: 'Request_ResourceNotFound', message: 'not found' } }, userStatus);
    if (/\/identityProtection\/riskyUsers\/[^/]+$/.test(path)) return json({ error: { code: 'ResourceNotFound', message: 'not found' } }, 404);
    if (/\/userRegistrationDetails\/[^/]+$/.test(path)) return json({ id: OID, isMfaRegistered: true, methodsRegistered: ['microsoftAuthenticatorPush'] });
    if (/\/domains\//.test(path)) return json({ id: 'contoso.com', passwordValidityPeriodInDays: 2147483647, passwordNotificationWindowInDays: 14 });
    if (path.endsWith('/admin/reportSettings')) return json({ displayConcealedNames: false });
    if (/\/users\/[^/]+\/managedDevices$/.test(path)) return json({ value: [{ id: DEVICE, deviceName: 'ALEX-LT', operatingSystem: 'Windows', complianceState: 'compliant', managementState: 'managed', managedDeviceOwnerType: 'company', lastSyncDateTime: '2026-11-27T08:00:00Z' }] });
    if (path.startsWith('/beta/deviceManagement/managedDevices/')) return json({ id: DEVICE, deviceName: 'ALEX-LT', detectedApps: [{ displayName: 'Microsoft Outlook', version: '1.2026.1100.0' }] });
    return json({ value: [] });
  };
  return calls;
}

function onlyReads(calls) {
  for (const c of calls) {
    if (c.url === 'https://graph.microsoft.com/v1.0/security/runHuntingQuery') {
      assert.equal(c.method, 'POST', 'advanced hunting is the one POST');
      assert.deepEqual(Object.keys(JSON.parse(c.body)), ['Query'], 'the hunting body is only the KQL query');
    } else {
      assert.equal(c.method, 'GET', `${c.url} is a GET`);
      assert.equal(c.body, undefined, `${c.url} sends no body`);
    }
    if (new URL(c.url).hostname === 'reports.office.com') assert.equal(c.auth, false, 'the report download never carries the Graph token');
    else assert.equal(c.auth, true, `${c.url} carries the token`);
  }
}

test('loadLockouts reads only, and its answer feeds the Lockouts page', async () => {
  const calls = stub();
  const data = await loadLockouts({ token: 't', id: OID, upn: 'alex@contoso.com', address: 'alex@contoso.com' });
  onlyReads(calls);
  assert.ok(calls.some(c => c.url.includes('/security/runHuntingQuery')), 'Defender hunting ran');
  assert.deepEqual(data.risk, { ok: true, value: null }, 'no risk record (404) is an answer, not a failure');
  const view = buildLockouts(data, { id: OID, upn: 'alex@contoso.com', primary: 'alex@contoso.com', displayName: 'Alex Wilber', type: 'UserMailbox' });
  assert.ok(view.summary.total > 10);
  assert.equal(view.areas.flatMap(a => a.items).find(i => /user risk/i.test(i.check)).status, 'ok');
});

test('with no object ID from the page, risk and MFA registration are read with the ID the user read returned', async () => {
  const calls = stub();
  const data = await loadLockouts({ token: 't', id: '', upn: 'alex@contoso.com', address: 'alex@contoso.com' });
  assert.ok(calls.some(c => c.url.endsWith(`/identityProtection/riskyUsers/${OID}`)), 'risk read by the returned ID');
  assert.ok(calls.some(c => c.url.endsWith(`/userRegistrationDetails/${OID}`)), 'registration read by the returned ID');
  assert.deepEqual(data.risk, { ok: true, value: null });
  assert.equal(data.registration.ok, true);
});

test('with no object ID anywhere, risk and MFA registration are COULD NOT READ, never "nothing recorded"', async () => {
  const calls = stub({ userStatus: 404 });
  const data = await loadLockouts({ token: 't', id: '', upn: 'nobody@contoso.com', address: 'nobody@contoso.com' });
  assert.ok(!calls.some(c => /riskyUsers\/|userRegistrationDetails\//.test(c.url)), 'nothing is read without an ID');
  assert.equal(data.risk.ok, false);
  assert.match(data.risk.message, /object ID/);
  const view = buildLockouts(data, { upn: 'nobody@contoso.com', primary: 'nobody@contoso.com', displayName: 'Nobody', type: 'UserMailbox' });
  assert.equal(view.areas.flatMap(a => a.items).find(i => /user risk/i.test(i.check)).status, 'unknown');
});

test('loadMailClients reads only, follows the report download without the token, and feeds the Mail clients page', async () => {
  const calls = stub();
  const data = await loadMailClients({ token: 't', id: OID, upn: 'alex@contoso.com', address: 'alex@contoso.com', period: 'D30' });
  onlyReads(calls);
  assert.ok(calls.some(c => new URL(c.url).hostname === 'reports.office.com'), 'the CSV was downloaded');
  const v = buildMailClients(data, { id: OID, upn: 'alex@contoso.com', primary: 'alex@contoso.com' });
  assert.equal(v.usage.versions['Outlook for Windows'] || v.usage.versions[Object.keys(v.usage.versions).find(k => /windows/i.test(k))], 'Outlook M365');
  assert.equal(v.detected.length, 1);
  assert.match(v.detected[0].url, new RegExp(`/mdmDeviceId/${DEVICE}$`), 'the device opens in Intune');
  assert.equal(v.detected[0].mailApps[0].displayName, 'Microsoft Outlook');
  assert.equal(v.detectedPartial, false);
});

test('loadEmailApps reads only and feeds the Messaging apps page', async () => {
  const calls = stub();
  const data = await loadEmailApps({ token: 't', period: 'D7' });
  onlyReads(calls);
  assert.equal(data.period, 'D7');
  assert.ok(calls.filter(c => /getEmailApp\w+\(period='D7'\)/.test(decodeURIComponent(c.url))).length === 3, 'three reports for the chosen period');
  const v = buildEmailApps(data);
  assert.equal(v.apps.find(a => /windows/i.test(a.app)).users, 12);
  assert.equal(v.versions.find(x => x.version === 'Outlook M365').users, 11);
  assert.equal(v.users.length, 1);
  assert.equal(v.concealed, false);
});

test('an unknown period falls back to 30 days', async () => {
  const calls = stub();
  const data = await loadEmailApps({ token: 't', period: "D30')/x?y=('" });
  assert.equal(data.period, 'D30');
  assert.ok(calls.every(c => !decodeURIComponent(c.url).includes('/x?y=')));
});

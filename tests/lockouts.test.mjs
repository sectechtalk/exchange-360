import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildLockouts, buildMailClients, buildEmailApps, huntDevicesQuery, huntMineQuery, huntIsolatedQuery, huntContainedQuery, huntLogonFailuresQuery,
  huntDirectoryQuery, kqlString, samOf, cloudSid, accountKeys, sizeBytes, mitigationOf, signInOutcome, stoppedSignIns, SIGNIN_CODES, SIGNIN_INTERRUPTS,
  ORG_BLOCK_CODES, lockoutHeadline, responsibleHeadline, pendingWipe, mailAppKind, usageCell, namesConcealed, looksConcealed, concealedState, STATUS_WORDS,
} from '../lib/lockouts.js';
import { demoLockouts, demoMailClients, demoEmailApps } from '../lib/demo-lockouts.js';
import { parseCsv, huntRows } from '../server/graph.mjs';
import { exoPart, exoParts, backgroundSignInsPaths, mergeBackground, orgSignInBlocksPath, detectedAppsPath } from '../server/lockouts.mjs';
import { DEVICE_GRAPH_SCOPES, DEFAULT_GRAPH_SCOPES } from '../lib/authflow.js';
import { hopForPermission, HOPS, safeChain, remainingHops } from '../lib/hops.js';
import { SILENT_ORDER, hasDeviceScopes, isConnected } from '../lib/connect-all.js';

const MEGAN = 'aaaaaaaa-0000-4000-8000-000000000001';
const ADELE_SID = 'S-1-12-1-2863311530-1073741824-128-268435456';
const who = { id: MEGAN, upn: 'megan.bowen@contoso.com', primary: 'megan.bowen@contoso.com', displayName: 'Megan Bowen', type: 'UserMailbox' };
const all = view => view.areas.flatMap(a => a.items);
const find = (view, check) => all(view).find(i => i.check.startsWith(check));
const table = (view, title) => view.responsible.tables.find(t => t.title.startsWith(title));
const ok = value => ({ ok: true, value });
const refused = message => ({ ok: false, authorized: false, label: 'Not authorized', message });
const DAY = 24 * 3600 * 1000;
const at = (base, days) => new Date(Date.parse(base) + days * DAY).toISOString();
// The demo with nothing blocking Megan: her laptop compliant, the Pixel allowed, the last Exchange sign-in fine.
function clean() {
  const d = demoLockouts();
  d.managed.value[0].complianceState = 'compliant';
  d.exchange.devices.value[0].DeviceAccessState = 'Allowed';
  d.signIns.value[0].status = { errorCode: 0 };
  d.exchange.abq.value[0].DefaultAccessLevel = 'Allow';
  return d;
}

// ---------- Permissions and sign-in

test('the five new permissions are read-only and have their own sign-in, never the automatic chain', () => {
  assert.deepEqual(DEVICE_GRAPH_SCOPES, ['DeviceManagementManagedDevices.Read.All', 'DeviceManagementApps.Read.All', 'IdentityRiskyUser.Read.All', 'ThreatHunting.Read.All', 'ReportSettings.Read.All']);
  for (const s of DEVICE_GRAPH_SCOPES) {
    assert.match(s, /\.Read(\.All)?$/);
    assert.equal(hopForPermission(s).resource, 'devices', s);
    assert.ok(!DEFAULT_GRAPH_SCOPES.includes(s), `${s} is not asked for by the normal sign-in`);
  }
  assert.equal(HOPS.devices.button, 'Sign in for device reads');
  assert.ok(!SILENT_ORDER.includes('devices'), 'Connect everything never asks for the device reads');
  assert.ok(!remainingHops({}).includes('devices'));
  assert.deepEqual(safeChain('devices,https://evil'), ['devices'], 'the hop can be chained to on purpose');
  assert.ok(!HOPS.purview.unlocks.includes('Lockouts'), 'the Purview hop no longer claims the device reads');
});

test('device reads count as connected only when the Graph token carries all five scopes', () => {
  const jwt = scp => ['eyJhbGciOiJub25lIn0', Buffer.from(JSON.stringify({ scp })).toString('base64url'), 'sig'].join('.');
  assert.equal(hasDeviceScopes(jwt(`User.Read ${DEVICE_GRAPH_SCOPES.join(' ')}`)), true);
  assert.equal(hasDeviceScopes(jwt(`User.Read ${DEVICE_GRAPH_SCOPES.slice(1).join(' ')}`)), false);
  assert.equal(hasDeviceScopes(jwt(`user.read ${DEVICE_GRAPH_SCOPES.join(' ').toLowerCase()}`)), true, 'scope names are matched without case');
  assert.equal(isConnected({ graph: { access_token: jwt('User.Read') } }, 'devices'), false);
  assert.equal(isConnected({ graph: { access_token: jwt(DEVICE_GRAPH_SCOPES.join(' ')) } }, 'devices'), true);
  assert.equal(isConnected({}, 'devices'), false);
});

// ---------- Identity and hunting queries

test('cloud SIDs are the object ID in .NET byte order', () => {
  assert.equal(cloudSid('aaaaaaaa-0000-4000-8000-000000000001'), 'S-1-12-1-2863311530-1073741824-128-16777216');
  assert.equal(cloudSid('aaaaaaaa-0000-4000-8000-000000000010'), ADELE_SID);
  assert.equal(cloudSid('12345678-9abc-4def-8123-456789abcdef'), 'S-1-12-1-305419896-1307548348-1732584321-4023233417');
  assert.equal(cloudSid('12345678-9ABC-4DEF-8123-456789ABCDEF'), 'S-1-12-1-305419896-1307548348-1732584321-4023233417');
  for (const bad of ['', 'not-a-guid', '12345678-9abc-4def-8123-456789abcde', null, undefined]) assert.equal(cloudSid(bad), '', String(bad));
});

test('account keys: SIDs, the account name and every address, matched exactly', () => {
  const user = { id: MEGAN, userPrincipalName: 'Megan.Bowen@contoso.com', mail: 'megan.bowen@contoso.com', proxyAddresses: ['SMTP:megan.bowen@contoso.com', 'smtp:mb@contoso.com', 'SIP:megan@contoso.com', 'X500:/o=Contoso'], securityIdentifier: 's-1-12-1-2863311530-1073741824-128-16777216', onPremisesSecurityIdentifier: 'S-1-5-21-1-2-3-1104', onPremisesSamAccountName: 'mbowen' };
  const k = accountKeys(user, { primary: 'Megan@Contoso.com' });
  assert.deepEqual(k.sids, ['S-1-12-1-2863311530-1073741824-128-16777216', 'S-1-5-21-1-2-3-1104'], 'upper-cased and de-duplicated; the computed cloud SID equals securityIdentifier');
  assert.equal(k.sam, 'mbowen', 'the on-premises account name wins over the UPN prefix');
  assert.deepEqual([...k.addresses].sort(), ['mb@contoso.com', 'megan.bowen@contoso.com', 'megan@contoso.com']);
  assert.equal(k.id, MEGAN);
  assert.equal(samOf('Megan.Bowen@contoso.com'), 'Megan.Bowen');
  assert.equal(samOf('megan"; DeviceInfo | take 1 //'), 'meganDeviceInfotake1');
  // Without Graph's user row the keys still come from the recipient.
  const bare = accountKeys({}, { id: MEGAN, upn: 'megan.bowen@contoso.com', primary: 'mb@contoso.com' });
  assert.deepEqual(bare.sids, ['S-1-12-1-2863311530-1073741824-128-16777216']);
  assert.deepEqual([...bare.addresses].sort(), ['mb@contoso.com', 'megan.bowen@contoso.com']);
});

test('hunting queries only read and never take user text unescaped', () => {
  const q = huntDevicesQuery('megan"; DeviceInfo | take 1 //', ['aaaaaaaa-0000-4000-8000-000000000002', 'not-a-guid']);
  assert.match(q, /^let mine = union /);
  assert.doesNotMatch(q, /"; DeviceInfo/);
  assert.match(q, /AccountName =~ "meganDeviceInfotake1"/);
  assert.match(q, /AadDeviceId in~ \("aaaaaaaa-0000-4000-8000-000000000002"\)/);
  assert.doesNotMatch(q, /not-a-guid/);
  assert.match(q, /MitigationStatus/);
  assert.match(q, /LogonType in~ \("Interactive", "RemoteInteractive", "CachedInteractive", "Unlock", "CachedUnlock", "CachedRemoteInteractive"\)/, 'network logons (file shares) are not "my devices"');
  // A SID wins over the account name, and anything that is not a SID is dropped.
  const bySid = huntMineQuery({ sids: ['S-1-12-1-1-2-3-4', 'S-1-12-1-1" | take 1'], sam: 'megan', aadIds: [] });
  assert.match(bySid, /AccountSid in~ \("S-1-12-1-1-2-3-4"\)/);
  assert.doesNotMatch(bySid, /AccountName|take 1"/);
  assert.match(bySid, /^let mine = DeviceLogonEvents/);
  assert.equal(huntMineQuery({}), '', 'nothing to match on: no query at all');
  for (const query of [q, bySid, huntIsolatedQuery(), huntContainedQuery(), huntLogonFailuresQuery({ sam: 'megan' }), huntDirectoryQuery({ upn: 'megan@contoso.com' })]) {
    assert.doesNotMatch(query, /\|\s*(invoke|externaldata|evaluate)\b|\.(set|append|drop|alter)\b/i, 'no plugin, external data or control command');
  }
  assert.match(huntIsolatedQuery(), /take 201$/);
  assert.match(huntContainedQuery(), /^DisruptionAndResponseEvents/);
  assert.match(huntContainedQuery(), /by ActionType, SourceUserSid, SourceUserName, SourceUserDomainName/);
});

test('failed Windows sign-ins count aggregated reports as their real number', () => {
  const q = huntLogonFailuresQuery({ sids: ['S-1-12-1-1-2-3-4'] });
  assert.match(q, /ActionType startswith "LogonFailed"/);
  assert.match(q, /uniqueEventsAggregated/);
  assert.match(q, /Failures = sum\(coalesce\(N, 1\)\)/);
  assert.equal(huntLogonFailuresQuery({}), '');
});

test('Active Directory events match the account itself, never what it did to others', () => {
  const q = huntDirectoryQuery({ upn: 'o"brien\\x@contoso.com', sids: ['S-1-5-21-1-2-3-1104', 'junk'] });
  assert.match(q, /^IdentityDirectoryEvents/);
  assert.match(q, /TargetAccountUpn =~ "o\\"brien\\\\x@contoso\.com"/);
  assert.match(q, /\(isempty\(TargetAccountUpn\) and AccountSid in~ \("S-1-5-21-1-2-3-1104"\)\)/);
  assert.doesNotMatch(q, /junk/);
  assert.equal(huntDirectoryQuery({ upn: 'no-at-sign' }), '');
  assert.equal(kqlString('a"b\\c\n\u0007d'), '"a\\"b\\\\cd"');
  assert.equal(kqlString('x'.repeat(300)).length, 258, 'capped at 256 characters plus the quotes');
});

test('MitigationStatus is read as plain text, a JSON object or a JSON array', () => {
  assert.equal(mitigationOf('Isolated'), 'Isolated');
  assert.equal(mitigationOf('contained'), 'Contained');
  assert.equal(mitigationOf('{"isolated":true,"contained":false}'), 'Isolated');
  assert.equal(mitigationOf('{"Contained":"true"}'), 'Contained');
  assert.equal(mitigationOf('["Contained"]'), 'Contained');
  assert.equal(mitigationOf('[{"Name":"RestrictExecution"}]'), 'App execution restricted');
  for (const none of ['', 'None', 'null', '[]', '{}', '{"isolated":false}', null, undefined]) assert.equal(mitigationOf(none), '', String(none));
});

test('hunting rows are keyed by the schema names in any case', () => {
  assert.deepEqual(huntRows({ schema: [{ name: 'DeviceName' }, { Name: 'Timestamp' }], results: [{ deviceName: 'pc1', timestamp: 't1' }, { DeviceName: 'pc2', Timestamp: 't2' }] }), [{ DeviceName: 'pc1', Timestamp: 't1' }, { DeviceName: 'pc2', Timestamp: 't2' }]);
  assert.deepEqual(huntRows({ results: [{ a: 1 }] }), [{ a: 1 }]);
  assert.deepEqual(huntRows(null), []);
});

// ---------- Sign-ins

test('sign-in codes: hard stops, things to check, and normal interrupts', () => {
  for (const c of [50053, 50057, 50055, 50144, 53000, 53003, 530032, 135011, 50105]) assert.equal(SIGNIN_CODES[c].status, 'blocked', c);
  for (const c of [50126, 50034, 500121, 50173]) assert.equal(SIGNIN_CODES[c].status, 'warn', c);
  for (const c of [50074, 50076, 50079, 50089, 50140, 50158, 50199]) { assert.ok(SIGNIN_INTERRUPTS.has(c), c); assert.equal(SIGNIN_CODES[c], undefined, c); }
  for (const c of ORG_BLOCK_CODES) assert.equal(SIGNIN_CODES[c].status, 'blocked', c);
  assert.deepEqual(signInOutcome({ status: { errorCode: 0 } }), { kind: 'success', code: 0 });
  assert.equal(signInOutcome({ status: { errorCode: 50074 } }).kind, 'interrupt');
  assert.equal(signInOutcome({ status: { errorCode: 53003 } }).kind, 'stop');
  assert.deepEqual(signInOutcome({ status: { errorCode: 99999 } }), { kind: 'warn', code: 99999, text: 'Sign-in failed (error 99999).' });
});

test('a sign-in stop counts only while it is the latest attempt for that app', () => {
  const s = (id, t, code, app = 'Office 365 Exchange Online') => ({ id, createdDateTime: t, appDisplayName: app, clientAppUsed: 'Browser', status: { errorCode: code } });
  const fixed = stoppedSignIns([s('a', '2026-11-27T10:00:00Z', 53003), s('b', '2026-11-27T11:00:00Z', 0)]);
  assert.equal(fixed.current.length, 0);
  assert.equal(fixed.past.length, 1);
  const still = stoppedSignIns([s('a', '2026-11-27T10:00:00Z', 0), s('b', '2026-11-27T11:00:00Z', 53003)]);
  assert.equal(still.current.length, 1);
  // An MFA prompt is part of a sign-in, not a later attempt that worked.
  const prompted = stoppedSignIns([s('a', '2026-11-27T10:00:00Z', 53003), s('b', '2026-11-27T11:00:00Z', 50074)]);
  assert.equal(prompted.current.length, 1);
  // Another app working does not clear this one.
  assert.equal(stoppedSignIns([s('a', '2026-11-27T10:00:00Z', 53003), s('b', '2026-11-27T11:00:00Z', 0, 'Microsoft Teams')]).current.length, 1);
  // A failure older than the window read in full is never "still failing".
  const old = stoppedSignIns([{ ...s('a', '2026-11-20T10:00:00Z', 50057), beyondWindow: true }]);
  assert.equal(old.current.length, 0);
  assert.equal(old.past.length, 1);
});

test('the sign-in checks say BLOCKED, CHECK or OK from the latest attempt', () => {
  const d = demoLockouts();
  const signIns = find(buildLockouts(d, who), 'Recent sign-ins stopped');
  assert.equal(signIns.status, 'blocked');
  assert.match(signIns.detail, /^The latest sign-in to 1 app was stopped\. Office 365 Exchange Online \(Mobile Apps and Desktop clients\) on 2026-11-27 16:02 UTC: Conditional Access requires a compliant device/);
  assert.match(signIns.detail, /Policies that failed: Require compliant device for Exchange\./);
  d.signIns.value.unshift({ id: 's0', createdDateTime: '2026-11-27T17:00:00Z', appDisplayName: 'Office 365 Exchange Online', clientAppUsed: 'Mobile Apps and Desktop clients', status: { errorCode: 0 } });
  const later = find(buildLockouts(d, who), 'Recent sign-ins stopped');
  assert.equal(later.status, 'warn');
  assert.match(later.detail, /^1 sign-in was stopped earlier, and none of those apps has been stopped since\./);
  // Smart lockout says why, in Entra's words (a lockout, or a malicious IP address).
  d.signIns.value = [{ id: 'l', createdDateTime: '2026-11-27T17:00:00Z', appDisplayName: 'Microsoft Outlook', status: { errorCode: 50053, failureReason: 'Account is locked because user tried to sign in too many times.' } }];
  assert.match(find(buildLockouts(d, who), 'Recent sign-ins stopped').detail, /Entra says: Account is locked because user tried to sign in too many times\./);
  d.signIns.value = [];
  assert.equal(find(buildLockouts(d, who), 'Recent sign-ins stopped').status, 'none');
  d.signIns = refused('Not authorized. This needs AuditLog.Read.All.');
  const cannot = find(buildLockouts(d, who), 'Recent sign-ins stopped');
  assert.equal(cannot.status, 'unknown');
  assert.equal(cannot.refusal.authorized, false);
});

test('background sign-ins: an old failure beyond the window is a CHECK, never BLOCKED', () => {
  const d = demoLockouts();
  assert.equal(find(buildLockouts(d, who), 'Background sign-ins stopped').status, 'ok', 'the phone signed in again after its token was revoked');
  d.backgroundSignIns = ok([{ id: 'x', createdDateTime: '2026-11-21T10:00:00Z', appDisplayName: 'Microsoft Outlook', clientAppUsed: 'Mobile Apps and Desktop clients', status: { errorCode: 50057 }, beyondWindow: true }]);
  assert.equal(find(buildLockouts(d, who), 'Background sign-ins stopped').status, 'warn');
  delete d.backgroundSignIns;
  assert.equal(find(buildLockouts(d, who), 'Background sign-ins stopped'), undefined, 'not read: not shown');
  const rows = table(buildLockouts(demoLockouts(), who), 'People whose');
  assert.ok(rows);
  const stops = buildLockouts(demoLockouts(), who).areas[0].tables[0];
  assert.deepEqual(stops.headers.slice(-2), ['Still failing', 'Sign-in type']);
  assert.deepEqual(stops.rows.map(r => [r[4], r[8], r[9]]), [[53000, 'Yes', 'Interactive'], [50173, 'No, a later sign-in worked', 'Background']]);
});

test('the background reads merge, and a failure older than the newest 200 is marked', () => {
  const now = Date.parse('2026-11-28T12:00:00Z');
  const p = backgroundSignInsPaths({ id: MEGAN.toUpperCase() }, now);
  assert.match(p.recent, /^https:\/\/graph\.microsoft\.com\/beta\/auditLogs\/signIns\?\$filter=/);
  const recent = decodeURIComponent(p.recent), failedOnly = decodeURIComponent(p.failed);
  assert.match(recent, /signInEventTypes\/any\(t: t eq 'nonInteractiveUser'\) and userId eq 'aaaaaaaa-0000-4000-8000-000000000001' and createdDateTime ge 2026-11-21T12:00:00Z&\$top=200$/);
  assert.match(failedOnly, /and status\/errorCode ne 0&\$top=100$/);
  assert.match(decodeURIComponent(backgroundSignInsPaths({ upn: "O'Brien@contoso.com" }, now).recent), /userPrincipalName eq 'o''brien@contoso\.com'/);
  const full = Array.from({ length: 200 }, (_, i) => ({ id: `r${i}`, createdDateTime: new Date(now - i * 60000).toISOString(), status: { errorCode: 0 } }));
  const merged = mergeBackground({ ok: true, value: full }, { ok: true, value: [{ id: 'f1', createdDateTime: '2026-11-22T00:00:00Z', status: { errorCode: 50057 } }, { id: 'r3', createdDateTime: full[3].createdDateTime, status: { errorCode: 0 } }] });
  assert.equal(merged.value.length, 201, 'the same sign-in is not listed twice');
  assert.equal(merged.value.find(s => s.id === 'f1').beyondWindow, true);
  assert.equal(merged.partial, false);
  const few = mergeBackground({ ok: true, value: full.slice(0, 5) }, { ok: true, value: [{ id: 'f1', createdDateTime: '2026-11-22T00:00:00Z', status: { errorCode: 50057 } }] });
  assert.equal(few.value.find(s => s.id === 'f1').beyondWindow, undefined, 'fewer than 200: the window is the whole week');
  const half = mergeBackground(refused('no'), { ok: true, value: [] });
  assert.equal(half.ok, false, 'without the newest-200 read a failure cannot be checked: Could not read');
  const halfB = mergeBackground({ ok: true, value: full.slice(0, 5) }, refused('no'));
  assert.equal(halfB.ok, true);
  assert.equal(halfB.partial, true);
  assert.equal(mergeBackground(refused('a'), refused('b')).message, 'a');
  const org = decodeURIComponent(orgSignInBlocksPath(now));
  assert.match(org, /createdDateTime ge 2026-11-27T12:00:00Z and \(status\/errorCode eq 50053 or /);
  for (const c of ORG_BLOCK_CODES) assert.ok(org.includes(`status/errorCode eq ${c}`), c);
  assert.match(org, /&\$top=200$/);
});

// ---------- The demo person

test('the demo person is blocked by Intune compliance, a quarantined phone app and a stopped sign-in', () => {
  const view = buildLockouts(demoLockouts(), who, ok([]));
  assert.equal(find(view, 'Intune: devices').status, 'blocked');
  assert.match(find(view, 'Intune: devices').detail, /^MEGAN-LT: not compliant/);
  assert.equal(find(view, 'Email apps quarantined').status, 'blocked');
  assert.match(find(view, 'Email apps quarantined').detail, /Megan's Pixel \(EAS, Quarantined, Global\)/);
  assert.equal(find(view, 'Recent sign-ins stopped').status, 'blocked');
  assert.equal(find(view, 'New phones and tablets').status, 'warn');
  for (const c of ['Account enabled', 'Identity Protection user risk', 'MFA and password reset registration', 'Sign-in sessions revoked', 'Password expiry', 'Exchange Online licence', 'Contained by automatic', 'Microsoft service incidents', 'Restricted from sending', 'Email held in quarantine', 'Email apps allowed', 'Exchange Web Services', 'Older mail apps', 'Mailbox full', 'Recoverable Items full', 'Mail this person sent', 'Remote wipe', 'Intune app protection', 'Microsoft Entra devices', 'Defender for Endpoint', 'Windows sign-in failures']) {
    assert.equal(find(view, c)?.status, 'ok', c);
  }
  assert.equal(find(view, 'On-premises Active Directory'), undefined, 'a cloud-only account has no Active Directory check');
  assert.equal(find(view, 'Sign-in sessions revoked').detail, 'Not revoked since the account was created.');
  assert.equal(find(view, 'Password expiry').detail, 'Passwords in contoso.com never expire.');
  assert.equal(find(view, 'Exchange Online licence').detail, 'On: EXCHANGE_S_ENTERPRISE (SPE_E5).');
  assert.deepEqual(view.summary, { blocked: 3, warn: 1, unknown: 0, total: all(view).length });
  assert.equal(lockoutHeadline(view.summary), 'Blocked in 3 places');
  assert.deepEqual(view.kind, { type: 'UserMailbox', signsIn: true, mailbox: true });
  assert.deepEqual(view.areas.map(a => a.id), ['account', 'email', 'phone', 'computer']);
  for (const i of all(view)) {
    assert.ok(STATUS_WORDS[i.status], `${i.check}: ${i.status}`);
    if (i.fix) assert.match(i.fix.url, /^(https:\/\/(entra|intune|security|admin\.exchange)\.microsoft\.com|https:\/\/admin\.cloud\.microsoft|#mb-messages)/, i.check);
  }
});

test('other people locked out are listed, with direct reports marked by name', () => {
  const view = buildLockouts(demoLockouts(), who);
  const iso = table(view, 'Devices isolated');
  assert.deepEqual(iso.rows[0].slice(0, 4), ['adele-pc.contoso.com', 'Isolated', 'AzureAD\\adele.vance', 'Direct report of Megan Bowen']);
  assert.match(iso.links[0], /^https:\/\/security\.microsoft\.com\/machines\/mde02$/);
  const nonc = table(view, 'Intune devices that are not compliant');
  assert.equal(nonc.rows.length, 1, 'the person\'s own device is not repeated');
  assert.deepEqual(nonc.rows[0].slice(0, 4), ['ADELE-PC', 'adele.vance@contoso.com', 'Windows', 'Direct report of Megan Bowen']);
  const phones = table(view, 'Phone mail apps');
  assert.deepEqual(phones.rows[0].slice(0, 6), ['Adele Vance', 'Galaxy S25', 'EAS', 'Quarantined', 'Global', 'Direct report of Megan Bowen (matched by display name)']);
  const stopped = table(view, 'People whose sign-ins were stopped');
  assert.deepEqual(stopped.rows[0].slice(0, 2).concat(stopped.rows[0].slice(3, 6)), ['adele.vance@contoso.com', 50053, 'Office 365 Exchange Online', 1, 'Direct report of Megan Bowen']);
  assert.equal(view.responsible.count, 4);
  assert.equal(view.responsible.reports, 1);
  assert.equal(view.responsible.failedTables, 0);
  assert.equal(responsibleHeadline(view.responsible), "Other people's lockouts: 4 items in 4 lists");
  for (const t of view.responsible.tables) {
    assert.ok(t.fix?.url, t.title);
    if (t.rows) assert.equal(t.links.length, t.rows.length, t.title);
    if (t.rows) for (const r of t.rows) assert.equal(r.length, t.headers.length, t.title);
  }
});

test('stopped sign-ins of other people are one row per person, newest first, without the person themself', () => {
  const d = demoLockouts();
  const s = (id, user, upn, t, code) => ({ id, userId: user, userPrincipalName: upn, appDisplayName: 'Office 365 Exchange Online', status: { errorCode: code }, createdDateTime: t });
  d.orgSignInBlocks = ok([
    s('1', 'aaaaaaaa-0000-4000-8000-000000000010', 'adele.vance@contoso.com', '2026-11-27T10:00:00Z', 50053),
    s('2', 'aaaaaaaa-0000-4000-8000-000000000010', 'adele.vance@contoso.com', '2026-11-27T12:00:00Z', 50057),
    s('3', 'aaaaaaaa-0000-4000-8000-000000000011', 'alex@contoso.com', '2026-11-27T11:00:00Z', 53003),
    s('4', MEGAN, 'megan.bowen@contoso.com', '2026-11-27T13:00:00Z', 53000),
  ]);
  const t = table(buildLockouts(d, who), 'People whose sign-ins were stopped');
  assert.deepEqual(t.rows.map(r => [r[0], r[1], r[4]]), [['adele.vance@contoso.com', 50057, 2], ['alex@contoso.com', 53003, 1]]);
  assert.equal(t.rows[1][5], '', 'not a direct report');
  assert.match(t.links[0], /userId\/aaaaaaaa-0000-4000-8000-000000000010$/);
});

test('a read that failed says COULD NOT READ, never OK, and the headline says so', () => {
  const d = { ...clean(), devicesMine: refused('Not authorized. This needs ThreatHunting.Read.All.'), devicesOrg: refused('Not authorized. This needs ThreatHunting.Read.All.') };
  const view = buildLockouts(d, who);
  assert.equal(find(view, 'Defender for Endpoint').status, 'unknown');
  assert.equal(find(view, 'Defender for Endpoint').refusal.message, 'Not authorized. This needs ThreatHunting.Read.All.');
  assert.ok(table(view, 'Devices isolated').failed);
  assert.equal(view.summary.blocked, 0);
  assert.equal(lockoutHeadline(view.summary), 'No block found, but 1 check could not be read');
  assert.equal(responsibleHeadline(view.responsible), "Other people's lockouts: 3 items in 3 lists (1 list could not be read)");
  const noExo = buildLockouts({ ...clean(), exchange: { error: { ok: false, authorized: false, label: 'Not authorized', message: 'Sign in to Exchange Online.' } }, exchangeOrg: { error: { ok: false, authorized: false, label: 'Not authorized', message: 'Sign in to Exchange Online.' } } }, who);
  for (const c of ['Restricted from sending', 'Email apps allowed', 'Exchange Web Services', 'Mailbox full', 'Email apps quarantined', 'New phones and tablets']) assert.equal(find(noExo, c).status, 'unknown', c);
  assert.ok(table(noExo, 'Phone mail apps').failed);
  assert.ok(table(noExo, 'People restricted').failed);
  // Exchange answered, but one command did not come back.
  const partial = clean();
  delete partial.exchange.cas;
  assert.equal(find(buildLockouts(partial, who), 'Email apps allowed').status, 'unknown');
  // Nothing read at all: never a green page.
  const nothing = buildLockouts({}, who);
  assert.equal(nothing.summary.blocked, 0);
  assert.ok(nothing.summary.unknown > 5);
  assert.match(lockoutHeadline(nothing.summary), /^No block found, but \d+ checks could not be read$/);
});

test('headlines never say "nothing" while checks could not be read', () => {
  assert.equal(lockoutHeadline({ blocked: 1, unknown: 3 }), 'Blocked in 1 place');
  assert.equal(lockoutHeadline({ blocked: 0, unknown: 2, warn: 4 }), 'No block found, but 2 checks could not be read');
  assert.equal(lockoutHeadline({ warn: 1 }), 'Nothing is blocking this person; 1 thing to check');
  assert.equal(lockoutHeadline({}), 'Nothing is blocking this person');
  assert.equal(responsibleHeadline({ count: 3, truncated: true, failedTables: 2 }), "Other people's lockouts: 3+ items in 1 list (2 lists could not be read)");
  assert.equal(responsibleHeadline({}), "Other people's lockouts: none found");
});

// ---------- Kinds of recipient

test('a shared mailbox with sign-in blocked is OK and skips the person-only checks', () => {
  const d = demoLockouts();
  d.user.value.accountEnabled = false;
  d.exchange.recipient.value[0].RecipientTypeDetails = 'SharedMailbox';
  const view = buildLockouts(d, { ...who, type: 'SharedMailbox' });
  assert.equal(find(view, 'Account enabled').status, 'ok');
  assert.match(find(view, 'Account enabled').detail, /^Sign-in is blocked, as Microsoft recommends for a shared mailbox\./);
  for (const c of ['Recent sign-ins stopped', 'Background sign-ins', 'Sign-in sessions revoked', 'Password expiry', 'Exchange Online licence', 'MFA and password reset']) assert.equal(find(view, c), undefined, c);
  assert.equal(find(view, 'Mailbox full').status, 'ok', 'mailbox checks still run');
  assert.deepEqual(view.kind, { type: 'SharedMailbox', signsIn: false, mailbox: true });
  // A room mailbox a Teams Rooms device signs in as: its sign-ins matter.
  d.user.value.accountEnabled = true;
  d.exchange.recipient.value[0].RecipientTypeDetails = 'RoomMailbox';
  const room = buildLockouts(d, { ...who, type: 'RoomMailbox' });
  assert.match(find(room, 'Account enabled').detail, /^Sign-in is allowed\. Microsoft recommends blocking sign-in for a room mailbox/);
  assert.ok(find(room, 'Recent sign-ins stopped'));
  assert.ok(find(room, 'Password expiry'));
  assert.equal(find(room, 'Exchange Online licence'), undefined, 'a resource mailbox needs no licence');
  assert.match(find(room, 'Mailbox full').fix.url, /\/#\/resources\/:\/ResourceDetails\//);
});

test('a mail user has no mailbox here, so the mailbox checks say NOT USED', () => {
  const d = demoLockouts();
  d.exchange = { recipient: ok([{ RecipientTypeDetails: 'MailUser', PrimarySmtpAddress: 'megan.bowen@contoso.com' }]), restricted: ok([]) };
  const view = buildLockouts(d, { ...who, type: 'MailUser', kind: 'mailuser' });
  // A mail user sends through this organization, so it can be restricted: that check still runs.
  assert.equal(find(view, 'Restricted from sending').status, 'ok');
  for (const c of ['Email apps allowed', 'Mailbox full', 'Email apps quarantined']) {
    assert.equal(find(view, c).status, 'none', c);
    assert.equal(find(view, c).detail, 'A mail user has no Exchange Online mailbox here, so this does not apply.');
  }
  for (const c of ['Exchange Web Services', 'Exchange Online licence', 'New phones and tablets', 'Remote wipe']) assert.equal(find(view, c), undefined, c);
  assert.ok(find(view, 'Recent sign-ins stopped'), 'a mail user still signs in');
  assert.equal(view.kind.mailbox, false);
});

test('the restricted senders list is matched on every address, not only the UPN', () => {
  const d = demoLockouts();
  d.user.value.proxyAddresses = ['SMTP:mb@contoso.com'];
  d.user.value.mail = 'mb@contoso.com';
  d.exchange.restricted = ok([{ SenderAddress: 'MB@contoso.com', Reason: 'OutboundSpamLast24Hours', CreatedDatetime: '2026-11-27T10:00:00Z' }]);
  const r = find(buildLockouts(d, { ...who, primary: 'mb@contoso.com' }), 'Restricted from sending');
  assert.equal(r.status, 'blocked');
  assert.match(r.detail, /OutboundSpamLast24Hours, since 2026-11-27 10:00 UTC/);
  d.exchange.restricted = ok([]);
  d.exchangeOrg.orgRestricted = ok([{ SenderAddress: 'mb@contoso.com', Reason: 'x' }, { SenderAddress: 'adele.vance@contoso.com', Reason: 'OutboundSpamLast24Hours', CreatedDatetime: '2026-11-27T10:00:00Z' }]);
  const t = table(buildLockouts(d, { ...who, primary: 'mb@contoso.com' }), 'People restricted');
  assert.deepEqual(t.rows, [['adele.vance@contoso.com', 'OutboundSpamLast24Hours', 'Direct report of Megan Bowen', '2026-11-27T10:00:00Z']], 'the person is not listed among the others');
});

// ---------- Account

test('isolation, restricted senders, a full mailbox and a disabled account are BLOCKED', () => {
  const d = demoLockouts();
  d.user.value.accountEnabled = false;
  d.devicesMine.value[0].MitigationStatus = '{"isolated":true}';
  d.exchange.restricted.value = [{ SenderAddress: who.primary, Reason: 'OutboundSpamLast24Hours', CreatedDatetime: '2026-11-27T10:00:00Z' }];
  d.exchange.quota.value = [{ TotalItemSize: '50 GB (53,687,091,200 bytes)', ProhibitSendQuota: '49 GB (52,613,349,376 bytes)', ProhibitSendReceiveQuota: '50 GB (53,687,091,200 bytes)' }];
  const view = buildLockouts(d, who);
  for (const c of ['Account enabled', 'Defender for Endpoint', 'Restricted from sending', 'Mailbox full']) assert.equal(find(view, c).status, 'blocked', c);
  assert.match(find(view, 'Defender for Endpoint').detail, /^megan-lt\.contoso\.com: Isolated\./);
  assert.match(find(view, 'Mailbox full').detail, /can neither send nor receive/);
  assert.equal(find(view, 'MFA and password reset registration'), undefined, 'Entra has no registration record for a disabled account');
  d.user.value.onPremisesSyncEnabled = true;
  assert.match(find(buildLockouts(d, who), 'Account enabled').detail, /enable it there and wait for the next sync/);
  assert.equal(sizeBytes('Unlimited'), Infinity);
  assert.equal(sizeBytes('1.2 GB (1,288,490,188 bytes)'), 1288490188);
  assert.ok(Number.isNaN(sizeBytes('')));
});

test('user risk: high or confirmed compromised blocks; no self-service reset is said out loud', () => {
  const d = demoLockouts();
  d.risk = ok({ id: MEGAN, riskLevel: 'high', riskState: 'atRisk' });
  assert.equal(find(buildLockouts(d, who), 'Identity Protection').status, 'blocked');
  d.risk = ok({ riskLevel: 'medium', riskState: 'atRisk' });
  d.registration.value.isSsprCapable = false;
  const r = find(buildLockouts(d, who), 'Identity Protection');
  assert.equal(r.status, 'warn');
  assert.match(r.detail, /cannot reset their own password/);
  d.risk = ok({ riskLevel: 'high', riskState: 'confirmedCompromised' });
  assert.equal(find(buildLockouts(d, who), 'Identity Protection').status, 'blocked');
  d.risk = ok(null);
  assert.equal(find(buildLockouts(d, who), 'Identity Protection').detail, 'No user risk is recorded.');
});

test('MFA registration: none registered is a CHECK; no record yet is COULD NOT READ', () => {
  const d = demoLockouts();
  assert.equal(find(buildLockouts(d, who), 'MFA and password reset').detail, 'MFA methods: Microsoft Authenticator (push), mobile phone (text or call). They can reset their own password.');
  d.registration = ok({ isMfaCapable: false, isSsprCapable: false, isSsprEnabled: true, methodsRegistered: ['email'] });
  const none = find(buildLockouts(d, who), 'MFA and password reset');
  assert.equal(none.status, 'warn');
  assert.match(none.detail, /\(registered: email \(password reset only\)\)/);
  assert.match(none.detail, /Temporary Access Pass/);
  d.registration = ok(null);
  const missing = find(buildLockouts(d, who), 'MFA and password reset');
  assert.equal(missing.status, 'unknown');
  assert.match(missing.detail, /36 hours/);
  d.registration = { ok: false, authorized: false, licensed: false, label: 'Not licensed', message: 'This needs Microsoft Entra ID P1 or P2.' };
  const unlicensed = find(buildLockouts(d, who), 'MFA and password reset');
  assert.equal(unlicensed.status, 'unknown');
  assert.equal(unlicensed.refusal.licensed, false);
  delete d.registration;
  assert.equal(find(buildLockouts(d, who), 'MFA and password reset'), undefined);
});

test('revoked sign-in sessions in the last 7 days are a CHECK', () => {
  const d = demoLockouts();
  d.userExtra.value.signInSessionsValidFromDateTime = '2026-11-26T08:00:00Z';
  d.userExtra.value.lastPasswordChangeDateTime = '2026-11-26T08:03:00Z';
  const r = find(buildLockouts(d, who), 'Sign-in sessions revoked');
  assert.equal(r.status, 'warn');
  assert.match(r.detail, /^Sign-in sessions were revoked on 2026-11-26 08:00 UTC, at the same time the password was last changed\./);
  d.userExtra.value.signInSessionsValidFromDateTime = '2026-10-01T08:00:00Z';
  assert.equal(find(buildLockouts(d, who), 'Sign-in sessions revoked').detail, 'Not in the last 7 days (last: 2026-10-01).');
  d.userExtra = refused('no');
  assert.equal(find(buildLockouts(d, who), 'Sign-in sessions revoked'), undefined);
  assert.equal(find(buildLockouts(d, who), 'Password expiry').status, 'unknown');
});

test('password expiry follows the domain policy, sync and the never-expire flag', () => {
  const base = () => { const d = demoLockouts(); d.readAt = '2026-11-28T12:00:00Z'; d.domain = ok({ id: 'contoso.com', passwordValidityPeriodInDays: 90 }); return d; };
  const pw = d => find(buildLockouts(d, who), 'Password expiry');
  let d = base();
  d.userExtra.value.lastPasswordChangeDateTime = at(d.readAt, -100);
  assert.equal(pw(d).status, 'warn');
  assert.match(pw(d).detail, /^The password expired on 2026-11-18 \(90-day policy, last changed 2026-08-20\)\. Apps already signed in keep working/);
  d.userExtra.value.lastPasswordChangeDateTime = at(d.readAt, -80);
  assert.equal(pw(d).status, 'warn');
  assert.match(pw(d).detail, /, in 10 days\.$/);
  d.userExtra.value.lastPasswordChangeDateTime = at(d.readAt, -10);
  assert.equal(pw(d).status, 'ok');
  d.userExtra.value.passwordPolicies = 'DisablePasswordExpiration';
  assert.equal(pw(d).detail, 'Set never to expire for this user.');
  d = base();
  d.user.value.onPremisesSyncEnabled = true;
  assert.match(pw(d).detail, /on-premises Active Directory/);
  d = base();
  d.passwordProfile = ok({ passwordProfile: { forceChangePasswordNextSignIn: true } });
  assert.equal(pw(d).status, 'warn');
  assert.match(pw(d).detail, /must change it at the next sign-in/);
  d = base();
  d.domain = ok({ id: 'contoso.com', passwordValidityPeriodInDays: null });
  assert.equal(pw(d).status, 'ok');
  assert.match(pw(d).detail, /no password expiry set\. Microsoft documents 90 days for that case on older tenants and never expire for tenants created since 2021/);
  d.domain = ok({ id: 'contoso.com', passwordValidityPeriodInDays: 2147483647 });
  assert.equal(pw(d).detail, 'Passwords in contoso.com never expire.');
  d.domain = refused('Not authorized. This needs Domain.Read.All.');
  assert.equal(pw(d).status, 'unknown');
  // A missing passwordProfile is unknown, never "must change".
  d = base();
  d.passwordProfile = ok({ id: MEGAN });
  d.userExtra.value.lastPasswordChangeDateTime = at(d.readAt, -10);
  assert.equal(pw(d).status, 'ok');
});

test('the Exchange Online licence: a mailbox plan that is on, under a live subscription', () => {
  const lic = d => find(buildLockouts(d, who), 'Exchange Online licence');
  let d = demoLockouts();
  d.licenses.value[0].servicePlans = [{ servicePlanName: 'EXCHANGE_S_FOUNDATION', provisioningStatus: 'Success' }];
  assert.equal(lic(d).status, 'blocked', 'Exchange Foundation gives no mailbox');
  assert.match(lic(d).detail, /^No licence with an Exchange Online mailbox is assigned/);
  d = demoLockouts();
  d.licenses.value[0].servicePlans[0].provisioningStatus = 'Disabled';
  assert.equal(lic(d).status, 'blocked');
  assert.match(lic(d).detail, /^EXCHANGE_S_ENTERPRISE in SPE_E5 is turned off for this user\./);
  d.licenses.value[0].servicePlans[0].provisioningStatus = 'PendingProvisioning';
  assert.equal(lic(d).status, 'warn');
  d = demoLockouts();
  d.skus.value[0].capabilityStatus = 'Suspended';
  assert.equal(lic(d).status, 'blocked');
  assert.match(lic(d).detail, /SPE_E5 \(Suspended\) is no longer active/);
  d.skus.value[0].capabilityStatus = 'Warning';
  assert.equal(lic(d).status, 'warn');
  assert.match(lic(d).detail, /grace period/);
  d = demoLockouts();
  d.userExtra.value.licenseAssignmentStates = [{ skuId: d.skus.value[0].skuId, state: 'Error', error: 'CountViolation', assignedByGroup: 'g1' }];
  assert.equal(lic(d).status, 'warn');
  assert.match(lic(d).detail, /SPE_E5 \(no licences left to assign, assigned by a group\)/);
  d = demoLockouts();
  d.licenses.value[0].servicePlans[0].servicePlanName = 'EXCHANGE_S_DESKLESS';
  assert.equal(lic(d).status, 'ok', 'Exchange Online Kiosk is a mailbox plan');
  d.licenses = refused('no');
  assert.equal(lic(d).status, 'unknown');
  delete d.licenses;
  assert.equal(lic(d), undefined);
});

test('containment: a block in the last 24 hours is BLOCKED, an older one is CHECK, held quarantine is CHECK', () => {
  const d = demoLockouts();
  d.readAt = '2026-11-28T12:00:00Z';
  d.containedHunt = ok([{ ActionType: 'ContainedUserLogonBlocked', SourceUserName: 'megan.bowen', SourceUserDomainName: 'CONTOSO', Events: 3, Last: '2026-11-28T09:00:00Z', Devices: ['fs01'] }]);
  const now = find(buildLockouts(d, who), 'Contained by automatic');
  assert.equal(now.status, 'blocked');
  assert.match(now.detail, /ContainedUserLogonBlocked x3, last at 2026-11-28 09:00 UTC/);
  assert.match(now.detail, /within five days/);
  d.containedHunt.value[0].Last = '2026-11-20T09:00:00Z';
  assert.equal(find(buildLockouts(d, who), 'Contained by automatic').status, 'warn');
  // Matched on the SID when Defender has one: the same name in another domain is someone else.
  d.containedHunt = ok([{ ActionType: 'ContainedUserLogonBlocked', SourceUserSid: ADELE_SID, SourceUserName: 'megan.bowen', SourceUserDomainName: 'FABRIKAM', Events: 1, Last: '2026-11-28T09:00:00Z', Devices: [] }]);
  const view = buildLockouts(d, who);
  assert.equal(find(view, 'Contained by automatic').status, 'ok');
  assert.deepEqual(table(view, 'Accounts contained').rows[0].slice(0, 5), ['FABRIKAM\\megan.bowen', 'ContainedUserLogonBlocked', 1, '', 'Direct report of Megan Bowen']);
  const q = ok([{ Subject: 'a', ReleaseStatus: 'NotReleased' }, { Subject: 'b', ReleaseStatus: 'Released' }]);
  const held = find(buildLockouts(d, who, q), 'Email held in quarantine');
  assert.equal(held.status, 'warn');
  assert.match(held.detail, /^1 message is held/);
  assert.equal(find(buildLockouts(d, who), 'Email held in quarantine'), undefined, 'quarantine not read: not shown');
  assert.equal(find(buildLockouts(d, who, refused('no')), 'Email held in quarantine').status, 'unknown');
});

test('Microsoft service incidents on sign-in and mail services are a CHECK', () => {
  const d = demoLockouts();
  d.health = ok([{ id: 'EX123', title: 'Users cannot connect', service: 'Exchange Online', classification: 'incident', isResolved: false }, { id: 'MO9', title: 'Slow', service: 'Microsoft Teams', classification: 'incident', isResolved: false }, { id: 'EX2', title: 'Delays', service: 'Exchange Online', classification: 'advisory', isResolved: false }]);
  const h = find(buildLockouts(d, who), 'Microsoft service incidents');
  assert.equal(h.status, 'warn');
  assert.match(h.detail, /1 open incident on services sign-in and mail depend on: Exchange Online: Users cannot connect \(EX123\)/);
  d.health = ok([{ id: 'EX2', service: 'Exchange Online', classification: 'advisory', isResolved: false }]);
  assert.equal(find(buildLockouts(d, who), 'Microsoft service incidents').detail, 'No open incident; 1 advisory on Exchange Online, Microsoft Entra or Intune.');
});

// ---------- Email

test('Exchange Web Services: what Microsoft changed on 1 October 2026, and the allow list that also covers Outlook mobile', () => {
  const ews = (d, w = who) => find(buildLockouts(d, w), 'Exchange Web Services');
  let d = demoLockouts();
  assert.equal(ews(d).status, 'ok');
  assert.match(ews(d).detail, /^The organization's EWS setting is blank, which Exchange treats as on\./);
  d.exchange.orgConfig.value[0].EwsEnabled = false;
  assert.equal(ews(d).status, 'warn', 'EWS off limits some apps; it is not a lockout for Outlook');
  assert.match(ews(d).detail, /off for the whole organization \(EwsEnabled is False\).*Since 1 October 2026/);
  assert.match(ews(d).detail, /Apple Mail/);
  d = demoLockouts();
  d.exchange.cas.value[0].EwsEnabled = false;
  assert.equal(ews(d).status, 'warn');
  assert.match(ews(d).detail, /^EWS is off for this mailbox/);
  d = demoLockouts();
  d.exchange.orgConfig.value[0] = { ...d.exchange.orgConfig.value[0], EwsEnabled: true, EwsAllowedAppIDs: ['aaaaaaaa-0000-4000-8000-0000000000a1', 'aaaaaaaa-0000-4000-8000-0000000000a2'] };
  assert.match(ews(d).detail, /^EWS is on for this organization, for the 2 apps on its allowed app ID list; other apps are blocked\./);
  // A user agent allow list also applies to REST: Outlook mobile needs Outlook-iOS/* and Outlook-Android/*.
  d.exchange.orgConfig.value[0].EwsApplicationAccessPolicy = 'EnforceAllowList';
  d.exchange.orgConfig.value[0].EwsAllowList = ['MyApp/*'];
  assert.equal(ews(d).status, 'blocked', 'this person syncs Outlook for iOS (ClientType Outlook)');
  assert.match(ews(d).detail, /no entry for Outlook for iOS and Android/);
  d.exchange.orgConfig.value[0].EwsAllowList = ['MyApp/*', 'Outlook-iOS/*', 'Outlook-Android/*'];
  assert.equal(ews(d).status, 'warn');
  d.exchange.orgConfig.value[0].EwsAllowList = ['MyApp/*'];
  d.exchange.devices.value = d.exchange.devices.value.filter(x => x.ClientType !== 'Outlook');
  assert.equal(ews(d).status, 'warn', 'no Outlook mobile here: something to check, not a lockout');
  d = demoLockouts();
  d.exchange.orgConfig.value[0].EwsApplicationAccessPolicy = 'EnforceBlockList';
  d.exchange.orgConfig.value[0].EwsBlockList = ['BadApp/*'];
  assert.match(ews(d).detail, /^Apps on the EWS block list cannot connect: BadApp\/\*\./);
  d = demoLockouts();
  d.exchange.orgConfig = refused('Not authorized.');
  assert.equal(ews(d).status, 'unknown');
  d = demoLockouts();
  d.readAt = '2027-04-02T00:00:00Z';
  assert.match(ews(d).detail, /^Microsoft turned EWS off for every organization on 1 April 2027\./);
});

test('turned-off mail apps, older protocols and quotas', () => {
  const d = demoLockouts();
  d.exchange.cas.value[0].OWAEnabled = false;
  d.exchange.cas.value[0].ActiveSyncEnabled = 'False';
  const apps = find(buildLockouts(d, who), 'Email apps allowed');
  assert.equal(apps.status, 'blocked');
  assert.equal(apps.detail, 'Turned off for this mailbox: Outlook on the web and the new Outlook for Windows, Exchange ActiveSync (phone mail apps).');
  const blank = demoLockouts();
  blank.exchange.cas.value[0].OneWinNativeOutlookEnabled = null;
  assert.equal(find(buildLockouts(blank, who), 'Email apps allowed').status, 'ok', 'a blank OneWinNativeOutlookEnabled means on');
  const smtp = demoLockouts();
  smtp.exchange.cas.value[0].SmtpClientAuthenticationDisabled = false;
  assert.match(find(buildLockouts(smtp, who), 'Older mail apps').detail, /^POP off, IMAP off, SMTP AUTH on\. .*Security defaults/, 'the mailbox setting wins over the organization');
  assert.equal(find(buildLockouts(demoLockouts(), who), 'Older mail apps').detail, 'POP off, IMAP off, SMTP AUTH off (organization setting). Outlook does not use these; a scanner, printer or older mail app that does cannot connect while its protocol is off.');
  const q = demoLockouts();
  q.exchange.quota.value[0].TotalDeletedItemSize = '30 GB (32,212,254,720 bytes)';
  assert.equal(find(buildLockouts(q, who), 'Recoverable Items full').status, 'blocked');
  q.exchange.quota.value[0] = { ...q.exchange.quota.value[0], ArchiveStatus: 'Active', ArchiveSize: '100 GB (107,374,182,400 bytes)', ArchiveQuota: '100 GB (107,374,182,400 bytes)', AutoExpandingArchiveEnabled: false };
  assert.equal(find(buildLockouts(q, who), 'Archive mailbox full').status, 'blocked');
  q.exchange.quota.value[0].AutoExpandingArchiveEnabled = true;
  assert.equal(find(buildLockouts(q, who), 'Archive mailbox full').status, 'ok');
  // ArchiveStatus can read None for an archive that is on (Learn); HasArchive comes from ArchiveGuid and ArchiveDatabase.
  q.exchange.quota.value[0] = { ...q.exchange.quota.value[0], ArchiveStatus: 'None', HasArchive: true, AutoExpandingArchiveEnabled: false };
  assert.equal(find(buildLockouts(q, who), 'Archive mailbox full').status, 'blocked');
  q.exchange.quota.value[0].HasArchive = false;
  assert.equal(find(buildLockouts(q, who), 'Archive mailbox full'), undefined);
  q.exchange.quota.value[0].TotalItemSize = '44.5 GB (47,781,511,168 bytes)';
  assert.equal(find(buildLockouts(q, who), 'Mailbox full').status, 'warn', 'over 90% of the send limit');
});

test('mail this person sent that failed in the last 2 days is a CHECK', () => {
  const d = demoLockouts();
  d.exchange.failedOut = ok([{ Received: '2026-11-27T09:00:00Z', RecipientAddress: 'partner@fabrikam.com', Subject: 'Invoice', Status: 'Failed' }]);
  const f = find(buildLockouts(d, who), 'Mail this person sent');
  assert.equal(f.status, 'warn');
  assert.match(f.detail, /^1 message failed, latest to partner@fabrikam\.com on 2026-11-27 09:00 UTC \("Invoice"\)/);
  assert.equal(f.fix.url, '#mb-messages');
  delete d.exchange.failedOut;
  assert.equal(find(buildLockouts(d, who), 'Mail this person sent').status, 'unknown', 'a read Exchange did not return is COULD NOT READ, never left out');
});

// ---------- Phones

test('phone mail apps: the mailbox blocked list, device access rules and remote wipes', () => {
  const d = demoLockouts();
  d.exchange.cas.value[0].ActiveSyncBlockedDeviceIDs = ['out01'];
  d.exchange.rules = ok([{ Name: 'Block Pixel 9', Characteristic: 'DeviceModel', QueryString: 'Pixel 9', AccessLevel: 'Block' }]);
  let view = buildLockouts(d, who);
  const stuck = find(view, 'Email apps quarantined');
  assert.match(stuck.detail, /^2 of 2 phone or tablet mail apps cannot sync: Megan's Pixel \(EAS, Quarantined, Global, rule Block Pixel 9\); Megan's iPhone \(Outlook, on this mailbox's blocked device list, Global\)\.$/);
  assert.match(find(view, 'New phones and tablets').detail, /Block DeviceModel "Pixel 9"/);
  assert.equal(view.areas[2].tables[0].rows[1][4], 'Blocked (mailbox list)');
  d.exchange.stats.value[0].DeviceWipeSentTime = '2026-11-27T08:00:00Z';
  view = buildLockouts(d, who);
  assert.equal(find(view, 'Remote wipe').status, 'blocked');
  assert.match(find(view, 'Remote wipe').detail, /^Megan's Pixel: full wipe sent 2026-11-27 08:00 UTC, not confirmed by the device yet/);
  d.exchange.stats.value[0].DeviceWipeAckTime = '2026-11-27T08:05:00Z';
  assert.equal(find(buildLockouts(d, who), 'Remote wipe').status, 'ok');
  // Exchange Online does not always learn that a wipe finished: an old one, or one known only from Status, is a CHECK.
  d.exchange.stats.value[0] = { ...d.exchange.stats.value[0], DeviceWipeSentTime: '2026-09-01T08:00:00Z', DeviceWipeAckTime: '' };
  assert.equal(find(buildLockouts(d, who), 'Remote wipe').status, 'warn');
  assert.match(find(buildLockouts(d, who), 'Remote wipe').detail, /^Megan's Pixel: full wipe sent 2026-09-01\. Exchange Online does not always learn/);
  d.exchange.stats.value[0] = { DeviceId: 'EAS01', DeviceFriendlyName: "Megan's Pixel", Status: 'DeviceWipePending' };
  assert.equal(find(buildLockouts(d, who), 'Remote wipe').status, 'warn');
  // Windows Mail can read Blocked and still sync: never counted.
  const wm = demoLockouts();
  wm.exchange.devices.value = [{ FriendlyName: 'Mail', DeviceId: 'WM1', DeviceType: 'UniversalOutlook', ClientType: 'REST', DeviceAccessState: 'Blocked' }];
  wm.exchangeOrg.orgDevices = ok([{ UserDisplayName: 'Alex', DeviceId: 'WM2', DeviceType: 'UniversalOutlook', DeviceAccessState: 'Blocked' }]);
  const wv = buildLockouts(wm, who);
  assert.equal(find(wv, 'Email apps quarantined').status, 'ok');
  assert.match(wv.areas[2].tables[0].rows[0][4], /Windows Mail: not governed/);
  assert.equal(table(wv, 'Phone mail apps').rows.length, 0);
  assert.deepEqual(pendingWipe({ AccountOnlyDeviceWipeRequestTime: '2026-11-27T08:00:00Z' }).wipeKind, 'account-only wipe');
  assert.equal(pendingWipe({ DeviceWipeSentTime: '2026-11-27T08:00:00Z', DeviceWipeAckTime: '2026-11-27T07:00:00Z' }).wipeKind, 'full wipe', 'an older acknowledgement does not count');
  assert.equal(pendingWipe({ Status: 'DeviceOk' }), null);
  assert.equal(pendingWipe({}), null);
});

test('Intune app protection and Exchange access on managed devices', () => {
  const d = demoLockouts();
  d.apps.value[0].flaggedReasons = ['rootedDevice'];
  d.managed.value[0].exchangeAccessState = 'quarantined';
  d.managed.value[0].exchangeAccessStateReason = 'exchangeMailboxPolicy';
  const view = buildLockouts(d, who);
  assert.equal(find(view, 'Intune app protection').status, 'blocked');
  assert.match(find(view, 'Intune app protection').detail, /Outlook on Megan's iPhone \(running on a rooted or jailbroken device\)/);
  assert.equal(find(view, 'Exchange access Intune reports').status, 'blocked');
  assert.match(find(view, 'Exchange access Intune reports').detail, /MEGAN-LT: Exchange access quarantined \(the mobile device mailbox policy\)/);
});

// ---------- Computers

test('Intune: grace period, not evaluated yet and errors are a CHECK; a pending wipe is BLOCKED', () => {
  const intune = (patch) => { const d = demoLockouts(); Object.assign(d.managed.value[0], patch); return find(buildLockouts(d, who), 'Intune: devices'); };
  assert.equal(intune({ complianceState: 'inGracePeriod', complianceGracePeriodExpirationDateTime: '2026-11-30T00:00:00Z' }).status, 'warn');
  assert.match(intune({ complianceState: 'inGracePeriod', complianceGracePeriodExpirationDateTime: '2026-11-30T00:00:00Z' }).detail, /until 2026-11-30 00:00 UTC/);
  assert.equal(intune({ complianceState: 'unknown' }).status, 'warn');
  assert.equal(intune({ complianceState: 'error' }).status, 'warn');
  assert.equal(intune({ complianceState: 'conflict' }).status, 'warn');
  assert.equal(intune({ complianceState: 'compliant' }).status, 'ok');
  assert.equal(intune({ complianceState: 'compliant', managementState: 'wipePending' }).status, 'blocked');
  assert.equal(intune({ complianceState: 'compliant', deviceActionResults: [{ actionName: 'wipe', actionState: 'pending', startDateTime: '2026-11-27T08:00:00Z' }] }).status, 'blocked');
  assert.equal(intune({ complianceState: 'compliant', deviceActionResults: [{ actionName: 'retire', actionState: 'failed', startDateTime: '2026-11-27T08:00:00Z' }] }).status, 'warn');
  assert.equal(intune({ complianceState: 'compliant', deviceActionResults: [{ actionName: 'syncDevice', actionState: 'pending', startDateTime: '2026-11-27T08:00:00Z' }] }).status, 'ok', 'a sync locks nobody out');
  for (const helps of ['disableLostMode', 'bypassActivationLock', 'recoverPasscode']) assert.equal(intune({ complianceState: 'compliant', deviceActionResults: [{ actionName: helps, actionState: 'pending' }] }).status, 'ok', helps);
  assert.equal(intune({ complianceState: 'compliant', deviceActionResults: [{ actionName: 'remoteLock', actionState: 'active', startDateTime: '2026-11-27T08:00:00Z' }] }).status, 'warn', 'a remote lock: unlock again');
  assert.equal(intune({ complianceState: 'compliant', deviceActionResults: [{ actionName: 'cleanWindowsDevice', actionState: 'pending', startDateTime: '2026-11-27T08:00:00Z' }] }).status, 'blocked', 'Fresh Start');
  assert.equal(intune({ complianceState: 'compliant', managementState: 'discovered' }).status, 'warn');
  assert.match(intune({ complianceState: 'compliant', managementState: 'retirePending' }).detail, /Retire pending, so company data is removed when it next checks in \(last check-in 2026-11-27\)/);
  assert.match(intune({ complianceState: 'error' }).detail, /seven days/);
  assert.match(intune({ jailBroken: 'True' }).detail, /jailbroken or rooted/);
  // The table uses the words and columns of Intune > Devices > All devices (Device state is a Columns picker column).
  const t = buildLockouts(demoLockouts(), who).areas.flatMap(a => a.tables).find(x => x.title === 'Intune devices');
  assert.deepEqual(t.headers, ['Device name', 'Ownership', 'Compliance', 'OS', 'OS version', 'Last check-in', 'Device state', 'Device actions']);
  assert.deepEqual([t.rows[0][1], t.rows[0][2], t.rows[0][6]], ['Corporate', 'Not compliant', 'Managed']);
  const d = demoLockouts();
  d.managed = ok([]);
  assert.equal(find(buildLockouts(d, who), 'Intune: devices').status, 'none');
});

test('a disabled Entra device used in the last 30 days is BLOCKED; one unused for longer is a CHECK', () => {
  const d = demoLockouts();
  d.readAt = '2026-11-28T12:00:00Z';
  d.owned.value[0].accountEnabled = false;
  d.owned.value[0].approximateLastSignInDateTime = at(d.readAt, -5);
  assert.equal(find(buildLockouts(d, who), 'Microsoft Entra devices').status, 'blocked');
  d.owned.value[0].approximateLastSignInDateTime = at(d.readAt, -60);
  const stale = find(buildLockouts(d, who), 'Microsoft Entra devices');
  assert.equal(stale.status, 'warn');
  assert.match(stale.detail, /probably retired/);
  const t = buildLockouts(d, who).areas[3].tables.find(x => x.title === 'Microsoft Entra devices');
  assert.deepEqual(t.rows.map(r => r[3]), ['Microsoft Entra joined', 'Microsoft Entra registered']);
  assert.match(t.links[0], /DeviceDetailsMenuBlade\/~\/Properties\/objectId\/e1\/deviceId\/|DevicesMenuBlade/);
});

test('Windows sign-in failures and Active Directory lockouts', () => {
  const d = demoLockouts();
  d.logonFailures = ok([{ DeviceId: 'mde01', DeviceName: 'megan-lt', Failures: 7, Last: '2026-11-27T08:00:00Z', Reasons: ['InvalidUserNameOrPassword'], LogonTypes: ['Interactive'] }]);
  const lf = find(buildLockouts(d, who), 'Windows sign-in failures');
  assert.equal(lf.status, 'warn');
  assert.match(lf.detail, /^7 failed Windows sign-ins on megan-lt \(7, last 2026-11-27 08:00 UTC: InvalidUserNameOrPassword\)/);
  d.directoryEvents = ok([{ ActionType: 'Account locked out', Events: 2, Last: '2026-11-27T08:00:00Z' }]);
  assert.equal(find(buildLockouts(d, who), 'On-premises Active Directory').status, 'warn');
  d.directoryEvents = { ok: false, authorized: true, label: 'Could not read', message: "Failed to resolve table expression named 'IdentityDirectoryEvents'" };
  const mdi = find(buildLockouts(d, who), 'On-premises Active Directory');
  assert.equal(mdi.status, 'unknown', 'no Defender for Identity: Ex360 cannot see Active Directory, so it has no answer');
  assert.equal(mdi.refusal.licensed, false);
  // An unlock or a re-enable is not a lockout.
  d.directoryEvents = ok([{ ActionType: 'Account Locked Changed', Events: 1, Last: '2026-11-27T08:00:00Z', AdditionalFields: { 'FROM Account Locked': 'True', 'TO Account Locked': 'False' } }]);
  assert.equal(find(buildLockouts(d, who), 'On-premises Active Directory').status, 'ok');
  d.directoryEvents = ok([{ ActionType: 'Account Locked Changed', Events: 1, Last: '2026-11-27T08:00:00Z', AdditionalFields: { 'FROM Account Locked': 'False', 'TO Account Locked': 'True' } }]);
  assert.equal(find(buildLockouts(d, who), 'On-premises Active Directory').status, 'warn');
  d.directoryEvents = refused('Not authorized.');
  assert.equal(find(buildLockouts(d, who), 'On-premises Active Directory').status, 'unknown');
  d.directoryEvents = ok([]);
  assert.equal(find(buildLockouts(d, who), 'On-premises Active Directory').status, 'ok');
});

test('long organization lists say there are more, and the headline shows a plus', () => {
  const d = demoLockouts();
  d.devicesOrg = ok(Array.from({ length: 201 }, (_, i) => ({ DeviceId: `d${i}`, DeviceName: `pc${i}`, MitigationStatus: 'Isolated', LoggedOnUsers: '[]' })));
  d.orgNoncompliant = { ok: true, value: d.orgNoncompliant.value, truncated: true };
  const view = buildLockouts(d, who);
  const iso = table(view, 'Devices isolated');
  assert.equal(iso.rows.length, 200);
  assert.match(iso.note, /^Defender returned its first 201 devices.*The list goes on/);
  assert.equal(table(view, 'Intune devices that are not compliant').note, 'Only the first 2 noncompliant devices were read. Open Intune for the full list.');
  d.exchangeOrg.orgRestricted = ok(Array.from({ length: 201 }, (_, i) => ({ SenderAddress: `s${i}@contoso.com`, Reason: 'OutboundSpamLast24Hours' })));
  const restricted = table(buildLockouts(d, who), 'People restricted');
  assert.equal(restricted.rows.length, 200);
  assert.match(restricted.note, /^More than 200/);
  d.exchangeOrg.orgRestricted = ok(Array.from({ length: 200 }, (_, i) => ({ SenderAddress: `s${i}@contoso.com`, Reason: 'x' })));
  assert.equal(table(buildLockouts(d, who), 'People restricted').note, '', 'exactly 200 is the whole list');
  assert.equal(view.responsible.truncated, true);
  assert.match(responsibleHeadline(view.responsible), /^Other people's lockouts: \d+\+ items in \d+ lists$/);
});

// ---------- Exchange answers

test('an Exchange cmdlet missing from the admin\'s roles is Not authorized and names the cmdlet', () => {
  const r = exoPart({ name: 'restricted', ok: false, error: "The term 'Get-BlockedSenderAddress' is not recognized as a name of a cmdlet, function, script file, or executable program." });
  assert.equal(r.authorized, false);
  assert.equal(r.label, 'Not authorized');
  assert.equal(r.cmdlet, 'Get-BlockedSenderAddress');
  assert.match(r.message, /Get-ManagementRole -Cmdlet Get-BlockedSenderAddress/);
  assert.equal(exoPart({ ok: false, error: "The term 'Get-MobileDevice' is not recognized as the name of a cmdlet" }).cmdlet, 'Get-MobileDevice');
  assert.equal(exoPart({ ok: false, error: 'Access denied. The user is not authorized.' }).authorized, false);
  assert.deepEqual(exoPart({ ok: false, error: "The operation couldn't be performed because object 'x' couldn't be found." }), { ok: false, authorized: true, label: 'Could not read', message: "The operation couldn't be performed because object 'x' couldn't be found." });
  assert.deepEqual(exoPart({ ok: true, value: null }), { ok: true, value: [] });
  assert.equal(exoParts(null), null);
  assert.deepEqual(exoParts({ ok: false, authorized: false, message: 'Sign in to Exchange Online.' }), { error: { ok: false, authorized: false, message: 'Sign in to Exchange Online.', label: 'Not authorized' } });
  const parts = exoParts({ ok: true, commands: [{ name: 'cas', ok: true, value: [{ OWAEnabled: true }] }, { name: 'quota', ok: false, error: 'boom' }] });
  assert.deepEqual(Object.keys(parts), ['cas', 'quota']);
  assert.equal(parts.quota.label, 'Could not read');
});

// ---------- Mail clients and devices

test('Mail clients and devices joins the four sources', () => {
  const v = buildMailClients(demoMailClients(), who);
  assert.equal(v.signIns.length, 3);
  assert.deepEqual(v.usage.apps, ['Outlook for Windows', 'Outlook for mobile', 'Other for mobile', 'Outlook on the web']);
  assert.equal(v.usage.versions['Outlook for Windows'], 'Outlook M365');
  assert.equal(v.usage.versions['Outlook on the web'], 'Undetermined');
  assert.equal(v.usage.versions['POP3 app'], '');
  assert.equal(v.exo.length, 2);
  assert.deepEqual(v.detected[0].mailApps.map(a => [a.displayName, a.kind]), [['Microsoft Outlook', 'mail app'], ['Outlook (new)', 'mail app']]);
  assert.equal(v.mam.length, 1);
  for (const k of ['signInsFailed', 'managedFailed', 'detectedFailed', 'mamFailed', 'exoFailed']) assert.equal(v[k], null, k);
});

test('report names: the setting says whether they are hidden; without it, the report itself tells', () => {
  assert.equal(namesConcealed(ok({ displayConcealedNames: true })), true);
  assert.equal(namesConcealed(ok({ displayConcealedNames: false })), false);
  assert.equal(namesConcealed(refused('no')), null);
  assert.equal(namesConcealed(ok({ displayConcealedNames: 'true' })), null, 'only a real true or false counts');
  assert.equal(looksConcealed([{ 'User Principal Name': '5A1E0C9B' }]), true);
  assert.equal(looksConcealed([{ 'User Principal Name': 'a@contoso.com' }]), false);
  assert.equal(looksConcealed([]), false);
  assert.equal(concealedState(true, []), true);
  assert.equal(concealedState(false, [{ 'User Principal Name': '5A1E0C9B' }]), false, 'the setting wins');
  assert.equal(concealedState(null, []), null, 'no setting and no rows: unknown');
  assert.equal(concealedState(null, [{ 'User Principal Name': '5A1E0C9B' }]), true);
  assert.equal(concealedState(null, [{ 'User Principal Name': 'a@contoso.com' }]), false);
  const hidden = buildMailClients({ ...demoMailClients(), usage: ok([{ 'User Principal Name': '5A1E0C9B' }]), concealed: ok({ displayConcealedNames: true }) }, who);
  assert.deepEqual([hidden.usage.missing, hidden.usage.concealed, hidden.usage.settingUnknown], [true, true, false]);
  const shown = buildMailClients({ ...demoMailClients(), usage: ok([]), concealed: ok({ displayConcealedNames: false }) }, who);
  assert.equal(shown.usage.concealed, false);
  const guess = buildMailClients({ ...demoMailClients(), usage: ok([{ 'User Principal Name': '5A1E0C9B' }]), concealed: refused('Not authorized. This needs ReportSettings.Read.All.') }, who);
  assert.deepEqual([guess.usage.concealed, guess.usage.settingUnknown, guess.usage.settingFailed.authorized], [true, true, false]);
});

test('mail apps Intune found are whole app names, never add-ins', () => {
  for (const n of ['Microsoft Outlook', 'Outlook (new)', 'Mozilla Thunderbird (x64 en-US)', 'Apple Mail', 'com.google.android.gm', 'Samsung Email', 'eM Client']) assert.equal(mailAppKind(n), 'mail app', n);
  assert.equal(mailAppKind('Microsoft 365 Apps for enterprise - en-us'), 'includes classic Outlook');
  for (const n of ['Zoom for Outlook', 'Outlook add-in for Teams', 'Mailchimp', 'Notepad++', 'Webex Meetings plug-in', '', null]) assert.equal(mailAppKind(n), '', String(n));
  assert.equal(usageCell('Outlook 2016'), 'Outlook 2016');
  assert.equal(usageCell(' Undetermined '), 'Undetermined');
  for (const v of ['', 'No', 'false', null, undefined]) assert.equal(usageCell(v), '', String(v));
});

test('discovered apps come from the beta relationship Intune uses', () => {
  assert.equal(detectedAppsPath('aaaaaaaa-0000-4000-8000-000000000004'), 'https://graph.microsoft.com/beta/deviceManagement/managedDevices/aaaaaaaa-0000-4000-8000-000000000004?$select=id,deviceName&$expand=detectedApps');
  assert.match(detectedAppsPath('a/b?c'), /managedDevices\/a%2Fb%3Fc\?/);
});

// ---------- Messaging apps

test('Messaging apps reads the three Email apps usage reports', () => {
  const v = buildEmailApps(demoEmailApps('D90'));
  assert.equal(v.period, 'D90');
  assert.equal(v.refreshed, '2026-11-26');
  assert.equal(v.apps.find(a => a.app === 'Outlook on the web').users, 21);
  assert.equal(v.apps.length, 9);
  assert.equal(v.versions.find(a => a.version === 'Outlook M365').users, 16);
  assert.ok(!v.versions.some(a => a.version === 'Report Period'), 'report columns are not versions');
  assert.equal(v.users.find(u => u.upn === 'scanner@contoso.com').apps['SMTP app'], 'Undetermined');
  assert.equal(v.users.find(u => u.upn === 'megan.bowen@contoso.com').apps['Outlook for Windows'], 'Outlook M365');
  assert.equal(v.users.find(u => u.upn === 'megan.bowen@contoso.com').apps['Mail for Mac'], '');
  assert.equal(v.concealed, false);
  assert.equal(v.settingUnknown, false);
  assert.deepEqual(v.failed, { apps: null, versions: null, users: null });
  assert.match(v.portal, /^https:\/\/admin\.cloud\.microsoft\/#\/reportsUsage\/EmailAppsUsage$/);
  const broken = buildEmailApps({ apps: refused('Not authorized. This needs Reports.Read.All.'), versions: ok([]), users: ok([]), concealed: ok({ displayConcealedNames: true }) });
  assert.deepEqual(broken.apps, []);
  assert.equal(broken.failed.apps.authorized, false);
  assert.equal(broken.concealed, true);
});

test('report CSV parsing handles a BOM, quotes and commas', () => {
  const rows = parseCsv('﻿Report Refresh Date,User Principal Name,Display Name\r\n2026-11-26,a@contoso.com,"Vance, Adele"\r\n');
  assert.deepEqual(rows, [{ 'Report Refresh Date': '2026-11-26', 'User Principal Name': 'a@contoso.com', 'Display Name': 'Vance, Adele' }]);
  assert.deepEqual(parseCsv('A,B\n"say ""hi""",2\n'), [{ A: 'say "hi"', B: '2' }]);
  assert.deepEqual(parseCsv(''), []);
});

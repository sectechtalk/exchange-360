// The fixes from the 28 November 2026 review of Lockouts and quarantine: a read that failed or a setting Ex360
// could not see is never OK, and copied commands only carry values Ex360 actually knows.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildLockouts, buildMailClients, buildEmailApps, huntIsolatedQuery } from '../lib/lockouts.js';
import { demoLockouts } from '../lib/demo-lockouts.js';
import { fillUser, portalsFor } from '../lib/portals.js';
import { panePortal } from '../lib/pane-portals.js';

const who = { id: 'aaaaaaaa-0000-4000-8000-000000000001', upn: 'megan.bowen@contoso.com', primary: 'megan.bowen@contoso.com', displayName: 'Megan Bowen', type: 'UserMailbox' };
const ok = value => ({ ok: true, value });
const find = (view, check) => view.areas.flatMap(a => a.items).find(i => i.check.startsWith(check));

test('the OWA mailbox policy can turn the new Outlook for Windows off', () => {
  const d = demoLockouts();
  d.exchange.cas.value[0].OneWinNativeOutlookEnabled = null;
  d.exchange.owaPolicy = ok([{ Name: 'Default', OneWinNativeOutlookEnabled: false }]);
  const f = find(buildLockouts(d, who), 'Email apps allowed');
  assert.equal(f.status, 'blocked');
  assert.match(f.detail, /new Outlook for Windows \(OWA mailbox policy Default\)/);
  d.exchange.owaPolicy = { ok: false, authorized: true, label: 'Could not read', message: 'timeout' };
  assert.equal(find(buildLockouts(d, who), 'Email apps allowed').status, 'unknown');
});

test('EWS turned on with no allowed app IDs is a CHECK', () => {
  const d = demoLockouts();
  d.exchange.orgConfig = ok([{ EwsEnabled: true, EwsAllowedAppIDs: [], EwsAllowedAppIDsRead: true, EwsAllowList: [], EwsBlockList: [] }]);
  assert.equal(find(buildLockouts(d, who), 'Exchange Web Services').status, 'warn');
  d.exchange.orgConfig = ok([{ EwsEnabled: true, EwsAllowedAppIDs: [], EwsAllowedAppIDsRead: false, EwsAllowList: [], EwsBlockList: [] }]);
  assert.equal(find(buildLockouts(d, who), 'Exchange Web Services').status, 'warn', 'the allowed list could not be read');
});

test('a guest has no password here: the home organization manages it', () => {
  const d = demoLockouts();
  d.user.value.userType = 'Guest';
  assert.equal(find(buildLockouts(d, { ...who, type: 'GuestMailUser' }), 'Password expiry').status, 'none');
});

test('a quarantined phone with no sync attempt for over 30 days is a CHECK, not BLOCKED', () => {
  const d = demoLockouts();
  d.exchange.devices = ok([{ DeviceId: 'q1', FriendlyName: 'Old phone', DeviceModel: 'Pixel 4', DeviceOS: 'Android 12', ClientType: 'EAS', DeviceAccessState: 'Quarantined', DeviceAccessStateReason: 'Global', FirstSyncTime: '2024-01-01T00:00:00Z' }]);
  d.exchange.stats = ok([{ DeviceId: 'q1', DeviceFriendlyName: 'Old phone', LastSyncAttemptTime: '2026-08-01T00:00:00Z' }]);
  const f = find(buildLockouts(d, who), 'Email apps quarantined');
  assert.equal(f.status, 'warn');
  assert.match(f.detail, /no sync attempt for over 30 days/);
  d.exchange.stats = ok([{ DeviceId: 'q1', DeviceFriendlyName: 'Old phone', LastSyncAttemptTime: d.readAt }]);
  assert.equal(find(buildLockouts(d, who), 'Email apps quarantined').status, 'blocked');
});

test('a failed recipient read stays visible and failed sent mail is still checked', () => {
  const d = demoLockouts();
  d.exchange.recipient = { ok: false, authorized: true, label: 'Could not read', message: 'timeout' };
  const view = buildLockouts(d, who);
  assert.equal(find(view, 'Recipient type in Exchange Online').status, 'unknown');
  assert.ok(find(view, 'Mail this person sent'));
});

test('isolated devices leave out a MitigationStatus object with nothing set to true', () => {
  assert.match(huntIsolatedQuery(), /not\(MitigationStatus startswith "\{" and MitigationStatus !contains "true"\)/);
});

test('a missing read on Mail clients and Messaging apps is Could not read, never empty', () => {
  const v = buildMailClients({ ok: true }, who);
  assert.equal(v.signInsFailed.label, 'Could not read');
  assert.equal(v.mamFailed.label, 'Could not read');
  const e = buildEmailApps({ ok: true });
  assert.equal(e.failed.users.label, 'Could not read');
});

test('copied commands fill <upn> only with a real sign-in name, escaped for an OData filter', () => {
  const cmd = portalsFor('signins').powershell;
  assert.match(fillUser(cmd, 'megan@contoso.com'), /<upn>/, 'a primary address is not a UPN');
  assert.match(fillUser(cmd, 'megan@contoso.com', "o'brien@contoso.com"), /userPrincipalName eq 'o''brien@contoso\.com'/);
});

test('Lockouts and Mail clients panes open the portal for what they show', () => {
  assert.equal(panePortal('mb-quarantine', 'Account (signing in anywhere)'), 'signins');
  assert.equal(panePortal('mb-quarantine', 'Email on phones and tablets'), 'mobile-devices');
  assert.equal(panePortal('mb-quarantine', 'Computers and other devices'), 'intune-devices');
  assert.equal(panePortal('mb-clients', 'Mail apps Intune found on managed devices'), 'intune-devices');
  assert.ok(portalsFor('intune-devices'));
});

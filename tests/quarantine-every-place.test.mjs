// Owner ask, 2026-11-29: "I want the behavior where it shows every possible place a something about a user can be
// quarantined. I don't want to hunt down EVERY SPOT for a user for quarantine cases."
// Single recipient > Quarantine is the one page: account, email, Teams, files, phones and computers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PAGES } from '../lib/pages.js';
import { everyPlaceApplies } from '../lib/recipient-types.js';
import { buildLockouts, quarantineRowsFor } from '../lib/lockouts.js';
import { demoQuarantine } from '../lib/quarantine.js';
import { panePortal } from '../lib/pane-portals.js';

const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');

test('one Quarantine page under Single recipient; the old Lockouts link opens it', () => {
  const html = read('public/index.html');
  const app = read('public/app.js');
  assert.ok(!PAGES.some(p => p.id === 'mb-lockouts'));
  assert.doesNotMatch(html, /data-view="mb-lockouts"/);
  assert.match(html, /data-view="mb-quarantine"[^>]*>.*Quarantine</);
  assert.match(app, /'mb-lockouts': 'mb-quarantine'/);
  assert.match(app, /'mb-quarantine': \(\) => \(everyPlaceApplies\(recipientKind\(\)\)\.applies \? renderMbLockouts\(\) : renderMbQuarantineMail\(\)\)/);
  assert.match(PAGES.find(p => p.id === 'mb-quarantine').blurb, /Every place/);
});

test('people get every place; groups, contacts and public folders get email held for them, with the reason', () => {
  for (const k of ['mailbox', 'mailuser', '']) assert.equal(everyPlaceApplies(k).applies, true, k);
  for (const k of ['group', 'm365group', 'contact', 'publicfolder']) {
    const v = everyPlaceApplies(k);
    assert.equal(v.applies, false, k);
    assert.ok(v.reason.length > 40);
  }
});

test('the check reads Teams messages and files too, and lists each as its own row', () => {
  const q = demoQuarantine({ recipient: 'megan.bowen@contoso.com', all: true });
  assert.deepEqual(q.commands.map(c => c.name), ['messages', 'teams', 'files']);
  const get = n => q.commands.find(c => c.name === n);
  const view = buildLockouts({}, { primary: 'megan.bowen@contoso.com', upn: 'megan.bowen@contoso.com' }, get('messages'), { teams: get('teams'), files: get('files') });
  const email = view.areas.find(a => a.id === 'email').items;
  const row = c => email.find(i => i.check === c);
  assert.equal(row('Email held in quarantine (30 days)').status, 'warn');
  assert.equal(row('Teams messages held in quarantine (30 days)').status, 'warn');
  assert.match(row('Files held in quarantine (30 days)').detail, /^1 file is held/);
  // A refused read is COULD NOT READ, never OK.
  const refused = buildLockouts({}, { primary: 'a@contoso.com' }, null, { teams: { ok: false, authorized: false, message: 'denied' } });
  assert.equal(refused.areas.find(a => a.id === 'email').items.find(i => i.check.startsWith('Teams')).status, 'unknown');
  // Without the extra reads (the organization page), no Teams or files rows appear.
  const plain = demoQuarantine({ recipient: 'megan.bowen@contoso.com' });
  assert.deepEqual(plain.commands.map(c => c.name), ['messages']);
});

test('files are kept only when they name one of the person\'s addresses', () => {
  const rows = [{ SenderAddress: 'Megan.Bowen@contoso.com' }, { SenderAddress: 'x@contoso.com', RecipientAddress: ['megan.bowen@contoso.com'] }, { SenderAddress: 'adele@contoso.com' }];
  assert.equal(quarantineRowsFor(rows, new Set(['megan.bowen@contoso.com'])).length, 2);
});

test('server reads Teams and files only for the Single recipient check; panes open the matching portal', () => {
  const ps = read('server/Invoke-Ex360Command.ps1');
  assert.match(ps, /if \(\$request\.all -and \$request\.recipient\)/);
  assert.match(ps, /Get-QuarantineMessage -EntityType Teams -RecipientAddress/);
  assert.match(ps, /Get-QuarantineMessage -EntityType SharePointOnline/);
  assert.match(read('server/index.mjs'), /all: url\.searchParams\.get\('all'\) === '1'/);
  assert.match(read('public/app.js'), /&days=30&all=1/);
  assert.equal(panePortal('mb-quarantine', '3 quarantined messages'), 'quarantine-messages');
  assert.equal(panePortal('mb-quarantine', 'Teams messages held in quarantine (30 days)'), 'quarantine-messages');
  assert.equal(panePortal('mb-quarantine', 'Nothing is blocking this person'), 'lockouts');
});

test('every check row carries a Category and a Service, in two columns', async () => {
  const { demoLockouts } = await import('../lib/demo-lockouts.js');
  const { checkCategory } = await import('../lib/lockouts.js');
  const q = demoQuarantine({ recipient: 'megan.bowen@contoso.com', all: true });
  const get = n => q.commands.find(c => c.name === n);
  const view = buildLockouts(demoLockouts(), { primary: 'megan.bowen@contoso.com', upn: 'megan.bowen@contoso.com' }, get('messages'), { teams: get('teams'), files: get('files') });
  const items = view.areas.flatMap(a => a.items);
  for (const i of items) { assert.ok(['Account', 'Email', 'Teams message', 'File', 'Device'].includes(i.category), i.check); assert.ok(i.service, i.check); }
  const by = c => items.find(i => i.check === c);
  assert.deepEqual([by('Teams messages held in quarantine (30 days)').category, by('Teams messages held in quarantine (30 days)').service], ['Teams message', 'Microsoft Teams']);
  assert.deepEqual([by('Files held in quarantine (30 days)').category, by('Files held in quarantine (30 days)').service], ['File', 'OneDrive and SharePoint']);
  assert.deepEqual([by('Email held in quarantine (30 days)').category, by('Email held in quarantine (30 days)').service], ['Email', 'Exchange Online (Outlook)']);
  assert.deepEqual(checkCategory('account', 'Account enabled in Microsoft Entra ID'), { category: 'Account', service: 'Microsoft Entra ID' });
  assert.deepEqual(checkCategory('phone', 'Email apps quarantined or blocked by Exchange'), { category: 'Device', service: 'Exchange Online (Outlook)' });
  assert.deepEqual(checkCategory('computer', 'Defender for Endpoint: isolated or contained devices'), { category: 'Device', service: 'Microsoft Defender for Endpoint' });
  assert.match(read('public/app.js'), /table\(\['Category', 'Service', 'Check', 'Status', 'What Ex360 found', 'Where to fix it'\]/);
});

test('Category, Service and Status get checkbox lists; search and sort stay', async () => {
  const { applyView, columnChoices } = await import('../public/grid.js');
  const rows = [['Account', 'Microsoft Entra ID', 'x', { show: 'B', text: 'BLOCKED', sort: 0 }], ['Email', 'Exchange Online (Outlook)', 'y', { show: 'O', text: 'OK', sort: 3 }], ['Email', 'Microsoft Teams', 'z', { show: 'C', text: 'CHECK', sort: 1 }]];
  assert.deepEqual(columnChoices(rows, 0), [{ value: 'Account', count: 1 }, { value: 'Email', count: 2 }]);
  assert.deepEqual(applyView(rows, { hidden: { 0: new Set(['Email']) } }), [0]);
  assert.deepEqual(applyView(rows, { hidden: { 3: new Set(['OK']) }, filters: { 1: 'micro' } }), [0, 2]);
  assert.deepEqual(applyView(rows, { hidden: { 0: new Set() } }), [0, 1, 2]);
  const app = read('public/app.js');
  assert.match(app, /countLabel: \['check', 'checks'\], choices: \[0, 1, 3\]/);
  const grid = read('public/grid.js');
  assert.match(grid, /'Sort A to Z'.*'Sort Z to A'.*'Search this column'/s);
  assert.match(grid, /text: 'Show only'/);
});

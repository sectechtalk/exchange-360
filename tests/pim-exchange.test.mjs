// Organization > Access and assignments > PIM elevation to Exchange roles (owner request, 2026-12-06).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS, panePortal } from '../lib/pane-portals.js';
import { PIM_EX_PARTS, PIM_EX_STATUS, PIM_EX_STATUS_HEADERS, CONFIRMED, UNCONFIRMED, LEARN_ONLY, ACCEPTED, pimExAllPowerShell } from '../lib/pim-exchange.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

test('the page sits under Exchange Admin Roles and works signed out', () => {
  const page = PAGES.find(p => p.id === 'pim-exchange');
  assert.equal(page.title, 'PIM elevation to Exchange roles');
  assert.equal(page.group, 'Access and assignments');
  const ids = PAGES.map(p => p.id);
  assert.equal(ids.indexOf('pim-exchange'), ids.indexOf('admin-roles') + 1);
  assert.match(read('public/app.js'), /SIGNED_OUT_VIEWS = new Set\(\[[^\]]*'pim-exchange'/);
  assert.match(read('public/app.js'), /'pim-exchange': \(\) => renderPimExchange\(opsCtx\(\)\)/);
  assert.equal(PANE_PORTALS['pim-exchange'], 'pim-groups');
  assert.equal(panePortal('pim-exchange', 'Part 4B: Link to a custom role group or custom role'), 'admin-roles');
});

test('the parts run from a new tenant to removing standing access, each with steps', () => {
  assert.deepEqual(PIM_EX_PARTS.map(p => p.id), ['part0', 'part1', 'part2', 'part3', 'part4a', 'part4b', 'part5', 'part6']);
  for (const part of PIM_EX_PARTS) {
    assert.ok(part.steps.length, part.id);
    for (const s of part.steps) assert.ok(s.text, part.id);
  }
  for (const id of ['part1', 'part2', 'part3', 'part4a', 'part5', 'part6']) assert.ok(PIM_EX_PARTS.find(p => p.id === id).success, id);
});

test('built-in and custom roles both end with Add-RoleGroupMember of the PIM group', () => {
  const ps = pimExAllPowerShell();
  assert.match(ps, /Add-RoleGroupMember -Identity "Recipient Management" -Member "PIM-Exchange Recipient Admins"/);
  assert.match(ps, /New-ManagementRole -Name "Recoverable Items Restore" -Parent "Mailbox Import Export"/);
  assert.match(ps, /New-ManagementScope -Name "Lab Recipients Only"/);
  assert.match(ps, /Remove-RoleGroupMember/);
  for (const part of PIM_EX_PARTS) if (part.steps.some(s => s.code)) assert.ok(ps.includes(`# ---- ${part.title}`), part.id);
});

test('the status table says Exchange handing over the rights was accepted, not observed', () => {
  for (const row of PIM_EX_STATUS) {
    assert.equal(row.length, PIM_EX_STATUS_HEADERS.length);
    assert.ok([CONFIRMED, UNCONFIRMED, LEARN_ONLY, ACCEPTED].includes(row[1]), row[0]);
  }
  const rights = PIM_EX_STATUS.find(r => /gets the Exchange rights/.test(r[0]));
  assert.equal(rights[1], ACCEPTED);
  assert.equal(PIM_EX_STATUS.find(r => /Activation request and approval/.test(r[0]))[1], CONFIRMED);
});

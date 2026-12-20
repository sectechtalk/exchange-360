import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { installNavSections, CHEVRON_HIT } from '../public/nav-sections.js';

// Report 2026-11-29: "The arrow under Recipient won't collapse. It's always expanded."
// Cause 1: the chevron is 6px wide, so a near miss opened the Recipient page (which opens the group) instead of folding it.
// Cause 2: shell.js re-opened the current page's groups every time the app rewrote aria-current.

function pageGroup() {
  const classes = new Set(['nav-item', 'nav-group']);
  const attrs = {};
  const handlers = {};
  const chevron = { getBoundingClientRect: () => ({ left: 220, width: 8.5 }) };
  const group = { tagName: 'A', dataset: { group: 'recipient' }, textContent: 'Recipient', title: '',
    classList: { contains: c => classes.has(c), toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)) },
    setAttribute: (k, v) => { attrs[k] = v; }, getAttribute: k => attrs[k], querySelector: sel => (sel === '.nav-chevron' ? chevron : null),
    addEventListener: (type, fn) => { handlers[type] = fn; }, attrs };
  const childClasses = new Set(['nav-item', 'nav-child']);
  const child = { dataset: { view: 'mb-signins' }, classList: { contains: c => childClasses.has(c), toggle: (c, on) => (on ? childClasses.add(c) : childClasses.delete(c)) }, childClasses };
  group.nextElementSibling = child; child.previousElementSibling = group; child.nextElementSibling = null; group.previousElementSibling = null;
  const nav = { querySelectorAll: sel => (sel === '.nav-group' ? [group] : []), querySelector: () => child };
  const click = clientX => { let prevented = false; handlers.click({ clientX, target: { closest: () => null }, preventDefault: () => { prevented = true; } }); return prevented; };
  return { nav, group, child, click };
}

test('a click a few pixels off the Recipient arrow folds the group instead of opening the page', () => {
  const { nav, group, child, click } = pageGroup();
  installNavSections(nav, null, 'k', { startCollapsed: true });
  assert.equal(group.attrs['aria-expanded'], 'false');
  assert.equal(click(220 - 10), true, 'near the arrow: no navigation');
  assert.equal(group.attrs['aria-expanded'], 'true');
  assert.equal(click(220 - CHEVRON_HIT + 2), true);
  assert.equal(group.attrs['aria-expanded'], 'false');
  assert.ok(child.childClasses.has('nav-group-collapsed'));
  // The name still opens the page (and shows the pages under it).
  assert.equal(click(60), false);
  assert.equal(group.attrs['aria-expanded'], 'true');
  assert.equal(click(60), false);
  assert.equal(group.attrs['aria-expanded'], 'true', 'the name never folds it; only the arrow does');
});

test('the current page opens its group once, not on every aria-current rewrite', () => {
  const shell = readFileSync(new URL('../public/shell.js', import.meta.url), 'utf8');
  assert.match(shell, /if \(!current \|\| current === shown\) return;/);
  assert.match(readFileSync(new URL('../public/styles.css', import.meta.url), 'utf8'), /a\.nav-group \.nav-chevron\{margin-left:12px;margin-right:8px\}/);
});

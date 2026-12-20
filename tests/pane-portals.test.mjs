// Every pane on every page links to its portal page, and report downloads say what they are doing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS, BY_TITLE, panePortal } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');

test('every page has a portal for its panes, and every portal id exists with a link', () => {
  for (const page of PAGES) {
    const id = PANE_PORTALS[page.id];
    assert.ok(id, `${page.id} has no pane portal`);
    assert.ok(portalsFor(id)?.links?.length, `${page.id} -> ${id} has no links`);
  }
  for (const [view, map] of Object.entries(BY_TITLE)) for (const [title, id] of Object.entries(map)) assert.ok(portalsFor(id)?.links?.length, `${view} / ${title} -> ${id}`);
  for (const p of ['eac-home', 'app-consent', 'header-analyzer']) for (const l of portalsFor(p).links) assert.match(l.url, /^https:\/\//);
});

test('pane headings pick the specific portal page', () => {
  assert.equal(panePortal('security', 'Which policy wins'), 'preset-policies');
  assert.equal(panePortal('sec-antispam', 'Anti-spam inbound policies: 1'), 'anti-spam');
  assert.equal(panePortal('sec-antispam', 'Anti-spam outbound policies: 1'), 'outbound-spam');
  assert.equal(panePortal('sec-safelinks', 'Safe Links policies: 1'), 'safe-links');
  assert.equal(panePortal('tabl-spoof', 'Spoofed senders: 2'), 'tabl-spoof');
  assert.equal(panePortal('domains', 'DKIM signing in Exchange Online'), 'dkim');
  assert.equal(panePortal('domains', 'contoso.com'), 'accepted-domains');
  assert.equal(panePortal('mb-policies', 'Transport rules, in priority order'), 'transport-rules');
  assert.equal(panePortal('mb-protocols', 'Authentication policy'), 'auth-policies');
  assert.equal(panePortal('mb-recipient', 'General', 'm365group'), 'groups-m365');
  assert.equal(panePortal('mb-recipient', 'Members', 'group'), 'groups');
  assert.equal(panePortal('mb-recipient', 'General', 'mailbox'), 'mailboxes');
});

test('panel() puts the portal links in a labelled block at the bottom of every pane (owner rule 2026-12-07)', () => {
  const app = read('public/app.js');
  assert.match(app, /const panel = \(\.\.\.kids\) => foldPane\(addPanePortal\(/);
  assert.match(app, /text: `Open in portal: \$\{main\.name\}`/);
  assert.match(app, /el\('div', \{ class: 'pane-portal-label', text: 'Portal links:' \}\)/);
  assert.match(app, /node\.append\(portalLinksBlock\(item\.links\)\)/);
  assert.match(app, /reportPortals\(s\.portals\),\n    main \? portalLinksBlock\(\[main\]\) : null\)\);/);
  // Nothing goes under the heading any more.
  assert.doesNotMatch(app, /anchor\.after\(bar\)|h2'\)\?\.after\(el\('div', \{ class: 'row pane-portal'/);
  assert.match(read('public/styles.css'), /\.panel > \.pane-portal\{order:999;/);
});

test('report downloads show progress, the saved file name, or the error', () => {
  const app = read('public/app.js');
  assert.match(app, /function downloadButton\(label, url, status\)/);
  assert.match(app, /Building the report… \$\{Math\.round/);
  assert.match(app, /Saved \$\{name\}/);
  assert.match(app, /The report was not downloaded: /);
  assert.doesNotMatch(app, /href: `\/api\/report\.(pdf|mhtml)\?/);
});

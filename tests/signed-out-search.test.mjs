// Owner report, 2026-11-30: right after a rebuild, Recipient search said "No recipient matched" for the owner's own name while the
// page showed LIVE. The restart dropped the in-memory sign-in and the server answered from the Contoso sample.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { staleSignIn } from '../lib/session-guard.js';

const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');

test('a page that believes it is signed in treats a sample answer as signed out', () => {
  assert.equal(staleSignIn('/api/mailboxes?q=someone', { source: 'demo', value: [] }, { signedIn: true }), true);
  assert.equal(staleSignIn('/api/org', { source: 'demo' }, { signedIn: true }), true);
  assert.equal(staleSignIn('/api/mailboxes?q=someone', { source: 'live', value: [] }, { signedIn: true }), false, 'a real empty answer stays empty');
  assert.equal(staleSignIn('/api/mailboxes?q=megan&demo=1', { source: 'demo' }, { signedIn: true }), false, 'demo asked for on purpose');
  assert.equal(staleSignIn('/api/mailboxes?q=megan', { source: 'demo' }, { signedIn: true, demo: true }), false, 'demo mode');
  assert.equal(staleSignIn('/api/mailboxes?q=megan', { source: 'demo' }, { signedIn: false }), false, 'already shown as signed out');
});

test('the page applies it to every read and updates the badge and left pane', () => {
  const app = read('public/app.js');
  assert.match(app, /if \(staleSignIn\(path, data, \{ signedIn: state\.session\?\.signedIn, demo: state\.demo \}\)\) \{ noticeSignedOut\(\); return signedOutTrace\(\); \}/);
  assert.match(app, /badge\.textContent = 'SIGNED OUT'/);
  assert.match(app, /renderConnections\(\)/);
});

test('recipient search and recipient read answer Signed out instead of sample data without a sign-in', () => {
  const server = read('server/index.mjs');
  for (const route of ["'/api/mailboxes'", "'/api/mailbox'"]) {
    const at = server.indexOf(`url.pathname === ${route})`);
    const block = server.slice(at, at + 900);
    assert.match(block, /if \(!session && url\.searchParams\.get\('demo'\) !== '1' && process\.env\.EX360_DEMO !== '1'\) return json\(res, 200, signedOutTrace\(\)\);/, route);
  }
});

// New hire > Project setup (owner, 2026-12-05): every 360 app has a New hire section on top with Start here, Project
// setup and Feature requests. Project setup is static, works signed out, and gives the port and the update command.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { PAGES } from '../lib/pages.js';
import { SETUP_LOCAL } from '../public/project-setup-page.js';

const read = p => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('NEW HIRE is the first rail section: Start here, Project setup, Feature requests', () => {
  // The public copy has no Feature requests page (the export drops it), so its New hire section ends at Project setup.
  const hasFeedback = existsSync(new URL('../public/feedback-page.js', import.meta.url));
  const expected = [['start', 'New hire'], ['project-setup', 'New hire'], ...(hasFeedback ? [['feedback', 'New hire']] : [])];
  assert.deepEqual(PAGES.slice(0, expected.length).map(p => [p.id, p.section]), expected);
  const nav = read('public/index.html');
  assert.equal([...nav.matchAll(/data-section="([a-z-]+)"/g)][0][1], 'new-hire');
});

test('Project setup: routed, signed-out, port 8360 and the update command', () => {
  const app = read('public/app.js');
  assert.match(app, /'project-setup': \(\) => import\('\.\/project-setup-page\.js'\)/);
  assert.match(app, /SIGNED_OUT_VIEWS = new Set\(\['setup', 'start', 'project-setup',/);
  const text = SETUP_LOCAL.flat().join('\n');
  assert.match(text, /http:\/\/localhost:8360/);
  assert.match(text, /git pull; docker compose up --build -d/);
  assert.doesNotMatch(read('public/project-setup-page.js'), /innerHTML/);
});

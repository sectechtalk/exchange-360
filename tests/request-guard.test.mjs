import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { checkRequest, isAllowedHost, parseCspReports, createCspReports, SESSION_COOKIE, TRUSTED_TYPES_REPORT_ONLY, HSTS } from '../server/request-guard.mjs';

const server = readFileSync(new URL('../server/index.mjs', import.meta.url), 'utf8');
const req = (method, pathname, headers = {}) => ({ method, pathname, headers: { host: 'localhost:8360', ...headers } });

test('host: localhost and IP addresses pass, other names only when listed', () => {
  for (const h of ['localhost:8360', '127.0.0.1:8360', '[::1]:8360', 'app.localhost']) assert.ok(isAllowedHost(h), h);
  assert.equal(isAllowedHost('evil.example'), false);
  assert.equal(isAllowedHost(''), false);
  assert.ok(isAllowedHost('ex360.lab:8360', ['ex360.lab']));
  assert.equal(checkRequest(req('GET', '/', { host: 'rebind.evil.example' })).status, 403);
});

test('reads pass; a change needs X-Ex360-Request and a same-site Origin', () => {
  assert.equal(checkRequest(req('GET', '/api/org')), null);
  assert.equal(checkRequest(req('POST', '/api/group-change')).status, 403);
  assert.equal(checkRequest(req('POST', '/api/group-change', { 'x-ex360-request': '1' })), null);
  assert.equal(checkRequest(req('POST', '/api/group-change', { 'x-ex360-request': '1', origin: 'http://localhost:8360' })), null);
  assert.equal(checkRequest(req('POST', '/api/group-change', { 'x-ex360-request': '1', origin: 'https://evil.example' })).status, 403);
  assert.equal(checkRequest(req('POST', '/api/group-change', { 'x-ex360-request': '1', origin: 'null' })).status, 403);
});

test('the collector and CSP reports need no header but still no cross-site Origin; /mcp checks its own key', () => {
  assert.equal(checkRequest(req('POST', '/api/outlook-client')), null);
  assert.equal(checkRequest(req('POST', '/api/outlook-client', { origin: 'https://evil.example' })).status, 403);
  assert.equal(checkRequest(req('POST', '/csp-report', { origin: 'http://localhost:8360' })), null);
  assert.equal(checkRequest(req('POST', '/mcp', { origin: 'https://evil.example' })), null);
});

test('every page script POST sends the header', () => {
  for (const f of ['dlp-backtest-page.js', 'feedback-page.js', 'group-membership-page.js', 'holds-runs-page.js', 'outlook-page.js', 'snapshots-page.js']) {
    if (f === 'feedback-page.js' && !existsSync(new URL(`../public/${f}`, import.meta.url))) continue; // not in the public copy
    const text = readFileSync(new URL(`../public/${f}`, import.meta.url), 'utf8');
    for (const m of text.matchAll(/method: 'POST', headers: \{([^}]*)\}/g)) assert.match(m[1], /'x-ex360-request': '1'/, f);
  }
});

test('session cookie is __Host- with Secure, HttpOnly, SameSite=Lax and Path=/', () => {
  assert.equal(SESSION_COOKIE, '__Host-ex360sid');
  for (const m of server.matchAll(/set-cookie', `([^`]+)`/g)) assert.match(m[1], /^\$\{SESSION_COOKIE\}=.*; HttpOnly; Secure; SameSite=Lax; Path=\//);
  assert.doesNotMatch(server, /ex360sid=/);
  assert.doesNotMatch(server, /Domain=/i);
});

test('HSTS with includeSubDomains and Trusted Types report-only on every response', () => {
  assert.equal(HSTS, 'max-age=31536000; includeSubDomains');
  assert.equal(TRUSTED_TYPES_REPORT_ONLY, "require-trusted-types-for 'script'; report-uri /csp-report");
  assert.match(server, /'strict-transport-security': HSTS, 'content-security-policy-report-only': TRUSTED_TYPES_REPORT_ONLY/);
  assert.match(server, /'x-content-type-options': 'nosniff', 'strict-transport-security': HSTS \}\);/);
});

test('CSP reports keep only the path, file, line and sink, and log each new one once', () => {
  const body = { 'csp-report': { 'effective-directive': 'require-trusted-types-for', 'document-uri': 'http://localhost:8360/?q=secret#x', 'source-file': 'http://localhost:8360/app.js', 'line-number': 12, 'script-sample': 'Element innerHTML|<b>secret</b>' } };
  assert.deepEqual(parseCspReports(body), [{ directive: 'require-trusted-types-for', page: '/', file: '/app.js', line: 12, sink: 'Element innerHTML' }]);
  assert.deepEqual(parseCspReports({ 'csp-report': { 'effective-directive': 'script-src' } }), []);
  const lines = [];
  const reports = createCspReports({ log: l => lines.push(l) });
  reports.add(body); reports.add(body);
  assert.equal(lines.length, 1);
  assert.equal(reports.list()[0].count, 2);
});

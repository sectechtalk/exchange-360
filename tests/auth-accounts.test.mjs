import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { DEFAULT_GRAPH_SCOPES, DEVICE_GRAPH_SCOPES } from '../lib/authflow.js';

const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const OIDC = new Set(['openid', 'profile', 'offline_access', 'email']);
const GRAPH = DEFAULT_GRAPH_SCOPES.filter(s => !OIDC.has(s.toLowerCase()));

test('an admin signing in for device reads never replaces the signed-in person\'s tokens', async () => {
  const port = 8394;
  const child = spawn(process.execPath, ['--import', './tests/fixtures/fake-entra.mjs', 'server/index.mjs'], {
    cwd: path.resolve(import.meta.dirname, '..'),
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', ENTRA_TENANT_ID: 'contoso.onmicrosoft.com', ENTRA_CLIENT_ID: 'app', EX360_EXO: '0', EX360_DEMO: '', EX360_MCP_TOKEN_FILE: path.join(os.tmpdir(), `ex360-mcp-${port}.token`) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stderr.on('data', c => { output += c; });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`server did not start: ${output}`)), 8000);
    child.stdout.on('data', c => { output += c; if (String(c).includes('listening')) { clearTimeout(timer); resolve(); } });
  });
  let cookie = '';
  const go = async p => {
    const res = await fetch(`http://127.0.0.1:${port}${p}`, { redirect: 'manual', headers: cookie ? { cookie } : {} });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return res;
  };
  const login = async (resource, user, consent = {}) => {
    const res = await go(`/auth/login?resource=${resource}&return=setup`);
    const state = new URL(res.headers.get('location')).searchParams.get('state');
    return go(`/auth/callback?code=${b64({ user, ...consent })}&state=${encodeURIComponent(state)}`);
  };
  try {
    const first = await login('graph', 'megan', { consentSelf: [...GRAPH, 'Exchange.Manage'] });
    assert.equal(first.status, 302, output);
    let s = await (await go('/api/session')).json();
    assert.equal(s.account.username, 'megan@contoso.com');
    assert.equal(s.connections.devices, false);
    // A Global Administrator, in the same browser, grants the device reads for the whole organization.
    const before = output.length;
    const second = await login('devices', 'admin', { consentSelf: GRAPH, consentOrg: DEVICE_GRAPH_SCOPES });
    assert.equal(second.status, 302, output);
    s = await (await go('/api/session')).json();
    assert.equal(s.account.username, 'megan@contoso.com', 'the session still belongs to the person who signed in');
    assert.equal(s.connections.devices, true, "megan's own renewed token now carries the organization-wide consent");
    assert.match(s.signInNote, /admin@contoso\.com, not megan@contoso\.com/);
    assert.match(s.signInNote, /is now in your sign-in/);
    const grants = output.slice(before).split('\n').filter(l => l.includes('fakeEntra')).map(l => JSON.parse(l.slice(l.indexOf('{'))).fakeEntra);
    assert.deepEqual(grants.at(-1), { grant: 'refresh_token', user: 'megan' }, "the session's Graph token was renewed from megan's own refresh token, not replaced by admin's"); 
    // The same person signing in for device reads is a normal hop with no note.
    await login('devices', 'megan');
    s = await (await go('/api/session')).json();
    assert.equal(s.signInNote, null);
    assert.equal(s.connections.devices, true);
  } finally {
    child.kill();
  }
});

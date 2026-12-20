import { createServer } from 'node:http';
import { createReadStream, existsSync, statSync, writeFileSync, chmodSync, readFileSync } from 'node:fs';
import { readFile, readdir, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import {
  DEFAULT_GRAPH_SCOPES, EXO_SCOPE, IPPS_SCOPE, COMPLIANCE_GRAPH_SCOPES, DEVICE_GRAPH_SCOPES, pkcePair, authorizeUrl, tokenRequestBody, refreshRequestBody, tokenEndpoint,
} from '../lib/authflow.js';
import { demoSnapshot, demoMailbox, demoRecipient, DEMO_ORG, DEMO_MAILBOXES, DEMO_RECIPIENTS } from '../lib/demo.js';
import { recipientType } from '../lib/recipient-types.js';
import { SAMPLES } from '../lib/samples.js';
import { analyze } from '../lib/analyzer.js';
import { buildMailboxView } from '../lib/mailbox.js';
import { notAuthorized } from '../lib/permissions.js';
import { lookupSignInError } from '../lib/content.js';
import { loadCompliance } from './compliance.mjs';
import { loadOps } from './ops.mjs';
import { loadClassify, runSearch, parseRules, loadTypes } from './dlp-backtest.mjs';
import { loadLockouts, loadMailClients, loadEmailApps, exoPart, exoParts } from './lockouts.mjs';
import { demoLockouts, demoMailClients, demoEmailApps } from '../lib/demo-lockouts.js';
import { delegatedReady } from '../lib/tokenclaims.js';
import { callbackLocation, safeChain, safePage } from '../lib/hops.js';
import { connectSilently, hasPurviewScopes, hasDeviceScopes, hasRemoteRunScopes } from '../lib/connect-all.js';
import { REMOTE_RUN_SCOPES, findPackage, searchDevices, validRun, runOnDevice, readResult } from './intune-run.mjs';
import { aadstsOf, clip } from '../lib/logsafe.js';
import { logLine, logTokenError } from './log.mjs';
import { checkDomain, lookup, secureLookup, fetchMtaStsPolicy } from './dns.mjs';
import { readSenderDns } from '../lib/sender-dns.js';
import { gatherSetupFacts } from './setup.mjs';
import { checkRequest, allowedHostsFromEnv, createCspReports, SESSION_COOKIE, CSP_REPORT_PATH, TRUSTED_TYPES_REPORT_ONLY, HSTS } from './request-guard.mjs';
import { evaluateSetup, setupRecord } from '../lib/setup.js';
import { buildReport } from './report.mjs';
import { reportPdf, reportFileName } from '../lib/report-pdf.js';
import { deflateSync } from 'node:zlib';
import { settingsFrom, demoOrgBundle } from '../lib/org-settings.js';
import { shapeRecipients, demoRecipientsBundle } from '../lib/recipients.js';
import { demoTrace, normalizeTraceArgs, traceCommand, hasTraceFilter, signedOutTrace } from '../lib/trace.js';
import { demoQuarantine } from '../lib/quarantine.js';
import { demoQueue, normalizeQueueArgs, queueCommand } from '../lib/queue.js';
import { demoRun, ruleTestCommands } from '../lib/rule-test.js';
import { shapeHolds, demoHolds, holdsCommands, folderLimit } from '../lib/holds.js';
import { shapeMap, demoMap, mapCommands } from '../lib/retention-map.js';
import { diffRuns, demoRuns, RUN_KINDS, REREAD_RULES, AUDIT_OPERATIONS } from '../lib/holds-runs.js';
import { listRuns, readRun, holdsJob, startHoldsRun, startHoldsScheduler, scheduleView, saveSchedule, runsHostDir, readHistory, historyHostPath } from './holds-runs.mjs';
import { historyCsv, demoHistory, POLICY_OPERATIONS } from '../lib/holds-history.js';
import { shapeQuotas, demoQuotaExo, demoHistory as demoQuotaHistory, summarizeRun as summarizeQuotaRun, trendByKey, QUOTA_COMMANDS, DEFAULT_SCHEDULE as QUOTA_DEFAULT_SCHEDULE, nextRunWords as quotaNextWords } from '../lib/quotas.js';
import { listQuotaRuns, readQuotaRun, readQuotaHistory, quotaJob, startQuotaRun, startQuotaScheduler, saveQuotaSchedule, quotaScheduleView, quotaHostDir } from './quota-runs.mjs';
import { demoThreat, threatCommands, isThreatArea } from '../lib/threat.js';
import { demoConnectors, demoSmartHost, smartHostsOf, connectorCommands, validSmartHost, TRAFFIC_DAYS } from '../lib/connectors.js';
import { checkSmartHost } from './smarthost.mjs';
import { runExo, runGroupChange } from './exo.mjs';
import { groupFlags, setMembershipRule, hasGroupWriteScope, GROUP_WRITE_SCOPES } from './group-change.mjs';
import { WIZARD_OPS, NEEDS, needFor, checkChange, mergeMemberships, demoMemberships, demoGroupDetail, CONFIRM_WORD, DEFAULT_WRITE_PREFIX, E360_DEFAULT_URL } from '../lib/group-membership.js';
import { startLive, liveStatus, forgetLive } from './nexthop-live.mjs';
import { listSnapshots, readSnapshot, startSnapshot, snapshotStatus, forgetSnapshot, saveSnapshot, snapshotStoreSettings, snapshotStoreClient, snapshotStoreSaver } from './snapshots.mjs';
import { diffSnapshots } from '../lib/snapshot-diff.js';
import { ALL_CHANGE_CHECKS } from '../lib/change-rights.js';
import { reportMhtml, reportMhtmlFileName } from '../lib/report-mhtml.js';
import { graphGet, graphList } from './graph.mjs';
import { EXTRA_KINDS, demoExtra, deviceRows, folderRows, auditRows, directoryRows, licenseRows, AUDIT_DAYS } from '../lib/recipient-extra.js';
import { handleRpc, NotSignedIn } from '../lib/mcp.js';
import {
  loadLicenses, loadDomains, searchRecipients, loadExchangeOrg, shapeExchange,
  loadMailboxLive, loadSignIns, loadMessageHeaders,
} from './live.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const publicDir = path.join(root, 'public');
const libDir = path.join(root, 'lib');
const PORT = Number(process.env.PORT || 8360);
const HOST = process.env.HOST || '127.0.0.1';
const TENANT = process.env.ENTRA_TENANT_ID || '';
const CLIENT = process.env.ENTRA_CLIENT_ID || '';
const ORG = process.env.ENTRA_ORGANIZATION || '';
// How many sections the mail flow export reads, for the NextHop live read's progress bar.
const EXPORT_SECTIONS = (() => {
  try { return (readFileSync(new URL('../export/Export-MailFlowConfig.ps1', import.meta.url), 'utf8').match(/^\s*@\{ name = '/gm) || []).length; } catch { return 0; }
})();
const REDIRECT = process.env.ENTRA_REDIRECT_URI || `http://localhost:${PORT}/auth/callback`;
const GRAPH_SCOPES = (process.env.GRAPH_SCOPES || DEFAULT_GRAPH_SCOPES.join(' ')).split(/[\s,]+/).filter(Boolean);
const EXO = process.env.EXO_SCOPE || EXO_SCOPE;
const PURVIEW_SCOPES = [...new Set([...GRAPH_SCOPES, ...COMPLIANCE_GRAPH_SCOPES])];
// Device reads: never redeemed silently or refreshed by name (a tenant that has not consented would refuse the whole
// request). Asked for only when someone clicks Sign in for device reads; after consent every Graph token carries them.
const DEVICE_SCOPES = [...new Set([...GRAPH_SCOPES, ...DEVICE_GRAPH_SCOPES])];
// Outlook on this PC > Run it remotely: the device reads plus reading Intune remediations and running one on demand.
// Asked for only when someone clicks Sign in for remote run (server/intune-run.mjs).
const REMOTE_RUN_SIGNIN_SCOPES = [...new Set([...DEVICE_SCOPES, ...REMOTE_RUN_SCOPES])];
// Group and DL Memberships > Wizard: the one Graph write (a dynamic Microsoft 365 group's membership rule).
const GROUP_WRITE_SIGNIN_SCOPES = [...new Set([...GRAPH_SCOPES, ...GROUP_WRITE_SCOPES])];
// The wizard changes only objects whose names start with this. Set EX360_GROUP_WRITE_PREFIX= (empty) to allow any.
const GROUP_WRITE_PREFIX = process.env.EX360_GROUP_WRITE_PREFIX ?? DEFAULT_WRITE_PREFIX;
const E360_URL = (process.env.EX360_E360_URL || E360_DEFAULT_URL).replace(/\/$/, '');
// Renew a token this long before it expires, so a page never starts a call with a dying token.
const RENEW_BEFORE_MS = 5 * 60 * 1000;
// How often to ask Entra again for an Exchange token that failed (for example before consent).
const EXO_RETRY_MS = 30 * 1000;

// MCP server (docs/mcp.md). A random key made at start, written to a file only the container user can read.
// server/mcp-stdio.mjs (run with docker exec) reads it, so only someone who can already run commands in the
// container can call /mcp. AI tools use the most recent browser sign-in; there is no second sign-in path.
const MCP_TOKEN = randomBytes(32).toString('base64url');
const MCP_TOKEN_FILE = process.env.EX360_MCP_TOKEN_FILE || path.join(os.tmpdir(), 'ex360-mcp.token');
const EXPORTS_DIR = process.env.EX360_EXPORTS_DIR || '/exports';
try { writeFileSync(MCP_TOKEN_FILE, MCP_TOKEN, { mode: 0o600 }); chmodSync(MCP_TOKEN_FILE, 0o600); } catch (error) { console.error(`MCP key file not written (${error.message}); AI tools are off.`); }

const sessions = new Map();
const ALLOWED_HOSTS = allowedHostsFromEnv();
const cspReports = createCspReports({ log: line => logLine('csp.report', { line: clip(line) }) });
const pending = new Map();
const outlookReports = [];
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8', '.ps1': 'text/plain; charset=utf-8', '.json': 'application/json' };

function send(res, status, body, headers = {}) {
  const payload = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  res.writeHead(status, { 'content-type': typeof body === 'string' || Buffer.isBuffer(body) ? (headers['content-type'] || 'text/plain; charset=utf-8') : 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'strict-transport-security': HSTS, 'content-security-policy-report-only': TRUSTED_TYPES_REPORT_ONLY, 'content-security-policy': "default-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'", ...headers, 'content-length': payload.length });
  res.end(payload);
}
function json(res, status, body) { send(res, status, body); }
function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function sessionOf(req) {
  const session = sessions.get(cookies(req)[SESSION_COOKIE]) || null;
  if (session) session.seenAt = Date.now();
  return session;
}
// The browser sign-in AI tools act as: the most recently used one with a Graph token.
function mcpSession() {
  let best = null;
  for (const s of sessions.values()) if (s.graph?.access_token && (!best || (s.seenAt || 0) > (best.seenAt || 0))) best = s;
  return best;
}
function mcpDeps() {
  const demo = process.env.EX360_DEMO === '1';
  return {
    async api(pathname, params = {}, { signIn = true } = {}) {
      const session = mcpSession();
      if (signIn && !session && !demo) throw new NotSignedIn();
      const target = new URL(pathname, `http://127.0.0.1:${PORT}`);
      for (const [k, v] of Object.entries(params)) if (v !== '' && v != null) target.searchParams.set(k, v);
      const seen = session?.seenAt;
      const res = await fetch(target, { headers: session ? { cookie: `${SESSION_COOKIE}=${encodeURIComponent(session.sid)}` } : {} });
      // A tool call is not the person using the browser; keep "most recent" meaning the browser.
      if (session) session.seenAt = seen;
      const text = await res.text();
      try { return JSON.parse(text); } catch { return { ok: res.ok, status: res.status, message: text.slice(0, 2000) }; }
    },
    exports: {
      folder: EXPORTS_DIR,
      async list() {
        let names;
        try { names = await readdir(EXPORTS_DIR); } catch { return []; }
        const rows = [];
        for (const name of names.filter(n => /\.json$/i.test(n))) {
          const st = await stat(path.join(EXPORTS_DIR, name)).catch(() => null);
          if (st?.isFile()) rows.push({ name, sizeBytes: st.size, modified: st.mtime.toISOString() });
        }
        return rows.sort((a, b) => b.modified.localeCompare(a.modified));
      },
      async read(name) {
        const file = safeFile(EXPORTS_DIR, name);
        if (!file) throw Object.assign(new Error('not found'), { code: 'ENOENT' });
        const st = await stat(file);
        if (st.size > 50 * 1024 * 1024) throw new Error('the file is larger than 50 MB');
        return readFile(file, 'utf8');
      },
    },
  };
}
function mcpAllowed(req) {
  const auth = String(req.headers.authorization || '');
  const given = Buffer.from(auth.startsWith('Bearer ') ? auth.slice(7) : '');
  const want = Buffer.from(MCP_TOKEN);
  if (given.length !== want.length || !timingSafeEqual(given, want)) return false;
  // DNS rebinding guard: a browser page on another site never gets here with a localhost Origin.
  const origin = req.headers.origin;
  return !origin || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
}
function staleCookie(req) { const sid = cookies(req)[SESSION_COOKIE]; return Boolean(sid) && !sessions.has(sid); }

function stamp(token) {
  if (token && !token.expires_at) token.expires_at = Date.now() + (Number(token.expires_in) || 3600) * 1000;
  return token;
}
const SCOPE_FOR = {
  graph: session => (session.purview ? PURVIEW_SCOPES : GRAPH_SCOPES).join(' '),
  exo: () => `offline_access ${EXO}`,
  compliance: () => `offline_access ${IPPS_SCOPE}`,
};
async function renew(session, kind, refreshToken) {
  const next = stamp(await tokenPost(refreshRequestBody({ clientId: CLIENT, refreshToken, scope: SCOPE_FOR[kind](session) }), kind === 'exo' ? 'exchange' : kind));
  if (!next.refresh_token) next.refresh_token = refreshToken;
  session[kind] = next;
  return next;
}
// Keep every token in the session fresh. Access tokens last about an hour; without this every page
// says Not authorized after an hour even though nothing about permissions changed.
async function refreshSession(session, { forceExo = false } = {}) {
  if (!session?.graph) return;
  if (session.refreshing) return session.refreshing;
  session.refreshing = (async () => {
    for (const kind of ['graph', 'exo', 'compliance']) {
      const token = stamp(session[kind]);
      if (!token?.access_token || token.expires_at - Date.now() > RENEW_BEFORE_MS) continue;
      const rt = token.refresh_token || session.graph?.refresh_token;
      if (!rt) continue;
      try {
        await renew(session, kind, rt);
        if (session.refreshError?.kind === kind) session.refreshError = null;
      } catch (error) {
        session.refreshError = { kind: kind === 'exo' ? 'Exchange' : kind === 'graph' ? 'Graph' : 'compliance', message: clip(error.message) };
      }
    }
    // No Exchange token yet (often: consent was granted after sign-in). Ask again from the Graph sign-in.
    const exoReady = delegatedReady(session.exo?.access_token, 'exchange');
    if (!exoReady && session.graph?.refresh_token && (forceExo || Date.now() - (session.exoTriedAt || 0) > EXO_RETRY_MS)) {
      session.exoTriedAt = Date.now();
      try {
        await renew(session, 'exo', session.graph.refresh_token);
        session.exoError = delegatedReady(session.exo?.access_token, 'exchange') ? null : session.exoError;
      } catch (error) {
        session.exoError = exoFailure(error);
      }
    }
  })().finally(() => { session.refreshing = null; });
  return session.refreshing;
}
// Scopes for each connection when it is redeemed from the Graph refresh token without a prompt.
const SILENT_SCOPE = {
  exchange: () => `offline_access ${EXO}`,
  purview: () => PURVIEW_SCOPES.join(' '),
  compliance: () => `offline_access ${IPPS_SCOPE}`,
};
// After the Graph sign-in, get Exchange, Purview Graph and compliance PowerShell from the same
// refresh token. Returns the connections that still need an interactive hop.
async function connectRest(session) {
  const result = await connectSilently({
    session,
    redeem: async (id, refreshToken) => stamp(await tokenPost(refreshRequestBody({ clientId: CLIENT, refreshToken, scope: SILENT_SCOPE[id]() }), id)),
  });
  if (result.errors.exchange) { session.exoTriedAt = Date.now(); session.exoError = exoFailure(result.errors.exchange); }
  logLine('auth.silent', {
    connected: result.connected.join(','),
    missing: result.missing.join(','),
    failed: Object.entries(result.errors).map(([id, e]) => `${id}:${aadstsOf(e.message) || 'error'}`).join(','),
  });
  return result.missing;
}
// Config snapshots stored in a snapshot store: the person's own access token for the store's API (SNAPSHOT_STORE_API_SCOPE), redeemed without a
// prompt from the Graph sign-in's refresh token, like Exchange and compliance. Kept in the session until it expires.
const STORE = snapshotStoreSettings();
async function snapshotStoreToken(session) {
  const t = stamp(session?.snapshotStore);
  if (t?.access_token && t.expires_at - Date.now() > RENEW_BEFORE_MS) return t.access_token;
  if (!session?.graph?.refresh_token) throw new Error('Sign in to Exchange 360 first.');
  try {
    session.snapshotStore = stamp(await tokenPost(refreshRequestBody({ clientId: CLIENT, refreshToken: session.graph.refresh_token, scope: STORE.scope }), 'snapshotStore'));
  } catch (error) {
    throw new Error(/65001|consent/i.test(error.message)
      ? `Admin consent for the snapshot store (${STORE.scope}) is missing on the Exchange 360 app registration. Grant it in the Microsoft Entra admin center.`
      : `Exchange 360 could not get a token for the snapshot store: ${clip(error.message, 300)}`);
  }
  return session.snapshotStore.access_token;
}
function snapshotStoreFor(session) {
  return STORE.configured && session?.graph ? snapshotStoreClient({ settings: STORE, token: () => snapshotStoreToken(session) }) : null;
}
// New hire > Feature requests (server/feedback.mjs): any signed-in person files a feature request or bug report with
// their own sign-in. The public build leaves that file out, so the page and its routes are off there.
const feedback = await import('./feedback.mjs')
  .then(m => m.createFeedback({ clientId: CLIENT, tokenPost, refreshRequestBody, stamp, renewBefore: RENEW_BEFORE_MS }))
  .catch(error => { if (error?.code === 'ERR_MODULE_NOT_FOUND') return null; throw error; });

function exoFailure(error) {
  return /consent|65001|70011/i.test(error.message) && !lookupSignInError(error.message)
    ? { ...notAuthorized('exchange', 'Admin consent for Exchange.Manage is missing. Setup steps shows how to grant it.'), detail: clip(error.message) }
    : { ok: false, message: signInFailure(error.message), detail: clip(error.message) };
}
function wantsDemo(url, session) {
  if (url.searchParams.get('demo') === '1' || process.env.EX360_DEMO === '1') return true;
  return !session;
}

async function tokenPost(body, resource) {
  const res = await fetch(tokenEndpoint(TENANT), { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const description = payload.error_description || payload.error || `Token endpoint returned ${res.status}`;
    logTokenError(resource, description);
    const err = new Error(description);
    err.code = payload.error || '';
    throw err;
  }
  return payload;
}

async function readBody(req, limit = 200000) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new Error('The report is larger than 200 KB.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function safeFile(dir, urlPath) {
  const rel = decodeURIComponent(urlPath.split('?')[0]).replace(/^\/+/, '');
  if (!rel || rel.includes('\0')) return null;
  const file = path.normalize(path.join(dir, rel));
  if (file !== dir && !file.startsWith(dir + path.sep)) return null;
  return file;
}

async function ensureUpn(session) {
  if (!session) return '';
  if (session.account?.username) return session.account.username;
  if (!session.graph?.access_token) return '';
  const { graphGet } = await import('./graph.mjs');
  const me = await graphGet(session.graph.access_token, '/me?$select=userPrincipalName', 'users');
  const upn = me.ok ? (me.json?.userPrincipalName || '') : '';
  if (upn) session.account = { ...(session.account || {}), username: upn };
  return upn;
}

function exoIdentity(session, upn) {
  return { userPrincipalName: upn || session?.account?.username || '', clientId: CLIENT };
}

async function fetchHealth(session) {
  const { graphList } = await import('./graph.mjs');
  return graphList(session.graph.access_token, '/admin/serviceAnnouncement/healthOverviews', 'health');
}
async function fetchIssues(session) {
  const { graphList } = await import('./graph.mjs');
  return graphList(session.graph.access_token, '/admin/serviceAnnouncement/issues?$top=15', 'messages');
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    // Host, Origin and X-Ex360-Request checks (server/request-guard.mjs) before anything else.
    const blocked = checkRequest({ method: req.method, pathname: url.pathname, headers: req.headers }, ALLOWED_HOSTS);
    if (blocked) return send(res, blocked.status, blocked.message);
    if (url.pathname === CSP_REPORT_PATH) {
      if (req.method !== 'POST') return send(res, 405, 'POST only.', { allow: 'POST' });
      try { cspReports.add(JSON.parse((await readBody(req, 16_384)).toString('utf8') || '{}')); } catch { /* not JSON: ignore */ }
      return send(res, 204, '');
    }
    if (req.method === 'POST' && url.pathname === '/api/outlook-client') {
      const body = JSON.parse((await readBody(req)).toString('utf8') || '{}');
      // Collect-Ex360Outlook.ps1 version 1 or 2 (lib/outlook-findings.js reads both). Only the known sections are kept.
      const keep = ['schema', 'version', 'collectedAt', 'computer', 'user', 'pc', 'outlook', 'profiles', 'defaultProfile', 'dataFiles', 'policies', 'addins', 'resiliency', 'identity', 'officeAccounts', 'autodiscover', 'network', 'connectivity', 'crashes', 'errors'];
      const report = { receivedAt: new Date().toISOString(), ...Object.fromEntries(keep.filter(k => body[k] !== undefined).map(k => [k, body[k]])), computer: String(body.computer || '') };
      outlookReports.unshift(report);
      outlookReports.splice(20);
      return json(res, 200, { ok: true });
    }
    if (url.pathname === '/mcp') {
      // Model Context Protocol, Streamable HTTP with plain JSON answers. Every tool only reads (lib/mcp.js).
      if (!mcpAllowed(req)) return json(res, 401, { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Exchange 360 MCP: missing or wrong key. Connect with server/mcp-stdio.mjs (docs/mcp.md).' } });
      if (req.method === 'GET') return send(res, 405, 'Exchange 360 MCP answers POST only; it does not stream.', { allow: 'POST' });
      if (req.method === 'DELETE') return send(res, 200, '');
      if (req.method !== 'POST') return send(res, 405, 'POST only.', { allow: 'POST' });
      let msg;
      try { msg = JSON.parse((await readBody(req, 1_000_000)).toString('utf8')); } catch { return json(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
      const deps = mcpDeps();
      const out = Array.isArray(msg) ? (await Promise.all(msg.map(m => handleRpc(m, deps)))).filter(Boolean) : await handleRpc(msg, deps);
      if (!out || (Array.isArray(out) && !out.length)) return send(res, 202, '');
      if (!Array.isArray(msg) && msg.method === 'tools/call') logLine('mcp.call', { tool: String(msg.params?.name || '').slice(0, 60), error: Boolean(out.result?.isError) });
      return json(res, 200, out);
    }
    const snapshotPost = req.method === 'POST' && url.pathname === '/api/snapshots/start';
    // DLP backtest Engine 2: the one request that creates tenant objects (compliance searches named ex360-backtest-*),
    // which the same run removes. Only after the person ticks the confirmation on the page.
    const backtestPost = req.method === 'POST' && url.pathname === '/api/dlp-backtest/search';
    // Outlook on this PC > Run it remotely: the one device action. Asks Intune to run the read-only ex360-outlook
    // remediation on one device now, only after the person ticks the confirmation (server/intune-run.mjs).
    const intuneRunPost = req.method === 'POST' && url.pathname === '/api/intune/outlook/run';
    // Organization > Compliance > Retention and hold policies: every policy object that keeps, holds or deletes data and
    // what it touches. Read-only: Exchange and Security & Compliance PowerShell reads plus the group expiration policy.
    // Holds and recovery > Saved runs: start a read-only run that is saved on the PC, and save the schedule (a file on
    // the PC). Neither changes the tenant.
    const holdsRunPost = req.method === 'POST' && url.pathname === '/api/holds/runs/start';
    const holdsSchedulePost = req.method === 'POST' && url.pathname === '/api/holds/schedule';
    // Mailboxes > Weekly storage runs: start a read-only run of every mailbox size and quota, saved on the PC, and save
    // the weekly schedule (a file on the PC). Neither changes the tenant.
    const quotaRunPost = req.method === 'POST' && url.pathname === '/api/quotas/runs/start';
    const quotaSchedulePost = req.method === 'POST' && url.pathname === '/api/quotas/schedule';
    // Single recipient > Group and DL Memberships > Wizard: the one request that changes the tenant (group membership
    // and group settings), as the signed-in person, only after they confirm on the page (owner, 2026-12-02).
    const groupChangePost = req.method === 'POST' && url.pathname === '/api/group-change';
    // New hire > Feature requests: files a ticket with the person's own sign-in. It never touches the tenant.
    const feedbackPost = feedback && req.method === 'POST' && url.pathname === '/api/feedback/tickets';
    if (req.method !== 'GET' && req.method !== 'HEAD' && !snapshotPost && !backtestPost && !intuneRunPost && !holdsRunPost && !holdsSchedulePost && !quotaRunPost && !quotaSchedulePost && !groupChangePost && !feedbackPost) return send(res, 405, 'Ex360 does not change the tenant except from Group and DL Memberships > Wizard. This method is not used.');

    if (url.pathname === '/healthz') return json(res, 200, { ok: true, name: 'exchange-360' });

    if (url.pathname === '/auth/login') {
      if (!TENANT || !CLIENT) return send(res, 500, 'Set ENTRA_TENANT_ID and ENTRA_CLIENT_ID in .env. See .env.example.');
      const asked = url.searchParams.get('resource');
      const resource = asked === 'exchange' ? 'exchange' : asked === 'compliance' ? 'compliance' : asked === 'purview' ? 'purview' : asked === 'devices' ? 'devices' : asked === 'remoterun' ? 'remoterun' : asked === 'groupwrite' ? 'groupwrite' : 'graph';
      const returnTo = safePage(url.searchParams.get('return'));
      const next = safeChain(url.searchParams.get('next'));
      const { verifier, challenge } = pkcePair();
      const state = randomBytes(16).toString('base64url');
      pending.set(state, { verifier, resource, returnTo, next, at: Date.now() });
      logLine('auth.hop', { resource, return: returnTo, next: next.join(',') });
      const scopes = resource === 'exchange' ? ['openid', 'offline_access', EXO]
        : resource === 'compliance' ? ['openid', 'offline_access', IPPS_SCOPE]
        : resource === 'purview' ? PURVIEW_SCOPES
        : resource === 'devices' ? DEVICE_SCOPES
        : resource === 'remoterun' ? REMOTE_RUN_SIGNIN_SCOPES
        : resource === 'groupwrite' ? GROUP_WRITE_SIGNIN_SCOPES
        : GRAPH_SCOPES;
      const session = sessionOf(req);
      const location = authorizeUrl({
        tenant: TENANT, clientId: CLIENT, redirectUri: REDIRECT, scopes, challenge, state,
        // Only force the consent screen when asked. Entra shows it by itself when consent is missing,
        // and forcing it blocks non-admins in tenants where user consent is turned off.
        prompt: url.searchParams.get('consent') === '1' ? 'consent' : resource === 'graph' ? 'select_account' : undefined,
        loginHint: session?.account?.username,
      });
      return send(res, 302, '', { location });
    }

    if (url.pathname === '/auth/callback') {
      const err = url.searchParams.get('error_description') || url.searchParams.get('error');
      if (err) {
        logLine('auth.callback', { ok: false, aadsts: aadstsOf(err), error: clip(err) });
        return send(res, 400, signInFailure(err));
      }
      const code = url.searchParams.get('code');
      const state = url.searchParams.get('state');
      const flow = pending.get(state);
      pending.delete(state);
      if (!flow || !code) {
        logLine('auth.callback', { ok: false, error: 'expired' });
        return send(res, 400, 'This sign-in has expired. Start again from the app.');
      }
      const scopes = flow.resource === 'exchange' ? `openid offline_access ${EXO}`
        : flow.resource === 'compliance' ? `openid offline_access ${IPPS_SCOPE}`
        : flow.resource === 'purview' ? PURVIEW_SCOPES.join(' ')
        : flow.resource === 'devices' ? DEVICE_SCOPES.join(' ')
        : flow.resource === 'remoterun' ? REMOTE_RUN_SIGNIN_SCOPES.join(' ')
        : flow.resource === 'groupwrite' ? GROUP_WRITE_SIGNIN_SCOPES.join(' ')
        : GRAPH_SCOPES.join(' ');
      let token;
      try {
        token = await tokenPost(tokenRequestBody({ clientId: CLIENT, redirectUri: REDIRECT, code, verifier: flow.verifier, scope: scopes }), flow.resource);
      } catch (error) {
        logLine('auth.callback', { resource: flow.resource, ok: false, aadsts: aadstsOf(error.message), error: clip(error.message) });
        return send(res, 400, signInFailure(error.message));
      }
      let session = sessionOf(req);
      if (!session) {
        const sid = randomBytes(24).toString('base64url');
        session = { sid, graph: null, exo: null, compliance: null, purview: false, account: {} };
        sessions.set(sid, session);
        // __Host-: the browser keeps it only with Secure, Path=/ and no Domain, so no other site or subdomain can set it.
        // Browsers treat http://localhost as a secure context, so Secure works on the local Docker app too.
        res.setHeader('set-cookie', `${SESSION_COOKIE}=${encodeURIComponent(sid)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200`);
      }
      stamp(token);
      const account = accountFromToken(token.access_token);
      const own = session.account || {};
      // A hop signed in as someone else (an admin granting consent for the organization, say) must never mix that
      // person's token into this session. Keep this session's own tokens and renew its Graph token, which then carries
      // any scope the admin just consented to for everyone.
      const otherAccount = flow.resource !== 'graph' && session.graph && own.username && (
        (account.oid && own.oid ? account.oid !== own.oid : String(account.username).toLowerCase() !== String(own.username).toLowerCase())
        || (account.tenant && own.tenant && account.tenant !== own.tenant));
      if (otherAccount) {
        let renewed = false;
        try {
          if (session.graph?.refresh_token) {
            await renew(session, 'graph', session.graph.refresh_token);
            renewed = true;
            if (session.refreshError?.kind === 'Graph') session.refreshError = null;
          }
          session.purview = Boolean(session.purview) || hasPurviewScopes(session.graph?.access_token);
        } catch (error) {
          session.refreshError = { kind: 'Graph', message: clip(error.message) };
        }
        session.signInNote = `That sign-in was ${account.username || 'another account'}, not ${own.username}, so Ex360 kept ${own.username}'s connections. ${renewed ? 'Anything that account consented to for the organization is now in your sign-in.' : 'Ex360 could not renew your sign-in to pick up that consent: sign out and sign in again.'}`;
        logLine('auth.callback', { resource: flow.resource, ok: true, otherAccount: true });
        return send(res, 302, '', { location: callbackLocation(flow) });
      }
      session.signInNote = null;
      if (flow.resource === 'graph' || !session.account?.username) session.account = account;
      if (flow.resource === 'exchange') { session.exo = token; session.exoError = null; }
      else if (flow.resource === 'compliance') session.compliance = token;
      else if (flow.resource === 'purview') {
        session.graph = token;
        // Purview is connected only when the token really carries the Purview scopes.
        session.purview = hasPurviewScopes(token.access_token);
      } else if (flow.resource === 'devices' || flow.resource === 'remoterun' || flow.resource === 'groupwrite') {
        // A Graph token with every consented scope: it keeps the Purview scopes if they were consented.
        session.graph = token;
        session.purview = Boolean(session.purview) || hasPurviewScopes(token.access_token);
      } else {
        session.graph = token;
        session.purview = false;
        session.refreshError = null;
        session.exoTriedAt = 0;
        session.exo = null;
        session.compliance = null;
        // One click signs in to everything: the rest come from the same refresh token without a prompt.
        // Anything that still fails goes in front of the chain, so the browser carries straight on to it.
        const missing = await connectRest(session);
        flow.next = safeChain([...missing, ...(flow.next || [])]);
      }
      logLine('auth.callback', { resource: flow.resource, ok: true, return: flow.returnTo || '' });
      return send(res, 302, '', { location: callbackLocation(flow) });
    }

    if (url.pathname === '/auth/connect-all') {
      // Connect everything: try every missing connection silently first, then hop only for what is left.
      const returnTo = safePage(url.searchParams.get('return'));
      const current = sessionOf(req);
      if (!current?.graph?.refresh_token) return send(res, 302, '', { location: `/auth/login${returnTo ? `?return=${returnTo}` : ''}` });
      const missing = await connectRest(current);
      return send(res, 302, '', { location: callbackLocation({ returnTo, next: missing }) });
    }

    if (url.pathname === '/auth/logout') {
      const sid = cookies(req)[SESSION_COOKIE];
      sessions.delete(sid);
      forgetLive(sid);
      forgetSnapshot(sid);
      res.setHeader('set-cookie', `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`);
      return send(res, 302, '', { location: '/#start' });
    }

    const session = sessionOf(req);
    if (session && url.pathname.startsWith('/api/')) await refreshSession(session);
    if (url.pathname === '/api/setup') {
      const env = { tenantId: TENANT, clientId: CLIENT, objectId: process.env.ENTRA_OBJECT_ID || '', organization: ORG, redirectUri: REDIRECT, exoScope: EXO };
      let exoLive = null;
      if (url.searchParams.get('live') === '1' && session?.graph) {
        await refreshSession(session, { forceExo: true });
        const { runExo } = await import('./exo.mjs');
        exoLive = session.exo?.access_token
          ? await runExo({ token: session.exo.access_token, organization: ORG, mode: 'ping', timeoutMs: 90000, ...exoIdentity(session, await ensureUpn(session)) })
          : { ok: false, message: 'There is no Exchange Online token to connect with. See the Exchange token row.' };
        if (exoLive && exoLive.ok) {
          const info = (exoLive.commands || []).find(c => c.name === 'org')?.value?.[0] || {};
          const who = (exoLive.commands || []).find(c => c.name === 'connection')?.value?.[0] || {};
          exoLive = { ok: true, organization: info.Name || info.DisplayName || '', user: who.UserPrincipalName || '' };
        }
      }
      const facts = await gatherSetupFacts({
        env, graphScopes: GRAPH_SCOPES, browserHost: req.headers.host || '', session,
        staleCookie: staleCookie(req), outlookReports: outlookReports.length, exoLive,
      });
      return json(res, 200, { ...evaluateSetup(facts), record: setupRecord(env, GRAPH_SCOPES) });
    }
    if (url.pathname === '/api/session') {
      return json(res, 200, {
        signedIn: Boolean(session?.graph),
        // Demo data is for the automated tests and local development only (EX360_DEMO=1). The app has no demo switch.
        demo: process.env.EX360_DEMO === '1',
        account: session?.account || null,
        exchange: delegatedReady(session?.exo?.access_token, 'exchange'),
        purview: Boolean(session?.purview),
        compliance: delegatedReady(session?.compliance?.access_token, 'compliance'),
        connections: {
          graph: Boolean(session?.graph?.access_token),
          exchange: delegatedReady(session?.exo?.access_token, 'exchange'),
          purview: Boolean(session?.purview),
          compliance: delegatedReady(session?.compliance?.access_token, 'compliance'),
          devices: hasDeviceScopes(session?.graph?.access_token),
          remoteRun: hasRemoteRunScopes(session?.graph?.access_token),
        },
        exchangeError: session?.exoError || null,
        refreshError: session?.refreshError || null,
        signInNote: session?.signInNote || null,
        staleCookie: staleCookie(req),
        configured: Boolean(TENANT && CLIENT),
        consent: 'Not signed in. Setup steps checks whether admin consent and everything else Ex360 needs is in place.',
        organization: ORG || null,
        // Portal links carry this so Entra, Azure and Intune open in this tenant, not the last directory the browser used.
        tenantHint: ORG || TENANT || null,
        tenantId: session?.account?.tenant || TENANT || null,
      });
    }
    if (url.pathname === '/api/demo') return json(res, 200, { ...demoSnapshot(), outlook: DEMO_ORG.outlook, org: DEMO_ORG });
    if (url.pathname === '/api/sample') {
      const sample = SAMPLES[url.searchParams.get('id') || 'spoof'] || SAMPLES.spoof;
      return json(res, 200, { ...sample, analysis: analyze(sample.headers) });
    }
    if (url.pathname === '/api/dns') {
      const domain = url.searchParams.get('domain') || '';
      return json(res, 200, await checkDomain(domain));
    }
    // Troubleshoot > DNS check: public DNS on both ends of a message (lib/sender-dns.js). Read-only: DNS queries
    // and one HTTPS GET of the receiving domain's MTA-STS policy file. Public data, so no sign-in is needed.
    if (url.pathname === '/api/sender-dns') {
      const q = name => String(url.searchParams.get(name) || '').trim().slice(0, 260);
      const selectors = q('sel').split(',').filter(Boolean).slice(0, 8).map(x => { const [selector, domain] = x.split('@'); return { selector, domain }; });
      return json(res, 200, await readSenderDns({ from: q('from'), mailFrom: q('mailfrom'), ip: q('ip'), to: q('to'), selectors }, {
        lookup: (type, name) => lookup(type, name), secure: (type, name) => secureLookup(type, name), fetchText: u => fetchMtaStsPolicy(u),
      }));
    }
    if (url.pathname === '/api/outlook-client') {
      if (wantsDemo(url, session)) return json(res, 200, { source: 'demo', report: DEMO_ORG.outlook });
      return json(res, 200, { source: 'live', report: outlookReports[0] || null });
    }

    // NextHop live read (Troubleshoot > NextHop): reads the mail flow configuration from the live tenant with the
    // signed-in person's own tokens. start=1 starts it (a read, like every other page); otherwise the status, and
    // config=1 adds the configuration once it is done. One job per session, kept in memory only.
    if (url.pathname === '/api/nexthop/live') {
      if (!session?.sid) return json(res, 200, { state: 'none', signedIn: false });
      if (url.searchParams.get('start') === '1') {
        const mailbox = String(url.searchParams.get('mailbox') || '').trim();
        if (mailbox && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(mailbox)) return json(res, 200, { state: 'error', message: 'The mailbox must be an email address.' });
        return json(res, 200, startLive(session.sid, { exoToken: session.exo?.access_token, ippsToken: session.compliance?.access_token, upn: await ensureUpn(session), mailbox, total: EXPORT_SECTIONS }));
      }
      return json(res, 200, { ...liveStatus(session.sid, { withConfig: url.searchParams.get('config') === '1' }), signedIn: true, exchange: Boolean(session.exo?.access_token), compliance: Boolean(session.compliance?.access_token), upn: session.account?.username || '' });
    }

    // Outlook on this PC > Run it remotely (Intune). Reads, plus the one confirmed device action (intuneRunPost).
    if (url.pathname.startsWith('/api/intune/outlook/')) {
      const demo = wantsDemo(url, session);
      const token = session?.graph?.access_token;
      const what = url.pathname.slice('/api/intune/outlook/'.length);
      if (what === 'status') {
        if (demo) return json(res, 200, { source: 'demo', signedIn: true, remoteRun: true, packages: [{ id: '00000000-0000-4000-8000-0000000e0360', displayName: 'ex360-outlook', runAsAccount: 'user' }] });
        if (!token) return json(res, 200, { signedIn: false, remoteRun: false, packages: [] });
        const remoteRun = hasRemoteRunScopes(token);
        if (!remoteRun) return json(res, 200, { signedIn: true, remoteRun: false, missing: REMOTE_RUN_SCOPES, packages: [] });
        const pkg = await findPackage(token);
        return json(res, 200, { signedIn: true, remoteRun: true, packages: pkg.ok ? pkg.value : [], packageError: pkg.ok ? null : pkg });
      }
      if (what === 'devices') {
        if (demo) return json(res, 200, { ok: true, source: 'demo', value: [{ id: '00000000-0000-4000-8000-00000000d001', name: 'CONTOSO-LAPTOP', user: 'adele@contoso.com', lastSync: '2026-11-29T14:50:00Z', os: '10.0.26100', compliance: 'compliant' }] });
        if (!token) return json(res, 200, notAuthorized('intuneDevices'));
        return json(res, 200, await searchDevices(token, url.searchParams.get('q') || ''));
      }
      if (what === 'result') {
        const ids = { deviceId: url.searchParams.get('deviceId') || '', scriptId: url.searchParams.get('scriptId') || '' };
        if (demo) return json(res, 200, { ok: true, source: 'demo', found: true, state: 'success', updated: new Date().toISOString(), report: DEMO_ORG.outlook });
        if (!token) return json(res, 200, notAuthorized('intuneScripts'));
        return json(res, 200, await readResult(token, ids));
      }
      if (what === 'run' && intuneRunPost) {
        if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { ok: false, message: 'Send JSON.' });
        let body = {};
        try { body = JSON.parse((await readBody(req, 4000)).toString('utf8') || '{}'); } catch { return json(res, 400, { ok: false, message: 'The request was not valid JSON.' }); }
        const problem = validRun(body);
        if (problem) return json(res, 400, { ok: false, authorized: true, label: 'Not sent', message: problem });
        if (demo) return json(res, 200, { ok: true, source: 'demo', sentAt: new Date().toISOString() });
        if (!token) return json(res, 200, notAuthorized('intuneRun'));
        const sent = await runOnDevice(token, { deviceId: body.deviceId, scriptId: body.scriptId });
        logLine('intune.run', { ok: sent.ok, device: body.deviceId, status: sent.status || 200 });
        return json(res, 200, sent);
      }
      return json(res, 404, { ok: false, message: 'Unknown Intune request.' });
    }

    // Config snapshots (Organization > Auditing/Logging > Config snapshots): one click reads the mail flow configuration
    // (read-only) and stores it in the snapshot store when SNAPSHOT_STORE_URL and SNAPSHOT_STORE_API_SCOPE are set, otherwise in the snapshots folder on the PC.
    // Starting one is a POST with a JSON body (the session cookie is SameSite=Lax, so other sites cannot start one).
    if (snapshotPost) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { state: 'error', message: 'Send JSON.' });
      if (!session?.sid) return json(res, 200, { state: 'error', message: 'Sign in first: a snapshot reads the tenant with your own sign-in.' });
      let body = {};
      try { body = JSON.parse((await readBody(req, 10000)).toString('utf8') || '{}'); } catch { return json(res, 400, { state: 'error', message: 'The request was not valid JSON.' }); }
      const snapshotStore = snapshotStoreFor(session);
      if (STORE.configured && !snapshotStore) return json(res, 200, { state: 'error', message: 'Sign in first: the snapshot store saves the snapshot with your own sign-in.' });
      return json(res, 200, startSnapshot(session.sid, { exoToken: session.exo?.access_token, ippsToken: session.compliance?.access_token, upn: await ensureUpn(session), label: String(body.label || ''), total: EXPORT_SECTIONS, save: snapshotStore ? snapshotStoreSaver(snapshotStore) : saveSnapshot }));
    }
    if (feedback && await feedback.handle({ req, res, url, session, json, send, readBody, logLine })) return;
    if (url.pathname === '/api/snapshots') {
      const snapshotStore = snapshotStoreFor(session);
      return json(res, 200, { ...(await listSnapshots({ snapshotStore })), snapshotStore: { configured: STORE.configured, url: STORE.url, problem: STORE.problem, needsSignIn: STORE.configured && !snapshotStore }, job: session?.sid ? snapshotStatus(session.sid) : { state: 'none' }, signedIn: Boolean(session?.sid), exchange: Boolean(session?.exo?.access_token), compliance: Boolean(session?.compliance?.access_token) });
    }
    if (url.pathname === '/api/snapshots/file') {
      const got = await readSnapshot(url.searchParams.get('id'), { snapshotStore: snapshotStoreFor(session) });
      if (!got.ok) return json(res, 404, got);
      return send(res, 200, JSON.stringify(got.cfg, null, 2), { 'content-type': 'application/json; charset=utf-8', 'content-disposition': `attachment; filename="${got.name}"` });
    }
    if (url.pathname === '/api/snapshots/diff') {
      const a = await readSnapshot(url.searchParams.get('a'), { snapshotStore: snapshotStoreFor(session) });
      if (!a.ok) return json(res, 200, a);
      const b = await readSnapshot(url.searchParams.get('b'), { snapshotStore: snapshotStoreFor(session) });
      if (!b.ok) return json(res, 200, b);
      return json(res, 200, { ...diffSnapshots(a.cfg, b.cfg), beforeName: a.name, afterName: b.name });
    }

    if (url.pathname === '/api/compliance') {
      return json(res, 200, await loadCompliance({
        demo: wantsDemo(url, session),
        graphToken: session?.graph?.access_token,
        exoToken: session?.exo?.access_token,
        ippsToken: session?.compliance?.access_token,
        organization: ORG,
        user: url.searchParams.get('user') || '',
        operation: url.searchParams.get('operation') || '',
        ...exoIdentity(session, await ensureUpn(session)),
      }));
    }

    if (url.pathname === '/api/dlp-backtest/types') {
      return json(res, 200, await loadTypes({ demo: wantsDemo(url, session), ippsToken: session?.compliance?.access_token, organization: ORG, ...exoIdentity(session, await ensureUpn(session)) }));
    }
    if (url.pathname === '/api/dlp-backtest/classify') {
      const q = url.searchParams;
      return json(res, 200, await loadClassify({
        demo: wantsDemo(url, session),
        graphToken: session?.graph?.access_token,
        ippsToken: session?.compliance?.access_token,
        mailbox: q.get('mailbox') || '', top: q.get('top') || '', start: q.get('start') || '', end: q.get('end') || '',
        rules: parseRules(q.get('rules')),
        organization: ORG,
        ...exoIdentity(session, await ensureUpn(session)),
      }));
    }
    if (backtestPost) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { ok: false, message: 'Send JSON.' });
      let body = {};
      try { body = JSON.parse((await readBody(req, 20000)).toString('utf8') || '{}'); } catch { return json(res, 400, { ok: false, message: 'The request was not valid JSON.' }); }
      if (body.confirm !== 'create-ex360-backtest-searches') return json(res, 400, { ok: false, authorized: true, label: 'Not confirmed', message: 'Tick the confirmation first: this creates compliance searches in your tenant.' });
      return json(res, 200, await runSearch({
        demo: wantsDemo(url, session),
        ippsToken: session?.compliance?.access_token,
        mailbox: String(body.mailbox || ''), start: String(body.start || ''), end: String(body.end || ''),
        rules: parseRules(JSON.stringify(body.rules || [])),
        organization: ORG,
        ...exoIdentity(session, await ensureUpn(session)),
      }));
    }

    if (url.pathname === '/api/ops') {
      return json(res, 200, await loadOps({
        demo: wantsDemo(url, session),
        area: url.searchParams.get('area') || '',
        exoToken: session?.exo?.access_token,
        ippsToken: session?.compliance?.access_token,
        organization: ORG,
        ...exoIdentity(session, await ensureUpn(session)),
      }));
    }

    if (url.pathname === '/api/org') {
      if (wantsDemo(url, session)) {
        const demoSettings = settingsFrom(demoOrgBundle());
        return json(res, 200, { source: 'demo', ...DEMO_ORG, settings: demoSettings.settings, settingsErrors: demoSettings.errors });
      }
      const identity = exoIdentity(session, await ensureUpn(session));
      const [licenses, domains, health, issues, exoRaw] = await Promise.all([
        loadLicenses(session.graph.access_token),
        loadDomains(session.graph.access_token),
        fetchHealth(session),
        fetchIssues(session),
        loadExchangeOrg(session.exo?.access_token, ORG, identity),
      ]);
      const exchange = shapeExchange(exoRaw);
      const full = settingsFrom(exoRaw);
      return json(res, 200, {
        settings: full.settings,
        settingsErrors: full.errors,
        source: 'live',
        tenant: session.account?.tenant || '',
        defender: exchange.defender !== false,
        skus: licenses.ok ? licenses.skus : licenses,
        domains: domains.ok ? domains.domains : domains,
        remoteDomains: exchange.remote,
        connectors: exchange.connectors,
        transportRules: exchange.transportRules,
        presets: [],
        antiSpam: exchange.antiSpam,
        antiPhish: exchange.antiPhish,
        safeLinks: exchange.safeLinks,
        safeAttachments: exchange.safeAttachments,
        quarantine: exchange.quarantine,
        config: exchange.config,
        health: health.ok ? { authorized: true, services: health.value, issues: issues.ok ? issues.value : [] } : health,
        exchangeError: exoRaw.ok ? null : exoRaw,
      });
    }

    if (url.pathname === '/api/mailboxes') {
      // Single recipient search: every recipient that can receive email, not only user mailboxes.
      // A real search must never be answered from the Contoso sample just because the sign-in is missing (owner report,
      // 2026-11-30: "No recipient matched" for the owner's own name right after a rebuild). Same rule as /api/trace.
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, signedOutTrace());
      if (wantsDemo(url, session)) {
        const q = (url.searchParams.get('q') || '').toLowerCase();
        const rows = [...DEMO_MAILBOXES, ...DEMO_RECIPIENTS].filter(m => !q || `${m.displayName} ${m.primary}`.toLowerCase().includes(q));
        return json(res, 200, { source: 'demo', value: rows.map(m => ({ id: m.id, source: 'demo', displayName: m.displayName, primary: m.primary, type: m.type, typeLabel: recipientType(m.type).label })) });
      }
      // Exchange Online adds dynamic distribution lists, room lists and mail-enabled public folders, which Graph does not list.
      const upn = await ensureUpn(session);
      const exchange = session.exo?.access_token ? q => runExo({ token: session.exo.access_token, organization: ORG, mode: 'search', args: { q }, ...exoIdentity(session, upn), timeoutMs: 60000 }) : null;
      const found = await searchRecipients(session.graph.access_token, url.searchParams.get('q') || '', exchange);
      if (!found.ok) return json(res, 200, found);
      return json(res, 200, { source: 'live', value: found.value, skipped: found.skipped });
    }

    if (url.pathname === '/api/mailbox') {
      const id = url.searchParams.get('id') || '';
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, signedOutTrace());
      if (wantsDemo(url, session)) {
        const mailbox = demoRecipient(id);
        if (!mailbox) return json(res, 200, { ok: false, message: 'No Contoso recipient matches that name.' });
        return json(res, 200, { source: 'demo', view: buildMailboxView(DEMO_ORG, mailbox) });
      }
      const source = ['user', 'group', 'contact', 'exo'].includes(url.searchParams.get('source')) ? url.searchParams.get('source') : 'user';
      const live = await loadMailboxLive(session.graph.access_token, session.exo?.access_token, ORG, id, exoIdentity(session, await ensureUpn(session)), source);
      if (!live.ok) return json(res, 200, live);
      const org = { transportRules: [], connectors: [], presets: [], antiSpam: [], antiPhish: [], safeLinks: [], safeAttachments: [], quarantine: [], defender: true, skus: [] };
      return json(res, 200, { source: 'live', view: buildMailboxView(org, live.mailbox), exchange: live.mailbox.exchange });
    }

    if (url.pathname === '/api/report' || url.pathname === '/api/report.pdf' || url.pathname === '/api/report.mhtml') {
      const id = (url.searchParams.get('id') || '').slice(0, 200);
      if (!id) return json(res, 400, { ok: false, message: 'Pick a mailbox first.' });
      const report = await buildReport({
        session, id, demo: wantsDemo(url, session), organization: ORG,
        identity: exoIdentity(session, await ensureUpn(session)),
        timeZone: url.searchParams.get('tz') || '', fresh: url.searchParams.get('fresh') === '1',
      });
      if (url.pathname === '/api/report') return json(res, 200, report.sections ? { ok: true, report } : report);
      if (!report.sections) return send(res, 400, report.message || 'The report could not be built.');
      if (url.pathname === '/api/report.mhtml') {
        // The same report as one self-contained web archive. Built in memory and streamed; never written to disk.
        return send(res, 200, reportMhtml(report), {
          'content-type': 'multipart/related; type="text/html"',
          'content-disposition': `attachment; filename="${reportMhtmlFileName(report)}"`,
        });
      }
      // Built in memory and streamed to the browser. Ex360 never writes the PDF to disk.
      return send(res, 200, reportPdf(report, { compress: deflateSync }), {
        'content-type': 'application/pdf',
        'content-disposition': `attachment; filename="${reportFileName(report)}"`,
      });
    }

    if (url.pathname === '/api/rights') {
      // Single recipient: does your Exchange role include the change each page links to? Read once per sign-in.
      if (wantsDemo(url, session)) return json(res, 200, { source: 'demo', value: ALL_CHANGE_CHECKS.map(c => ({ cmdlet: c.cmdlet, available: true, missing: [] })) });
      if (!session.exo?.access_token) return json(res, 200, { ok: false, ...notAuthorized('exchange') });
      if (!session.rights || Date.now() - session.rights.at > 15 * 60 * 1000) {
        const exo = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'rights', args: { checks: ALL_CHANGE_CHECKS }, ...exoIdentity(session, await ensureUpn(session)), timeoutMs: 90000 });
        const rows = exo?.ok ? (exo.commands || []).find(c => c.name === 'rights') : null;
        if (!rows?.ok) return json(res, 200, { ok: false, label: 'Could not check your role', message: exo?.message || 'Exchange Online PowerShell did not answer.', authorized: true });
        session.rights = { at: Date.now(), value: rows.value || [] };
      }
      return json(res, 200, { source: 'live', value: session.rights.value });
    }


    // Single recipient > Group and DL Memberships.
    if (url.pathname === '/api/group-memberships') {
      const address = (url.searchParams.get('address') || '').slice(0, 320);
      const userId = (url.searchParams.get('id') || '').slice(0, 200);
      if (!address) return json(res, 400, { ok: false, message: 'Pick a recipient first.' });
      if (wantsDemo(url, session)) return json(res, 200, { ok: true, source: 'demo', value: demoMemberships() });
      if (!session?.exo?.access_token) return json(res, 200, { ok: false, ...notAuthorized('exchange') });
      const [exo, flags] = await Promise.all([
        runExo({ token: session.exo.access_token, organization: ORG, mode: 'memberships', args: { identity: address }, ...exoIdentity(session, await ensureUpn(session)), timeoutMs: 240000 }),
        /^[0-9a-f-]{36}$/i.test(userId) ? groupFlags(session.graph?.access_token, userId) : Promise.resolve({ ok: true, value: [] }),
      ]);
      if (!exo?.ok) return json(res, 200, exo?.authorized === false ? exo : { ok: false, authorized: true, label: 'Could not read', message: exo?.message || 'Exchange Online PowerShell did not answer.' });
      const part = name => (exo.commands || []).find(c => c.name === name) || { ok: false };
      const problems = ['direct', 'nested', 'owned', 'ddl'].filter(n => !part(n).ok).map(n => ({ read: n, message: part(n).error || 'did not answer' }));
      if (!flags.ok) problems.push({ read: 'graph', message: flags.message || 'Microsoft Graph did not answer.' });
      const rows = mergeMemberships({ direct: part('direct').value, nested: part('nested').value, owned: part('owned').value, ddl: part('ddl').value }, flags.ok ? flags.value : []);
      // Dynamic Microsoft 365 groups are in Exchange as GroupMailbox; Graph adds the ones Exchange cannot filter (none
      // for mail-enabled groups) and marks them dynamic.
      return json(res, 200, { ok: true, source: 'live', value: rows, problems, readAt: new Date().toISOString() });
    }
    if (url.pathname === '/api/group-detail') {
      const group = (url.searchParams.get('group') || '').slice(0, 320);
      if (!group) return json(res, 400, { ok: false, message: 'Pick a group first.' });
      if (wantsDemo(url, session)) return json(res, 200, { ok: true, source: 'demo', value: demoGroupDetail(group) });
      if (!session?.exo?.access_token) return json(res, 200, { ok: false, ...notAuthorized('exchange') });
      const exo = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'groupdetail', args: { identity: group }, ...exoIdentity(session, await ensureUpn(session)), timeoutMs: 180000 });
      const cmd = (exo?.commands || [])[0];
      if (!exo?.ok || !cmd?.ok) return json(res, 200, exo?.authorized === false ? exo : { ok: false, authorized: true, label: 'Could not read the group', message: exo?.message || cmd?.error || 'Exchange Online PowerShell did not answer.' });
      return json(res, 200, { ok: true, source: 'live', value: cmd.value[0] });
    }
    if (url.pathname === '/api/group-rights') {
      // Fresh every time (no cache): after an elevation the answer changes.
      const op = url.searchParams.get('op') || '';
      const type = url.searchParams.get('type') || '';
      const need = needFor(op, type);
      const checks = NEEDS[need]?.exo || [];
      const config = { e360Url: E360_URL, prefix: GROUP_WRITE_PREFIX, need, activate: NEEDS[need]?.activate || [], graphWrite: need === 'dynm365' ? hasGroupWriteScope(session?.graph?.access_token) : null };
      if (wantsDemo(url, session)) return json(res, 200, { ok: true, source: 'demo', value: checks.map(c => ({ cmdlet: c.cmdlet, available: true, missing: [] })), ...config });
      if (!checks.length || need === 'read') return json(res, 200, { ok: true, source: 'live', value: [], ...config });
      if (!session?.exo?.access_token) return json(res, 200, { ok: false, ...notAuthorized('exchange'), ...config });
      const exo = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'rights', args: { checks }, ...exoIdentity(session, await ensureUpn(session)), timeoutMs: 90000 });
      const rows = exo?.ok ? (exo.commands || []).find(c => c.name === 'rights') : null;
      if (!rows?.ok) return json(res, 200, { ok: false, authorized: true, label: 'Could not check your role', message: exo?.message || 'Exchange Online PowerShell did not answer.', ...config });
      return json(res, 200, { ok: true, source: 'live', value: rows.value || [], ...config });
    }
    if (groupChangePost) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { ok: false, message: 'Send JSON.' });
      const origin = req.headers.origin;
      if (origin && !/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin) && origin !== `${url.protocol}//${url.host}`) return json(res, 403, { ok: false, message: 'Changes are accepted only from Ex360 itself.' });
      let body = {};
      try { body = JSON.parse((await readBody(req, 20000)).toString('utf8') || '{}'); } catch { return json(res, 400, { ok: false, message: 'The request was not valid JSON.' }); }
      if (body.confirm !== CONFIRM_WORD) return json(res, 400, { ok: false, authorized: true, label: 'Not confirmed', message: 'Tick the confirmation first: this changes your tenant.' });
      const problem = checkChange(body, { prefix: '' });
      if (problem) return json(res, 400, { ok: false, authorized: true, label: 'Not sent', message: problem });
      const def = WIZARD_OPS[body.op];
      logLine('group.change', { op: body.op, prefix: GROUP_WRITE_PREFIX || '(none)' });
      if (wantsDemo(url, session)) return json(res, 200, { ok: true, source: 'demo', op: body.op, demo: true, ran: [], message: 'Demo: nothing was changed.' });
      if (def.graph) {
        if (!hasGroupWriteScope(session?.graph?.access_token)) return json(res, 200, { ok: false, ...notAuthorized('groupWrite') });
        return json(res, 200, await setMembershipRule(session.graph.access_token, body.group, String(body.rule), { prefix: GROUP_WRITE_PREFIX }));
      }
      if (!session?.exo?.access_token) return json(res, 200, { ok: false, ...notAuthorized('exchange') });
      const args = { op: body.op, group: String(body.group || ''), member: String(body.member || ''), from: String(body.from || ''), value: body.value, filter: String(body.filter || ''), prefix: GROUP_WRITE_PREFIX, types: def.types };
      const out = await runGroupChange({ token: session.exo.access_token, organization: ORG, args, ...exoIdentity(session, await ensureUpn(session)) });
      return json(res, 200, out);
    }

    if (url.pathname === '/api/signins') {
      if (wantsDemo(url, session)) {
        const mailbox = demoRecipient(url.searchParams.get('id') || '');
        return json(res, 200, { source: 'demo', value: mailbox?.signIns || [] });
      }
      const upn = url.searchParams.get('upn') || '';
      const rows = await loadSignIns(session.graph.access_token, { id: url.searchParams.get('id') || '', upn });
      return json(res, 200, rows.ok ? { source: 'live', value: rows.value } : rows);
    }

    if (url.pathname === '/api/trace') {
      const traceArgs = normalizeTraceArgs(name => url.searchParams.get(name));
      const query = { ...traceArgs, command: traceCommand(traceArgs) };
      if (!hasTraceFilter(traceArgs)) return json(res, 200, { ok: false, label: 'Search', authorized: true, message: 'Enter a sender, a recipient, a message ID or a subject.', query });
      // A trace for a real message must never be answered from the Contoso sample just because the
      // sign-in is missing (Ex360 restarted, another browser): say so instead of returning empty demo rows.
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), query });
      if (wantsDemo(url, session)) return json(res, 200, { ...demoTrace(traceArgs), query });
      if (!session.exo?.access_token) return json(res, 200, { ...notAuthorized('trace'), query });
      const upn = await ensureUpn(session);
      const result = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'trace', ...exoIdentity(session, upn), args: traceArgs });
      return json(res, 200, { source: 'live', ...result, query: { ...query, account: upn || '' } });
    }

    // Connectors > Queued messages: Get-MessageTraceV2 -Status Pending plus the Defer events of the newest ones. Read-only.
    // Connectors enrichment: every connector setting, audit changes and 7 days of trace. Read-only.
    if (url.pathname === '/api/connectors') {
      const query = { days: TRAFFIC_DAYS, commands: connectorCommands(TRAFFIC_DAYS) };
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), query });
      if (wantsDemo(url, session)) return json(res, 200, { ...demoConnectors(), query });
      if (!session.exo?.access_token) return json(res, 200, { ...notAuthorized('exchange'), query });
      const upn = await ensureUpn(session);
      const result = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'connectors', ...exoIdentity(session, upn), args: { days: TRAFFIC_DAYS }, timeoutMs: 240000 });
      // Only smart hosts the tenant's own outbound connectors name can be checked over port 25.
      const outbound = (result?.commands || []).find(c => c?.name === 'outbound' && c.ok);
      session.smartHosts = new Set(smartHostsOf(outbound?.value || []));
      return json(res, 200, { source: 'live', ...result, query: { ...query, account: upn || '' } });
    }
    // Organization > Threat policies: every setting of one area's policies, rules or lists, plus 90 days of admin
    // audit log changes to them. Read-only (mode 'threat' runs only Get- and Search- cmdlets).
    if (url.pathname === '/api/threat') {
      const area = url.searchParams.get('area') || '';
      if (!isThreatArea(area)) return json(res, 200, { ok: false, message: 'Unknown threat policies area.' });
      const query = { area, commands: threatCommands(area) };
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), query });
      if (wantsDemo(url, session)) return json(res, 200, { ...demoThreat(area), query });
      if (!session.exo?.access_token) return json(res, 200, { ...notAuthorized('exchange'), query });
      const upn = await ensureUpn(session);
      const result = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'threat', ...exoIdentity(session, upn), args: { area }, timeoutMs: 240000 });
      return json(res, 200, { source: 'live', ...result, query: { ...query, account: upn || '' } });
    }
    // Smart host health: DNS, then EHLO / STARTTLS / QUIT on port 25 to read the certificate. No mail is sent.
    if (url.pathname === '/api/smarthost') {
      const host = validSmartHost(url.searchParams.get('host') || '');
      if (!host) return json(res, 200, { ok: false, message: 'That is not a host name or IPv4 address.' });
      if (wantsDemo(url, session)) return json(res, 200, demoSmartHost(host));
      if (!session) return json(res, 200, signedOutTrace());
      if (!session.smartHosts?.has(host)) return json(res, 200, { ok: false, host, message: 'Ex360 checks only smart hosts named by your outbound connectors. Open the Connectors page again so it reads them first.' });
      return json(res, 200, { source: 'live', ...(await checkSmartHost(host)) });
    }

    // Organization > Mail-Flow > Rule test: trace + Transport rule events for the test pack, and the transport rule report for one rule.
    // Read-only (mode 'ruletest' runs only Get- cmdlets).
    if (url.pathname === '/api/rule-test') {
      const args = {
        sender: (url.searchParams.get('sender') || '').trim().slice(0, 320),
        rule: (url.searchParams.get('rule') || '').trim().slice(0, 256),
        days: Math.min(10, Math.max(1, Number(url.searchParams.get('days')) || 2)),
      };
      const query = { ...args, commands: ruleTestCommands(args) };
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), query });
      if (wantsDemo(url, session)) { const d = demoRun(); return json(res, 200, { source: 'demo', commands: [{ name: 'trace', ok: true, value: d.trace }, { name: 'details', ok: true, value: d.details }, { name: 'hits', ok: true, value: d.hits }], query }); }
      if (!/^[^@\s]+@[^@\s]+$/.test(args.sender)) return json(res, 200, { ok: false, label: 'Sender needed', authorized: true, message: 'Fill in From (the mailbox that sent the test pack).', query });
      if (!session.exo?.access_token) return json(res, 200, { ...notAuthorized('trace'), query });
      const upn = await ensureUpn(session);
      const result = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'ruletest', ...exoIdentity(session, upn), args, timeoutMs: 240000 });
      return json(res, 200, { source: 'live', ...result, query: { ...query, account: upn || '' } });
    }

    // Organization > Compliance > Holds and recovery: every mailbox (active, group, inactive, soft-deleted) with every hold,
    // named from Purview, plus Entra deleted users and groups. Read-only: PowerShell modes 'holds' (Exchange) and
    // 'holdsipps' (Security & Compliance) run Get- cmdlets only, and Graph is read with GET. Takes a minute on a big tenant.
    // Organization > Compliance > Retention and hold policies: every policy object that keeps, holds or deletes data.
    if (url.pathname === '/api/retention-map') {
      const query = { commands: mapCommands() };
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), query });
      if (wantsDemo(url, session)) return json(res, 200, { source: 'demo', ok: true, report: shapeMap(demoMap()), query });
      if (!session.exo?.access_token) return json(res, 200, { ...notAuthorized('exchange'), query });
      const upn = await ensureUpn(session);
      const who = exoIdentity(session, upn);
      const started = Date.now();
      const [exo, ipps, groupExpiry, organization, skus] = await Promise.all([
        runExo({ token: session.exo.access_token, organization: ORG, mode: 'retentionmap', ...who, args: {}, timeoutMs: 900000 }),
        session.compliance?.access_token
          ? runExo({ token: session.compliance.access_token, organization: ORG, mode: 'retentionmapipps', ...who, args: {}, timeoutMs: 300000 })
          : Promise.resolve(notAuthorized('ipps', 'Compliance PowerShell is not connected, so Purview policies, labels and eDiscovery holds are not listed. Use Sign in (it connects everything), then Read every policy again.')),
        session.graph?.access_token ? graphList(session.graph.access_token, '/groupLifecyclePolicies', 'directory', 1) : Promise.resolve(notAuthorized('directory')),
        // The top of the org chart: the tenant and its subscriptions (Graph GET only).
        session.graph?.access_token ? graphList(session.graph.access_token, '/organization?$select=id,displayName,verifiedDomains', 'directory', 1) : Promise.resolve(notAuthorized('directory')),
        session.graph?.access_token ? graphList(session.graph.access_token, '/subscribedSkus?$select=skuPartNumber,capabilityStatus,consumedUnits,prepaidUnits', 'skus', 1) : Promise.resolve(notAuthorized('skus')),
      ]);
      if (exo && exo.ok === false && !exo.commands) return json(res, 200, { ...exo, query: { ...query, account: upn || '' } });
      return json(res, 200, { source: 'live', ok: true, report: shapeMap({ exo, ipps, graph: { groupExpiry, organization, skus } }), seconds: Math.round((Date.now() - started) / 1000), compliance: ipps && ipps.ok !== false ? true : { label: ipps?.label || 'Not read', message: ipps?.message || '', authorized: ipps?.authorized }, query: { ...query, account: upn || '' } });
    }

    if (url.pathname === '/api/holds') {
      const limit = folderLimit(url.searchParams.get('folders'));
      const query = { commands: holdsCommands(), folderLimit: limit };
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), query });
      if (wantsDemo(url, session)) return json(res, 200, { source: 'demo', ok: true, report: shapeHolds(demoHolds()), query });
      if (!session.exo?.access_token) return json(res, 200, { ...notAuthorized('exchange'), query });
      const result = await readHolds(session, { limit });
      return json(res, 200, { ...result, query: { ...query, account: result.account || '' } });
    }

    // Holds and recovery > Saved runs: a run that is stored on the PC and compared with the last one (daily), or a full
    // Recoverable Items refresh (weekly). One run at a time; the page polls /api/holds/runs for the result.
    if (holdsRunPost) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { started: false, message: 'Send JSON.' });
      if (!session?.exo?.access_token) return json(res, 200, { started: false, message: 'Sign in first: a saved run reads the tenant with your own sign-in.' });
      let body = {};
      try { body = JSON.parse((await readBody(req, 10000)).toString('utf8') || '{}'); } catch { return json(res, 400, { started: false, message: 'The request was not valid JSON.' }); }
      const kind = body.kind === 'full' ? 'full' : 'daily';
      const out = startHoldsRun({ kind, limit: folderLimit(body.folders ?? 10000), by: 'you', runner: holdsRunner(session) });
      return json(res, 200, { started: out.started, job: out.job, message: out.started ? '' : 'A saved run is already running. Its result shows here when it finishes.' });
    }
    if (holdsSchedulePost) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { ok: false, message: 'Send JSON.' });
      if (!session?.graph?.access_token) return json(res, 200, { ok: false, message: 'Sign in first.' });
      let body = {};
      try { body = JSON.parse((await readBody(req, 10000)).toString('utf8') || '{}'); } catch { return json(res, 400, { ok: false, message: 'The request was not valid JSON.' }); }
      const saved = saveSchedule(body, null);
      return json(res, 200, { ...saved, ...scheduleView() });
    }
    if (url.pathname === '/api/holds/runs') {
      const info = { kinds: RUN_KINDS, rereadRules: REREAD_RULES, auditOperations: AUDIT_OPERATIONS, folder: runsHostDir() };
      const signedOutRuns = () => json(res, 200, { ...signedOutTrace(), ...info, runs: [], job: { state: 'none' }, ...scheduleView(), latest: null, signedIn: false });
      // Signed out: the signed-out answer, never the demo runs (wantsDemo() is true without a session).
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return signedOutRuns();
      if (wantsDemo(url, session)) {
        const { prev, curr } = demoRuns();
        return json(res, 200, { source: 'demo', ...info, runs: [{ name: 'holds-demo-daily.json', at: curr.at, kind: 'daily', bytes: 48211 }, { name: 'holds-demo-full.json', at: prev.at, kind: 'full', bytes: 50377 }], job: { state: 'none' }, ...scheduleViewDemo(), latest: { ...curr, comparedWith: 'holds-demo-full.json', changes: diffRuns(prev, curr) } });
      }
      // Saved runs hold mailbox names, holds and audit entries: only for someone signed in to this Exchange 360.
      if (!session?.graph?.access_token) return signedOutRuns();
      const list = listRuns();
      const latest = list.value[0] ? readRun(list.value[0].name) : null;
      return json(res, 200, { source: 'live', ...info, runs: list.value, problem: list.problem, job: holdsJob(), ...scheduleView(), latest: latest?.ok ? latest.run : null, signedIn: Boolean(session?.exo?.access_token) });
    }
    // Holds and recovery > History: every hold and policy created, changed and deleted, kept on the PC. Sign-in only.
    if (url.pathname === '/api/holds/history') {
      const info = { file: historyHostPath(), policyOperations: POLICY_OPERATIONS };
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), ...info, entries: [], total: 0 });
      if (wantsDemo(url, session)) { const entries = demoHistory(); return json(res, 200, { source: 'demo', ...info, entries, total: entries.length }); }
      if (!session?.graph?.access_token) return json(res, 200, { ...signedOutTrace(), ...info, entries: [], total: 0 });
      const got = readHistory();
      return json(res, 200, { source: 'live', ...info, entries: got.entries.slice(0, 5000), total: got.entries.length, bad: got.bad, problem: got.problem });
    }
    if (url.pathname === '/api/holds/history.csv') {
      if (!session?.graph?.access_token) return json(res, 401, { ...signedOutTrace(), ok: false });
      const got = readHistory();
      return send(res, 200, `\ufeff${historyCsv(got.entries)}`, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="holds-history.csv"' });
    }
    if (url.pathname === '/api/holds/runs/file') {
      if (!session?.graph?.access_token) return json(res, 401, { ...signedOutTrace(), ok: false });
      const got = readRun(url.searchParams.get('name'));
      return json(res, got.ok ? 200 : 404, got.ok ? { ok: true, name: got.name, run: got.run } : got);
    }

    // Mailboxes > Mailbox storage and quotas: the latest saved run (or one picked by name) with the trend from every
    // saved run. Weekly storage runs: the saved runs, the running job and the schedule. Saved runs hold mailbox names:
    // only for someone signed in to this Exchange 360.
    if (url.pathname === '/api/quotas' || url.pathname === '/api/quotas/runs') {
      const info = { commands: QUOTA_COMMANDS, folder: quotaHostDir() };
      const signedOutQuotas = () => json(res, 200, { ...signedOutTrace(), ...info, runs: [], run: null, trend: {}, job: { state: 'none' }, ...quotaScheduleView(), signedIn: false });
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return signedOutQuotas();
      if (wantsDemo(url, session)) {
        const at = new Date().toISOString();
        const run = summarizeQuotaRun(shapeQuotas(demoQuotaExo()), { at, seconds: 41, account: 'admin@contoso.com', by: 'schedule' });
        const trend = trendByKey([...demoQuotaHistory(run.rows, at), ...run.rows.filter(r => Number.isFinite(r.bytes)).map(r => ({ at, key: r.key, bytes: r.bytes, limit: r.limit }))]);
        return json(res, 200, { source: 'demo', ...info, runs: [{ name: 'quota-demo.json', at, bytes: 18211 }], run, trend, job: { state: 'none' }, schedule: { ...QUOTA_DEFAULT_SCHEDULE }, state: { lastResult: 'saved', lastMessage: 'Demo: saved quota-demo.json.' }, next: quotaNextWords(QUOTA_DEFAULT_SCHEDULE), signedIn: true });
      }
      if (!session?.graph?.access_token) return signedOutQuotas();
      const list = listQuotaRuns();
      const wanted = url.searchParams.get('run');
      const got = wanted ? readQuotaRun(wanted) : list.value[0] ? readQuotaRun(list.value[0].name) : null;
      const base = { source: 'live', ...info, runs: list.value, problem: list.problem || (got && !got.ok ? got.message : ''), job: quotaJob(), ...quotaScheduleView(), signedIn: Boolean(session?.exo?.access_token) };
      if (url.pathname === '/api/quotas/runs') return json(res, 200, base);
      const history = readQuotaHistory();
      return json(res, 200, { ...base, run: got?.ok ? got.run : null, trend: trendByKey(history.entries), historyProblem: history.problem, historyBad: history.bad });
    }
    if (quotaRunPost) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { started: false, message: 'Send JSON.' });
      if (!session?.exo?.access_token) return json(res, 200, { started: false, message: 'Sign in first: a saved run reads the tenant with your own sign-in.' });
      const out = startQuotaRun({ by: 'you', runner: quotaRunner(session) });
      return json(res, 200, { started: out.started, job: out.job, message: out.started ? '' : 'A storage run is already running. Its result shows here when it finishes.' });
    }
    if (quotaSchedulePost) {
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) return json(res, 415, { ok: false, message: 'Send JSON.' });
      if (!session?.graph?.access_token) return json(res, 200, { ok: false, message: 'Sign in first.' });
      let body = {};
      try { body = JSON.parse((await readBody(req, 10000)).toString('utf8') || '{}'); } catch { return json(res, 400, { ok: false, message: 'The request was not valid JSON.' }); }
      const saved = saveQuotaSchedule(body, null);
      return json(res, 200, { ...saved, ...quotaScheduleView() });
    }

    if (url.pathname === '/api/queue') {
      const queueArgs = normalizeQueueArgs(name => url.searchParams.get(name));
      const query = { ...queueArgs, command: queueCommand(queueArgs) };
      if (!session && url.searchParams.get('demo') !== '1' && process.env.EX360_DEMO !== '1') return json(res, 200, { ...signedOutTrace(), query });
      if (wantsDemo(url, session)) return json(res, 200, { ...demoQueue(queueArgs), query });
      if (!session.exo?.access_token) return json(res, 200, { ...notAuthorized('trace'), query });
      const upn = await ensureUpn(session);
      const result = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'queue', ...exoIdentity(session, upn), args: queueArgs, timeoutMs: 240000 });
      return json(res, 200, { source: 'live', ...result, query: { ...query, account: upn || '' } });
    }

    if (url.pathname === '/api/quarantine') {
      const qArgs = {
        recipient: (url.searchParams.get('recipient') || '').slice(0, 320),
        sender: (url.searchParams.get('sender') || '').slice(0, 320),
        days: Math.min(30, Math.max(1, Number(url.searchParams.get('days')) || 14)),
        all: url.searchParams.get('all') === '1',
      };
      if (wantsDemo(url, session)) return json(res, 200, demoQuarantine(qArgs));
      if (!session.exo?.access_token) return json(res, 200, notAuthorized('exchange'));
      const result = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'quarantine', ...exoIdentity(session, await ensureUpn(session)), args: qArgs });
      return json(res, 200, { source: 'live', ...result });
    }

    // Single recipient > Lockouts and quarantine, and Mail clients and devices; Organization > Messaging apps. Read-only.
    if (url.pathname === '/api/lockouts' || url.pathname === '/api/mail-clients') {
      const address = (url.searchParams.get('address') || '').slice(0, 320);
      const upn = (url.searchParams.get('upn') || '').slice(0, 320);
      const userId = (url.searchParams.get('id') || '').slice(0, 64);
      const period = url.searchParams.get('period') || 'D30';
      if (!address) return json(res, 400, { ok: false, message: 'Pick a recipient first.' });
      const lockouts = url.pathname === '/api/lockouts';
      if (wantsDemo(url, session)) return json(res, 200, lockouts ? demoLockouts() : demoMailClients(period));
      if (!session.graph?.access_token) return json(res, 200, notAuthorized('directory'));
      const exoMode = what => async () => {
        if (!session.exo?.access_token) return { ok: false, ...notAuthorized('exchange') };
        return runExo({ token: session.exo.access_token, organization: ORG, mode: 'recipientextra', args: { identity: address, upn, what }, ...exoIdentity(session, await ensureUpn(session)), timeoutMs: 180000 });
      };
      // Two Exchange runs side by side: this person, and the organization-wide lists.
      if (lockouts) return json(res, 200, await loadLockouts({ token: session.graph.access_token, id: userId, upn, address, exo: exoMode('lockout'), exoOrg: exoMode('lockoutOrg') }));
      const exoDevices = async () => {
        const parts = exoParts(await exoMode('devices')());
        const read = parts?.error || parts?.devices || { ok: false, authorized: true, label: 'Could not read', message: 'Exchange Online PowerShell did not answer.' };
        return read.ok ? { ok: true, value: deviceRows(read.value) } : read;
      };
      return json(res, 200, await loadMailClients({ token: session.graph.access_token, id: userId, upn, address, exoDevices, period }));
    }
    if (url.pathname === '/api/email-apps') {
      const period = url.searchParams.get('period') || 'D30';
      if (wantsDemo(url, session)) return json(res, 200, demoEmailApps(period));
      if (!session.graph?.access_token) return json(res, 200, notAuthorized('reports'));
      return json(res, 200, await loadEmailApps({ token: session.graph.access_token, period }));
    }

    if (url.pathname === '/api/recipient-extra') {
      // Single recipient: Mobile devices, Calendar and folder permissions, Admin changes, Licenses and service plans.
      const what = url.searchParams.get('what') || '';
      const address = (url.searchParams.get('address') || '').slice(0, 320);
      const userId = (url.searchParams.get('id') || '').slice(0, 200);
      if (!EXTRA_KINDS.includes(what) || !address) return json(res, 400, { ok: false, message: 'Pick a recipient first.' });
      if (wantsDemo(url, session)) return json(res, 200, demoExtra(what, address));
      const exo = async () => {
        if (!session.exo?.access_token) return { ok: false, ...notAuthorized('exchange') };
        const raw = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'recipientextra', args: { identity: address, what }, ...exoIdentity(session, await ensureUpn(session)), timeoutMs: 180000 });
        if (!raw?.ok && !raw?.commands) return raw?.authorized === false ? { ...raw, ok: false } : { ok: false, authorized: true, label: 'Could not read', message: raw?.message || 'Exchange Online PowerShell did not answer.' };
        const cmd = (raw.commands || [])[0];
        return cmd ? exoPart(cmd) : { ok: false, authorized: true, label: 'Could not read', message: 'Exchange Online PowerShell returned nothing.' };
      };
      const graphUser = encodeURIComponent(/^[0-9a-f-]{36}$/i.test(userId) ? userId : address);
      if (what === 'devices') { const r = await exo(); return json(res, 200, r.ok ? { ok: true, source: 'live', value: deviceRows(r.value) } : r); }
      if (what === 'folders') { const r = await exo(); return json(res, 200, r.ok ? { ok: true, source: 'live', value: folderRows(r.value) } : r); }
      if (what === 'audit') {
        const [ex, dir] = await Promise.all([
          exo(),
          /^[0-9a-f-]{36}$/i.test(userId) ? graphList(session.graph.access_token, `/auditLogs/directoryAudits?$filter=${encodeURIComponent(`targetResources/any(t:t/id eq '${userId}')`)}&$top=50`, 'directoryAudit', 2) : Promise.resolve({ ok: true, value: [] }),
        ]);
        return json(res, 200, { ok: true, source: 'live', days: AUDIT_DAYS, exchange: ex.ok ? { ok: true, value: auditRows(ex.value) } : ex, directory: dir.ok ? { ok: true, value: directoryRows(dir.value) } : dir });
      }
      // licenses
      const [details, user] = await Promise.all([
        graphList(session.graph.access_token, `/users/${graphUser}/licenseDetails`, 'users', 2),
        graphGet(session.graph.access_token, `/users/${graphUser}?$select=id,licenseAssignmentStates`, 'users'),
      ]);
      if (!details.ok) return json(res, 200, details);
      const states = user.ok ? user.json.licenseAssignmentStates || [] : [];
      const groupIds = [...new Set(states.map(s => s.assignedByGroup).filter(Boolean))].slice(0, 20);
      const names = {};
      await Promise.all(groupIds.map(async gid => { const g = await graphGet(session.graph.access_token, `/groups/${encodeURIComponent(gid)}?$select=displayName`, 'groups'); if (g.ok) names[gid] = g.json.displayName; }));
      return json(res, 200, { ok: true, source: 'live', value: licenseRows(details.value, states, names) });
    }

    if (url.pathname === '/api/recipients') {
      if (wantsDemo(url, session)) return json(res, 200, { source: 'demo', ...shapeRecipients(demoRecipientsBundle()) });
      if (!session.exo?.access_token) return json(res, 200, { source: 'live', ...shapeRecipients(notAuthorized('exchange')) });
      const raw = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'recipients', ...exoIdentity(session, await ensureUpn(session)) });
      const shaped = shapeRecipients(raw);
      // Shared mailboxes: whether the user object can sign in directly. One Graph read each, capped at 50.
      await Promise.all(shaped.shared.slice(0, 50).map(async box => {
        if (!box.ExternalDirectoryObjectId) return;
        const u = await graphGet(session.graph.access_token, `/users/${encodeURIComponent(box.ExternalDirectoryObjectId)}?$select=accountEnabled`, 'users');
        if (u.ok) box.AccountEnabled = u.json.accountEnabled;
      }));
      return json(res, 200, { source: 'live', ...shaped });
    }

    if (url.pathname === '/api/headers') {
      if (wantsDemo(url, session)) return json(res, 200, { source: 'demo', headers: SAMPLES.spoof.headers });
      const result = await loadMessageHeaders(session.graph.access_token, url.searchParams.get('user') || '', url.searchParams.get('internetMessageId') || '');
      return json(res, 200, result);
    }

    if (url.pathname === '/' || url.pathname === '/index.html') {
      const file = path.join(publicDir, 'index.html');
      return send(res, 200, await readFile(file), { 'content-type': TYPES['.html'] });
    }
    const base = url.pathname.startsWith('/lib/') ? libDir : publicDir;
    const rel = url.pathname.startsWith('/lib/') ? url.pathname.slice('/lib/'.length) : url.pathname;
    const file = safeFile(base, rel);
    if (!file || !existsSync(file) || !statSync(file).isFile()) return send(res, 404, 'Not found');
    const type = TYPES[path.extname(file)] || 'application/octet-stream';
    if (req.method === 'HEAD') return send(res, 200, '', { 'content-type': type });
    res.writeHead(200, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'strict-transport-security': HSTS });
    createReadStream(file).pipe(res);
    return;
  } catch (error) {
    logLine('request', { path: url.pathname, error: clip(error.message || '') });
    json(res, 500, { ok: false, message: error.message || 'The request failed.' });
  }
});

function signInFailure(text) {
  const hit = lookupSignInError(text);
  if (!hit) return `Sign-in was not completed. ${text}`;
  return `${hit.code}. ${hit.cause} ${hit.fix}`;
}

function accountFromToken(access) {
  try {
    const payload = JSON.parse(Buffer.from(access.split('.')[1], 'base64url').toString('utf8'));
    return { name: payload.name || '', username: payload.preferred_username || payload.upn || '', tenant: payload.tid || '', oid: payload.oid || '' };
  } catch { return { name: '', username: '', tenant: '', oid: '' }; }
}

// Holds and recovery: every read the report makes, with the person's own tokens. Used by Run the report, by saved runs
// and by the schedule. `prev` (daily runs) and `audit` (saved runs) come from server/holds-runs.mjs.
async function readHolds(session, { limit, prev = null, audit = null } = {}) {
  const upn = await ensureUpn(session);
  const who = exoIdentity(session, upn);
  const started = Date.now();
  const graphToken = session.graph?.access_token;
  const args = { folderLimit: limit, ...(prev ? { folderMode: 'daily', prev } : {}), ...(audit ? { audit } : {}) };
  // Saved runs (audit set) also read every Purview policy setting (the Retention and hold policies read), for the
  // history of holds and policies created, changed and deleted (lib/holds-history.js historyInput).
  const wantHistory = Boolean(audit);
  const [exo, ipps, deletedUsers, deletedGroups, policyIpps] = await Promise.all([
    runExo({ token: session.exo.access_token, organization: ORG, mode: 'holds', ...who, args, timeoutMs: Math.min(3 * 3600000, 600000 + limit * 2000) }),
    session.compliance?.access_token
      ? runExo({ token: session.compliance.access_token, organization: ORG, mode: 'holdsipps', ...who, args: {}, timeoutMs: 300000 })
      : Promise.resolve(notAuthorized('ipps', 'Compliance PowerShell is not connected, so hold GUIDs cannot be turned into policy and case names. Use Sign in (it connects everything), then Run the report again.')),
    graphToken ? graphList(graphToken, '/directory/deletedItems/microsoft.graph.user?$select=id,displayName,userPrincipalName,mail,deletedDateTime&$top=100', 'users', 10) : Promise.resolve(notAuthorized('users')),
    graphToken ? graphList(graphToken, '/directory/deletedItems/microsoft.graph.group?$select=id,displayName,mail,groupTypes,deletedDateTime&$top=100', 'directory', 10) : Promise.resolve(notAuthorized('directory')),
    !wantHistory ? Promise.resolve(null) : session.compliance?.access_token
      ? runExo({ token: session.compliance.access_token, organization: ORG, mode: 'retentionmapipps', ...who, args: {}, timeoutMs: 300000 })
      : Promise.resolve(notAuthorized('ipps', 'Compliance PowerShell is not connected, so Purview policies were not read for the history.')),
  ]);
  if (exo && exo.ok === false && !exo.commands) return { ...exo, account: upn || '' };
  const report = shapeHolds({ exo, ipps, graph: { deletedUsers, deletedGroups } });
  return { source: 'live', ok: true, report, ...(wantHistory ? { history: { ipps: policyIpps, exo } } : {}), seconds: Math.round((Date.now() - started) / 1000), account: upn || '', compliance: ipps && ipps.ok !== false ? true : { label: ipps?.label || 'Not read', message: ipps?.message || '', authorized: ipps?.authorized } };
}
// A saved run's reader for one sign-in: renews the tokens first (a full run on a big tenant can take hours).
function holdsRunner(session) {
  return async ({ limit, prev, audit }) => {
    await refreshSession(session).catch(() => {});
    if (!session.exo?.access_token) return { ok: false, message: 'The Exchange sign-in has ended. Sign in again, then Run and save.' };
    return readHolds(session, { limit, prev, audit });
  };
}
function scheduleViewDemo() {
  return { schedule: { enabled: true, time: '06:00', fullDay: 'Sun', timeZone: 'America/Los_Angeles', fullLimit: 10000, dailyLimit: 10000 }, state: { lastResult: 'saved', lastMessage: 'Demo: saved holds-demo-daily.json.' }, next: 'Tomorrow at 06:00 (America/Los_Angeles). Full run every Sunday.' };
}
// The schedule uses the most recently used sign-in that can read Exchange (the same choice the AI tools make).
startHoldsScheduler({
  getRunner: async () => {
    let best = null;
    for (const s of sessions.values()) if (s.exo?.access_token && s.graph?.refresh_token && (!best || (s.seenAt || 0) > (best.seenAt || 0))) best = s;
    return best ? holdsRunner(best) : null;
  },
  log: (event, fields) => logLine(event, fields),
});

// Mailbox storage and quotas: one read-only PowerShell run (mode 'quotas') with the person's own token. Used by Run and
// save now and by the weekly schedule. Renews the tokens first.
function quotaRunner(session) {
  return async () => {
    await refreshSession(session).catch(() => {});
    if (!session.exo?.access_token) return { ok: false, message: 'The Exchange sign-in has ended. Sign in again, then Run and save now.' };
    const upn = await ensureUpn(session);
    const started = Date.now();
    const exo = await runExo({ token: session.exo.access_token, organization: ORG, mode: 'quotas', ...exoIdentity(session, upn), args: {}, timeoutMs: 3 * 3600000 });
    if (!exo || exo.ok === false) return { ok: false, message: exo?.message || exo?.label || 'The Exchange read failed.', account: upn || '' };
    return { ok: true, shaped: shapeQuotas(exo), seconds: Math.round((Date.now() - started) / 1000), account: upn || '' };
  };
}
startQuotaScheduler({
  getRunner: async () => {
    let best = null;
    for (const s of sessions.values()) if (s.exo?.access_token && s.graph?.refresh_token && (!best || (s.seenAt || 0) > (best.seenAt || 0))) best = s;
    return best ? quotaRunner(best) : null;
  },
  log: (event, fields) => logLine(event, fields),
});

server.listen(PORT, HOST, () => {
  console.log(`Exchange 360 listening on http://${HOST}:${PORT}`);
});

// Request guard and security headers (360 standard, modelled on c-360's server/request-guard.mjs).
// - Host: only localhost, an IP address or a name listed in EX360_ALLOWED_HOSTS. A DNS rebinding attack needs a DNS name
//   the attacker controls, so a Host that is an IP address or localhost cannot be one.
// - Every request that changes something (not GET/HEAD/OPTIONS) must carry X-Ex360-Request: 1. The page sends it on
//   every POST. A cross-site page cannot add a custom header without a CORS preflight, and Ex360 answers no preflight,
//   so the browser never sends it. Exceptions: /mcp (its own bearer key and Origin check), /api/outlook-client (the
//   PowerShell collector, which no browser runs) and /csp-report (the browser's own reports; it only logs).
// - Origin, when the browser sends one, must be this same site, on every request that changes something.
export const REQUEST_HEADER = 'x-ex360-request';
export const SESSION_COOKIE = '__Host-ex360sid';
export const CSP_REPORT_PATH = '/csp-report';
// Trusted Types in report-only mode: the browser reports each place a script hands a plain string to an HTML or script
// sink (innerHTML and so on) without blocking anything. When the report list stops growing, the policy can be enforced.
export const TRUSTED_TYPES_REPORT_ONLY = `require-trusted-types-for 'script'; report-uri ${CSP_REPORT_PATH}`;
// HSTS: browsers ignore it over http://localhost and keep it for any https name Ex360 is ever served on.
export const HSTS = 'max-age=31536000; includeSubDomains';

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);
const NO_HEADER_NEEDED = new Set(['/api/outlook-client', CSP_REPORT_PATH]);

export function hostName(hostHeader) {
  const h = String(hostHeader || '').trim().toLowerCase();
  if (!h) return '';
  if (h.startsWith('[')) { const end = h.indexOf(']'); return end > 0 ? h.slice(0, end + 1) : ''; }
  return h.replace(/:\d+$/, '');
}

export function isAllowedHost(hostHeader, extra = []) {
  const name = hostName(hostHeader);
  if (!name) return false;
  if (name === 'localhost' || name.endsWith('.localhost')) return true;
  if (IPV4.test(name) && name.split('.').every(n => Number(n) <= 255)) return true;
  if (/^\[[0-9a-f:.]+\]$/.test(name)) return true;
  return extra.map(e => hostName(e)).includes(name);
}

export function allowedHostsFromEnv(env = process.env) {
  return String(env.EX360_ALLOWED_HOSTS || '').split(',').map(s => s.trim()).filter(Boolean);
}

// null when the request may go on, otherwise { status, message } to answer with.
export function checkRequest(request, allowedHosts = []) {
  const headers = request.headers || {};
  const pathname = request.pathname;
  if (!isAllowedHost(headers.host, allowedHosts)) {
    return { status: 403, message: 'Exchange 360 does not answer this host name. Add it to EX360_ALLOWED_HOSTS in .env if it is yours.' };
  }
  if (SAFE.has(String(request.method || 'GET').toUpperCase())) return null;
  // /mcp checks its own bearer key and Origin (server/index.mjs mcpAllowed) and answers 401.
  if (pathname === '/mcp') return null;
  const origin = headers.origin;
  if (origin !== undefined) {
    let same = false;
    try { same = origin !== 'null' && new URL(origin).host.toLowerCase() === String(headers.host).toLowerCase(); } catch { /* bad Origin */ }
    if (!same) return { status: 403, message: 'Cross-site request blocked.' };
  }
  if (NO_HEADER_NEEDED.has(pathname)) return null;
  if (headers[REQUEST_HEADER] !== '1') return { status: 403, message: 'Missing X-Ex360-Request header. Refresh the page and try again.' };
  return null;
}

// One report body (legacy application/csp-report or Reporting API application/reports+json) to short records.
// Only the page path, script file, line and sink are kept: never query strings or the sample text, which can hold data.
export function parseCspReports(body) {
  const items = Array.isArray(body) ? body.map(r => r?.body).filter(Boolean) : body?.['csp-report'] ? [body['csp-report']] : [];
  return items.map(r => {
    const path = u => { try { return new URL(u).pathname; } catch { return ''; } };
    const sample = String(r.sample ?? r['script-sample'] ?? '');
    return {
      directive: String(r.effectiveDirective ?? r['effective-directive'] ?? r['violated-directive'] ?? ''),
      page: path(r.documentURL ?? r['document-uri']),
      file: path(r.sourceFile ?? r['source-file']),
      line: Number(r.lineNumber ?? r['line-number']) || 0,
      sink: sample.split('|')[0].trim().slice(0, 60),
    };
  }).filter(r => /trusted-types/.test(r.directive));
}

// Keeps a short, de-duplicated list of Trusted Types reports and logs each new one once.
export function createCspReports({ log = line => console.log(line), max = 200 } = {}) {
  const seen = new Map();
  return {
    add(body) {
      for (const r of parseCspReports(body)) {
        const key = `${r.file}:${r.line}:${r.sink}`;
        const hit = seen.get(key);
        if (hit) { hit.count++; continue; }
        if (seen.size >= max) continue;
        seen.set(key, { ...r, count: 1 });
        log(`[trusted-types report-only] ${r.sink || 'sink'} at ${r.file || '?'}:${r.line} (page ${r.page || '?'})`);
      }
    },
    list: () => [...seen.values()],
  };
}

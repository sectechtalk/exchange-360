import { classifyStatus } from '../lib/permissions.js';

export async function graphGet(token, path, call) {
  if (!token) return { ok: false, ...classifyStatus(401, 'no token', call) };
  const url = path.startsWith('https://') ? path : `https://graph.microsoft.com/v1.0${path}`;
  const res = await fetch(url, { method: 'GET', headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  if (!res.ok) return { ok: false, status: res.status, ...classifyStatus(res.status, json || text, call), body: json };
  return { ok: true, status: res.status, json };
}

export async function graphList(token, path, call, maxPages = 5) {
  const rows = [];
  let next = path;
  let pages = 0;
  while (next && pages < maxPages) {
    const res = await graphGet(token, next, call);
    if (!res.ok) return res;
    rows.push(...(res.json.value || []));
    next = res.json['@odata.nextLink'] || '';
    pages += 1;
  }
  return { ok: true, value: rows, truncated: Boolean(next) };
}

// Microsoft Graph advanced hunting (POST /security/runHuntingQuery, ThreatHunting.Read.All). It only reads: a KQL
// query over the Defender tables. Returns { ok, value: rows } like graphList.
export async function graphHunt(token, query, call = 'hunting') {
  if (!token) return { ok: false, ...classifyStatus(401, 'no token', call) };
  const res = await fetch('https://graph.microsoft.com/v1.0/security/runHuntingQuery', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ Query: query }),
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  if (!res.ok) return { ok: false, status: res.status, ...classifyStatus(res.status, json || text, call), body: json };
  return { ok: true, value: huntRows(json) };
}
// Rows keyed by the schema's column names. Microsoft's examples show rows keyed both as the columns are named
// (DeviceName) and in camelCase (deviceName), so keys are matched without regard to case.
export function huntRows(json) {
  const names = (json?.schema || []).map(c => c?.name || c?.Name).filter(Boolean);
  return (json?.results || []).map(row => {
    if (!names.length || !row || typeof row !== 'object') return row;
    const byLower = new Map(Object.keys(row).map(k => [k.toLowerCase(), k]));
    return Object.fromEntries(names.map(n => [n, row[byLower.get(n.toLowerCase()) ?? n]]));
  });
}

// Microsoft 365 usage reports (GET /reports/getEmailAppUsage...(period='D30'), Reports.Read.All) answer 302 with a
// short-lived, pre-signed download URL for a CSV file (reports.office.com). The redirect is followed by hand so the
// Graph token is sent only to graph.microsoft.com, never to the download host. Returns { ok, value: rows } with the
// CSV's own column names as keys.
export async function graphCsv(token, path, call = 'reports') {
  if (!token) return { ok: false, ...classifyStatus(401, 'no token', call) };
  let res = await fetch(`https://graph.microsoft.com/v1.0${path}`, { headers: { Authorization: `Bearer ${token}` }, redirect: 'manual' });
  const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : '';
  if (location) {
    await res.body?.cancel?.();
    const target = new URL(location, 'https://graph.microsoft.com');
    if (target.protocol !== 'https:') return { ok: false, authorized: true, label: 'Could not read', message: 'Microsoft Graph sent the report download to a non-HTTPS address, so Ex360 did not follow it.' };
    try { res = await fetch(target, { redirect: 'follow' }); } catch (e) {
      return { ok: false, authorized: true, label: 'Could not read', message: `Microsoft Graph sent the report download to ${target.host}, and Ex360 could not reach it (${e?.message || 'network error'}).` };
    }
    const text = await res.text();
    // The download host is not Graph: a 401 or 403 there is an expired download link, not a missing permission.
    if (!res.ok) return { ok: false, status: res.status, authorized: true, label: 'Could not read', message: `The report download from ${target.host} answered HTTP ${res.status}. Read it again; if it keeps failing, open the report in the Microsoft 365 admin center.` };
    return { ok: true, value: parseCsv(text) };
  }
  const text = await res.text();
  if (!res.ok) {
    let json = null;
    try { json = JSON.parse(text); } catch { json = text; }
    return { ok: false, status: res.status, ...classifyStatus(res.status, json, call), body: json };
  }
  return { ok: true, value: parseCsv(text) };
}

export function parseCsv(text) {
  const rows = [];
  let row = [], cell = '', quoted = false;
  const src = String(text || '').replace(/^﻿/, '');
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c === '"' && src[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') quoted = false; else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && src[i + 1] === '\n') i++; row.push(cell); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  const [head, ...body] = rows.filter(r => r.some(v => v !== ''));
  if (!head) return [];
  return body.map(r => Object.fromEntries(head.map((h, i) => [h.trim(), (r[i] ?? '').trim()])));
}

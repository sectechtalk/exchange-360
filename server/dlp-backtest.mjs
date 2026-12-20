// DLP backtest. GET /api/dlp-backtest/classify (Engine 1, reads only) and POST /api/dlp-backtest/search
// (Engine 2, opt-in: creates compliance searches named ex360-backtest-* and removes them in the same run).
import { graphGet } from './graph.mjs';
import { runExo, runBacktestSearch } from './exo.mjs';
import { notAuthorized } from '../lib/permissions.js';
import {
  normalizeRule, normalizeRange, typeNames, classifyRows, compare, kqlFor, backtestName, isBacktestName, ruleLetter, MAX_RULES,
  parsePreview, searchRows, shapeTypes, DEMO_TYPES, classifyPowerShell, searchPowerShell, DEMO_MESSAGES, DEMO_RESULTS, DEFAULT_MESSAGES, MAX_MESSAGES,
} from '../lib/dlp-backtest.js';

const isAddress = v => /^[^@\s'"/?#]+@[^@\s'"/?#]+$/.test(String(v || ''));
const MAX_TEXT = 20000;

// HTML mail bodies become plain text for the classifier.
export function bodyText(body) {
  const raw = String(body?.content || '');
  const text = body?.contentType === 'html'
    ? raw.replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ').replace(/<br\s*\/?>|<\/(p|div|tr|li)>/gi, '\n').replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    : raw;
  return text.replace(/[ \t]+/g, ' ').replace(/\n\s*\n+/g, '\n').trim().slice(0, MAX_TEXT);
}

export function parseRules(value) {
  let list = [];
  try { list = JSON.parse(String(value || '[]')); } catch { list = []; }
  return (Array.isArray(list) ? list : []).slice(0, MAX_RULES).map(normalizeRule).filter(r => r.types.length);
}

export async function loadClassify({ demo, graphToken, ippsToken, mailbox, top, start, end, rules, organization, userPrincipalName = '', clientId = '' }) {
  if (!rules.length) return { ok: false, authorized: true, label: 'No rule to test', message: 'Pick at least one sensitive info type in Rule A.' };
  const count = Math.min(MAX_MESSAGES, Math.max(1, Math.round(Number(top) || DEFAULT_MESSAGES)));
  const range = normalizeRange({ start, end });
  if (demo) {
    const rows = classifyRows(DEMO_MESSAGES, DEMO_RESULTS, rules);
    return { ok: true, source: 'demo', engine: 'classify', mailbox: mailbox || 'megan.bowen@contoso.com', read: DEMO_MESSAGES.length, rows, summary: compare(rows, rules.length), powershell: classifyPowerShell(rules, mailbox || 'megan.bowen@contoso.com', count) };
  }
  if (!isAddress(mailbox)) return { ok: false, authorized: true, label: 'Mailbox needed', message: 'Type the email address of the mailbox to test, or open one on Recipient first.' };
  if (!graphToken) return { ok: false, ...notAuthorized('mail') };
  if (!ippsToken) return { ok: false, ...notAuthorized('ipps') };
  const filters = [];
  if (range.start) filters.push(`receivedDateTime ge ${range.start}T00:00:00Z`);
  if (range.end) filters.push(`receivedDateTime le ${range.end}T23:59:59Z`);
  const query = [`$top=${count}`, '$select=id,subject,from,receivedDateTime,body', '$orderby=receivedDateTime desc'];
  if (filters.length) query.push(`$filter=${encodeURIComponent(filters.join(' and '))}`);
  const got = await graphGet(graphToken, `/users/${encodeURIComponent(mailbox)}/messages?${query.join('&')}`, 'mail');
  if (!got.ok) return got;
  const messages = (got.json?.value || []).map(m => ({
    id: m.id, subject: m.subject || '', received: m.receivedDateTime || '',
    from: m.from?.emailAddress?.address || m.from?.emailAddress?.name || '', text: bodyText(m.body),
  }));
  const powershell = classifyPowerShell(rules, mailbox, count);
  if (!messages.length) return { ok: true, source: 'live', engine: 'classify', mailbox, read: 0, rows: [], summary: compare([], rules.length), powershell };
  const bundle = await runExo({
    token: ippsToken, organization, mode: 'dlpclassify', userPrincipalName, clientId, timeoutMs: 600000,
    args: { names: typeNames(rules), messages: messages.map(m => ({ id: m.id, text: `${m.subject}\n${m.text}` })) },
  });
  if (!bundle || bundle.ok === false) return { ...(bundle || {}), ok: false, powershell };
  const classified = (bundle.commands || []).find(c => c.name === 'classify')?.value || [];
  const results = {};
  const failed = [];
  for (const r of classified) {
    if (r.ok === false) failed.push({ id: r.id, error: r.error });
    else results[r.id] = r.found || [];
  }
  const rows = classifyRows(messages.filter(m => !failed.some(f => f.id === m.id)), results, rules);
  return { ok: true, source: 'live', engine: 'classify', mailbox, read: messages.length, rows, failed, summary: compare(rows, rules.length), powershell };
}

export async function runSearch({ demo, ippsToken, mailbox, start, end, rules, organization, userPrincipalName = '', clientId = '', now = Date.now() }) {
  if (!rules.length) return { ok: false, authorized: true, label: 'No rule to test', message: 'Pick at least one sensitive info type in Rule A.' };
  const range = normalizeRange({ start, end });
  const searches = rules.map((r, i) => ({ name: backtestName(now, ruleLetter(i)), query: kqlFor(r, range) }));
  const powershell = searchPowerShell(rules, mailbox, range, now);
  if (demo) {
    const rows = classifyRows(DEMO_MESSAGES, DEMO_RESULTS, rules);
    return { ok: true, source: 'demo', engine: 'search', mailbox: mailbox || 'megan.bowen@contoso.com', rows, summary: compare(rows, rules.length), searches: searches.map(s => ({ ...s, status: 'Completed', cleanup: 'removed (demo)' })), powershell };
  }
  if (!isAddress(mailbox)) return { ok: false, authorized: true, label: 'Mailbox needed', message: 'Type the email address of the mailbox to test, or open one on Recipient first.' };
  if (!ippsToken) return { ok: false, ...notAuthorized('ipps') };
  if (!searches.every(s => isBacktestName(s.name) && s.query)) return { ok: false, authorized: true, message: 'Ex360 could not build the search names or queries.' };
  const out = await runBacktestSearch({ token: ippsToken, organization, userPrincipalName, clientId, args: { mailbox, searches } });
  if (!out || out.ok === false) return { ...(out || {}), ok: false, powershell };
  const done = out.searches || [];
  const previewOf = which => parsePreview(done.find(s => s.name.endsWith(`-${which}`))?.preview);
  const rows = searchRows(rules.map((_, i) => previewOf(ruleLetter(i))));
  return { ok: true, source: 'live', engine: 'search', mailbox, rows, summary: compare(rows, rules.length), searches: done.map(s => ({ name: s.name, query: s.query, ok: s.ok !== false, status: s.status || '', items: s.items ?? null, error: s.error || s.errors || '', cleanup: s.cleanup || '' })), powershell };
}

// Every sensitive info type in the tenant, for the rule editor's picker. Read-only (Get-DlpSensitiveInformationType).
export async function loadTypes({ demo, ippsToken, organization, userPrincipalName = '', clientId = '' }) {
  if (demo) return { ok: true, source: 'demo', types: DEMO_TYPES };
  if (!ippsToken) return { ok: false, ...notAuthorized('ipps') };
  const bundle = await runExo({ token: ippsToken, organization, mode: 'dlptypes', userPrincipalName, clientId });
  if (!bundle || bundle.ok === false) return bundle || { ok: false, message: 'The read did not run.' };
  const read = (bundle.commands || []).find(c => c.name === 'types');
  if (!read || read.ok === false) return { ok: false, authorized: !/not recognized|authori[sz]ed|denied/i.test(read?.error || ''), label: 'Could not read sensitive info types', message: read?.error || 'Get-DlpSensitiveInformationType returned nothing.' };
  return { ok: true, source: 'live', types: shapeTypes(read.value) };
}

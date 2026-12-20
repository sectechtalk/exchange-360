import { installShell } from './shell.js';
import { installFavorites } from './favorites.js';
import { chipClass, chipText } from './portal-block.js';
import { applyTheme, toggleTheme, initialTheme } from './theme.js';
import { viewFromHash, writeView, queryFromHash } from './router.js';
import { PAGES, isPage } from '/lib/pages.js';
import { PLAN_STATUS_WORDS } from '/lib/recipient-extra.js';
import { analyze, explainField } from '/lib/analyzer.js';
import { shareCopy } from '/lib/redact.js';
import { SAMPLES } from '/lib/samples.js';
import { HEADER_EXAMPLES, RULE_SCENARIOS, RULE_HOW_TO, headerExample } from '/lib/learn-examples.js';
import { parseMessageFile } from '/lib/message.js';
import { featureStatus, normalizeSku } from '/lib/licenses.js';
import { portalsFor, fillUser, HEALTH_LINKS, HEALTH_SITES } from '/lib/portals.js';
import { FIRST_MINUTES, PHASES, PATH, SITUATIONS, ASK_THE_TEAM, GLOSSARY, GLOSSARY_CATEGORIES, FEATURE_NEEDS, NEED_KINDS, OR, LEARN, PLAYBOOKS, SIGN_IN_ERRORS, lookupSignInError, ONPREM } from '/lib/content.js';
import { NDR, lookupNdr } from '/lib/ndr.js';
import { buildLockouts, accountKeys, quarantineRowsFor, buildMailClients, buildEmailApps, lockoutHeadline, responsibleHeadline, STATUS_WORDS, EMAIL_APP_PERIODS, USAGE_COLUMNS, FLAG_WORDS, appName } from '/lib/lockouts.js';
import { dlpForMailbox, retentionForMailbox, holdsForMailbox, caForMailbox, alertsForMailbox, incidentsForMailbox } from '/lib/compliance.js';
import { HOPS, hopForPermission, loginPath, remainingHops, connectAllPath } from '/lib/hops.js';
import { reviewTenant, SEVERITY_LABEL } from '/lib/review.js';
import { roleGroupType, BUILTIN_READ_ON } from '/lib/purview-role-groups.js';
import { bookingWords, matchesRecipient } from '/lib/recipients.js';
import { walkText } from '/lib/walkthrough.js';
import { staleSignIn } from '/lib/session-guard.js';
import { explainStatus, traceVerdict, traceOutcome, detailMismatch, signedOutTrace, traceWalkthroughSteps, traceCommand, detailCommand, relatedCommand, eventTimeline, messageFacts, rulesHit, parseSpam, formatUtc, toTime } from '/lib/trace.js';
import { explainQuarantine, quarantineSummary } from '/lib/quarantine.js';
import { hiddenSettings, connectorWarnings, rulesForConnector, trafficByConnector, auditForConnector, healthRows, certDays, connectorCommands, smartHostsOf, TRAFFIC_DAYS } from '/lib/connectors.js';
import { QUEUE_RANGES, QUEUE_DETAIL_LIMIT, queueOutcome, queueRows, queueByConnector, summarizeDefers, mxHealth, queueDetailCommand } from '/lib/queue.js';
import { authPolicyWords } from '/lib/auth-policy.js';
import { CHANGE_RIGHTS, rightsVerdict } from '/lib/change-rights.js';
import { panePortal } from '/lib/pane-portals.js';
import { GROUP_AUTHORITY_HEADERS, groupAuthorityRows, GROUP_AUTHORITY_PLAIN, PIM_RULE, GROUP_AUTHORITY_LIVE, GROUP_AUTHORITY_UNCONFIRMED, GROUP_AUTHORITY_LEARN, CHECKED_ON } from '/lib/group-authority.js';
import { busy, flash, leaving, installPressFeedback } from './busy.js';
import { renderMemberships, renderMatrix, renderWizard, renderPowerShell } from './group-membership-page.js';
import { renderPimExchange, renderPimMatrix } from './pim-exchange-page.js';
import { renderThreatPage, THREAT_PAGE_IDS } from './threat-pages.js';
import { dataTable, openDetails } from './grid.js';
import { pageApplies, everyPlaceApplies, reportApplies, recipientType, KIND_WORDS } from '/lib/recipient-types.js';
import { userRoleWords, entraExchangeRoles, splitAssignments, assignmentScope, names } from '/lib/roles.js';
import { portalLinks, linkTitle, recipientKind as linkKindFor, setTenantHint, setTenantId, withTenant } from '/lib/object-links.js';
import { RULE_COLUMNS, ruleListRow, describeRule, ruleSettings, ruleWarnings } from '/lib/rules-view.js';
import { renderNextHop, queueTraceCompare } from './nexthop-page.js';
import { renderDlpBacktest } from './dlp-backtest-page.js';
import { renderDlpLiveTest } from './dlp-livetest-page.js';
import { renderRuleTest } from './rule-test-page.js';
import { renderHolds } from './holds-page.js';
import { renderQuotas, renderQuotaRuns } from './quotas-page.js';
import { renderRetentionMap } from './retention-map-page.js';
import { renderSnapshots } from './snapshots-page.js';
import { renderOutlook } from './outlook-page.js';
import { renderLegacy, renderDefenderOps, renderDmarc, renderPlanChange, renderHybrid, dkimPanes, migrationPanes, historyPanes } from './ops-pages.js';
import { renderSenderCheck } from '/sender-check-page.js';
import { renderTlsFlow } from '/tls-flow-page.js';

// Trace a message time ranges. Over 10 days, Ex360 reads 10-day windows (one Get-MessageTraceV2 call each).
const TRACE_DAY_CHOICES = [['1', 'Last 24 hours'], ['2', 'Last 2 days'], ['7', 'Last 7 days'], ['10', 'Last 10 days'], ['30', 'Last 30 days (3 searches)'], ['60', 'Last 60 days (6 searches)'], ['90', 'Last 90 days (9 searches)']];
const $ = id => document.getElementById(id);
const pageEl = $('page');
// Safety net for the collapsed-by-default rule: any pane that reaches the page without passing
// through panel() (a section filled in later, or built by another module, such as NextHop's
// "What happens, step by step" box) still gets Expand.
new MutationObserver(() => {
  for (const s of pageEl.querySelectorAll('section.panel, section.walk-box')) if (!s.classList.contains('pane-ready')) { s.classList.add('pane-ready'); foldPane(s); }
  syncFoldAll();
}).observe(pageEl, { childList: true, subtree: true, attributes: true, attributeFilter: ['aria-expanded'] });
// "Expand all sections" / "Collapse all sections" under the page heading, on every page with two or more panes.
const foldButtons = () => [...pageEl.querySelectorAll('.pane-fold')];
function syncFoldAll() {
  const all = $('fold-all');
  if (!all || all.classList.contains('is-busy')) return;
  const folds = foldButtons();
  all.hidden = folds.length < 2;
  const anyFolded = folds.some(b => b.getAttribute('aria-expanded') === 'false');
  all.textContent = anyFolded ? 'Expand all sections' : 'Collapse all sections';
  all.title = anyFolded ? 'Open every pane on this page' : 'Fold every pane on this page';
}
$('fold-all')?.addEventListener('click', event => {
  const all = event.currentTarget;
  const expand = foldButtons().some(b => b.getAttribute('aria-expanded') === 'false');
  busy(all, expand ? 'Expanding…' : 'Collapsing…', async () => {
    await new Promise(r => setTimeout(r, 120));
    // Outer panes first, then any pane inside them that just came into view.
    for (let pass = 0; pass < 3; pass++) for (const b of foldButtons()) if ((b.getAttribute('aria-expanded') === 'false') === expand) b.click();
  }).then(syncFoldAll);
});
const state = { session: {}, demo: true, org: null, box: null, mailboxId: '', mailboxSource: 'user', analysis: null, signins: null, trace: null, outlook: null, compliance: null, report: null };

const el = (tag, props = {}, ...kids) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v == null ? '' : String(v);
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (v != null) node.setAttribute(k, String(v));
  }
  for (const kid of kids.flat()) if (kid != null) node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return node;
};
// The object in a table row: its name opens the first portal that can open it directly, and under the name one
// link per portal where it can be changed (lib/object-links.js). A portal that cannot open one object directly gets
// a "find it here" link to its page for that kind of object. Nothing links to Graph.
// Design rule (2026-11-25): every object a page returns is clickable. The name opens the object's own properties when a
// portal can open it by ID; when no portal can, it opens the page that lists that kind of object, and the tooltip says so.
function nameLink(text, links, className = 'obj-link') {
  const first = links.find(l => l.direct) || links[0];
  if (!first) return el('span', { class: 'obj-name', text });
  return el('a', { class: first.direct ? className : `${className} find`, href: first.url, target: '_blank', rel: 'noopener noreferrer', title: linkTitle(first, text), text });
}
function objCell(label, kind, obj = {}) {
  const text = label == null || label === '' ? '—' : String(label);
  const { links, note: why } = portalLinks(kind, obj);
  const wrap = el('span', { class: 'obj-cell' });
  wrap.append(text === '—' ? el('span', { class: 'obj-name', text }) : nameLink(text, links));
  if (links.length) {
    const list = el('span', { class: 'portal-chips' });
    for (const l of links) list.append(el('a', { class: chipClass(l), href: l.url, target: '_blank', rel: 'noopener noreferrer', title: `${linkTitle(l, text)}${l.home ? '. This is where the object is stored; the other portals show some of its settings.' : ''}`, text: chipText(l, false) }));
    wrap.append(list);
  }
  if (why) wrap.append(el('span', { class: 'obj-note', text: why }));
  return { show: wrap, text, sort: text };
}
const xc = (kind, label, obj) => objCell(label, kind, obj);
// A second object in the same row (an email address, a sender, a member): the same link as the name, without the chips.
function objLink(label, kind, obj = {}) {
  const text = label == null || label === '' ? '' : String(label).replace(/^smtp:/i, '');
  if (!text || text === DASH) return DASH;
  return { show: nameLink(text, portalLinks(kind, obj).links, 'obj-link plain'), text, sort: text };
}
// Several objects in one cell (members, recipients): each one its own link.
function objLinks(values, kind) {
  const list = (Array.isArray(values) ? values : String(values || '').split(/[,;]\s*/)).map(v => String(v?.displayName || v?.name || v || '').trim()).filter(Boolean);
  if (!list.length) return DASH;
  const wrap = el('span', { class: 'obj-list' });
  list.forEach((v, i) => { if (i) wrap.append(', '); wrap.append(nameLink(v, portalLinks(kind, isEmail(v) ? { upn: v } : { name: v }).links, 'obj-link plain')); });
  return { show: wrap, text: list.join(', '), sort: list.join(', ') };
}
const isEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v || ''));
const panel = (...kids) => foldPane(addPanePortal(el('section', { class: 'panel stack' }, ...kids)));
// Every pane on every page starts collapsed (owner rule, 2026-11-26 and again 2026-11-27: "On EVERY page I want the default
// of collapsible sections to be collapsed. I want every section to be collapsible."). Expand or Collapse sits on the
// pane's heading. A pane you expand stays expanded only while you stay on that page (Read again, a new search);
// opening the page again, or reloading, starts every pane collapsed. Nothing is remembered in the browser.
const PANE_ALIAS = { 'Mail flow lanes': 'Message path' };
const paneMemory = { view: '', open: {} };
try { localStorage.removeItem('ex360.panes.open'); } catch { /* storage blocked */ }
function openPanes() {
  const view = currentView();
  if (paneMemory.view !== view) Object.assign(paneMemory, { view, open: {} });
  return paneMemory.open;
}
function saveOpenPanes(map) { paneMemory.open = map; }
function paneKey(title) {
  // Counts in a heading ("Message trace search results: 12") change; the pane is the same.
  const t = String(title).replace(/\d[\d,]*/g, '#').trim();
  return `${currentView()}::${PANE_ALIAS[t] || t}`;
}
function foldPane(section) {
  const head = section.querySelector(':scope > h2, :scope > .spread > h2, :scope > h3, :scope > .spread > h3');
  if (!head || head.querySelector('.pane-fold')) return section;
  const row = head.parentElement === section ? head : head.parentElement;
  row.classList.add('pane-headrow');
  const title = head.textContent;
  const key = paneKey(title);
  const btn = el('button', { class: 'btn sm pane-fold', type: 'button' });
  const set = folded => {
    section.classList.toggle('folded', folded);
    btn.setAttribute('aria-expanded', String(!folded));
    btn.textContent = folded ? '\u25B8 Expand' : '\u25BE Collapse';
    btn.title = folded ? `Show the ${title} pane` : `Hide the ${title} pane`;
  };
  btn.addEventListener('click', () => {
    const map = openPanes();
    const folded = !section.classList.contains('folded');
    if (folded) delete map[key]; else map[key] = true;
    saveOpenPanes(map);
    set(folded);
  });
  head.classList.add('pane-head');
  head.append(btn);
  set(!openPanes()[key]);
  return section;
}
// Every pane links to the portal page for what it shows (lib/pane-portals.js), in its own "Portal links:" block at the
// BOTTOM of the pane (owner rule, 2026-12-07: "Put the links to all the portals at the bottom of that section, and not
// right below the heading of the section. Do this for EVERY PAGE in ex360." ... "Give the links to the portals their own
// sub section within the section and give that section a label title 'Portal links:'"). CSS order keeps the block last
// even when a pane fills in later. Skipped: the loading panel, metric tiles, the "Where this is changed" block, and panes
// that already carry their own portal button.
function portalLinksBlock(links) {
  const [main, ...more] = links;
  return el('div', { class: 'pane-portal stack' },
    el('div', { class: 'pane-portal-label', text: 'Portal links:' }),
    el('div', { class: 'row' },
      el('a', { class: 'btn primary sm', href: main.url, target: '_blank', rel: 'noopener noreferrer', text: `Open in portal: ${main.name}` }),
      ...more.map(l => el('a', { class: 'btn sm', href: l.url, target: '_blank', rel: 'noopener noreferrer', text: l.name }))));
}
function paneWithPortal(node, portalId) {
  const item = portalId && portalsFor(portalId);
  const main = item?.links?.[0];
  if (main) node.append(portalLinksBlock([main]));
  return main ? node : addPanePortal(node);
}
function addPanePortal(node) {
  if (node.querySelector('.loading, .metric, a.btn[target="_blank"]')) return node;
  const first = node.firstElementChild;
  if (first?.tagName === 'H3' && /^Where this is changed/.test(first.textContent)) return node;
  const heading = node.querySelector(':scope > h2, :scope > h3, :scope > .spread > h2');
  const item = portalsFor(panePortal(currentView(), heading?.textContent || '', recipientKind()));
  if (!item?.links?.length) return node;
  node.append(portalLinksBlock(item.links));
  return node;
}
const h2 = text => el('h2', { text });
const p = (text, className) => el('p', { class: className || '', text });
const note = text => p(text, 'muted');

function denied(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (value.authorized === false || value.licensed === false || value.label === 'Not authorized' || value.label === 'License required') return value;
  if (value.ok === false && (value.permission || value.label)) return value;
  return null;
}
function currentView() {
  return viewFromHash(location.hash, isPage) || 'start';
}
function callout(value) {
  const block = el('div', { class: value.authorized === false ? 'not-authorized' : 'callout warn', role: 'status' });
  block.append(el('strong', { text: value.label || (value.authorized === false ? 'Not authorized' : 'Unavailable') }));
  block.append(el('p', { text: value.message || '' }));
  if (value.permission) block.append(el('p', { text: `Permission: ${value.permission}. Role: ${value.role}.` }));
  if (value.consentUrl) {
    block.append(el('p', { text: 'An administrator opens API permissions for this app and chooses Grant admin consent. Then sign in again so the new token includes the permission.' }));
    block.append(el('a', { class: 'btn primary', href: value.consentUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Grant admin consent' }));
  }
  const hop = value.authorized === false ? (hopForPermission(value.permission) || (/Exchange\.Manage/.test(`${value.permission || ''} ${value.message || ''}`) ? HOPS.exchange : null)) : null;
  if (hop && !value.consentUrl) {
    block.append(el('p', { text: `${hop.unlocks} If admin consent is not in place yet, Setup steps shows how to grant it.` }));
    block.append(el('a', { class: 'btn primary', href: loginPath({ resource: hop.resource, returnTo: currentView() }), text: hop.button }));
  } else if (hop) {
    block.append(el('a', { class: 'btn', href: loginPath({ resource: hop.resource, returnTo: currentView() }), text: 'Sign in again after consent' }));
  }
  if (value.detail) {
    const details = el('details');
    details.append(el('summary', { text: 'Details' }));
    details.append(el('pre', { text: value.detail }));
    block.append(details);
  }
  return block;
}
function renderConnections() {
  const host = $('connections');
  if (!host) return;
  const connections = state.session?.connections || {};
  const view = currentView();
  host.replaceChildren();
  const rows = [
    ['graph', 'Graph', connections.graph, 'licenses, domains, and service health'],
    ['exchange', 'Exchange', connections.exchange, HOPS.exchange.unlocks],
    ['purview', 'Purview Graph', connections.purview, HOPS.purview.unlocks],
    ['compliance', 'Compliance PowerShell', connections.compliance, HOPS.compliance.unlocks],
    // Not in Connect everything: it needs admin consent once (see lib/hops.js).
    ['devices', 'Device reads', connections.devices, HOPS.devices.unlocks],
  ];
  for (const [resource, label, on] of rows) {
    const item = el('span', { class: 'connection' });
    item.append(el('span', { class: on ? 'badge live' : 'badge', text: on ? `${label} connected` : `${label} not connected` }));
    if (!on) item.append(el('a', { class: 'btn sm', href: loginPath({ resource, returnTo: view }), text: 'Sign in' }));
    host.append(item);
  }
  if (connections.graph) {
    const next = remainingHops(connections);
    if (next.length) {
      host.append(el('a', {
        class: 'btn primary sm',
        href: connectAllPath(view),
        text: 'Connect everything',
      }));
    }
  }
}
// Every data table in Ex360 goes through here: each column header opens Sort A to Z, Sort Z to A and a search box.
function table(headers, rows, options = {}) {
  return dataTable({ columns: headers, rows, ...options });
}
// details(row) gives [setting, value] pairs: selecting a row opens them in the flyout, the way the portal
// opens an item. Facts that are not portal columns live there.
// title: put the rows in their own collapsible pane with that heading (every pane folds, see foldPane).
// lastPane(root) instead of root: add the rows to the pane just above them.
function showRows(parent, value, headers, mapRow, empty, details, title) {
  if (title) { const pane = panel(h2(title)); parent.append(pane); parent = pane; }
  const block = denied(value);
  if (block) { parent.append(callout(block)); return; }
  if (value && typeof value === 'object' && !Array.isArray(value) && value.ok === false) { parent.append(callout({ ...value, authorized: value.authorized !== false })); return; }
  if (!Array.isArray(value) || !value.length) { parent.append(note(empty || 'None in this tenant.')); return; }
  const rows = value.map(mapRow);
  const titleOf = i => { const c = rows[i][0]; return c && typeof c === 'object' ? c.text : String(c ?? ''); };
  parent.append(table(headers, rows, details ? { onRowClick: i => openDetails(titleOf(i), table(['Setting', 'Value'], details(value[i]).map(([k, v]) => [k, v == null || v === '' ? DASH : v]))), rowLabel: i => `Open ${titleOf(i)}` } : {}));
}
function portals(id, powershell = '') {
  const item = portalsFor(id);
  if (!item) return el('p', { text: '' });
  const list = el('ul', { class: 'portal-list' });
  item.links.forEach((link, i) => list.append(el('li', {}, el('a', { href: link.url, target: '_blank', rel: 'noopener noreferrer', text: `${i === 0 ? 'Open' : 'Also'}: ${link.name}` }))));
  const command = powershell || (currentView().startsWith('mb-') ? fillUser(item.powershell, mb()?.primary, mb()?.upn) : item.powershell);
  const view = currentView();
  const role = CHANGE_RIGHTS[view] ? rightsLine(view) : p('Ex360 only reads. The portal checks your role before it lets you change anything.');
  // Collapsed until opened, on every page: the heading stays visible and a click shows the rest.
  return el('details', { class: 'panel stack where-changed' }, el('summary', {}, el('h3', { text: `Where this is changed: ${item.title}` })), role, list, el('pre', { text: command }));
}
// Single recipient pages: whether the signed-in person's Exchange role includes the change the portal link makes.
function rightsLine(view) {
  const holder = el('div', { class: 'stack' }, note('Checking your Exchange role…'));
  shared(`/api/rights${demoQuery()}`).then(data => {
    if (data?.ok === false || !Array.isArray(data?.value)) { holder.replaceChildren(callout(denied(data) || { label: data?.label || 'Could not check your role', message: data?.message || 'Ex360 could not read which Exchange cmdlets your role includes.', authorized: true })); return; }
    const v = rightsVerdict(view, data.value);
    const tag = { yes: ['ok', 'ALLOWED'], partly: ['medium', 'PARTLY'], no: ['high', 'NOT AUTHORIZED'] }[v.verdict];
    holder.replaceChildren(
      el('p', {}, el('span', { class: `report-tag ${tag[0]}`, text: tag[1] }), ` ${v.words}${data.source === 'demo' ? ' (demo data)' : ''}`),
      table(['Change cmdlet', 'Your role'], v.lines.map(l => [l.label, l.ok ? 'Yes' : `No: ${l.why}`])),
      note('Ex360 asks Exchange Online which cmdlets and parameters your role includes (Get-Command after sign-in). Nothing is run. A management scope can still limit which recipients you can change; Role assignments and scopes lists them.'));
  }).catch(error => { if (error !== STALE) holder.replaceChildren(callout({ label: 'Could not check your role', message: String(error?.message || error), authorized: true })); });
  return holder;
}
// Page changes must never wait on, or be overwritten by, a read started for another page.
// Each render() gets a number. A read that finishes after the person has moved on throws STALE, so the old
// page's code stops there instead of drawing over the new page. Shared reads (org, recipient, compliance,
// recipients) are kept for the whole visit, so going back to a page shows it at once.
const STALE = Symbol('stale render');
let renderSeq = 0;
// Owner report, 2026-11-30: right after a rebuild, Recipient search said "No recipient matched" for the owner's own name while the
// page still showed LIVE. The restart had dropped the in-memory sign-in, so the server answered from the Contoso sample
// (source: demo) and the sample has no such person. A page that believes it is signed in never shows sample data: the answer
// becomes a plain "Signed out" error and the left pane, the badge and the Sign in button update at once.
let signOutNoticed = false;
function noticeSignedOut() {
  if (signOutNoticed) return;
  signOutNoticed = true;
  state.session = { ...state.session, signedIn: false };
  const badge = $('mode-badge');
  if (badge) badge.textContent = 'SIGNED OUT';
  forgetReads();
  fetch('/api/session', { headers: { accept: 'application/json' } }).then(r => r.json()).then(fresh => { state.session = fresh; }).catch(() => {}).finally(() => { renderConnections(); signOutNoticed = false; });
}
async function rawGet(path) {
  const res = await fetch(path, { headers: { accept: 'application/json' } });
  const data = await res.json();
  if (staleSignIn(path, data, { signedIn: state.session?.signedIn, demo: state.demo })) { noticeSignedOut(); return signedOutTrace(); }
  return data;
}
async function stillCurrent(promise) {
  const seq = renderSeq;
  const value = await promise;
  if (seq !== renderSeq) throw STALE;
  return value;
}
function get(path) { return stillCurrent(rawGet(path)); }
const sharedReads = new Map();
function shared(path) {
  if (!sharedReads.has(path)) sharedReads.set(path, rawGet(path).catch(error => { sharedReads.delete(path); throw error; }));
  return stillCurrent(sharedReads.get(path));
}
function forgetReads() {
  sharedReads.clear();
  Object.assign(state, { connectorsInfo: null, queueResult: null, org: null, box: null, boxError: null, trace: null, signins: null, compliance: null, report: null, recipients: null });
}
function loadingPanel(id) {
  const page = PAGES.find(item => item.id === id);
  return panel(el('p', { class: 'loading', role: 'status', text: `Loading ${page?.title || 'this page'}…` }), note(state.demo ? 'Reading the Contoso demo data.' : 'Reading your tenant as you. The first visit to a page can take a few seconds; later visits are instant until you choose Read again.'));
}
function demoQuery() { return state.demo ? '?demo=1' : ''; }
// For a URL that already has a ? query. demoQuery() there made "?q=mark?demo=1", so demo searches never matched.
function demoAnd() { return state.demo ? '&demo=1' : ''; }

let favorites = null;
function setTitle(id) {
  const page = PAGES.find(item => item.id === id);
  favorites?.setCurrent(id);
  $('page-title').textContent = page?.title || 'Exchange 360';
  $('page-intro').textContent = page?.blurb || '';
  for (const link of document.querySelectorAll('#navigation a[data-view]')) {
    const on = link.dataset.view === id;
    link.classList.toggle('active', on);
    if (on) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
  }
}

function steps(items) {
  return el('ol', { class: 'steps' }, ...items.map(text => el('li', { text })));
}

const SETUP_STATUS = {
  pass: { text: 'Pass', cls: 'ok' },
  fail: { text: 'Fix this', cls: 'crit' },
  todo: { text: 'To do', cls: 'warn' },
  warn: { text: 'Could not check', cls: 'warn' },
  wait: { text: 'Waiting', cls: 'muted' },
  optional: { text: 'Optional', cls: 'muted' },
};
function setupRow(item) {
  const status = SETUP_STATUS[item.status] || SETUP_STATUS.wait;
  const card = el('article', { class: `setup-row ${status.cls}`, id: `check-${item.id}` });
  card.append(el('div', { class: 'setup-head' }, el('span', { class: `setup-pill ${status.cls}`, text: status.text }), el('strong', { text: item.title })));
  card.append(p(item.summary));
  if (item.fix) {
    const fix = el('div', { class: 'setup-fix' });
    fix.append(el('p', {}, el('strong', { text: 'How to fix. ' }), `Who: ${item.fix.who}.`));
    fix.append(steps(item.fix.steps));
    if (item.fix.link) fix.append(el('a', { class: 'btn primary', href: item.fix.link.url, target: '_blank', rel: 'noopener noreferrer', text: item.fix.link.label }));
    card.append(fix);
  }
  if (item.action) card.append(el('a', { class: item.fix?.link ? 'btn' : 'btn primary', href: item.action.href, text: item.action.label }));
  if (item.action2) card.append(el('a', { class: 'btn', href: item.action2.href, text: item.action2.label }));
  if (item.detail) {
    const details = el('details');
    details.append(el('summary', { text: 'Details' }), el('pre', { text: item.detail }));
    card.append(details);
  }
  return card;
}
function recordTable(record) {
  return table(['Setting', 'Value', 'Where'], record.map(r => {
    const where = /^https?:\/\//.test(r.where)
      ? { show: el('a', { href: r.where, target: r.where.startsWith('http://localhost') ? null : '_blank', rel: 'noopener noreferrer', text: r.where.includes('entra.microsoft.com') ? 'Open in Entra' : r.where }), text: r.where }
      : r.where;
    return [r.item, r.value, where];
  }));
}
async function renderSetup() {
  const root = el('div', { class: 'stack' });
  const top = panel(h2('Is everything in place?'), p('Ex360 checks each setting with your own sign-in. It only reads. It never changes the app registration, consent, or your roles; each fix below is a step you take yourself in Entra.'));
  const runButton = el('button', { type: 'button', class: 'btn primary', text: 'Run every check (about 20 seconds)' });
  const status = el('p', { class: 'muted', role: 'status', text: 'Showing the quick checks. Run every check also connects to Exchange Online PowerShell for real.' });
  top.append(el('div', { class: 'row' }, runButton), status);
  root.append(top);
  const body = el('div', { class: 'stack' });
  root.append(body);
  pageEl.replaceChildren(root);
  const draw = data => {
    body.replaceChildren();
    const s = data.summary;
    body.append(el('div', { class: `callout ${s.ready ? 'ok' : s.fail ? 'crit' : 'warn'}`, role: 'status' },
      el('strong', { text: s.ready ? 'Everything Ex360 needs is in place.' : `${s.pass} of ${s.total} required checks pass.` }),
      el('p', { text: s.ready ? 'Live pages use your tenant. Optional rows only matter for the pages they name.' : `${s.fail} ${s.fail === 1 ? 'needs' : 'need'} a fix and ${s.waiting} ${s.waiting === 1 ? 'is' : 'are'} waiting on an earlier step. Work from the top down; later checks depend on earlier ones.` }),
      el('p', { class: 'muted', text: `Checked ${new Date(data.checkedAt).toLocaleString()}.` })));
    const groups = [];
    for (const item of data.rows) {
      let g = groups.find(x => x.name === item.group);
      if (!g) { g = { name: item.group, rows: [] }; groups.push(g); }
      g.rows.push(item);
    }
    for (const g of groups) body.append(panel(h2(g.name), ...g.rows.map(setupRow)));
    body.append(panel(
      h2('The one-off configuration, written down'),
      p('This is the full list of settings Ex360 depends on. It is kept in the app, in docs/setup.md and in docs/auth.md, so nothing lives only in someone\'s memory.'),
      recordTable(data.record),
    ));
  };
  const load = async live => busy(runButton, live ? 'Running every check…' : 'Running the quick checks…', async () => {
    status.textContent = live ? 'Running every check, including a real Exchange Online PowerShell connection...' : 'Running the quick checks...';
    try {
      const data = await get(`/api/setup${live ? '?live=1' : ''}`);
      draw(data);
      status.textContent = live ? 'Every check ran, including Exchange Online PowerShell.' : 'Showing the quick checks. Run every check also connects to Exchange Online PowerShell for real.';
    } catch (error) {
      status.textContent = `The checks could not run: ${error.message}. Is the container running?`;
    }
  });
  runButton.addEventListener('click', () => load(true));
  await load(false);
}
function renderStart() {
  const done = new Set(JSON.parse(localStorage.getItem('ex360-path') || '[]'));
  const root = el('div', { class: 'stack' });
  root.append(panel(
    h2('Just been told you own Exchange Online?'),
    p('Exchange Online holds the mailboxes. Exchange Online Protection is the filter in front of them. Defender for Office 365, if the tenant has it, adds Safe Links, Safe Attachments and impersonation checks. Ex360 reads all of that with your own sign-in and does not change it.'),
    p('Pages that read your tenant ask you to sign in first. Ex360 reads with your own permissions.'),
  ));
  root.append(panel(h2('The first 15 minutes'), el('ol', { class: 'steps' }, ...FIRST_MINUTES.map(step => el('li', {}, el('a', { href: `#${step.open.view}`, text: step.title }), ` — ${step.how}`)))));
  const path = panel(h2('The first three weeks'));
  for (const phase of PHASES) {
    path.append(el('h3', { text: `${phase.title}. ${phase.sub}` }));
    for (const step of PATH.filter(s => s.phase === phase.id)) {
      const box = el('label', { class: 'row' }, el('input', { type: 'checkbox' }));
      box.querySelector('input').checked = done.has(step.id);
      box.querySelector('input').addEventListener('change', () => {
        if (box.querySelector('input').checked) done.add(step.id); else done.delete(step.id);
        localStorage.setItem('ex360-path', JSON.stringify([...done]));
      });
      box.append(el('span', { text: `${step.title} (${step.minutes}). ${step.why}` }), el('a', { href: `#${step.open.view}`, text: step.open.label }));
      path.append(box);
    }
  }
  root.append(path);
  root.append(panel(h2('Questions to ask your team'), el('ul', { class: 'plain' }, ...ASK_THE_TEAM.map(q => el('li', { text: q })))));
  pageEl.replaceChildren(root);
}

// Layout: one entry per line, grouped under "Permissions:", "Role:" and so on, with OR on its
// own line between alternatives, all inside the feature's row.
const needName = item => (typeof item === 'string' ? item : item.name);
function needEntry(item) {
  return el('li', { class: 'need-entry' }, el('span', { text: needName(item) }), item.note ? el('span', { class: 'need-note muted', text: ` (${item.note})` }) : null);
}
function needCell(parts) {
  const box = el('div', { class: 'need-cell' });
  const words = [];
  let loose = null; // plain license lines in the tenant column
  for (const part of parts) {
    if (part === OR) { loose = null; box.append(el('div', { class: 'need-or', text: 'OR' })); words.push('OR'); continue; }
    if (typeof part === 'string' || !part.items) {
      if (!loose) { loose = el('ul', { class: 'need-items' }); box.append(loose); }
      loose.append(needEntry(part)); words.push(needName(part));
      continue;
    }
    loose = null;
    box.append(el('div', { class: 'need-group' },
      el('div', { class: 'need-head', title: NEED_KINDS[part.kind] || '', text: `${part.kind}:` }),
      el('ul', { class: 'need-items' }, ...part.items.map(needEntry))));
    words.push(`${part.kind}: ${part.items.map(needName).join(', ')}`);
  }
  return { show: box, text: words.join(' '), sort: words.filter(w => w !== 'OR').join(', ') };
}
function renderNeeds() {
  pageEl.replaceChildren(panel(
    h2('What decides whether a page has rows'),
    p('The tenant needs the right license, because some data only exists with Defender for Office 365 or Entra ID P1. Your account needs what the right-hand column lists, because Ex360 reads with your sign-in and nothing else. Permissions are consented once on the Ex360 app registration, and Setup steps checks them. A page you cannot read says Not authorized and names what is missing. It does not show an empty table.'),
    el('dl', { class: 'need-legend' }, ...Object.entries(NEED_KINDS).flatMap(([kind, words]) => [el('dt', { text: `${kind}:` }), el('dd', { class: 'muted', text: words })])),
    p('OR on its own line means any one of the groups is enough. Groups with no OR between them are all needed.'),
    table(['Feature', 'The tenant needs', 'Your account needs'], FEATURE_NEEDS.map(row => [
      { show: el('span', { class: 'need-feature' }, el('span', { text: row.feature }), el('a', { class: 'need-learn', href: row.learn, target: '_blank', rel: 'noopener noreferrer', text: 'Microsoft Learn article' })), text: row.feature, sort: row.feature },
      needCell(row.tenant),
      needCell(row.you),
    ]), { search: true, searchLabel: 'Search features, licenses, roles and permissions', countLabel: ['feature', 'features'] }),
    note('Each feature links to the Microsoft Learn article it was checked against.'),
  ));
}

function renderAsked() {
  pageEl.replaceChildren(el('div', { class: 'grid grid-2' }, ...SITUATIONS.map(s => panel(el('h3', { text: s.when }), p(s.do), el('a', { href: `#${s.open.view}`, text: s.open.label })))));
}

// A sortable, searchable table with a category drop-down.
function renderGlossary() {
  const select = el('select', { 'aria-label': 'Category' },
    el('option', { value: '', text: `All categories (${GLOSSARY.length})` }),
    ...GLOSSARY_CATEGORIES.map(cat => el('option', { value: cat, text: `${cat} (${GLOSSARY.filter(g => g[2] === cat).length})` })));
  const slot = el('div');
  const draw = () => {
    const rows = GLOSSARY.filter(g => !select.value || g[2] === select.value);
    slot.replaceChildren(table(['Term', 'Category', 'What it means'], rows.map(([term, text, cat]) => [term, cat, text]), { search: true, searchLabel: 'Search terms and meanings', countLabel: ['term', 'terms'] }));
  };
  select.addEventListener('change', draw);
  draw();
  pageEl.replaceChildren(panel(h2('Words you will hear'),
    p('Pick a category to narrow the list, search any word, or select a column header to sort A to Z.'),
    el('label', { class: 'row glossary-filter' }, el('span', { text: 'Category' }), select),
    slot));
}

const outLink = (href, text) => el('a', { href, target: '_blank', rel: 'noopener noreferrer', text });

// Where the setting behind a Learn topic is configured. Links stay visible; PowerShell is folded away.
function learnWhere(article) {
  const box = el('div', { class: 'learn-where stack' }, el('h3', { text: 'Where this is configured' }));
  if (article.where) box.append(p(article.where));
  const list = el('ul', { class: 'portal-list' });
  const shell = [];
  for (const id of article.portals || []) {
    const item = portalsFor(id);
    if (!item) continue;
    item.links.forEach((link, i) => list.append(el('li', {}, outLink(link.url, `${i === 0 ? 'Open' : 'Also'}: ${link.name}`))));
    shell.push(`# ${item.title}\n${item.powershell}`);
  }
  box.append(list, note('The portal checks your role. Ex360 does not change these settings.'));
  if (shell.length) box.append(el('details', {}, el('summary', { text: 'Same thing in PowerShell' }), el('pre', { class: 'report-pre', text: shell.join('\n\n') })));
  return box;
}

function headerExamplesBox() {
  const box = el('details', { class: 'learn-examples' }, el('summary', { text: `${HEADER_EXAMPLES.length} example headers, explained` }));
  box.append(note('Fictional messages. Open one, read the plain words, then open it in the header analyzer to see the same reading done for you.'));
  for (const ex of HEADER_EXAMPLES) {
    box.append(el('details', { class: 'learn-example' },
      el('summary', { text: ex.title }),
      p(ex.shows),
      el('h4', { text: 'Look at these lines' }),
      el('ul', {}, ...ex.lookFor.map(line => el('li', { text: line }))),
      el('pre', { class: 'report-pre', text: ex.headers }),
      el('a', { class: 'btn primary', href: `#hops?example=${encodeURIComponent(ex.id)}`, text: 'Open in the header analyzer' }),
    ));
  }
  return box;
}

function ruleScenariosBox() {
  const box = el('details', { class: 'learn-examples' }, el('summary', { text: `${RULE_SCENARIOS.length} times you would build a transport rule` }));
  box.append(p(RULE_HOW_TO));
  const part = (label, items) => [el('h4', { text: label }), el('ul', {}, ...items.map(t => el('li', { text: t })))];
  for (const r of RULE_SCENARIOS) {
    box.append(el('details', { class: 'learn-example' },
      el('summary', { text: r.title }),
      p(r.situation),
      ...part('Conditions (apply this rule if)', r.conditions),
      ...part('Exceptions (except if)', r.exceptions),
      ...part('Actions (do the following)', r.actions),
      p(r.note, 'muted'),
      el('h4', { text: 'PowerShell (created in Test mode)' }),
      el('pre', { class: 'report-pre', text: r.powershell }),
    ));
  }
  return box;
}

function renderLearn() {
  const extras = { headers: headerExamplesBox, rules: ruleScenariosBox };
  pageEl.replaceChildren(el('div', { class: 'stack' }, ...LEARN.map(article => panel(
    h2(article.title),
    p(article.body),
    extras[article.id] ? extras[article.id]() : null,
    learnWhere(article),
    outLink(article.learn, 'Microsoft Learn'),
  ))));
}

function renderPlaybooks() {
  const root = el('div', { class: 'stack' });
  root.append(panel(h2('Look up an NDR'), p('Paste a bounce. Ex360 matches the 5.7 code and does not change anything.'), (() => {
    const input = el('input', { type: 'search', placeholder: '550 5.7.520 ...' });
    const out = el('div');
    input.addEventListener('input', () => {
      const hit = lookupNdr(input.value);
      out.replaceChildren(hit ? panel(el('h3', { text: `${hit.code} ${hit.title}` }), p(hit.cause), p(hit.fix), el('a', { href: hit.learn, target: '_blank', rel: 'noopener noreferrer', text: 'Microsoft Learn' })) : note(input.value ? 'No 5.7 code in that text.' : ''));
    });
    return el('div', { class: 'stack' }, input, out);
  })()));
  root.append(panel(h2('Every 5.7 code in this list'), table(['Code', 'What it means', 'What to change'], NDR.map(row => [row.code, row.cause, row.fix]))));
  root.append(panel(h2('Sign-in errors'), p('Paste the AADSTS code from a failed Ex360 sign-in.'), (() => {
    const input = el('input', { type: 'search', placeholder: 'AADSTS7000218' });
    const out = el('div');
    const show = value => {
      const hit = lookupSignInError(value);
      out.replaceChildren(hit ? panel(el('h3', { text: `${hit.code} ${hit.title}` }), p(hit.cause), p(hit.fix)) : note(value ? 'No matching sign-in code.' : ''));
    };
    input.addEventListener('input', () => show(input.value));
    return el('div', { class: 'stack' }, input, table(['Code', 'What it means', 'What to change'], SIGN_IN_ERRORS.map(row => [row.code, row.cause, row.fix])), out);
  })()));
  for (const book of PLAYBOOKS) {
    root.append(panel(h2(book.title), p(book.symptoms), steps(book.steps), el('pre', { text: book.powershell })));
  }
  pageEl.replaceChildren(root);
}

function skuRows() {
  const skus = state.org?.skus;
  const block = denied(skus);
  if (block) return callout(block);
  if (!Array.isArray(skus)) return note('No license data.');
  const rows = skus.map(s => (s.part ? s : normalizeSku(s)));
  // Same columns as Microsoft 365 admin center > Billing > Licenses: Name, Available licenses, Assigned licenses.
  // The part number and status stay in the row's details flyout, not as extra columns.
  return table(['Name', 'Available licenses', 'Assigned licenses', 'Account type'], rows.map(s => [objCell(s.name, 'sku', { skuId: s.skuId, id: s.id }), { show: String(s.remaining ?? ''), text: String(s.remaining ?? ''), sort: Number(s.remaining) || 0 }, { show: `${s.consumed ?? 0}/${s.enabled ?? 0}`, text: `${s.consumed ?? 0}/${s.enabled ?? 0}`, sort: Number(s.consumed) || 0 }, 'Organization']), {
    onRowClick: i => { const s = rows[i]; openDetails(s.name, table(['Setting', 'Value'], [['Product name', s.name], ['Part number (SKU)', s.part || DASH], ['Status', s.status || 'Enabled'], ['Assigned licenses', s.consumed ?? 0], ['Total licenses', s.enabled ?? 0], ['Available licenses', s.remaining ?? 0]])); },
    rowLabel: i => `Open details for ${rows[i].name}`, countLabel: ['license', 'licenses'] });
}

// Says on the page itself whose data this is, so demo rows are never mistaken for the real tenant.
function sourceBanner() {
  if (state.demo || state.org?.source === 'demo') {
    return el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: 'Demo data: fictional Contoso, not your tenant' }), p('These licenses, domains and rules are sample data. Select Sign in in the left pane and wait for LIVE at the top to see your own tenant.'));
  }
  return el('div', { class: 'callout', role: 'status' }, el('strong', { text: 'Live data, read-only' }), p(`Read from your tenant${state.org?.tenant ? ` (${state.org.tenant})` : ''} with your own sign-in.`));
}

function renderLicenses() {
  const skus = Array.isArray(state.org?.skus) ? state.org.skus : [];
  const features = featureStatus(skus);
  const root = el('div', { class: 'stack' });
  const block = denied(state.org?.skus);
  root.append(sourceBanner());
  root.append(panel(h2('Licenses'), block ? callout(block) : skuRows()));
  if (!features.find(f => f.id === 'mdo-p1')?.unlocked) root.append(el('div', { class: 'callout warn' }, el('strong', { text: 'Defender for Office 365 is not in these subscriptions. ' }), 'Safe Links, Safe Attachments and impersonation stay locked until the tenant has Plan 1 or Plan 2.'));
  root.append(portals('licenses'));
  pageEl.replaceChildren(root);
}

// Microsoft 365 admin center > Settings > Domains shows Domain name and Status. Ex360 works the status out
// the same way: unverified, records with problems, or healthy. The DNS details are in the panel per domain.
function domainStatus(domain) {
  if (/unverified/i.test(domain.type || '')) return 'Unverified';
  const dns = domain.dns;
  if (!dns) return domain.dnsError ? 'DNS not checked' : 'Healthy';
  const problems = [...(dns.mx?.problems || []), ...(dns.spf?.problems || []), ...(dns.autodiscover?.problems || [])];
  return problems.length ? 'Possible service issues' : 'Healthy';
}

function renderDomains() {
  const root = el('div', { class: 'stack' });
  const domains = state.org?.domains;
  const block = denied(domains);
  root.append(panel(h2('Domains'), block ? callout(block) : showInto(domains, ['Domain name', 'Status'], d => [objCell(d.default ? `${d.name} (Default)` : d.name, 'domain', { name: d.name }), domainStatus(d)])));
  if (Array.isArray(domains)) {
    for (const domain of domains) {
      if (!domain.dns) continue;
      const problems = [
        ...(domain.dns.mx?.problems || []), ...(domain.dns.spf?.problems || []), ...(domain.dns.dmarc?.problems || []),
        ...(domain.dns.dkim || []).flatMap(d => d.problems), ...(domain.dns.mtaSts?.problems || []), ...(domain.dns.tlsRpt?.problems || []), ...(domain.dns.autodiscover?.problems || []),
      ];
      root.append(panel(h2(domain.name), problems.length ? el('ul', { class: 'plain' }, ...problems.map(item => el('li', { text: item }))) : p('No DNS problems in this check.'), el('pre', { text: [domain.dns.spf?.record, domain.dns.dmarc?.record].filter(Boolean).join('\n') })));
    }
  }
  root.append(panel(h2('Check any domain live'), p('This uses public DNS from the machine running Ex360. It does not need a sign-in.'), (() => {
    const input = el('input', { type: 'search', value: 'contoso.com' });
    const out = el('div');
    const button = el('button', { class: 'btn', type: 'button', text: 'Check DNS' });
    button.addEventListener('click', () => busy(button, 'Checking DNS…', async () => {
      out.replaceChildren(note(`Checking ${input.value} in public DNS…`));
      const result = await get(`/api/dns?domain=${encodeURIComponent(input.value)}`);
      out.replaceChildren(result.ok === false ? callout({ label: 'DNS', message: result.message, authorized: true }) : p((result.problems || []).join(' ') || 'No problems returned.'));
    }));
    return el('div', { class: 'stack' }, input, button, out);
  })()));
  if (state.org?.settings) {
    root.append(panel(h2('Accepted domains in Exchange'), p('Authoritative means every mailbox for the domain lives here; unknown addresses bounce. Internal relay means unknown addresses are passed on through a connector.'), showInto(rowsOrDenied('accepted'), ['Name', 'Accepted domain', 'Domain type'], d => [objCell(d.Name || d.DomainName, 'domain', { name: d.DomainName }), `${d.DomainName}${d.Default ? ' (default)' : ''}`, d.DomainType])));
    root.append(panel(h2('DKIM signing in Exchange Online'), showInto(rowsOrDenied('dkim'), ['Name', 'Toggle', 'Status'], d => [objCell(d.Domain, 'domain', { name: d.Domain }), d.Enabled ? 'Enabled' : 'Disabled', d.Status || '']), portalDetails(['dkim'])));
    root.append(panel(h2('Remote domains'), p('Settings for mail sent to other organizations: automatic replies, auto-forwarding and formats. The Default (*) entry covers every domain not listed.'), remoteDomainTable(rowsOrDenied('remote'))));
  } else showRows(root, state.org?.remoteDomains, ['Name', 'Remote domain'], r => [xc('remoteDomain', r.name), r.domain], 'No remote domains.', undefined, 'Remote domains');
  root.append(...dkimPanes(opsCtx()));
  root.append(portals('accepted-domains'), portals('remote-domains'), portals('spf-dmarc'), portals('dkim'));
  pageEl.replaceChildren(root);
}
// Remote domains: the Exchange admin center list shows Name and Remote domain; selecting one shows its settings.
function remoteDomainTable(value) {
  const block = denied(value);
  if (block) return callout(block);
  if (!Array.isArray(value) || !value.length) return note('No remote domains.');
  return table(['Name', 'Remote domain'], value.map(r => [xc('remoteDomain', r.Name), r.DomainName]), { onRowClick: i => {
    const r = value[i];
    openDetails(r.Name, table(['Setting', 'Value'], [['Remote domain', r.DomainName], ['Allow automatic forwarding', yn(r.AutoForwardEnabled)], ['Allow automatic replies', yn(r.AutoReplyEnabled)], ['Out of office replies', r.AllowedOOFType || DASH], ['Allow delivery reports', yn(r.DeliveryReportEnabled)], ['Allow non-delivery reports', yn(r.NDREnabled)], ['Use rich-text format (TNEF)', r.TNEFEnabled == null ? 'Follow user settings' : yn(r.TNEFEnabled)]]));
  } });
}
function showInto(value, headers, mapRow, empty, details) {
  const holder = el('div');
  showRows(holder, value, headers, mapRow, empty, details);
  return holder;
}

// Connectors: the same list as Exchange admin center > Mail flow > Connectors (Status, Name, From, To).
// Selecting a connector opens every setting Ex360 read for it.
const CONNECTOR_SIDE = { Partner: 'Partner organization', OnPremises: "Your organization's email server" };
function connectorPortalRows(c, direction) {
  const rows = direction === 'inbound'
    ? [['Direction', 'Inbound'], ['Type', c.ConnectorType], ['Status', c.Enabled === false ? 'Off' : 'On'], ['Sender domains', (Array.isArray(c.SenderDomains) ? c.SenderDomains : [c.SenderDomains]).filter(Boolean).map(d => String(d).replace(/^smtp:/i, '').replace(/;\d+$/, '')).join(', ') || DASH], ['Sender IP addresses', joined(c.SenderIPAddresses) || DASH], ['Require TLS', yn(c.RequireTls)], ['Reject mail not sent from this certificate or IP', c.RestrictDomainsToCertificate ? `Certificate ${c.TlsSenderCertificateName || ''}` : c.RestrictDomainsToIPAddresses ? 'IP addresses' : 'No'], ['Enhanced filtering', c.EFSkipLastIP ? 'Skip last IP' : joined(c.EFSkipIPs) || 'Off'], ['Created by', c.ConnectorSource || DASH], ['Comment', c.Comment || '']]
    : [['Direction', 'Outbound'], ['Type', c.ConnectorType], ['Status', c.Enabled === false ? 'Off' : 'On'], ['Recipient domains', c.AllAcceptedDomains ? 'All accepted domains' : joined(c.RecipientDomains) || '*'], ['Route', c.UseMXRecord ? 'MX record of the recipient domain' : `Smart hosts: ${joined(c.SmartHosts)}`], ['TLS', c.TlsSettings || 'Opportunistic'], ['TLS domain', c.TlsDomain || DASH], ['Only used by mail flow rules', yn(c.IsTransportRuleScoped)], ['Created by', c.ConnectorSource || DASH], ['Comment', c.Comment || '']];
  return rows;
}
// Connector flyout: the settings the Exchange admin center shows, then what only PowerShell and other reads add.
function connectorDetails(c0, direction) {
  const eac = portalsFor('connectors')?.links?.[0];
  const e = connectorEnrichment();
  const full = (direction === 'inbound' ? e.inbound : e.outbound).find(x => x?.Name === c0.Name);
  const c = { ...c0, ...(full || {}) };
  const body = el('div', { class: 'stack' });
  const rules = direction === 'outbound' ? rulesForConnector(c.Name, rowsOrDenied('rules')) : [];
  const warnings = connectorWarnings(c, direction, { rules, mxNotExo: mxNotExo() });
  const traffic = e.traffic ? e.traffic[`${direction}:${c.Name}`] : null;
  const changes = auditForConnector(c.Name, e.audit);
  const queued = queueCountFor(c.Name);
  const hosts = direction === 'outbound' ? smartHostsOf([c]) : [];
  const hostBox = el('div', { class: 'stack' });
  body.append(
    warnings.length ? el('div', { class: 'callout warn' }, el('ul', { class: 'plain' }, ...warnings.map(t => el('li', { text: t })))) : '',
    el('h3', { text: 'Settings the Exchange admin center shows' }), table(['Setting', 'Value'], connectorPortalRows(c, direction)),
    el('h3', { text: 'Also in PowerShell (not shown in the portal)' }),
    e.state === 'ready' && full ? table(['Setting', 'Value'], hiddenSettings(c, direction).map(([k, v]) => [k, /^\d{4}-\d{2}-\d{2}T[\d:]+Z$/.test(String(v)) ? localTime(v) : v])) : note(e.state === 'error' ? `Not read: ${e.message}` : e.state === 'loading' ? 'Reading Get-InboundConnector and Get-OutboundConnector…' : 'Not read yet.'),
    direction === 'outbound' ? el('h3', { text: 'Mail flow rules that route to this connector' }) : '',
    direction === 'outbound' ? (rules.length ? table(['Name', 'State', 'Priority'], rules.map(r => [xc('transportRule', r.Name, { guid: r.Guid }), r.State || DASH, String(r.Priority ?? DASH)])) : note(c.IsTransportRuleScoped ? 'None. This connector is used only by rules, so no mail uses it.' : 'None. Mail reaches it by recipient domain, not by a rule.')) : '',
    hosts.length ? el('h3', { text: 'Smart host health' }) : '', hosts.length ? hostBox : '',
    el('h3', { text: `Traffic, last ${TRAFFIC_DAYS} days (Predicted)` }),
    traffic ? table(['Messages', 'Delivered', 'Failed', 'Pending', 'Other'], [[String(traffic.total), String(traffic.delivered), String(traffic.failed), String(traffic.pending), String(traffic.other)]]) : note(e.state === 'ready' ? `No messages in the last ${TRAFFIC_DAYS} days matched this connector.` : 'Not read yet.'),
    note('Message trace does not record which connector carried a message, so Ex360 matches messages to this connector by its domains and IP addresses. Trace has no TLS version either: the TLS split per connector is in the Exchange admin center\'s Inbound messages and Outbound messages reports (Reports > Mail flow), which have no PowerShell read.'),
    el('h3', { text: 'Changes (admin audit log, last 90 days)' }),
    changes.length ? table(['Date', 'Who', 'What', 'Parameters'], changes.map(a => [timeCell(a.RunDate), a.Caller || DASH, `${a.CmdletName}${a.Succeeded === false ? ' (failed)' : ''}`, a.Parameters || DASH])) : note(e.state === 'ready' ? (e.auditError ? `Not read: ${e.auditError}` : `No changes in 90 days. Created ${c.WhenCreated || 'at an unknown date'}, last changed ${c.WhenChanged || 'at an unknown date'}.`) : 'Not read yet.'),
    el('h3', { text: 'Queued now' }),
    p(queued == null ? 'The queue read on this page has not finished.' : `${queued} queued message${queued === 1 ? '' : 's'} predicted for this connector (see Queued messages by connector).`),
    eac ? el('a', { class: 'btn primary', href: eac.url, target: '_blank', rel: 'noopener noreferrer', text: 'Edit this connector in the Exchange admin center' }) : '',
    el('h3', { text: 'The PowerShell behind this flyout' }),
    el('pre', { class: 'report-pre', text: [`Get-${direction === 'inbound' ? 'Inbound' : 'Outbound'}Connector -Identity '${String(c.Name).replace(/'/g, "''")}' | Format-List *`, ...connectorCommands().slice(2)].join('\n\n') }));
  openDetails(c.Name, body);
  if (hosts.length) {
    const again = el('button', { class: 'btn', type: 'button', text: 'Check smart host again' });
    const out = el('div', { class: 'stack' });
    hostBox.append(note('Ex360 looks the smart host up in public DNS, then connects on port 25 and sends EHLO, STARTTLS and QUIT to read its certificate. No message is sent.'), again, out);
    const run = () => busy(again, 'Checking smart host…', async () => {
      out.replaceChildren(note(`Checking ${hosts.join(', ')}…`));
      const results = await Promise.all(hosts.map(h => safeGet(`/api/smarthost?host=${encodeURIComponent(h)}${state.demo ? '&demo=1' : ''}`)));
      out.replaceChildren(table(['Smart host', 'DNS (A records)', 'TLS', 'Certificate issuer', 'Certificate name', 'Expires'], results.map((r, i) => {
        const t = r?.tls || {};
        const days = certDays(t.validTo);
        const exp = t.validTo ? `${localTime(t.validTo)}${days == null ? '' : days < 0 ? ` (expired ${-days} days ago)` : ` (${days} days)`}` : DASH;
        return [hosts[i], r?.ok === false ? `Not checked: ${r.message}` : (r?.dns?.addresses || []).join(', ') || `No address${r?.dns?.error ? `: ${r.dns.error}` : ''}`,
          t.ok === false ? `Could not connect: ${t.message}` : t.tls ? `${t.protocol || 'TLS'}${t.authorized ? ', certificate trusted' : `, not trusted${t.authorizationError ? ` (${t.authorizationError})` : ''}`}` : (t.message || DASH),
          t.issuer || DASH, [t.subject, ...(t.names || []).filter(n => n !== t.subject)].filter(Boolean).join(', ') || DASH,
          { show: days != null && days < 30 ? el('span', { class: `report-tag ${days < 0 ? 'high' : 'medium'}`, text: exp }) : exp, text: exp, sort: days ?? 0 }];
      })), c.TlsDomain ? note(`This connector requires the certificate to match ${c.TlsDomain} (TlsDomain).`) : '');
    }).catch(error => { if (error !== STALE) throw error; });
    again.addEventListener('click', run);
    run();
  }
}
// Enrichment read once per page visit: /api/connectors (Get-*Connector, Search-UnifiedAuditLog, 7 days of trace).
function connectorEnrichment() {
  const e = state.connectorsInfo;
  if (!e) return { state: 'none', inbound: [], outbound: [], audit: [], traffic: null };
  return e;
}
function mxNotExo() {
  return mxHealth(Array.isArray(state.org?.domains) ? state.org.domains : []).filter(r => r.status === 'Not Exchange Online').map(r => r.domain);
}
function queueCountFor(name) {
  const data = state.queueResult?.data;
  const result = data ? queueOutcome(data) : null;
  if (!result || result.kind === 'error' || result.kind === 'denied') return null;
  const outbound = connectorEnrichment().outbound.length ? connectorEnrichment().outbound : (Array.isArray(rowsOrDenied('outbound')) ? rowsOrDenied('outbound') : []);
  const rows = queueRows(result.rows, result.details, outbound, Array.isArray(rowsOrDenied('accepted')) ? rowsOrDenied('accepted') : []);
  return rows.filter(r => r.connector === name).length;
}
function loadConnectorEnrichment(onDone) {
  if (state.connectorsInfo && state.connectorsInfo.state !== 'error') { onDone(); return Promise.resolve(); }
  state.connectorsInfo = { state: 'loading', inbound: [], outbound: [], audit: [], traffic: null };
  return safeGet(`/api/connectors${state.demo ? '?demo=1' : ''}`).then(data => {
    const cmd = name => (data?.commands || []).find(x => x && x.name === name);
    const ok = name => (cmd(name)?.ok && Array.isArray(cmd(name).value) ? cmd(name).value : []);
    const blocked = denied(data) || (data?.ok === false && !data?.commands ? data : null);
    if (blocked) { state.connectorsInfo = { state: 'error', message: blocked.message || 'Not read.', denied: denied(data), inbound: [], outbound: [], audit: [], traffic: null, data }; onDone(); return; }
    const inbound = ok('inbound');
    const outbound = ok('outbound');
    const accepted = Array.isArray(rowsOrDenied('accepted')) ? rowsOrDenied('accepted') : [];
    const trafficCmd = cmd('traffic');
    state.connectorsInfo = {
      state: 'ready', data, inbound, outbound, audit: ok('audit'),
      auditError: cmd('audit')?.ok === false ? cmd('audit').error : '',
      connectorError: [cmd('inbound'), cmd('outbound')].filter(x => x?.ok === false).map(x => x.error).join(' '),
      traffic: trafficCmd?.ok ? trafficByConnector(trafficCmd.value || [], inbound, outbound, accepted) : null,
      trafficError: trafficCmd?.ok === false ? trafficCmd.error : '',
      traceRows: trafficCmd?.ok ? (trafficCmd.value || []).length : 0,
    };
    onDone();
  }).catch(error => { if (error !== STALE) throw error; });
}
// Connector health: the Exchange admin center's connector list (Name, Status, From, To) folded together with
// the facts the portal list leaves out (owner rule, 2026-11-29: Name, Status, Health, From, To, then the rest;
// From and To already say which way the connector goes, so there is no Direction column). The list draws at
// once from the organization read; the enrichment columns fill in when /api/connectors answers.
function connectorHealthPane() {
  const out = el('div', { class: 'stack' }, note('Reading connectors…'));
  const ran = el('div', { class: 'stack' });
  const again = el('button', { class: 'btn primary', type: 'button', text: 'Read connector health again' });
  const eac = portalsFor('connectors')?.links?.[0];
  const draw = () => {
    const e = connectorEnrichment();
    const cmds = (e.data?.query?.commands || connectorCommands()).join('\n\n');
    const copy = el('button', { class: 'btn sm', type: 'button', text: 'Copy PowerShell' });
    copy.addEventListener('click', async () => { try { await navigator.clipboard.writeText(cmds); flash(copy, 'Copied'); } catch { flash(copy, 'Copy failed'); } });
    ran.replaceChildren(el('div', { class: 'spread' }, el('h3', { text: 'The PowerShell Ex360 ran for connector health' }), copy), e.data?.source === 'demo' ? note('Demo data (fictional Contoso), not your tenant.') : e.data?.query?.account ? note(`Run as ${e.data.query.account}.`) : '', el('pre', { class: 'report-pre', text: cmds }));
    const ready = e.state === 'ready' && (e.inbound.length || e.outbound.length || !e.connectorError);
    const orgIn = rowsOrDenied('inbound');
    const orgOut = rowsOrDenied('outbound');
    const blocks = [orgIn, orgOut].filter(x => denied(x));
    const inbound = ready ? e.inbound : (Array.isArray(orgIn) ? orgIn : []);
    const outbound = ready ? e.outbound : (Array.isArray(orgOut) ? orgOut : []);
    const queue = {};
    for (const c of [...inbound, ...outbound]) { const n = queueCountFor(c.Name); if (n) queue[c.Name] = n; }
    const rows = healthRows({ inbound, outbound, rules: rowsOrDenied('rules'), audit: ready ? e.audit : [], traffic: ready ? (e.traffic || {}) : {}, queue, ctx: { mxNotExo: mxNotExo() } });
    const status = e.state === 'error' ? callout(e.denied || { label: 'Connector health was not read', message: e.message, authorized: true }) : '';
    if (!rows.length) {
      out.replaceChildren(...blocks.map(callout), status, note(e.state === 'loading' || e.state === 'none' ? 'Reading connectors…' : e.connectorError ? `Connectors were not read: ${e.connectorError}` : 'No connectors in this tenant.'));
      return;
    }
    const pending = e.state === 'loading' || e.state === 'none' ? 'Reading…' : 'Not read';
    const enriched = (cell, fallback = pending) => (ready ? cell : fallback);
    const health = r => (r.warnings.length ? { show: el('span', { class: 'report-tag medium', text: `${r.warnings.length} to check` }), text: r.warnings.join(' '), sort: r.warnings.length } : { show: el('span', { class: 'report-tag ok', text: 'OK' }), text: 'OK', sort: 0 });
    const t = r => (r.traffic ? { show: `${r.traffic.total} (${r.traffic.failed} failed)`, text: `${r.traffic.total} (${r.traffic.failed} failed)`, sort: r.traffic.total } : { show: '0', text: '0', sort: 0 });
    const side = r => CONNECTOR_SIDE[r.c.ConnectorType] || r.c.ConnectorType || DASH;
    out.replaceChildren(...blocks.map(callout), status,
      table(['Name', 'Status', 'Health', 'From', 'To', 'TLS', 'Smart host or sender IPs', 'Validated', 'Rules routing here', `Messages, ${TRAFFIC_DAYS} days (Predicted)`, 'Queued now', 'Last changed'], rows.map(r => [
        xc('connector', r.name), r.c.Enabled === false ? 'Off' : 'On', health(r),
        r.dir === 'inbound' ? side(r) : 'Office 365', r.dir === 'inbound' ? 'Office 365' : side(r),
        r.tls, r.route,
        r.dir === 'outbound' ? enriched(`${r.validated}${r.lastValidated ? `, ${localTime(r.lastValidated)}` : ''}`) : 'Not applicable',
        r.dir === 'outbound' ? (r.rules.map(x => x.Name).join(', ') || 'None') : 'Not applicable',
        enriched(t(r)), String(r.queued),
        enriched(r.lastChanged ? (r.changes[0] ? `${localTime(r.changes[0].RunDate)} by ${r.changes[0].Caller || 'unknown'}` : localTime(r.lastChanged)) : DASH)]), {
        onRowClick: i => connectorDetails(rows[i].c, rows[i].dir), rowLabel: i => `Open details for ${rows[i].name}`, search: true, searchLabel: 'Search connectors', countLabel: ['connector', 'connectors'] }),
      ready && e.trafficError ? note(`Traffic was not read: ${e.trafficError}`) : ready && e.traceRows >= 5000 ? note('Message trace stopped at 5,000 messages, so traffic counts are partial.') : '',
      ready && e.auditError ? note(`The admin audit log was not read: ${e.auditError}`) : '',
      note('Name, Status, From and To are the Exchange admin center\'s connector list. Health lists what to check: Enhanced Filtering off behind a gateway, TLS not required, outbound not validated, a rule-only connector no rule uses. "Predicted" traffic is matched by domain and IP because message trace does not record the connector. Select a connector for every setting, smart host DNS and certificate, rules and changes.'));
  };
  const reload = () => busy(again, 'Reading…', () => { state.connectorsInfo = null; draw(); return loadConnectorEnrichment(draw); }).catch(error => { if (error !== STALE) throw error; });
  again.addEventListener('click', reload);
  draw();
  loadConnectorEnrichment(draw);
  return panel(el('div', { class: 'spread' }, h2('Connector health'), eac ? el('a', { class: 'btn primary', href: eac.url, target: '_blank', rel: 'noopener noreferrer', text: 'Open Mail flow > Connectors in the Exchange admin center' }) : ''), again, out, ran);
}
function renderConnectors() {
  const root = el('div', { class: 'stack' });
  const outbound = rowsOrDenied('outbound');
  root.append(connectorHealthPane());
  root.append(...queuePanes(Array.isArray(outbound) ? outbound : [], Array.isArray(rowsOrDenied('accepted')) ? rowsOrDenied('accepted') : []));
  root.append(mxHealthPane());
  root.append(el('a', { class: 'btn', href: '#review', text: 'See connector findings in Config review' }));
  root.append(portals('connectors'), portals('queued-messages'));
  pageEl.replaceChildren(root);
}

// Connectors > Queued messages. Runs once when the page opens, read-only:
// Get-MessageTraceV2 -Status Pending for the chosen range, plus the Defer events of the newest 20.
// The Exchange admin center's Queued messages report has no PowerShell or Graph read, so the per-connector
// count is built from the same trace rows. Times are shown in this browser's time zone.
const localTime = v => { const t = toTime(v); return Number.isFinite(t) ? new Date(t).toLocaleString() : (v ? String(v) : DASH); };
const timeCell = v => ({ show: localTime(v), text: localTime(v), sort: toTime(v) || 0 });
function queuePanes(outbound, accepted) {
  const range = el('select', { name: 'range', 'aria-label': 'Time range' }, ...QUEUE_RANGES.map(r => el('option', { value: r.value, text: r.label })));
  range.value = state.queueRange || '1';
  const again = el('button', { class: 'btn primary', type: 'button', text: 'Read queued messages again' });
  const byConnector = el('div', { class: 'stack' }, note('Reading queued messages…'));
  const list = el('div', { class: 'stack' }, note('Reading queued messages…'));
  const ran = el('div', { class: 'stack' });
  const ranTop = el('div', { class: 'stack' });
  const show = data => {
    showQueue(data);
    ranTop.replaceChildren(...[...ran.childNodes].map(n => n.cloneNode(true)));
    const copyTop = ranTop.querySelector('button');
    if (copyTop) copyTop.addEventListener('click', async () => { try { await navigator.clipboard.writeText(ranTop.querySelector('pre')?.textContent || ''); flash(copyTop, 'Copied'); } catch { flash(copyTop, 'Copy failed'); } });
  };
  const showQueue = data => {
    const result = queueOutcome(data);
    const label = QUEUE_RANGES.find(r => r.value === (data?.query?.range || range.value))?.label || '';
    const cmd = el('pre', { class: 'report-pre', text: [data?.query?.command, queueDetailCommand()].filter(Boolean).join('\n\n') });
    const who = data?.source === 'demo' ? 'Demo data (fictional Contoso), not your tenant.' : data?.query?.account ? `Run as ${data.query.account}.` : '';
    const text = cmd.textContent;
    const copy = el('button', { class: 'btn sm', type: 'button', text: 'Copy PowerShell' });
    copy.addEventListener('click', async () => { try { await navigator.clipboard.writeText(text); flash(copy, 'Copied'); } catch { flash(copy, 'Copy failed'); } });
    ran.replaceChildren(el('div', { class: 'spread' }, el('h3', { text: `The PowerShell Ex360 ran for "${label}"` }), copy), who ? note(who) : '', cmd, note('Paste it into Exchange Online PowerShell (Connect-ExchangeOnline first) to see the same queue. The second command reads one message\'s defer reason.'));
    if (result.kind === 'denied') { const c = callout(denied(result.value) || result.value); byConnector.replaceChildren(c); list.replaceChildren(callout(denied(result.value) || result.value)); return; }
    if (result.kind === 'error') {
      const msg = { label: data?.signedOut ? 'Signed out' : 'Message trace failed', message: result.message, authorized: true };
      byConnector.replaceChildren(callout(msg), note('This is an error, not an empty queue.'));
      list.replaceChildren(callout(msg), note('This is an error, not an empty queue.'));
      return;
    }
    const rows = queueRows(result.rows, result.details, outbound, accepted);
    if (!rows.length) {
      byConnector.replaceChildren(el('p', {}, el('span', { class: 'report-tag ok', text: 'NONE' }), ` No queued messages. ${label}.`));
      list.replaceChildren(el('p', {}, el('span', { class: 'report-tag ok', text: 'NONE' }), ` Get-MessageTraceV2 found no Pending messages. ${label}.`));
      return;
    }
    const groups = queueByConnector(rows);
    byConnector.replaceChildren(
      p(`${rows.length} queued message${rows.length === 1 ? '' : 's'}, ${label.toLowerCase()}.`),
      table(['Connector', 'Queued messages', 'Oldest', 'Recipient domains', 'Last error'], groups.map(g => [
        g.source === 'predicted' ? { show: el('span', {}, xc('connector', g.connector).show, ' ', el('span', { class: 'report-tag info', text: 'Predicted' })), text: g.connector, sort: g.connector } : g.connector,
        { show: String(g.count), text: String(g.count), sort: g.count }, timeCell(g.oldest), g.domains.join(', ') || DASH, g.lastError || DASH]), { countLabel: ['connector', 'connectors'] }),
      note('Built from message trace, because the Queued messages report in the Exchange admin center has no PowerShell or Graph read. That report counts mail held more than one hour on connectors only; this count also includes mail going to a recipient\'s MX. "Predicted" means trace did not name the connector, so Ex360 matched the recipient\'s domain against your outbound connectors.'));
    list.replaceChildren(
      p(`${rows.length} message${rows.length === 1 ? '' : 's'} with status Pending, ${label.toLowerCase()}. Newest first. Times are in your time zone. Select a message to see where it was going and why it is waiting.`),
      table(['Date', 'Sender', 'Recipient', 'Subject', 'Status'], rows.map(r => [timeCell(r.Received), objLink(r.SenderAddress, 'address'), objLink(r.RecipientAddress, 'address'), xc('message', r.Subject || '(no subject)'), { show: statusCell(r.Status), text: r.Status || '' }]), {
        onRowClick: i => queueDetails(rows[i], data), rowLabel: i => `Open details for ${rows[i].Subject || 'the message'} to ${rows[i].RecipientAddress}`, search: true, searchLabel: 'Search queued messages', countLabel: ['message', 'messages'] }),
      rows.length > QUEUE_DETAIL_LIMIT ? note(`Ex360 read the defer reason for the newest ${QUEUE_DETAIL_LIMIT} when the page opened (Microsoft allows 100 trace queries per 5 minutes). Opening any other message reads its reason then.`) : '',
      rows.length >= 1000 ? note('Ex360 stops at 1,000 messages. Pick a shorter range to see the newest ones.') : '');
  };
  const load = async () => {
    state.queueRange = range.value;
    byConnector.replaceChildren(note('Reading queued messages…'));
    list.replaceChildren(note(state.demo ? 'Reading the Contoso demo queue…' : 'Running Get-MessageTraceV2 -Status Pending in Exchange Online…'));
    const data = await safeGet(`/api/queue?range=${encodeURIComponent(range.value)}${state.demo ? '&demo=1' : ''}`);
    state.queueResult = { range: range.value, data };
    show(data);
  };
  const reload = () => busy(again, 'Reading…', load).catch(error => { if (error !== STALE) throw error; });
  range.addEventListener('change', reload);
  again.addEventListener('click', reload);
  if (state.queueResult && state.queueResult.range === range.value) show(state.queueResult.data); else reload();
  const controls = el('div', { class: 'row' }, el('label', { class: 'stack' }, el('span', { text: 'Time range' }), range), again);
  return [
    panel(h2('Queued messages by connector'), controls, byConnector, ranTop),
    panel(h2('Queued messages'), note('Message trace status Pending: delivery is underway or was deferred and is being retried. Exchange Online retries for 24 hours, then returns the message to the sender with an NDR, so anything still Pending after about a day is unusual. All reads the full 90 days message trace keeps, as nine 10-day searches.'), list, ran),
  ];
}
function queueDetails(row, data) {
  const body = el('div', { class: 'stack' });
  const fill = r => {
    const pred = r.predicted || {};
    const last = r.lastDefer;
    const facts = [
      ['Status', r.Status || DASH],
      ['Date (your time zone)', localTime(r.Received)],
      ['Sender', r.SenderAddress || DASH], ['Recipient', r.RecipientAddress || DASH],
      ['To IP (from trace: where Exchange Online tried to deliver)', r.ToIP || DASH],
      ['Remote host (from the defer reason)', last?.host || DASH],
      ['Remote IP (from the defer reason)', last?.ip || DASH],
      ['Last defer reason (from trace)', last?.reply || (r.detailRead ? 'No Defer event yet. The first attempt may still be running.' : 'Not read yet')],
      ['Connector', r.connectorSource === 'trace' ? `${r.connector} (from trace)` : pred.connector ? `${pred.connector} (Predicted)` : 'None (Predicted)'],
      ['Predicted next hop', `${pred.text || DASH}${pred.route && pred.connector ? '' : ''}`],
      ['Message ID', r.MessageId || DASH], ['Size', r.Size != null ? `${r.Size} bytes` : DASH],
    ];
    body.replaceChildren(
      table(['Field', 'Value'], facts),
      pred.ruleNote ? el('div', { class: 'callout warn' }, p(`Predicted from configuration: ${pred.ruleNote}`)) : '',
      el('h3', { text: 'Defer events' }),
      r.defers.length ? table(['Date', 'Remote server reply', 'Remote host', 'Remote IP'], r.defers.map(d => [timeCell(d.date), d.reply || DASH, d.host || DASH, d.ip || DASH]), { countLabel: ['event', 'events'] }) : note(r.detailRead ? 'No Defer events.' : 'Reading Get-MessageTraceDetailV2…'),
      note('Where it was trying (To IP, remote host, remote IP, reply) comes from message trace. Which connector it is going to is read from trace when Exchange recorded it; otherwise it is predicted from your outbound connectors and the recipient\'s domain, and labelled Predicted.'),
      el('a', { class: 'btn', href: `#mb-messages?recipient=${encodeURIComponent(r.RecipientAddress || '')}&sender=${encodeURIComponent(r.SenderAddress || '')}&days=2&run=1`, text: 'Open in Message trace' }),
      el('h3', { text: 'The same in PowerShell' }),
      el('pre', { class: 'report-pre', text: `Get-MessageTraceDetailV2 -MessageTraceId ${r.MessageTraceId || '<MessageTraceId>'} -RecipientAddress '${String(r.RecipientAddress || '').replace(/'/g, "''")}' | Format-List Date,Event,Detail,Data` }));
  };
  fill(row);
  openDetails(row.Subject || '(no subject)', body);
  if (row.detailRead || !row.MessageTraceId || data?.source === 'demo') return;
  const qs = new URLSearchParams({ recipient: row.RecipientAddress || '', messageTraceId: row.MessageTraceId, days: '10' });
  safeGet(`/api/trace?${qs}`).then(res => {
    const detail = (res?.commands || []).find(c => c && c.name === 'detail');
    if (!detail?.ok) { row.detailRead = true; fill({ ...row, lastDefer: { reply: `Not read: ${detail?.error || res?.message || 'Get-MessageTraceDetailV2 did not answer.'}` } }); return; }
    const d = summarizeDefers(detail.value || []);
    Object.assign(row, { detailRead: true, defers: d.defers, lastDefer: d.last });
    if (d.connector) Object.assign(row, { connector: d.connector, connectorSource: 'trace' });
    fill(row);
  }).catch(() => {});
}

// MX health for every domain in the tenant, from the DNS check Ex360 runs when it reads the organization.
// "Check MX again" asks public DNS again from the machine running Ex360. No sign-in needed for DNS.
function mxHealthPane() {
  const out = el('div', { class: 'stack' });
  const domains = state.org?.domains;
  const again = el('button', { class: 'btn', type: 'button', text: 'Check MX again' });
  const draw = list => {
    const rows = mxHealth(list);
    if (!rows.length) { out.replaceChildren(note(denied(domains) ? '' : 'No custom domains to check.')); if (denied(domains)) out.replaceChildren(callout(denied(domains))); return; }
    const tone = { Healthy: 'ok', 'Not Exchange Online': 'medium', 'No MX': 'high', Check: 'medium', 'Not checked': 'info' };
    out.replaceChildren(table(['Domain name', 'MX health', 'MX records (preference, host)', 'Problems'], rows.map(r => [objCell(r.domain, 'domain', { name: r.domain }), { show: el('span', { class: `report-tag ${tone[r.status] || 'info'}`, text: r.status }), text: r.status, sort: r.status }, r.records.map(x => `${x.preference} ${x.exchange}`).join(', ') || DASH, r.problems.join(' ') || 'None']), { countLabel: ['domain', 'domains'] }),
      note('Healthy means at least one MX points at Exchange Online Protection (*.mail.protection.outlook.com). "Not Exchange Online" is expected when a gateway or on-premises server receives mail first; then the inbound connector from that system matters (Enhanced Filtering).'));
  };
  draw(Array.isArray(domains) ? domains : []);
  again.addEventListener('click', () => busy(again, 'Checking DNS…', async () => {
    const list = (Array.isArray(domains) ? domains : []).filter(d => d?.name && !/onmicrosoft\.com$/i.test(d.name));
    const fresh = await Promise.all(list.map(async d => {
      const dns = await safeGet(`/api/dns?domain=${encodeURIComponent(d.name)}`);
      return dns?.ok === false ? { ...d, dns: null, dnsError: dns.message } : { ...d, dns };
    }));
    draw(fresh);
  }).catch(error => { if (error !== STALE) throw error; }));
  return panel(h2('MX health'), note('Where other organizations deliver mail for each of your domains, read from public DNS when the page opened.'), again, out);
}

// Mail Flow Rules: the same list as Exchange admin center > Mail flow > Rules, same columns, same order.
// Selecting a row opens the rule's details, like the portal's details panel. Read-only.
const checkMark = (on, yes = 'Yes', no = 'No') => (on == null ? DASH : { show: el('span', { class: on ? 'tick yes' : 'tick no', title: on ? yes : no, 'aria-label': on ? yes : no, text: on ? '✓' : '✕' }), text: on ? yes : no, sort: on ? 1 : 0 });
function ruleDetails(rule) {
  const words = describeRule(rule.Description);
  const listOf = items => (items.length ? el('ul', { class: 'plain' }, ...items.map(t => el('li', { text: t }))) : p('None', 'muted'));
  const warnings = ruleWarnings(rule);
  const row = ruleListRow(rule);
  const eac = portalsFor('transport-rules')?.links?.[0];
  openDetails(rule.Name,
    el('div', { class: 'row' }, el('span', { class: rule.State === 'Enabled' ? 'badge live' : 'badge', text: rule.State || 'Unknown state' }), row.lastExecutionWords ? el('span', { class: 'muted', text: `Last execution ${row.lastExecutionWords}` }) : null),
    warnings.length ? el('div', { class: 'callout warn' }, el('ul', { class: 'plain' }, ...warnings.map(t => el('li', { text: t })))) : null,
    el('h3', { text: 'Apply this rule if' }), listOf(words.conditions),
    el('h3', { text: 'Do the following' }), listOf(words.actions),
    el('h3', { text: 'Except if' }), listOf(words.exceptions),
    el('h3', { text: 'Rule settings' }), table(['Setting', 'Value'], ruleSettings(rule)),
    el('h3', { text: 'Rule description, as Exchange returns it' }), el('pre', { class: 'report-pre', text: rule.Description || 'Exchange did not return a description.' }),
    eac ? el('a', { class: 'btn primary', href: eac.url, target: '_blank', rel: 'noopener noreferrer', text: 'Edit this rule in the Exchange admin center' }) : null,
    el('a', { class: 'btn', href: `#rule-test?rule=${encodeURIComponent(rule.Name || '')}`, text: 'Test this rule' }),
    p('Ex360 only reads. The portal checks your role before it lets you change anything.', 'muted'),
  );
}
function renderRules() {
  const root = el('div', { class: 'stack' });
  const raw = rowsOrDenied('rules');
  const eac = portalsFor('transport-rules')?.links?.[0];
  const head = panel(
    el('div', { class: 'spread' }, h2('Rules'), eac ? el('a', { class: 'btn primary', href: eac.url, target: '_blank', rel: 'noopener noreferrer', text: 'Open Mail flow > Rules in the Exchange admin center' }) : null),
    p('The same list as the Exchange admin center, in the same columns. Rules run from priority 0 down. Select a rule to see its conditions, actions and exceptions.', 'muted'),
  );
  root.append(head);
  if (Array.isArray(raw)) {
    const rules = [...raw].sort((a, b) => Number(a.Priority ?? 0) - Number(b.Priority ?? 0));
    const now = Date.now();
    const rows = rules.map(r => {
      const x = ruleListRow(r, now);
      return [
        x.status,
        xc('transportRule', x.name, { id: r.Guid }),
        x.priority ?? DASH,
        checkMark(x.stop),
        x.size ?? DASH,
        x.lastExecution ? { show: el('span', { title: String(x.lastExecution), text: x.lastExecutionWords }), text: x.lastExecutionWords, sort: x.lastExecutionAt ?? x.lastExecution } : DASH,
        checkMark(x.supported),
        x.unsupportedReason,
      ];
    });
    const wanted = String(queryFromHash(location.hash).rule || '').trim().toLowerCase();
    const hit = wanted ? rules.find(r => String(r.Name || '').trim().toLowerCase() === wanted) : null;
    if (wanted && !hit) head.append(callout({ label: 'Rule not found', message: `No mail flow rule is named "${queryFromHash(location.hash).rule}". It may have been renamed or removed since the message was processed.`, authorized: true }));
    if (hit) setTimeout(() => ruleDetails(hit), 0);
    head.append(table(RULE_COLUMNS, rows, { className: 'rules-grid', onRowClick: i => ruleDetails(rules[i]), rowLabel: i => `Open details for rule ${rules[i].Name}`, search: true, searchLabel: 'Search rules', countLabel: ['item', 'items'], firstIsHeader: false }));
    const missing = ['Size', 'LastExecution', 'ConfigurationSupported'].filter(k => rules.length && rules.every(r => r[k] == null || r[k] === ''));
    if (missing.length && !state.demo) head.append(note(`A dash means Exchange Online PowerShell did not return that column for your rules (${missing.map(k => ({ Size: 'Size (Bytes)', LastExecution: 'Last execution', ConfigurationSupported: 'Configuration supported' })[k]).join(', ')}). The portal reads it from a source Ex360 cannot reach with read-only PowerShell.`));
  } else if (raw) head.append(callout(raw));
  else {
    const rules = Array.isArray(state.org?.transportRules) ? state.org.transportRules : null;
    const block = denied(state.org?.transportRules);
    if (block) head.append(callout(block));
    else if (rules) head.append(table(RULE_COLUMNS, rules.map(r => [r.state || DASH, xc('transportRule', r.name), r.priority ?? DASH, DASH, DASH, DASH, DASH, '']), { search: true, searchLabel: 'Search rules', firstIsHeader: false }));
    else head.append(note('No mail flow rules.'));
  }
  root.append(portals('transport-rules'));
  pageEl.replaceChildren(root);
}

// Organization > Threat policies: the parent page says which policy wins; every policy and rule has its own page under
// Policies and Rules, the same groups as Microsoft Defender portal > Threat policies (public/threat-pages.js).
const THREAT_GROUPS = [
  { title: 'Policies', ids: ['sec-antiphish', 'sec-antispam', 'sec-antimalware', 'sec-safeattach', 'sec-safelinks'] },
  { title: 'Rules', ids: ['sec-tabl', 'sec-emailauth', 'sec-advdelivery', 'sec-enhanced', 'sec-quarantine'] },
];
const noSettings = () => note('Exchange Online security settings were not read. Connect Exchange with Sign in at the top, then choose Read again.');
function renderSecurity() {
  const root = el('div', { class: 'stack' });
  const s = settingsOf();
  if (!state.org?.settings) root.append(panel(h2('Which policy wins'), noSettings()));
  else {
    const presets = [...(s.presetEop || []), ...(s.presetAtp || [])];
    root.append(panel(h2('Which policy wins'), p('For one person, Exchange uses the first match in this order: Strict preset, Standard preset, custom policies by priority, then Built-in protection (Defender) or the Default policy. Single recipient > Policies that apply works this out for a named person.'),
      presets.length ? table(['Preset', 'Part', 'State', 'Applies to'], presets.map(r => [xc('presetPolicy', r.Name), r.SafeLinksPolicy ? 'Defender (Safe Links, Safe Attachments, impersonation)' : 'Exchange Online Protection (spam, malware, phish)', r.State, [joined(r.SentTo), joined(r.SentToMemberOf), joined(r.RecipientDomainIs)].filter(Boolean).join('; ') || 'Nobody named'])) : note('No preset policies are turned on.')));
  }
  root.append(panel(h2('Threat policy pages'), p('The same groups as Microsoft Defender portal > Email & collaboration > Policies & rules > Threat policies. Each page has its own entry under Threat policies in the left pane.', 'muted'),
    ...THREAT_GROUPS.map(g => el('div', { class: 'stack' }, el('h3', { text: g.title }), el('div', { class: 'row' }, ...g.ids.map(id => el('a', { class: 'btn', href: `#${id}`, text: PAGES.find(pg => pg.id === id)?.title || id })))))));
  pageEl.replaceChildren(root);
}

// Org Config (#config) is a page and a group: the page lists the four pages under it, each one pane that used to be
// on this page (owner's ask, 2026-11-30). They share the org read that was already loaded for #config; no new reads.
const CONFIG_PARTS = [
  { id: 'config-org', part: 'org', title: 'Organization and authentication', what: 'Modern authentication, SMTP AUTH, the default authentication policy, auditing, the External tag, message size limits and reply-all storm protection.' },
  { id: 'config-auth', part: 'auth', title: 'Authentication policies (basic auth per protocol)', what: 'Each authentication policy and whether it allows basic authentication for SMTP, POP, IMAP, ActiveSync, EWS and Autodiscover.' },
  { id: 'config-mrm', part: 'mrm', title: 'Exchange retention (MRM) policies', what: 'MRM retention policies and the tags in them: what moves to the archive or is deleted, and when.' },
  { id: 'config-mailbox', part: 'mailbox', title: 'Mailbox policies', what: 'Outlook on the web, mobile device and sharing policies.' },
];
function renderConfig() {
  const root = el('div', { class: 'stack' });
  root.append(panel(h2('Org Config pages'), p('Organization-wide Exchange Online settings, split into the pages below (also under Org Config in the menu).'),
    table(['Page', 'What it shows'], CONFIG_PARTS.map(c => [{ show: el('a', { class: 'obj-link', href: `#${c.id}`, text: c.title }), text: c.title, sort: c.title }, c.what]), { countLabel: ['page', 'pages'] })));
  pageEl.replaceChildren(root);
}
function renderConfigPart(part) {
  const config = state.org?.config;
  const root = el('div', { class: 'stack' });
  const s = settingsOf();
  if (!state.org?.settings) {
    if (denied(config)) root.append(callout(config));
    else if (config) {
      // Only this page's rows from the short summary; Mailbox policies has none in it.
      const rows = {
        org: [['Modern authentication (OAuth2 client profile)', config.modernAuth ? 'On' : 'Off'], ['SMTP AUTH disabled for the organization', config.smtpAuthDisabled ? 'Yes' : 'No']],
        auth: [['Authentication policies', (config.authPolicies || []).join(', ') || 'See Exchange']],
        mrm: [['Retention policies', (config.retention || []).join(', ')]],
        mailbox: [],
      }[part];
      root.append(panel(h2(CONFIG_PARTS.find(c => c.part === part).title), rows.length ? table(['Setting', 'Value'], rows) : note('Not read: the detailed settings did not load. Select Read again.')));
    }
    root.append(portals({ org: 'auth-policies', auth: 'auth-policies', mrm: 'retention', mailbox: 'owa-mobile' }[part]));
    pageEl.replaceChildren(root);
    return;
  }
  const org = (s.org || [])[0] || {};
  const t = (s.transport || [])[0] || {};
  const tag = (s.externalTag || [])[0] || {};
  const audit = (s.auditConfig || [])[0] || {};
  const orgErr = settingsError('org');
  if (part === 'org') root.append(panel(h2('Organization and authentication'), orgErr ? callout(orgErr) : table(['Setting', 'Value', 'What it means'], [
    ['Modern authentication for Outlook', yn(org.OAuth2ClientProfileEnabled), 'Off means Outlook cannot use MFA or Conditional Access.'],
    ['SMTP AUTH turned off for everyone', yn(t.SmtpClientAuthenticationDisabled), 'No means any mailbox can send with a password over SMTP AUTH.'],
    ['Default authentication policy', org.DefaultAuthenticationPolicy || 'None', 'Blocks basic authentication per protocol for everyone not assigned another policy.'],
    ['Mailbox auditing turned off', yn(org.AuditDisabled), 'Should be No. Yes stops mailbox audit records.'],
    ['Unified audit log', yn(audit.UnifiedAuditLogIngestionEnabled), 'Should be Yes, or audit search finds nothing.'],
    ['External tag in Outlook', yn(tag.Enabled), 'Marks mail from outside the organization.'],
    ['Max send and receive size', `${t.MaxSendSize || '—'} / ${t.MaxReceiveSize || '—'}`, 'Organization limits. Mailboxes can be lower.'],
    ['Reply-all storm protection', yn(t.ReplyAllStormProtectionEnabled), 'Stops runaway reply-all threads.'],
  ])));
  if (part === 'auth') root.append(panel(h2('Authentication policies (basic auth per protocol)'), showInto(rowsOrDenied('auth'), ['Policy', 'SMTP', 'POP', 'IMAP', 'ActiveSync', 'EWS', 'Autodiscover'], a => [xc('authPolicy', a.Name), yn(a.AllowBasicAuthSmtp), yn(a.AllowBasicAuthPop), yn(a.AllowBasicAuthImap), yn(a.AllowBasicAuthActiveSync), yn(a.AllowBasicAuthWebServices), yn(a.AllowBasicAuthAutodiscover)], 'No authentication policies.'), portalDetails(['auth-policies', 'conditional-access'])));
  const tags = s.retentionTags || [];
  if (part === 'mrm') root.append(panel(h2('Exchange retention (MRM) policies'), p('MRM moves mail to the archive or deletes it on a schedule. It does not preserve mail; Purview retention does that (see Retention under Compliance).'), showInto(rowsOrDenied('retention'), ['Policy', 'Default', 'Tags'], r => [xc('mrmPolicy', r.Name), yn(r.IsDefault), joined(r.RetentionPolicyTagLinks)]), showInto(rowsOrDenied('retentionTags'), ['Tag', 'Type', 'After', 'Action', 'On'], r => [xc('mrmPolicy', r.Name), r.Type, String(r.AgeLimitForRetention || '').replace(/\.00:00:00$/, ' days'), r.RetentionAction, yn(r.RetentionEnabled)], tags.length ? '' : 'No retention tags.'), portalDetails(['retention'])));
  if (part === 'mailbox') root.append(panel(h2('Mailbox policies'), showInto(rowsOrDenied('owa'), ['Outlook on the web policy', 'Default', 'Other storage providers', 'Direct file access on public computers'], r => [xc('owaPolicy', r.Name), yn(r.IsDefault), yn(r.AdditionalStorageProvidersAvailable), yn(r.DirectFileAccessOnPublicComputersEnabled)]), showInto(rowsOrDenied('mobile'), ['Mobile device policy', 'Default', 'Password required', 'Non-provisionable devices allowed'], r => [r.Name, yn(r.IsDefault), yn(r.PasswordEnabled), yn(r.AllowNonProvisionableDevices)]), showInto(rowsOrDenied('sharing'), ['Sharing policy', 'Default', 'Enabled', 'Domains'], r => [r.Name, yn(r.Default), yn(r.Enabled), joined(r.Domains)]), portalDetails(['owa-mobile'])));
  pageEl.replaceChildren(root);
}

const HEALTH_WORDS = { serviceOperational: 'Healthy', serviceDegradation: 'Service degradation', serviceInterruption: 'Service interruption', restoringService: 'Restoring service', investigating: 'Investigating', extendedRecovery: 'Extended recovery', falsePositive: 'False positive', serviceRestored: 'Service restored', investigationSuspended: 'Investigation suspended', postIncidentReviewPublished: 'Post-incident report published' };
function healthTable(services) {
  const block = denied(state.org?.health);
  if (block) return callout(block);
  const rows = Array.isArray(services) ? services : [];
  if (!rows.length) return note('No service health rows.');
  // Microsoft 365 admin center > Health > Service health, Overview tab: Service and Health.
  return table(['Service', 'Health'], rows.map(s => [objCell(s.service || s.name, 'healthService', { name: s.id || s.service || s.name }), HEALTH_WORDS[s.status] || s.status]));
}
function renderHealth() {
  const root = el('div', { class: 'stack' });
  const open = (href, text, primary) => el('a', { class: `btn${primary ? ' primary' : ''}`, href, target: '_blank', rel: 'noopener noreferrer', text });
  root.append(panel(h2('Microsoft 365 service health'), p('Your tenant\'s own view: Exchange Online, Exchange Online Protection, Microsoft Defender for Office 365, Microsoft Entra ID and Microsoft Purview, with incidents and advisories that affect your organization. Check this first.', 'muted'),
    el('div', { class: 'row' }, open(HEALTH_LINKS.m365, 'Open Service health', true), open(HEALTH_LINKS.messageCenter, 'Open Message center'))));
  root.append(panel(h2('Current status'), healthTable(state.org?.health?.services || state.org?.health)));
  const issues = state.org?.health?.issues;
  if (Array.isArray(issues) && issues.length) root.append(panel(h2('Active issues'), table(['Title', 'Affected services', 'Issue type', 'Status', 'Last updated'], issues.map(i => [objCell(i.title, 'healthIssue', { id: i.id }), i.service || DASH, i.classification ? (i.classification === 'incident' ? 'Incident' : 'Advisory') : DASH, HEALTH_WORDS[i.status] || i.status || DASH, i.lastModifiedDateTime ? { show: formatUtc(i.lastModifiedDateTime), text: formatUtc(i.lastModifiedDateTime), sort: toTime(i.lastModifiedDateTime) } : DASH]))));
  root.append(panel(h2('Other status pages that affect mail flow'), table(['Page', 'When to use it', 'Sign-in'], HEALTH_SITES.map(site => [{ show: el('a', { class: 'obj-link', href: site.url, target: '_blank', rel: 'noopener noreferrer', text: site.name }), text: site.name, sort: site.name }, site.when, site.signIn])),
    el('div', { class: 'row' }, ...HEALTH_SITES.map(site => open(site.url, `Open ${site.name}`)))));
  root.append(portals('service-health'));
  pageEl.replaceChildren(root);
}
function asRows(value) {
  if (denied(value)) return value;
  if (Array.isArray(value)) return value;
  if (value && Array.isArray(value.value)) return value.value;
  return [];
}
async function complianceData() {
  if (!state.compliance) state.compliance = await shared(`/api/compliance${demoQuery()}`);
  return state.compliance;
}
function grantLinks() {
  if (state.demo) return note('Demo mode shows Contoso. Live reads use a second sign-in after the new permissions are on the app.');
  const view = currentView();
  return el('div', { class: 'row' },
    el('a', { class: 'btn', href: loginPath({ resource: 'purview', returnTo: view, consent: true }), text: 'Sign in for Purview reads' }),
    el('a', { class: 'btn', href: loginPath({ resource: 'compliance', returnTo: view, consent: true }), text: 'Sign in for compliance PowerShell' }),
  );
}
function licenseLine(feature) {
  const gap = (state.compliance?.licenses || []).find(item => item.id === feature && !item.unlocked);
  if (!gap) return null;
  return callout({ label: 'License required', licensed: false, message: `${gap.name} needs ${gap.needs}.` });
}
function mailboxWho() {
  const box = mb() || {};
  return { address: box.primary || '', primary: box.primary || '', id: box.id || '', upn: box.upn || '', aliases: box.aliases || [], memberOf: box.memberOf || [] };
}
async function ensureBox() {
  if (state.box && state.box.mailbox?.id === state.mailboxId) return;
  const id = state.mailboxId || (state.demo ? 'megan.bowen@contoso.com' : '');
  if (!id) { state.box = null; return; }
  const source = state.demo ? '&demo=1' : `&source=${encodeURIComponent(state.mailboxSource || 'user')}`;
  const data = await shared(`/api/mailbox?id=${encodeURIComponent(id)}${source}`);
  state.box = data.view || null;
  state.boxError = data.view ? null : data;
  if (state.box && !state.mailboxId) state.mailboxId = state.box.mailbox.id;
  markApplicable();
}
// Single recipient works for every recipient that can receive email. Pages that do not apply to the open
// recipient stay in the rail, dimmed and marked N/A, and say why when opened.
function recipientKind() { return mb()?.kind || (mb() ? recipientType(mb().type).kind : null); }
function markApplicable() {
  const kind = recipientKind();
  for (const link of document.querySelectorAll('#navigation a[data-view]')) {
    const verdict = pageApplies(link.dataset.view, kind);
    link.classList.toggle('not-applicable', !verdict.applies);
    link.querySelector('.na-tag')?.remove();
    if (!verdict.applies) {
      link.append(el('span', { class: 'na-tag', text: 'N/A', title: verdict.reason }));
      link.setAttribute('title', `Not applicable to ${mb().displayName}: ${verdict.reason}`);
    } else link.removeAttribute('title');
  }
}
function notApplicable(id) {
  const verdict = pageApplies(id, recipientKind());
  if (verdict.applies) return null;
  return el('div', { class: 'callout', role: 'status' },
    el('strong', { text: `Not applicable to ${mb().displayName} (${mb().typeLabel || mb().type})` }),
    p(verdict.reason),
    el('div', { class: 'row' }, el('a', { class: 'btn primary', href: '#mb-recipient', text: 'Open Recipient' }), el('a', { class: 'btn', href: '#mb-policies', text: 'Policies that apply' })));
}
function openRecipient(row) {
  state.mailboxId = row.id;
  state.mailboxSource = ['group', 'contact', 'exo'].includes(row.source) ? row.source : 'user';
  state.box = null; state.report = null; state.signins = null;
  // Kept for this browser tab, so a reload still has the same recipient open on every Single recipient page.
  try { sessionStorage.setItem('ex360-recipient', JSON.stringify({ id: state.mailboxId, source: state.mailboxSource })); } catch { /* storage unavailable */ }
  render();
}
// A search result: the name selects the recipient for every Single recipient page. The portal chips under it
// still open the admin portals in a new tab.
function pickCell(r) {
  const cell = objCell(r.displayName, linkKindFor(r), { id: r.guid || r.id, upn: r.primary, type: r.type });
  const name = cell.show.querySelector('.obj-link, .obj-name');
  const select = el('a', { class: 'obj-link pick-link', href: '#mb-recipient', title: `Open ${cell.text} in Ex360`, text: cell.text, onclick: event => { event.preventDefault(); event.stopPropagation(); openRecipient(r); } });
  if (name) name.replaceWith(select); else cell.show.prepend(select);
  return cell;
}
function picker() {
  const loaded = mb()?.primary || '';
  const input = el('input', { type: 'search', value: loaded || (state.demo ? 'Megan Bowen' : ''), placeholder: 'Name or email address', 'aria-label': 'Recipient name or email address' });
  const button = el('button', { class: 'btn primary', type: 'submit', text: 'Search recipients' });
  const form = el('form', { class: 'row' }, input, button);
  const list = el('div', { class: 'stack' });
  form.addEventListener('submit', event => {
    event.preventDefault();
    busy(button, 'Searching…', () => searchRecipients(input.value.trim()));
  });
  const searchRecipients = async q => {
    list.replaceChildren(note(state.demo ? 'Searching the Contoso demo recipients…' : 'Searching Microsoft Entra ID and Exchange Online…'));
    const found = await get(`/api/mailboxes?q=${encodeURIComponent(q)}${demoAnd()}`);
    list.replaceChildren();
    if (denied(found) || found.ok === false) { list.append(callout(denied(found) || { ...found, authorized: true })); return; }
    const rows = found.value || [];
    if (!rows.length) { list.append(note('No recipient matched. Search by the start of the display name or email address.')); return; }
    // Same columns as Exchange admin center > Recipients: Display name, Email address, Recipient type.
    list.append(table(['Display name', 'Email address', 'Recipient type'], rows.map(r => [pickCell(r), objLink(r.primary, linkKindFor(r), { id: r.guid || r.id, upn: r.primary, type: r.type }), r.typeLabel || recipientType(r.type).label]), { onRowClick: i => openRecipient(rows[i]), rowLabel: i => `Open ${rows[i].displayName}` }));
    if (found.skipped?.length) list.append(note(`Your sign-in could not search ${found.skipped.join(' and ')}, so those are not listed.`));
  };
  const current = mb() ? p(`Open now: ${mb().displayName} (${mb().primary}), ${mb().typeLabel || mb().type}.`, 'muted') : null;
  return panel(h2('Pick a recipient'), p('Anything that receives inbound mail for this organization: user, shared, room and equipment mailboxes, Microsoft 365 groups, distribution lists, mail-enabled security groups, dynamic distribution lists, room lists, mail contacts, mail users and mail-enabled public folders. Select a name to open it on every Single recipient page. Ex360 reads it as you, with your own permissions.', 'muted'), form, current, list);
}
function mb() { return state.box?.mailbox; }
const SIGNINS_SHOWN = 10;

// The full mailbox read, shown in parts across the Single recipient pages. The pages and the PDF come from the same report model.
function reportFacts(rows) {
  const wrap = el('div', { class: 'table-wrap' });
  const t = el('table', { class: 'report-facts' });
  const body = el('tbody');
  for (const [label, value, hint] of rows) body.append(el('tr', {}, el('th', { scope: 'row', text: label }), el('td', {}, el('strong', { text: value }), hint ? el('small', { text: hint }) : null)));
  t.append(body);
  wrap.append(t);
  return wrap;
}
const TONE = { high: 'HIGH', medium: 'CHECK', low: 'LOW', info: 'INFO', ok: 'OK' };
function reportBlock(b) {
  if (b.type === 'facts') return reportFacts(b.rows);
  if (b.type === 'table') return table(b.columns, b.links ? b.rows.map((r, i) => (b.links[i] ? [objCell(r[0], b.links[i].kind, b.links[i].obj), ...r.slice(1)] : r)) : b.rows);
  if (b.type === 'text') return b.tone === 'warn' ? el('div', { class: 'callout warn', role: 'status' }, p(b.text)) : p(b.text);
  if (b.type === 'denied') return callout({ authorized: b.label === 'Not authorized' ? false : true, licensed: b.label === 'License required' ? false : undefined, label: b.label, message: b.message, permission: b.permission, role: b.role });
  if (b.type === 'list') {
    const list = el('ul', { class: 'report-list' });
    for (const item of b.items) {
      const tag = TONE[item.tone];
      list.append(el('li', { class: tag ? '' : `plain${item.tone === 'muted' ? ' muted' : ''}` }, tag ? el('span', { class: `report-tag ${item.tone}`, text: tag }) : null, el('span', { text: item.text })));
    }
    return el('div', { class: 'stack' }, b.title ? el('h3', { text: b.title }) : null, list);
  }
  return null;
}
function reportPortals(list) {
  if (!list?.length) return null;
  const details = el('details');
  details.append(el('summary', { text: 'Where to change this' }));
  for (const item of list) {
    const links = el('ul', { class: 'portal-list' });
    item.links.forEach((link, i) => links.append(el('li', {}, el('a', { href: link.url, target: '_blank', rel: 'noopener noreferrer', text: `${i === 0 ? 'Open' : 'Also'}: ${link.name}` }))));
    details.append(el('h3', { text: item.title }), links, el('pre', { class: 'report-pre', text: item.powershell }));
  }
  return details;
}
// The full mailbox read (the same model as the PDF report). Read once per recipient and shared by
// Recipient, Inbox rules and Policies that apply, so moving between them never reads twice.
function reportTimeZone() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; }
}
function reportQuery(id, fresh) {
  return `id=${encodeURIComponent(id)}&tz=${encodeURIComponent(reportTimeZone())}${state.demo ? '&demo=1' : ''}${fresh ? '&fresh=1' : ''}`;
}
// The full read is cached for the visit, so it must not be tied to the page that started it: caching a
// get() kept a STALE rejection once the person moved to another page mid-read, and every later page then
// showed "Reading the mailbox settings" forever. Cache the raw read; each caller checks it is still current.
// A read that fails is forgotten, so the next page asks again.
function loadReport(id, fresh = false) {
  if (fresh || state.report?.id !== id) {
    const entry = { id };
    entry.promise = rawGet(`/api/report?${reportQuery(id, fresh)}`).catch(error => {
      if (state.report === entry) state.report = null;
      throw error;
    });
    state.report = entry;
  }
  return stillCurrent(state.report.promise);
}
const REPORT_WAIT_MS = 5 * 60 * 1000; // the server gives Exchange Online up to four minutes
function reportSection(s) {
  const main = (s.portals?.[0] || portalsFor(panePortal(currentView(), s.title, recipientKind())))?.links?.[0];
  return foldPane(el('section', { class: 'panel stack report-section', id: `report-${s.id}` },
    el('h2', { text: s.title }),
    s.intro ? el('p', { class: 'report-intro', text: s.intro }) : null,
    ...s.blocks.map(reportBlock),
    reportPortals(s.portals),
    main ? portalLinksBlock([main]) : null));
}
// A holder that fills in when the full mailbox read finishes. ids picks the report sections to show, in that
// order; trim(section) may drop blocks or rows another page already shows.
function reportSlot(ids, { trim, waiting } = {}) {
  const holder = el('div', { class: 'stack' });
  const box = mb();
  if (!box || !reportApplies(recipientKind())) return holder;
  const id = box.primary || box.id;
  holder.append(panel(h2('Reading the mailbox settings'), p(waiting || (state.demo ? 'Reading the Contoso demo data.' : 'Reading Microsoft Graph, Exchange Online and Purview as you. This usually takes about a minute. Nothing is changed.'))));
  // Never leave "Reading" on screen with no end: after five minutes say so and offer a fresh read.
  const watchdog = setTimeout(() => {
    if (!holder.isConnected) return;
    if (state.report?.id === id) state.report = null;
    const again = el('button', { class: 'btn', type: 'button', text: 'Try again' });
    again.addEventListener('click', () => busy(again, 'Reading again…', () => render()));
    holder.replaceChildren(callout({ label: 'Still no answer', message: 'The full mailbox read has not answered after five minutes. Exchange Online PowerShell is usually the slow part. Try again; if it stays like this, Setup steps shows whether Exchange Online PowerShell is connected.' }), el('div', { class: 'row' }, again));
  }, REPORT_WAIT_MS);
  loadReport(id).finally(() => clearTimeout(watchdog)).then(data => {
    if (!data?.report) { holder.replaceChildren(callout(denied(data) || { label: data?.label || 'Could not read the mailbox settings', message: data?.message || 'The full mailbox read did not finish.' })); return; }
    const sections = ids.map(sid => data.report.sections.find(s => s.id === sid)).filter(Boolean).map(s => (trim ? trim(s) : s)).filter(Boolean);
    holder.replaceChildren(...sections.map(reportSection));
  }).catch(error => { if (error !== STALE) holder.replaceChildren(callout({ label: 'Could not read the mailbox settings', message: String(error?.message || error) })); });
  return holder;
}
// Recipient: the one page about a single recipient. Everything another Single recipient page already shows
// (forwarding, inbox rules, delegation, groups, policies, protocols, sign-ins, findings, compliance,
// Conditional Access, Defender XDR, message trace; the report's At a glance list is on Findings) lives only on that page, so this one holds what is left:
// who it is, its addresses, its delivery settings, and for a group its owners, members and who may send to it.
const RECIPIENT_REPORT_SECTIONS = ['account', 'mailbox', 'delivery', 'limits'];
function trimRecipientSection(s) {
  // Display name and primary address are already in General.
  if (s.id === 'account') return { ...s, blocks: s.blocks.map(b => (b.type === 'facts' ? { ...b, rows: b.rows.filter(r => r[0] !== 'Display name' && r[0] !== 'Primary email address') } : b)) };
  if (s.id === 'mailbox') return { ...s, blocks: s.blocks.map(b => (b.type === 'facts' ? { ...b, rows: b.rows.map(r => (r[0] === 'Last sign-in to the mailbox' ? [r[0], r[1], 'Exchange no longer updates this reliably. Use the Sign-ins page.'] : r)) } : b)) };
  if (s.id === 'limits') return { ...s, title: 'What Ex360 does not read for this mailbox' };
  if (s.id !== 'delivery') return s;
  // Forwarding is on Forwarding. Keep who may send, automatic replies and the remote domain line.
  const blocks = s.blocks.map(b => (b.type === 'facts' ? { ...b, rows: b.rows.filter(r => r[0] !== 'Forwarding') } : b)).filter(b => b.type !== 'facts' || b.rows.length);
  return { ...s, title: 'Delivery and automatic replies', intro: 'Who may send to this mailbox and what is sent back automatically. Forwarding is on the Forwarding page.', blocks };
}
function recipientPortal(kind) {
  return portals(kind === 'mailbox' ? 'mailboxes' : kind === 'm365group' ? 'groups-m365' : kind === 'group' ? 'groups' : 'contacts');
}
// A report download that says what it is doing: building (it can take a minute on live data), saved with
// the file name, or the exact error. A plain download link showed nothing until the file arrived.
function downloadButton(label, url, status) {
  const button = el('button', { class: 'btn', type: 'button', text: label });
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    button.disabled = true;
    button.textContent = 'Building…';
    const started = Date.now();
    status.textContent = state.demo ? 'Building the report from the Contoso demo data…' : 'Building the report. Ex360 is reading Microsoft Graph, Exchange Online and Purview as you; this can take about a minute the first time.';
    const tick = setInterval(() => { status.textContent = `Building the report… ${Math.round((Date.now() - started) / 1000)} s`; }, 1000);
    try {
      const res = await fetch(url, { credentials: 'same-origin' });
      if (!res.ok) throw new Error((await res.text()).slice(0, 300) || `The server answered ${res.status}.`);
      const blob = await res.blob();
      const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1] || 'Ex360-report';
      const href = URL.createObjectURL(blob);
      const a = el('a', { href, download: name });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 60000);
      status.textContent = `Saved ${name} (${Math.max(1, Math.round(blob.size / 1024))} KB) to your Downloads folder.`;
    } catch (error) {
      status.textContent = `The report was not downloaded: ${error.message || error}`;
    } finally {
      clearInterval(tick);
      button.disabled = false;
      button.textContent = label;
    }
  });
  return button;
}
async function renderRecipient() {
  const root = el('div', { class: 'stack' });
  root.append(picker());
  if (state.boxError) root.append(callout(state.boxError));
  const mailbox = mb();
  if (!mailbox) {
    pageEl.replaceChildren(root);
    return;
  }
  const kind = recipientKind();
  const g = mailbox.group;
  const isMailbox = kind === 'mailbox';
  // General, in the order the admin center shows it. For a mailbox, licenses, size and limits come from the
  // full read below, so they are not repeated here.
  const selfKind = linkKindFor({ source: state.mailboxSource, type: mailbox.type });
  const rows = [['Display name', objCell(mailbox.displayName, selfKind, { id: mailbox.id, upn: mailbox.primary, type: mailbox.type })], ['Primary email address', objLink(mailbox.primary, selfKind, { id: mailbox.id, upn: mailbox.primary, type: mailbox.type })], ['Recipient type', mailbox.typeLabel || mailbox.type]];
  if (mailbox.externalAddress) rows.push(['External email address', objLink(mailbox.externalAddress, 'address')]);
  if (mailbox.hidden != null && !isMailbox) rows.push(['Hidden from address lists', mailbox.hidden ? 'Yes' : 'No']);
  if (kind === 'mailuser') rows.push(['Licenses', (mailbox.licenses || []).join(', ') || 'None']);
  if (kind === 'm365group') rows.push(['Size', mailbox.size || DASH]);
  if (kind === 'publicfolder') rows.push(['Forwards to', mailbox.forwarding?.smtp ? objLink(mailbox.forwarding.smtp, 'address') : 'Not set'], ['Also keeps a copy in the folder', mailbox.forwarding?.deliverAndForward ? 'Yes' : 'No']);
  const traceLink = (field, text) => el('a', { class: 'btn primary', href: `#mb-messages?${field}=${encodeURIComponent(mailbox.primary)}&days=10&run=1`, text });
  const status = el('p', { class: 'muted', role: 'status', 'aria-live': 'polite' });
  const reportId = mailbox.primary || mailbox.id;
  root.append(panel(h2('General'), table(['Field', 'Value'], rows),
    el('div', { class: 'row' }, traceLink('recipient', 'Trace mail received'), kind === 'contact' || kind === 'publicfolder' ? null : traceLink('sender', 'Trace mail sent'),
      isMailbox ? downloadButton('Download PDF report', `/api/report.pdf?${reportQuery(reportId, false)}`, status) : null,
      isMailbox ? downloadButton('Download MHTML report', `/api/report.mhtml?${reportQuery(reportId, false)}`, status) : null),
    isMailbox ? status : null,
    isMailbox ? note('Both reports hold the full mailbox read, including the parts shown on the other Single recipient pages. The MHTML file is one web page that opens in Edge, Chrome or Word. Both are built in memory and never saved by Ex360; store them like any confidential file.') : null));
  const aliases = (mailbox.aliases || []).map(a => {
    const text = String(a);
    const [prefix, ...rest] = text.split(':');
    const kindOf = prefix === 'SMTP' ? 'Primary (replies come from this one)' : /^smtp$/i.test(prefix) ? 'Alias (also receives mail)' : /^x500$/i.test(prefix) ? 'X500 (keeps old replies working after a move)' : /^sip$/i.test(prefix) ? 'SIP (Teams)' : rest.length ? prefix : 'Address';
    const address = rest.join(':') || text;
    return [/^smtp$/i.test(prefix) ? objLink(address, selfKind, { id: mailbox.id, upn: mailbox.primary, type: mailbox.type }) : address, kindOf];
  });
  root.append(panel(h2('Email addresses'), p('Every address that delivers to this recipient.', 'muted'), aliases.length ? table(['Address', 'Kind'], aliases) : note('No addresses returned.')));
  if (kind === 'm365group' || kind === 'group' || kind === 'publicfolder') {
    // The admin center's group details: Owners, Members, then Settings (delivery management and membership approval).
    if (mailbox.groupError) root.append(callout(mailbox.groupError));
    const memberRows = (value, error, empty) => rowsInto(error || value, ['Display name', 'Email address', 'Recipient type'], m => [objCell(m.name, m.id ? linkKindFor({ type: m.type }) : 'address', { id: m.id, upn: m.address, type: m.type }), objLink(m.address, m.id ? linkKindFor({ type: m.type }) : 'address', { id: m.id, upn: m.address, type: m.type }), recipientType(m.type).label], empty);
    if (Array.isArray(mailbox.owners) || mailbox.ownersError) root.append(panel(h2('Owners'), memberRows(mailbox.owners, mailbox.ownersError, 'This group has no owner.')));
    if (kind !== 'publicfolder') root.append(panel(h2('Members'), mailbox.type === 'DynamicDistributionGroup' && g?.recipientFilter ? p(`Membership is calculated from this filter: ${g.recipientFilter}`, 'muted') : null, memberRows(mailbox.members, mailbox.membersError, 'This group has no members.')));
    if (g) {
      const settings = [
        ['Who can send to this ' + (kind === 'publicfolder' ? 'folder' : 'group'), g.requireSenderAuth ? 'Only people inside the organization' : 'People inside and outside the organization'],
        ['Only these senders', g.acceptOnlyFrom?.length ? objLinks(g.acceptOnlyFrom, 'address') : 'Anyone allowed above'],
      ];
      if (kind === 'm365group') settings.push(['Privacy', g.privacy || DASH], ['Send copies of group conversations to members\' inboxes', g.subscribeNewMembers == null ? DASH : g.subscribeNewMembers ? 'Yes' : 'No']);
      if (g.memberJoin) settings.push(['Joining the group', g.memberJoin], ['Leaving the group', g.memberDepart || DASH]);
      if (g.managedBy?.length) settings.push(['Managed by', objLinks(g.managedBy, 'address')]);
      root.append(panel(h2(kind === 'publicfolder' ? 'Delivery management' : 'Settings: delivery management and membership'), table(['Setting', 'Value'], settings)));
    }
  }
  if (isMailbox) root.append(reportSlot(RECIPIENT_REPORT_SECTIONS, { trim: trimRecipientSection }));
  root.append(recipientPortal(kind));
  pageEl.replaceChildren(root);
}
// Like showInto, with the sentence to show when the read worked and returned nothing.
function lastPane(root) {
  const last = root.lastElementChild;
  return last?.matches('section.panel') ? last : root;
}
function rowsInto(value, headers, mapRow, empty) {
  const holder = el('div');
  showRows(holder, value, headers, mapRow, empty);
  return holder;
}
function guard(render) {
  const root = el('div', { class: 'stack' });
  root.append(picker());
  if (!mb()) { pageEl.replaceChildren(root, note('Open a recipient to see this page.')); return; }
  const na = notApplicable(currentView());
  if (na) { pageEl.replaceChildren(root, na); return; }
  render(root, mb(), state.box);
  pageEl.replaceChildren(root);
}
// ---- Config review, Recipients, Trace a message, Quarantine, and the full org settings views.
const TAG_CLASS = { high: 'high', medium: 'medium', low: 'low', info: 'info', ok: 'ok' };
function sevTag(severity) { return el('span', { class: `report-tag ${TAG_CLASS[severity] || 'info'}`, text: SEVERITY_LABEL[severity] || severity }); }
function settingsOf() { return state.org?.settings || {}; }
function settingsError(name) { return state.org?.settingsErrors?.[name] || null; }
function rowsOrDenied(name) { return settingsError(name) || settingsOf()[name] || null; }
// A rule named somewhere else (a message trace event, a mailbox page): its Exchange Guid from the rules Ex360 already read.
function ruleGuid(name) {
  const rules = settingsOf().rules;
  const want = String(name || '').trim().toLowerCase();
  return want && Array.isArray(rules) ? rules.find(r => String(r.Name || '').trim().toLowerCase() === want)?.Guid || '' : '';
}
// Who a management role assignment goes to: a role group, a person or group, an app, or a role assignment policy.
function assigneeKind(type) {
  const t = String(type || '');
  if (/RoleGroup/i.test(t)) return 'roleGroup';
  if (/ServicePrincipal/i.test(t)) return 'servicePrincipal';
  if (/RoleAssignmentPolicy/i.test(t)) return 'userRolePolicy';
  return 'address';
}
const DASH = '—';
const yn = v => (v === true || v === 'True' ? 'Yes' : v === false || v === 'False' ? 'No' : '—');
const joined = v => (Array.isArray(v) ? v.filter(Boolean).join(', ') : v == null ? '' : String(v));
function portalDetails(ids) {
  const box = el('details');
  box.append(el('summary', { text: 'Where to change this' }));
  for (const id of ids) {
    const item = portalsFor(id);
    if (!item) continue;
    const links = el('ul', { class: 'portal-list' });
    item.links.forEach((link, i) => links.append(el('li', {}, el('a', { href: link.url, target: '_blank', rel: 'noopener noreferrer', text: `${i === 0 ? 'Open' : 'Also'}: ${link.name}` }))));
    box.append(el('h3', { text: item.title }), links, el('pre', { class: 'report-pre', text: item.powershell }));
  }
  return box;
}
async function recipientsData() {
  if (!state.recipients) state.recipients = await shared(`/api/recipients${demoQuery()}`);
  return state.recipients;
}
function reviewMarkdown(review) {
  const lines = [`# Exchange 360 config review`, '', `Tenant: ${state.org?.tenant || ''}. Source: ${state.demo ? 'Contoso demo data' : 'live, read-only'}. Generated ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC.`, ''];
  for (const a of review.areas) {
    lines.push(`## ${a.title}`, '');
    for (const f of a.findings) lines.push(`- **${SEVERITY_LABEL[f.severity]}**: ${f.title}.${f.why ? ` ${f.why}` : ''}${f.next ? ` Next: ${f.next}` : ''}`);
    lines.push('');
  }
  return lines.join('\n');
}
async function renderReview() {
  const root = el('div', { class: 'stack' });
  pageEl.replaceChildren(root, panel(h2('Reading the tenant'), p(state.demo ? 'Reading the Contoso demo data.' : 'Reading Exchange Online, Purview and Microsoft Graph as you. This takes about a minute. Nothing is changed.')));
  const [compliance, recipients] = await Promise.all([complianceData(), recipientsData()]);
  if (currentView() !== 'review') return;
  pageEl.replaceChildren(root);
  const org = state.org || {};
  if (org.exchangeError) root.append(callout(org.exchangeError.authorized === false ? org.exchangeError : { label: 'Exchange Online', message: org.exchangeError.message || 'Exchange Online did not return data.', authorized: true }));
  const review = reviewTenant({
    settings: org.settings || {}, errors: org.settingsErrors || {}, domains: Array.isArray(org.domains) ? org.domains : [],
    compliance: compliance && !denied(compliance) ? compliance : null,
    recipients: recipients && !recipients.denied ? recipients : null,
    health: org.health, defender: org.defender,
  });
  const c = review.counts;
  const download = el('button', { class: 'btn', type: 'button', text: 'Download as Markdown', onclick: () => {
    const blob = new Blob([reviewMarkdown(review)], { type: 'text/markdown' });
    const a = el('a', { href: URL.createObjectURL(blob), download: `ex360-config-review-${new Date().toISOString().slice(0, 10)}.md`, text: 'review' });
    a.click();
    flash(download, 'Downloaded');
  } });
  root.append(el('div', { class: 'grid grid-3' },
    panel(note('Fix first'), el('div', { class: 'metric', text: String(c.high) })),
    panel(note('Check'), el('div', { class: 'metric', text: String(c.medium) })),
    panel(note('Tidy up, notes and passes'), el('div', { class: 'metric', text: `${c.low} · ${c.info} · ${c.ok}` })),
  ));
  root.append(panel(h2('How to read this'), p(`Each line says what is configured, why it matters, and what to check next. ${state.demo ? 'This is fictional Contoso data.' : 'This was read live with your own permissions. Anything your role cannot read says Not authorized.'} Ex360 changes nothing; every fix is made in the portal under "Where to change this", after your change process.`), el('div', { class: 'row' }, download, el('a', { class: 'btn', href: '#mb-messages', text: 'Message trace' }), el('a', { class: 'btn', href: '#mb-recipient', text: 'Single recipient' }))));
  const top = review.areas.flatMap(a => a.findings.filter(f => f.severity === 'high').map(f => ({ ...f, area: a.title })));
  if (top.length) root.append(panel(h2('Fix first'), el('ul', { class: 'report-list' }, ...top.map(f => el('li', {}, sevTag('high'), el('span', { text: ` ${f.title}. ${f.next || ''} (${f.area})` }))))));
  for (const a of review.areas) {
    const list = el('ul', { class: 'report-list' });
    for (const f of a.findings) {
      if (f.label) { list.append(el('li', { class: 'plain' }, callout({ label: f.label, message: `${f.title}. ${f.why}${f.next ? ` ${f.next}` : ''}`, authorized: f.label === 'Not authorized' ? false : true }))); continue; }
      list.append(el('li', {}, sevTag(f.severity), el('span', {}, el('strong', { text: ` ${f.title}. ` }), f.why ? `${f.why} ` : '', f.next ? el('em', { text: `Next: ${f.next}` }) : '')));
    }
    root.append(paneWithPortal(el('section', { class: 'panel stack', id: `review-${a.id}` }, h2(a.title), list, portalDetails(a.portals)), a.portals?.[0]));
  }
}

// Organization > Mailboxes and Mail-enabled groups: one page per kind, each a single searchable table
// (search box plus a sort and search menu on every column), laid out like the Exchange admin center list.
// Columns are the Exchange admin center's defaults for the matching list (Recipients > Mailboxes, Resources,
// Groups tabs). Ex360's extra facts (Full Access, booking, members, owners...) open in the row's flyout.
const CA_WORDS = { success: 'Success', failure: 'Failure', notApplied: 'Not Applied' };
function signInStatus(r) {
  if (typeof r.status === 'string') return r.status;
  const code = r.status?.errorCode;
  return code === 0 ? 'Success' : code == null ? DASH : 'Failure';
}
function auditData(r) {
  if (r.AuditData && typeof r.AuditData === 'object') return r.AuditData;
  try { return JSON.parse(r.AuditData || '{}'); } catch { return {}; }
}
const SYNC = g => g.IsDirSynced === true || g.IsDirSynced === 'True' ? 'Synced from on-premises' : 'Not synced';
const RECIPIENT_LISTS = {
  'rcp-shared': { name: 'shared', kind: 'mailbox', search: 'Search shared mailboxes', headers: ['Display name', 'Email address', 'Recipient type', 'Archive status', 'Last modified time'], map: m => [m.DisplayName || m.PrimarySmtpAddress, m.PrimarySmtpAddress, recipientTypeWords(m.RecipientTypeDetails || 'SharedMailbox'), m.ArchiveStatus || 'None', whenCell(m.WhenChanged)], details: m => [['People with Full Access', m.FullAccessCount ?? 'not counted'], ['Direct sign-in', m.AccountEnabled === true ? 'Allowed' : m.AccountEnabled === false ? 'Blocked' : 'Not read'], ['Forwarding address', String(m.ForwardingSmtpAddress || m.ForwardingAddress || '').replace(/^smtp:/i, '') || DASH], ['Copy items sent as this mailbox', yn(m.MessageCopyForSentAsEnabled)]], empty: 'No shared mailboxes.', portal: 'mailboxes', note: 'Full Access is counted for the first 50 shared mailboxes.' },
  'rcp-resources': { name: 'resources', kind: 'resource', search: 'Search rooms and equipment', headers: ['Display name', 'Email address', 'Type'], map: r => [r.DisplayName, r.PrimarySmtpAddress, /Equipment/.test(r.RecipientTypeDetails || '') ? 'Equipment' : 'Room'], details: r => [['Capacity', r.ResourceCapacity ?? DASH], ['Location', r.Office || DASH], ['How booking works', bookingWords(r.Calendar)]], empty: 'No room or equipment mailboxes.', portal: 'resources', note: 'Booking settings are read for the first 100 resources.' },
  'rcp-forwarding': { name: 'forwarding', kind: 'mailbox', search: 'Search mailboxes that forward', headers: ['Display name', 'Email address', 'Recipient type', 'Forwarding address', 'Keep a copy of forwarded email'], map: m => [m.DisplayName || m.PrimarySmtpAddress, m.PrimarySmtpAddress, recipientTypeWords(m.RecipientTypeDetails), String(m.ForwardingSmtpAddress || m.ForwardingAddress || '').replace(/^smtp:/i, ''), yn(m.DeliverToMailboxAndForward)], empty: 'No mailbox forwards. Inbox rules that forward are per mailbox, on Single recipient > Forwarding.', portal: 'forwarding' },
  'rcp-groups': { name: 'groups', kind: 'group', search: 'Search distribution and security groups', // every column the EAC Groups tabs show, with blank cells where a column does not apply
    // to distribution lists or mail-enabled security groups. Group type tells the two tabs apart on one page.
    headers: ['Group name', 'Group email', 'Group type', 'Sync status', 'Teams status', 'Membership type', 'Group privacy', 'Created on'], map: g => [g.DisplayName, g.PrimarySmtpAddress, /security/i.test(g.RecipientTypeDetails || '') ? 'Mail-enabled security' : 'Distribution list', SYNC(g), '', '', '', whenCell(g.WhenCreated)], details: g => [['Members', g.MemberCount ?? 'not counted'], ['Owners', joined(g.ManagedBy) || 'Nobody'], ['Mail from outside the organization', g.RequireSenderAuthenticationEnabled === false ? 'Accepted' : 'Blocked'], ['Message approval', g.ModerationEnabled ? `Yes, by ${joined(g.ModeratedBy) || 'owners'}` : 'No'], ['Joining the group', g.MemberJoinRestriction || DASH]], empty: 'No distribution or mail-enabled security groups.', portal: 'groups', note: 'Members are counted for the first 100 groups.' },
  'rcp-dynamic': { name: 'dynamic', kind: 'dynamicGroup', search: 'Search dynamic distribution groups', headers: ['Group name', 'Group email', 'Sync status', 'Teams status', 'Membership type', 'Group privacy', 'Created on', 'Last refreshed', 'Next scheduled refresh'], map: g => [g.DisplayName, g.PrimarySmtpAddress, SYNC(g), '', '', '', whenCell(g.WhenCreated), '', ''], details: g => [['Who is in it (filter)', g.RecipientFilter || DASH], ['Owners', joined(g.ManagedBy) || 'Nobody'], ['Mail from outside the organization', g.RequireSenderAuthenticationEnabled === false ? 'Accepted' : 'Blocked']], empty: 'No dynamic distribution groups.', portal: 'groups' },
  'rcp-m365': { name: 'm365', kind: 'm365group', search: 'Search Microsoft 365 groups', headers: ['Group name', 'Group email', 'Sync status', 'Teams status', 'Membership type', 'Group privacy', 'Created on'], map: g => [g.DisplayName, g.PrimarySmtpAddress, SYNC(g), /Team/.test(joined(g.ResourceProvisioningOptions) || '') ? 'Team' : 'No team', g.IsMembershipDynamic === true || g.IsMembershipDynamic === 'True' ? 'Dynamic' : 'Assigned', g.AccessType || DASH, whenCell(g.WhenCreated)], details: g => [['Members', g.GroupMemberCount ?? DASH], ['Guests', g.GroupExternalMemberCount ?? DASH], ['Owners', joined(g.ManagedBy) || 'Nobody'], ['Mail from outside the organization', g.RequireSenderAuthenticationEnabled === false ? 'Accepted' : 'Blocked']], empty: 'No Microsoft 365 groups.', portal: 'groups-m365' },
};
// Exchange returns dates as ISO text (PowerShell 7) or /Date(ms)/ (Windows PowerShell). Shown in UTC, sorted by time.
function whenCell(value) {
  if (value == null || value === '') return DASH;
  const ms = /\/Date\((-?\d+)/.exec(String(value))?.[1];
  const iso = ms ? new Date(Number(ms)).toISOString() : value;
  const text = formatUtc(iso);
  return { show: text, text, sort: toTime(iso) };
}
function recipientTypeWords(type) {
  return { UserMailbox: 'User mailbox', SharedMailbox: 'Shared mailbox', RoomMailbox: 'Room mailbox', EquipmentMailbox: 'Equipment mailbox' }[type] || type || DASH;
}
// An empty search result says what this page lists, whether the text is on another list page, and where a user
// mailbox is looked up, so "Nothing matches" never reads like a broken search.
const LIST_WORDS = {
  'rcp-shared': ['shared mailboxes', "A person's own mailbox is a user mailbox, so it is not listed here. Look it up on Single recipient > Recipient."],
  'rcp-resources': ['room and equipment mailboxes', "A person's own mailbox is a user mailbox, so it is not listed here. Look it up on Single recipient > Recipient."],
  'rcp-forwarding': ['mailboxes with a forwarding address', 'A mailbox that does not forward is not listed here. Inbox rules that forward are on Single recipient > Forwarding.'],
  'rcp-groups': ['distribution and mail-enabled security groups', 'A mailbox or a person is not a group. Look it up on Single recipient > Recipient.'],
  'rcp-dynamic': ['dynamic distribution groups', 'A mailbox or a person is not a group. Look it up on Single recipient > Recipient.'],
  'rcp-m365': ['Microsoft 365 groups', 'A mailbox or a person is not a group. Look it up on Single recipient > Recipient.'],
};
function noMatch(id, q, total, data) {
  const [words, hint] = LIST_WORDS[id] || ['recipients of this kind', ''];
  const elsewhere = Object.entries(RECIPIENT_LISTS)
    .filter(([other]) => other !== id).filter(([, other]) => Array.isArray(data[other.name]) && data[other.name].some(r => matchesRecipient(r, q)))
    .map(([other]) => PAGES.find(pg => pg.id === other)).filter(Boolean);
  const box = el('div', { class: 'callout', role: 'status' },
    el('strong', { text: `No ${words} match "${q}".` }),
    p(`This page lists only ${words} (${total} in this tenant), searched by display name and email address.`));
  if (elsewhere.length) box.append(p(`"${q}" is on ${elsewhere.length === 1 ? 'another page' : 'other pages'}:`), el('div', { class: 'row' }, ...elsewhere.map(pg => el('a', { class: 'btn', href: `#${pg.id}`, text: `Open ${pg.title}` }))));
  if (hint) box.append(p(hint), el('div', { class: 'row' }, el('a', { class: 'btn primary', href: id === 'rcp-forwarding' ? '#mb-forward' : '#mb-recipient', text: id === 'rcp-forwarding' ? 'Open Single recipient > Forwarding' : 'Open Single recipient' })));
  return box;
}
// Design rule: recipient and group lists stay empty until a search runs. Search with an empty box
// lists everything; otherwise rows whose name or address contains the text are shown.
function renderRecipientList(id) {
  const spec = RECIPIENT_LISTS[id];
  const input = el('input', { type: 'search', placeholder: 'Name or email address (leave empty to list all)', 'aria-label': spec.search });
  const button = el('button', { class: 'btn primary', type: 'submit', text: 'Search' });
  const form = el('form', { class: 'row' }, el('div', { class: 'grow' }, input), button);
  const out = el('div', { class: 'stack' }, note('Nothing is listed until you search. Type part of a name or address, or leave the box empty, then select Search.'));
  form.addEventListener('submit', event => {
    event.preventDefault();
    busy(button, 'Searching…', async () => {
      out.replaceChildren(el('p', { class: 'loading', text: 'Reading recipients…' }));
      const data = await recipientsData();
      if (data.denied) { out.replaceChildren(callout(data.denied)); return; }
      const err = (data.errors || {})[spec.name];
      if (err) { out.replaceChildren(callout(err)); return; }
      const all = Array.isArray(data[spec.name]) ? data[spec.name] : [];
      const rows = all.filter(r => matchesRecipient(r, input.value));
      if (!all.length) { out.replaceChildren(note(spec.empty)); return; }
      if (!rows.length) { out.replaceChildren(noMatch(id, input.value.trim(), all.length, data)); return; }
      out.replaceChildren(table(spec.headers, rows.map(r => {
        const cells = spec.map(r);
        const obj = { id: spec.kind === 'dynamicGroup' ? r.Guid : r.ExternalDirectoryObjectId, upn: r.PrimarySmtpAddress, type: r.RecipientTypeDetails };
        cells[0] = objCell(cells[0], spec.kind, obj);
        cells[1] = objLink(cells[1], spec.kind, obj);
        if (spec.name === 'forwarding') cells[3] = objLink(cells[3], 'address');
        return cells;
      }), {
        search: true, searchLabel: spec.search, countLabel: ['recipient', 'recipients'],
        onRowClick: spec.details ? i => openDetails(rows[i].DisplayName || rows[i].PrimarySmtpAddress, table(['Setting', 'Value'], [['Email address', rows[i].PrimarySmtpAddress || DASH], ...spec.details(rows[i])])) : undefined,
      }));
      if (spec.note) out.append(note(spec.note));
    });
  });
  const box = panel(h2(PAGES.find(pg => pg.id === id)?.title || 'Search'), form, out, portalDetails([spec.portal]));
  pageEl.replaceChildren(el('div', { class: 'stack' }, box));
  input.focus();
}

function statusCell(status) {
  const s = explainStatus(status);
  return el('span', {}, el('span', { class: `report-tag ${s.tone}`, text: status || '—' }), ` ${s.words}`);
}
// Trace a message: the Exchange admin center's Message trace. Search, then select a row to open the
// details flyout (Message events and More information, as in the portal) with everything an
// engineer needs about that one message on one screen.
async function safeGet(path) {
  try { return await get(path); } catch (error) { if (error === STALE) throw error; return { ok: false, message: `Ex360 could not reach its own server: ${error.message}` }; }
}
// One line per step: number, time (UTC), time since the previous step, the component that touched the
// item, and what it did. Shared shape from lib/walkthrough.js so other tools can reuse it.
function walkthroughBlock(steps, title) {
  if (!steps.length) return null;
  const copy = el('button', { class: 'btn sm', type: 'button', text: 'Copy as text' });
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(walkText(steps)); copy.textContent = 'Copied'; } catch { copy.textContent = 'Copy failed'; }
    setTimeout(() => { copy.textContent = 'Copy as text'; }, 1500);
  });
  return el('section', { class: 'walk-box stack' },
    el('div', { class: 'spread' }, el('h3', { text: title }), copy),
    el('ol', { class: 'walk' }, ...steps.map(st => el('li', { class: `walk-step ${st.tone || 'info'}` },
      el('span', { class: 'walk-n', text: String(st.n) }),
      el('span', { class: 'walk-time', text: st.clock || '—' }),
      el('span', { class: 'walk-gap', text: st.gap || '' }),
      el('span', { class: 'walk-comp', text: st.component }),
      el('span', { class: 'walk-text', text: st.text })))),
    p('Times are UTC. Each line is one event from Get-MessageTraceDetailV2. The tables below have the full detail.', 'muted'));
}
function traceDetails(row, query) {
  const body = el('div', { class: 'stack' }, note('Reading the message events…'));
  // The portal offers a wider flyout for message trace detail; the events table needs the room.
  openDetails(row.Subject || '(no subject)', body).classList.add('flyout-wide');
  const qs = new URLSearchParams({ recipient: row.RecipientAddress || '', messageTraceId: row.MessageTraceId || '', messageId: row.MessageId || '', related: row.MessageId ? '1' : '', days: query?.days || '10' });
  if (state.demo) qs.set('demo', '1');
  safeGet(`/api/trace?${qs}`).then(data => {
    if (denied(data) || (data.ok === false && !data.commands)) { body.replaceChildren(callout(denied(data) || { label: data.label || 'Message trace detail', message: data.detail || data.message || 'No detail returned.', authorized: true })); return; }
    if (detailMismatch(row.source, data)) { body.replaceChildren(callout({ label: 'Signed out', message: signedOutTrace().message, authorized: true })); return; }
    const detail = (data.commands || []).find(c => c.name === 'detail');
    if (!detail || detail.ok === false) { body.replaceChildren(callout({ label: 'Message trace detail', message: detail?.error || 'Get-MessageTraceDetailV2 did not run. Ex360 needs the recipient and message trace ID from the row.', authorized: !/not authorized|denied/i.test(detail?.error || '') })); return; }
    const events = detail.value || [];
    const verdict = traceVerdict(events);
    const tl = eventTimeline(events);
    const s = explainStatus(row.Status);
    const hits = rulesHit(events);
    const spam = events.map(e => parseSpam(`${e.Detail || ''} ${e.Data || ''}`)).find(Boolean);
    const related = traceOutcome({ commands: (data.commands || []).filter(c => c.name === 'trace') });
    const relatedRows = related.kind === 'rows' ? related.rows.map(r => ({ ...r, source: data.source })) : [];
    const nexts = [s.next, ...verdict.events.map(e => e.next)].filter(Boolean).filter((v, i, a) => a.indexOf(v) === i);
    const links = el('div', { class: 'row' });
    if (/quarantin/i.test(row.Status) || verdict.events.some(e => /quarantin/i.test(e.detail))) links.append(el('a', { class: 'btn primary', href: '#quarantine', text: 'Open Quarantine', onclick: () => { state.quarantineQuery = { recipient: row.RecipientAddress }; } }));
    if (verdict.events.some(e => e.code)) links.append(el('a', { class: 'btn', href: '#playbooks', text: 'Look up the NDR code' }));
    links.append(el('a', { class: 'btn', href: '#hops', text: 'Analyze the headers' }));
    // NextHop predicts this message from today's configuration and sets the prediction beside these events.
    links.append(el('a', { class: 'btn primary', href: '#nexthop', text: 'Compare with NextHop', onclick: () => queueTraceCompare(row, events) }));
    const eac = portalsFor('message-trace')?.links?.[0];
    if (eac) links.append(el('a', { class: 'btn', href: eac.url, target: '_blank', rel: 'noopener noreferrer', text: 'Open Message trace in the Exchange admin center' }));
    const timeline = tl.steps.map(e => [
      { show: formatUtc(e.date), text: formatUtc(e.date), sort: toTime(e.date) },
      { show: el('span', { class: `report-tag ${e.tone}`, text: e.name || '—' }), text: e.name },
      e.action || DASH,
      e.detail || DASH,
      e.gap ? { show: e.gap, text: e.gap, sort: e.gapMs } : DASH,
      `${e.words}${e.rule ? ` (${e.rule})` : ''}`,
    ]);
    body.replaceChildren(...[
      el('div', { class: 'row' }, el('span', { class: `report-tag ${s.tone}`, text: row.Status || 'No status' }), el('span', { text: s.words })),
      p(`${row.SenderAddress || '(no sender)'} to ${row.RecipientAddress || '(no recipient)'}, received ${formatUtc(row.Received)} UTC.`),
      walkthroughBlock(traceWalkthroughSteps(row, events), 'What happened, step by step'),
      el('div', { class: 'callout' }, el('strong', { text: 'In plain words' }), p(`${verdict.text}${tl.total ? ` It spent ${tl.total} inside Exchange Online.` : ''}${tl.slowest ? ` The longest wait was ${tl.slowest.gap} before the ${tl.slowest.name} event.` : ''}`)),
      el('h3', { text: 'Message events' }),
      events.length ? table(['Date', 'Event', 'Action', 'Detail', 'Time from previous event', 'What it means'], timeline, { countLabel: ['event', 'events'] }) : note('No events yet. Message trace can lag 5 to 10 minutes.'),
      hits.length ? el('h3', { text: 'Mail flow rules and DLP policies that acted on it' }) : null,
      hits.length ? table(['Type', 'Name', 'Action taken', 'ID', ''], hits.map(h => [h.kind, h.name ? objLink(h.rule ? `${h.name} (rule: ${h.rule})` : h.name, h.kind === 'DLP policy' ? 'dlp' : 'transportRule', { id: ruleGuid(h.name) }) : DASH, h.action || DASH, h.id || DASH, h.kind === 'Mail flow rule' && h.name ? { show: el('a', { class: 'btn sm', href: `#rules?rule=${encodeURIComponent(h.name)}`, text: 'Open this rule' }), text: '' } : h.kind === 'DLP policy' ? { show: el('a', { class: 'btn sm', href: '#dlp', text: 'Open DLP' }), text: '' } : ''])) : null,
      spam ? el('h3', { text: 'Spam filter verdict' }) : null,
      spam ? table(['Field', 'Value'], [['Spam confidence level (SCL)', spam.scl || DASH], ['Spam filter verdict (SFV)', spam.sfv || DASH], ['Category (CAT)', spam.cat || DASH], ['Sending country', spam.country || DASH]]) : null,
      el('h3', { text: 'More information' }),
      table(['Field', 'Value'], messageFacts(row, events)),
      el('h3', { text: `Related records (same Message ID): ${relatedRows.length}` }),
      relatedRows.length ? table(['Date (UTC)', 'Recipient', 'Status', ''], relatedRows.map(r => [formatUtc(r.Received), objLink(r.RecipientAddress, 'address'), { show: statusCell(r.Status), text: r.Status }, r.MessageTraceId === row.MessageTraceId && r.RecipientAddress === row.RecipientAddress ? 'This record' : { show: el('button', { class: 'btn sm', type: 'button', text: 'Open', onclick: () => traceDetails(r, query) }), text: '' }]), { countLabel: ['record', 'records'] }) : note(related.kind === 'error' ? `Related records were not read: ${related.message}` : 'Only this record.'),
      nexts.length ? el('h3', { text: 'What to check next' }) : null,
      nexts.length ? steps(nexts) : null,
      links,
      el('h3', { text: 'The same in PowerShell' }),
      el('pre', { class: 'report-pre', text: [detailCommand(row), row.MessageId ? relatedCommand(row, query?.days || 10) : ''].filter(Boolean).join('\n\n') }),
    ].filter(Boolean));
  });
}
// Owner ask, 2026-11-30: Trace a message (#trace) is merged into Single recipient > Message trace (#mb-messages).
// This is the full search that page had: any sender, recipient, message ID or subject, up to 90 days, delivery status,
// the empty-result retries, historical searches and the details flyout (with Compare with NextHop). Old #trace links
// land on #mb-messages with their query (LEGACY_VIEWS). With a recipient open and no other search, it is filled in
// with that recipient.
function traceSearch(recipient) {
  const root = el('div', { class: 'stack' });
  const q = queryFromHash(location.hash);
  // A link that names an address or message ID (for example from Single recipient > Recipient) wins over the last search.
  const fromLink = Boolean(q.sender || q.recipient || q.messageId);
  const dayOk = d => TRACE_DAY_CHOICES.map(c => c[0]).includes(d);
  const last = fromLink ? { sender: q.sender || '', recipient: q.recipient || '', messageId: q.messageId || '', days: dayOk(q.days) ? q.days : '2' }
    : state.traceQuery || (recipient ? { recipient, days: dayOk('10') ? '10' : '2' } : {});
  const field = (name, label, value, placeholder) => el('label', { class: 'stack' }, el('span', { text: label }), el('input', { name, value: value || '', placeholder: placeholder || '', autocomplete: 'off', spellcheck: 'false' }));
  const days = el('select', { name: 'days' }, ...TRACE_DAY_CHOICES.map(([v, t]) => el('option', { value: v, text: t })));
  days.value = last.days || '2';
  const status = el('select', { name: 'status' }, ...[['', 'All'], ['Delivered', 'Delivered'], ['Expanded', 'Expanded'], ['Failed', 'Failed'], ['Pending', 'Pending'], ['Quarantined', 'Quarantined'], ['FilteredAsSpam', 'Filtered as spam'], ['GettingStatus', 'Getting status']].map(([v, t]) => el('option', { value: v, text: t })));
  status.value = last.status || '';
  const subjectFilter = el('select', { name: 'subjectFilter' }, ...[['StartsWith', 'starts with'], ['Contains', 'contains'], ['EndsWith', 'ends with']].map(([v, t]) => el('option', { value: v, text: t })));
  subjectFilter.value = last.subjectFilter || 'StartsWith';
  const form = el('form', { class: 'stack' },
    el('div', { class: 'grid grid-3' }, field('sender', 'Senders', last.sender ?? q.sender, 'someone@example.com'), field('recipient', 'Recipients', last.recipient ?? q.recipient, 'user@yourdomain.com'), field('messageId', 'Message ID (with angle brackets)', last.messageId ?? q.messageId, '<id@server>')),
    el('div', { class: 'row' }, el('label', { class: 'stack' }, el('span', { text: 'Subject' }), subjectFilter), el('label', { class: 'stack grow' }, el('span', { text: 'Subject text' }), el('input', { name: 'subject', value: last.subject || '', placeholder: 'Part of the subject line', autocomplete: 'off' }))),
    el('div', { class: 'row' }, el('label', { class: 'stack' }, el('span', { text: 'Time range' }), days), el('label', { class: 'stack' }, el('span', { text: 'Delivery status' }), status), el('button', { class: 'btn primary', type: 'submit', text: 'Search message trace' })),
    note('Fill in at least one of senders, recipients, message ID or subject. Senders and recipients must be the full address (Get-MessageTraceV2 has no wildcards). The sender is the envelope sender (MAIL FROM), which can differ from the From line the user sees. Message trace keeps 90 days and one Get-MessageTraceV2 call covers up to 10 days, so 30, 60 and 90 days are read as 10-day windows, newest first, up to 1,000 messages (Microsoft allows 100 trace queries per 5 minutes per tenant). Results can lag 5 to 10 minutes. Select a message to see its events.'));
  const out = el('div', { class: 'stack' });
  const run = async data => {
    if (!data.sender && !data.recipient && !data.messageId && !data.subject) { out.replaceChildren(callout({ label: 'Search', message: 'Enter a sender, a recipient, a message ID or a subject.', authorized: true })); return; }
    state.traceQuery = data;
    await busy(form.querySelector('button[type="submit"]'), 'Searching…', async () => {
      out.replaceChildren(note(state.demo ? 'Searching the Contoso demo messages…' : 'Running Get-MessageTraceV2 in Exchange Online…'));
      const qs = new URLSearchParams(data);
      if (state.demo) qs.set('demo', '1');
      state.traceResult = await safeGet(`/api/trace?${qs}`);
    });
    showResults();
    refreshPortal();
  };
  form.addEventListener('submit', event => { event.preventDefault(); run(Object.fromEntries([...new FormData(form).entries()].map(([k, v]) => [k, String(v).trim()]))); });
  const ranBlock = (data, label) => {
    const query = data.query || {};
    const win = data.window ? ` Window: ${formatUtc(data.window.start)} to ${formatUtc(data.window.end)} UTC.` : '';
    const who = data.source === 'demo' ? ' Demo data (fictional Contoso), not your tenant.' : query.account ? ` Run as ${query.account}.` : '';
    return el('div', { class: 'stack' }, el('h3', { text: label }), p(`${who}${win}`.trim() || 'The command Ex360 ran:', 'muted'), el('pre', { class: 'report-pre', text: query.command || traceCommand(state.traceQuery || {}) }));
  };
  const showResults = () => {
    const data = state.traceResult;
    if (!data) { out.replaceChildren(); return; }
    const result = traceOutcome(data);
    if (result.kind === 'denied') { out.replaceChildren(callout(denied(result.value) || result.value)); return; }
    if (result.kind === 'error') { out.replaceChildren(panel(callout({ label: 'Message trace failed', message: result.message, authorized: true }), p('This is an error, not an empty result. Nothing below means "no messages".', 'muted'), ranBlock(data, 'The command that failed'))); return; }
    if (result.kind === 'empty') {
      const cur = state.traceQuery || {};
      const tries = el('div', { class: 'row' });
      if (cur.sender && !cur.recipient) tries.append(el('button', { class: 'btn', type: 'button', text: 'Search this address as the recipient', onclick: e => busy(e.currentTarget, 'Searching…', () => run({ ...cur, recipient: cur.sender, sender: '' })) }));
      if (cur.recipient && !cur.sender) tries.append(el('button', { class: 'btn', type: 'button', text: 'Search this address as the sender', onclick: e => busy(e.currentTarget, 'Searching…', () => run({ ...cur, sender: cur.recipient, recipient: '' })) }));
      if (String(cur.days) !== '10') tries.append(el('button', { class: 'btn', type: 'button', text: 'Search the last 10 days', onclick: e => busy(e.currentTarget, 'Searching…', () => run({ ...cur, days: '10' })) }));
      if (cur.status) tries.append(el('button', { class: 'btn', type: 'button', text: 'Search all delivery statuses', onclick: e => busy(e.currentTarget, 'Searching…', () => run({ ...cur, status: '' })) }));
      const demo = data.source === 'demo' || state.demo;
      out.replaceChildren(panel(h2('No messages matched'),
        demo ? el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: 'Demo mode: your tenant was not searched' }), p('This searched the fictional Contoso sample, which has none of your mail. Select Sign in in the left pane, wait for LIVE at the top, then search again.')) : null,
        demo ? null : p('Get-MessageTraceV2 ran and answered with zero records. Common reasons: the envelope sender (MAIL FROM) is not the From address you see, for example mail sent through a hosting provider or a mailing service uses its own bounce address; the address has a typo; or the message is older than the time range. If you know part of the subject, search by subject instead.'),
        !demo && tries.childNodes.length ? tries : null,
        ranBlock(data, 'Paste this into Exchange Online PowerShell to compare')));
      return;
    }
    const rows = result.rows.map(r => ({ ...r, source: data.source || (state.demo ? 'demo' : 'live') }));
    const wrap = table(['Date', 'Sender', 'Recipient', 'Subject', 'Status'], rows.map(r => [{ show: formatUtc(r.Received), text: formatUtc(r.Received), sort: toTime(r.Received) }, objLink(r.SenderAddress, 'address'), objLink(r.RecipientAddress, 'address'), xc('message', r.Subject || '(no subject)'), { show: statusCell(r.Status), text: r.Status || '' }]), { onRowClick: i => traceDetails(rows[i], state.traceQuery), rowLabel: i => `Open details for ${rows[i].Subject || 'the message'} to ${rows[i].RecipientAddress}`, search: true, searchLabel: 'Search results', countLabel: ['message', 'messages'] });
    out.replaceChildren(panel(h2(`Message trace search results: ${rows.length}`), p('Newest first, like the portal. Dates are in UTC. Select a message to open its details.', 'muted'), wrap, rows.length >= 200 ? note(`Showing the first ${rows.length}. Ex360 stops at 200 rows for 10 days or less and 1,000 rows for longer searches. Narrow the search, or use a historical search below for a bigger set.`) : null, ranBlock(data, 'The command Ex360 ran')));
  };
  let portalBox = portals('message-trace', state.traceQuery ? traceCommand(state.traceQuery) : '');
  const refreshPortal = () => { const next = portals('message-trace', state.traceQuery ? traceCommand(state.traceQuery) : ''); portalBox.replaceWith(next); portalBox = next; };
  root.append(panel(h2('Search message trace'), p('Any sender, recipient, message ID or subject, up to 90 days. Not tied to the recipient open above.', 'muted'), form), out, ...historyPanes(opsCtx()), portalBox);
  const start = () => {
    if (fromLink && q.run === '1' && !(state.traceQuery && state.traceQuery.sender === last.sender && state.traceQuery.recipient === last.recipient && state.traceQuery.messageId === last.messageId && String(state.traceQuery.days) === last.days)) form.requestSubmit();
    else showResults();
  };
  return { root, start };
}

function quarantineNodes(data) {
  if (denied(data) || (data.ok === false && !data.commands)) { return [callout(denied(data) || { label: 'Quarantine', message: data.message || '', authorized: true })]; }
  const cmd = (data.commands || []).find(c => c.name === 'messages');
  if (cmd && cmd.ok === false) { return [callout({ label: /not authorized|denied/i.test(cmd.error || '') ? 'Not authorized' : 'Quarantine', message: `${cmd.error || ''} Reading quarantine needs Security Reader, Quarantine Administrator or Security Administrator.`, authorized: !/not authorized|denied/i.test(cmd.error || '') })]; }
  const rows = cmd?.value || [];
  const summary = quarantineSummary(rows);
  return [
    panel(h2(`${rows.length} quarantined message${rows.length === 1 ? '' : 's'}`), summary.length ? p(summary.map(([k, n]) => `${k}: ${n}`).join(' · ')) : note('Nothing in quarantine for this search.')),
    // Defender portal > Quarantine > Email: the default columns, in the portal's order. Ex360's plain-words
    // explanation (who can release it, which policy) opens in the flyout when a row is selected.
    rows.length ? panel(h2('Quarantined messages'), table(['Time received', 'Subject', 'Sender', 'Quarantine reason', 'Release status', 'Policy type', 'Expires', 'Recipient', 'Sender address override reason', 'Released by'], rows.map(r => [
      r.ReceivedTime ? { show: formatUtc(r.ReceivedTime), text: formatUtc(r.ReceivedTime), sort: toTime(r.ReceivedTime) } : DASH,
      xc('quarantineMessage', r.Subject || '(no subject)'), objLink(r.SenderAddress, 'address'), r.QuarantineTypes || r.Type || DASH, r.ReleaseStatus || DASH, r.PolicyType || DASH,
      r.Expires ? { show: formatUtc(r.Expires), text: formatUtc(r.Expires), sort: toTime(r.Expires) } : DASH,
      objLinks(r.RecipientAddress, 'address'), r.OverrideReason || 'None', objLinks(r.ReleasedUser, 'address')]), {
      onRowClick: i => { const r = rows[i]; const x = explainQuarantine(r); openDetails(r.Subject || '(no subject)', table(['Field', 'Value'], [['Why it was held', x.reason], ['Policy', x.policy || DASH], ['Who can release it', x.release], ['Policy name', r.PolicyName || DASH], ['Mail direction', r.Direction || DASH], ['Message ID', r.MessageId || DASH]])); },
      rowLabel: i => `Open details for ${rows[i].Subject || 'the message'}`, countLabel: ['message', 'messages'] })) : null,
    note('Ex360 only reads. Release, preview, delete and "report as not junk" are done in the Defender portal by someone with a quarantine role.'),
  ];
}
async function renderQuarantine() {
  const root = el('div', { class: 'stack' });
  const qq = state.quarantineQuery || {};
  const recipient = el('input', { name: 'recipient', value: qq.recipient || '', placeholder: 'Recipient (optional)' });
  const sender = el('input', { name: 'sender', value: qq.sender || '', placeholder: 'Sender (optional)' });
  const days = el('select', { name: 'days' }, ...[['3', 'Last 3 days'], ['14', 'Last 14 days'], ['30', 'Last 30 days']].map(([v, t]) => el('option', { value: v, text: t })));
  days.value = qq.days || '14';
  const form = el('form', { class: 'row' }, recipient, sender, days, el('button', { class: 'btn primary', type: 'submit', text: 'Read quarantine' }));
  const out = el('div', { class: 'stack' });
  const load = () => busy(form.querySelector('button[type="submit"]'), 'Reading quarantine…', async () => {
    out.replaceChildren(note('Reading quarantine…'));
    const qs = new URLSearchParams({ recipient: recipient.value, sender: sender.value, days: days.value });
    if (state.demo) qs.set('demo', '1');
    state.quarantineQuery = Object.fromEntries(qs.entries());
    const data = await get(`/api/quarantine?${qs}`);
    out.replaceChildren(...quarantineNodes(data).filter(Boolean));
  });
  form.addEventListener('submit', event => { event.preventDefault(); load(); });
  root.append(panel(h2('Search quarantine'), form), out, portals('quarantine-messages'), portals('quarantine'));
  pageEl.replaceChildren(root);
  load();
}

// ---- Single recipient pages added 2026-11-26: Licenses and service plans, Calendar and folder permissions,
// Mobile devices, Message trace, Quarantine and Admin changes. Each reads only the recipient open on Recipient.
// Logs (trace, quarantine, audit) and the slow folder read wait for a button; licenses and devices read on open.
const extraCache = {};
const extraKey = what => `${what}:${mb()?.primary || ''}`;
function readExtra(what) {
  return safeGet(`/api/recipient-extra?what=${what}&address=${encodeURIComponent(mb().primary || '')}&id=${encodeURIComponent(mb().id || '')}${demoAnd()}`);
}
function extraFailed(res) {
  if (!res) return null;
  const block = denied(res);
  if (block) return callout(block);
  if (res.ok === false) return callout({ ...res, label: res.label || 'Could not read', authorized: res.authorized !== false });
  return null;
}
// A pane with one Read button. Once read, the button reads again; the result stays while you move between pages.
function readPane(title, intro, what, label, busyLabel, load, extra = []) {
  const key = extraKey(what);
  const button = el('button', { class: 'btn primary', type: 'button', text: extraCache[key] ? 'Read again' : label });
  button.addEventListener('click', () => busy(button, busyLabel, async () => { extraCache[key] = await load(); }).then(() => render()));
  return { pane: panel(h2(title), p(intro, 'muted'), el('div', { class: 'row' }, button, ...extra)), result: extraCache[key] };
}
// Reads that start on their own when the page opens, with a loading line until they answer.
function autoRead(root, what, draw) {
  const key = extraKey(what);
  const holder = el('div', { class: 'stack' });
  root.append(holder);
  if (extraCache[key]) { draw(holder, extraCache[key]); return; }
  holder.append(panel(h2('Reading'), el('p', { class: 'loading', text: state.demo ? 'Reading the Contoso demo data…' : 'Reading as you. Nothing is changed.' })));
  readExtra(what).then(res => { extraCache[key] = res; if (holder.isConnected) { holder.replaceChildren(); draw(holder, res); } }).catch(() => {});
}
function tracePane(title, data, role, who) {
  const result = traceOutcome(data || {});
  if (result.kind === 'denied') return panel(h2(title), callout(denied(result.value) || result.value));
  if (result.kind === 'error') return panel(h2(title), callout({ label: 'Message trace failed', message: result.message, authorized: true }), note('This is an error, not an empty result.'));
  const rows = result.kind === 'empty' ? [] : result.rows.map(r => ({ ...r, source: data.source || (state.demo ? 'demo' : 'live') }));
  if (!rows.length) return panel(h2(`${title}: 0`), note(`No messages ${role === 'recipient' ? 'to' : 'from'} ${who} in the last 10 days.`));
  return panel(h2(`${title}: ${rows.length}`), table(['Date', 'Sender', 'Recipient', 'Subject', 'Status'], rows.map(r => [{ show: formatUtc(r.Received), text: formatUtc(r.Received), sort: toTime(r.Received) }, objLink(r.SenderAddress, 'address'), objLink(r.RecipientAddress, 'address'), xc('message', r.Subject || '(no subject)'), { show: statusCell(r.Status), text: r.Status || '' }]), { onRowClick: i => traceDetails(rows[i], data.query || {}), rowLabel: i => `Open details for ${rows[i].Subject || 'the message'}`, search: true, searchLabel: 'Search results', countLabel: ['message', 'messages'] }), rows.length >= 200 ? note('Showing the first 200. Trace a message narrows the search.') : null);
}
const extraViews = {
  'mb-licenses': () => guard(root => {
    autoRead(root, 'licenses', (holder, res) => {
      const failed = extraFailed(res);
      if (failed) { holder.append(panel(h2('Licenses'), failed)); return; }
      const lics = res.value || [];
      // Microsoft 365 admin center > Users > a user > Licenses and apps: the license, then every app (service plan) with its switch.
      holder.append(panel(h2(`Licenses: ${lics.length}`), lics.length ? table(['License', 'Assigned', 'Service plans on', 'Problem'], lics.map(l => [xc('sku', l.name, { skuId: l.skuId }), l.assigned, `${l.plans.filter(pl => pl.status === 'Success').length} of ${l.plans.length}`, l.error || 'None'])) : note('No licenses are assigned. A user mailbox needs an Exchange Online license within 30 days; shared, room and equipment mailboxes do not.')));
      for (const l of lics) {
        holder.append(panel(h2(`Service plans in ${l.name}`), table(['Service plan', 'Status', 'Applies to', 'Mail related'], l.plans.map(pl => [pl.name === pl.part ? pl.part : `${pl.name} (${pl.part})`, PLAN_STATUS_WORDS[pl.status] || pl.status || DASH, pl.appliesTo || DASH, pl.email ? 'Yes' : 'No']), { countLabel: ['plan', 'plans'] })));
      }
    });
    root.append(portals('user-account'), portals('licenses'));
  }),
  'mb-folders': () => guard((root, box) => {
    const { pane, result } = readPane('Calendar and folder permissions', `Who has rights on ${box.displayName}'s own folders (Get-MailboxFolderPermission on up to 60 folders, starting with the Calendar). "Default" is everyone in the organization; "Anonymous" is anyone outside it. This can take a minute or two.`, 'folders', 'Read folder permissions', 'Reading folders…', () => readExtra('folders'));
    root.append(pane);
    if (result) {
      const failed = extraFailed(result);
      if (failed) root.append(panel(h2('Folder permissions'), failed));
      else {
        const all = result.value || [];
        const shown = all.filter(r => r.folderType === 'Calendar' || !(/^(Default|Anonymous)$/i.test(r.user) && /^None$/i.test(r.rights)));
        const people = new Set(shown.filter(r => !/^(Default|Anonymous)$/i.test(r.user) && !/^None$/i.test(r.rights)).map(r => r.user));
        root.append(panel(h2(`Shared folders: ${new Set(shown.map(r => r.folder)).size}`),
          p(`${people.size} ${people.size === 1 ? 'person has' : 'people have'} rights on at least one folder. Folders where only Default and Anonymous have None are left out; the Calendar is always listed.`, 'muted'),
          shown.length ? table(['Folder', 'User', 'Permission', 'Sharing'], shown.map(r => [r.folder, r.user, r.rights, r.flags || DASH]), { countLabel: ['permission', 'permissions'] }) : note('No folder is shared with anyone.')));
      }
    }
    root.append(portals('folder-permissions'));
  }),
  'mb-devices': () => guard(root => {
    autoRead(root, 'devices', (holder, res) => {
      const failed = extraFailed(res);
      if (failed) { holder.append(panel(h2('Mobile devices'), failed)); return; }
      const rows = res.value || [];
      // Exchange admin center > Mailboxes > a mailbox > Mobile devices.
      holder.append(panel(h2(`Mobile devices: ${rows.length}`), rows.length ? table(['Device', 'Device model', 'Device OS', 'App', 'Access state', 'First sync'], rows.map(d => [d.name, d.model || DASH, d.os || DASH, d.app || DASH, d.access || DASH, d.firstSync ? { show: formatUtc(d.firstSync), text: formatUtc(d.firstSync), sort: toTime(d.firstSync) } : DASH]), { onRowClick: i => { const d = rows[i]; openDetails(d.name, table(['Setting', 'Value'], [['Device ID', d.deviceId || DASH], ['Device type', d.type || DASH], ['Why this access state', d.reason || DASH], ['Last changed', d.changed ? formatUtc(d.changed) : DASH]])); }, rowLabel: i => `Open ${rows[i].name}`, countLabel: ['device', 'devices'] }) : note('No phone or tablet has synced with this mailbox.')));
    });
    root.append(portals('mobile-devices'), portals('owa-mobile'));
  }),
  // Message trace: this recipient's last 10 days when a recipient is open, then the full search (was Trace a message).
  // The full search works with no recipient open, so an outside sender, a message ID or a subject can be searched too.
  'mb-messages': () => {
    const root = el('div', { class: 'stack' });
    root.append(picker());
    const box = mb();
    const na = box ? notApplicable(currentView()) : null;
    if (na) root.append(na);
    else if (box) {
      const who = box.primary;
      const q = role => new URLSearchParams({ [role]: who, days: '10', ...(state.demo ? { demo: '1' } : {}) });
      const { pane, result } = readPane('Message trace for this recipient', `Mail ${box.displayName} received and sent in the last 10 days, the most Get-MessageTraceV2 returns. Nothing is read until you ask. Select a message for every hop. For 30 to 90 days, a message ID or a subject, use Search message trace below.`, 'trace', 'Read message trace', 'Reading message trace…',
        async () => { const [inbound, outbound] = await Promise.all([safeGet(`/api/trace?${q('recipient')}`), safeGet(`/api/trace?${q('sender')}`)]); return { inbound, outbound }; });
      root.append(pane);
      if (result) root.append(tracePane('Received', result.inbound, 'recipient', who), tracePane('Sent', result.outbound, 'sender', who));
    }
    const search = traceSearch(box && !na ? box.primary : '');
    root.append(search.root);
    pageEl.replaceChildren(root);
    search.start();
  },
  // Owner ask, 2026-11-29: Single recipient > Quarantine shows every place something about this person can be
  // quarantined, blocked or locked out (account, email, Teams, files, phones, computers), not only held email.
  'mb-quarantine': () => (everyPlaceApplies(recipientKind()).applies ? renderMbLockouts() : renderMbQuarantineMail()),
  'mb-changes': () => guard((root, box) => {
    const { pane, result } = readPane('Admin changes made to this recipient', `Changes admins made to ${box.displayName}: Exchange settings from the admin audit log (last 90 days, Search-UnifiedAuditLog -RecordType ExchangeAdmin -ObjectIds) and directory changes from the Microsoft Entra audit log (licenses, groups, passwords, roles). Nothing is read until you ask.`, 'audit', 'Read admin changes', 'Searching changes…', () => readExtra('audit'));
    root.append(pane);
    if (result) {
      const failed = extraFailed(result);
      if (failed) root.append(panel(h2('Admin changes'), failed));
      else {
        const ex = result.exchange || {};
        const exFail = extraFailed(ex);
        const exRows = ex.value || [];
        root.append(panel(h2(`Exchange admin changes: ${exRows.length}`), exFail || (exRows.length ? table(['Date (UTC)', 'Who', 'Cmdlet', 'Succeeded'], exRows.map(r => [{ show: formatUtc(r.when), text: formatUtc(r.when), sort: toTime(r.when) }, objLink(r.who, 'address'), r.cmdlet, r.succeeded]), { onRowClick: i => openDetails(`${exRows[i].cmdlet} on ${exRows[i].object || box.displayName}`, table(['Setting', 'Value'], [['When', formatUtc(exRows[i].when)], ['Who', exRows[i].who || DASH], ['Object', exRows[i].object || DASH], ['Parameters', exRows[i].parameters || DASH]])), rowLabel: i => `Open ${exRows[i].cmdlet}`, countLabel: ['change', 'changes'] }) : note('No Exchange admin changed this recipient in the last 90 days.'))));
        const dir = result.directory || {};
        const dirFail = extraFailed(dir);
        const dirRows = dir.value || [];
        root.append(panel(h2(`Microsoft Entra changes: ${dirRows.length}`), dirFail || (dirRows.length ? table(['Date', 'Service', 'Category', 'Activity', 'Status', 'Initiated by (actor)'], dirRows.map(r => [{ show: formatUtc(r.when), text: formatUtc(r.when), sort: toTime(r.when) }, r.service || DASH, r.category || DASH, r.activity || DASH, r.result || DASH, r.who || DASH]), { countLabel: ['change', 'changes'] }) : note(recipientKind() === 'mailbox' || recipientKind() === 'mailuser' ? 'No directory changes to this user in the Entra audit log (it keeps 30 days with Entra ID P1, 7 days without).' : 'The Entra audit log is searched for user accounts only.'))));
      }
    }
    root.append(portals('changes'), portals('audit'));
  }),
};

// Context for the read-only operations pages in ops-pages.js.
// Single recipient > Group and DL Memberships (public/group-membership-page.js).
function gmCtx() {
  return { ...opsCtx(), portals: () => portals('groups'), openPane: title => { openPanes()[paneKey(title)] = true; }, recipient: mb()?.primary || '', me: state.session?.account?.username || '' };
}
function opsCtx() {
  return { el, panel, h2, p, note, table, busy, flash, callout, denied, portals, openDetails, pageEl, demo: state.demo, current: currentView, rerender: () => render() };
}
function threatCtx() {
  return { ...opsCtx(), xc, mxNotExo };
}
// ---- Lockouts and quarantine, Mail clients and devices (Single recipient) and Messaging apps (Organization).
// Owner ask, 2026-11-28: "ITS EXTREMELY VALUABLE to have a single spot that tracks all this down": every way this
// person can be locked out of their computer, account, email or phone, and who else is locked out that an admin may
// need to get back in. Read-only; each check names the portal page where it is fixed.
const LOCK_TONE = { blocked: 'high', warn: 'medium', ok: 'ok', unknown: 'info', none: 'info' };
const lockTag = status => ({ show: el('span', { class: `report-tag ${LOCK_TONE[status] || 'info'}`, text: STATUS_WORDS[status] || status }), text: STATUS_WORDS[status] || status, sort: ['blocked', 'warn', 'unknown', 'ok', 'none'].indexOf(status) });
const isoLike = v => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(v);
const lockCell = v => (isoLike(v) ? { show: formatUtc(v), text: formatUtc(v), sort: toTime(v) } : v === '' || v == null ? DASH : String(v));
const lockLink = (text, url) => (url ? { show: el('a', { class: 'obj-link', href: url, target: '_blank', rel: 'noopener noreferrer', text: text || 'Open' }), text: text || '', sort: text || '' } : text || DASH);
function lockTable(t) {
  if (t.failed) return callout({ ...t.failed, label: t.failed.label || 'Could not read', authorized: t.failed.authorized !== false });
  if (!t.rows.length) return note(t.empty || 'Nothing to show.');
  return table(t.headers, t.rows.map((r, i) => r.map((v, j) => (j === 0 && t.links?.[i] ? lockLink(String(v || 'Open'), t.links[i]) : lockCell(v)))), { countLabel: ['row', 'rows'] });
}
// One callout per permission a check was refused for, with the sign-in that grants it.
// Get-QuarantineMessage is missing from the session when the signed-in admin has none of the roles that include it.
const QUARANTINE_ROLES = 'Get-QuarantineMessage: Global Reader, Security Reader, Security Operator, Quarantine Administrator or Security Administrator';
function quarantineRefusal(error) {
  const msg = String(error || 'The quarantine read failed.');
  return /not recognized|not authori[sz]ed|access (is )?denied|insufficient/i.test(msg)
    ? { ok: false, authorized: false, label: 'Not authorized', permission: QUARANTINE_ROLES, message: `Your account cannot run Get-QuarantineMessage. It needs one of these roles: Global Reader, Security Reader, Security Operator, Quarantine Administrator or Security Administrator. (${msg})` }
    : { ok: false, authorized: true, label: 'Could not read', message: msg };
}
function refusalCallouts(refusals) {
  const seen = new Set();
  return refusals.filter(r => r && r.authorized === false && r.permission && !seen.has(r.permission) && seen.add(r.permission)).slice(0, 6).map(r => callout(r));
}
// Microsoft 365 admin center > Settings > Org settings > Services > Reports. Only a Global Administrator changes it.
const CONCEAL_STEPS = 'To show names: Microsoft 365 admin center > Settings > Org settings > Services > Reports, clear "Conceal user, group, and site names in all reports" (some tenants show "In all reports, display de-identified names"), then Save. Only a Global Administrator can change it, and Ex360 never does.';
function concealCallout(state, settingFailed, settingUrl) {
  if (state === true) return el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: 'User names are hidden in Microsoft 365 reports' }), el('p', { text: `The report lists a code instead of each user name, so Ex360 cannot match people to rows. ${CONCEAL_STEPS}` }), el('a', { class: 'btn', href: settingUrl, target: '_blank', rel: 'noopener noreferrer', text: 'Open the Reports setting' }));
  if (state === null) return el('div', { class: 'stack' }, el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: 'Ex360 could not tell whether user names are hidden' }), el('p', { text: `The name-hiding setting could not be read and the report did not show either way. ${CONCEAL_STEPS}` })), settingFailed ? callout({ ...settingFailed, authorized: settingFailed.authorized !== false }) : null);
  return null;
}
// A group, contact or public folder has no sign-in or devices, so only mail held for it applies.
function renderMbQuarantineMail() {
  return guard((root, box) => {
    const who = box.primary;
    root.append(el('div', { class: 'callout', role: 'status' }, el('strong', { text: `Only email quarantine applies to ${box.displayName}` }), p(everyPlaceApplies(recipientKind()).reason)));
    const { pane, result } = readPane('Quarantine for this recipient', `Messages held for ${box.displayName} in the last 30 days, why each was held and who can release it. Nothing is read until you ask. Ex360 only reads; release and delete are done in the Defender portal.`, 'quarantine', 'Read quarantine', 'Reading quarantine…',
      () => safeGet(`/api/quarantine?recipient=${encodeURIComponent(who)}&days=30${demoAnd()}`),
      [el('a', { class: 'btn', href: '#quarantine', text: 'Open quarantine for the whole organization' })]);
    root.append(pane);
    if (result) root.append(...quarantineNodes(result).filter(Boolean));
    root.append(portals('quarantine-messages', `Get-QuarantineMessage -RecipientAddress ${who} -StartReceivedDate (Get-Date).AddDays(-30) -EndReceivedDate (Get-Date)`));
  });
}
// Teams messages and files held in quarantine, in the Defender portal's Quarantine > Teams messages and Files
// tab columns (read live in the portal 2026-11-29). File fields Get-QuarantineMessage may not fill show a dash.
const utcCell = v => (v ? { show: formatUtc(v), text: formatUtc(v), sort: toTime(v) } : DASH);
function heldTable(rows, kind) {
  if (!rows.length) return note(kind === 'files' ? 'No file this person uploaded or received is held.' : 'No Teams message for this person is held.');
  if (kind === 'files') {
    return table(['User', 'Location', 'Attachment filename', 'File URL', 'Release status', 'Expires'], rows.map(r => [
      r.UserName || r.SenderAddress || [].concat(r.RecipientAddress || [])[0] || DASH, r.Location || r.EntityType || DASH, r.FileName || r.Subject || DASH,
      r.FileUrl ? lockLink(r.FileUrl, r.FileUrl) : DASH, r.ReleaseStatus || DASH, utcCell(r.Expires)]), { countLabel: ['file', 'files'] });
  }
  return table(['Teams message text', 'Time received', 'Release status', 'Sender', 'Quarantine reason', 'Policy type', 'Policy name', 'Expires', 'Recipient address'], rows.map(r => [
    r.Subject || DASH, utcCell(r.ReceivedTime), r.ReleaseStatus || DASH, r.SenderAddress || DASH, r.QuarantineTypes || r.Type || DASH, r.PolicyType || DASH, r.PolicyName || DASH,
    utcCell(r.Expires), [].concat(r.RecipientAddress || []).join(', ') || DASH]), { countLabel: ['message', 'messages'] });
}
function renderMbLockouts() {
  return guard((root, box) => {
    const who = { id: box.id || '', upn: box.upn || '', primary: box.primary || '', displayName: box.displayName || '', type: box.type === 'User' ? '' : box.type || '', kind: recipientKind() || '' };
    const q = `address=${encodeURIComponent(who.primary)}&upn=${encodeURIComponent(who.upn)}&id=${encodeURIComponent(who.id)}${demoAnd()}`;
    const { pane, result } = readPane('Is anything quarantining or locking this person out?', `Checks every place ${box.displayName} can be quarantined or blocked. The account: disabled, at risk, no MFA method registered, sign-ins or background sign-ins stopped (a phone mail app renewing its sign-in), sessions revoked, password expired, no Exchange licence or a suspended subscription, contained by Defender, a Microsoft service incident. Email, Teams and files: restricted from sending, email held in quarantine, Teams messages held in quarantine, files from SharePoint, OneDrive or Teams held in quarantine, email apps or Exchange Web Services turned off, mailbox, Recoverable Items or archive full, sent mail that failed. Phones and tablets: mail apps quarantined or blocked by Exchange, a remote wipe waiting, Intune app protection. Computers: Intune compliance and device actions, Entra device disabled, Defender isolation or containment, failed Windows sign-ins, Active Directory lockouts. Then everyone else locked out right now, with ${box.displayName}'s direct reports marked. Read-only; nothing is changed. Takes about a minute.`, 'lockouts', 'Check everything', 'Checking every place…',
      async () => { const [data, quarantine] = await Promise.all([safeGet(`/api/lockouts?${q}`), safeGet(`/api/quarantine?recipient=${encodeURIComponent(who.primary)}&days=30&all=1${demoAnd()}`)]); return { data, quarantine }; },
      [el('a', { class: 'btn', href: '#quarantine', text: 'Open quarantine for the whole organization' })]);
    root.append(pane);
    if (result) {
      const fail = extraFailed(result.data);
      if (fail) root.append(panel(h2('Quarantine and lockouts'), fail));
      else {
        const qread = name => { const c = (result.quarantine?.commands || []).find(x => x.name === name); return c ? (c.ok ? { ok: true, value: c.value || [] } : quarantineRefusal(c.error)) : result.quarantine?.ok === false ? result.quarantine : null; };
        const quarantine = qread('messages');
        const held = { teams: qread('teams'), files: qread('files') };
        const view = buildLockouts(result.data, who, quarantine, held);
        const sum = view.summary;
        const all = view.areas.flatMap(a => a.items.map(i => ({ ...i, area: a.title })));
        const fine = sum.total - sum.blocked - sum.warn - sum.unknown;
        root.append(panel(h2(lockoutHeadline(sum)),
          el('div', { class: `callout ${sum.blocked ? 'crit' : sum.warn || sum.unknown ? 'warn' : 'ok'}`, role: 'status' }, el('strong', { text: `${sum.blocked} blocked, ${sum.warn} to check, ${sum.unknown} could not be read, ${fine} OK or not used.` }), el('p', { text: 'Each row says what Ex360 found and opens the portal page where it is fixed. COULD NOT READ means Ex360 has no answer, not that it is fine.' })),
          ...refusalCallouts([...all.map(i => i.refusal), ...view.responsible.tables.map(t => t.failed), view.responsible.reportsFailed]),
          table(['Category', 'Service', 'Check', 'Status', 'What Ex360 found', 'Where to fix it'], all.map(i => [i.category, i.service, i.check, lockTag(i.status), i.detail, i.fix ? lockLink(i.fix.label, i.fix.url) : DASH]), { countLabel: ['check', 'checks'], choices: [0, 1, 3] })));
        for (const a of view.areas) if (a.tables.length) root.append(panel(h2(a.title), ...a.tables.flatMap(t => [el('h3', { text: t.title }), lockTable(t)])));
        // The held items themselves, so nobody has to open another page: email, Teams messages, files.
        if (result.quarantine) root.append(...quarantineNodes(result.quarantine).filter(Boolean));
        const keys = accountKeys({}, who);
        for (const [res, kind, title] of [[held.teams, 'teams', 'Teams messages held in quarantine (30 days)'], [held.files, 'files', 'Files held in quarantine (30 days)']]) {
          if (!res) continue;
          root.append(panel(h2(title), res.ok === false ? callout({ ...res, authorized: res.authorized !== false }) : heldTable(quarantineRowsFor(res.value, keys.addresses), kind),
            ...(kind === 'files' && res.ok !== false ? [note('Files from SharePoint, OneDrive and Teams that Safe Attachments held. Get-QuarantineMessage has no recipient filter for files, so Ex360 reads the last 200 and keeps the ones whose user, sender or recipient is one of this person\'s addresses.')] : [])));
        }
        const reports = view.responsible.reports;
        root.append(panel(h2(responsibleHeadline(view.responsible)),
          ...(view.responsible.reportsFailed ? [el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: `Ex360 could not read ${box.displayName}'s direct reports` }), el('p', { text: `Rows below say "Not read" in the Relationship column instead of naming a direct report. ${view.responsible.reportsFailed.message || ''}` }))] : []),
          p(`Things an admin may need to get people out of, across the organization.${reports ? ` Rows for ${box.displayName}'s ${reports} direct report${reports === 1 ? '' : 's'} say "Direct report of ${box.displayName}".` : ''} Release, unblock and remediate in the portal each table links to; Ex360 only reads.`, 'muted'),
          ...view.responsible.tables.flatMap(t => [el('h3', { text: t.title }), lockTable(t), ...(t.note && !t.failed ? [note(t.note)] : []), ...(t.fix ? [el('div', { class: 'row' }, el('a', { class: 'btn sm', href: t.fix.url, target: '_blank', rel: 'noopener noreferrer', text: t.fix.label }))] : [])])));
      }
    }
    root.append(portals('lockouts'), portals('quarantine-messages', `Get-QuarantineMessage -RecipientAddress ${who.primary} -StartReceivedDate (Get-Date).AddDays(-30) -EndReceivedDate (Get-Date)\nGet-QuarantineMessage -EntityType Teams -RecipientAddress ${who.primary} -StartReceivedDate (Get-Date).AddDays(-30) -EndReceivedDate (Get-Date)\nGet-QuarantineMessage -EntityType SharePointOnline -StartReceivedDate (Get-Date).AddDays(-30) -EndReceivedDate (Get-Date)`));
  });
}
function renderMbClients() {
  return guard((root, box) => {
    const who = { id: box.id || '', upn: box.upn || '', primary: box.primary || '' };
    const q = `address=${encodeURIComponent(who.primary)}&upn=${encodeURIComponent(who.upn)}&id=${encodeURIComponent(who.id)}&period=D30${demoAnd()}`;
    const { pane, result } = readPane('Mail clients and devices', `Every device and app that reads ${box.displayName}'s mail, from four sources: Microsoft Entra sign-ins to Exchange Online (device and client), the Microsoft 365 Email apps usage report (last 30 days), Exchange mobile devices, and the mail apps Intune found on managed devices. Read-only.`, 'clients', 'Read mail clients', 'Reading mail clients…', () => safeGet(`/api/mail-clients?${q}`));
    root.append(pane);
    if (result) {
      const fail = extraFailed(result);
      if (fail) root.append(panel(h2('Mail clients and devices'), fail));
      else {
        const v = buildMailClients(result, who);
        root.append(panel(h2(v.signInsFailed ? 'Sign-ins to Exchange Online by device and app' : `Sign-ins to Exchange Online by device and app: ${v.signIns.length}`),
          note('From Microsoft Entra sign-in logs (interactive sign-ins, the last 30 days Ex360 reads). One row per device, app and client. A phone with no device ID shows its operating system.'),
          v.signInsFailed ? callout(v.signInsFailed) : v.signIns.length ? table(['Device', 'Operating system', 'Browser', 'Application', 'Client app', 'Sign-ins', 'Last sign-in', 'Last result', 'Managed', 'Compliant'], v.signIns.map(g => [g.device, g.os || DASH, g.browser || DASH, g.app || DASH, g.client || DASH, String(g.count), lockCell(g.last), g.lastStatus, g.managed, g.compliant]), { countLabel: ['row', 'rows'] }) : note('No sign-ins to Exchange Online in the period Ex360 reads.')));
        const u = v.usage;
        const usageBody = u.failed ? callout(u.failed)
          : u.row ? table(['Username', 'Last activity date (UTC)', ...USAGE_COLUMNS.map(([, l]) => l)], [[u.row['User Principal Name'], u.row['Last Activity Date'] || DASH, ...USAGE_COLUMNS.map(([, l]) => u.versions[l] || DASH)]])
            : concealCallout(u.concealed, u.settingFailed, 'https://admin.cloud.microsoft/#/Settings/Services/:/Settings/L1/Reports') || el('div', { class: 'callout warn' }, el('strong', { text: 'This person is not in the report' }), el('p', { text: 'No email app activity in the last 30 days, or the report has not caught up yet (it is usually 24 to 48 hours behind).' }));
        root.append(panel(h2('Email apps usage report (30 days)'),
          note('Microsoft 365 admin center > Reports > Usage > Exchange > Email app usage: which kinds of mail app this person used with Exchange Online. Each cell names the app version the report saw, for example "Outlook M365" or "Undetermined"; an empty cell means not used. The report is usually 24 to 48 hours behind.'),
          usageBody));
        root.append(panel(h2(v.exoFailed ? 'Exchange mobile devices' : `Exchange mobile devices: ${v.exo.length}`), v.exoFailed ? callout(v.exoFailed) : v.exo.length ? table(['Device', 'Device model', 'Device OS', 'App', 'Access state', 'First sync'], v.exo.map(d => [d.name, d.model || DASH, d.os || DASH, d.app || DASH, d.access || DASH, lockCell(d.firstSync)])) : note('No phone or tablet has synced with this mailbox.')));
        const appRows = v.detected.flatMap(d => (d.mailApps.length ? d.mailApps.map(a => [lockLink(d.deviceName, d.url), a.displayName, a.version || DASH, a.kind === 'mail app' ? 'Mail app' : 'Office suite that includes classic Outlook']) : [[lockLink(d.deviceName, d.url), 'No mail app found', DASH, DASH]]));
        root.append(panel(h2('Mail apps Intune found on managed devices'),
          note(`Intune Discovered apps on the Intune devices this person is primary user of${v.detectedTruncated ? ' (the first 15 devices)' : ''}. Intune lists the apps it finds at check-in; personal devices report only managed apps. Each device name opens the device in Intune.`),
          ...(v.detectedPartial ? [el('div', { class: 'callout warn', role: 'status' }, el('strong', { text: 'Some devices could not be read' }), el('p', { text: 'Intune did not return the discovered apps for every device, so a device may be missing below. Open Intune > Devices > All devices to check the rest.' }))] : []),
          v.managedFailed ? callout(v.managedFailed) : v.detectedFailed ? callout(v.detectedFailed) : appRows.length ? table(['Device name', 'App', 'Version', 'What it is'], appRows) : note('No Intune-managed devices list this person as primary user.'),
          el('h3', { text: 'Intune app protection for Outlook' }),
          v.mamFailed ? callout(v.mamFailed) : v.mam.length ? table(['Device name', 'App', 'Flagged'], v.mam.map(r => [r.deviceName || DASH, appName(r), (r.flaggedReasons || []).filter(f => String(f).toLowerCase() !== 'none').map(f => FLAG_WORDS[f] || f).join(', ') || 'No'])) : note('No Intune app protection registration for Outlook.')));
      }
    }
    root.append(portals('email-apps'), portals('mobile-devices'));
  });
}
const emailAppsCache = {};
function renderEmailApps() {
  const root = el('div', { class: 'stack' });
  const period = emailAppsCache.period || 'D30';
  const status = el('p', { class: 'muted', role: 'status', text: emailAppsCache[period] ? '' : 'Pick a period. Nothing is read until you do.' });
  const buttons = EMAIL_APP_PERIODS.map(per => {
    const b = el('button', { type: 'button', class: per === period && emailAppsCache[per] ? 'btn primary' : 'btn', text: `Last ${per.slice(1)} days` });
    b.addEventListener('click', () => busy(b, 'Reading the report…', async () => { emailAppsCache[per] = await safeGet(`/api/email-apps?period=${per}${demoAnd()}`); emailAppsCache.period = per; }).then(() => { if (currentView() === 'email-apps') render(); }));
    return b;
  });
  root.append(panel(h2('Email apps usage'), p('Microsoft 365 admin center > Reports > Usage > Exchange > Email app usage: which mail apps people used to reach Exchange Online (Outlook for Windows, Mac, mobile and the web, other phone mail apps, POP3, IMAP4 and SMTP apps), and which Outlook versions. The report is usually 24 to 48 hours behind. Read-only.', 'muted'), el('div', { class: 'row' }, ...buttons), status));
  const data = emailAppsCache[period];
  if (data) {
    const fail = extraFailed(data);
    if (fail) root.append(panel(h2('Email apps usage'), fail));
    else {
      const v = buildEmailApps(data);
      if (v.refreshed) status.textContent = `Report refreshed ${v.refreshed} (UTC), last ${v.period.slice(1)} days.`;
      const hidden = concealCallout(v.concealed, v.settingFailed, v.concealSetting);
      if (hidden) root.append(hidden);
      root.append(panel(h2('Users by app'), v.failed.apps ? callout(v.failed.apps) : table(['App', 'Active users'], v.apps.map(a => [a.app, { show: String(a.users), text: String(a.users), sort: a.users }]))));
      root.append(panel(h2('Outlook versions'), v.failed.versions ? callout(v.failed.versions) : v.versions.length ? table(['Version', 'Active users'], v.versions.map(a => [a.version, { show: String(a.users), text: String(a.users), sort: a.users }])) : note('No Outlook desktop versions reported.')));
      root.append(panel(h2(v.failed.users ? 'Users' : `Users: ${v.users.length}`), v.failed.users ? callout(v.failed.users) : table(['Username', 'Display name', 'Last activity date (UTC)', ...USAGE_COLUMNS.map(([, l]) => l)], v.users.map(r => [r.upn, r.name || DASH, r.last || DASH, ...USAGE_COLUMNS.map(([, l]) => r.apps[l] || DASH)]), { countLabel: ['user', 'users'] }), note('Each app column names the version the report saw, for example "Outlook M365" or "Undetermined"; a dash means not used.')));
    }
  }
  root.append(portals('email-apps'));
  pageEl.replaceChildren(root);
}

// Organization > Mail-enabled groups > Group types and PIM: which service holds each group's master copy, and why only
// cloud security groups and Microsoft 365 groups can be managed in PIM for Groups. Static; nothing is read.
function renderGroupAuthority() {
  const root = el('div', { class: 'stack' });
  root.append(panel(h2('The rule for PIM'), p(PIM_RULE), note('Whatever portal you used to create it, every group in the tenant is one object in one directory. The portals are different windows onto it. What matters is which service holds the master copy.')));
  root.append(panel(h2('Who holds the master copy of each group type'), table(GROUP_AUTHORITY_HEADERS, groupAuthorityRows(), { countLabel: ['group type', 'group types'] }), note('"How we know": "Not confirmed live" means the row comes from Microsoft Learn and has not been opened in the real portal yet.')));
  root.append(panel(h2('In plain words'), el('dl', { class: 'stack' }, ...GROUP_AUTHORITY_PLAIN.flatMap(([term, text]) => [el('dt', {}, el('strong', { text: term })), el('dd', { text })]))));
  root.append(panel(h2(`Checked live in example.com on ${CHECKED_ON}`), note('Opened in the real portals as an admin, look only. Nothing was changed.'), table(['Where', 'What the portal shows'], GROUP_AUTHORITY_LIVE.map(c => [{ show: outLink(c.url, c.where), text: c.where, sort: c.where }, c.seen]))));
  root.append(panel(h2('Exchange role groups and PIM groups'), p('The Exchange admin center role group Members picker does not offer plain security groups, so you cannot put an Entra PIM group into an Exchange role group from the portal (checked live).'), p('Exchange Online PowerShell can (checked live on 2 December 2026): Add-RoleGroupMember "Exchange Data Recovery role" -Member "PIM-Exchange Data Recovery" succeeded, and Get-RoleGroupMember lists the group with RecipientType Group. Get-Group cannot find it, because it is not an Exchange recipient. So PowerShell is the only way to add it, and from then on PIM decides who holds the role group\'s rights: whoever activates membership of the Entra group.'), el('pre', { text: 'Add-RoleGroupMember -Identity "Exchange Data Recovery role" -Member "PIM-Exchange Data Recovery"\nGet-RoleGroupMember -Identity "Exchange Data Recovery role" | Format-Table Name, RecipientType' })));
  root.append(panel(h2('Not confirmed live yet'), el('ul', {}, ...GROUP_AUTHORITY_UNCONFIRMED.map(t => el('li', { text: t })))));
  root.append(panel(h2('Microsoft Learn'), note('A hint only. The live checks above win where they differ.'), el('ul', {}, ...GROUP_AUTHORITY_LEARN.map(([t, u]) => el('li', {}, outLink(u, t))))));
  root.append(portals('pim-groups'));
  pageEl.replaceChildren(root);
}

const views = {
  setup: renderSetup,
  start: renderStart,
  'project-setup': () => import('./project-setup-page.js').then(m => m.renderProjectSetup({ el, pageEl })),
  needs: renderNeeds,
  asked: renderAsked,
  glossary: renderGlossary,
  learn: renderLearn,
  playbooks: renderPlaybooks,
  // New hire > Feature requests: the public build leaves this page out.
  feedback: () => import('./feedback-page.js').then(m => m.renderFeedback({ el, p, pageEl, pages: PAGES })),
  review: renderReview,
  ...Object.fromEntries(Object.keys(RECIPIENT_LISTS).map(id => [id, () => renderRecipientList(id)])),
  nexthop: () => renderNextHop({ el, panel, h2, p, note, table, busy, flash, objCell, pageEl, steps, session: state.session, recipient: mb() ? { ...mb(), kind: recipientKind() } : null, picker: (state.demo || state.session.signedIn) ? picker : null, notApplicable: () => (mb() ? notApplicable('nexthop') : null) }),
  'dlp-backtest': () => renderDlpBacktest({ ...opsCtx(), mailbox: mb()?.primary || state.session?.account?.username || '' }),
  'dlp-livetest': () => renderDlpLiveTest({ ...opsCtx(), mailbox: state.session?.account?.username || '' }),
  'rule-test': () => renderRuleTest({ ...opsCtx(), rules: rowsOrDenied('rules'), mailbox: state.session?.account?.username || '', eacRules: portalsFor('transport-rules')?.links?.[0]?.url }),
  holds: () => renderHolds(opsCtx()),
  'mailbox-quotas': () => renderQuotas(opsCtx()),
  'mailbox-quota-runs': () => renderQuotaRuns(opsCtx()),
  'gm-matrix': () => renderMatrix(gmCtx()),
  'gm-wizard': () => renderWizard(gmCtx()),
  'gm-powershell': () => renderPowerShell(gmCtx()),
  'retention-map': () => renderRetentionMap(opsCtx()),
  snapshots: () => renderSnapshots({ el, panel, h2, p, note, table, busy, pageEl, session: state.session }),
  quarantine: renderQuarantine,
  licenses: renderLicenses,
  domains: renderDomains,
  connectors: renderConnectors,
  rules: renderRules,
  security: renderSecurity,
  ...Object.fromEntries(THREAT_PAGE_IDS.map(id => [id, () => renderThreatPage(threatCtx(), id)])),
  config: renderConfig,
  'config-org': () => renderConfigPart('org'),
  'config-auth': () => renderConfigPart('auth'),
  'config-mrm': () => renderConfigPart('mrm'),
  'config-mailbox': () => renderConfigPart('mailbox'),
  health: renderHealth,
  onprem: () => renderHybrid(opsCtx(), ONPREM),
  legacy: () => renderLegacy(opsCtx()),
  'defender-ops': () => renderDefenderOps(opsCtx()),
  'dmarc-reports': () => renderDmarc(opsCtx()),
  'dns-check': () => renderSenderCheck({ ...opsCtx(), session: state.session }),
  'tls-flow': () => renderTlsFlow({ ...opsCtx(), session: state.session }),
  'plan-change': () => renderPlanChange(opsCtx(), queryFromHash(location.hash)),
  migrations: renderMigrations,
  'admin-roles': renderAdminRoles,
  'pim-exchange': () => renderPimExchange(opsCtx()),
  'pim-matrix': () => renderPimMatrix(opsCtx()),
  'user-roles': renderUserRoles,
  'role-assignments': renderRoleAssignments,
  'app-rbac': renderAppRbac,
  changes: renderChanges,
  dlp: renderDlp,
  labels: renderLabels,
  'retention-cc': renderRetention,
  ediscovery: renderEdiscovery,
  audit: renderAudit,
  'compliance-admin': renderComplianceAdmin,
  'mb-compliance': renderMbCompliance,
  'mb-ca': renderMbCa,
  'mb-xdr': renderMbXdr,
  'mb-clients': renderMbClients,
  'email-apps': renderEmailApps,
  'group-authority': renderGroupAuthority,
  'mb-recipient': renderRecipient,
  ...extraViews,
  'mb-forward': () => guard((root, mailbox) => {
    root.append(panel(h2('Mailbox forwarding'), table(['Forward to', 'Also keep a copy'], [[mailbox.forwarding?.smtp || 'Not set', mailbox.forwarding?.deliverAndForward ? 'Yes' : 'No']])));
    showRows(root, mailbox.inboxError || mailbox.inboxRules, ['Rule', 'Enabled', 'What it does'], r => [xc('inboxRule', r.name), r.enabled ? 'Yes' : 'No', r.description], 'This mailbox has no inbox rules.', undefined, 'Inbox rules');
    root.append(portals('forwarding'));
  }),
  'mb-rules': () => guard((root, mailbox) => {
    showRows(root, mailbox.inboxError || mailbox.inboxRules, ['Rule', 'Enabled', 'What it does'], r => [xc('inboxRule', r.name), r.enabled ? 'Yes' : 'No', r.description], 'This mailbox has no inbox rules.', undefined, 'Inbox rules');
    // The mailbox Junk Email settings, from the full mailbox read (the rules table above is not repeated).
    root.append(reportSlot(['rules'], { trim: sec => ({ ...sec, title: 'Junk email settings', intro: 'The Junk Email settings inside this mailbox.', blocks: sec.blocks.filter(b => b.type === 'facts' || (b.type === 'denied' && /junk/i.test(b.message || ''))) }) }));
    root.append(portals('forwarding'));
  }),
  'mb-delegation': () => guard((root, mailbox) => {
    // Each section shows its own failed read. "Nobody" is only said when the read worked and came back empty.
    const who = mailbox.primary || 'this mailbox';
    const granted = mailbox.granted || {};
    const rights = r => (Array.isArray(r.rights) ? r.rights : r.rights ? [r.rights] : []).join(', ') || 'FullAccess';
    if (recipientKind() !== 'mailbox') {
      // Groups and mail users: Send As and Send on Behalf only. Nobody "opens" a group or a mail user.
      root.append(note(`A ${KIND_WORDS[recipientKind()]} has no Full Access permission: ${recipientKind() === 'm365group' ? 'members read the group mailbox because they are members' : 'there is no mailbox here to open'}.`));
      root.append(panel(h2('Send As'), rowsInto(mailbox.sendAsError || mailbox.sendAs, ['Name'], r => [objCell(r.name, 'address', { address: r.address || r.name })], `Nobody can send as ${who}.`)));
      root.append(panel(h2('Send on Behalf'), rowsInto(mailbox.sendOnBehalfError || mailbox.sendOnBehalf, ['Name'], r => [objCell(r.name || r, 'address', { address: r.address || r.name || r })], `Nobody can send on behalf of ${who}.`)));
      root.append(portals(recipientKind() === 'mailuser' ? 'delegation' : recipientKind() === 'm365group' ? 'groups-m365' : 'groups'));
      return;
    }
    root.append(panel(h2('Who can open this mailbox (Full Access)'), rowsInto(mailbox.fullError || mailbox.fullAccess, ['Name', 'Rights'], r => [objCell(r.name, 'address', { address: r.address || r.name }), rights(r)], `Nobody else has Full Access to ${who}.`)));
    root.append(panel(h2('Send As'), rowsInto(mailbox.sendAsError || mailbox.sendAs, ['Name'], r => [objCell(r.name, 'address', { address: r.address || r.name })], `Nobody else can send as ${who}.`)));
    root.append(panel(h2('Send on Behalf'), rowsInto(mailbox.sendOnBehalfError || mailbox.sendOnBehalf, ['Name'], r => [objCell(r.name || r, 'address', { address: r.address || r.name || r })], `Nobody can send on behalf of ${who}.`)));
    root.append(panel(h2('Mailboxes this person can open (Full Access)'), rowsInto(granted.fullAccessError || granted.fullAccess, ['Mailbox', 'Address', 'Rights'], r => [objCell(r.name, 'address', { address: r.address || r.name }), r.address || '', rights(r)], `${who} has Full Access to no other mailbox.`), state.demo ? null : note('Exchange has no reverse lookup for Full Access, so Ex360 checks the first 500 mailboxes one by one.')));
    root.append(panel(h2('Mailboxes this person can send as'), rowsInto(granted.sendAsError || granted.sendAs, ['Mailbox'], r => [objCell(r.name, 'address', { address: r.address || r.name })], `${who} can send as no other mailbox.`)));
    root.append(panel(h2('Mailboxes this person can send on behalf of'), rowsInto(granted.sendOnBehalfError || granted.sendOnBehalf, ['Mailbox', 'Address'], r => [objCell(r.name, 'address', { address: r.address || r.name }), r.address || ''], `${who} can send on behalf of no other mailbox.`)));
    root.append(portals('delegation'));
  }),
  'mb-groups': () => guard((root, mailbox) => {
    renderMemberships(gmCtx(), root, { ...mailbox, name: mailbox.displayName || mailbox.name });
    root.append(portals('groups'));
  }),
  'mb-policies': () => guard((root, mailbox, box) => {
    // Live mailboxes: the full mailbox read matches the live mail flow rules, protection policies and connectors.
    if (!state.demo && recipientKind() === 'mailbox') {
      root.append(reportSlot(['transport', 'protection', 'connectors']));
      root.append(panel(h2('Holds'), table(['Flag', 'On'], [['Litigation hold', mailbox.litigationHold ? 'Yes' : 'No'], ['Retention hold', mailbox.retentionHold ? 'Yes' : 'No'], ['Retention policy', mailbox.retentionPolicy || '']])));
      return;
    }
    if (!state.demo) root.append(el('div', { class: 'callout warn' }, el('strong', { text: 'Organization defaults only' }), p(`Ex360 matches live policies to mailboxes. For a ${KIND_WORDS[recipientKind()] || 'recipient'} this page shows the defaults; the mail flow rules that name it are on Mail Flow Rules.`), el('a', { class: 'btn primary', href: '#rules', text: 'Open Mail Flow Rules' })));
    const policies = box.policies || {};
    if (policies.preset) root.append(el('div', { class: 'callout' }, el('strong', { text: policies.preset.name }), p(policies.preset.why)));
    const rows = Object.entries(policies.policies || {});
    root.append(panel(h2('Security policies'), table(['Kind', 'Applies', 'Why'], rows.map(([key, r]) => [objCell(r.kind, key), r.applies ? objLink(r.applies, key) : r.license || '', r.why]))));
    root.append(panel(h2('Quarantine'), p(policies.quarantine?.why || '')));
    root.append(panel(h2('Transport rules, in priority order'), table(['Priority', 'Rule', 'Applies', 'Why'], (box.rules || []).map(r => [r.priority, xc('transportRule', r.name, { id: ruleGuid(r.name) }), r.applies ? 'Yes' : 'No', r.why]))));
    root.append(panel(h2('Connectors'), table(['Connector', 'Applies', 'Why'], (box.connectors || []).map(c => [xc('connector', c.name), c.applies ? 'Yes' : 'No', c.why]))));
    root.append(panel(h2('Holds'), table(['Flag', 'On'], [['Litigation hold', mailbox.litigationHold ? 'Yes' : 'No'], ['Retention hold', mailbox.retentionHold ? 'Yes' : 'No'], ['Retention policy', mailbox.retentionPolicy || '']])));
    root.append(portals('anti-spam'), portals('transport-rules'), portals('retention'));
  }),
  'mb-protocols': () => guard((root, mailbox) => {
    if (mailbox.casError) root.append(callout(mailbox.casError));
    if (mailbox.exchange) root.append(callout(mailbox.exchange));
    root.append(panel(h2('Client protocols'), table(['Protocol', 'Enabled'], (state.box.protocols || []).map(r => [r.name, r.enabled ? 'Yes' : 'No']))));
    const auth = authPolicyWords({ user: mailbox.authPolicy, userError: mailbox.authPolicyError, orgDefault: state.demo ? (mailbox.authPolicy ? null : '') : mailbox.orgAuthPolicy, orgError: mailbox.orgAuthPolicyError });
    root.append(panel(h2('Authentication policy'), table(['Applies', 'Why'], [[auth.label, auth.text]])));
    root.append(portals('auth-policies'));
  }),
  'mb-signins': async () => {
    const root = el('div', { class: 'stack' });
    root.append(picker());
    const na = mb() ? notApplicable('mb-signins') : null;
    if (na) root.append(na);
    else if (mb()) {
      // Logs wait for a search: nothing is read until Read sign-ins is selected.
      if (!state.signins) {
        const read = el('button', { class: 'btn primary', type: 'button', text: 'Read sign-ins' });
        read.addEventListener('click', () => busy(read, 'Reading sign-ins…', async () => {
          state.signins = await get(`/api/signins?id=${encodeURIComponent(mb().id)}&upn=${encodeURIComponent(mb().primary)}${demoAnd()}`);
        }).then(() => render()));
        root.append(panel(h2('Sign-ins'), note(`Sign-ins for ${mb().displayName} are not read until you ask.`), el('div', { class: 'row' }, read)));
        pageEl.replaceChildren(root);
        return;
      }
      if (denied(state.signins)) root.append(callout(state.signins));
      else {
        // The last 10 by default; Show all lists every sign-in Ex360 read (up to 50).
        const all = state.signins.value || [];
        const holder = el('div', { class: 'stack' });
        const draw = showAll => {
          const shown = showAll ? all : all.slice(0, SIGNINS_SHOWN);
          holder.replaceChildren();
          // Microsoft Entra admin center > Sign-in logs default columns.
          showRows(holder, shown, ['Date', 'Request ID', 'User principal name', 'Application', 'Status', 'IP address', 'Resource', 'Resource ID', 'Conditional access', 'User'], r => [objCell(formatUtc(r.time || r.createdDateTime), 'signIn', { id: r.id }), r.id || DASH, objLink(r.userPrincipalName || r.user, 'user', { id: r.userId, upn: r.userPrincipalName || r.user }), objLink(r.app || r.appDisplayName, 'servicePrincipal', { appId: r.appId }), signInStatus(r), r.ip || r.ipAddress || DASH, objLink(r.resourceDisplayName, 'servicePrincipal', { appId: r.resourceId }), r.resourceId || DASH, CA_WORDS[r.conditionalAccessStatus] || r.conditionalAccessStatus || DASH, objLink(r.userDisplayName, 'user', { id: r.userId, upn: r.userPrincipalName })], 'No sign-ins in this window.', r => [['Location', [r.location?.city, r.location?.state, r.location?.countryOrRegion].filter(Boolean).join(', ') || r.locationText || '']], 'Sign-ins');
          if (all.length > SIGNINS_SHOWN) {
            const more = el('button', { class: 'btn', type: 'button', text: showAll ? `Show the last ${SIGNINS_SHOWN} only` : `Show all ${all.length}` });
            more.addEventListener('click', () => busy(more, showAll ? 'Showing fewer…' : 'Showing all…', async () => { await new Promise(r => setTimeout(r, 120)); draw(!showAll); }));
            holder.append(note(showAll ? `Showing all ${all.length} sign-ins Ex360 read, newest first.` : `Showing the last ${SIGNINS_SHOWN} of ${all.length}, newest first.`), el('div', { class: 'row' }, more));
          }
        };
        draw(false);
        root.append(holder);
      }
    }
    pageEl.replaceChildren(root);
  },
  'mb-findings': () => guard((root, mailbox, box) => {
    root.append(panel(h2('Findings'),
      note('Findings are settings on this recipient that are worth a second look, ranked high, medium, low or info. Ex360 works them out from what it already read, as you; nothing is changed.'),
      note('Source: Exchange Online PowerShell. Forwarding and holds come from Get-Mailbox, forwarding inbox rules from Get-InboxRule, POP and authenticated SMTP from Get-CASMailbox, disabled transport rules that would match from Get-TransportRule, and Safe Links licensing from Get-SafeLinksPolicy with Microsoft Graph subscribed SKUs. For a group: Get-DistributionGroup or Get-UnifiedGroup, its owners and members.'),
      table(['Severity', 'Finding', 'Detail'], (box.findings || []).map(f => [f.severity, f.title, f.detail]))));
    // For a mailbox, the full read's At a glance list: everything worth a look, most important first.
    root.append(reportSlot(['glance'], { waiting: state.demo ? 'Reading the Contoso demo data for At a glance.' : 'Reading the full mailbox for the At a glance list (Microsoft Graph user, groups and sign-ins, Exchange Online and Purview, as you). This usually takes about a minute. Nothing is changed.' }));
  }),
  hops: renderHops,
  outlook: () => renderOutlook({ el, panel, h2, p, note, table, busy, flash, pageEl, get, demoQuery }),
};

function renderHops() {
  const root = el('div', { class: 'stack' });
  const area = el('textarea', { placeholder: 'Paste message headers here' });
  const out = el('div', { class: 'stack' });
  const show = analysis => {
    state.analysis = analysis;
    const summary = analysis.summary || {};
    out.replaceChildren(
      panel(h2('In plain words'), el('ul', { class: 'plain' }, ...(analysis.plainLanguage || []).map(line => el('li', { text: line })))),
      panel(h2('Hops, oldest first'), el('div', { class: 'stack' }, ...(analysis.hops || []).map(hop => el('div', { class: 'hop' }, el('i', { text: String(hop.index) }), el('div', {}, el('strong', { text: `${hop.kind} · ${hop.by || 'unknown server'}` }), p(`${hop.date || ''} ${hop.tls ? `TLS ${hop.tls}` : 'no TLS advertised'} ${hop.delayMs != null ? `· ${Math.round(hop.delayMs / 1000)}s after the previous hop` : ''}`), note(`from ${hop.from || '—'} ${hop.ip || ''}`)))))),
      panel(h2('Verdicts'), table(['Field', 'Value', 'What it means'], [
        ['SFV', summary.sfv, explainField('SFV', summary.sfv)],
        ['CAT', summary.cat, explainField('CAT', summary.cat)],
        ['SCL', summary.scl, explainField('SCL', summary.scl)],
        ['BCL', summary.bcl, explainField('BCL', summary.bcl)],
        ['PCL', summary.pcl, explainField('PCL', summary.pcl)],
        ['SPF', summary.spf, analysis.authentication?.explanation?.[0] || ''],
        ['DMARC', summary.dmarc, ''],
        ['compauth', summary.compauth, ''],
      ])),
      panel(h2('Findings'), table(['Severity', 'Finding', 'Detail'], (analysis.findings || []).map(f => [f.severity, f.title, f.detail]))),
    );
  };
  const loadText = text => { try { show(analyze(text, { traceDetail: state.trace?.detail || state.trace?.events || [] })); } catch (error) { out.replaceChildren(el('div', { class: 'callout warn', text: error.message })); } };
  const buttons = el('div', { class: 'row' });
  for (const sample of Object.values(SAMPLES)) {
    buttons.append(el('button', { class: 'btn sm', type: 'button', text: sample.label, onclick: e => { area.value = sample.headers; loadText(sample.headers); flash(e.currentTarget, 'Loaded'); } }));
  }
  buttons.append(el('button', { class: 'btn sm', type: 'button', text: 'Download redacted copy', onclick: e => {
    if (!state.analysis) { flash(e.currentTarget, 'Paste headers first'); return; }
    flash(e.currentTarget, 'Downloaded');
    const blob = new Blob([JSON.stringify(shareCopy(state.analysis), null, 2)], { type: 'application/json' });
    const a = el('a', { href: URL.createObjectURL(blob), download: 'ex360-hops-redacted.json', text: 'redacted' });
    a.click();
  } }));
  const file = el('input', { type: 'file', accept: '.eml,.msg,.txt' });
  file.addEventListener('change', async () => {
    const chosen = file.files?.[0];
    if (!chosen) return;
    const buf = await chosen.arrayBuffer();
    try {
      const parsed = parseMessageFile(chosen.name, new Uint8Array(buf));
      area.value = parsed.headers;
      loadText(parsed.headers);
    } catch (error) { out.replaceChildren(el('div', { class: 'callout warn', text: error.message })); }
  });
  const fromBox = el('button', { class: 'btn', type: 'button', text: 'Read headers from the open mailbox' });
  fromBox.addEventListener('click', async () => {
    if (!mb()) { out.replaceChildren(note('Open a mailbox first, then come back with an Internet message ID.')); return; }
    const id = prompt('Internet message ID');
    if (!id) return;
    const result = await busy(fromBox, 'Reading the message…', () => get(`/api/headers?user=${encodeURIComponent(mb().id)}&internetMessageId=${encodeURIComponent(id)}${demoAnd()}`));
    if (!result.headers) { out.replaceChildren(callout(result.authorized === false ? result : { label: 'Headers', message: result.message || 'No headers', authorized: true })); return; }
    area.value = result.headers;
    loadText(result.headers);
  });
  area.addEventListener('change', () => loadText(area.value));
  root.append(panel(h2('Four ways in'), p('Paste headers, drop a .eml or .msg file (read in this browser), run a message trace, or read one message from a mailbox with Microsoft Graph. Nothing is sent to a model. Chat is deferred.'), buttons, file, fromBox, area));
  root.append(out);
  pageEl.replaceChildren(root);
  const query = queryFromHash(location.hash);
  const example = headerExample(query.example);
  if (example) { area.value = example.headers; loadText(example.headers); return; }
  const sampleId = query.sample || 'spoof';
  if (SAMPLES[sampleId]) { area.value = SAMPLES[sampleId].headers; loadText(SAMPLES[sampleId].headers); }
}

async function renderMigrations() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const moves = data.migrations?.moves || data.migrations;
  root.append(panel(h2('Endpoints'), grantLinks()));
  showRows(lastPane(root), asRows(data.migrations?.endpoints || data.migrations), ['Name', 'Type', 'Associated administrator'], r => [xc('migration', r.name || r.Identity), r.type || r.EndpointType, r.admin || r.Username || ''], 'No migration endpoints.', r => [['Remote server', r.remote || r.RemoteServer]]);
  // Exchange admin center > Migration > Migration batches: Name, Status, Data consistency score, Percentage synced, Total, Synced, Finalized, Failed.
  showRows(root, asRows(data.migrations?.batches), ['Name', 'Status', 'Data consistency score', 'Percentage synced', 'Total', 'Synced', 'Finalized', 'Failed'], r => {
    const total = Number(r.total ?? r.TotalCount ?? 0);
    const synced = Number(r.synced ?? r.SyncedCount ?? 0);
    return [xc('migration', r.name || r.Identity), r.status || r.Status || DASH, r.DataConsistencyScore || r.dataConsistencyScore || DASH, total ? `${Math.round((synced / total) * 100)}%` : DASH, total, synced, r.finalized ?? r.FinalizedCount ?? 0, r.failed ?? r.FailedCount ?? 0];
  }, 'No batches.', undefined, 'Migration batches');
  showRows(root, asRows(moves), ['Mailbox', 'Status'], r => [xc('migration', r.mailbox || r.DisplayName || r.Identity), r.status || r.Status], 'No move requests.', undefined, 'Move requests');
  root.append(...migrationPanes(opsCtx()));
  root.append(portals('migrations'), portals('support'));
  pageEl.replaceChildren(root);
}
// A PowerShell read that failed comes back as { ok: false, error }. Show it as failed, never as an empty list.
function psRows(value) {
  if (value && value.ok === false && !value.label && value.error) {
    const refused = /not authorized|access denied|forbidden|permission/i.test(value.error);
    return refused ? { ok: false, authorized: false, label: 'Not authorized', message: value.error, permission: 'Exchange.Manage', role: 'View-Only Organization Management' } : { ok: false, authorized: true, label: 'Could not read', message: value.error };
  }
  return asRows(value);
}
const when = v => (v ? formatUtc(v) : DASH);
// Exchange Admin Roles mirrors Exchange admin center > Roles > Admin roles: role groups, then the Entra roles that reach Exchange.
async function renderAdminRoles() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const groups = psRows(data.exchangeRoles);
  const groupsPanel = panel(h2('Exchange admin roles (role groups)'), note('Same list as Exchange admin center > Roles > Admin roles. Select a role group for its roles, members and who manages it.'));
  if (Array.isArray(groups) && groups.length) {
    // Exchange admin center > Roles > Admin roles shows Role group and Description; roles and members open in the flyout.
    groupsPanel.append(table(['Role group', 'Description'], groups.map(g => [xc('roleGroup', g.Name || g.name), g.Description || g.description || DASH]), {
      onRowClick: i => {
        const g = groups[i];
        openDetails(g.Name || g.name, p(g.Description || ''),
          el('h3', { text: 'Assigned roles' }), table(['Role'], names(g.Roles).map(r => [r])),
          el('h3', { text: 'Members' }), names(g.Members || g.members).length ? table(['Member'], names(g.Members || g.members).map(m => [objLink(m, 'address')])) : note('No members.'),
          el('h3', { text: 'Managed by' }), p(names(g.ManagedBy).join(', ') || DASH));
      },
    }));
  } else showRows(groupsPanel, groups, [], () => [], 'No Exchange role groups.');
  root.append(groupsPanel);
  const entra = data.entraRoles?.value || data.entraRoles;
  const entraPanel = panel(h2('Microsoft Entra roles that reach Exchange Online'), note('Only the directory roles that grant Exchange, Defender for Office 365 or Purview access to email. The full list is in the Microsoft Entra admin center. Only roles with at least one member, or activated, are listed by Microsoft Graph.'));
  const rows = denied(entra) || entra?.ok === false ? entra : entraExchangeRoles(entra);
  showRows(entraPanel, rows, ['Role', 'Description', 'Members'], r => [objCell(r.name, 'entraRole'), r.means, names(r.members).length ? objLinks(names(r.members), 'address') : 'Nobody'], 'No Exchange-related directory roles have members.');
  root.append(entraPanel);
  root.append(panel(h2('Purview and Defender role groups for email'), p('Role groups in Microsoft Purview and the Defender portal\'s Email & collaboration roles (for example Security Reader, Quarantine Administrator, eDiscovery Manager) live in Security & Compliance PowerShell. They are listed on Organization > Access and assignments > Purview and Defender Groups.'), el('a', { class: 'btn primary', href: '#compliance-admin', text: 'Open Purview and Defender Groups' })));
  root.append(portals('admin-roles'));
  pageEl.replaceChildren(root);
}
// User Roles mirrors Exchange admin center > Roles > User roles (role assignment policies).
async function renderUserRoles() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const rows = psRows(data.userRoles);
  const box = panel(h2('User Roles'), note('Each mailbox has one role assignment policy (RoleAssignmentPolicy on Get-Mailbox). It decides what people may change for themselves in Outlook and Outlook on the web. New mailboxes get the Default policy. Select a policy for its roles in plain words.'));
  if (Array.isArray(rows) && rows.length) {
    box.append(table(['Name', 'Description', 'Roles'], rows.map(r => [xc('userRolePolicy', r.Name, { id: r.Guid }), r.Description || DASH, names(r.AssignedRoles).join(', ') || DASH]), {
      onRowClick: i => {
        const r = rows[i];
        openDetails(r.Name, p(r.Description || ''), p(r.IsDefault === true || r.IsDefault === 'True' ? 'This is the default policy for new mailboxes.' : 'Not the default. Mailboxes get it only when an admin sets it.', 'muted'),
          el('h3', { text: 'What people with this policy can do' }), table(['Role', 'Lets the person'], names(r.AssignedRoles).map(role => [role, userRoleWords(role)])),
          el('pre', { class: 'report-pre', text: `Get-Mailbox -ResultSize Unlimited -Filter "RoleAssignmentPolicy -eq '${String(r.Name).replace(/'/g, "''")}'" | Format-Table DisplayName, PrimarySmtpAddress` }));
      },
    }));
  } else showRows(box, rows, [], () => [], 'No role assignment policies were returned.');
  root.append(box, portals('user-roles'));
  pageEl.replaceChildren(root);
}
// Role assignments and scopes has no portal page of its own: the admin center shows parts of it inside each role group.
// The layout follows Get-ManagementRoleAssignment and Get-ManagementScope.
async function renderRoleAssignments() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  root.append(el('div', { class: 'callout' }, el('strong', { text: 'No single portal page shows this' }), p('The Exchange admin center shows a role group\'s roles and write scope inside that role group. Every assignment in one list, and the management scopes, are only in PowerShell, so this page follows the cmdlet output.')));
  const all = psRows(data.roleAssignments);
  const split = splitAssignments(all);
  const cols = ['Role', 'Assigned to', 'Assigned through', 'Write scope', 'Enabled'];
  const row = a => [xc('roleAssignment', a.Role), objLink(a.RoleAssignee || a.RoleAssigneeName, assigneeKind(a.RoleAssigneeType)), a.RoleAssigneeType, assignmentScope(a), checkMark(a.Enabled !== false && a.Enabled !== 'False')];
  for (const [title, list, empty, why] of [
    ['Direct assignments to a person or group', split.direct, 'No roles are assigned directly to a person. Good: role groups are easier to audit.', 'Roles given to a user or security group without a role group. Microsoft recommends role groups instead, because these are easy to forget when someone changes jobs.'],
    ['Admin role groups', split.admin, 'No role group assignments were returned.', 'Roles each admin role group holds, and over which recipients.'],
    ['Applications (RBAC for Applications)', split.app, 'No application role assignments. Apps get mailbox access only from Microsoft Entra permissions or legacy application access policies.', 'Roles given to an app. App Access shows the apps themselves.'],
    ['User roles (role assignment policies)', split.user, 'No user role assignments were returned.', 'The end-user roles inside each role assignment policy. Their scope is always the person\'s own mailbox or groups.'],
  ]) {
    const box = panel(h2(title), note(why));
    showRows(box, list, cols, row, empty);
    root.append(box);
  }
  const scopes = panel(h2('Management scopes'), note('A scope limits a role assignment to some recipients, for example one department. An exclusive scope also stops everyone else from managing those recipients.'));
  showRows(scopes, psRows(data.managementScopes), ['Name', 'Scope type', 'Recipient filter', 'Exclusive'], s2 => [xc('managementScope', s2.Name), s2.ScopeRestrictionType, s2.RecipientFilter || s2.RecipientRoot || DASH, checkMark(s2.Exclusive === true || s2.Exclusive === 'True')], 'No management scopes. Every role assignment covers the whole organization or the person\'s own mailbox.');
  root.append(scopes, portals('role-assignments'));
  pageEl.replaceChildren(root);
}
// App Access: apps that can reach mailboxes, from Exchange's side.
async function renderAppRbac() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  root.append(el('div', { class: 'callout' }, el('strong', { text: 'Exchange\'s side only' }), p('RBAC for Applications gives an app a mailbox role (for example Application Mail.Read) over a scope of mailboxes. An app can also have unscoped Microsoft Graph permissions such as Mail.Read granted in Microsoft Entra ID, which reach every mailbox; those are in the Microsoft Entra admin center under Enterprise applications.')));
  const sps = psRows(data.servicePrincipals);
  const assignments = splitAssignments(psRows(data.roleAssignments)).app;
  const spBox = panel(h2('Service principals in Exchange Online'), note('Pointers to Microsoft Entra apps that have, or can be given, Exchange roles. Select one for its roles.'));
  if (Array.isArray(sps) && sps.length) {
    spBox.append(table(['Name', 'Application ID', 'Object ID', 'Exchange roles'], sps.map(sp => [objCell(sp.DisplayName, 'servicePrincipal', { id: sp.ObjectId, appId: sp.AppId }), sp.AppId, sp.ObjectId, Array.isArray(assignments) ? assignments.filter(a => (a.RoleAssignee || '') === sp.DisplayName).length : DASH]), {
      onRowClick: i => {
        const sp = sps[i];
        const mine = Array.isArray(assignments) ? assignments.filter(a => (a.RoleAssignee || '') === sp.DisplayName) : [];
        openDetails(sp.DisplayName, table(['Field', 'Value'], [['Application (client) ID', sp.AppId], ['Object ID', sp.ObjectId]]),
          el('h3', { text: 'Exchange roles' }), mine.length ? table(['Role', 'Mailboxes it covers'], mine.map(a => [a.Role, assignmentScope(a)])) : note('No Exchange roles assigned.'),
          el('pre', { class: 'report-pre', text: `Test-ServicePrincipalAuthorization -Identity ${sp.AppId}` }));
      },
    }));
  } else showRows(spBox, sps, [], () => [], 'No service principals in Exchange Online.');
  root.append(spBox);
  const legacy = panel(h2('Application access policies (legacy)'), note('The older way to limit an app\'s Graph or EWS mail permission to a group of mailboxes. Microsoft replaces these with RBAC for Applications.'));
  showRows(legacy, psRows(data.appAccessPolicies), ['Application ID', 'Scope (group)', 'Access', 'Description'], a => [xc('appAccessPolicy', a.AppId), a.ScopeName, a.AccessRight === 'RestrictAccess' ? 'Only this group' : a.AccessRight === 'DenyAccess' ? 'Everyone except this group' : a.AccessRight, a.Description || DASH], 'No application access policies.');
  root.append(legacy, portals('app-rbac'));
  pageEl.replaceChildren(root);
}
async function renderChanges() {
  const root = el('div', { class: 'stack' });
  root.append(panel(h2('Exchange admin audit'), p('Search-UnifiedAuditLog -RecordType ExchangeAdmin is a read. It lists who changed Exchange configuration. Entra directory changes are a separate list.'), grantLinks()));
  // Logs wait for a search. An empty box lists every change Ex360 read.
  const input = el('input', { type: 'search', placeholder: 'Who, cmdlet, object or activity (leave empty to list all)', 'aria-label': 'Search changes' });
  const button = el('button', { class: 'btn primary', type: 'submit', text: 'Search changes' });
  const form = el('form', { class: 'row' }, el('div', { class: 'grow' }, input), button);
  const out = el('div', { class: 'stack' }, note('Nothing is listed until you search.'));
  form.addEventListener('submit', event => {
    event.preventDefault();
    busy(button, 'Searching changes…', async () => {
      out.replaceChildren(el('p', { class: 'loading', text: 'Reading the audit logs…' }));
      const data = await complianceData();
      const q = input.value.trim().toLowerCase();
      const hit = values => !q || values.some(v => String(v || '').toLowerCase().includes(q));
      out.replaceChildren();
      const changes = asRows(data.changes);
      const directory = asRows(data.directoryAudit);
      showRows(out, Array.isArray(changes) ? changes.filter(r => hit([r.caller, r.Caller, r.cmdlet, r.CmdletName, r.object, r.ObjectModified])) : changes, ['When', 'Who', 'Cmdlet', 'Object'], r => [r.when || r.RunDate, objLink(r.caller || r.Caller, 'address'), r.cmdlet || r.CmdletName, objLink(r.object || r.ObjectModified, 'address')], 'No Exchange admin audit rows match.', undefined, 'Exchange admin changes');
      showRows(out, Array.isArray(directory) ? directory.filter(r => hit([r.initiatedBy?.user?.userPrincipalName, r.activityDisplayName])) : directory, ['Date', 'Service', 'Category', 'Activity', 'Status', 'Status Reason'], r => [formatUtc(r.activityDateTime), r.loggedByService || DASH, r.category || DASH, r.activityDisplayName || DASH, r.result || DASH, r.resultReason || DASH], 'No Entra audit rows match.', r => [['Target(s)', objLinks((r.targetResources || []).map(t => t.userPrincipalName || t.displayName).filter(Boolean), 'address')], ['Initiated by (actor)', r.initiatedBy?.user ? objLink(r.initiatedBy.user.userPrincipalName, 'user', { id: r.initiatedBy.user.id, upn: r.initiatedBy.user.userPrincipalName }) : r.initiatedBy?.app ? objLink(r.initiatedBy.app.displayName, 'servicePrincipal', { id: r.initiatedBy.app.servicePrincipalId, appId: r.initiatedBy.app.appId }) : '']], 'Microsoft Entra audit log');
    });
  });
  root.append(panel(h2('Search changes'), form), out, portals('changes'));
  pageEl.replaceChildren(root);
}
async function renderDlp() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const gap = licenseLine('dlp');
  if (gap) root.append(gap);
  root.append(panel(h2('Policies'), p('Mode: TestWithoutNotifications only logs. TestWithNotifications logs and shows the sender a policy tip. Enable acts (tip, block, or both). A policy without the Exchange workload does not apply to mail. A policy whose distribution is not Success has not reached the service yet, which looks like "the policy does nothing".'), grantLinks()));
  showRows(lastPane(root), asRows(data.dlp), ['Name', 'Priority', 'Mode', 'Policy sync status', 'Last modified'], r => [objCell(r.name, 'dlp'), r.priority ?? '', r.mode, r.distribution || '', whenCell(r.changed)], 'No DLP policies.', r => [['Workloads', (r.workloads || []).join(', ')], ['Scope', r.scope === 'all' ? 'All mailboxes' : [...(r.users || []), ...(r.groups || [])].join(', ') || 'Not limited']]);
  root.append(panel(h2('Rules'), p('Each rule is a condition (usually sensitive information types) and actions. When a user says DLP blocked a message, find the rule here, then trace the message: the detail shows a DLP rule event with the policy name.')));
  showRows(lastPane(root), asRows(data.dlpRules), ['Rule', 'Policy', 'Looks for', 'Blocks', 'Notifies', 'Severity'], r => [objCell(r.name + (r.disabled ? ' (disabled)' : ''), 'dlp'), r.policy, (r.sensitiveTypes || []).join(', ') || (r.advanced ? 'Conditions built in the Purview editor. Open the rule to read them.' : '—'), r.blocks ? `Yes${r.blockScope ? ` (${r.blockScope})` : ''}` : 'No', (r.notifyUser || []).join(', ') || 'Nobody', r.severity || ''], 'No DLP rules.');
  root.append(panel(h2('Troubleshooting a DLP match'), steps([
    'Trace the message on Message trace and choose Explain. A DLP rule event names the policy and rule.',
    'Check the policy mode above. Test modes never block.',
    'Check distribution. Pending or Error means the policy is not live yet.',
    'Check that the sender is in scope (Compliance on this mailbox shows which policies apply to one person).',
    'Read the match detail in Purview, Activity explorer, or test text against the sensitive info type in Purview, Data classification.',
  ]), el('a', { class: 'btn', href: '#mb-messages', text: 'Message trace' })));
  root.append(portals('dlp'));
  pageEl.replaceChildren(root);
}

async function renderLabels() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const gap = licenseLine('labels');
  if (gap) root.append(gap);
  root.append(grantLinks());
  showRows(root, asRows(data.labels), ['Name', 'Priority', 'Scope', 'Created by', 'Last modified'], r => [objCell(r.name || r.displayName, 'label'), r.priority ?? '', r.contentType || '', r.createdBy || '', whenCell(r.changed)], 'No sensitivity labels.', undefined, 'Sensitivity labels');
  showRows(root, asRows(data.labelPolicies), ['Name', 'Priority', 'Policy sync status', 'Created by', 'Last modified'], r => [objCell(r.name, 'labelPolicy'), r.priority ?? '', r.distribution || '', r.createdBy || '', whenCell(r.changed)], 'No label policies.', r => [['Labels', (r.labels || []).join(', ')], ['Published to', r.publishedTo || '']], 'Label policies');
  root.append(portals('labels'));
  pageEl.replaceChildren(root);
}
async function renderRetention() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const gap = licenseLine('retention');
  if (gap) root.append(gap);
  root.append(grantLinks());
  showRows(root, asRows(data.retentionPolicies), ['Name', 'Created by', 'Last modified'], r => [objCell(r.name, 'retention'), r.createdBy || '', whenCell(r.changed)], 'No retention policies.', r => [['Workloads', (r.workloads || []).join(', ')], ['Retention', r.duration || '']], 'Retention policies');
  showRows(root, asRows(data.retentionLabels), ['Name', 'Retention duration', 'Created by', 'Last modified'], r => [objCell(r.name || r.displayName, 'retentionLabel'), r.retention || r.retentionDuration || '', r.createdBy || '', whenCell(r.changed)], 'No retention labels.', undefined, 'Retention labels');
  root.append(portals('retention-purview'));
  pageEl.replaceChildren(root);
}
async function renderEdiscovery() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const gap = licenseLine('ediscovery');
  if (gap) root.append(gap);
  root.append(grantLinks());
  showRows(root, asRows(data.cases), ['Case name', 'Status', 'Created', 'Last modified', 'Modified by', 'Number', 'Description'], r => [objCell(r.name || r.displayName, 'ediscovery', { id: r.id, name: r.name || r.displayName }), r.status, whenCell(r.created), whenCell(r.changed), r.modifiedBy || '', r.number || '', r.description || ''], 'No eDiscovery cases.', r => [['Holds', (r.holds || []).map(h => h.name).join(', ') || 'None']], 'eDiscovery cases');
  root.append(portals('ediscovery'));
  pageEl.replaceChildren(root);
}
async function renderAudit() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  const gap = licenseLine('audit');
  if (gap) root.append(gap);
  const rawAudit = data.audit || {};
  const audit = rawAudit.value && !Array.isArray(rawAudit.value) ? rawAudit.value : rawAudit;
  const enabled = audit.enabled ?? audit.UnifiedAuditLogIngestionEnabled;
  root.append(panel(h2('Unified audit'), table(['Field', 'Value'], [
    ['Enabled', enabled == null ? '' : enabled ? 'Yes' : 'No'],
    ['Retention (days)', audit.retentionDays ?? audit.AdminAuditLogAgeLimit ?? ''],
  ]), grantLinks()));
  if (denied(data.auditEvents)) root.append(callout(denied(data.auditEvents)));
  const form = el('form', { class: 'row' });
  const user = el('input', { name: 'user', placeholder: 'User', value: '' });
  const operation = el('input', { name: 'operation', placeholder: 'Operation', value: '' });
  const searchButton = el('button', { class: 'btn primary', type: 'submit', text: 'Search (read)' });
  form.append(user, operation, searchButton);
  form.addEventListener('submit', event => {
    event.preventDefault();
    busy(searchButton, 'Searching the audit log…', async () => {
      const q = new URLSearchParams({ user: user.value, operation: operation.value });
      if (state.demo) q.set('demo', '1');
      state.compliance = await get(`/api/compliance?${q}`);
      state.auditSearched = true;
    }).then(() => render());
  });
  root.append(panel(h2('Search'), form));
  if (state.auditSearched) showRows(root, asRows(data.auditEvents), ['Date (UTC)', 'IP Address', 'User', 'Record type', 'Activity', 'Item'], r => { const d = auditData(r); return [formatUtc(r.when || r.CreationDate), d.ClientIP || d.ClientIPAddress || DASH, objLink(r.user || r.UserIds, 'address'), r.RecordType || r.recordType || DASH, r.operation || r.Operations || DASH, d.ObjectId || DASH]; }, 'No audit events in this window.', undefined, 'Audit search results');
  else root.append(note('Audit events are not listed until you search. Leave both boxes empty to list the latest.'));
  root.append(portals('audit'));
  pageEl.replaceChildren(root);
}
async function renderComplianceAdmin() {
  const data = await complianceData();
  const root = el('div', { class: 'stack' });
  root.append(panel(h2('Purview role groups'), p('These are the people who can open the compliance portal and run the read cmdlets behind these pages.'), grantLinks()));
  // Users and Security groups are counts, as in the portal; the names are in the row's details. A count that
  // could not be read says so: it is never shown as 0.
  const memberCount = list => (Array.isArray(list) ? String(list.length) : 'Not read');
  const memberNames = list => (Array.isArray(list) ? (list.length ? objLinks(list, 'address') : 'None') : 'Not read (Get-RoleGroupMember did not return member types)');
  const typeNote = r => (r.type === 'Built-in' ? `On the built-in role groups the portal listed on ${BUILTIN_READ_ON}.` : r.type === 'Custom' ? `Not on the built-in role groups the portal listed on ${BUILTIN_READ_ON}. If Microsoft added this group since, the portal shows it as Built-in.` : '');
  showRows(lastPane(root), asRows(data.purviewRoles), ['Name', 'Type', 'Roles', 'Users', 'Security groups'], r => [objCell(r.name, 'purviewRole'), r.type || roleGroupType(r.name), String((r.roles || []).length), memberCount(r.users), memberCount(r.securityGroups)], 'No Purview role groups in this snapshot.', r => [['Description', r.description || ''], ['Type', typeNote({ ...r, type: r.type || roleGroupType(r.name) })], ['Roles', (r.roles || []).join(', ')], ['Users', memberNames(r.users)], ['Security groups', memberNames(r.securityGroups)]]);
  root.append(portals('compliance-admin'));
  pageEl.replaceChildren(root);
}
function renderMbCompliance() {
  return guard(async (root, mailbox) => {
    const data = await complianceData();
    const who = mailboxWho();
    const policies = asRows(data.dlp);
    const kept = asRows(data.retentionPolicies);
    const cases = asRows(data.cases);
    root.append(licenseLine('dlp') || note(''));
    showRows(root, Array.isArray(policies) ? dlpForMailbox(policies, who) : policies, ['Policy', 'Mode', 'Why'], r => [objCell(r.name, 'dlp'), r.mode, r.why], undefined, undefined, 'DLP policies that apply');
    showRows(root, Array.isArray(kept) ? retentionForMailbox(kept, who) : kept, ['Policy', 'Why'], r => [objCell(r.name, 'retention'), r.why], undefined, undefined, 'Retention policies that apply');
    showRows(root, Array.isArray(cases) ? holdsForMailbox(cases, who) : cases, ['Hold', 'Why'], r => [objCell(r.hold || r.name, 'ediscovery'), r.why], undefined, undefined, 'eDiscovery holds on this recipient');
    root.append(portals('dlp'), portals('ediscovery'));
  });
}
function renderMbCa() {
  return guard(async (root, mailbox) => {
    const data = await complianceData();
    const who = mailboxWho();
    root.append(panel(h2('Exchange and Office 365'), p('A policy applies here when it is enabled and its cloud apps include Exchange Online, Office 365, or all apps, and this user is in scope. Policy.Read.All is already on the first sign-in.')));
    const policies = asRows(data.ca);
    showRows(lastPane(root), Array.isArray(policies) ? caForMailbox(policies, who) : policies, ['Policy name', 'Grant', 'Why'], r => [objCell(r.name, 'caPolicy', { id: r.id }), r.grant, r.why]);
    root.append(portals('conditional-access'));
  });
}
function renderMbXdr() {
  return guard(async (root, mailbox) => {
    const data = await complianceData();
    const who = mailboxWho();
    const rawAlerts = asRows(data.alerts);
    const alerts = Array.isArray(rawAlerts) ? alertsForMailbox(rawAlerts, who) : rawAlerts;
    const rawIncidents = asRows(data.incidents);
    const incidents = Array.isArray(rawIncidents) ? incidentsForMailbox(rawIncidents, who) : rawIncidents;
    const all = Array.isArray(rawIncidents) ? rawIncidents.length : 0;
    // Why this count and the Defender portal's can differ (owner report 2026-11-28: Ex360 showed 6, Cases showed 2).
    root.append(panel(h2('Why this count can differ from the Defender portal'),
      p(`Ex360 lists every incident in the tenant's latest ${all || 50} that has at least one alert naming ${who.primary || 'this recipient'} (by object ID or any of its addresses) in its evidence, whatever its status, priority or age. ${Array.isArray(incidents) ? `${incidents.length} of ${all} match.` : ''}`),
      p('The Defender portal\'s Cases > Incident list starts with a Priority score: 15 - 100 filter, so low-priority incidents (score under 15) are hidden until you remove it with the X or Reset all. The legacy Incidents & alerts > Incidents queue shows only the last week and only New and In progress incidents by default. Neither list is filtered to one person unless you add a filter or open the user\'s page.'),
      p('To see the same list in Defender: open the user\'s page there and select the Incidents and alerts tab, or on Cases > Incident select Reset all and widen the time range.', 'muted'),
      ...(who.id ? [el('div', { class: 'row' }, el('a', { class: 'btn', href: `https://security.microsoft.com/user?aad=${encodeURIComponent(who.id)}${who.upn ? `&upn=${encodeURIComponent(who.upn)}` : ''}`, target: '_blank', rel: 'noopener noreferrer', text: 'Open this user in the Microsoft Defender portal' }))] : [])));
    if (denied(data.incidents)) root.append(callout(denied(data.incidents)));
    const scored = Array.isArray(incidents) && incidents.some(r => r.priorityScore != null);
    const head = ['Incident name', 'Incident ID', 'Status', 'Severity', ...(scored ? ['Priority score'] : []), 'Alerts naming this recipient'];
    showRows(root, incidents, head, r => [objCell(r.displayName || r.title || r.name, 'incident', { id: r.id }), r.id ?? DASH, r.status, r.severity, ...(scored ? [r.priorityScore ?? DASH] : []), r.matchedAlerts == null ? DASH : `${r.matchedAlerts} of ${r.totalAlerts}`], 'No incidents involve this recipient.', undefined, 'Incidents');
    showRows(root, alerts, ['Alert name', 'Severity'], r => [objCell(r.title || r.name, 'alert', { id: r.id }), r.severity], 'No alerts for this recipient.', undefined, 'Alerts');
    root.append(portals('xdr'), portals('support'));
  });
}

// Outbound spam and the connection filter moved onto Anti-spam (2026-11-29), as on the Defender portal's Anti-spam page.
const LEGACY_VIEWS = { mailbox: 'mb-recipient', 'mb-report': 'mb-recipient', 'mb-lockouts': 'mb-quarantine', recipients: 'rcp-shared', 'sec-outbound': 'sec-antispam', 'sec-connection': 'sec-antispam', trace: 'mb-messages', 'sender-check': 'dns-check' };
// Pages that work without a sign-in: setup, the new hire pages, the header analyzer, the Outlook collector, NextHop and
// DNS check (public DNS works signed out; the tenant comparison asks for a sign-in).
// NextHop works from the sample topology or an export file opened in the browser, so it needs no sign-in either.
const SIGNED_OUT_VIEWS = new Set(['setup', 'start', 'project-setup', 'needs', 'asked', 'glossary', 'learn', 'playbooks', 'hops', 'outlook', 'nexthop', 'snapshots', 'dns-check', 'tls-flow', 'group-authority', 'pim-exchange', 'pim-matrix', 'gm-matrix', 'gm-powershell', 'gm-wizard']);
function signInFirst(view) {
  return panel(h2('Sign in to see your tenant'),
    p('This page reads your Microsoft 365 tenant as you, with your own permissions. Nothing shows until you sign in.'),
    el('div', { class: 'row' }, el('a', { class: 'btn primary', href: loginPath({ returnTo: view }), text: 'Sign in' }), el('a', { class: 'btn', href: '#setup', text: 'Open Setup steps' })));
}
async function render() {
  const seq = ++renderSeq;
  // Old links to the pages merged into Single recipient > Recipient still land there.
  const legacy = viewFromHash(location.hash, v => v in LEGACY_VIEWS);
  // A search link (#trace?sender=...&run=1) keeps its query, so Message trace fills in and runs the same search.
  if (legacy) { const qs = String(location.hash).split('?')[1]; history.replaceState(null, '', `#${LEGACY_VIEWS[legacy]}${qs ? `?${qs}` : ''}`); }
  const id = viewFromHash(location.hash, isPage) || 'start';
  renderConnections();
  if (!viewFromHash(location.hash, isPage)) writeView(id);
  setTitle(id);
  const needsOrg = ['review', 'licenses', 'domains', 'connectors', 'rules', 'rule-test', 'security', 'sec-enhanced', 'config-org', 'config-auth', 'config-mrm', 'config-mailbox', 'health', 'mb-recipient', 'mb-forward', 'mb-rules', 'mb-delegation', 'mb-groups', 'mb-policies', 'mb-protocols', 'mb-signins', 'mb-findings'].includes(id);
  // Signed out, a page that reads the tenant shows a sign-in prompt instead of sample data.
  if (!state.demo && !state.session.signedIn && !SIGNED_OUT_VIEWS.has(id)) { pageEl.replaceChildren(signInFirst(id)); return; }
  // The heading changes at once; the body says it is loading instead of showing the last page.
  pageEl.replaceChildren(loadingPanel(id));
  try {
    if (needsOrg && !state.org) state.org = await shared(`/api/org${demoQuery()}`);
    if (id.startsWith('mb-') || ((id === 'nexthop' || id === 'dlp-backtest') && (state.demo || state.session.signedIn))) await ensureBox();
    if (seq !== renderSeq) return;
    await views[id]();
  } catch (error) {
    if (error === STALE || seq !== renderSeq) return;
    pageEl.replaceChildren(callout({ label: 'This page could not load', message: `Ex360 could not reach its own server: ${error?.message || error}. Check that the container is running, then choose Read again.` }));
  }
}

async function boot() {
  let storage = null;
  try { storage = localStorage; } catch { /* blocked */ }
  applyTheme(document, initialTheme(storage, window));
  $('theme-toggle').addEventListener('click', () => toggleTheme(document, storage));
  installShell(document);
  favorites = installFavorites(document, storage, PAGES);
  state.session = await get('/api/session');
  setTenantHint(state.session.tenantHint);
  setTenantId(state.session.tenantId || state.session.account?.tenant);
  // Every Entra, Azure portal, Intune and Defender link on every page (object chips, "Open in portal" buttons, Learn, NextHop)
  // opens in this tenant: the href is fixed the moment it is clicked, middle-clicked or right-clicked to copy.
  for (const type of ['click', 'auxclick', 'contextmenu']) {
    document.addEventListener(type, e => {
      const a = e.target?.closest?.('a[href]');
      if (a) { const fixed = withTenant(a.getAttribute('href')); if (fixed !== a.getAttribute('href')) a.setAttribute('href', fixed); }
    }, true);
  }
  // No demo switch: signed out, pages ask you to sign in. Demo data runs only when the server is started with
  // EX360_DEMO=1 (the automated tests and local development).
  state.demo = state.session.demo === true;
  try { const kept = JSON.parse(sessionStorage.getItem('ex360-recipient') || 'null'); if (kept?.id) { state.mailboxId = kept.id; state.mailboxSource = kept.source || 'user'; } } catch { /* storage unavailable */ }
  $('mode-badge').textContent = state.demo ? 'DEMO' : state.session.signedIn ? 'LIVE' : 'SIGNED OUT';
  $('mode-badge').className = `badge ${state.demo ? 'demo' : state.session.signedIn ? 'live' : ''}`.trim();
  $('who').textContent = state.session.signedIn ? (state.session.account?.username || '') : state.session.consent;
  if (state.session.signInNote) $('who').after(el('span', { class: 'callout warn sm', role: 'status', text: state.session.signInNote }));
  if (state.session.staleCookie || state.session.refreshError) {
    const warn = el('a', { class: 'btn primary sm', href: '#setup', text: state.session.staleCookie ? 'Ex360 restarted. Sign in again' : 'Sign-in needs attention' });
    $('who').after(warn);
  }
  $('viewer-button').textContent = state.session.signedIn ? `Sign out ${state.session.account?.name || ''}`.trim() : 'Sign in';
  $('viewer-button').title = state.session.signedIn ? 'Sign out of Ex360' : 'Signs in once to Graph, Exchange, Purview Graph and Compliance PowerShell';
  $('viewer-button').addEventListener('click', () => { leaving($('viewer-button'), state.session.signedIn ? 'Signing out…' : 'Opening sign-in…'); location.href = state.session.signedIn ? '/auth/logout' : loginPath({ returnTo: currentView() }); });
  $('refresh-data').addEventListener('click', () => busy($('refresh-data'), 'Reading again…', () => { forgetReads(); return render(); }));
  installPressFeedback(document);
  // One listener. Before, popstate and two hashchange listeners each re-rendered and threw away every cached
  // read, so each page change re-ran the Exchange Online PowerShell reads, two or three times over.
  window.addEventListener('hashchange', () => render());
  window.addEventListener('unhandledrejection', event => { if (event.reason === STALE) event.preventDefault(); });
  // Start the shared organization read now, so the Organization pages are ready by the time they are opened.
  if (!state.demo) shared(`/api/org${demoQuery()}`).then(org => { if (!state.org) state.org = org; }).catch(() => { /* the page shows the error when opened */ });
  await render();
}
boot();

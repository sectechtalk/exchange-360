// Retention and hold policies > Org chart (owner ask, 2026-11-30): subscription at the top, then the tenant, then each
// portal and its pages, every container built like a NextHop topology box.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { shapeMap, demoMap, orgChart, chartFront, MAP_PORTALS, PORTAL_FAMILIES, KINDS } from '../lib/retention-map.js';

const read = f => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
const fail = (part, name) => { const d = structuredClone(demoMap()); if (part === 'graph') d.graph[name] = { ok: false, message: 'Denied.' }; else d[part].commands = d[part].commands.map(c => (c.name === name ? { name, ok: false, error: 'Denied.' } : c)); return shapeMap(d); };

test('the chart has the subscription, then the tenant, then the three portals with every portal page under its own portal', () => {
  const r = shapeMap(demoMap());
  const c = orgChart(r);
  assert.equal(c.subscription.count, 1);
  assert.match(c.subscription.items[0], /^Microsoft 365 E5: 7 of 10 licences in use$/);
  assert.equal(c.tenant.name, 'Contoso');
  assert.equal(c.tenant.count, r.rows.length);
  assert.ok(c.tenant.items.some(t => t === 'Default domain: contoso.com'));
  assert.deepEqual(c.portals.map(p => p.name), PORTAL_FAMILIES.map(f => f.name));
  // Every portal page appears once, under the portal its address belongs to, even when it holds nothing.
  const pages = c.portals.flatMap(p => p.pages.map(pg => [p.id, pg.key]));
  assert.deepEqual(pages.map(([, k]) => k).sort(), Object.keys(MAP_PORTALS).sort());
  for (const [fam, key] of pages) assert.ok(MAP_PORTALS[key].url.includes(PORTAL_FAMILIES.find(f => f.id === fam).host), key);
  assert.ok(c.portals[0].pages.some(pg => pg.count === 0), 'an empty page keeps its box');
  // Every policy object is in exactly one page box, the page of its kind.
  const placed = c.portals.flatMap(p => p.pages.flatMap(pg => pg.rows.map(i => [i, pg.key])));
  assert.equal(placed.length, r.rows.length);
  for (const [i, key] of placed) assert.equal(KINDS.find(k => k.id === r.rows[i].kind).portal, key);
  for (const p of c.portals) assert.equal(p.count, p.pages.reduce((n, pg) => n + pg.count, 0));
});

const failMany = (list, mutate) => {
  const d = structuredClone(demoMap());
  for (const [part, name] of list) {
    if (part === 'graph') d.graph[name] = { ok: false, message: 'Denied.' };
    else d[part].commands = d[part].commands.map(c => (c.name === name ? { name, ok: false, error: 'Denied.' } : c));
  }
  if (mutate) mutate(d);
  return orgChart(shapeMap(d));
};
const page = (c, key) => c.portals.flatMap(p => p.pages).find(pg => pg.key === key);
const portal = (c, id) => c.portals.find(p => p.id === id);
const PARTS = { exo: ['mailboxes', 'inactive', 'groupMailboxes', 'org', 'mrmPolicies', 'mrmTags'], ipps: ['policies', 'rules', 'appPolicies', 'appRules', 'labels', 'scopes', 'caseHolds', 'caseHoldRules', 'cases', 'premiumCases'], graph: ['groupExpiry', 'organization', 'skus'] };
const ALL = Object.entries(PARTS).flatMap(([part, names]) => names.map(n => [part, n]));

test('the front of a box: number, flag and words for each state', () => {
  assert.deepEqual(chartFront(11, 'read'), { shown: '11', flag: '', words: '11 items' });
  assert.deepEqual(chartFront(0, 'read'), { shown: '0', flag: '', words: '0 items' });
  assert.deepEqual(chartFront(11, 'partial'), { shown: '11+', flag: 'Some not read', words: 'at least 11 items, some not read' });
  assert.deepEqual(chartFront(0, 'notRead'), { shown: '?', flag: 'Not read', words: 'not read: the number is unknown' });
  assert.deepEqual(chartFront(null, 'notRead', ['subscription', 'subscriptions']).shown, '?');
  assert.deepEqual(chartFront(0, 'viewOnly'), { shown: '—', flag: 'View only', words: 'view only: no policies are changed here' });
  assert.equal(chartFront(1, 'read', ['subscription', 'subscriptions']).words, '1 subscription');
});

test('with every read working, every box is read and the view-only pages show a dash', () => {
  const c = orgChart(shapeMap(demoMap()));
  assert.equal(c.subscription.state, 'read');
  assert.equal(c.tenant.state, 'read');
  assert.equal(c.tenant.nameNotRead, false);
  for (const p of c.portals) {
    assert.equal(p.state, 'read', p.id);
    for (const pg of p.pages) assert.equal(pg.state, ['policyLookup', 'holdReport'].includes(pg.key) ? 'viewOnly' : 'read', pg.key);
  }
  // A real 0 stays 0 with no flag.
  assert.equal(page(c, 'adaptiveScopes').count, 0);
  assert.equal(chartFront(0, page(c, 'adaptiveScopes').state).shown, '0');
});

test('each read failing alone marks exactly its page Not read or Some not read, and its portal and the tenant Some not read', () => {
  const PAGE_OF = { policies: ['retention', 'labelPolicies'], rules: ['retention', 'labelPolicies'], appPolicies: ['retention'], appRules: [], labels: ['labels'], scopes: ['adaptiveScopes'], cases: ['cases'], premiumCases: ['cases'], caseHolds: ['cases'], caseHoldRules: [], mailboxes: ['mailboxes'], inactive: ['mailboxes'], groupMailboxes: ['mailboxes'], org: ['mailboxes'], mrmPolicies: ['mrm'], mrmTags: ['mrmTags'], groupExpiry: ['groupExpiry'] };
  for (const [part, name] of ALL) {
    const c = failMany([[part, name]]);
    if (name === 'skus') { assert.equal(c.subscription.state, 'notRead'); assert.equal(c.subscription.count, null); assert.equal(c.subscription.notReadWhy, 'Denied.'); assert.equal(c.tenant.state, 'read'); continue; }
    if (name === 'organization') { assert.equal(c.tenant.nameNotRead, true); assert.equal(c.tenant.name, ''); assert.equal(c.tenant.state, 'read', 'the policy count is still fully read'); assert.equal(c.subscription.state, 'read'); continue; }
    const hit = PAGE_OF[name];
    const base = orgChart(shapeMap(demoMap()));
    for (const pg of c.portals.flatMap(p => p.pages)) {
      if (!hit.includes(pg.key)) {
        assert.ok(['read', 'viewOnly'].includes(pg.state), `${name} -> ${pg.key} ${pg.state}`);
        // Every other page keeps its count and its rows (no false 0 from a row whose detail was not read).
        assert.equal(pg.count, page(base, pg.key).count, `${name} -> ${pg.key} count`);
        assert.equal(pg.rows.length, page(base, pg.key).rows.length, `${name} -> ${pg.key} rows`);
        continue;
      }
      assert.ok(['notRead', 'partial'].includes(pg.state), `${name} -> ${pg.key}`);
      assert.ok(pg.notRead.includes(name), `${name} -> ${pg.key} lists it`);
      const f = chartFront(pg.count, pg.state);
      assert.ok(f.shown === '?' || /^[1-9]\d*\+$/.test(f.shown), `${name} -> ${pg.key}: front ${f.shown}`);
      assert.ok(f.flag, `${name} -> ${pg.key} has a flag`);
      assert.notEqual(f.shown, '0');
    }
    if (!hit.length) { for (const p of c.portals) assert.equal(p.state, 'read', `${name} only adds details: ${p.id}`); assert.equal(c.tenant.state, 'read'); continue; }
    for (const p of c.portals) assert.ok(['?', `${p.count}`].includes(chartFront(p.count, p.state).shown) || /^[1-9]\d*\+$/.test(chartFront(p.count, p.state).shown), `${name} -> portal ${p.id} never 0+`);
    const fam = c.portals.find(p => p.pages.some(pg => hit.includes(pg.key)));
    assert.notEqual(fam.state, 'read', `${name} -> portal ${fam.id}`);
    assert.notEqual(c.tenant.state, 'read', `${name} -> tenant`);
    assert.ok(chartFront(c.tenant.count, c.tenant.state).flag, `${name} -> tenant flag`);
  }
});

test('a single-read page that fails is "?", and a page with one of several reads failing is "N+"', () => {
  const scopes = failMany([['ipps', 'scopes']]);
  assert.equal(page(scopes, 'adaptiveScopes').state, 'notRead');
  assert.equal(chartFront(page(scopes, 'adaptiveScopes').count, 'notRead').shown, '?');
  const mrm = failMany([['exo', 'mrmTags']]);
  assert.equal(page(mrm, 'mrmTags').state, 'notRead');
  assert.equal(portal(mrm, 'purview').state, 'partial');
  const cases = failMany([['ipps', 'premiumCases']]);
  const pg = page(cases, 'cases');
  assert.equal(pg.state, 'partial');
  assert.equal(chartFront(pg.count, pg.state).shown, `${pg.count}+`);
  assert.equal(chartFront(pg.count, pg.state).words, `at least ${pg.count} ${pg.count === 1 ? 'item' : 'items'}, some not read`);
});

test('when the rule read fails the retention page is "?", because label policies would be counted as retention policies', () => {
  const c = failMany([['ipps', 'rules']]);
  assert.equal(page(c, 'retention').state, 'notRead');
  assert.equal(chartFront(page(c, 'retention').count, 'notRead').shown, '?');
});

test('all four mailbox reads failing: Mailboxes is "?" and the Litigation hold "Not read" row is not counted', () => {
  const c = failMany([['exo', 'mailboxes'], ['exo', 'inactive'], ['exo', 'groupMailboxes'], ['exo', 'org']]);
  const pg = page(c, 'mailboxes');
  assert.equal(pg.state, 'notRead');
  assert.equal(pg.count, 0, 'the Litigation hold row that only says Not read is not a policy object');
  assert.equal(portal(c, 'exchange').state, 'notRead');
  assert.equal(chartFront(portal(c, 'exchange').count, 'notRead').shown, '?');
  // Just the mailbox read failing: the Litigation hold row says Not read and is still not counted.
  const one = failMany([['exo', 'mailboxes']]);
  const r = shapeMap((() => { const d = structuredClone(demoMap()); d.exo.commands = d.exo.commands.map(x => (x.name === 'mailboxes' ? { name: 'mailboxes', ok: false, error: 'Denied.' } : x)); return d; })());
  const lit = r.rows.filter(x => /^not read/i.test(String(x.status || '')));
  assert.ok(lit.length >= 1, 'the Litigation hold row is there, saying Not read');
  for (const x of lit) assert.ok(!page(one, 'mailboxes').rows.includes(r.rows.indexOf(x)));
});

test('Purview not connected: every Purview page that changes policies is "?", and the tenant is Some not read', () => {
  const c = failMany([], d => { d.ipps = { ok: false, message: 'Not connected.' }; });
  const purview = portal(c, 'purview');
  for (const pg of purview.pages) {
    if (['policyLookup', 'holdReport'].includes(pg.key)) { assert.equal(pg.state, 'viewOnly'); continue; }
    if (['mrm', 'mrmTags'].includes(pg.key)) { assert.equal(pg.state, 'read', pg.key); continue; }
    assert.equal(pg.state, 'notRead', pg.key);
  }
  assert.equal(purview.state, 'partial');
  assert.equal(portal(c, 'exchange').state, 'read');
  assert.equal(c.tenant.state, 'partial');
});

test('every read failing: every box shows "?" or a dash, and no box shows a number', () => {
  const c = failMany(ALL);
  assert.equal(c.subscription.state, 'notRead');
  assert.equal(c.tenant.state, 'notRead');
  assert.equal(c.tenant.nameNotRead, true);
  assert.equal(chartFront(c.tenant.count, c.tenant.state).shown, '?');
  for (const p of c.portals) {
    assert.equal(p.state, 'notRead', p.id);
    for (const pg of p.pages) assert.ok(['?', '—'].includes(chartFront(pg.count, pg.state).shown), pg.key);
  }
});

test('labels that were read count even when their publishing policies are unknown', () => {
  for (const name of ['policies', 'rules']) {
    const c = failMany([['ipps', name]]);
    const labels = page(c, 'labels');
    assert.equal(labels.state, 'read', name);
    assert.equal(labels.count, 2, `${name}: Retention labels keeps both labels`);
    assert.equal(labels.rows.length, 2);
    assert.equal(page(c, 'labelPolicies').state, 'notRead', `${name}: Label policies needs both reads, so it is ?`);
  }
});

test('no box ever shows 0+: a partly read total of nothing is ?', () => {
  const combos = [[['ipps', 'caseHolds']], [['ipps', 'caseHolds'], ['ipps', 'cases'], ['ipps', 'caseHoldRules']], [['ipps', 'policies']], [['exo', 'mailboxes']], [['exo', 'mailboxes'], ['exo', 'inactive']], [['ipps', 'policies'], ['ipps', 'appPolicies']]];
  for (const list of combos) {
    const c = failMany(list);
    const all = [c.tenant, ...c.portals, ...c.portals.flatMap(p => p.pages)];
    for (const b of all) assert.notEqual(chartFront(b.count, b.state).shown, '0+', `${JSON.stringify(list)} -> ${b.key || b.id || 'tenant'}`);
  }
  assert.equal(page(failMany([['ipps', 'caseHolds']]), 'cases').state, 'notRead', 'holds all come from caseHolds');
  assert.equal(page(failMany([['exo', 'mailboxes']]), 'mailboxes').state, 'notRead', 'only the Litigation row, which is not counted');
});

test('reads that only add details (appRules, caseHoldRules) leave the counts complete', () => {
  assert.equal(page(failMany([['ipps', 'appRules']]), 'retention').state, 'read');
  assert.equal(page(failMany([['ipps', 'caseHoldRules']]), 'cases').state, 'read');
});

test('an organization read that returns nothing says so, not a failure', () => {
  const c = failMany([], d => { d.graph.organization = { ok: true, value: [] }; });
  assert.equal(c.tenant.nameNotRead, true);
  assert.match(c.tenant.notReadWhy, /returned nothing/);
});

test('the Read every policy result re-renders only while this page is still showing', () => {
  assert.match(read('public/retention-map-page.js'), /if \(ctx\.current\(\) === page\) rerender\(\);/);
});

test('leaving during a read: coming back early still shows the results; staying away starts collapsed', async () => {
  // Runs the real page module against a tiny fake ctx and DOM, with a read that finishes later.
  const nodes = [];
  const mk = (tag, attrs = {}, ...kids) => {
    const n = { tag, attrs, kids: kids.flat().filter(k => k !== null && k !== undefined && k !== ''), classList: { _s: new Set(String(attrs.class || '').split(' ').filter(Boolean)), toggle(c, on) { if (on) this._s.add(c); else this._s.delete(c); }, contains(c) { return this._s.has(c); } }, listeners: {}, setAttribute(k, v) { this.attrs[k] = v; }, getAttribute(k) { return this.attrs[k]; }, addEventListener(t, f) { this.listeners[t] = f; }, append(...k) { this.kids.push(...k.flat().filter(Boolean)); }, replaceChildren(...k) { this.kids = k.flat().filter(Boolean); } };
    if (attrs.onclick) n.listeners.click = attrs.onclick;
    nodes.push(n);
    return n;
  };
  let finish;
  globalThis.fetch = () => new Promise(res => { finish = () => res({ json: async () => ({ ok: true, report: shapeMap(demoMap()) }) }); });
  // The page imports /lib/... (a browser path), so point that at the file before loading it.
  const src = read('public/retention-map-page.js').replace(/from '\/lib\//g, `from '${new URL('../lib/', import.meta.url).href}`);
  const { renderRetentionMap } = await import(`data:text/javascript,${encodeURIComponent(src)}`);
  let current = 'retention-map';
  let renders = 0;
  const ctx = {
    el: mk, panel: (...k) => mk('section', {}, ...k), h2: t => mk('h2', { text: t }), p: (t, c) => mk('p', { text: t, class: c }), note: t => mk('p', { text: t }),
    table: () => mk('table'), busy: async (b, label, fn) => fn(), flash: () => {}, callout: () => mk('div'), denied: () => null, portals: () => mk('div'), openDetails: () => {},
    pageEl: mk('main'), demo: true, current: () => current, rerender: () => { renders++; if (current === 'retention-map') renderRetentionMap(ctx); },
  };
  const findBtn = re => nodes.filter(n => n.tag === 'button' && re.test(String(n.attrs.text || ''))).pop();
  renderRetentionMap(ctx);
  const started = findBtn(/^Read every policy/).listeners.click({ currentTarget: findBtn(/^Read every policy/) });
  current = 'holds';               // leave
  current = 'retention-map';       // come back before the read finishes
  renderRetentionMap(ctx);
  finish();
  await started;
  await new Promise(r => setTimeout(r, 0));
  assert.equal(renders, 1, 'the page redraws with the results');
  assert.ok(nodes.some(n => String(n.attrs.class || '').includes('oc-tree')), 'the org chart is drawn');
  // Stay away until the read finishes: nothing is redrawn, and the next visit starts collapsed.
  const again = findBtn(/^Read every policy again/);
  const second = again.listeners.click({ currentTarget: again });
  current = 'holds';
  finish();
  await second;
  await new Promise(r => setTimeout(r, 0));
  assert.equal(renders, 1, 'no redraw while another page is open');
  current = 'retention-map';
  nodes.length = 0;
  renderRetentionMap(ctx);
  const boxes = nodes.filter(n => n.classList.contains('oc-box'));
  assert.ok(boxes.length > 0);
  assert.ok(boxes.every(b => b.classList.contains('folded')), 'every box starts collapsed');
  delete globalThis.fetch;
});

test('the portal row only names each portal, and Purview pages sit three across', () => {
  assert.deepEqual(PORTAL_FAMILIES.map(f => f.title), ['Microsoft Purview Portal', 'Exchange Admin Center', 'Microsoft Entra Admin Center']);
  assert.deepEqual(PORTAL_FAMILIES.filter(f => f.wide).map(f => f.id), ['purview']);
  const page = read('public/retention-map-page.js');
  const col = page.slice(page.indexOf('const portalCol'), page.indexOf('const tree'));
  assert.match(col, /class: 'oc-portal-head', role: 'heading', 'aria-level': '3', text: f\.title/);
  assert.doesNotMatch(col, /box\(|tg-count|chartFront|mp-flag/, 'no count, flag or box on the portal row');
  const css = read('public/styles.css');
  assert.match(col, /f\.wide \? wideStacks\(f\.pages\)/);
  assert.match(page, /\[0, 1, 2\]\.map\(i => pages\.slice\(i \* per, \(i \+ 1\) \* per\)\)/, 'three columns, pages kept in order');
  assert.match(css, /\.oc-subs\{position:relative;display:flex/);
  assert.match(css, /@media \(max-width:720px\)\{[\s\S]*\.oc-subs\{flex-direction:column/);
});

test('the page builds each container like a NextHop topology box, collapsed by default, with busy feedback on Expand all', () => {
  const page = read('public/retention-map-page.js');
  for (const cls of ['tg-box', 'tg-head', 'tg-chev', 'tg-count', 'tg-title', 'tg-body', 'tg-items']) assert.match(page, new RegExp(`'${cls}|${cls}[ '\`$]`), cls);
  assert.match(page, /set\(view\.openBoxes\.has\(key\)\)/, 'boxes start folded unless opened on this visit');
  assert.match(page, /if \(!view\.keepOpen\) view\.openBoxes\.clear\(\);/, 'leaving the page forgets which boxes were open');
  assert.equal(page.match(/ctx\.rerender\(\)/g).length, 1, 'the page re-renders itself only through rerender(), which keeps boxes open');
  assert.match(page, /busy\(toggle, allOpen \? 'Collapsing…' : 'Expanding…'/);
  assert.match(page, /Org chart: subscription, tenant, portals/);
  assert.match(page, /chartFront\(count, state, noun\)/, 'the front comes from chartFront, so ? / N+ / — are tested');
  assert.match(page, /'aria-label', `\$\{title\}: \$\{front\.words\}/);
  assert.match(page, /counts the licensed subscriptions/);
  assert.doesNotMatch(page, /localStorage/);
  const css = read('public/styles.css');
  assert.match(css, /\.oc-tree\{/);
  assert.match(css, /\.oc-col::after\{/);
  assert.match(css, /@media \(max-width:720px\)\{[^}]*\.oc-tree\{min-width:0/);
  assert.match(css, /\.oc-col::before,\.oc-col::after\{display:none\}/);
});

test('the route reads the tenant and subscriptions with Graph GET only', () => {
  const server = read('server/index.mjs');
  assert.match(server, /graphList\(session\.graph\.access_token, '\/organization\?\$select=id,displayName,verifiedDomains'/);
  assert.match(server, /graphList\(session\.graph\.access_token, '\/subscribedSkus\?\$select=skuPartNumber,capabilityStatus,consumedUnits,prepaidUnits'/);
  assert.match(server, /notAuthorized\('skus'\)/);
  assert.match(server, /shapeMap\(\{ exo, ipps, graph: \{ groupExpiry, organization, skus \} \}\)/);
});

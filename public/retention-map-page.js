// Organization > Compliance > Retention and hold policies. One read-only list of every policy object that can keep, hold
// or delete data, what each one does, where it applies and how many mailboxes it touches. Select a row for the
// mailboxes by name, the rules behind it, which read it came from and where to change it.
import { KINDS, MAP_PORTALS, MAP_SOURCES, PRINCIPLES, mapCommands, orgChart, chartFront } from '/lib/retention-map.js';

const DASH = '—';
const AREA = { exo: 'Exchange Online PowerShell', ipps: 'Security & Compliance PowerShell', graph: 'Microsoft Graph' };
// openBoxes lasts only while the viewer stays on this page: a render that is not one of this page's own (keepOpen) is a new
// visit, and every box starts collapsed again. Nothing is saved in the browser.
const view = { data: null, openBoxes: new Set(), keepOpen: false };

const getJson = url => fetch(url, { headers: { accept: 'application/json' } }).then(r => r.json());

export function renderRetentionMap(ctx) {
  const { el, panel, h2, p, note, table, busy, flash, callout, denied, openDetails, pageEl } = ctx;
  if (!view.keepOpen) view.openBoxes.clear();
  view.keepOpen = false;
  const page = ctx.current();
  const rerender = () => { view.keepOpen = true; ctx.rerender(); };
  const root = el('div', { class: 'stack' });
  pageEl.replaceChildren(root);
  const portalLink = pg => (pg ? { show: el('a', { class: 'obj-link', href: pg.url, target: '_blank', rel: 'noopener noreferrer', text: pg.name }), text: pg.name, sort: pg.name } : DASH);

  const runBody = el('div', { class: 'stack' });
  root.append(
    p('Every policy object that can keep, hold or delete data in the tenant, in one list: Purview retention policies and labels, eDiscovery holds, litigation hold, Exchange MRM retention policies and tags, the mailbox settings that pause or shorten retention, and the Microsoft 365 group expiration policy. For each one: what it does, where it applies and how many mailboxes it touches. Ex360 only reads.'),
    panel(h2('Read every retention and hold policy'), runBody));
  const status = el('div', { class: 'stack', role: 'status', 'aria-live': 'polite' });
  const run = el('button', { class: 'btn primary', type: 'button', text: view.data ? 'Read every policy again' : 'Read every policy', onclick: e => busy(e.currentTarget, 'Reading every policy…', async () => {
    status.replaceChildren(el('p', { class: 'loading', text: 'Reading Purview policies, labels and holds, every mailbox and the MRM policies. About a minute; longer on a big tenant.' }));
    view.data = await getJson(`/api/retention-map${ctx.demo ? '?demo=1' : ''}`).catch(err => ({ ok: false, message: String(err.message || err) }));
    // Redraw if this page is open when the read finishes, even if the viewer left and came back. If another page is
    // open, do nothing: the next visit starts with every box collapsed.
    if (ctx.current() === page) rerender();
  }) });
  runBody.append(el('div', { class: 'row' }, run), status, el('h3', { text: 'What it runs (all reads)' }), el('pre', { class: 'report-pre', text: mapCommands().join('\n') }));

  const data = view.data;
  if (!data) { status.replaceChildren(note('No list yet. Select Read every policy.')); appendStatic(); return; }
  const block = denied(data);
  if (data.ok === false || block) {
    status.replaceChildren(callout(block || { label: data.label || 'The read did not run', message: data.message || 'Exchange Online PowerShell did not return a result.', authorized: true }));
    appendStatic();
    return;
  }
  const r = data.report;
  const failed = r.reads.filter(x => !x.ok);
  status.replaceChildren(...[
    data.source === 'demo' ? note('Demo data (fictional Contoso), not your tenant.') : null,
    p(`${r.rows.length} policy object${r.rows.length === 1 ? '' : 's'} across ${r.mailboxCount == null ? 'mailboxes not read' : `${r.mailboxCount} mailbox${r.mailboxCount === 1 ? '' : 'es'}`} and ${r.groupCount == null ? 'group mailboxes not read' : `${r.groupCount} group mailbox${r.groupCount === 1 ? '' : 'es'}`}${data.seconds != null ? `, read in ${data.seconds} seconds` : ''}.`),
    r.reads.some(x => !x.ok) ? note('Not read means the value is unknown, not None or 0. Before you remove or change any hold or policy, check it in Purview (or in Exchange for litigation hold and mailbox settings).') : null,
    data.compliance && data.compliance !== true ? callout({ label: data.compliance.label || 'Purview not read', message: data.compliance.message || 'Purview policies are not listed.', authorized: data.compliance.authorized !== false }) : null,
    failed.length ? callout({ label: `${failed.length} read${failed.length === 1 ? '' : 's'} failed`, message: failed.map(f => `${MAP_SOURCES.find(s => s.id === f.id)?.command || f.id}: ${f.error}`).join(' | '), authorized: true }) : null,
  ].filter(Boolean));

  root.append(chartPane(r));

  const listPane = panel(h2(`Every policy that keeps, holds or deletes data: ${r.rows.length}`));
  listPane.append(p('Impacted counts mailboxes from the mailboxes themselves (the hold GUIDs on each mailbox and the organization-wide holds), so exclusions are counted the way Exchange applies them. Select a row for the mailboxes by name and where to change it.', 'muted'));
  listPane.append(table(['Name', 'Type', 'Status', 'What it does', 'Applies to', 'Impacted', 'Preservation Lock'], r.rows.map(x => [
    x.name, x.kindName, x.status || DASH, x.action || DASH, x.appliesTo || DASH,
    x.impactedCount == null ? (x.impacted || DASH) : { show: x.impacted, text: x.impacted, sort: x.impactedCount }, x.locked ? 'Yes' : 'No',
  ]), { countLabel: ['policy object', 'policy objects'], onRowClick: i => openRow(r.rows[i]) }));
  root.append(listPane);

  const covPane = panel(h2('Where each location is covered'));
  covPane.append(p('Purview retention policies that are on, by location. Policies that are off are left out. Label policies are listed apart: publishing a label keeps nothing until an item carries it. A location with no retention policy can still be kept by a retention label on an item, an eDiscovery hold or litigation hold, so check those rows above before deciding anything is unprotected.', 'muted'));
  if (r.coverage.some(c => c.notRead)) covPane.append(callout({ label: 'Not read', message: 'The Purview policy or rule read did not run or failed, so coverage is unknown. Not read does not mean None.', authorized: true }));
  else if (r.coverage.some(c => c.unverified)) covPane.append(callout({ label: 'Locations unverified', message: `Microsoft refused the read with -DistributionDetail for: ${r.unverified.join(', ')}. Those policies' locations may be incomplete; check them in Purview.`, authorized: true }));
  const cell = (c, names) => (c.notRead ? 'Not read' : names.join(', ') || 'None');
  covPane.append(table(['Location', 'Retention policies', 'Organization-wide', 'Label policies published here'], r.coverage.map(c => [c.location, cell(c, c.policies), cell(c, c.all), cell(c, c.labels)]), { countLabel: ['location', 'locations'] }));
  root.append(covPane);

  appendStatic(r);

  // ---------------------------------------------------------------- Org chart
  // Subscriptions, then the tenant, then each portal, then each portal page with every policy object changed there.
  // Each container is built like a NextHop topology box: the count on its front, the title, a chevron; collapsed
  // by default, select the front to list what it holds. Boxes you open stay open while you stay on this page.
  function chartPane(report) {
    const chart = orgChart(report);
    const keys = [];
    const box = (key, title, count, state, fill, extra = '', noun) => {
      keys.push(key);
      const front = chartFront(count, state, noun);
      const unknown = state === 'notRead' || state === 'viewOnly';
      const head = el('button', { class: 'tg-head', type: 'button', 'aria-expanded': 'false' },
        el('span', { class: 'tg-chev', 'aria-hidden': 'true' }),
        el('span', { class: `tg-count${unknown || !count ? ' zero' : ''}`, text: front.shown, 'aria-hidden': 'true' }),
        el('span', { class: 'tg-title', text: title }));
      const body = el('div', { class: 'tg-body' });
      fill(body);
      const node = el('div', { class: `tg-box oc-box ${extra}${state === 'read' && !count ? ' empty' : ''}${state === 'notRead' || state === 'partial' ? ' shown-only' : ''}`, 'data-state': state },
        head, front.flag ? el('span', { class: `mp-flag${state === 'viewOnly' ? '' : ' warn'} tg-flag`, text: front.flag }) : '', body);
      const set = open => {
        node.classList.toggle('folded', !open);
        head.setAttribute('aria-expanded', String(open));
        head.title = `${open ? 'Hide' : 'Show'} what ${title} holds`;
        head.setAttribute('aria-label', `${title}: ${front.words}. ${open ? 'Hide' : 'Show'} them`);
      };
      head.addEventListener('click', () => {
        const open = node.classList.contains('folded');
        if (open) view.openBoxes.add(key); else view.openBoxes.delete(key);
        set(open);
      });
      set(view.openBoxes.has(key));
      return node;
    };
    const lines = items => (items.length ? el('ul', { class: 'tg-items' }, ...items.map(t => el('li', { text: t }))) : el('p', { class: 'tg-none', text: 'Nothing returned' }));
    const portalA = (url, text) => el('a', { class: 'obj-link', href: url, target: '_blank', rel: 'noopener noreferrer', text });
    const objects = n => `${n} policy object${n === 1 ? '' : 's'}`;

    const sub = chart.subscription;
    const subBox = box('sub', 'Subscription', sub.count, sub.state, b => b.append(
      sub.state === 'notRead' ? el('p', { class: 'tg-none', text: `Not read: ${sub.notReadWhy}` }) : lines(sub.items),
      el('p', { class: 'tg-none', text: 'The number on this box counts the licensed subscriptions (SKUs) in the tenant, not policies.' })), 'oc-top', ['subscription', 'subscriptions']);
    const ten = chart.tenant;
    const tenBox = box('tenant', ten.name ? `Tenant: ${ten.name}` : 'Tenant', ten.count, ten.state, b => b.append(
      ten.nameNotRead ? el('p', { class: 'tg-none', text: `Tenant name and domains not read: ${ten.notReadWhy}` }) : lines(ten.items),
      el('p', { class: 'tg-none', text: ten.state === 'read' ? `${objects(ten.count)} in this tenant, under the portals below.` : ten.state === 'partial' ? `At least ${objects(ten.count)} in this tenant; some reads failed, so more may exist.` : 'Policy objects not read: reads failed and nothing was found, so the number is unknown.' })), 'oc-top', ['policy object', 'policy objects']);
    const pageBox = pg => box(`page:${pg.key}`, pg.name, pg.count, pg.state, b => {
      if (pg.state === 'viewOnly') b.append(el('p', { class: 'tg-none', text: 'Shows these policies; nothing is changed here.' }));
      if (pg.state === 'notRead') b.append(el('p', { class: 'tg-none', text: `Not read, so the number is unknown: ${pg.notReadWhy.join(' | ')}` }));
      if (pg.state === 'notRead' && pg.count) b.append(el('p', { class: 'tg-none', text: pg.key === 'retention' ? 'Read, but the rule read failed, so these may be retention or label policies:' : 'Read so far (the full list is unknown):' }));
      if (pg.state !== 'viewOnly' && pg.count) {
        b.append(el('ul', { class: 'tg-items' }, ...pg.rows.map(i => {
          const x = report.rows[i];
          const open = el('button', { class: 'oc-item', type: 'button', text: `${x.name}${x.status ? ` (${x.status})` : ''}`, title: `Show ${x.name}` });
          open.addEventListener('click', () => { openRow(x); flash(open, 'Opened'); });
          return el('li', {}, open);
        })));
      } else if (pg.state === 'read') b.append(el('p', { class: 'tg-none', text: 'None in this tenant.' }));
      if (pg.state === 'partial') b.append(el('p', { class: 'tg-none', text: `Some reads failed, so more may exist: ${pg.notReadWhy.join(' | ')}` }));
      b.append(el('p', { class: 'tg-none' }, portalA(pg.url, 'Open this page'), pg.checked ? '' : ' (address from Microsoft Learn, not opened live)'));
    }, '', ['policy object', 'policy objects']);
    // Purview's pages, in order, split into three columns side by side, each a stack joined to one bar under the name.
    const wideStacks = pages => {
      const per = Math.ceil(pages.length / 3);
      const cols = [0, 1, 2].map(i => pages.slice(i * per, (i + 1) * per)).filter(c => c.length);
      return el('ol', { class: 'oc-subs' }, ...cols.map(c => el('li', { class: 'oc-sub' }, el('ol', { class: 'oc-stack' }, ...c.map(pg => el('li', {}, pageBox(pg)))))));
    };
    // The portal row only names each portal (owner's ask, 2026-11-30): no count, no flag, nothing to open. The counts
    // and the Not read / Some not read flags are on the page boxes under it and on the Tenant total.
    const portalCol = f => el('li', { class: `oc-col${f.wide ? ' oc-wide' : ''}` },
      el('div', { class: 'oc-portal-head', role: 'heading', 'aria-level': '3', text: f.title }),
      f.wide ? wideStacks(f.pages) : el('ol', { class: 'oc-stack' }, ...f.pages.map(pg => el('li', {}, pageBox(pg)))));

    const tree = el('div', { class: 'oc-tree' },
      subBox, el('span', { class: 'oc-v', 'aria-hidden': 'true' }), tenBox, el('span', { class: 'oc-v', 'aria-hidden': 'true' }),
      el('ol', { class: 'oc-row' }, ...chart.portals.map(portalCol)));
    const allOpen = keys.every(k => view.openBoxes.has(k));
    const toggle = el('button', { class: 'btn', type: 'button', text: allOpen ? 'Collapse all boxes' : 'Expand all boxes' });
    toggle.addEventListener('click', () => busy(toggle, allOpen ? 'Collapsing…' : 'Expanding…', async () => {
      for (const k of keys) { if (allOpen) view.openBoxes.delete(k); else view.openBoxes.add(k); }
      await new Promise(resolve => setTimeout(resolve, 150));
      rerender();
    }));
    return panel(h2('Org chart: subscription, tenant, portals'),
      p('The subscription at the top, the tenant under it, then each portal name and every page in it where these policies are changed. The portal row only names each portal. The Subscription box counts licensed subscriptions; the Tenant and page boxes count the policy objects they hold. "?" means its read failed, so the number is unknown, not 0; "N+" means at least N, because some reads failed; "—" marks a page that only shows policies. Every box starts collapsed: select its front to list what it holds, then select a policy for its details.', 'muted'),
      el('div', { class: 'row' }, toggle),
      el('div', { class: 'mp-scroll' }, tree));
  }

  function openRow(x) {
    const kind = KINDS.find(k => k.id === x.kind);
    const facts = [
      ['Type', x.kindName], ['Status', x.status || DASH], ['What it does', x.action || DASH], ['Applies to', x.appliesTo || DASH],
      ['Impacted', x.impacted || DASH], ['Preservation Lock', x.locked ? 'Yes: it cannot be turned off or shortened' : 'No'], ['Came from', x.source || DASH],
    ];
    openDetails(x.name,
      p(kind?.does || ''),
      table(['Setting', 'Value'], facts, { countLabel: ['setting', 'settings'] }),
      x.impactedNames?.length ? el('h3', { text: `Mailboxes it touches: ${x.impactedNames.length}` }) : null,
      x.impactedNames?.length ? table(['Mailbox'], x.impactedNames.map(n => [n]), { countLabel: ['mailbox', 'mailboxes'] }) : null,
      x.excludedNames?.length ? el('h3', { text: `Excluded: ${x.excludedNames.length}` }) : null,
      x.excludedNames?.length ? table(['Mailbox'], x.excludedNames.map(n => [n]), { countLabel: ['mailbox', 'mailboxes'] }) : null,
      x.locations?.length ? el('h3', { text: 'Locations' }) : null,
      x.locations?.length ? table(['Location', 'Included', 'Excluded'], x.locations.map(l => [l.words, l.all ? 'All' : l.items.join(', ') || DASH, l.exceptions.join(', ') || DASH]), { countLabel: ['location', 'locations'] }) : null,
      x.tags?.length ? el('h3', { text: 'Tags in this policy' }) : null,
      x.tags?.length ? table(['Tag'], x.tags.map(t => [t]), { countLabel: ['tag', 'tags'] }) : null,
      x.portal ? el('p', {}, el('a', { class: 'obj-link', href: x.portal.url, target: '_blank', rel: 'noopener noreferrer', text: `Change it in ${x.portal.name}` })) : null,
      x.portal && !x.portal.checked ? note('That portal page was not opened live: its location is from Microsoft Learn (unconfirmed).') : null);
  }

  function appendStatic(report) {
    const kinds = panel(h2('Kinds of policy and what each can do to data'));
    kinds.append(table(['Type', 'What it can do', 'Change it in', 'Checked'], KINDS.map(k => [k.name, k.does, portalLink(MAP_PORTALS[k.portal]), MAP_PORTALS[k.portal]?.checked ? 'Opened live (look only)' : 'Not opened live: unconfirmed']), { countLabel: ['kind', 'kinds'] }));
    root.append(kinds);
    const rules = panel(h2('When more than one applies'));
    rules.append(p('How Microsoft 365 decides when several retention settings cover the same item (Microsoft Learn, "The principles of retention"; not tested live). Holds of any kind always win over deletes.', 'muted'));
    rules.append(table(['Rule', 'What it means'], PRINCIPLES, { countLabel: ['rule', 'rules'] }));
    root.append(rules);
    const where = panel(h2('Where this data lives'));
    const result = id => {
      if (!report) return 'Read every policy';
      const rd = report.reads.find(x => x.id === id);
      if (!rd) return 'Included in another read';
      return rd.ok ? `Read: ${rd.count} row${rd.count === 1 ? '' : 's'}` : `Failed: ${rd.error}`;
    };
    where.append(table(['Command or API', 'Read with', 'What it tells you', 'This run'], MAP_SOURCES.map(s => [s.command, AREA[s.read], s.tells, result(s.id)]), { countLabel: ['source', 'sources'] }));
    root.append(where);
    root.append(ctx.portals('retention-map'));
  }
}

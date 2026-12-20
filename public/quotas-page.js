// Organization > Mailboxes > Mailbox storage and quotas (one table: every store that can run out of space, from the
// latest saved run, with the trend from every saved run) and Weekly storage runs (run now, saved runs, the weekly
// schedule). Runs are files on the PC. Nothing here changes the tenant.
import { QUOTA_HEADERS, STATUS, STORES, READ_WORDS, AUTO_EXPANDING_LIMIT, DAYS, DAY_WORDS, mb, quotaMb, sizeWords, trendFor, weeksWords, timeWords } from '/lib/quotas.js';

const DASH = '—';
const getJson = url => fetch(url, { headers: { accept: 'application/json' } }).then(r => r.json());
const postJson = (url, body) => fetch(url, { method: 'POST', headers: { 'x-ex360-request': '1', 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) }).then(r => r.json());
const wait = ms => new Promise(r => setTimeout(r, ms));
const when = iso => {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return DASH;
  const d = new Date(t);
  return { show: d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }), text: d.toLocaleString(), sort: d.toISOString() };
};
const num = (n, words = n == null ? DASH : n.toLocaleString()) => (n == null ? DASH : { show: words, text: words, sort: n });
const quotaCell = q => { const v = quotaMb(q); return v == null ? DASH : v === 'Unlimited' ? { show: 'Unlimited', text: 'Unlimited', sort: Number.MAX_SAFE_INTEGER } : num(v); };
const pctWords = p => (p == null ? DASH : `${p >= 0.995 && p < 1 ? '99' : Math.round(p * 100)}%`);
const mbChange = b => (b == null ? DASH : num(Math.round(b / 1048576), `${b >= 0 ? '+' : ''}${Math.round(b / 1048576).toLocaleString()}`));
const view = { run: '' };

function statusTag(el, status) {
  const s = STATUS[status] || STATUS.unknown;
  return { show: el('span', { class: `report-tag ${s.tone}`, text: s.words }), text: s.words, sort: s.rank };
}

// ------------------------------------------------------------------ Mailbox storage and quotas
export function renderQuotas(ctx) {
  const { el, panel, h2, p, note, callout, table, openDetails, pageEl, portals } = ctx;
  const root = el('div', { class: 'stack' });
  pageEl.replaceChildren(root);
  const body = el('div', { class: 'stack' }, note('Loading the latest saved run…'));
  root.append(panel(h2('Mailbox storage and quotas'), body));
  root.append(portals('mailbox-usage'));
  load();

  async function load() {
    const q = new URLSearchParams();
    if (ctx.demo) q.set('demo', '1');
    if (view.run) q.set('run', view.run);
    const data = await getJson(`/api/quotas${q.size ? `?${q}` : ''}`).catch(err => ({ problem: String(err.message || err), runs: [] }));
    if (!pageEl.contains(body)) return;
    draw(data);
  }

  function draw(data) {
    const live = data.source !== 'demo';
    const run = data.run;
    const out = [];
    if (live && data.signedOut) { body.replaceChildren(note('Sign in to see mailbox sizes: saved runs hold mailbox names.')); return; }
    if (data.problem) out.push(callout({ label: 'Saved runs', message: data.problem, authorized: true }));
    if (!run) {
      out.push(note('No saved run yet. Open Weekly storage runs and select Run and save now, or wait for the weekly run.'), el('div', { class: 'row' }, el('a', { class: 'btn primary', href: '#mailbox-quota-runs', text: 'Open Weekly storage runs' })));
      body.replaceChildren(...out);
      return;
    }
    const runs = Array.isArray(data.runs) ? data.runs : [];
    const pick = el('select', { id: 'quota-run', 'aria-label': 'Saved run to show' }, ...runs.map(r => el('option', { value: r.name, text: when(r.at).text || r.name, ...(r.at === run.at ? { selected: '' } : {}) })));
    pick.addEventListener('change', () => { view.run = pick.value; body.replaceChildren(note('Loading that saved run…')); load(); });
    const c = run.counts || {};
    out.push(
      p('Recoverable Items holds deleted items and everything a hold keeps. Worst first. Select a row for its trend.', 'muted'),
      el('div', { class: 'row' }, el('label', { class: 'stack', for: 'quota-run' }, el('span', { text: 'Saved run' }), pick)),
      p(`Saved ${when(run.at).text}${run.by ? ` by ${run.by === 'you' ? 'a person' : run.by}` : ''}${run.account ? ` with ${run.account}` : ''}. ${c.mailboxes ?? 0} mailboxes, ${c.stores ?? 0} stores, ${c.problems ?? 0} at or over a quota tier${c.unknown ? `, ${c.unknown} not read` : ''}.${live ? '' : ' Demo data (fictional Contoso).'}`),
    );
    if (run.reads?.length) out.push(callout({ label: `${run.reads.length} read${run.reads.length === 1 ? '' : 's'} failed in this run: some mailboxes or sizes are missing`, message: run.reads.map(r => `${READ_WORDS[r.id] || r.id}: ${r.error}`).join(' | '), authorized: true }));
    if (data.historyProblem) out.push(callout({ label: 'Trend history', message: data.historyProblem, authorized: true }));
    const rows = Array.isArray(run.rows) ? run.rows : [];
    const trend = data.trend || {};
    const t = rows.map(r => trendFor(trend[r.key], { at: run.at, bytes: r.bytes, limit: r.limit }));
    out.push(rows.length ? table(QUOTA_HEADERS, rows.map((r, i) => [
      r.upn || r.email || DASH, r.name || DASH, r.type || DASH, r.storeWords || STORES[r.store] || r.store,
      num(r.items), num(mb(r.bytes)), quotaCell(r.warn), quotaCell(r.send), quotaCell(r.sendReceive), quotaCell(r.riQuota),
      r.autoExpanding ? { show: 'Auto-expanding (1.5 TB)', text: 'Auto-expanding (1.5 TB)', sort: AUTO_EXPANDING_LIMIT } : quotaCell(r.archiveQuota),
      r.pct == null ? DASH : { show: pctWords(r.pct), text: pctWords(r.pct), sort: r.pct }, statusTag(el, r.status), mbChange(t[i].change),
    ]), {
      countLabel: ['store', 'stores'],
      // Every column header's menu also lists that column's values to tick (owner, 2026-12-13).
      choices: QUOTA_HEADERS.map((_, i) => i),
      rowLabel: i => `Open ${rows[i].name} ${rows[i].storeWords}`,
      onRowClick: i => details(rows[i], t[i]),
    }) : note('This saved run has no mailboxes.'));
    out.push(note(`Sizes and quotas in MB (1 MB = 1,048,576 bytes), as in the Microsoft 365 admin center Mailbox usage report. % used is measured against the last tier: Prohibit send/receive quota for a mailbox, Recoverable Item Quota for Recoverable Items, the archive quota (1.5 TB when auto-expanding) for an archive. Change since last run compares with the saved run before this one.`));
    body.replaceChildren(...out);
  }

  function details(r, tr) {
    const facts = [
      ['Mailbox', `${r.name}${r.upn ? ` (${r.upn})` : ''}`], ['Recipient type', r.type], ['Store', r.storeWords], ['Quota status', (STATUS[r.status] || STATUS.unknown).words],
      ['Storage used', Number.isFinite(r.bytes) ? `${sizeWords(r.bytes)} (${mb(r.bytes).toLocaleString()} MB)` : `Not read${r.error ? `: ${r.error}` : ''}`],
      ['Item count', r.items == null ? DASH : r.items.toLocaleString()], ['% used', pctWords(r.pct)],
      ['Average growth per week', tr.perWeek == null ? 'Not enough saved runs yet' : `${tr.perWeek >= 0 ? '+' : ''}${Math.round(tr.perWeek / 1048576).toLocaleString()} MB`],
      ['Until full (estimate)', weeksWords(tr.weeksToFull)],
    ];
    if (r.store === 'recoverable' || r.store === 'archiveRecoverable') facts.push(['Why it matters', `At the Recoverable Item Quota, deleting stops working for the user and a hold can no longer keep new items.${r.onHold ? ' This mailbox is on hold: Exchange raises the quota to 100 GB, and auto-expanding archiving can add room.' : ''}`]);
    if (r.store === 'primary') facts.push(['Why it matters', 'At Prohibit send quota the user cannot send; at Prohibit send/receive quota mail sent to the mailbox is returned to the sender.']);
    if (r.store === 'archive') facts.push(['Why it matters', r.autoExpanding ? `Auto-expanding archive: past the archive quota Exchange adds auxiliary archives, up to 1.5 TB in all. Auxiliary archives: ${r.auxArchives == null ? `not read${r.auxError ? ` (${r.auxError})` : ''}` : r.auxArchives}. The size shown is the main archive only; auxiliary archive sizes are not read (not confirmed live).` : 'At the archive quota, retention policies and the user stop moving items into the archive.']);
    const points = (tr.points || []).slice().reverse();
    openDetails(`${r.name}: ${r.storeWords}`,
      table(['Setting', 'Value'], facts.map(([k, v]) => [k, v || DASH]), { countLabel: ['setting', 'settings'] }),
      el('h3', { text: `Trend: ${points.length} saved run${points.length === 1 ? '' : 's'}` }),
      points.length ? table(['Saved run', 'Storage used (MB)', '% used', 'Change (MB)'], points.map((pt, i) => {
        const older = points[i + 1];
        return [when(pt.at), num(mb(pt.bytes)), pt.limit ? { show: pctWords(pt.bytes / pt.limit), text: pctWords(pt.bytes / pt.limit), sort: pt.bytes / pt.limit } : DASH, older ? mbChange(pt.bytes - older.bytes) : DASH];
      }), { countLabel: ['run', 'runs'] }) : note('No sizes saved for this store yet.'));
  }
}

// ------------------------------------------------------------------ Weekly storage runs
export function renderQuotaRuns(ctx) {
  const { el, panel, h2, p, note, callout, table, busy, flash, pageEl, portals } = ctx;
  const root = el('div', { class: 'stack' });
  pageEl.replaceChildren(root);
  const body = el('div', { class: 'stack' }, note('Loading saved runs…'));
  const pane = panel(h2('Weekly storage runs'), body);
  root.append(pane);
  root.append(portals('mailbox-usage'));
  const demo = ctx.demo ? '?demo=1' : '';
  load();

  async function load() {
    const data = await getJson(`/api/quotas/runs${demo}`).catch(err => ({ problem: String(err.message || err), runs: [] }));
    if (!pageEl.contains(body)) return;
    draw(data);
  }

  function draw(data) {
    const live = data.source !== 'demo';
    const status = el('div', { class: 'stack', role: 'status', 'aria-live': 'polite' });
    const runNow = el('button', { class: 'btn primary', type: 'button', text: 'Run and save now', ...(live && !data.signedIn ? { disabled: '', title: 'Sign in first' } : {}), onclick: e => busy(e.currentTarget, 'Running the storage run…', async () => {
      if (!live) { status.replaceChildren(note('Demo: runs are not saved in demo mode.')); return; }
      const res = await postJson('/api/quotas/runs/start', {}).catch(err => ({ started: false, message: String(err.message || err) }));
      if (!res.started) status.replaceChildren(callout({ label: 'Not started', message: res.message || 'The run did not start.', authorized: true }));
      await follow(status);
    }) });
    body.replaceChildren(
      p('Each run reads the size and quotas of every mailbox, Recoverable Items folder and archive, and saves them as a file on this PC. The runs make the trend on Mailbox storage and quotas. Exchange 360 only reads the tenant.', 'muted'),
      el('div', { class: 'row' }, runNow),
      status,
      el('details', { class: 'fold' }, el('summary', { text: 'What a run reads (PowerShell, Get- only)' }), el('pre', { class: 'report-pre', text: (data.commands || []).join('\n') })),
      note(`Saved in ${data.folder || '%USERPROFILE%\\Ex360-snapshots\\quota-runs'} on this PC: one file per run, never changed afterwards, and history.jsonl, which each run only adds to.`),
    );
    if (live && data.signedOut) body.append(note('Sign in to run and to see saved runs: they hold mailbox names.'));
    if (data.problem) body.append(callout({ label: 'Saved runs folder', message: data.problem, authorized: true }));
    if (data.job?.state === 'running') { status.replaceChildren(note(`A run started by ${data.job.by === 'you' ? 'a person' : data.job.by} is running: ${data.job.step}`)); follow(status); }
    else if (data.job?.state === 'error') status.replaceChildren(callout({ label: 'The last run failed', message: data.job.message, authorized: true }));
    else if (data.job?.state === 'done') status.replaceChildren(note(data.job.message));
    body.append(scheduleBox(data));
    const runs = Array.isArray(data.runs) ? data.runs : [];
    body.append(el('h3', { text: `Saved runs: ${runs.length}` }));
    body.append(runs.length ? table(['When', 'File', 'Size (KB)'], runs.map(r => [when(r.at), r.name, num(Math.max(1, Math.round((r.bytes || 0) / 1024)))]), { countLabel: ['run', 'runs'] }) : note('No saved runs yet. Select Run and save now to save the first one.'));
    body.append(el('div', { class: 'row' }, el('a', { class: 'btn', href: '#mailbox-quotas', text: 'Open Mailbox storage and quotas' })));
  }

  async function follow(status) {
    for (let i = 0; i < 2160; i += 1) { // up to 3 hours
      const data = await getJson(`/api/quotas/runs${demo}`).catch(() => null);
      if (!pageEl.contains(body)) return;
      if (!data || data.job?.state !== 'running') { if (data) draw(data); return; }
      status.replaceChildren(note(`Running: ${data.job.step}. Started ${when(data.job.startedAt).text || ''}. You can leave this page; the run keeps going.`));
      await wait(5000);
    }
  }

  function scheduleBox(data) {
    const s = data.schedule || {};
    const enabled = el('input', { type: 'checkbox', id: 'quota-sched-on', ...(s.enabled ? { checked: '' } : {}) });
    const day = el('select', { id: 'quota-sched-day', 'aria-label': 'Day of the week' }, ...DAYS.map(d => el('option', { value: d, text: DAY_WORDS[d], ...(d === (s.day || 'Sat') ? { selected: '' } : {}) })));
    const time = el('input', { type: 'time', id: 'quota-sched-time', value: s.time || '18:00' });
    const zone = s.timeZone || 'America/Los_Angeles';
    const nextLine = el('div', { class: 'stack' }, p(`Next weekly run: ${data.next || 'Off'}`));
    const save = el('button', { class: 'btn primary', type: 'button', text: 'Save schedule', onclick: e => { const b = e.currentTarget; return busy(b, 'Saving the schedule…', async () => {
      if (data.source === 'demo') { flash(b, 'Demo: not saved'); return; }
      const res = await postJson('/api/quotas/schedule', { enabled: enabled.checked, day: day.value, time: time.value, timeZone: zone }).catch(err => ({ ok: false, message: String(err.message || err) }));
      if (!res.ok) { nextLine.replaceChildren(callout({ label: 'Not saved', message: res.message || 'The schedule was not saved.', authorized: true })); return; }
      flash(b, 'Saved');
      nextLine.replaceChildren(p(`Next weekly run: ${res.next}`));
    }); } });
    const last = data.state?.lastMessage ? note(`Last scheduled run${data.state.lastAt ? ` (${when(data.state.lastAt).text})` : ''}: ${data.state.lastMessage}`) : null;
    return el('div', { class: 'stack' },
      el('h3', { text: 'Schedule' }),
      el('label', { class: 'row', for: 'quota-sched-on' }, enabled, el('span', { text: 'Run every week' })),
      el('div', { class: 'row' },
        el('label', { class: 'stack', for: 'quota-sched-day' }, el('span', { text: 'Day' }), day),
        el('label', { class: 'stack', for: 'quota-sched-time' }, el('span', { text: `Time (${zone})` }), time)),
      el('div', { class: 'row' }, save),
      nextLine,
      ...(last ? [last] : []),
      note(`Set to ${DAY_WORDS[s.day || 'Sat']} at ${timeWords(s.time || '18:00')} Pacific unless changed here. The schedule runs inside Exchange 360 on this PC with the most recent sign-in, so it runs only while the container is running and someone is signed in. A rebuild or restart signs everyone out. If nobody is signed in at run time, the week is marked missed and the run starts at the next sign-in (any time the last saved run is more than 7 days old).`),
    );
  }
}

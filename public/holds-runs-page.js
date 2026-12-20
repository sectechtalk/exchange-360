// Holds and recovery > Saved runs and daily changes (decided 2026-11-30: "Baseline, daily diff, weekly full").
// Runs are saved as files on the PC. A daily run is compared with the last saved run and lists what changed and who
// changed it (unified audit log); a weekly full run re-reads every mailbox's Recoverable Items subfolders. The schedule
// runs inside Exchange 360 while it is running and someone is signed in. Nothing here changes the tenant.
import { runCountsWords, RUN_KINDS, REREAD_RULES, DAYS, DAY_WORDS, QUOTA_WARN, GROWTH_WARN } from '/lib/holds-runs.js';
import { historyCsv, NOT_RECORDED, AUDIT_MAX_DAYS } from '/lib/holds-history.js';

const DASH = '—';
const TONE = { high: ['high', 'HIGH'], medium: ['medium', 'CHECK'], info: ['info', 'INFO'] };
const state = { selected: '', run: null };

const getJson = url => fetch(url, { headers: { accept: 'application/json' } }).then(r => r.json());
const postJson = (url, body) => fetch(url, { method: 'POST', headers: { 'x-ex360-request': '1', 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) }).then(r => r.json());
const when = iso => {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return DASH;
  const d = new Date(t);
  return { show: d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }), text: d.toLocaleString(), sort: d.toISOString() };
};
const kb = n => (Number.isFinite(n) ? `${Math.max(1, Math.round(n / 1024)).toLocaleString()} KB` : DASH);
const wait = ms => new Promise(r => setTimeout(r, ms));

export function savedRunsPane(ctx) {
  const { el, panel, h2, p, note, table, busy, flash, callout, openDetails } = ctx;
  const body = el('div', { class: 'stack' });
  const pane = panel(h2('Saved runs and daily changes'), body);
  const tag = sev => { const [cls, words] = TONE[sev] || TONE.info; return { show: el('span', { class: `report-tag ${cls}`, text: words }), text: words, sort: ['high', 'medium', 'info'].indexOf(sev) }; };
  const demo = ctx.demo ? '?demo=1' : '';

  body.append(note('Loading saved runs…'));
  load();
  return pane;

  async function load() {
    const data = await getJson(`/api/holds/runs${demo}`).catch(err => ({ problem: String(err.message || err), runs: [] }));
    draw(data);
  }

  function draw(data) {
    const live = data.source !== 'demo';
    const status = el('div', { class: 'stack', role: 'status', 'aria-live': 'polite' });
    const runButton = (kind, label) => el('button', { class: kind === 'daily' ? 'btn primary' : 'btn', type: 'button', text: label, ...(live && !data.signedIn ? { disabled: '', title: 'Sign in first' } : {}), onclick: e => busy(e.currentTarget, kind === 'full' ? 'Running the full run…' : 'Running the daily run…', async () => {
      if (!live) { status.replaceChildren(note('Demo: runs are not saved in demo mode.')); return; }
      const res = await postJson('/api/holds/runs/start', { kind }).catch(err => ({ started: false, message: String(err.message || err) }));
      if (!res.started) status.replaceChildren(callout({ label: 'Not started', message: res.message || 'The run did not start.', authorized: true }));
      await follow(status);
    }) });
    body.replaceChildren(
      p('Run once to save a baseline. After that, each daily run reads every mailbox and hold again, compares them with the last saved run, and lists what changed and who changed it. The weekly full run also re-reads the Recoverable Items subfolders for every mailbox. Exchange 360 only reads the tenant; each run is a file on this PC.', 'muted'),
      table(['Run', 'What it reads', 'About how long (estimate)'], [
        [RUN_KINDS.daily, `Every mailbox and every hold, the Recoverable Items total for every mailbox, deleted users and groups, Purview policies, and the audit log since the last saved run. Subfolders only for mailboxes that need it: ${REREAD_RULES.join('; ')}.`, 'A few minutes for 2,200 mailboxes, plus about a second per mailbox re-read'],
        [RUN_KINDS.full, 'The same, plus the Recoverable Items subfolders for every mailbox (up to 10,000).', 'About a second per mailbox: around 40 minutes for 2,200'],
      ], { countLabel: ['kind', 'kinds'] }),
      el('div', { class: 'row' }, runButton('daily', 'Run and save: daily'), runButton('full', 'Run and save: weekly full')),
      status,
      note(`Saved in ${data.folder || '%USERPROFILE%\\Ex360-snapshots\\holds-runs'} on this PC.`),
    );
    if (live && data.signedOut) body.append(note('Sign in to see saved runs: they hold mailbox names, holds and audit entries.'));
    if (data.problem) body.append(callout({ label: 'Saved runs folder', message: data.problem, authorized: true }));
    if (data.job?.state === 'running') { status.replaceChildren(note(`A ${data.job.kind} run started by ${data.job.by === 'schedule' ? 'the schedule' : 'you'} is running: ${data.job.step}`)); follow(status); }
    else if (data.job?.state === 'error') status.replaceChildren(callout({ label: 'The last run failed', message: data.job.message, authorized: true }));
    else if (data.job?.state === 'done') status.replaceChildren(note(data.job.message));

    body.append(scheduleBox(data));

    body.append(el('h3', { text: `Saved runs: ${data.runs?.length || 0}` }));
    body.append(data.runs?.length ? table(['When', 'Kind', 'Size'], data.runs.map(r => [when(r.at), RUN_KINDS[r.kind] || r.kind, kb(r.bytes)]), {
      countLabel: ['run', 'runs'],
      onRowClick: async i => {
        const r = data.runs[i];
        if (!live) return showRun(data.latest);
        const got = await getJson(`/api/holds/runs/file?name=${encodeURIComponent(r.name)}`).catch(err => ({ ok: false, message: String(err.message || err) }));
        if (!got.ok) return openDetails('Saved run', callout({ label: 'Not read', message: got.message, authorized: true }));
        state.selected = r.name;
        state.run = got.run;
        changesBox.replaceChildren(...changes(got.run));
      },
    }) : note('No saved runs yet. Select Run and save: weekly full to save the baseline.'));
    const changesBox = el('div', { class: 'stack' });
    body.append(changesBox);
    const shown = state.run && data.runs?.some(r => r.name === state.selected) ? state.run : data.latest;
    if (shown) changesBox.replaceChildren(...changes(shown));
    function showRun(run) { changesBox.replaceChildren(...changes(run)); }
  }

  // Wait for the running job, then draw again with the new run.
  async function follow(status) {
    for (let i = 0; i < 2160; i += 1) { // up to 3 hours
      const data = await getJson(`/api/holds/runs${demo}`).catch(() => null);
      if (!pane.isConnected) return;
      if (!data || data.job?.state !== 'running') { if (data) { state.run = null; draw(data); } return; }
      status.replaceChildren(note(`Running (${data.job.kind}): ${data.job.step}. Started ${when(data.job.startedAt).text || ''}. You can leave this page; the run keeps going.`));
      await wait(5000);
    }
  }

  function scheduleBox(data) {
    const s = data.schedule || {};
    const box = el('div', { class: 'stack' });
    const enabled = el('input', { type: 'checkbox', id: 'holds-sched-on', ...(s.enabled ? { checked: '' } : {}) });
    const time = el('input', { type: 'time', id: 'holds-sched-time', value: s.time || '06:00' });
    const day = el('select', { id: 'holds-sched-day', 'aria-label': 'Weekly full run day' }, ...DAYS.map(d => el('option', { value: d, text: DAY_WORDS[d], ...(d === (s.fullDay || 'Sun') ? { selected: '' } : {}) })));
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || s.timeZone || 'UTC';
    const save = el('button', { class: 'btn', type: 'button', text: 'Save schedule', onclick: e => { const b = e.currentTarget; return busy(b, 'Saving the schedule…', async () => {
      if (data.source === 'demo') { flash(b, 'Demo: not saved'); return; }
      const res = await postJson('/api/holds/schedule', { enabled: enabled.checked, time: time.value, fullDay: day.value, timeZone: zone }).catch(err => ({ ok: false, message: String(err.message || err) }));
      if (!res.ok) { nextLine.replaceChildren(callout({ label: 'Not saved', message: res.message || 'The schedule was not saved.', authorized: true })); return; }
      flash(b, 'Saved');
      nextLine.replaceChildren(p(`Next run: ${res.next}`));
    }); } });
    const nextLine = el('div', { class: 'stack' }, p(`Next run: ${data.next || 'Off'}`));
    const last = data.state?.lastMessage ? note(`Last scheduled run${data.state.lastAt ? ` (${when(data.state.lastAt).text})` : ''}: ${data.state.lastMessage}`) : null;
    box.append(
      el('h3', { text: 'Schedule' }),
      el('label', { class: 'row', for: 'holds-sched-on' }, enabled, el('span', { text: 'Run every day (a weekly full run on the chosen day, a daily run on the others)' })),
      el('div', { class: 'row' },
        el('label', { class: 'stack', for: 'holds-sched-time' }, el('span', { text: `Time (${zone})` }), time),
        el('label', { class: 'stack', for: 'holds-sched-day' }, el('span', { text: 'Weekly full run on' }), day)),
      el('div', { class: 'row' }, save),
      nextLine,
      ...(last ? [last] : []),
      note('The schedule runs inside Exchange 360 with your sign-in, so it runs only while the container is running and you are signed in. A rebuild or restart signs you out; if nobody is signed in at run time, the day is marked missed. A full run also happens on any day when the last full run is more than 7 days old.'),
    );
    return box;
  }

  function changes(run) {
    if (!run) return [];
    const list = run.changes || [];
    const high = list.filter(c => c.severity === 'high').length;
    const out = [
      el('h3', { text: `Changes in the run of ${when(run.at).text || run.at}: ${list.length}` }),
      p(run.comparedWith ? `Compared with ${run.comparedWith}. ${high} high.` : 'First saved run (the baseline): only standing problems are listed, such as mailboxes near their Recoverable Items quota and deletions about to expire.', 'muted'),
      p(`${runCountsWords(run)} Recoverable Items subfolders re-read for ${run.counts?.foldersRead ?? 0}${run.seconds != null ? `. Took ${run.seconds} seconds` : ''}.`),
    ];
    if (run.reads?.length) out.push(callout({ label: `${run.reads.length} read${run.reads.length === 1 ? '' : 's'} failed in this run`, message: run.reads.map(r => `${r.id}: ${r.error}`).join(' | '), authorized: true }));
    out.push(list.length ? table(['Severity', 'Change', 'Mailbox or object', 'Details', 'Days left', 'Who changed it (audit log)'], list.map(c => [tag(c.severity), c.change, c.object || DASH, c.detail || DASH, c.daysLeft == null ? DASH : { show: `${c.daysLeft}`, text: `${c.daysLeft}`, sort: c.daysLeft }, c.who || (run.auditRead === false ? 'Audit log not read' : 'No matching audit entry')]), {
      countLabel: ['change', 'changes'],
      onRowClick: i => { const c = list[i]; openDetails(c.change, p(`${c.object}${c.detail ? `: ${c.detail}` : ''}`), c.daysLeft != null ? p(`Days left before permanent deletion: ${c.daysLeft}`) : null, el('h3', { text: 'Who changed it' }), p(c.who || 'No audit entry names this mailbox or policy in the time since the last saved run. Audit entries can take up to a few hours to appear; the next run checks again.')); },
    }) : note('No changes since the last saved run.'));
    out.push(el('p', { class: 'muted', text: `Thresholds: near quota at ${Math.round(QUOTA_WARN * 100)}%, growth over ${Math.round(GROWTH_WARN * 100)}%, deletions about to expire at 7 days or less.` }));
    const reasons = run.reread ? Object.entries(run.reread) : [];
    if (reasons.length) {
      const names = Object.fromEntries(Object.entries(run.mailboxes || {}).map(([k, m]) => [k, m.name || m.email]));
      const nameOf = g => names[String(g).toLowerCase().replace(/[{}-]/g, '')] || g;
      out.push(el('h3', { text: `Re-read in this run: ${reasons.length}` }), table(['Mailbox', 'Why'], reasons.map(([g, why]) => [nameOf(g), why]), { countLabel: ['mailbox', 'mailboxes'] }));
    }
    const audit = run.audit || [];
    out.push(el('h3', { text: `Hold changes in the audit log: ${audit.length}` }));
    out.push(audit.length ? table(['When', 'Who', 'Operation', 'Object', 'Parameters'], audit.map(a => [when(a.when), a.who || DASH, a.operation, a.object || DASH, a.parameters || DASH]), { countLabel: ['entry', 'entries'] }) : note(run.auditRead === false ? 'The audit log was not searched in this run.' : 'No hold-related audit entries since the last saved run.'));
    return out;
  }
}

// Holds and recovery > History of holds and policies. Every saved run adds what was created, changed or deleted to
// history.jsonl on the PC (lib/holds-history.js). The file is only added to, so the record outlasts the audit log.
export function historyPane(ctx) {
  const { el, panel, h2, p, note, table, busy, flash, callout, openDetails } = ctx;
  const body = el('div', { class: 'stack' });
  const pane = panel(h2('History of holds and policies'), body);
  const demo = ctx.demo ? '?demo=1' : '';
  body.append(note('Loading the history…'));
  load();
  return pane;

  async function load() {
    const data = await getJson(`/api/holds/history${demo}`).catch(err => ({ problem: String(err.message || err), entries: [] }));
    draw(data);
  }

  function draw(data) {
    const live = data.source !== 'demo';
    const entries = Array.isArray(data.entries) ? data.entries : [];
    const download = el('button', { class: 'btn', type: 'button', text: 'Download the history (.csv)', ...(entries.length ? {} : { disabled: '', title: 'Nothing recorded yet' }), onclick: e => { const b = e.currentTarget; return busy(b, 'Preparing the file…', async () => {
      let text;
      if (live) {
        const res = await fetch('/api/holds/history.csv');
        if (!res.ok) { flash(b, res.status === 401 ? 'Sign in first' : 'Download failed'); return; }
        text = await res.text();
      } else {
        text = `﻿${historyCsv(entries)}`;
      }
      const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
      const a = el('a', { href: url, download: 'holds-history.csv' });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      flash(b, 'Downloaded');
    }); } });
    body.replaceChildren(
      p(`Every retention policy (including Teams and Copilot ones), retention label, adaptive scope, eDiscovery hold, MRM retention policy and tag, organization-wide hold and litigation hold that was created, changed, turned off or deleted. Each saved run adds to it; nothing is ever removed, so it keeps going after the audit log ages out (180 days on most licences). The first saved run that can read a kind records what already exists as First recorded. Each run is compared with the last copy of that kind that was read in full, so a failed read never shows up as a deletion. The audit log is searched from a day before the last search that worked ended (records can arrive hours late; at most ${AUDIT_MAX_DAYS} days back); a search that failed or was cut off is listed as an Audit gap.`),
      table(['Source', 'What it tells you'], [
        ['Seen between saved runs', 'Every setting that differs between two saved runs, even when the audit log missed it. The time is the run that saw it, not the exact moment.'],
        ['Audit log', 'The exact time and who ran the command (New-, Set- and Remove- for policies, holds, labels and MRM). Operation names are from Microsoft Learn, not yet confirmed in a live search.'],
      ], { countLabel: ['source', 'sources'] }),
      el('details', { class: 'fold' }, el('summary', { text: 'What this history does not record' }), el('ul', {}, ...NOT_RECORDED.map(t => el('li', { text: t })))),
      el('div', { class: 'row' }, download),
      note(`Kept in ${data.file || '%USERPROFILE%\\Ex360-snapshots\\holds-runs\\history.jsonl'} on this PC.${live ? '' : ' Demo data (fictional Contoso).'}`),
    );
    if (live && data.signedOut) body.append(note('Sign in to see the history: it holds mailbox names and who changed what.'));
    if (data.problem) body.append(callout({ label: 'History file', message: data.problem, authorized: true }));
    if (data.bad) body.append(callout({ label: `${data.bad} line${data.bad === 1 ? '' : 's'} could not be read`, message: 'Those lines in history.jsonl are skipped. The rest is shown.', authorized: true }));
    if (data.total > entries.length) body.append(note(`Showing the newest ${entries.length.toLocaleString()} of ${data.total.toLocaleString()}. The download has all of them.`));
    const what = e => (Array.isArray(e.details) ? e.details.map(d => `${d.setting}: ${d.before ? `${d.before} → ` : ''}${d.after}`).join('; ') : '');
    body.append(entries.length ? table(['When', 'Change', 'Type', 'Name', 'What changed', 'Who', 'Source'], entries.map(e => [when(e.at), e.change, e.kind, e.name || DASH, what(e).slice(0, 240) || DASH, e.who || DASH, e.source || DASH]), {
      countLabel: ['entry', 'entries'],
      onRowClick: i => {
        const e = entries[i];
        openDetails(`${e.change}: ${e.name || e.kind}`,
          table(['Setting', 'Value'], [['When (UTC)', e.at || DASH], ['Change', e.change], ['Type', e.kind], ['Who', e.who || DASH], ['Source', e.source || DASH]], { countLabel: ['setting', 'settings'] }),
          Array.isArray(e.details) && e.details.length ? table(['Setting', 'Before', 'After'], e.details.map(d => [d.setting, d.before || DASH, d.after || DASH]), { countLabel: ['setting', 'settings'] }) : note('No settings recorded for this entry.'));
      },
    }) : note(live && data.signedOut ? 'Not shown while signed out.' : 'Nothing recorded yet. Select Run and save in Saved runs and daily changes: the first run starts the history.'));
  }
}

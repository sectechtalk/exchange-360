// Troubleshoot > DANE and MTA-STS. Owner ask, 2026-11-30: "Can you add a DANE and MTA-STS connection/dataflow diagram
// to ex360?" A sequence diagram of one server-to-server delivery, played step by step, that can be set by hand (what if)
// or from a live DNS read of any domain (GET /api/sender-dns?to=<domain>, the same read DNS check uses).
// Read-only: DNS queries and one HTTPS read of the MTA-STS policy file. No mail is sent and no TLS handshake is made.
import { ACTORS, DIRECTIONS, DANE_STATES, STS_STATES, TLS_STATES, DEFAULT_SCENARIO, PRESETS, NDR_CODES, recordsFor, walk, outcome, policyUsed, scenarioFromDns, liveFacts } from '/lib/tls-flow.js';

const SVG = 'http://www.w3.org/2000/svg';
const TONE = { ok: 'ok', info: 'info', warn: 'medium', fail: 'high' };
const TONE_WORD = { ok: 'Good', info: 'Not authenticated', warn: 'Warning', fail: 'Blocked' };
// Kept for the visit only, so moving between pages keeps the last diagram.
const tf = { scenario: { ...DEFAULT_SCENARIO }, step: 0, live: null, liveDomain: '', liveNote: '', playing: false };

function svg(tag, attrs = {}, ...kids) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) node.setAttribute(k, String(v));
  for (const k of kids) if (k != null) node.append(typeof k === 'string' ? document.createTextNode(k) : k);
  return node;
}
const sleep = ms => new Promise(res => setTimeout(res, ms));
const reduced = () => { try { return window.matchMedia('(prefers-reduced-motion: reduce)').matches; } catch { return false; } };

// The diagram: one column per actor, one row per step. Current step is accented; skipped steps are dashed and faint.
export function drawDiagram(flow, current) {
  const W = 960; const top = 92; const row = 50; const laneW = W / ACTORS.length;
  const x = id => laneW * ACTORS.findIndex(a => a.id === id) + laneW / 2;
  const H = top + flow.steps.length * row + 20;
  const dir = flow.scenario.direction;
  const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'tls-diagram', role: 'img', 'aria-label': `DANE and MTA-STS sequence diagram, ${flow.steps.length} steps` });
  root.append(svg('defs', {},
    svg('marker', { id: 'tls-arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 10, markerHeight: 10, markerUnits: 'userSpaceOnUse', orient: 'auto-start-reverse' }, svg('path', { d: 'M0,0 L10,5 L0,10 z', class: 'tls-head' })),
    svg('marker', { id: 'tls-arrow-cur', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 12, markerHeight: 12, markerUnits: 'userSpaceOnUse', orient: 'auto-start-reverse' }, svg('path', { d: 'M0,0 L10,5 L0,10 z', class: 'tls-head cur' }))));
  for (const a of ACTORS) {
    const cx = x(a.id);
    const sub = a.id === 'web' && flow.scenario.domain ? `mta-sts.${flow.scenario.domain}` : a.id === 'mx' && flow.scenario.mxHost ? flow.scenario.mxHost : a.sub[dir];
    root.append(svg('rect', { x: cx - laneW / 2 + 8, y: 8, width: laneW - 16, height: 60, rx: 4, class: `tls-actor tls-actor-${a.id}` }),
      svg('text', { x: cx, y: 32, class: 'tls-actor-title', 'text-anchor': 'middle' }, a.title),
      svg('text', { x: cx, y: 52, class: 'tls-actor-sub', 'text-anchor': 'middle' }, sub.length > 30 ? `${sub.slice(0, 29)}…` : sub),
      svg('line', { x1: cx, y1: 68, x2: cx, y2: H - 8, class: 'tls-lifeline' }));
  }
  flow.steps.forEach((s, i) => {
    const y = top + i * row + 22;
    const state = s.state === 'skip' ? 'skip' : current == null ? 'done' : i === current ? 'cur' : i < current ? 'done' : 'todo';
    const g = svg('g', { class: `tls-step ${state}`, 'data-step': i, tabindex: '0', role: 'button', 'aria-label': `Step ${s.n}: ${s.title}${s.state === 'skip' ? ' (skipped)' : ''}` });
    const x1 = x(s.from); const x2 = x(s.to);
    // The whole row is the click target, not just the thin arrow.
    g.append(svg('rect', { x: 0, y: y - row / 2 - 4, width: W, height: row, class: 'tls-hit' }));
    if (s.from === s.to) {
      g.append(svg('path', { d: `M${x1},${y - 8} h46 v16 h-44`, class: 'tls-line', 'marker-end': `url(#${state === 'cur' ? 'tls-arrow-cur' : 'tls-arrow'})` }));
      g.append(svg('text', { x: x1 + 56, y: y + 4, class: 'tls-label' }, s.title));
    } else {
      g.append(svg('line', { x1: x1 + 6, y1: y, x2: x2 - 6, y2: y, class: 'tls-line', 'marker-end': `url(#${state === 'cur' ? 'tls-arrow-cur' : 'tls-arrow'})` }));
      const label = s.title.length > 72 ? `${s.title.slice(0, 71)}…` : s.title;
      g.append(svg('text', { x: Math.min(x1, x2) + 16, y: y - 8, class: 'tls-label' }, label));
    }
    g.append(svg('circle', { cx: x1 - 18, cy: y, r: 11, class: 'tls-num' }), svg('text', { x: x1 - 18, y: y + 4, class: 'tls-num-text', 'text-anchor': 'middle' }, String(s.n)));
    g.append(svg('title', {}, `${s.n}. ${s.title}${s.result ? ` — ${s.result}` : ''}`));
    root.append(g);
  });
  return root;
}

export function renderTlsFlow(ctx) {
  const { el, panel, h2, p, note, table, busy, flash, pageEl, session = {} } = ctx;
  const root = el('div', { class: 'stack' });
  if (!tf.liveDomain) tf.liveDomain = String(session.account?.username || '').split('@')[1] || '';
  root.append(p('Play one delivery step by step, change the what-if settings, or read any domain live. Ex360 only reads DNS and the public policy file; nothing is sent and nothing is changed.'));

  // ---------- diagram pane
  const s = tf.scenario;
  const flow = walk(s);
  if (tf.step != null && tf.step >= flow.steps.length) tf.step = flow.steps.length - 1;
  const select = (label, map, key) => {
    const node = el('select', { 'aria-label': label }, ...Object.entries(map).map(([v, t]) => el('option', { value: v, text: t })));
    node.value = s[key];
    node.addEventListener('change', () => { s[key] = node.value; tf.step = 0; redraw(); });
    return el('label', { class: 'stack' }, el('span', { text: label }), node);
  };
  const check = (label, key) => {
    const box = el('input', { type: 'checkbox' });
    box.checked = Boolean(s[key]);
    box.addEventListener('change', () => { s[key] = box.checked; tf.step = 0; redraw(); });
    return el('label', { class: 'row' }, box, el('span', { text: label }));
  };
  const presetRow = el('div', { class: 'row wrap' }, el('span', { class: 'muted', text: 'Try:' }), ...PRESETS.map(pr => {
    const b = el('button', { class: 'btn sm', type: 'button', text: pr.title });
    b.addEventListener('click', () => { Object.assign(s, pr.set); tf.step = 0; flash(b, 'Set'); ctx.rerender(); });
    return b;
  }));
  const controls = el('div', { class: 'tls-controls' },
    select('Direction', DIRECTIONS, 'direction'), select('DANE on the receiving domain', DANE_STATES, 'dane'), select('MTA-STS on the receiving domain', STS_STATES, 'sts'),
    select('What the receiving MX does', TLS_STATES, 'tls'), check('MX host is listed in the MTA-STS policy', 'mxInPolicy'), check('TLS-RPT record published', 'tlsRpt'));
  const back = el('button', { class: 'btn', type: 'button', text: 'Previous step' });
  const next = el('button', { class: 'btn primary', type: 'button', text: 'Next step' });
  const play = el('button', { class: 'btn', type: 'button', text: 'Play every step' });
  const all = el('button', { class: 'btn', type: 'button', text: 'Show every step at once' });
  const restart = el('button', { class: 'btn', type: 'button', text: 'Start over' });
  back.addEventListener('click', () => { tf.step = Math.max(0, (tf.step ?? 0) - 1); redraw(); flash(back, `Step ${tf.step + 1}`); });
  next.addEventListener('click', () => { tf.step = tf.step == null ? 0 : Math.min(flow.steps.length - 1, tf.step + 1); redraw(); flash(next, `Step ${tf.step + 1}`); });
  all.addEventListener('click', () => { tf.step = null; redraw(); flash(all, 'Showing all'); });
  restart.addEventListener('click', () => { tf.step = 0; redraw(); flash(restart, 'Step 1'); });
  play.addEventListener('click', () => busy(play, 'Playing…', async () => {
    tf.playing = true;
    const n = walk(tf.scenario).steps.length;
    for (let i = 0; i < n && tf.playing; i++) { tf.step = i; drawInto(); await sleep(reduced() ? 300 : 1400); }
    tf.playing = false;
  }));
  const banner = el('div', { role: 'status', 'aria-live': 'polite' });
  const stage = el('div', { class: 'tls-stage' });
  const detail = el('div', { class: 'tls-detail stack', 'aria-live': 'polite' });
  const drawInto = () => {
    const f = walk(tf.scenario);
    const o = f.outcome;
    banner.className = o.tone === 'ok' ? 'callout ok' : o.tone === 'fail' ? 'not-authorized' : o.tone === 'warn' ? 'callout warn' : 'callout';
    banner.replaceChildren(el('strong', { text: `${o.result}. Policy used: ${f.policy === 'none' ? 'none (opportunistic TLS)' : f.policy}.` }), p(o.text));
    const svgNode = drawDiagram(f, tf.step);
    svgNode.addEventListener('click', e => { const g = e.target.closest?.('[data-step]'); if (g) { tf.step = Number(g.dataset.step); drawInto(); } });
    svgNode.addEventListener('keydown', e => { const g = e.target.closest?.('[data-step]'); if (g && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); tf.step = Number(g.dataset.step); drawInto(); } });
    stage.replaceChildren(svgNode);
    if (tf.step == null) {
      detail.replaceChildren(table(['Step', 'What happens', 'Result'], f.steps.map(x => [String(x.n), x.title, x.state === 'skip' ? x.result : x.result || '—']), { countLabel: ['step', 'steps'] }));
    } else {
      const x = f.steps[tf.step];
      detail.replaceChildren(
        el('h3', { text: `Step ${x.n} of ${f.steps.length}: ${x.title}` }),
        x.state === 'skip' ? el('p', { class: 'muted', text: x.result }) : el('p', {}, el('strong', { text: 'Result: ' }), document.createTextNode(x.result || '—')),
        el('p', {}, el('strong', { text: 'What happens: ' }), document.createTextNode(x.what)),
        el('p', {}, el('strong', { text: 'Why: ' }), document.createTextNode(x.why)));
    }
    back.disabled = tf.step == null || tf.step === 0;
    next.disabled = tf.step != null && tf.step >= f.steps.length - 1;
  };
  function redraw() { tf.playing = false; drawInto(); }
  drawInto();
  root.append(panel(h2('How one delivery works, step by step'),
    p('Choose Next step to walk through it, or Play every step. Select any arrow in the diagram to jump to that step. Faint dashed arrows are steps that do not happen with these settings, and the step says why.', 'muted'),
    presetRow, controls, banner, stage, el('div', { class: 'row wrap' }, back, next, play, all, restart), detail,
    note('The same steps run in both directions. Outgoing, Exchange Online is the sending server and checks the other domain. Incoming, the other organization\'s server checks our records.')));

  // ---------- live read pane
  const domain = el('input', { type: 'search', value: tf.liveDomain, placeholder: 'contoso.com', 'aria-label': 'Domain to read' });
  const read = el('button', { class: 'btn primary', type: 'button', text: tf.live ? 'Read DNS again' : 'Read DNS for this domain' });
  const liveStatus = el('p', { class: 'muted', role: 'status', text: tf.liveNote || '' });
  const liveOut = el('div', { class: 'stack' });
  const drawLive = () => {
    if (!tf.live) { liveOut.replaceChildren(note('Not read yet. Enter a domain and choose Read DNS for this domain. The diagram above then uses what the domain really publishes.')); return; }
    const R = tf.live.receiving;
    const used = policyUsed(tf.scenario);
    liveOut.replaceChildren(
      el('p', {}, el('strong', { text: `${R.domain}: ` }), document.createTextNode(`a sender that supports both would use ${used === 'none' ? 'no policy (opportunistic TLS)' : used}. ${outcome(tf.scenario).result} when the MX certificate is good.`)),
      table(['Record', 'What was read'], liveFacts(R), { countLabel: ['record', 'records'] }),
      tf.live.errors?.length ? note(`Some reads failed: ${tf.live.errors.join('; ')}`) : null,
      note('DNS cannot show whether the MX certificate is good, so the diagram keeps your choice for What the receiving MX does. TLS-RPT reports show the real handshake results.'));
  };
  read.addEventListener('click', () => busy(read, 'Reading DNS…', async () => {
    const d = domain.value.trim().replace(/^.*@/, '').toLowerCase();
    if (!d) { tf.liveNote = 'Enter a domain, for example contoso.com.'; return; }
    tf.liveDomain = d;
    const res = await fetch(`/api/sender-dns?${new URLSearchParams({ to: d })}`, { headers: { accept: 'application/json' } }).then(r => r.json()).catch(err => ({ ok: false, message: String(err.message || err) }));
    if (res.ok === false || !res.receiving) { tf.liveNote = res.message || 'DNS could not be read.'; return; }
    tf.live = res;
    Object.assign(tf.scenario, scenarioFromDns(res.receiving, tf.scenario));
    tf.step = 0;
    tf.liveNote = `Read ${d} at ${new Date().toLocaleTimeString()}. The diagram now uses its records.`;
  }).then(() => ctx.rerender()));
  drawLive();
  root.append(panel(h2('Read a domain live'),
    p('Reads the receiving side of any domain: MX, DNSSEC, TLSA on each MX, the MTA-STS TXT record and policy file, and TLS-RPT. Use one of our domains to see what senders find when they mail us, or another domain to see what Exchange Online finds when we mail them.', 'muted'),
    el('label', { class: 'stack' }, el('span', { text: 'Domain' }), domain), el('div', { class: 'row' }, read), liveStatus, liveOut,
    el('p', {}, el('a', { href: '#dns-check', text: 'DNS check' }), document.createTextNode(' compares every record on both ends of a message with our tenant and says who fixes each finding.'))));

  // ---------- decision table pane
  const combos = [];
  for (const [dane, sts] of [['secure', 'none'], ['none', 'enforce'], ['none', 'testing'], ['insecure', 'none'], ['none', 'none']]) {
    for (const tls of ['good', 'badcert', 'nostarttls']) {
      const sc = { ...DEFAULT_SCENARIO, dane, sts, tls };
      const o = outcome(sc);
      combos.push([dane === 'secure' ? 'DANE (DNSSEC-validated TLSA)' : sts !== 'none' ? `MTA-STS ${sts}` : dane === 'insecure' ? 'TLSA without DNSSEC (ignored)' : 'Neither', TLS_STATES[tls],
        { show: el('span', { class: `report-tag ${TONE[o.tone]}`, text: TONE_WORD[o.tone] }), text: TONE_WORD[o.tone], sort: ['fail', 'warn', 'info', 'ok'].indexOf(o.tone) }, o.result]);
    }
  }
  root.append(panel(h2('What decides deliver, queue or bounce'),
    table(['Receiving domain publishes', 'Receiving MX', 'Verdict', 'What the sender does'], combos, { countLabel: ['case', 'cases'] }),
    note('When both DANE and MTA-STS are published and the TLSA answer validates, DANE decides (RFC 8461 section 2). An MX host missing from the MTA-STS policy fails like a bad certificate.')));

  // ---------- records pane
  root.append(panel(h2('Records involved'),
    table(['Record', 'Name', 'Example value', 'What it does'], recordsFor(s.domain || tf.liveDomain, s.mxHost).map(r => [r[0], r[1], { show: el('code', { text: r[2] }), text: r[2] }, r[3]]), { countLabel: ['record', 'records'] }),
    note('The MTA-STS policy host (mta-sts.<domain>) is any HTTPS web server you control with a publicly trusted certificate. It is often a CNAME to a static web host. Exchange Online does not host it for you.')));

  // ---------- Exchange Online pane
  root.append(panel(h2('Exchange Online and these standards'),
    table(['Direction', 'DANE', 'MTA-STS', 'TLS-RPT'], [
      ['Outgoing (we send)', 'Exchange Online checks the other domain\'s TLSA records when its zone is DNSSEC-signed, and will not deliver to an MX that fails.', 'Exchange Online reads the other domain\'s policy and honors enforce and testing.', 'Exchange Online sends TLS-RPT reports to domains that publish _smtp._tls.'],
      ['Incoming (we receive)', 'Needs our own zone to be DNSSEC-signed at the DNS host and inbound DANE switched on in Exchange Online (Enable-SmtpDaneInbound), with the MX pointing at the newer mx.microsoft name. Check it with Get-SmtpDaneInboundStatus -DomainName <domain>.', 'We publish the TXT record and host the policy file ourselves, listing the Exchange Online MX (*.mail.protection.outlook.com, or the mx.microsoft name).', 'We publish _smtp._tls with a rua= mailbox and read the reports other senders mail us.'],
    ], { countLabel: ['direction', 'directions'] }),
    el('h3', { text: 'Exchange Online non-delivery codes for TLS failures' }),
    table(['Code', 'Meaning'], NDR_CODES, { countLabel: ['code', 'codes'] }),
    note('From Microsoft\'s articles on SMTP DANE and MTA-STS in Exchange Online. Not checked live in this tenant: open the domain in Microsoft 365 admin center > Settings > Domains to see its DNS records, and read the codes in a real NDR or message trace.')));

  root.append(ctx.portals('tls-flow'));
  pageEl.replaceChildren(root);
}

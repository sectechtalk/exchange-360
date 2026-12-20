// Troubleshoot > DNS check (first named Sender check; renamed 2026-11-30, and #sender-check still redirects here). Owner ask, 2026-11-30: "What about when I'm receiving email, and I need to check the
// senders DNS? ... Is there a way to test theirs against ours to see if there is a problem?" and "Can you make this
// check for both outgoing and incoming?"
// Reads the public DNS on both ends of a message live (GET /api/sender-dns) and, when signed in, the tenant settings
// that judge it (GET /api/threat?area=sender), then lists every finding with what breaks and who fixes it.
// Kept apart from NextHop on purpose: NextHop predicts from configuration only and never reads DNS.
// Read-only. Headers and .eml/.msg files are read in this browser; nothing is uploaded.
import { DIRECTIONS, STATUS, planCheck, parseSenderHeaders, senderFindings, findingSummary, summaryLine, senderReportMhtml, senderReportFileName } from '/lib/sender-check.js';
import { parseMessageFile } from '/lib/message.js';
import { portalsFor } from '/lib/portals.js';

const DASH = '—';
const TONE = { fail: 'high', warn: 'medium', info: 'info', ok: 'ok' };
// Kept for the visit only, so moving between pages keeps the last check.
const sc = { direction: 'in', theirs: '', ours: '', ip: '', mailFrom: '', headers: '', result: null, tenant: null, tenantKey: '' };

async function getJson(url) {
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  return res.json();
}
function download(el, name, text, type) {
  const href = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a', { href, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 60000);
}

export function renderSenderCheck(ctx) {
  const { el, panel, h2, p, note, table, busy, flash, callout, pageEl, openDetails, session = {} } = ctx;
  const signedIn = Boolean(ctx.demo || session.signedIn);
  if (!sc.ours) sc.ours = String(session.account?.username || '').split('@')[1] || '';
  const root = el('div', { class: 'stack' });

  // ---------- the form
  const dir = el('select', { 'aria-label': 'Direction' }, ...Object.entries(DIRECTIONS).map(([v, t]) => el('option', { value: v, text: t })));
  dir.value = sc.direction;
  const theirs = el('input', { type: 'search', value: sc.theirs, placeholder: 'fabrikam.com or someone@fabrikam.com', 'aria-label': 'Their domain' });
  const ours = el('input', { type: 'search', value: sc.ours, placeholder: 'contoso.com', 'aria-label': 'Our domain' });
  const ip = el('input', { type: 'search', value: sc.ip, placeholder: 'Optional, e.g. 198.51.100.24', 'aria-label': 'Sending IP' });
  const mailFrom = el('input', { type: 'search', value: sc.mailFrom, placeholder: 'Optional: the bounce (Return-Path) domain', 'aria-label': 'MAIL FROM domain' });
  const headers = el('textarea', { rows: '6', placeholder: 'Optional: paste the full message header here (Outlook: File > Properties > Internet headers).', 'aria-label': 'Message header' });
  headers.value = sc.headers;
  const file = el('input', { type: 'file', accept: '.eml,.msg,.txt', 'aria-label': 'Open a .eml or .msg file' });
  const status = el('p', { class: 'muted', role: 'status' });
  const ipRow = el('label', { class: 'stack' }, el('span', { text: 'Sending IP (incoming)' }), ip);
  const labels = () => {
    const out = dir.value === 'out';
    ipRow.hidden = out;
    theirs.previousSibling.textContent = out ? 'Their domain (receives our mail)' : 'Their domain (sends to us)';
    ours.previousSibling.textContent = out ? 'Our domain (sends as)' : 'Our domain (receives)';
  };
  file.addEventListener('change', async () => {
    const f = file.files?.[0];
    if (!f) return;
    status.textContent = `Reading ${f.name}…`;
    try { headers.value = parseMessageFile(f.name, new Uint8Array(await f.arrayBuffer())).headers; status.textContent = `Read the header from ${f.name}.`; } catch (err) { status.textContent = err.message; }
  });
  const run = el('button', { class: 'btn primary', type: 'button', text: sc.result ? 'Check again' : 'Run the check' });
  const clear = el('button', { class: 'btn', type: 'button', text: 'Clear' });
  clear.addEventListener('click', () => { flash(clear, 'Cleared'); Object.assign(sc, { theirs: '', ip: '', mailFrom: '', headers: '', result: null, tenant: null, tenantKey: '' }); ctx.rerender(); });
  run.addEventListener('click', () => busy(run, 'Checking DNS and our settings…', async () => {
    Object.assign(sc, { direction: dir.value, theirs: theirs.value.trim(), ours: ours.value.trim(), ip: ip.value.trim(), mailFrom: mailFrom.value.trim(), headers: headers.value });
    const msg = sc.headers.trim() ? parseSenderHeaders(sc.headers) : null;
    if (sc.headers.trim() && !msg) { status.textContent = 'That text has no message header lines (Name: value). Paste the whole header block.'; return; }
    const plan = planCheck({ ...sc, ip: sc.direction === 'in' ? sc.ip : '', msg });
    if (!plan.from && !plan.to) { status.textContent = 'Enter their domain, or paste a message header.'; return; }
    const qs = new URLSearchParams({ from: plan.from, to: plan.to, mailfrom: plan.mailFrom, ip: plan.ip, sel: plan.selectors.map(s => `${s.selector}@${s.domain}`).join(',') });
    const tenantKey = `${ctx.demo ? 1 : 0}`;
    const [dns, tenant] = await Promise.all([
      getJson(`/api/sender-dns?${qs}`),
      !signedIn ? Promise.resolve({ ok: false, label: 'Not signed in', message: 'Sign in to compare their records with our tenant: anti-phishing, Tenant Allow/Block List, connectors and DKIM signing.' })
        : sc.tenant && sc.tenantKey === tenantKey ? Promise.resolve(sc.tenant)
          : getJson(`/api/threat?area=sender${ctx.demo ? '&demo=1' : ''}`).then(t => { sc.tenant = t; sc.tenantKey = tenantKey; return t; }),
    ]);
    if (dns.ok === false) { status.textContent = dns.message; return; }
    sc.result = { direction: sc.direction, dns, msg, tenant, plan, at: new Date().toISOString() };
  }).then(() => { if (sc.result) ctx.rerender(); }));
  const field = (label, input) => el('label', { class: 'stack' }, el('span', { text: label }), input);
  root.append(panel(h2('Check a sender'),
    p('Reads the DNS on both ends of a message live: SPF (and whether the sending IP passes it), DKIM, DMARC, reverse DNS, BIMI, MX, MTA-STS, TLS-RPT and DANE. Then compares it with how our tenant judges mail: anti-phishing (honor DMARC, spoof intelligence), the Tenant Allow/Block List, anti-spam lists, connectors, Enhanced Filtering and DKIM signing. Every finding says what breaks and who fixes it. Read-only: nothing is sent and nothing is changed.', 'muted'),
    field('Direction', dir), field('Their domain (sends to us)', theirs), field('Our domain (receives)', ours), ipRow, field('MAIL FROM domain', mailFrom),
    field('Message header (optional, gives the real IP, DKIM selector and our verdict)', headers), file,
    el('div', { class: 'row' }, run, clear), status,
    note('IP blocklists are not checked: the big lists refuse lookups that come through public DNS resolvers, so a result would not be trustworthy.')));
  dir.addEventListener('change', labels);
  labels();

  // ---------- results
  const r = sc.result;
  if (r) {
    const tenantRead = Boolean(r.tenant && r.tenant.ok !== false && Array.isArray(r.tenant.commands));
    const findings = senderFindings({ direction: r.direction, dns: r.dns, msg: r.msg, tenant: r.tenant, ourDomain: sc.ours });
    const s = findingSummary(findings);
    const tone = s.fail ? 'not-authorized' : s.warn ? 'callout warn' : 'callout ok';
    const save = el('button', { class: 'btn primary', type: 'button', text: 'Download report (.mhtml)' });
    const saved = el('p', { class: 'muted', role: 'status' });
    save.addEventListener('click', () => busy(save, 'Building…', async () => {
      await new Promise(res => setTimeout(res, 150));
      const at = new Date().toISOString();
      const name = senderReportFileName(r, at);
      const text = senderReportMhtml({ ...r, findings, tenantRead, generatedAt: at });
      download(el, name, text, 'multipart/related');
      saved.textContent = `Saved ${name} (${Math.max(1, Math.round(text.length / 1024))} KB) to your Downloads folder. It opens in Edge.`;
    }).then(() => flash(save, 'Downloaded')));
    const copy = el('button', { class: 'btn', type: 'button', text: 'Copy findings as text' });
    copy.addEventListener('click', async () => {
      const text = findings.filter(f => f.status !== 'ok').map(f => `[${STATUS[f.status]}] ${f.area}: ${f.check} = ${f.result}. ${f.breaks} Who fixes it: ${f.owner}.${f.fix ? ` Fix: ${f.fix}` : ''}`).join('\n');
      try { await navigator.clipboard.writeText(`${summaryLine(findings, r.direction)}\n${text}`); flash(copy, 'Copied'); } catch { flash(copy, 'Copy blocked'); }
    });
    const S = r.dns.sending; const R = r.dns.receiving;
    root.append(panel(h2('Result'),
      el('div', { class: tone, role: 'status' }, el('strong', { text: summaryLine(findings, r.direction) }),
        p(`${DIRECTIONS[r.direction]}. Sending domain ${S?.domain || DASH}${S?.mailFromDomain && S.mailFromDomain !== S.domain ? ` (MAIL FROM ${S.mailFromDomain})` : ''}, receiving domain ${R?.domain || DASH}${r.dns.ip ? `, sending IP ${r.dns.ip}` : ''}. ${tenantRead ? `Our tenant read ${r.tenant.source === 'demo' ? '(demo data)' : 'live'}.` : 'Our tenant was not read.'}`)),
      table(['Fails', 'Check', 'Info', 'OK', 'For them to fix', 'For us to fix'], [[s.fail, s.warn, s.info, s.ok, s.them, s.us]]),
      el('div', { class: 'row' }, save, copy), saved));

    const statusCell = f => ({ show: el('span', { class: `report-tag ${TONE[f.status]}`, text: STATUS[f.status] }), text: STATUS[f.status], sort: ['fail', 'warn', 'info', 'ok'].indexOf(f.status) });
    const whereCell = f => {
      const main = f.portal ? portalsFor(f.portal)?.links?.[0] : null;
      if (!main && !f.page) return f.owner === 'Them' ? 'Their DNS host or mail provider' : DASH;
      const wrap = el('span', { class: 'obj-cell' });
      if (main) wrap.append(el('a', { class: 'obj-link', href: main.url, target: '_blank', rel: 'noopener noreferrer', text: main.name }));
      if (f.page) wrap.append(el('a', { class: 'obj-link plain', href: f.page, text: main ? ' (Ex360 page)' : 'Ex360 page' }));
      return { show: wrap, text: main?.name || f.page, sort: main?.name || f.page };
    };
    root.append(panel(h2(`Findings: ${findings.length}`),
      table(['Status', 'Side', 'Area', 'Check', 'Result', 'What breaks', 'Who fixes it', 'Where to fix it'], findings.map(f => [statusCell(f), f.side, f.area, f.check, f.result, f.breaks, f.owner, whereCell(f)]), {
        onRowClick: i => {
          const f = findings[i];
          const links = f.portal ? portalsFor(f.portal)?.links || [] : [];
          openDetails(f.check, table(['Setting', 'Value'], [
            ['Status', STATUS[f.status]], ['Side', f.side], ['Area', f.area], ['Result', f.result], ['What breaks', f.breaks], ['Who fixes it', f.owner], ['Fix', f.fix || DASH], ['Evidence', f.evidence || DASH],
            ...links.map((l, n) => [n ? 'Also' : 'Portal', { show: el('a', { href: l.url, target: '_blank', rel: 'noopener noreferrer', text: l.name }), text: l.name }]),
          ]));
        },
        rowLabel: i => `Open ${findings[i].check}`, countLabel: ['finding', 'findings'],
      }),
      note('Them is the other organization (their DNS host or mail provider makes the change). Us is this tenant. Nobody means nothing needs to change.')));

    const rec = [];
    if (S) {
      rec.push(['SPF', S.mailFromDomain || S.domain, (S.mailFromSpfRecords || [])[0] || '(none)']);
      if (S.spfForIp) rec.push(['SPF for the sending IP', r.dns.ip, `${S.spfForIp.result}${S.spfForIp.mechanism ? `: ${S.spfForIp.mechanism}` : ''}`]);
      rec.push(['DMARC', S.dmarc?.foundAt || `_dmarc.${S.domain}`, S.dmarc?.record || '(none)']);
      for (const k of S.dkim || []) rec.push(['DKIM', `${k.selector}._domainkey.${k.domain}`, k.found ? `${k.bits || '?'}-bit ${k.k}${k.revoked ? ', revoked' : ''}${k.testing ? ', t=y' : ''}` : k.error || 'not found']);
      if (S.ptr) rec.push(['PTR', r.dns.ip, S.ptr.names.join(', ') || '(none)']);
      rec.push(['BIMI', `default._bimi.${S.domain}`, S.bimi?.record || '(none)']);
    }
    if (R) {
      rec.push(['MX', R.domain, R.nullMx ? 'Null MX (0 .)' : (R.mx || []).map(m => `${m.preference} ${m.exchange}`).join(', ') || '(none)']);
      rec.push(['DNSSEC (MX answer)', R.domain, R.dnssec ? 'Validated (AD)' : 'Not validated']);
      rec.push(['MTA-STS', `_mta-sts.${R.domain}`, R.mtaSts?.record || '(none)']);
      if (R.mtaSts?.record) rec.push(['MTA-STS policy', R.mtaSts.url || '', R.mtaSts.policyError || (R.mtaSts.policy ? `mode ${R.mtaSts.policy.mode}, mx ${R.mtaSts.policy.mx.join(' ')}, max_age ${R.mtaSts.policy.maxAge ?? '?'}` : DASH)]);
      rec.push(['TLS-RPT', `_smtp._tls.${R.domain}`, R.tlsRpt?.record || '(none)']);
      for (const m of R.mx || []) rec.push(['DANE (TLSA)', `_25._tcp.${m.exchange}`, m.tlsa?.records?.length ? `${m.tlsa.records.join(' | ')}${m.tlsa.secure ? ' (DNSSEC)' : ' (not validated)'}` : m.tlsa?.error ? `Not read: ${m.tlsa.error}` : '(none)']);
    }
    root.append(panel(h2(`Records read: ${rec.length}`), table(['Record', 'Name', 'Value'], rec, { countLabel: ['record', 'records'] }),
      r.dns.errors?.length ? note(`Some reads failed: ${r.dns.errors.join('; ')}`) : null));

    // Every tenant read, so a failed one shows as an error and never as "nothing matched".
    const reads = r.tenant?.commands || [];
    root.append(panel(h2('Our tenant settings read'),
      !tenantRead ? callout(ctx.denied?.(r.tenant) || { label: r.tenant?.label || 'Not read', message: r.tenant?.message || 'Our tenant settings were not read.', authorized: true })
        : table(['Read', 'Result'], reads.map(c => [c.name, c.ok === false ? `Failed: ${c.error || 'the read failed'}` : `${Array.isArray(c.value) ? c.value.length : c.value ? 1 : 0} item(s)`]), { countLabel: ['read', 'reads'] }),
      tenantRead ? note('Run with Get- cmdlets only: Get-AntiPhishPolicy, Get-HostedContentFilterPolicy, Get-HostedConnectionFilterPolicy, Get-TenantAllowBlockListItems, Get-TenantAllowBlockListSpoofItems, Get-InboundConnector, Get-OutboundConnector, Get-AcceptedDomain, Get-ArcConfig, Get-DkimSigningConfig and Get-RemoteDomain. The tenant read is kept for this visit so the next check is fast. After a change in the portal, choose Clear, then run the check again.') : null));
  }
  root.append(ctx.portals('dns-check'));
  pageEl.replaceChildren(root);
}

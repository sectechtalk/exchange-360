// Read-only operations views: Legacy Protocol Retirement, DKIM key size and rotation, Defender operations,
// migration users, the cloud side of hybrid and historical searches. Pure: the browser and the tests share it.
// Input is the { commands: [{ name, ok, value | error }] } bundle that server/Invoke-Ex360Command.ps1 returns
// for mode 'ops' (and 'alerts' for alert policies). Nothing here changes the tenant.

export const OPS_AREAS = ['legacy', 'dkim', 'defender', 'migration', 'hybrid', 'history'];

// Dates the pages quote. Each one was checked on Microsoft Learn on 28 Nov 2026, except the SMTP AUTH
// dates, which Learn only links to the Exchange Team post (January 2026 timeline).
export const LEGACY_TIMELINE = [
  { when: '1 Oct 2026', what: 'EWS phased disablement began: tenants that never set EwsEnabled were switched from $null to $false. Microsoft pre-filled EwsAllowedAppIDs from usage telemetry for tenants that had no allow list before September 2026.', source: 'https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/deprecation-of-ews-exchange-online' },
  { when: 'End of Dec 2026', what: 'Basic auth for SMTP AUTH goes off by default for existing tenants. Admins can turn it back on for now (Exchange Team timeline, January 2026).', source: 'https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835' },
  { when: '1 Apr 2027', what: 'EWS is blocked in Exchange Online for good, with no exceptions. Apps must use Microsoft Graph.', source: 'https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/deprecation-of-ews-exchange-online' },
  { when: 'Second half of 2027', what: 'Microsoft announces the final removal date for Basic auth in SMTP AUTH.', source: 'https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835' },
];

const DASH = '—';
const asList = v => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]).map(String).filter(Boolean);
const yes = v => v === true || v === 'True' || v === 'true';
const no = v => v === false || v === 'False' || v === 'false';

// One read out of a bundle: { ok: true, value: [...] } or { ok: false, error }.
export function readOf(bundle, name) {
  if (!bundle || bundle.ok === false) return { ok: false, error: bundle?.message || bundle?.detail || 'The read did not run.', authorized: bundle?.authorized, bundle };
  const cmd = (bundle.commands || []).find(c => c.name === name);
  if (!cmd) return { ok: true, value: [] };
  if (cmd.ok === false) return { ok: false, error: cmd.error || 'The read failed.', authorized: !/not authorized|access denied|forbidden/i.test(cmd.error || '') };
  return { ok: true, value: Array.isArray(cmd.value) ? cmd.value : cmd.value == null ? [] : [cmd.value] };
}
const first = r => (r.ok ? r.value[0] || {} : {});

// ---------------------------------------------------------------- 1. Legacy Protocol Retirement

export function ewsWords(org = {}) {
  const enabled = org.EwsEnabled;
  const policy = String(org.EwsApplicationAccessPolicy || '');
  const allowed = asList(org.EwsAllowedAppIDs);
  if (no(enabled)) return { state: 'Off', words: 'EWS is off for the whole organization. Nothing can use EWS, so the April 2027 shutdown changes nothing here.', allowed, risk: 'ok' };
  if (enabled == null || enabled === '') return { state: 'Not set', words: 'EwsEnabled is not set. From 1 October 2026 Microsoft switches a tenant that never set it from $null to $false, which turns EWS off.', allowed, risk: 'medium' };
  if (/EnforceAllowList/i.test(policy) || allowed.length) return { state: `On for ${allowed.length} allowed app${allowed.length === 1 ? '' : 's'}`, words: `Only the ${allowed.length} App ID${allowed.length === 1 ? '' : 's'} on the allow list can use EWS. Every entry needs an owner and a Microsoft Graph migration date, because EWS stops for everyone on 1 April 2027.`, allowed, risk: allowed.length ? 'medium' : 'ok' };
  if (/EnforceBlockList/i.test(policy)) return { state: 'On, block list', words: 'EWS is on for every app except the ones on the block list. From 1 October 2026 only allow-listed apps keep working, so check that the apps you need are on EwsAllowedAppIDs.', allowed, risk: 'high' };
  return { state: 'On', words: 'EWS is on with no allow list. Find every app that still uses it (Microsoft 365 admin center > Reports > Usage > EWS usage) before 1 April 2027.', allowed, risk: 'high' };
}

export function smtpAuthWords(transport = {}, authPolicies = [], mailboxes = []) {
  const off = yes(transport.SmtpClientAuthenticationDisabled);
  const exceptions = mailboxes.filter(m => no(m.SmtpClientAuthenticationDisabled));
  const basic = authPolicies.filter(p => yes(p.AllowBasicAuthSmtp));
  const parts = [];
  parts.push(off
    ? 'SMTP AUTH is off for the organization.'
    : 'SMTP AUTH is on for the organization: every mailbox that does not turn it off can send with SMTP AUTH.');
  if (exceptions.length) parts.push(`${exceptions.length} mailbox${exceptions.length === 1 ? ' turns' : 'es turn'} it on for itself (SmtpClientAuthenticationDisabled is $false on the mailbox).`);
  if (basic.length) parts.push(`${basic.length} authentication polic${basic.length === 1 ? 'y allows' : 'ies allow'} Basic auth for SMTP; an authentication policy that blocks Basic SMTP overrides the mailbox setting.`);
  parts.push('Basic auth for SMTP AUTH goes off by default at the end of December 2026. Move apps to OAuth, devices to a relay connector, and internal-only senders to High Volume Email.');
  return { state: off ? 'Off for the organization' : 'On for the organization', words: parts.join(' '), exceptions, basicPolicies: basic, risk: !off || exceptions.length || basic.length ? 'medium' : 'ok' };
}

export function directSendWords(org = {}) {
  if (yes(org.RejectDirectSend)) return { state: 'Rejected', words: 'Direct Send is rejected: unauthenticated mail sent straight to your MX as one of your own domains is refused.', risk: 'ok' };
  if (no(org.RejectDirectSend)) return { state: 'Allowed', words: 'Direct Send is allowed. A device or anyone on the internet can send mail to your MX as one of your own domains without signing in. Find Direct Send traffic in message trace, move those devices to a certificate-based connector, then reject it.', risk: 'medium' };
  return { state: 'Unknown', words: 'This Exchange Online PowerShell module did not return RejectDirectSend, so Ex360 cannot tell.', risk: 'info' };
}

export function legacyView(bundle) {
  const org = readOf(bundle, 'org');
  const transport = readOf(bundle, 'transport');
  const auth = readOf(bundle, 'auth');
  const mailboxes = readOf(bundle, 'mailboxes');
  const relay = readOf(bundle, 'relay');
  const ews = org.ok ? ewsWords(first(org)) : null;
  const smtp = transport.ok ? smtpAuthWords(first(transport), auth.ok ? auth.value : [], mailboxes.ok ? mailboxes.value : []) : null;
  const direct = org.ok ? directSendWords(first(org)) : null;
  const rows = [];
  if (ews) rows.push({ area: 'EWS', state: ews.state, words: ews.words, risk: ews.risk });
  if (smtp) rows.push({ area: 'SMTP AUTH', state: smtp.state, words: smtp.words, risk: smtp.risk });
  if (direct) rows.push({ area: 'Direct Send', state: direct.state, words: direct.words, risk: direct.risk });
  if (auth.ok) {
    const open = auth.value.filter(p => ['AllowBasicAuthPop', 'AllowBasicAuthImap', 'AllowBasicAuthWebServices'].some(k => yes(p[k])));
    rows.push({ area: 'Authentication policies', state: auth.value.length ? `${auth.value.length} polic${auth.value.length === 1 ? 'y' : 'ies'}` : 'None', words: open.length ? `${open.length} polic${open.length === 1 ? 'y still allows' : 'ies still allow'} Basic auth for POP, IMAP or EWS. Microsoft already turned Basic auth off for those protocols, so these settings no longer open anything, but they are worth cleaning up.` : 'No authentication policy allows Basic auth for POP, IMAP or EWS.', risk: open.length ? 'low' : 'ok' });
  }
  return {
    org, transport, auth, mailboxes, relay, ews, smtp, direct, rows,
    allowedApps: ews ? ews.allowed : [],
    mailboxRows: mailboxes.ok ? mailboxes.value : [],
  };
}

// ---------------------------------------------------------------- 4. DKIM key size and rotation

const DAY = 24 * 60 * 60 * 1000;
export function dkimKeyRows(rows = [], now = Date.now()) {
  return rows.map(r => {
    const sizes = [r.Selector1KeySize, r.Selector2KeySize].map(Number).filter(n => Number.isFinite(n) && n > 0);
    const active = String(r.SelectorAfterRotateOnDate || r.SelectorBeforeRotateOnDate || '');
    const keySize = sizes.length ? Math.min(...sizes) : null;
    const rotated = Date.parse(r.RotateOnDate || r.KeyCreationTime || '');
    const ageDays = Number.isFinite(rotated) ? Math.floor((now - rotated) / DAY) : null;
    const notes = [];
    let risk = 'ok';
    if (!yes(r.Enabled)) { notes.push('Signing is off: mail from this domain is signed with the onmicrosoft.com domain, which does not align with DMARC.'); risk = 'high'; }
    if (keySize && keySize < 2048) { notes.push(`The key is ${keySize}-bit. Rotate to 2048-bit (Rotate-DkimSigningConfig -KeySize 2048), then rotate again after the new selector is live to retire the old key.`); risk = risk === 'high' ? 'high' : 'medium'; }
    if (!keySize) notes.push('This module did not return the key size. Check it in the Defender portal or with Get-DkimSigningConfig | Format-List *KeySize*.');
    if (ageDays != null && ageDays > 365) { notes.push(`Last rotated ${ageDays} days ago. Many teams rotate once a year.`); if (risk === 'ok') risk = 'low'; }
    if (!notes.length) notes.push('2048-bit, signing on, rotated within the last year.');
    return {
      domain: r.Domain || DASH,
      enabled: yes(r.Enabled) ? 'Yes' : 'No',
      status: r.Status || DASH,
      keySize: keySize ? `${keySize}-bit` : 'Unknown',
      selector: active || DASH,
      rotated: Number.isFinite(rotated) ? new Date(rotated).toISOString().slice(0, 10) : DASH,
      ageDays,
      risk,
      words: notes.join(' '),
    };
  });
}

// ---------------------------------------------------------------- 6. Defender operations

const ACTION_WORDS = { Allow: 'Allow', Block: 'Block' };
export function tablRows(bundle) {
  const out = [];
  for (const [name, label] of [['senders', 'Domains and addresses'], ['urls', 'URLs'], ['files', 'Files']]) {
    const r = readOf(bundle, name);
    if (!r.ok) { out.push({ tab: label, failed: r }); continue; }
    for (const row of r.value) out.push({ tab: label, ...row, Action: ACTION_WORDS[row.Action] || row.Action || DASH });
  }
  return out;
}

export function tablFindings(rows = [], now = Date.now()) {
  const live = rows.filter(r => !r.failed);
  const allows = live.filter(r => r.Action === 'Allow');
  const never = allows.filter(r => !r.ExpirationDate);
  const unused = live.filter(r => r.LastUsedDate && now - Date.parse(r.LastUsedDate) > 90 * DAY);
  const lines = [];
  if (never.length) lines.push(`${never.length} allow entr${never.length === 1 ? 'y never expires' : 'ies never expire'}. An allow entry skips filtering for that sender, URL or file; give each one an end date.`);
  if (unused.length) lines.push(`${unused.length} entr${unused.length === 1 ? 'y has' : 'ies have'} not been used in over 90 days and can probably go.`);
  if (!lines.length) lines.push(live.length ? 'Every allow entry has an end date, and nothing looks stale.' : 'The Tenant Allow/Block List is empty.');
  return lines;
}

export function submissionWords(policy = {}, rule = {}) {
  const lines = [];
  const toMs = yes(policy.EnableReportToMicrosoft);
  const custom = [...asList(policy.ReportJunkAddresses), ...asList(policy.ReportPhishAddresses)];
  const uniq = [...new Set(custom)];
  if (toMs && uniq.length) lines.push(`User-reported messages go to Microsoft and to ${uniq.join(', ')}.`);
  else if (toMs) lines.push('User-reported messages go to Microsoft only. No reporting mailbox gets a copy, so the security team only sees them in Defender > Submissions.');
  else if (uniq.length) lines.push(`User-reported messages go only to ${uniq.join(', ')}, not to Microsoft, so Microsoft does not learn from them.`);
  else lines.push('The report submission policy did not say where reported messages go.');
  if (yes(policy.EnableThirdPartyAddress)) lines.push(`A third-party reporting tool is set up (${asList(policy.ThirdPartyReportAddresses).join(', ') || 'no address'}).`);
  if (rule && rule.Name) lines.push(`The report submission rule is ${String(rule.State || '').toLowerCase() || 'in place'}${asList(rule.SentTo).length ? ` and sends to ${asList(rule.SentTo).join(', ')}` : ''}.`);
  return lines;
}

export function alertPolicyRows(bundle) {
  const r = readOf(bundle, 'alertPolicies');
  if (!r.ok) return r;
  return { ok: true, value: r.value.map(a => ({ name: a.Name || DASH, category: a.Category || DASH, severity: a.Severity || DASH, status: yes(a.Disabled) ? 'Off' : 'On', type: yes(a.IsSystemRule) ? 'Default (Microsoft)' : 'Custom', notify: asList(a.NotifyUser).join(', ') || DASH })) };
}

export function defenderView(bundle, alertsBundle) {
  const tabl = tablRows(bundle);
  const policy = readOf(bundle, 'submissionPolicy');
  const rule = readOf(bundle, 'submissionRule');
  return {
    tabl,
    tablFindings: tablFindings(tabl),
    spoof: readOf(bundle, 'spoof'),
    submission: policy.ok ? submissionWords(first(policy), first(rule)) : null,
    submissionRead: policy,
    restricted: readOf(bundle, 'restricted'),
    alerts: alertsBundle ? alertPolicyRows(alertsBundle) : null,
  };
}

// ---------------------------------------------------------------- 7. Migration users

export function migrationUserRows(bundle) {
  const users = readOf(bundle, 'users');
  const moves = readOf(bundle, 'moves');
  const shapeUser = u => {
    const synced = Number(u.SyncedItemCount) || 0;
    const total = Number(u.TotalItemsInSourceMailboxCount) || 0;
    const skipped = Number(u.SkippedItemCount) || 0;
    let next = 'Nothing to do.';
    if (/fail/i.test(u.Status || '')) next = 'Read the error, fix the cause (permissions, endpoint, license or a hold), then resume the user from the batch. Get-MigrationUserStatistics -IncludeReport shows the full log.';
    else if (/stall/i.test(`${u.Status} ${u.StatusSummary}`)) next = 'Stalled usually means target throttling or content indexing and often clears on its own. Check again in a few hours before you change anything.';
    else if (skipped) next = `${skipped} item${skipped === 1 ? ' was' : 's were'} skipped. Review them in the report and accept the data loss or raise the bad item limit before you complete.`;
    else if (/synced/i.test(u.Status || '')) next = 'Synced and waiting for completion. Complete the batch in your cutover window.';
    return { identity: u.Identity || DASH, batch: u.BatchId || DASH, status: u.Status || DASH, summary: u.StatusSummary || DASH, items: total ? `${synced} of ${total}` : synced ? String(synced) : DASH, skipped, score: u.DataConsistencyScore || DASH, lastSync: u.LastSuccessfulSyncTimestamp || '', error: u.Error || '', next };
  };
  const shapeMove = m => ({ name: m.DisplayName || DASH, status: m.StatusDetail || DASH, percent: m.PercentComplete != null ? `${m.PercentComplete}%` : DASH, bad: Number(m.BadItemsEncountered) || 0, large: Number(m.LargeItemsEncountered) || 0, size: m.TotalMailboxSize || DASH, message: m.Message || '' });
  return { users: users.ok ? { ok: true, value: users.value.map(shapeUser) } : users, moves: moves.ok ? { ok: true, value: moves.value.map(shapeMove) } : moves };
}

// ---------------------------------------------------------------- 8. Hybrid, cloud side

export function hybridView(bundle) {
  const onPrem = readOf(bundle, 'onPremOrg');
  const rel = readOf(bundle, 'orgRelationships');
  const intra = readOf(bundle, 'intraOrg');
  const inbound = readOf(bundle, 'inbound');
  const outbound = readOf(bundle, 'outbound');
  const routing = readOf(bundle, 'routingDomains');
  const endpoints = readOf(bundle, 'endpoints');
  const oauth = readOf(bundle, 'oauth');
  const has = r => r.ok && r.value.length > 0;
  const hybrid = has(onPrem) || has(inbound) || has(outbound) || (endpoints.ok && endpoints.value.some(e => /ExchangeRemoteMove/i.test(e.EndpointType || '')));
  const checks = [];
  checks.push({ check: 'Hybrid configuration', result: has(onPrem) ? `Found: ${onPrem.value.map(o => o.Name).join(', ')}` : 'No on-premises organization object', words: has(onPrem) ? 'The Hybrid Configuration Wizard has run against this tenant.' : 'No Hybrid Configuration Wizard object in Exchange Online. That is normal for a cloud-only tenant.' });
  const central = outbound.ok ? outbound.value.filter(c => yes(c.RouteAllMessagesViaOnPremises)) : [];
  checks.push({ check: 'Centralized mail transport', result: !outbound.ok ? 'Could not read' : central.length ? `On (${central.map(c => c.Name).join(', ')})` : has(outbound) ? 'Off' : 'No on-premises connector', words: central.length ? 'All internet mail from Exchange Online goes through on premises first. It adds latency and makes on premises a dependency for cloud mail.' : 'Exchange Online sends internet mail directly.' });
  const tlsWeak = [...(inbound.ok ? inbound.value : []).filter(c => !yes(c.RequireTls) || !c.TlsSenderCertificateName), ...(outbound.ok ? outbound.value : []).filter(c => !/DomainValidation|CertificateValidation/i.test(c.TlsSettings || ''))];
  if (has(inbound) || has(outbound)) checks.push({ check: 'Hybrid connector TLS', result: tlsWeak.length ? `${tlsWeak.length} connector${tlsWeak.length === 1 ? '' : 's'} without certificate checks` : 'Certificate checks on', words: tlsWeak.length ? 'Hybrid connectors should require TLS and match the on-premises certificate name, so only your servers can use them.' : 'Hybrid connectors require TLS and check the certificate.' });
  const freeBusy = rel.ok ? rel.value.filter(r => yes(r.FreeBusyAccessEnabled)) : [];
  checks.push({ check: 'Free/busy and organization relationships', result: !rel.ok ? 'Could not read' : rel.value.length ? `${rel.value.length} relationship${rel.value.length === 1 ? '' : 's'}, ${freeBusy.length} with free/busy` : 'None', words: rel.value?.length ? 'Free/busy, MailTips and photos between the two sides use these. Since 31 October 2025 they also need the dedicated Exchange hybrid app.' : 'No organization relationships.' });
  const moves = rel.ok ? rel.value.filter(r => yes(r.MailboxMoveEnabled)) : [];
  if (moves.length) checks.push({ check: 'Cross-tenant mailbox moves', result: moves.map(r => `${r.Name} (${r.MailboxMoveCapability || 'capability not set'})`).join(', '), words: 'Each migrating user also needs the Cross Tenant User Data Migration add-on license, mailboxes on hold do not move, and the source mailbox is deleted when the move completes.' });
  checks.push({ check: 'OAuth to on premises', result: has(intra) ? `${intra.value.length} intra-organization connector${intra.value.length === 1 ? '' : 's'}` : 'None', words: has(intra) ? 'OAuth between Exchange Online and on premises is set up (the Hybrid Configuration Wizard creates this).' : 'No intra-organization connector, so free/busy uses DAuth through the organization relationship, or there is no hybrid.' });
  checks.push({ check: 'Hybrid routing domain', result: has(routing) ? routing.value.map(d => d.DomainName).join(', ') : 'None', words: has(routing) ? 'Mail to cloud mailboxes from on premises is addressed to this domain.' : 'No tenant.mail.onmicrosoft.com accepted domain.' });
  return { hybrid, checks, onPrem, rel, intra, inbound, outbound, routing, endpoints, oauthOn: oauth.ok ? first(oauth).OAuth2ClientProfileEnabled : null };
}

// ---------------------------------------------------------------- 5. Historical searches

export function historyRows(bundle) {
  const r = readOf(bundle, 'searches');
  if (!r.ok) return r;
  return { ok: true, value: r.value.map(s => ({ title: s.ReportTitle || DASH, type: s.ReportType || DASH, status: s.Status || DASH, submitted: s.SubmitDate || '', from: s.StartDate || '', to: s.EndDate || '', rows: s.Rows ?? DASH, jobId: s.JobId || '' })) };
}

export function historicalSearchCommand({ sender = '', recipient = '', days = 30, title = 'Ex360 extended trace' } = {}) {
  const q = v => `'${String(v).replace(/'/g, "''")}'`;
  const parts = [`Start-HistoricalSearch -ReportTitle ${q(title)} -ReportType MessageTrace -StartDate (Get-Date).AddDays(-${Math.min(90, Math.max(1, Number(days) || 30))}) -EndDate (Get-Date)`];
  if (sender) parts.push(`-SenderAddress ${q(sender)}`);
  if (recipient) parts.push(`-RecipientAddress ${q(recipient)}`);
  parts.push('-NotifyAddress <you@yourdomain>');
  return parts.join(' ');
}

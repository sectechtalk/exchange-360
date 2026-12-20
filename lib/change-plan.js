// Plan a change: builds a written change plan (snapshot, steps, verify, rollback, communication) for common
// Exchange Online changes. Ex360 never runs any of these commands: the plan is text to copy into a change
// ticket and run yourself in Exchange Online PowerShell after approval. Pure, so tests can check every plan.

const q = v => `'${String(v ?? '').replace(/'/g, "''")}'`;

export const CHANGE_TYPES = [
  {
    id: 'rule-new', title: 'Add a mail flow rule (audit first)', risk: 'Medium',
    fields: [{ id: 'name', label: 'Rule name', value: 'Block executable attachments' }, { id: 'condition', label: 'Condition (PowerShell parameters)', value: '-AttachmentExtensionMatchesWords exe,js,vbs' }, { id: 'action', label: 'Action (PowerShell parameters)', value: '-RejectMessageReasonText "Executable attachments are blocked."' }],
    build: f => ({
      why: 'A new mail flow rule can stop real mail. Run it in audit mode first and read the matches before you enforce it.',
      steps: [
        `New-TransportRule -Name ${q(f.name)} ${f.condition} ${f.action} -Mode AuditAndNotify -Comments 'Change <ticket>: audit first'`,
        'Wait 24 to 72 hours. Read matches in Exchange admin center > Reports > Mail flow > Mail flow rule report, or in message trace detail (event "Transport rule").',
        `Set-TransportRule -Identity ${q(f.name)} -Mode Enforce`,
      ],
      verify: [`Get-TransportRule -Identity ${q(f.name)} | Format-List Name, State, Mode, Priority, Conditions, Actions`, 'Send a test message that should match and one that should not; trace both.'],
      rollback: [`Disable-TransportRule -Identity ${q(f.name)} -Confirm:$false`, 'Remove it later with Remove-TransportRule once the ticket closes.'],
      comms: 'Tell the help desk which messages the rule will stop and what the sender sees in the NDR.',
    }),
  },
  {
    id: 'dmarc-step', title: 'Tighten a DMARC policy', risk: 'Medium',
    fields: [{ id: 'domain', label: 'Domain', value: 'contoso.com' }, { id: 'from', label: 'Current policy', value: 'quarantine' }, { id: 'to', label: 'New policy', value: 'reject' }, { id: 'rua', label: 'rua address', value: 'dmarc-reports@contoso.com' }],
    build: f => ({
      why: `Moving ${f.domain} from p=${f.from} to p=${f.to} tells receivers to ${f.to === 'reject' ? 'refuse' : 'junk'} mail that fails DMARC. Any real service that is not aligned stops delivering.`,
      steps: [
        'Read the last 14 days of aggregate reports in Ex360 > DMARC reports. Every source you recognize must pass.',
        `At your DNS host, change the TXT record _dmarc.${f.domain} to: v=DMARC1; p=${f.to}; rua=mailto:${f.rua}; adkim=r; aspf=r; pct=100`,
      ],
      verify: [`Resolve-DnsName -Type TXT _dmarc.${f.domain}`, 'Check the next day of aggregate reports: the disposition for failing sources changes.'],
      rollback: [`Put the TXT record back to p=${f.from}. DNS TTL decides how fast receivers see it (often one hour).`],
      comms: 'Tell owners of third-party senders (marketing, HR, ticketing) the date, so they can confirm DKIM for your domain is on.',
    }),
  },
  {
    id: 'reject-direct-send', title: 'Reject Direct Send', risk: 'Medium',
    fields: [],
    build: () => ({
      why: 'Direct Send lets anyone send unauthenticated mail to your MX as your own domain. Devices that use it (printers, scanners, line-of-business apps) stop working when you reject it.',
      steps: [
        'Find Direct Send traffic: message trace for mail from your domains to your domains with no authentication, or the Exchange admin center Inbound messages report by connector.',
        'Move each device to a certificate-based inbound connector, SMTP AUTH client submission, or High Volume Email.',
        'Set-OrganizationConfig -RejectDirectSend $true',
      ],
      verify: ['Get-OrganizationConfig | Format-List RejectDirectSend', 'Send a test from an outside host as your domain to your MX: it should be rejected with 550 5.7.68.'],
      rollback: ['Set-OrganizationConfig -RejectDirectSend $false'],
      comms: 'Tell facilities and app owners which devices must be moved first, and the cutover date.',
    }),
  },
  {
    id: 'smtp-auth-off', title: 'Turn off SMTP AUTH for the organization', risk: 'Medium',
    fields: [{ id: 'keep', label: 'Mailboxes that keep it (comma separated, optional)', value: 'scanner3@contoso.com' }],
    build: f => {
      const keep = String(f.keep || '').split(',').map(s => s.trim()).filter(Boolean);
      return {
        why: 'Basic auth for SMTP AUTH goes off by default at the end of December 2026. Turning SMTP AUTH off now, with named exceptions, shows exactly who still needs it.',
        steps: [
          'Exchange admin center > Reports > Mail flow > SMTP AUTH clients report: list every account that sent with SMTP AUTH in the last 30 days.',
          ...keep.map(m => `Set-CASMailbox -Identity ${q(m)} -SmtpClientAuthenticationDisabled $false`),
          'Set-TransportConfig -SmtpClientAuthenticationDisabled $true',
        ],
        verify: ['Get-TransportConfig | Format-List SmtpClientAuthenticationDisabled', 'Get-CASMailbox -ResultSize Unlimited | Where-Object SmtpClientAuthenticationDisabled -eq $false | Format-Table Name, PrimarySmtpAddress'],
        rollback: ['Set-TransportConfig -SmtpClientAuthenticationDisabled $false'],
        comms: 'Tell app owners on the SMTP AUTH clients report to move to OAuth or a relay connector before the date.',
      };
    },
  },
  {
    id: 'ews-allow-app', title: 'Allow only named apps to use EWS', risk: 'High',
    fields: [{ id: 'apps', label: 'App IDs to allow (comma separated)', value: '00000000-0000-0000-0000-000000000000' }],
    build: f => {
      const apps = String(f.apps || '').split(',').map(s => s.trim()).filter(Boolean);
      return {
        why: 'An allow list stops every EWS app that is not on it. EWS stops for everyone on 1 April 2027 anyway, so every app on the list needs a Microsoft Graph migration date.',
        steps: [
          'Microsoft 365 admin center > Reports > Usage > EWS usage: list every app ID still calling EWS.',
          `Set-OrganizationConfig -EwsEnabled $true -EwsApplicationAccessPolicy EnforceAllowList -EwsAllowedAppIDs ${apps.map(q).join(',') || "'<app id>'"}`,
        ],
        verify: ['Get-OrganizationConfig -RetrieveEwsOperationAccessPolicy | Format-List EwsEnabled, EwsApplicationAccessPolicy, EwsAllowedAppIDs'],
        rollback: ['Set-OrganizationConfig -EwsApplicationAccessPolicy $null -EwsAllowedAppIDs $null', 'Note: before you change it, save the current EwsAllowedAppIDs (Ex360 > Config snapshots), because Microsoft pre-filled it for some tenants.'],
        comms: 'Tell each app owner on the list their Graph migration deadline (before 1 April 2027).',
      };
    },
  },
  {
    id: 'dkim-rotate', title: 'Rotate a DKIM key to 2048-bit', risk: 'Low',
    fields: [{ id: 'domain', label: 'Domain', value: 'contoso.com' }],
    build: f => ({
      why: 'Rotation signs with the other selector and a new key. Receivers that cached the old key keep verifying because the old selector stays published.',
      steps: [
        `Get-DkimSigningConfig -Identity ${q(f.domain)} | Format-List Selector1CNAME, Selector2CNAME, Selector1KeySize, Selector2KeySize, RotateOnDate`,
        'Confirm both selector1._domainkey and selector2._domainkey CNAMEs exist at your DNS host.',
        `Rotate-DkimSigningConfig -Identity ${q(f.domain)} -KeySize 2048`,
        'The new key takes effect after about four days. To move the second selector to 2048-bit too, rotate again after that.',
      ],
      verify: [`Get-DkimSigningConfig -Identity ${q(f.domain)} | Format-List Status, SelectorBeforeRotateOnDate, SelectorAfterRotateOnDate, RotateOnDate`, 'Send a message to an outside mailbox and read the DKIM-Signature s= tag in the headers.'],
      rollback: ['A rotation cannot be undone. If signing breaks, check the selector CNAMEs; as a last resort turn signing off with Set-DkimSigningConfig -Enabled $false.'],
      comms: 'No user impact expected. Note the date in the ticket for next year\'s rotation.',
    }),
  },
  {
    id: 'connector-tls', title: 'Require TLS on an outbound connector', risk: 'Medium',
    fields: [{ id: 'name', label: 'Connector name', value: 'To Fabrikam partner' }, { id: 'domain', label: 'Certificate domain', value: 'mail.fabrikam.example' }],
    build: f => ({
      why: 'With certificate validation, mail on this connector is held (and later bounces) if the partner\'s certificate does not match.',
      steps: [
        `Get-OutboundConnector -Identity ${q(f.name)} | Format-List TlsSettings, TlsDomain, SmartHosts, RecipientDomains`,
        `Ask the partner to confirm their certificate covers ${f.domain}.`,
        `Set-OutboundConnector -Identity ${q(f.name)} -TlsSettings DomainValidation -TlsDomain ${q(f.domain)}`,
      ],
      verify: [`Test the connector in the Exchange admin center (Connectors > ${f.name} > Validate this connector).`, 'Trace a test message; the detail shows the TLS version and certificate.'],
      rollback: [`Set-OutboundConnector -Identity ${q(f.name)} -TlsSettings EncryptionOnly`],
      comms: 'Tell the partner the date, and who to call if mail queues.',
    }),
  },
  {
    id: 'external-forwarding-off', title: 'Turn off automatic external forwarding', risk: 'Medium',
    fields: [{ id: 'policy', label: 'Outbound spam policy', value: 'Default' }],
    build: f => ({
      why: 'Automatic forwarding to outside addresses is a common data leak after an account is taken over. Turning it off stops inbox rules and mailbox forwarding to external addresses.',
      steps: [
        'List mailboxes that forward outside today: Get-Mailbox -ResultSize Unlimited | Where-Object { $_.ForwardingSmtpAddress } | Format-Table Name, ForwardingSmtpAddress',
        'For business needs, create a separate outbound spam policy with AutoForwardingMode On scoped to those users.',
        `Set-HostedOutboundSpamFilterPolicy -Identity ${q(f.policy)} -AutoForwardingMode Off`,
      ],
      verify: [`Get-HostedOutboundSpamFilterPolicy -Identity ${q(f.policy)} | Format-List AutoForwardingMode`, 'A forwarded message now bounces with 550 5.7.520.'],
      rollback: [`Set-HostedOutboundSpamFilterPolicy -Identity ${q(f.policy)} -AutoForwardingMode Automatic`],
      comms: 'Tell users who forward to personal mail that it stops on the date.',
    }),
  },
];

export function changeType(id) {
  return CHANGE_TYPES.find(t => t.id === id) || CHANGE_TYPES[0];
}

export function buildPlan(id, values = {}) {
  const type = changeType(id);
  const f = Object.fromEntries(type.fields.map(x => [x.id, values[x.id] ?? x.value]));
  const body = type.build(f);
  return {
    id: type.id, title: type.title, risk: type.risk, ...body,
    before: ['Take a snapshot in Ex360 > Config snapshots and note its name in the ticket.', 'Record who approved the change and the maintenance window.'],
    after: ['Take a second snapshot and compare it with the first in Config snapshots. Only the setting you meant to change should differ.'],
  };
}

export function planMarkdown(plan) {
  const list = (items, numbered) => items.map((s, i) => `${numbered ? `${i + 1}.` : '-'} ${/^[A-Z][a-z]+-[A-Za-z]+ /.test(s) || s.startsWith('Get-') ? `\`${s}\`` : s}`).join('\n');
  return [
    `# Change plan: ${plan.title}`,
    '',
    `Risk: ${plan.risk}. Written by Exchange 360, which never runs these commands. Run them yourself after approval.`,
    '',
    '## Why', plan.why, '',
    '## Before', list(plan.before), '',
    '## Steps', list(plan.steps, true), '',
    '## Verify', list(plan.verify), '',
    '## After', list(plan.after), '',
    '## Roll back', list(plan.rollback), '',
    '## Who to tell', plan.comms, '',
  ].join('\n');
}

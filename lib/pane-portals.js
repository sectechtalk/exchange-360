// Every pane on every page links to the portal page that shows or changes the same thing.
// PANE_PORTALS[view] is the page's default portal; BY_TITLE[view][pane heading] overrides it for one pane.
// Pure, so the browser and the tests share one answer.
export const PANE_PORTALS = {
  setup: 'app-consent', start: 'eac-home', 'project-setup': 'eac-home', needs: 'licenses', asked: 'eac-home', glossary: 'eac-home', learn: 'eac-home', playbooks: 'eac-home', feedback: 'eac-home',
  review: 'eac-home', licenses: 'licenses', domains: 'accepted-domains', connectors: 'connectors', rules: 'transport-rules',
  security: 'threat-policies', 'sec-antiphish': 'anti-phish', 'sec-antispam': 'anti-spam', 'sec-antimalware': 'anti-malware', 'sec-safeattach': 'safe-attachments', 'sec-safelinks': 'safe-links',
  'sec-tabl': 'tabl', 'tabl-senders': 'tabl-senders', 'tabl-spoof': 'tabl-spoof', 'tabl-urls': 'tabl-urls', 'tabl-files': 'tabl-files', 'tabl-ips': 'tabl-ips', 'tabl-teams': 'tabl-teams',
  'sec-emailauth': 'email-auth', 'sec-advdelivery': 'advanced-delivery', 'sec-enhanced': 'enhanced-filtering', 'sec-quarantine': 'quarantine-policies',
  config: 'eac-home', 'config-org': 'eac-home', 'config-auth': 'auth-policies', 'config-mrm': 'retention', 'config-mailbox': 'owa-mobile', health: 'service-health', migrations: 'migrations', 'admin-roles': 'admin-roles', 'pim-exchange': 'pim-groups', 'pim-matrix': 'pim-groups',
  'user-roles': 'user-roles', 'role-assignments': 'role-assignments', 'app-rbac': 'app-rbac', onprem: 'hybrid', legacy: 'legacy', 'defender-ops': 'defender-ops', 'dmarc-reports': 'dmarc-reports', 'dns-check': 'dns-check', 'tls-flow': 'tls-flow', 'plan-change': 'plan-change',
  dlp: 'dlp', labels: 'labels', 'retention-cc': 'retention-purview', ediscovery: 'ediscovery', 'compliance-admin': 'compliance-admin',
  audit: 'audit', changes: 'changes', snapshots: 'changes',
  'rcp-shared': 'mailboxes', 'rcp-resources': 'resources', 'rcp-forwarding': 'forwarding', 'rcp-groups': 'groups', 'rcp-dynamic': 'groups', 'rcp-m365': 'groups-m365', 'group-authority': 'pim-groups',
  'mb-recipient': 'mailboxes', 'mb-forward': 'forwarding', 'mb-rules': 'forwarding', 'mb-delegation': 'delegation', 'mb-groups': 'groups', 'gm-matrix': 'groups', 'gm-wizard': 'groups', 'gm-powershell': 'groups',
  'mb-policies': 'preset-policies', 'mb-protocols': 'owa-mobile', 'mb-signins': 'signins', 'mb-findings': 'user-account',
  'mb-compliance': 'dlp', 'mb-ca': 'conditional-access', 'mb-xdr': 'xdr',
  'mb-licenses': 'user-account', 'mb-folders': 'folder-permissions', 'mb-devices': 'mobile-devices', 'mb-messages': 'message-trace', 'dlp-backtest': 'dlp-backtest', 'dlp-livetest': 'dlp-livetest', 'rule-test': 'rule-test', holds: 'holds', 'mailbox-quotas': 'mailbox-usage', 'mailbox-quota-runs': 'mailbox-usage', 'retention-map': 'retention-map', 'mb-quarantine': 'lockouts', 'mb-changes': 'changes', 'mb-clients': 'email-apps', 'email-apps': 'email-apps',
  trace: 'message-trace', nexthop: 'transport-rules', quarantine: 'quarantine-messages', hops: 'header-analyzer', outlook: 'support',
};

export const BY_TITLE = {
  needs: {},
  domains: { Domains: 'domains', 'DKIM signing in Exchange Online': 'dkim', 'Remote domains': 'remote-domains', 'Check any domain live': 'spf-dmarc', 'DKIM key size and rotation': 'dkim' },
  security: { 'Which policy wins': 'preset-policies', 'Threat policy pages': 'threat-policies' },
  'sec-antispam': { 'Anti-spam outbound': 'outbound-spam' },
  'sec-safeattach': { 'Global settings': 'safe-attachments' },
  'sec-emailauth': { DKIM: 'email-auth', ARC: 'email-auth' },
  'sec-quarantine': { 'Global settings': 'quarantine-policies' },
  config: {},
  health: { 'Other status pages that affect mail flow': 'service-health' },
  connectors: { 'Connector health': 'connectors', 'Queued messages by connector': 'queued-messages', 'Queued messages': 'queued-messages', 'MX health': 'domains' },
  'mb-policies': { 'Security policies': 'preset-policies', Quarantine: 'quarantine', 'Transport rules, in priority order': 'transport-rules', Connectors: 'connectors', Holds: 'retention' },
  'mb-protocols': { 'Authentication policy': 'auth-policies' },
  'mb-delegation': {},
  'admin-roles': { 'Microsoft Entra roles that reach Exchange Online': 'admin-roles', 'Purview and Defender role groups for email': 'compliance-admin' },
  'app-rbac': {},
  'group-authority': { 'Exchange role groups and PIM groups': 'admin-roles', 'In plain words': 'groups' },
  'pim-matrix': { 'Scenario 2': 'mailboxes', 'Scenario 3': 'conditional-access', 'Steps that need PowerShell': 'admin-roles' },
  'pim-exchange': { 'Part 4A': 'admin-roles', 'Part 4B': 'admin-roles', 'Part 6': 'audit', 'All the PowerShell': 'admin-roles' },
  dlp: {},
  holds: { 'Every mailbox': 'mailboxes', 'Inactive mailboxes': 'holds-inactive', 'Deleted users': 'holds-deleted', 'Deleted groups': 'holds-deleted', 'Organization-wide holds': 'retention-purview', 'Retention policies': 'retention-purview', 'eDiscovery holds': 'holds-ediscovery', 'Mailbox restore requests': 'mailboxes', 'Recovery scenarios': 'holds-inactive' },
  'mb-quarantine': { 'Account (signing in anywhere)': 'signins', 'Email on phones and tablets': 'mobile-devices', 'Computers and other devices': 'intune-devices', 'Quarantine for this recipient': 'quarantine-messages', 'Quarantined messages': 'quarantine-messages', 'Teams messages held': 'quarantine-messages', 'Files held': 'quarantine-messages' },
  'mb-clients': { 'Sign-ins to Exchange Online': 'signins', 'Exchange mobile devices': 'mobile-devices', 'Email apps usage report': 'email-apps', 'Mail apps Intune found': 'intune-devices' },
  nexthop: { Configuration: 'eac-home', 'Topology at a glance': 'eac-home', 'Test message': 'message-trace', 'Compare with message trace': 'message-trace', Examples: 'transport-rules', 'Message path': 'connectors', 'Mail flow lanes': 'connectors', Prediction: 'transport-rules' },
};

// Recipient: the admin center list depends on what the recipient is.
export function recipientPortal(kind) {
  return kind === 'mailbox' ? 'mailboxes' : kind === 'm365group' ? 'groups-m365' : kind === 'group' ? 'groups' : 'contacts';
}

// Headings are matched on their start, so "Exchange retention (MRM) and ..." matches "Exchange retention (MRM)".
export function panePortal(view, title, kind) {
  const overrides = BY_TITLE[view] || {};
  const key = Object.keys(overrides).find(k => String(title || '').startsWith(k));
  if (key) return overrides[key];
  if (view === 'mb-quarantine' && /^\d+ quarantined message/.test(title || '')) return 'quarantine-messages';
  if (view === 'mb-recipient') {
    if (/^(Pick a recipient|General|Email addresses)/.test(title || '')) return recipientPortal(kind);
    if (/^(Owners|Members|Settings|Delivery management)/.test(title || '')) return kind === 'm365group' ? 'groups-m365' : kind === 'publicfolder' ? 'contacts' : 'groups';
  }
  return PANE_PORTALS[view] || 'eac-home';
}

// Purview > Settings > Roles and scopes > Role groups: the Type, Users and Security groups columns.
// Get-RoleGroup has no built-in flag, so Type comes from the role group names the portal listed as
// "Built-in" when it was read live on 2026-12-08 (79 groups, every one Built-in). A name that is not on
// that list shows "Custom". The portal's own word for a custom group has not been seen live yet.
export const BUILTIN_READ_ON = '2026-12-08';
export const BUILTIN_ROLE_GROUPS = [
  'Attack Simulator Administrators', 'Attack Simulator Payload Authors', 'Audit Manager', 'Audit Reader', 'Billing Administrator',
  'Communication Compliance', 'Communication Compliance Administrators', 'Communication Compliance Analysts', 'Communication Compliance Investigators', 'Communication Compliance Viewers',
  'Compliance Administrator', 'Compliance Data Administrator', 'Compliance Manager Administrators', 'Compliance Manager Assessors', 'Compliance Manager Contributors', 'Compliance Manager Readers',
  'Content Explorer Content Viewer', 'Content Explorer List Viewer', 'Data Catalog Curators', 'Data Estate Insights Admins', 'Data Estate Insights Readers', 'Data Governance', 'Data Investigator',
  'Data Security AI Admins', 'Data Security AI Content Viewers', 'Data Security AI Viewers', 'Data Security Investigation Admins', 'Data Security Investigation Investigators', 'Data Security Investigation Reviewers',
  'Data Security Management', 'Data Security Viewers', 'Data Source Administrators', 'DSPM Admins', 'DSPM Analysts', 'DSPM Investigators', 'eDiscovery Manager', 'Exact Data Match Upload Admins', 'Global Reader',
  'Information Protection', 'Information Protection ABAC Attribute Assignment Administrators', 'Information Protection ABAC Attribute Assignment Readers', 'Information Protection ABAC Attribute Definition Administrators',
  'Information Protection ABAC Attribute Definition Readers', 'Information Protection ABAC Policy Administrators', 'Information Protection ABAC Policy Readers', 'Information Protection Admins', 'Information Protection Analysts',
  'Information Protection Investigators', 'Information Protection Readers', 'Insider Risk Management', 'Insider Risk Management Admins', 'Insider Risk Management Analysts', 'Insider Risk Management Approvers',
  'Insider Risk Management Auditors', 'Insider Risk Management Investigators', 'Insider Risk Management Session Approvers', 'IRM Contributors', 'Knowledge Administrators', 'MailFlow Administrator', 'Organization Management',
  'Privacy Management', 'Privacy Management Administrators', 'Privacy Management Analysts', 'Privacy Management Contributors', 'Privacy Management Investigators', 'Privacy Management Viewers', 'Purview Administrators',
  'Purview Agent Management', 'Purview Consumption Management', 'Quarantine Administrator', 'Records Management', 'Reviewer', 'Security Administrator', 'Security Operator', 'Security Reader', 'Service Assurance User',
  'Subject Rights Request Administrators', 'Subject Rights Request Approvers', 'Supervisory Review',
];

// "Organization Management", "OrganizationManagement" and "OrganizationManagement_1a2b3c4d" are the same group.
const key = s => String(s || '').replace(/_[0-9a-f-]{6,}$/i, '').replace(/[^a-z0-9]/gi, '').toLowerCase();
const BUILTIN_KEYS = new Set(BUILTIN_ROLE_GROUPS.map(key));

export function roleGroupType(...names) {
  const given = names.filter(n => n != null && String(n).trim() !== '');
  if (!given.length) return '';
  return given.some(n => BUILTIN_KEYS.has(key(n))) ? 'Built-in' : 'Custom';
}

// Get-RoleGroupMember RecipientType / RecipientTypeDetails: anything that names a group is a security group.
export const isGroupMember = m => /group/i.test(`${m?.RecipientTypeDetails || ''} ${m?.RecipientType || ''}`);

// Members typed by Get-RoleGroupMember split into users and security groups. When the typed read did not
// run or failed (MemberTypes missing), the split is unknown: null, never an empty list or 0.
export function splitMembers(group) {
  const raw = group?.MemberTypes;
  if (raw == null || typeof raw !== 'object') return { users: null, groups: null };
  const typed = Array.isArray(raw) ? raw : [raw]; // one member can arrive as a bare object
  const name = m => String(m.DisplayName || m.Name || m.PrimarySmtpAddress || '').trim();
  const users = typed.filter(m => !isGroupMember(m)).map(name).filter(Boolean);
  const groups = typed.filter(isGroupMember).map(name).filter(Boolean);
  return { users, groups };
}

// Organization > Access and assignments > PIM access matrix.
// Every way a PIM-managed Entra group can give someone Exchange Online access, whether the portal, PowerShell or both
// can set it up, and how far it was proven in example.com. Owner request, 2026-12-02: "I want a matrix documented
// and the manual steps verified, not just looked up on Learn ... I want the example scenarios also done in PowerShell only."
// The step-by-step role group runbook is the PIM elevation to Exchange roles page (#pim-exchange); this page links to it.
// Static and pure: nothing is read from the tenant. Lab runs: 2026-12-02 and 2026-12-04/05 (Pacific), LAB- objects only.

export const LIVE = 'Checked live';
export const ASSUMED = 'Assumed working';
export const REFUSED = 'Refused live';
export const UNCONFIRMED = 'Not confirmed live';

export const PIM_MATRIX_HEADERS = ['What the PIM group unlocks', 'Set up in the portal', 'Set up in PowerShell', 'Link made', 'Rights arrive after activation', 'How we know'];

// portal / ps: 'Yes', 'No', or a short note.
export const PIM_MATRIX = [
  {
    id: 'builtin-rg', what: 'Built-in Exchange role group (for example Recipient Management)',
    portal: 'No. The Admins picker does not list a plain Entra security group.', ps: 'Yes: Add-RoleGroupMember',
    link: LIVE, rights: ASSUMED,
    how: 'Picker checked live 2026-12-02. Add-RoleGroupMember with a plain security group ran on the custom role groups below; the cmdlet is the same for built-in ones.',
  },
  {
    id: 'custom-rg', what: 'Custom role group made of built-in roles',
    portal: 'Role group yes (Add role group); adding the PIM group no.', ps: 'Yes: New-RoleGroup, Add-RoleGroupMember',
    link: LIVE, rights: ASSUMED,
    how: 'Exchange Data Recovery role and LAB-Data Recovery (restore only) each list their PIM group as RecipientType Group (2026-12-02, 2026-12-04).',
  },
  {
    id: 'custom-role', what: 'Custom management role (only the cmdlets you allow)',
    portal: 'No. No portal creates a management role or trims its cmdlets.', ps: 'Yes: New-ManagementRole -Parent, Remove-ManagementRoleEntry',
    link: LIVE, rights: ASSUMED,
    how: 'LAB-Recoverable Items Restore keeps only Get-RecoverableItems and Restore-RecoverableItems (2026-12-04). Activation and approval for LAB-PIM Restore Only worked 2026-12-05; Exchange had not yet shown the cmdlets one minute later.',
  },
  {
    id: 'scoped-rg', what: 'Role group limited to some mailboxes (management scope)',
    portal: 'Pick an existing scope under Write scope only; no portal creates a scope.', ps: 'Yes: New-ManagementScope, New-RoleGroup -CustomRecipientWriteScope',
    link: LIVE, rights: ASSUMED,
    how: 'LAB-Scoped Recipient Admins (Mail Recipients, scope Lab Recipients) accepted LAB-PIM Recipient Admins (2026-12-04).',
  },
  {
    id: 'entra-role', what: 'Entra role Exchange Administrator or Exchange Recipient Administrator',
    portal: 'Yes: PIM > Microsoft Entra roles > Add assignments (no Exchange step at all).', ps: 'Yes: New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest',
    link: UNCONFIRMED, rights: UNCONFIRMED,
    how: 'Portal route seen live 2026-12-02. Not assigned or activated in the lab. A group needs "Microsoft Entra roles can be assigned to the group" = Yes to hold an Entra role.',
  },
  {
    id: 'full-access', what: 'Full Access on a shared mailbox',
    portal: 'Not tried in the portal.', ps: 'Yes: Add-MailboxPermission -User <group>',
    link: LIVE, rights: ASSUMED,
    how: 'Add-MailboxPermission LAB-Shared PIM Test -User LAB-PIM Shared Access -AccessRights FullAccess worked (2026-12-04). AutoMapping does not apply to a group.',
  },
  {
    id: 'send-as', what: 'Send As on a shared mailbox',
    portal: 'Not tried in the portal.', ps: 'Yes: Add-RecipientPermission -Trustee <group>',
    link: LIVE, rights: ASSUMED,
    how: 'Add-RecipientPermission LAB-Shared PIM Test -Trustee LAB-PIM Shared Access -AccessRights SendAs worked (2026-12-04).',
  },
  {
    id: 'm365', what: 'Microsoft 365 group as the PIM group (role group member, Full Access, Send As)',
    portal: 'No.', ps: 'Refused',
    link: REFUSED, rights: REFUSED,
    how: 'Add-RoleGroupMember, Add-MailboxPermission and Add-RecipientPermission with LAB-PIM M365 Test all answered "not found" (2026-12-04, by alias; by email address not tried). PIM for Groups itself accepted the Microsoft 365 group. Use a plain security group.',
  },
  {
    id: 'ca', what: 'Conditional Access on activation (authentication context)',
    portal: 'Yes: CA > Authentication contexts, then PIM Settings > Member > Edit > "On activation, require".', ps: 'Yes: Update-MgIdentityConditionalAccessAuthenticationContextClassReference, New-MgIdentityConditionalAccessPolicy, Update-MgPolicyRoleManagementPolicyRule',
    link: LIVE, rights: UNCONFIRMED,
    how: 'Context c3 "LAB-PIM elevation", CA policy "LAB-PIM elevation requires MFA" and the PIM rule on LAB-PIM Recipient Admins were all set with PowerShell (2026-12-04). An activation that triggers c3 has not been run. Exchange Online has no setting of its own for this: the check happens at PIM activation, in Entra.',
  },
];

export const PIM_MATRIX_LEGEND = [
  [LIVE, 'Done in example.com and read back.'],
  [ASSUMED, 'The PIM activation and approval worked live, but Exchange showing the new rights was not seen before the one-hour activation ended. The tenant admin closed this step as working on 2026-12-07.'],
  [REFUSED, 'Tried live and Exchange or PIM said no.'],
  [UNCONFIRMED, 'Not run in the lab.'],
];

// Each scenario: portal steps (what can be clicked) and a PowerShell-only version (everything, start to finish).
export const PIM_SCENARIOS = [
  {
    id: 'restore',
    title: 'Scenario 1: Help desk restores deleted items for 2 hours, with approval',
    goal: 'LAB-helpdesk1 can run Get-RecoverableItems and Restore-RecoverableItems only while activated, after LAB-approver1 approves.',
    portal: [
      'Entra > Groups > New group: Security, Assigned, "Microsoft Entra roles can be assigned to the group" No. Name LAB-PIM Restore Only.',
      'PIM > Groups > LAB-PIM Restore Only > Settings > Member > Edit: 2 hours, Azure MFA, justification, approval by LAB-approver1. Update.',
      'Assignments (Preview) > Add assignments: Member, LAB-helpdesk1, Eligible. Assign.',
      'The custom role and the link to Exchange have no portal step: run the Exchange part of the PowerShell below.',
      'LAB-helpdesk1: My roles > Groups > Activate. LAB-approver1: Approve requests | Groups > Requests for role activations > Approve.',
    ],
    status: 'Group, PIM rules, eligibility, custom role, role group and link: checked live. Activation (PowerShell) and approval (portal): checked live 2026-12-05. Cmdlets appearing in Exchange: assumed working.',
    ps: `# ---- As the admin, Microsoft Graph (one sign-in)
Connect-MgGraph -Scopes Group.ReadWrite.All,User.Read.All,RoleManagementPolicy.ReadWrite.AzureADGroup,PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup
$hd = (Get-MgUser -Filter "displayName eq 'LAB-helpdesk1'").Id
$ap = (Get-MgUser -Filter "displayName eq 'LAB-approver1'").Id
$g  = New-MgGroup -DisplayName 'LAB-PIM Restore Only' -MailNickname 'LAB-PIM-RestoreOnly' -MailEnabled:$false -SecurityEnabled:$true
# Eligible for 30 days
New-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequest -BodyParameter @{
  accessId='member'; principalId=$hd; groupId=$g.Id; action='adminAssign'; justification='Help desk restore'
  scheduleInfo=@{ startDateTime=(Get-Date).ToUniversalTime().ToString('o'); expiration=@{ type='afterDuration'; duration='P30D' } } }
# Activation rules: 2 hours, MFA + reason, LAB-approver1 approves
$pol = (Get-MgPolicyRoleManagementPolicyAssignment -Filter "scopeId eq '$($g.Id)' and scopeType eq 'Group' and roleDefinitionId eq 'member'").PolicyId
$T = @{ caller='EndUser'; operations=@('All'); level='Assignment' }
Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $pol -UnifiedRoleManagementPolicyRuleId Expiration_EndUser_Assignment -BodyParameter @{
  '@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyExpirationRule'; id='Expiration_EndUser_Assignment'; isExpirationRequired=$true; maximumDuration='PT2H'; target=$T }
Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $pol -UnifiedRoleManagementPolicyRuleId Enablement_EndUser_Assignment -BodyParameter @{
  '@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'; id='Enablement_EndUser_Assignment'; enabledRules=@('MultiFactorAuthentication','Justification'); target=$T }
Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $pol -UnifiedRoleManagementPolicyRuleId Approval_EndUser_Assignment -BodyParameter @{
  '@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyApprovalRule'; id='Approval_EndUser_Assignment'; target=$T
  setting=@{ isApprovalRequired=$true; isApprovalRequiredForExtension=$false; isRequestorJustificationRequired=$true; approvalMode='SingleStage'
    approvalStages=@(@{ approvalStageTimeOutInDays=1; isApproverJustificationRequired=$true; escalationTimeInMinutes=0; isEscalationEnabled=$false
      primaryApprovers=@(@{ '@odata.type'='#microsoft.graph.singleUser'; userId=$ap }); escalationApprovers=@() }) } }

# ---- As the admin, Exchange Online
Connect-ExchangeOnline -UserPrincipalName admin@example.com
New-ManagementRole -Name 'LAB-Recoverable Items Restore' -Parent 'Mailbox Import Export'
Get-ManagementRoleEntry 'LAB-Recoverable Items Restore\\*' |
  Where-Object { $_.Name -notin 'Get-RecoverableItems','Restore-RecoverableItems' } |
  ForEach-Object { Remove-ManagementRoleEntry -Identity "LAB-Recoverable Items Restore\\$($_.Name)" -Confirm:$false }
New-RoleGroup -Name 'LAB-Data Recovery (restore only)' -Roles 'LAB-Recoverable Items Restore'
Add-RoleGroupMember -Identity 'LAB-Data Recovery (restore only)' -Member 'LAB-PIM Restore Only'
Get-RoleGroupMember 'LAB-Data Recovery (restore only)'     # the group shows as RecipientType Group

# ---- As LAB-helpdesk1 (new window; Set-MgGraphOption -DisableLoginByWAM $true so you can pick the account)
Connect-MgGraph -Scopes PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup
$me = Invoke-MgGraphRequest GET 'https://graph.microsoft.com/v1.0/me?$select=id'
$gid = (Invoke-MgGraphRequest GET "https://graph.microsoft.com/v1.0/groups?\`$filter=displayName eq 'LAB-PIM Restore Only'").value[0].id
Invoke-MgGraphRequest POST 'https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' -ContentType 'application/json' -Body (@{
  accessId='member'; principalId=$me.id; groupId=$gid; action='selfActivate'; justification='Ticket 123'
  scheduleInfo=@{ startDateTime=(Get-Date).ToUniversalTime().ToString('o'); expiration=@{ type='afterDuration'; duration='PT2H' } } } | ConvertTo-Json -Depth 5)
# status = PendingApproval

# ---- As LAB-approver1 (new window)
Connect-MgGraph -Scopes PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup
$base = 'https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group'
$req = (Invoke-MgGraphRequest GET "$base/assignmentScheduleRequests/filterByCurrentUser(on='approver')?\`$filter=status eq 'PendingApproval'").value[0]
$stage = (Invoke-MgGraphRequest GET "$base/assignmentApprovals/$($req.approvalId)?\`$expand=stages").stages | Where-Object status -eq 'InProgress'
Invoke-MgGraphRequest PATCH "$base/assignmentApprovals/$($req.approvalId)/stages/$($stage.id)" -ContentType 'application/json' -Body (@{ reviewResult='Approve'; justification='OK' } | ConvertTo-Json)

# ---- As LAB-helpdesk1, 30 to 60 minutes later
Connect-ExchangeOnline -UserPrincipalName LAB-helpdesk1@example.com
Get-RecoverableItems -Identity 'LAB-Shared PIM Test' -ResultSize 5`,
    psStatus: 'Admin part ran live 2026-12-04. Activation as LAB-helpdesk1 ran live 2026-12-05. The approver part in PowerShell did not finish (the browser sign-in timed out); approval was done in the portal instead. Not confirmed live.',
  },
  {
    id: 'shared',
    title: 'Scenario 2: Time-limited Full Access and Send As on a shared mailbox',
    goal: 'LAB-helpdesk1 can open and send as LAB-Shared PIM Test only while activated. No approval, MFA and a reason.',
    portal: [
      'Entra > Groups > New group: Security, Assigned. Name LAB-PIM Shared Access.',
      'PIM > Groups > LAB-PIM Shared Access > Settings > Member > Edit: Azure MFA, justification, no approval. Update. Then Add assignments: LAB-helpdesk1, Eligible.',
      'The Full Access and Send As grants to the group were made in PowerShell; the portal route was not tried.',
      'LAB-helpdesk1 activates under My roles > Groups, then opens the mailbox in Outlook on the web (Open another mailbox). The mailbox is not added to Outlook automatically for a group.',
    ],
    status: 'Group, PIM rules, eligibility and both grants: checked live 2026-12-04. Opening the mailbox after activation: assumed working.',
    ps: `# ---- Admin, Graph: group + eligibility (rules as in Scenario 1, without the Approval rule change)
Connect-MgGraph -Scopes Group.ReadWrite.All,User.Read.All,PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup
$hd = (Get-MgUser -Filter "displayName eq 'LAB-helpdesk1'").Id
$g  = New-MgGroup -DisplayName 'LAB-PIM Shared Access' -MailNickname 'LAB-PIM-SharedAccess' -MailEnabled:$false -SecurityEnabled:$true
New-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequest -BodyParameter @{
  accessId='member'; principalId=$hd; groupId=$g.Id; action='adminAssign'; justification='Shared mailbox cover'
  scheduleInfo=@{ startDateTime=(Get-Date).ToUniversalTime().ToString('o'); expiration=@{ type='afterDuration'; duration='P30D' } } }

# ---- Admin, Exchange Online
Connect-ExchangeOnline -UserPrincipalName admin@example.com
New-Mailbox -Shared -Name 'LAB-Shared PIM Test' -Alias 'LAB-Shared-PIM-Test'
Add-MailboxPermission   -Identity 'LAB-Shared PIM Test' -User 'LAB-PIM Shared Access' -AccessRights FullAccess -AutoMapping:$false
Add-RecipientPermission -Identity 'LAB-Shared PIM Test' -Trustee 'LAB-PIM Shared Access' -AccessRights SendAs -Confirm:$false
Get-MailboxPermission 'LAB-Shared PIM Test' | Where-Object { -not $_.IsInherited }
Get-RecipientPermission 'LAB-Shared PIM Test'

# ---- LAB-helpdesk1 activates exactly as in Scenario 1 (group 'LAB-PIM Shared Access'); no approver step.`,
    psStatus: 'Ran live 2026-12-04 (the setup script). Activation for this group not run.',
  },
  {
    id: 'ca',
    title: 'Scenario 3: Require a Conditional Access check at activation (scoped recipient admin)',
    goal: 'LAB-helpdesk1 can change only Lab Recipients mailboxes, and PIM activation demands the CA policy behind authentication context c3.',
    portal: [
      'Entra > Protection > Conditional Access > Authentication contexts > New authentication context: name LAB-PIM elevation, tick Publish to apps.',
      'Conditional Access > Policies > New policy: users LAB-helpdesk1 and LAB-approver1 (exclude EmergencyAccess); Target resources > Authentication context > LAB-PIM elevation; Grant > Require multifactor authentication; On.',
      'PIM > Groups > LAB-PIM Recipient Admins > Settings > Member > Edit: On activation, require = Microsoft Entra Conditional Access authentication context > LAB-PIM elevation.',
      'Exchange admin center > Admin roles > Add role group: pick Write scope Lab Recipients (the scope itself is PowerShell only), role Mail Recipients, no members. Then link the group in PowerShell.',
    ],
    status: 'Context, CA policy, PIM rule, scoped role group and link: set live 2026-12-04 with PowerShell. The CA policy screen labels were seen live 2026-11-30; the Authentication contexts screen labels were not opened live. An activation that triggers the CA check: not run.',
    ps: `# ---- Admin, Graph: authentication context + CA policy + PIM rule
Connect-MgGraph -Scopes Policy.Read.All,Policy.ReadWrite.ConditionalAccess,RoleManagementPolicy.ReadWrite.AzureADGroup,Group.ReadWrite.All,User.Read.All
Update-MgIdentityConditionalAccessAuthenticationContextClassReference -AuthenticationContextClassReferenceId c3 -DisplayName 'LAB-PIM elevation' -IsAvailable:$true
$hd = (Get-MgUser -Filter "displayName eq 'LAB-helpdesk1'").Id; $ap = (Get-MgUser -Filter "displayName eq 'LAB-approver1'").Id
$ea = (Get-MgGroup -Filter "displayName eq 'EmergencyAccess'").Id
New-MgIdentityConditionalAccessPolicy -BodyParameter @{ displayName='LAB-PIM elevation requires MFA'; state='enabled'
  conditions=@{ clientAppTypes=@('all'); users=@{ includeUsers=@($hd,$ap); excludeGroups=@($ea) }
                applications=@{ includeAuthenticationContextClassReferences=@('c3') } }
  grantControls=@{ operator='OR'; builtInControls=@('mfa') } }
$g   = New-MgGroup -DisplayName 'LAB-PIM Recipient Admins' -MailNickname 'LAB-PIM-RecipientAdmins' -MailEnabled:$false -SecurityEnabled:$true
$pol = (Get-MgPolicyRoleManagementPolicyAssignment -Filter "scopeId eq '$($g.Id)' and scopeType eq 'Group' and roleDefinitionId eq 'member'").PolicyId
$T = @{ caller='EndUser'; operations=@('All'); level='Assignment' }
Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $pol -UnifiedRoleManagementPolicyRuleId AuthenticationContext_EndUser_Assignment -BodyParameter @{
  '@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule'; id='AuthenticationContext_EndUser_Assignment'; isEnabled=$true; claimValue='c3'; target=$T }
Update-MgPolicyRoleManagementPolicyRule -UnifiedRoleManagementPolicyId $pol -UnifiedRoleManagementPolicyRuleId Enablement_EndUser_Assignment -BodyParameter @{
  '@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyEnablementRule'; id='Enablement_EndUser_Assignment'; enabledRules=@('Justification'); target=$T }
# (MFA is left out of the enablement rule: the authentication context replaces it.)

# ---- Admin, Exchange Online: scope + scoped role group + link
Connect-ExchangeOnline -UserPrincipalName admin@example.com
New-ManagementScope -Name 'Lab Recipients' -RecipientRestrictionFilter "Department -eq 'LabScope'"   # already existed in the lab
New-RoleGroup -Name 'LAB-Scoped Recipient Admins' -Roles 'Mail Recipients' -CustomRecipientWriteScope 'Lab Recipients'
Add-RoleGroupMember -Identity 'LAB-Scoped Recipient Admins' -Member 'LAB-PIM Recipient Admins'

# ---- LAB-helpdesk1 after activation: in scope works, out of scope is refused
Set-Mailbox 'LAB-Shared PIM Test'     -CustomAttribute15 'LAB scoped write test'
Set-Mailbox 'LAB-Shared Out Of Scope' -CustomAttribute15 'LAB scoped write test'`,
    psStatus: 'Admin part ran live 2026-12-04. Activation and the in-scope / out-of-scope check: not run.',
  },
  {
    id: 'm365',
    title: 'Scenario 4: Use a Microsoft 365 group as the PIM group',
    goal: 'Find out whether a Microsoft 365 group can stand in for a security group.',
    portal: [
      'Entra > Groups > New group: Microsoft 365, Assigned. Name LAB-PIM M365 Test.',
      'PIM > Groups > LAB-PIM M365 Test: settings and eligible assignment work exactly as for a security group.',
      'Exchange: no portal picker offers it for a role group, and the grants below were refused in PowerShell.',
    ],
    status: 'PIM side: checked live 2026-12-04. Exchange side: refused live (by alias). Answer: use a plain security group for Exchange access.',
    ps: `Connect-MgGraph -Scopes Group.ReadWrite.All
New-MgGroup -DisplayName 'LAB-PIM M365 Test' -MailNickname 'LAB-PIM-M365-Test' -GroupTypes Unified -MailEnabled:$true -SecurityEnabled:$false -Visibility Private
Connect-ExchangeOnline -UserPrincipalName admin@example.com
Get-UnifiedGroup 'LAB-PIM-M365-Test'      # appears after a few minutes
Add-RoleGroupMember     -Identity 'LAB-Data Recovery (restore only)' -Member 'LAB-PIM-M365-Test'                  # refused: Couldn't find object
Add-MailboxPermission   -Identity 'LAB-Shared PIM Test' -User 'LAB-PIM-M365-Test' -AccessRights FullAccess            # refused: wasn't found
Add-RecipientPermission -Identity 'LAB-Shared PIM Test' -Trustee 'LAB-PIM-M365-Test' -AccessRights SendAs -Confirm:$false # refused: wasn't found`,
    psStatus: 'Ran live 2026-12-04. Retrying with the group\'s email address has not been done.',
  },
];

export const PIM_MATRIX_POWERSHELL_ONLY = [
  'Linking a plain Entra security group to an Exchange role group (Add-RoleGroupMember). Both admin center pickers return nothing.',
  'Creating or trimming a custom management role (New-ManagementRole, Remove-ManagementRoleEntry).',
  'Creating a management scope (New-ManagementScope). The admin center can only pick one that exists.',
  'Activating or approving from a script (Graph assignmentScheduleRequests and assignmentApprovals). The portal does both too.',
];

export function pimMatrixRows() {
  return PIM_MATRIX.map(r => [r.what, r.portal, r.ps, r.link, r.rights, r.how]);
}

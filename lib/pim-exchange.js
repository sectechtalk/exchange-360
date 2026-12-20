// Organization > Access and assignments > PIM elevation to Exchange roles.
// The runbook "PIM elevation to Exchange Online roles" (https://claude.ai/artifact/2FNJXKdComd7sCZsrUHH1s) as an ex360 page.
// Owner request, 2026-12-06: "Add 'PIM elevation to Exchange Online roles' as a page to ex360."
// Static and pure: the page needs no sign-in and reads nothing from the tenant.
// "Confirmed" means opened live or run in example.com (2026-12-02 and 2026-12-04/05). Everything else says where it came from.
// Text uses **bold** for portal labels; the page turns those into <strong>.

export const PIM_EX_RUNBOOK = 'https://claude.ai/artifact/2FNJXKdComd7sCZsrUHH1s';

const ENTRA = 'https://entra.microsoft.com';
const EAC = 'https://admin.cloud.microsoft/exchange';
export const PIM_EX_URLS = {
  licences: 'https://admin.cloud.microsoft/#/licenses',
  myRoles: `${ENTRA}/#view/Microsoft_Azure_PIMCommon/ActivationMenuBlade/~/aadroles`,
  allGroups: `${ENTRA}/#view/Microsoft_AAD_IAM/GroupsManagementMenuBlade/~/AllGroups`,
  pimGroups: `${ENTRA}/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/aadgroup`,
  activate: `${ENTRA}/#view/Microsoft_Azure_PIMCommon/ActivationMenuBlade/~/aadgroup`,
  approve: `${ENTRA}/#view/Microsoft_Azure_PIMCommon/ApproveRequestMenuBlade/~/aadgroup`,
  adminRoles: `${EAC}#/adminRoles`,
  audit: 'https://purview.microsoft.com/audit/auditsearch',
};

export const PIM_EX_HOW = {
  lead: 'Exchange decides **what** someone can do. Entra PIM decides **who** gets it and **when**. You join them by making a PIM-managed Entra security group a member of an Exchange role group. That link can only be made in PowerShell: the Exchange admin center pickers never list a plain Entra security group (checked live 2026-12-02).',
  chain: [
    '**Exchange role group** (for example LAB-Data Recovery (restore only)) holds the Exchange roles (for example a trimmed copy of Mailbox Import Export).',
    '**Entra security group** (for example LAB-PIM Restore Only) is the role group\'s member. Nobody is a permanent member of it.',
    '**PIM for Groups** makes a person an eligible member of the Entra group, with a time limit, MFA, a reason and an approver.',
    '**On the day:** the person activates and the approver approves. PIM adds them to the Entra group, and Exchange gives them the role group\'s rights.',
    '**When time runs out:** PIM removes them from the group, and Exchange takes the rights away.',
  ],
  records: 'Records land in two places: the activation and approval in Entra (PIM **Resource audit**), and the Exchange command in the Purview audit log.',
};

// Each part: title, optional intro, steps ({ text, code?, sub? }), optional success and notes.
export const PIM_EX_PARTS = [
  {
    id: 'part0',
    title: 'Part 0: Starting from a new tenant',
    intro: 'Do this once per tenant. PIM no longer has an on switch: once the tenant has the licence, every group already shows in **Privileged Identity Management | Groups**. The old **Discover groups** and **Manage groups** buttons are gone (checked live).',
    steps: [
      { text: `**Licence.** PIM for Groups needs Microsoft Entra ID P2 or Entra ID Governance. Microsoft 365 E5 includes P2 (Microsoft Learn, not checked live). Check at ${PIM_EX_URLS.licences}.` },
      { text: '**Your admin roles.**', sub: [
        'In Entra: **Privileged Role Administrator** (manages PIM) and **Groups Administrator** (creates groups). Global Administrator covers both.',
        'In Exchange: **Organization Management**, which you need to change role groups.',
        `If these roles are PIM-eligible for you, activate them first at ${PIM_EX_URLS.myRoles}.`,
      ] },
      { text: '**People.** Create the accounts that will elevate and approve (lab: LAB-helpdesk1@example.com and LAB-approver1@example.com). Each needs MFA registered before the first activation. They need no Exchange licence or mailbox to be eligible or to approve (checked live: Exchange sees LAB-helpdesk1 as RecipientType User).' },
      { text: '**PowerShell on the admin PC** (one time). Version 3.11.1 of ExchangeOnlineManagement was used here.', code: 'Get-Module ExchangeOnlineManagement -ListAvailable\n# If nothing comes back:\nInstall-Module ExchangeOnlineManagement -Scope CurrentUser' },
      { text: '**Pick an approver who is a different person.** PIM will not let someone approve their own request.' },
    ],
  },
  {
    id: 'part1',
    title: 'Part 1: Create the Entra group',
    intro: 'Do Parts 1 to 3 once for each job, signed in as an admin (here you@example.com). Each job gets its own group named after it, for example PIM-Exchange Data Recovery or PIM-Exchange Recipient Admins.',
    steps: [
      { text: `Open ${PIM_EX_URLS.allGroups} and click **New group**.` },
      { text: 'Fill in the form:', sub: [
        '**Group type:** Security',
        '**Group name:** PIM-Exchange Data Recovery',
        '**Microsoft Entra roles can be assigned to the group:** No. It gets an Exchange role, not an Entra role.',
        '**Membership type:** Assigned',
        '**Owners:** click **No owners selected** and add yourself',
        '**Members:** leave as **No members selected**',
      ] },
      { text: 'Click **Create**.' },
    ],
    success: 'The group shows in All groups with 0 members.',
    notes: ['Use a plain security group. A Microsoft 365 group was refused by Add-RoleGroupMember ("Couldn\'t find object") in the 2026-12-04 lab run.'],
  },
  {
    id: 'part2',
    title: 'Part 2: Set the PIM rules',
    steps: [
      { text: `Open ${PIM_EX_URLS.pimGroups} and click the group's name.` },
      { text: 'Under the group\'s own **Manage** menu (Roles, Assignments (Preview), Settings), click **Settings**, then **Member**, then **Edit**.' },
      { text: 'On the **Activation** tab:', sub: [
        '**Activation maximum duration (hours):** 2',
        '**On activation, require:** Azure MFA',
        'Tick **Require justification on activation**',
        'Tick **Require approval to activate**, click **Select approver(s)**, and pick the approver (lab: LAB-approver1)',
      ] },
      { text: 'Click **Update**.' },
    ],
    success: '**Role setting details - Member** shows 2 hour(s), Azure MFA, justification Yes, approval Yes. The **Approvers** link shows the right person.',
  },
  {
    id: 'part3',
    title: 'Part 3: Make someone eligible',
    steps: [
      { text: 'In the same group, click **Assignments (Preview)**, then **Add assignments**.' },
      { text: '**Select role:** Member.' },
      { text: '**Select member(s):** click **No member selected**, tick the person, then click **Select**.' },
      { text: 'Click **Next >**.' },
      { text: '**Assignment type:** Eligible. Eligibility lasts at most 1 year by default; that limit is on the **Assignment** tab of Settings.' },
      { text: 'Click **Assign**.' },
    ],
    success: 'The person shows on **Eligible Assignments**, and **Active Assignments** is empty.',
    notes: ['To cover a team, make an Entra group eligible here instead of named people.'],
  },
  {
    id: 'part4a',
    title: 'Part 4A: Link to a built-in Exchange role group',
    intro: 'Use this when a built-in role group already matches the job, for example **Recipient Management**, **Help Desk**, **Discovery Management** or **Hygiene Management**. If the job is all of Exchange, skip the Exchange side: make people eligible for the Entra role **Exchange Administrator** under PIM > **Microsoft Entra roles**.',
    steps: [
      { text: `**Pick the role group.** Open ${PIM_EX_URLS.adminRoles}, click the role group, and check its **Permissions** tab. Don't use:`, sub: [
        '**Organization Management**: it can change everything, including role groups.',
        'Role groups marked *synchronized across services* (TenantAdmins_…, SecurityAdmins_…, GlobalReaders_…, Security Administrator, Security Reader): the page says they aren\'t manageable in Exchange.',
      ] },
      { text: '**Connect.** If you were already signed in on the PC, no sign-in window appears. That is normal.', code: 'Connect-ExchangeOnline -UserPrincipalName you@example.com' },
      { text: '**Make the link.** It returns nothing when it works. Get-Group may say the Entra group can\'t be found; ignore that, Add-RoleGroupMember still resolves it.', code: 'Add-RoleGroupMember -Identity "Recipient Management" -Member "PIM-Exchange Recipient Admins"' },
      { text: '**Check it.**', code: 'Get-RoleGroupMember "Recipient Management"' },
      { text: '**Remove standing members** once the Part 5 test passes. Anyone else listed has the rights all the time.', code: 'Remove-RoleGroupMember -Identity "Recipient Management" -Member <name> -Confirm:$false' },
    ],
    success: 'Get-RoleGroupMember lists the Entra group with RecipientType **Group** (its name may show as the group\'s object id). In the admin center it shows on the role group\'s **Assigned** tab.',
    notes: ['Need most of a built-in group but not all of it? Select it in **Admin roles** and click **Copy role group**. That makes your own editable copy; then follow Part 4B, option 1.'],
  },
  {
    id: 'part4b',
    title: 'Part 4B: Link to a custom role group or custom role',
    intro: 'Three ways to customise, from easiest to tightest. Each one finishes with the same PowerShell link as Part 4A.',
    steps: [
      { text: '**Option 1: Custom role group made of built-in roles.**', sub: [
        `Open ${PIM_EX_URLS.adminRoles} and click **Add role group**.`,
        '**Basics:** fill in **Name** (for example Exchange Data Recovery role) and **Description**, leave **Write scope** at Default, click **Next**.',
        '**Permission:** tick only the roles the job needs (for example **Mailbox Import Export**), click **Next**.',
        '**Admins:** leave **Members** empty. The PIM group can\'t be picked here. Click **Next**, then finish on **Review and finish**.',
      ], code: 'Add-RoleGroupMember -Identity "Exchange Data Recovery role" -Member "PIM-Exchange Data Recovery"\nGet-RoleGroupMember "Exchange Data Recovery role"' },
      { text: '**Option 2: Custom management role (only the cmdlets you allow).** Mailbox Import Export also allows import, export and purge. To allow restore only, make a child role and trim it. PowerShell only: the admin center can\'t create a custom role.', code: 'New-ManagementRole -Name "Recoverable Items Restore" -Parent "Mailbox Import Export"\nGet-ManagementRoleEntry "Recoverable Items Restore\\*" |\n  Where-Object { $_.Name -notin \'Get-RecoverableItems\',\'Restore-RecoverableItems\' } |\n  Remove-ManagementRoleEntry -Confirm:$false\nGet-ManagementRoleEntry "Recoverable Items Restore\\*"\nNew-RoleGroup -Name "Exchange Data Recovery (restore only)" -Roles "Recoverable Items Restore"\nAdd-RoleGroupMember -Identity "Exchange Data Recovery (restore only)" -Member "PIM-Exchange Data Recovery"' },
      { text: '**Option 3: Limit it to some mailboxes.** Add a recipient scope so the role group only works on matching mailboxes.', code: 'New-ManagementScope -Name "Lab Recipients Only" -RecipientRestrictionFilter "CustomAttribute1 -eq \'Lab\'"\nNew-RoleGroup -Name "Lab Data Recovery" -Roles "Recoverable Items Restore" -CustomRecipientWriteScope "Lab Recipients Only"\nAdd-RoleGroupMember -Identity "Lab Data Recovery" -Member "PIM-Exchange Data Recovery"' },
    ],
    success: 'Option 1: Get-RoleGroupMember lists the group as **Group** (ran 2026-12-02). Option 2: the Get-ManagementRoleEntry line lists only Get-RecoverableItems and Restore-RecoverableItems (lab role LAB-Recoverable Items Restore, ran 2026-12-04). Option 3: the lab role group LAB-Scoped Recipient Admins was built this way and accepted its PIM group (ran 2026-12-04).',
  },
  {
    id: 'part5',
    title: 'Part 5: Elevate and test',
    intro: 'Use InPrivate windows so the sign-ins don\'t mix. Set the activation to the full 2 hours: Exchange can take up to an hour to notice the new membership.',
    steps: [
      { text: '**The person asks.**', sub: [
        `Sign in as the eligible person (lab: LAB-helpdesk1@example.com) and open ${PIM_EX_URLS.activate}.`,
        'On **Eligible assignments**, click **Activate** on the group.',
        'Set the duration to 2 hours, type a reason (for example "Ticket 123, restore a deleted folder"), and click **Activate**. Pass MFA when asked.',
      ], code: '# PowerShell instead of the portal (lab script, signs in as the LAB account):\n. C:\\src\\pim-lab\\Test-PimElevation.ps1 -As Requester -Group \'LAB-PIM Restore Only\'' },
      { text: '**The approver approves.**', sub: [
        `In a second InPrivate window, sign in as the approver (lab: LAB-approver1@example.com) and open ${PIM_EX_URLS.approve}.`,
        'The page is **Approve requests | Groups**. Under **Requests for role activations**, tick the request, click **Approve**, type a reason, and confirm.',
      ] },
      { text: '**Wait 30 to 60 minutes, then the person uses the rights.**', code: 'Connect-ExchangeOnline -UserPrincipalName LAB-helpdesk1@example.com\nGet-Command Get-RecoverableItems, Restore-RecoverableItems\nGet-RecoverableItems -Identity <mailbox> -ResultSize 5\n\n# Or the lab script, which prints True or False for each command:\n. C:\\src\\pim-lab\\Test-PimElevation.ps1 -As Exchange -Cmd Restore' },
      { text: '**Expiry.** After the activation window, PIM removes the person from the group. A new connection then can\'t run the command.' },
    ],
    success: 'Get-RecoverableItems runs (the lab script prints Get-RecoverableItems True). "Not recognized" or False means Exchange hasn\'t picked up the membership yet: wait, run Connect-ExchangeOnline again, and retry before the activation ends.',
  },
  {
    id: 'part6',
    title: 'Part 6: Remove standing access and check the records',
    steps: [
      { text: 'Once Part 5 passes, remove every permanent member of the role group except the PIM group. Keep a break-glass account in **Organization Management** so you can always get back in.', code: 'Remove-RoleGroupMember -Identity "Exchange Data Recovery role" -Member <standing member> -Confirm:$false\nGet-RoleGroupMember "Exchange Data Recovery role"' },
      { text: 'Find the records:', sub: [
        '**Activation and approval:** in the group\'s PIM page, **Resource audit**.',
        `**The Exchange command:** Purview audit at ${PIM_EX_URLS.audit}, searching the person and the date.`,
      ] },
    ],
    success: 'Get-RoleGroupMember lists only the PIM group.',
  },
];

export const PIM_EX_STATUS_HEADERS = ['Item', 'Status', 'How we know'];
export const CONFIRMED = 'Confirmed';
export const UNCONFIRMED = 'Unconfirmed';
export const LEARN_ONLY = 'Microsoft Learn';
// Owner decision 2026-12-07 ("Assume this works. Close out this step."): accepted without a passing check being seen.
export const ACCEPTED = 'Accepted, not observed';

export const PIM_EX_STATUS = [
  ['Entra New group form labels', CONFIRMED, 'Opened live 2026-12-02'],
  ['PIM Settings > Member > Edit and Add assignments labels', CONFIRMED, 'Opened live 2026-12-02'],
  ['No Discover groups step in PIM', CONFIRMED, 'Opened live 2026-12-02'],
  ['Admin center can\'t add a plain Entra group to a role group', CONFIRMED, 'Add role group > Admins and Assigned > + Add both return nothing (2026-12-02)'],
  ['Add-RoleGroupMember accepts a plain PIM group (built-in style, custom and scoped role groups)', CONFIRMED, 'Ran in example.com 2026-12-02 and 2026-12-04'],
  ['Add-RoleGroupMember refuses a Microsoft 365 group', CONFIRMED, 'Lab run 2026-12-04: "Couldn\'t find object"'],
  ['Part 4B option 2 (trimmed custom role)', CONFIRMED, 'LAB-Recoverable Items Restore holds only Get-/Restore-RecoverableItems (2026-12-04)'],
  ['Part 4B option 3 (scoped role group)', CONFIRMED, 'LAB-Scoped Recipient Admins built and linked (2026-12-04)'],
  ['Activation request and approval', CONFIRMED, 'LAB-helpdesk1 activated LAB-PIM Restore Only, LAB-approver1 approved in the portal (2026-12-05 08:09 UTC)'],
  ['Approve requests | Groups page labels', CONFIRMED, 'Seen live by the tenant admin 2026-12-05'],
  ['Activated member gets the Exchange rights, and how long that takes', ACCEPTED, 'Accepted by the tenant admin on 2026-12-07 without a passing check. Last checks (2026-12-05 and 2026-12-07) ran within 10 minutes of approval and showed Get-RecoverableItems False, which is normal that early. Allow up to an hour.'],
  ['Activate - Member pane labels in the portal', UNCONFIRMED, 'Activation was done in PowerShell, not the portal'],
  ['Mailbox Import Export is the role behind Get-/Restore-RecoverableItems', LEARN_ONLY, 'Matches the lab: the trimmed child role kept both cmdlets'],
  ['PIM for Groups licence needs', LEARN_ONLY, 'Not checked live'],
];

export const PIM_EX_NOT_USED = 'Not used: Exchange privileged access (Microsoft 365 admin center > Settings > Org settings > **Privileged access**). Its approver box finds only mail-enabled objects, so it can\'t work with the unlicensed LAB- accounts (seen live 2026-12-02).';

// Every command on the page, in order, for "Copy all PowerShell".
export function pimExAllPowerShell() {
  return PIM_EX_PARTS.flatMap(part => {
    const blocks = part.steps.filter(s => s.code).map(s => s.code);
    return blocks.length ? [`# ---- ${part.title}`, ...blocks, ''] : [];
  }).join('\n').trim() + '\n';
}

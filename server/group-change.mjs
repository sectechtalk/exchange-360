// Single recipient > Group and DL Memberships: the Microsoft Graph side.
// Reads (GroupMember.Read via Directory.Read.All, already consented): the recipient's groups with the flags Exchange
// does not show (dynamic membership, synced from on-premises, the membership rule).
// The one write: a dynamic Microsoft 365 group's membership rule (PATCH /groups/{id}), which Exchange Online cannot
// change. It needs the delegated permission Group.ReadWrite.All, which the person consents to on its own sign-in hop
// (/auth/login?resource=groupwrite). It runs as the signed-in person, only after they confirm on the page.
import { graphGet, graphList } from './graph.mjs';
import { decodeJwtPayload, scopeList } from '../lib/tokenclaims.js';
import { classifyStatus } from '../lib/permissions.js';

export const GROUP_WRITE_SCOPES = ['Group.ReadWrite.All'];
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function hasGroupWriteScope(token) {
  const scopes = new Set(scopeList(decodeJwtPayload(token)).map(s => s.toLowerCase()));
  return GROUP_WRITE_SCOPES.every(s => scopes.has(s.toLowerCase()));
}

export async function groupFlags(token, user) {
  if (!token || !user) return { ok: true, value: [] };
  const select = '$select=id,displayName,mail,groupTypes,onPremisesSyncEnabled,membershipRule,mailEnabled,securityEnabled';
  return graphList(token, `/users/${encodeURIComponent(user)}/transitiveMemberOf/microsoft.graph.group?${select}&$top=200`, 'groups', 5);
}

// Find one group by object id, mail or display name.
export async function findGroup(token, ref) {
  const v = String(ref || '').trim();
  const select = '$select=id,displayName,mail,groupTypes,membershipRule,membershipRuleProcessingState,onPremisesSyncEnabled';
  if (GUID.test(v)) return graphGet(token, `/groups/${v}?${select}`, 'groups');
  const q = v.replace(/'/g, "''");
  const field = v.includes('@') ? 'mail' : 'displayName';
  const r = await graphGet(token, `/groups?$filter=${encodeURIComponent(`${field} eq '${q}'`)}&${select}`, 'groups');
  if (!r.ok) return r;
  const rows = r.json?.value || [];
  if (rows.length !== 1) return { ok: false, authorized: true, label: rows.length ? 'More than one group' : 'Not found', message: rows.length ? `${rows.length} groups are called ${v}. Use the group's email address.` : `No group ${v} in Microsoft Entra ID.` };
  return { ok: true, json: rows[0] };
}

export async function setMembershipRule(token, ref, rule, { prefix = '' } = {}) {
  const found = await findGroup(token, ref);
  if (!found.ok) return found;
  const g = found.json;
  if (!(g.groupTypes || []).includes('DynamicMembership')) return { ok: false, authorized: true, label: 'Not dynamic', message: `${g.displayName} has assigned membership. Add or remove members instead.` };
  if (g.onPremisesSyncEnabled) return { ok: false, authorized: true, label: 'Synced', message: `${g.displayName} is synced from on-premises AD.` };
  if (prefix && !String(g.displayName || '').toLowerCase().startsWith(prefix.toLowerCase())) return { ok: false, authorized: true, label: 'Not a test group', message: `Ex360 only changes objects whose names start with ${prefix}. Not the group "${g.displayName}".` };
  const res = await fetch(`https://graph.microsoft.com/v1.0/groups/${g.id}`, {
    method: 'PATCH',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ membershipRule: rule, membershipRuleProcessingState: 'On' }),
  });
  if (!res.ok) {
    let body = null;
    try { body = await res.json(); } catch { /* no body */ }
    return { ok: false, status: res.status, ...classifyStatus(res.status, body, 'groupWrite') };
  }
  const after = await findGroup(token, g.id);
  return { ok: true, op: 'dynm365-rule', group: { DisplayName: g.displayName, PrimarySmtpAddress: g.mail }, before: { membershipRule: g.membershipRule }, after: { membershipRule: after.ok ? after.json.membershipRule : rule }, ran: [`Update-MgGroup -GroupId '${g.id}' -MembershipRule '${String(rule).replace(/'/g, "''")}' -MembershipRuleProcessingState 'On'`] };
}

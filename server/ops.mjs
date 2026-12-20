// GET /api/ops?area=... : read-only operations reads. Every area runs the PowerShell 'ops' mode with Get- cmdlets
// only; 'defender' also reads alert policies through Security & Compliance PowerShell ('alerts' mode).
import { runExo } from './exo.mjs';
import { notAuthorized } from '../lib/permissions.js';
import { OPS_AREAS } from '../lib/ops.js';
import { DEMO_OPS } from '../lib/demo-ops.js';

export async function loadOps({ demo, area, exoToken, ippsToken, organization, userPrincipalName = '', clientId = '' }) {
  if (!OPS_AREAS.includes(area)) return { ok: false, authorized: true, message: `Unknown area. Use one of: ${OPS_AREAS.join(', ')}.` };
  if (demo) return { source: 'demo', area, bundle: DEMO_OPS[area], alerts: area === 'defender' ? DEMO_OPS.alerts : undefined };
  const identity = { userPrincipalName, clientId };
  const bundle = exoToken
    ? await runExo({ token: exoToken, organization, mode: 'ops', args: { area }, timeoutMs: 180000, ...identity })
    : { ok: false, ...notAuthorized('exchange') };
  let alerts;
  if (area === 'defender') {
    alerts = ippsToken
      ? await runExo({ token: ippsToken, organization, mode: 'alerts', timeoutMs: 180000, ...identity })
      : { ok: false, ...notAuthorized('ipps') };
  }
  return { source: 'live', area, bundle, alerts };
}

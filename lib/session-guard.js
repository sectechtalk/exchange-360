// A page that believes it is signed in must never show Contoso sample data. After Ex360 restarts (docker compose up)
// the in-memory sign-in is gone, and routes without a session answer from the sample (source: 'demo'). Owner report,
// 2026-11-30: Recipient search said "No recipient matched" for the owner's own name right after a rebuild while the page showed LIVE.
export function staleSignIn(path, data, { signedIn = false, demo = false } = {}) {
  const p = String(path || '');
  return Boolean(signedIn && !demo && p.startsWith('/api/') && !/[?&]demo=1(&|$)/.test(p) && data && typeof data === 'object' && data.source === 'demo');
}

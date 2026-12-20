// Loaded with node --import before server/index.mjs: a fake Entra token endpoint and Graph, so the real OAuth routes
// can be driven end to end in tests. The authorization code is base64url JSON naming the user and what they consent to.

const realFetch = globalThis.fetch;

const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = p => `${b64({ alg: 'none', typ: 'JWT' })}.${b64(p)}.sig`;

// Simulated tenant: consent grants per resource. org = AllPrincipals, users = Principal grants.
const tenant = { org: new Set(), users: {}, log: [] };
const OIDC = new Set(['openid', 'profile', 'offline_access', 'email']);
function consented(user) {
  return new Set([...tenant.org, ...(tenant.users[user] || [])]);
}
function graphTokenFor(user, requested) {
  const have = consented(user);
  const graphReq = requested.filter(s => !OIDC.has(s.toLowerCase()) && !/^https:\/\//.test(s));
  const missing = graphReq.filter(s => !have.has(s.toLowerCase()));
  if (missing.length) return { error: 'invalid_grant', error_description: `AADSTS65001: The user or administrator has not consented to use the application. Missing: ${missing.join(' ')}` };
  const scp = [...have].filter(s => !/exchange\.manage|^ipps/.test(s)).join(' ');
  return {
    token_type: 'Bearer', expires_in: 3600, scope: scp,
    access_token: jwt({ aud: '00000003-0000-0000-c000-000000000000', scp, preferred_username: `${user}@contoso.com`, upn: `${user}@contoso.com`, name: user, tid: 'tid', oid: `oid-${user}` }),
    refresh_token: `rt.${user}`,
  };
}
function exoTokenFor(user) {
  const have = consented(user);
  if (!have.has('exchange.manage')) return { error: 'invalid_grant', error_description: 'AADSTS65001: no consent for Exchange' };
  return { token_type: 'Bearer', expires_in: 3600, access_token: jwt({ aud: 'https://outlook.office365.com', scp: 'Exchange.Manage', upn: `${user}@contoso.com` }), refresh_token: `rt.${user}` };
}
function ippsTokenFor(user) {
  return { token_type: 'Bearer', expires_in: 3600, access_token: jwt({ aud: 'https://ps.compliance.protection.outlook.com', scp: 'user_impersonation', upn: `${user}@contoso.com` }), refresh_token: `rt.${user}` };
}

globalThis.fetch = async (input, init = {}) => {
  const url = new URL(String(input instanceof URL ? input.href : input?.url || input));
  if (url.hostname === '127.0.0.1' || url.hostname === 'localhost') return realFetch(input, init);
  if (url.hostname === 'login.microsoftonline.com' && url.pathname.endsWith('/oauth2/v2.0/token')) {
    const body = new URLSearchParams(String(init.body));
    const scope = (body.get('scope') || '').split(/\s+/).filter(Boolean);
    let user;
    if (body.get('grant_type') === 'authorization_code') {
      const code = JSON.parse(Buffer.from(body.get('code'), 'base64url').toString('utf8'));
      user = code.user;
      // What the person consented to on the consent screen during this sign-in.
      for (const s of code.consentOrg || []) tenant.org.add(s.toLowerCase());
      for (const s of code.consentSelf || []) (tenant.users[user] ||= new Set()).add(s.toLowerCase());
    } else {
      user = String(body.get('refresh_token')).replace(/^rt\./, '');
    }
    tenant.log.push({ grant: body.get('grant_type'), user, scope: scope.join(' ') });
    // The test reads which account each token request was for.
    process.stdout.write(`${JSON.stringify({ fakeEntra: { grant: body.get('grant_type'), user } })}\n`);
    const answer = scope.some(s => s.startsWith('https://outlook.office365.com')) ? exoTokenFor(user)
      : scope.some(s => s.startsWith('https://ps.compliance')) ? ippsTokenFor(user)
        : graphTokenFor(user, scope);
    return new Response(JSON.stringify(answer), { status: answer.error ? 400 : 200, headers: { 'content-type': 'application/json' } });
  }
  if (url.hostname === 'graph.microsoft.com') {
    return new Response(JSON.stringify({ value: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
  }
  return new Response('blocked in harness', { status: 599 });
};


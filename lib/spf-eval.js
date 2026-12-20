// SPF check_host() (RFC 7208) for Troubleshoot > DNS check: does this IP pass the sender's own SPF record?
// Pure: the DNS reads are passed in, so the server uses live DNS and the tests use fixed records.
// Follows include, redirect, a, mx, ip4, ip6, exists and all, counts the 10 DNS lookups and 2 void lookups the RFC
// allows, and says which mechanism decided. Macros (%{...}) are not expanded: a record that needs one returns
// result 'unknown' with the reason, never a guess.

const QUALIFIER = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };
export const SPF_LOOKUP_LIMIT = 10;
export const SPF_VOID_LIMIT = 2;

// ---------------------------------------------------------------- IP addresses

export function parseIpv4(text) {
  const parts = String(text || '').trim().split('.');
  if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => (n << 8n) | BigInt(Number(p)), 0n);
}

export function parseIpv6(text) {
  let s = String(text || '').trim().toLowerCase();
  if (!s.includes(':') || !/^[0-9a-f:.]+$/.test(s)) return null;
  // An IPv4 tail (::ffff:192.0.2.1) becomes two groups.
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const n = parseIpv4(v4[1]);
    if (n == null) return null;
    s = `${s.slice(0, -v4[1].length)}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  if (groups.length !== 8 || groups.some(g => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.reduce((n, g) => (n << 16n) | BigInt(parseInt(g, 16)), 0n);
}

export function parseIp(text) {
  const v4 = parseIpv4(text);
  if (v4 != null) return { family: 4, value: v4 };
  const v6 = parseIpv6(text);
  if (v6 != null) return { family: 6, value: v6 };
  return null;
}

export const isIp = text => parseIp(text) != null;

// Is `ip` inside `network/bits`? Both are text. A missing prefix means the whole address.
export function ipInCidr(ip, cidr, bitsOverride) {
  const a = typeof ip === 'string' ? parseIp(ip) : ip;
  const [net, prefix] = String(cidr || '').split('/');
  const b = parseIp(net);
  if (!a || !b || a.family !== b.family) return false;
  const width = a.family === 4 ? 32 : 128;
  const bits = bitsOverride ?? (prefix === undefined || prefix === '' ? width : Number(prefix));
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return false;
  const shift = BigInt(width - bits);
  return (a.value >> shift) === (b.value >> shift);
}

// ---------------------------------------------------------------- the record

export function spfRecords(txts) {
  return (txts || []).map(t => String(t).trim()).filter(t => /^v=spf1(\s|$)/i.test(t));
}

export function parseTerms(record) {
  return String(record || '').trim().split(/\s+/).slice(1).filter(Boolean).map(raw => {
    const mod = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(raw);
    if (mod) return { raw, modifier: mod[1].toLowerCase(), value: mod[2] };
    const qualifier = /^[+\-~?]/.test(raw) ? raw[0] : '+';
    const body = raw.replace(/^[+\-~?]/, '');
    const m = /^([a-z0-9]+)(?::([^/]*))?(?:\/(\d+))?(?:\/\/(\d+))?$/i.exec(body);
    const name = (m?.[1] || body).toLowerCase();
    if (name === 'ip4' || name === 'ip6') {
      const value = body.slice(name.length + 1);
      return { raw, qualifier, mechanism: name, value };
    }
    return { raw, qualifier, mechanism: name, value: m?.[2] || '', cidr4: m?.[3] != null ? Number(m[3]) : undefined, cidr6: m?.[4] != null ? Number(m[4]) : undefined };
  });
}

const hasMacro = v => /%\{/.test(String(v || ''));

// ---------------------------------------------------------------- check_host

// resolve: { txt(name), a(name), aaaa(name), mx(name) } each returning an array (mx: [{ exchange }]).
export async function evaluateSpf(domain, ip, resolve) {
  const addr = parseIp(ip);
  const state = { lookups: 0, voids: 0, trail: [] };
  if (!addr) return { result: 'unknown', reason: 'The sending IP is not a valid IPv4 or IPv6 address.', lookups: 0, trail: [] };
  try {
    const out = await check(String(domain || '').toLowerCase().replace(/\.$/, ''), addr, resolve, state, 0);
    return { ...out, lookups: state.lookups, voids: state.voids, trail: state.trail };
  } catch (err) {
    if (err instanceof SpfStop) return { result: err.result, reason: err.message, lookups: state.lookups, voids: state.voids, trail: state.trail };
    return { result: 'temperror', reason: `A DNS read failed: ${err.message}`, lookups: state.lookups, voids: state.voids, trail: state.trail };
  }
}

class SpfStop extends Error {
  constructor(result, message) { super(message); this.result = result; }
}

function count(state) {
  state.lookups += 1;
  if (state.lookups > SPF_LOOKUP_LIMIT) throw new SpfStop('permerror', `The record needs more than ${SPF_LOOKUP_LIMIT} DNS lookups. Receivers stop there and treat SPF as a permanent error.`);
}
function voidCheck(state, list) {
  if (list.length) return;
  state.voids += 1;
  if (state.voids > SPF_VOID_LIMIT) throw new SpfStop('permerror', `More than ${SPF_VOID_LIMIT} lookups in the record returned nothing (void lookups). Receivers treat that as a permanent error.`);
}

async function addresses(name, family, resolve, state) {
  const list = family === 4 ? await resolve.a(name) : await resolve.aaaa(name);
  return list || [];
}

async function check(domain, addr, resolve, state, depth) {
  if (depth > 10) throw new SpfStop('permerror', 'The include and redirect chain is too deep.');
  const records = spfRecords(await resolve.txt(domain));
  state.trail.push({ domain, record: records[0] || '' });
  if (!records.length) return { result: 'none', domain, reason: `${domain} publishes no SPF record.` };
  if (records.length > 1) throw new SpfStop('permerror', `${domain} publishes ${records.length} SPF records. There must be exactly one.`);
  const terms = parseTerms(records[0]);
  let redirect = '';
  for (const t of terms) {
    if (t.modifier) { if (t.modifier === 'redirect') redirect = t.value; continue; }
    const target = t.value || domain;
    let hit = false;
    switch (t.mechanism) {
      case 'all': hit = true; break;
      case 'ip4': if (addr.family === 4) hit = ipInCidr(addr, t.value); break;
      case 'ip6': if (addr.family === 6) hit = ipInCidr(addr, t.value); break;
      case 'a': {
        if (hasMacro(target)) throw new SpfStop('unknown', `${domain} uses an SPF macro (${t.raw}). Ex360 does not expand macros, so it cannot say whether this IP passes.`);
        count(state);
        const list = await addresses(target, addr.family, resolve, state);
        voidCheck(state, list);
        const bits = addr.family === 4 ? t.cidr4 : t.cidr6;
        hit = list.some(x => ipInCidr(addr, String(x), bits));
        break;
      }
      case 'mx': {
        if (hasMacro(target)) throw new SpfStop('unknown', `${domain} uses an SPF macro (${t.raw}). Ex360 does not expand macros, so it cannot say whether this IP passes.`);
        count(state);
        const hosts = (await resolve.mx(target) || []).map(r => String(r.exchange || '').replace(/\.$/, '')).filter(Boolean);
        voidCheck(state, hosts);
        const bits = addr.family === 4 ? t.cidr4 : t.cidr6;
        for (const host of hosts.slice(0, 10)) {
          const list = await addresses(host, addr.family, resolve, state);
          if (list.some(x => ipInCidr(addr, String(x), bits))) { hit = true; break; }
        }
        break;
      }
      case 'include': {
        if (!t.value) throw new SpfStop('permerror', `${domain} has an include with no domain.`);
        if (hasMacro(t.value)) throw new SpfStop('unknown', `${domain} uses an SPF macro (${t.raw}). Ex360 does not expand macros, so it cannot say whether this IP passes.`);
        count(state);
        const inner = await check(t.value.toLowerCase(), addr, resolve, state, depth + 1);
        if (inner.result === 'pass') hit = true;
        else if (inner.result === 'none') throw new SpfStop('permerror', `${domain} includes ${t.value}, which publishes no SPF record. Receivers treat that as a permanent error.`);
        else if (inner.result === 'temperror' || inner.result === 'permerror' || inner.result === 'unknown') return inner;
        if (hit) return { result: QUALIFIER[t.qualifier], domain, mechanism: t.raw, via: inner.via || inner.mechanism ? `${inner.domain}: ${inner.mechanism}` : '', reason: `${t.raw} in ${domain} matched (${inner.domain} lists this IP with ${inner.mechanism}).` };
        break;
      }
      case 'exists': {
        if (hasMacro(t.value)) throw new SpfStop('unknown', `${domain} uses an SPF macro (${t.raw}). Ex360 does not expand macros, so it cannot say whether this IP passes.`);
        count(state);
        const list = await resolve.a(t.value);
        voidCheck(state, list || []);
        hit = Boolean(list?.length);
        break;
      }
      case 'ptr':
        // Deprecated (RFC 7208 5.5). Counted, never matched here.
        count(state);
        break;
      default:
        throw new SpfStop('permerror', `${domain} has an unknown SPF mechanism: ${t.raw}.`);
    }
    if (hit) return { result: QUALIFIER[t.qualifier], domain, mechanism: t.raw, reason: `${t.raw} in ${domain} matched this IP.` };
  }
  if (redirect) {
    if (hasMacro(redirect)) throw new SpfStop('unknown', `${domain} redirects with an SPF macro. Ex360 does not expand macros.`);
    count(state);
    const inner = await check(redirect.toLowerCase(), addr, resolve, state, depth + 1);
    if (inner.result === 'none') throw new SpfStop('permerror', `${domain} redirects to ${redirect}, which publishes no SPF record.`);
    return inner;
  }
  return { result: 'neutral', domain, mechanism: '(no match)', reason: `Nothing in ${domain}'s SPF record matched and there is no "all", so the result is neutral.` };
}

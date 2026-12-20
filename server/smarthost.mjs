// Connectors > smart host health. Read-only: a DNS lookup of the smart host, then an SMTP STARTTLS
// handshake on port 25 to read the certificate it presents (issuer, subject, names, expiry). Ex360 sends
// EHLO, STARTTLS and QUIT only. It never starts a mail transaction, so no message is ever sent.
import net from 'node:net';
import tls from 'node:tls';
import { lookup } from './dns.mjs';
import { validSmartHost } from '../lib/connectors.js';

function readReply(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => { cleanup(); reject(new Error('The server did not answer in time.')); }, timeoutMs);
    const onData = chunk => {
      buf += chunk.toString('latin1');
      const lines = buf.split(/\r?\n/).filter(Boolean);
      const last = lines[lines.length - 1] || '';
      if (/^\d{3} /.test(last) && /\r?\n$/.test(buf)) { cleanup(); resolve(buf); }
    };
    const onErr = err => { cleanup(); reject(err); };
    const cleanup = () => { clearTimeout(timer); socket.off('data', onData); socket.off('error', onErr); };
    socket.on('data', onData);
    socket.on('error', onErr);
  });
}

export async function checkStartTls(host, { port = 25, timeoutMs = 10000 } = {}) {
  const socket = net.connect({ host, port });
  socket.setTimeout(timeoutMs);
  try {
    await new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('error', reject);
      socket.once('timeout', () => reject(new Error(`No connection to ${host} on port ${port} within ${timeoutMs / 1000} s. Many home internet providers block outbound port 25.`)));
    });
    const banner = await readReply(socket, timeoutMs);
    socket.write('EHLO ex360.local\r\n');
    const ehlo = await readReply(socket, timeoutMs);
    if (!/STARTTLS/i.test(ehlo)) return { ok: true, tls: false, banner: banner.trim().split(/\r?\n/)[0], message: 'The server does not offer STARTTLS.' };
    socket.write('STARTTLS\r\n');
    const ready = await readReply(socket, timeoutMs);
    if (!/^220/.test(ready)) return { ok: true, tls: false, banner: banner.trim().split(/\r?\n/)[0], message: `STARTTLS was refused: ${ready.trim()}` };
    const secure = tls.connect({ socket, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false });
    await new Promise((resolve, reject) => { secure.once('secureConnect', resolve); secure.once('error', reject); setTimeout(() => reject(new Error('The TLS handshake did not finish in time.')), timeoutMs); });
    const cert = secure.getPeerCertificate();
    const out = {
      ok: true, tls: true, protocol: secure.getProtocol(), authorized: secure.authorized, authorizationError: secure.authorizationError ? String(secure.authorizationError) : '',
      banner: banner.trim().split(/\r?\n/)[0],
      subject: cert?.subject?.CN || '', issuer: [cert?.issuer?.O, cert?.issuer?.CN].filter(Boolean).join(', '),
      names: String(cert?.subjectaltname || '').split(/,\s*/).map(n => n.replace(/^DNS:/, '')).filter(Boolean).slice(0, 20),
      validFrom: cert?.valid_from ? new Date(cert.valid_from).toISOString() : '', validTo: cert?.valid_to ? new Date(cert.valid_to).toISOString() : '',
    };
    try { secure.write('QUIT\r\n'); } catch { /* closing anyway */ }
    secure.destroy();
    return out;
  } catch (err) {
    return { ok: false, message: String(err?.message || err) };
  } finally {
    socket.destroy();
  }
}

export async function checkSmartHost(host, deps = {}) {
  const name = validSmartHost(host);
  if (!name) return { ok: false, host: String(host || ''), message: 'That is not a host name or IPv4 address.' };
  let addresses = [];
  let dnsError = '';
  if (net.isIP(name)) addresses = [name];
  else {
    try { addresses = await (deps.lookup || lookup)('A', name); } catch (err) { dnsError = String(err?.message || err); }
  }
  const dns = { addresses, error: dnsError, ok: addresses.length > 0 };
  if (!addresses.length) return { ok: true, host: name, dns, tls: { ok: false, message: 'Not tried: the host name did not resolve.' } };
  const tlsResult = await (deps.checkStartTls || checkStartTls)(name);
  return { ok: true, host: name, dns, tls: tlsResult };
}

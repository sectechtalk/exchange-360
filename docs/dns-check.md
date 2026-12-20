# DNS check (Troubleshoot)

First named Sender check. The old link `#sender-check` redirects to `#dns-check`.

Their DNS against ours, for one sender and one direction. Added 30 November 2026. Not yet checked on a real tenant.

## Inputs
- **Direction**: Incoming (they send to us) or Outgoing (we send to them).
- **Their domain** and **Our domain** (our domain is filled from the signed-in account).
- Optional: **Sending IP** (incoming), **MAIL FROM domain**, or a pasted **message header** / .eml / .msg file. From a header the page takes the From and MAIL FROM domains, the sending IP (X-Forefront-Antispam-Report CIP, or the SPF "sender IP is"), the DKIM selectors (DKIM-Signature s= and d=), ARC sealers, and our tenant's verdict.

## What it reads
- `GET /api/sender-dns` (lib/sender-dns.js, server/dns.mjs): live DNS, classic first with the DNS-over-HTTPS fallback. Sending side: SPF and a full check_host() of the IP (lib/spf-eval.js: include, redirect, a, mx, ip4, ip6, exists, 10 lookups, 2 void lookups; macros are reported, not expanded), DKIM keys, DMARC with the organizational-domain fallback, BIMI, PTR with forward confirmation. Receiving side: MX (null MX), MTA-STS TXT and the policy file (HTTPS, no redirects), TLS-RPT, DNSSEC (AD flag from DoH) and DANE (TLSA on `_25._tcp.<mx>`). No sign-in needed.
- `GET /api/threat?area=sender`: one Exchange Online PowerShell run, Get- cmdlets only (anti-phishing, anti-spam lists, connection filter, Tenant Allow/Block List senders/IPs/spoof, inbound and outbound connectors, accepted domains, ARC, DKIM signing, remote domains). No audit search. Kept for the page visit; Clear forgets it.

## Findings
lib/sender-check.js `senderFindings()` returns one row per check: status (Fails, Check, Info, OK), side, area, check, result, what breaks, who fixes it (Them, Us, Nobody), the fix, and the portal page. Sorted worst first. With a header it also lists what our tenant decided at delivery and where that disagrees with DNS today.

## Not covered
IP blocklists (the big lists refuse queries from public resolvers), SPF macros, and DKIM signature verification of the message body (the header's own result is used).

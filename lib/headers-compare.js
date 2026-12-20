// NextHop > What the headers say happened (owner ask, 2026-11-30). The header analysis from Message hops
// (lib/analyzer.js) set beside a NextHop prediction. The prediction stays config-only; the headers are a record of what
// happened when the message was delivered, like the message trace compare (lib/compare.js). No DNS, no tenant reads.
// Only the places where the two can be compared get a row, and the differences list names only real disagreements.
import { predictedOutcome, predictedRules } from './compare.js';

const low = v => String(v ?? '').trim().toLowerCase();
const SPAM_SFV = new Set(['spm', 'blk', 'sks']);
const ALLOW_SFV = new Set(['skn', 'ska', 'ski', 'skq', 'sfe', 'skb']);

// What the spam stamps say: 'spam', 'notspam', 'bypass' (an allow list or rule set SCL -1), or 'none' (not stamped).
export function headerVerdict(summary = {}) {
  const scl = Number.isFinite(summary.scl) ? summary.scl : null;
  const sfv = low(summary.sfv);
  const cat = String(summary.cat || '').toUpperCase();
  const stamp = [scl != null ? `SCL ${scl}` : '', sfv ? `SFV:${summary.sfv}` : '', cat ? `CAT:${cat}` : ''].filter(Boolean).join(', ');
  if (scl == null && !sfv) return { key: 'none', words: 'Not stamped (the message did not pass the Exchange Online spam filter, or the headers were cut)', stamp };
  if (SPAM_SFV.has(sfv) || (scl != null && scl >= 5)) return { key: 'spam', words: `Spam: Junk Email or quarantine (${stamp})`, stamp };
  if (scl === -1 || ALLOW_SFV.has(sfv)) return { key: 'bypass', words: `Spam filter skipped: an allow, rule or connector set SCL -1 (${stamp})`, stamp };
  return { key: 'notspam', words: `Not spam: Inbox (${stamp})`, stamp };
}

export function headersCompare(result = {}, analysis = {}, rulesInHeaders = []) {
  const summary = analysis.summary || {};
  const predicted = predictedOutcome(result);
  const verdict = headerVerdict(summary);
  const rows = [];
  const differences = [];
  const notes = [];
  // Spam verdict against the predicted outcome. Only inbound mail that ended in a folder or quarantine is compared.
  const inbound = result.direction !== 'outbound';
  const comparable = inbound && verdict.key !== 'none' && ['inbox', 'junk', 'quarantined'].includes(predicted.key);
  const headerSpam = verdict.key === 'spam';
  const predictedSpam = predicted.key === 'junk' || predicted.key === 'quarantined';
  const verdictMatch = comparable ? headerSpam === predictedSpam : null;
  rows.push({ what: 'Spam verdict', predicted: predicted.words || 'No prediction', headers: verdict.words, match: verdictMatch });
  if (verdictMatch === false) {
    differences.push(headerSpam
      ? `The headers say the spam filter marked it as spam (${verdict.stamp}), but NextHop predicts "${predicted.words}". The filter's own score is not in the configuration, so set the spam verdict on the test message to match and predict again, or look for an allow list that has since been removed.`
      : `NextHop predicts "${predicted.words}", but the headers say the spam filter did not mark it as spam (${verdict.stamp}). A rule, allow list or setting may have changed since delivery, or the test message's spam verdict does not match the real one.`);
  }
  if (!inbound) notes.push('This is an outbound prediction. The spam stamps in the headers describe the message as it was received somewhere, so the verdict is shown, not compared.');
  // Mail flow rules the headers name. The headers name rules only when the rule stamped them, so a predicted rule
  // missing from the headers is not called a difference.
  const pr = predictedRules(result).rules;
  for (const name of [...new Set((rulesInHeaders || []).filter(Boolean))]) {
    const hit = pr.some(r => low(r.name) === low(name));
    rows.push({ what: `Mail flow rule "${name}"`, predicted: hit ? 'Matches' : 'Does not match', headers: 'Ran (named in the headers)', match: hit });
    if (!hit) differences.push(`Mail flow rule "${name}" ran on the real message, but NextHop does not predict it. Its condition may use something NextHop cannot see (a header, a group, an attachment), or it changed since delivery.`);
  }
  // Authentication: NextHop's test message already took SPF, DKIM, DMARC and compauth from these headers.
  const auth = [summary.spf && `SPF ${summary.spf}`, summary.dmarc && `DMARC ${summary.dmarc}`, summary.compauth && `compauth ${summary.compauth}`].filter(Boolean).join(', ');
  if (auth) rows.push({ what: 'Authentication', predicted: 'Taken from these headers', headers: auth, match: null });
  const hops = analysis.hops || [];
  const external = hops.filter(h => h.kind === 'external');
  if (hops.length) rows.push({ what: 'Hops before and inside Exchange Online', predicted: 'Not predicted (NextHop starts where the message reaches Exchange Online)', headers: `${hops.length} hop${hops.length === 1 ? '' : 's'}, ${external.length} outside Microsoft${external.some(h => !h.tls) ? ', at least one without TLS' : ''}`, match: null });
  notes.push('NextHop uses today\'s configuration; the headers show what happened when the message was delivered. A rule or policy changed in between explains a difference.');
  return { predicted, verdict, rows, differences, notes };
}

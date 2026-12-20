import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compareRun, predictedOutcome, actualOutcome, predictedRules, pickTraceRow, compareQuery, inputFromTrace } from '../lib/compare.js';
import { DEMO_TRACE, DEMO_TRACE_DETAIL } from '../lib/trace.js';
import { predict } from '../lib/nexthop.js';
import { sampleExport, SAMPLE_MAILBOX } from '../lib/nexthop-sample.js';

const row = id => DEMO_TRACE.find(r => r.MessageTraceId.endsWith(id));
const events = id => DEMO_TRACE_DETAIL[row(id).MessageTraceId] || [];
const result = (where, steps = [], extra = {}) => ({ direction: 'inbound', where, outcome: `Outcome ${where}`, message: { to: 'adele.vance@contoso.com' }, steps, ...extra });
const ruleStep = (name, testMode = false) => ({ n: 1, component: testMode ? 'Mail flow rule (test mode)' : 'Mail flow rule', text: `"${name}" (priority 0) matches because the sender is outside.`, tone: 'medium' });

test('the prediction and the trace record land in the same outcome buckets', () => {
  assert.equal(predictedOutcome(result('Inbox')).key, 'inbox');
  assert.equal(predictedOutcome(result('Junk Email folder')).key, 'junk');
  assert.equal(predictedOutcome(result('Quarantine (phishing)')).key, 'quarantined');
  assert.equal(predictedOutcome(result('Inbox', [], { ndr: '550 5.7.1' })).key, 'rejected');
  assert.equal(predictedOutcome(result('Left Exchange Online')).key, 'sent');
  assert.equal(predictedOutcome(result('Deleted')).key, 'dropped');
  assert.equal(predictedOutcome(result('Held for moderation')).key, 'held');
  assert.equal(actualOutcome(row('a1'), events('a1')).key, 'quarantined');
  assert.equal(actualOutcome(row('a2'), events('a2')).key, 'inbox');
  assert.equal(actualOutcome(row('a3'), events('a3')).key, 'rejected');
  assert.equal(actualOutcome(row('a4'), events('a4')).key, 'pending');
  const junk = [{ Event: 'Deliver', Detail: 'The message was successfully delivered to the folder: Junk Email' }];
  assert.equal(actualOutcome({ Status: 'Delivered' }, junk).key, 'junk');
  assert.equal(actualOutcome({ Status: 'Failed' }, [{ Event: 'Drop', Detail: 'dropped' }]).key, 'dropped');
});

test('agreement: same outcome and the same mail flow rule on both sides', () => {
  const c = compareRun(result('Inbox', [ruleStep('Flag external spoof')]), row('a2'), events('a2'));
  assert.equal(c.outcomeMatch, true);
  assert.deepEqual(c.differences, []);
  assert.deepEqual(c.rules.map(r => [r.name, r.predicted, r.actual, r.match]), [['Flag external spoof', 'Matches', 'Ran', true]]);
  assert.ok(c.actualSteps.length >= 3);
  assert.equal(c.record.messageTraceId, row('a2').MessageTraceId);
});

test('every difference is named: outcome, a rule only in trace, a rule only in the prediction', () => {
  const c = compareRun(result('Junk Email folder', [ruleStep('Block external forward')]), row('a2'), events('a2'));
  assert.equal(c.outcomeMatch, false);
  assert.equal(c.differences.length, 3);
  assert.match(c.differences[0], /NextHop predicts "Delivered to the Junk Email folder", but message trace shows "Delivered to the Inbox"/);
  assert.ok(c.differences.some(d => /"Flag external spoof" acted on the real message, but NextHop does not predict it/.test(d)));
  assert.ok(c.differences.some(d => /NextHop predicts mail flow rule "Block external forward" matches, but message trace shows it did not act/.test(d)));
});

test('DLP policies are compared by policy name', () => {
  const steps = [{ component: 'Data loss prevention', text: '"Sales confidential" rule "Block confidential subject" matches because the subject has Confidential.' }];
  const c = compareRun(result('Inbox', steps, { ndr: '550 5.7.1' }), row('a3'), events('a3'));
  const dlp = c.rules.find(r => r.kind === 'DLP policy');
  assert.equal(dlp.match, true);
  assert.equal(c.outcomeMatch, true);
  assert.deepEqual(predictedRules({ steps: [ruleStep('X', true), { component: 'Mail flow rule', text: '"Y" (priority 2) uses Z, which NextHop cannot judge. Treated as not matching; check it by hand.' }] }).rules, [{ name: 'X', testMode: true }]);
});

test('the record for the recipient is picked, newest first; the query wraps the Message-ID in angle brackets', () => {
  assert.equal(pickTraceRow(DEMO_TRACE, 'megan.bowen@contoso.com').MessageTraceId, row('a1').MessageTraceId);
  assert.equal(pickTraceRow(DEMO_TRACE.filter(r => r.MessageId === '<clean-100@fabrikam.example>'), 'MEGAN.BOWEN@contoso.com').MessageTraceId, row('a5').MessageTraceId);
  assert.equal(pickTraceRow([], 'x'), null);
  assert.deepEqual(compareQuery({ messageId: ' abc@x.example ', recipient: ' a@b.example ', days: 500 }), { messageId: '<abc@x.example>', recipient: 'a@b.example', days: '90' });
  assert.equal(compareQuery({ messageId: '<abc@x.example>' }).messageId, '<abc@x.example>');
});

test('a trace record becomes NextHop test message values, saying what a record cannot hold', () => {
  const inbound = inputFromTrace(row('a2'), events('a2'), 'adele.vance@contoso.com');
  assert.deepEqual(inbound.input, { direction: 'inbound', externalAddress: 'alex@fabrikam.example', subject: '[External] Q4 shipping calendar', ip: '198.51.100.7' });
  assert.ok(inbound.notes.some(n => /Sender authentication \(SPF, DKIM, DMARC\) is not in a trace record/.test(n)));
  const outbound = inputFromTrace(row('a4'), events('a4'), 'megan.bowen@contoso.com');
  assert.equal(outbound.input.direction, 'outbound');
  assert.equal(outbound.input.externalAddress, 'orders@slow.example');
  const other = inputFromTrace(row('a1'), [{ Event: 'Spam Diagnostics', Detail: 'CAT:PHSH SCL:9' }], 'adele.vance@contoso.com');
  assert.equal(other.input.verdict, 'phish');
  assert.ok(other.notes.some(n => /configuration holds adele\.vance@contoso\.com/.test(n)));
});

test('a real prediction from the sample compares without errors', () => {
  const r = predict(sampleExport(), { direction: 'inbound', externalAddress: 'alex@fabrikam.example', ip: '198.51.100.7', auth: 'pass', verdict: 'clean', kind: 'normal', subject: 'Hello' });
  const c = compareRun(r, { ...row('a5'), RecipientAddress: SAMPLE_MAILBOX }, events('a5'));
  assert.ok(['inbox', 'junk', 'quarantined', 'rejected', 'dropped', 'sent', 'held', 'redirected'].includes(c.predicted.key));
  assert.ok(c.predictedSteps.length > 0);
});

test('the trace page hands a message to NextHop, and NextHop compares read-only', () => {
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  assert.match(app, /text: 'Compare with NextHop', onclick: \(\) => queueTraceCompare\(row, events\)/);
  const page = readFileSync(new URL('../public/nexthop-page.js', import.meta.url), 'utf8');
  assert.match(page, /h2\('Compare with message trace'\)/);
  assert.match(page, /busy\(go, 'Searching message trace…'/);
  assert.doesNotMatch(page.slice(page.indexOf('function drawCompare'), page.indexOf('async function runPendingTrace')), /method: 'POST'/);
});

test('alignSteps puts the same stage of mail flow on the same row and keeps each side in order', async () => {
  const { alignSteps, stageOf } = await import('../lib/compare.js');
  const left = [
    { n: 1, component: 'Exchange Online front door' }, { n: 2, component: 'Connection filter' }, { n: 3, component: 'Anti-malware' },
    { n: 4, component: 'Mail flow rule' }, { n: 5, component: 'Mail flow rules' }, { n: 6, component: 'Anti-spam' }, { n: 7, component: 'Mailbox junk email settings' },
  ];
  const right = [
    { n: 1, component: 'Exchange Online transport (PH0P220MB0588)' }, { n: 2, component: 'Mail flow rules (transport rule agent)' },
    { n: 3, component: 'Exchange Online Protection spam filter' }, { n: 4, component: 'Mailbox delivery' },
  ];
  assert.equal(stageOf(right[0]), 'receive');
  const rows = alignSteps(left, right);
  const pair = rows.map(r => [r.left?.n ?? null, r.right?.n ?? null]);
  assert.deepEqual(pair.filter(([, b]) => b !== null).map(([a]) => a), [1, 4, 6, 7]);
  assert.deepEqual(rows.map(r => r.left?.n).filter(Boolean), [1, 2, 3, 4, 5, 6, 7]);
  assert.deepEqual(rows.map(r => r.right?.n).filter(Boolean), [1, 2, 3, 4]);
  assert.deepEqual(alignSteps([], []), []);
});

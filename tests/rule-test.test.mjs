import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { PAGES } from '../lib/pages.js';
import { DEMO_RULE, buildPack, modeAdvice, demoRun, scoreRun, sendScript, testMessageCommand, parseSubject, subjectOf, describeConditions, ruleTestCommands, TEST_MODE_STEPS } from '../lib/rule-test.js';

const root = path.resolve(import.meta.dirname, '..');
const read = f => readFileSync(path.join(root, f), 'utf8');

test('Rule test sits right after Mail Flow Rules', () => {
  const ids = PAGES.map(p => p.id);
  assert.equal(ids[ids.indexOf('rules') + 1], 'rule-test');
  assert.match(read('public/app.js'), /'rule-test': \(\) => renderRuleTest\(/);
  assert.match(read('public/app.js'), /text: 'Test this rule'/);
});

test('mode advice says when a rule must go to Test mode first', () => {
  assert.equal(modeAdvice({ State: 'Enabled', Mode: 'Enforce' }).safe, false);
  assert.equal(modeAdvice({ State: 'Enabled', Mode: 'Audit' }).safe, true);
  assert.equal(modeAdvice({ State: 'Enabled', Mode: 'AuditAndNotify' }).words, 'Test with Policy Tips');
  assert.equal(modeAdvice({ State: 'Disabled', Mode: 'Audit' }).safe, false);
  // The click path checked live in the Exchange admin center on 2026-11-30.
  assert.ok(TEST_MODE_STEPS.some(s => /Edit rule settings/.test(s)));
  assert.ok(TEST_MODE_STEPS.some(s => /Rule mode.*Test without Policy Tips/.test(s)));
});

test('the pack has a match and a no-match message written from the rule', () => {
  const { messages, notes } = buildPack(DEMO_RULE, { from: 'a@contoso.com', externalTo: 'b@fabrikam.com', internalTo: 'c@contoso.com' });
  assert.deepEqual(messages.map(m => m.expect), ['match', 'nomatch']);
  assert.match(messages[0].body, /Project Falcon/);
  assert.doesNotMatch(messages[1].body + messages[1].subject, /Project Falcon/);
  assert.deepEqual(notes, []);
  // Scope-only rule: the no-match message goes the other way.
  const scoped = buildPack({ SentToScope: 'NotInOrganization' }).messages;
  assert.equal(scoped[1].to, 'internal');
  // Conditions Ex360 cannot write for are named.
  const odd = buildPack({ Description: 'If the message:\n\tHas an attachment with executable content\nTake the following actions:\n\tReject' });
  assert.ok(odd.notes.some(n => /executable content/.test(n)));
  assert.deepEqual(describeConditions(DEMO_RULE.Description).length, 2);
});

test('scoring reads the Transport rule events and the rule report', () => {
  const d = demoRun();
  const s = scoreRun({ runId: '2611301200', rule: DEMO_RULE, ...d });
  assert.deepEqual([s.pass, s.fail, s.wait], [2, 0, 0]);
  // Without the event or the report row, M1 fails.
  const none = scoreRun({ runId: '2611301200', rule: DEMO_RULE, messages: d.messages, trace: d.trace, details: [], hits: [] });
  assert.equal(none.rows[0].verdict, 'fail');
  assert.equal(scoreRun({ runId: '2611301200', rule: DEMO_RULE, messages: d.messages }).wait, 2);
  assert.deepEqual(parseSubject(subjectOf({ id: 'M2', subject: 'x' }, '2611301200')), { id: 'M2', runId: '2611301200' });
});

test('the send script and Test-Message command are written for the person to run, with safe addresses', () => {
  const { messages } = buildPack(DEMO_RULE);
  const ps = sendScript({ from: 'a@contoso.com', externalTo: "x'; Remove-Mailbox@evil", internalTo: '', runId: '2611301200', messages, ruleName: DEMO_RULE.Name });
  assert.match(ps, /\[switch\]\$Send/);
  assert.match(ps, /Send-MgUserMail/);
  assert.doesNotMatch(ps, /Remove-Mailbox/);
  const tm = testMessageCommand(messages[0], { from: 'a@contoso.com', to: 'b@fabrikam.com', runId: '2611301200' });
  assert.match(tm, /Test-Message -MessageFileData .* -TransportRules/);
  assert.match(ruleTestCommands({ sender: 'a@contoso.com', rule: "O'Brien rule" }).join('\n'), /-TransportRule 'O''Brien rule' -EventType TransportRuleHits/);
});

test('the server reads the rule test with Get- cmdlets only', () => {
  const ps = read('server/Invoke-Ex360Command.ps1');
  const block = ps.slice(ps.indexOf("$Mode -eq 'ruletest'"), ps.indexOf("$Mode -eq 'queue'"));
  for (const cmd of ['Get-MessageTraceV2', 'Get-MessageTraceDetailV2', 'Get-MailDetailTransportRuleReport']) assert.ok(block.includes(cmd), cmd);
  assert.doesNotMatch(block, /\b(Set|New|Remove|Enable|Disable|Update|Test|Send)-[A-Za-z]+/);
  assert.match(read('server/index.mjs'), /url\.pathname === '\/api\/rule-test'/);
  assert.match(read('public/rule-test-page.js'), /getJson\(`\/api\/rule-test\?/);
});

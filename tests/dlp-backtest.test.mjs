import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  normalizeRule, kqlFor, evaluate, readClassification, classifyRows, compare, matchedBy, backtestName, isBacktestName,
  parsePreview, searchRows, searchPowerShell, classifyPowerShell, ruleFromDlpRule, seedEml, typeNames, DEMO_MESSAGES, DEMO_RESULTS,
} from '../lib/dlp-backtest.js';
import { bodyText, parseRules, loadClassify, runSearch } from '../server/dlp-backtest.mjs';
import { PAGES } from '../lib/pages.js';
import { PANE_PORTALS } from '../lib/pane-portals.js';
import { portalsFor } from '../lib/portals.js';

const read = file => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const ruleA = { name: 'A', types: [{ name: 'Credit Card Number', min: 1, confidence: 'high' }] };
const ruleB = { name: 'B', types: [{ name: 'Credit Card Number', min: 2, confidence: 'medium' }] };

test('rules are cleaned: no quotes or pipes, counts 1-500, a known confidence, at most 10 types', () => {
  const r = normalizeRule({ name: 'x"y', types: [{ name: 'Credit|Card"Number', min: 9999, confidence: 'nope' }, 'Credit|Card"Number', '', { name: 'ABA Routing Number', min: 0 }], keywords: 'a, ,b' });
  assert.deepEqual(r.types.map(t => [t.name, t.min, t.confidence]), [['Credit Card Number', 500, 'medium'], ['ABA Routing Number', 1, 'medium']]);
  assert.deepEqual(r.keywords, ['a', 'b']);
  assert.equal(r.name, 'x y');
});

test('KQL uses SensitiveType:"name|count..|confidence..100" with keywords and dates', () => {
  assert.equal(kqlFor(ruleA), 'SensitiveType:"Credit Card Number|1..|85..100"');
  const two = { types: [{ name: 'Credit Card Number', min: 2, confidence: 'low' }, { name: 'ABA Routing Number' }], match: 'all', keywords: 'invoice' };
  assert.equal(kqlFor(two, { start: '2026-11-01', end: '2026-11-28' }), '(SensitiveType:"Credit Card Number|2..|65..100" AND SensitiveType:"ABA Routing Number|1..|75..100") AND ("invoice") AND received>=2026-11-01 AND received<=2026-11-28');
  assert.equal(kqlFor({ types: [] }), '');
  assert.equal(kqlFor(ruleA, { start: '1 Nov' }), 'SensitiveType:"Credit Card Number|1..|85..100"', 'a bad date is dropped');
});

test('a message matches when count and confidence reach the rule, and keywords are present', () => {
  const found = readClassification([{ ClassificationName: 'Credit Card Number', Count: 1, ConfidenceLevel: 85 }]);
  assert.equal(evaluate(ruleA, found).matched, true);
  assert.equal(evaluate(ruleB, found).matched, false, 'needs 2 instances');
  assert.equal(evaluate({ ...ruleA, keywords: 'invoice' }, found, 'lunch').matched, false);
  assert.equal(evaluate({ ...ruleA, keywords: 'invoice' }, found, 'The INVOICE').matched, true);
  assert.equal(evaluate({ types: [{ name: 'Credit Card Number', confidence: 'high' }] }, readClassification([{ Name: 'Credit Card Number', Count: 3, Confidence: 75 }])).matched, false);
});

test('demo backtest: A only, B only and both are counted', () => {
  const rows = classifyRows(DEMO_MESSAGES, DEMO_RESULTS, [ruleA, ruleB]);
  assert.deepEqual(compare(rows), { perRule: [{ matched: 2, only: 1 }, { matched: 1, only: 0 }], any: 2, all: 1, none: 3 });
  assert.equal(matchedBy(rows.find(r => r.id === 'd3'), ['A', 'B']), 'All (A, B)');
  assert.equal(matchedBy(rows.find(r => r.id === 'd1'), ['A', 'B']), 'A');
  assert.equal(matchedBy(rows.find(r => r.id === 'd4'), ['A', 'B']), 'None');
  assert.deepEqual(typeNames([ruleA, ruleB, { types: ['ABA Routing Number'] }]), ['Credit Card Number', 'ABA Routing Number']);
});

test('search names are ex360-backtest-<date>-a/b and nothing else passes', () => {
  const name = backtestName(Date.UTC(2026, 10, 29, 6, 5, 9), 'b');
  assert.equal(name, 'ex360-backtest-20261129-060509-b');
  assert.ok(isBacktestName(name));
  for (const bad of ['ex360-backtest-*', 'Legal hold', 'ex360-backtest-20261129-060509-g', 'x ex360-backtest-20261129-060509-a']) assert.equal(isBacktestName(bad), false, bad);
});

test('the preview Results string becomes rows, and two searches join by message', () => {
  const text = '{Location: megan@contoso.com; Sender: Adele Vance; Subject: Two cards; Type: Email; Size: 2048; Received Time: 11/22/2026 11:15:00 AM; Data Link: data/x,Location: megan@contoso.com; Sender: Megan; Subject: Card; Type: Email; Size: 100; Received Time: 11/20/2026 3:02:00 PM; Data Link: data/y}';
  const a = parsePreview(text);
  assert.deepEqual(a.map(r => [r.from, r.subject]), [['Adele Vance', 'Two cards'], ['Megan', 'Card']]);
  const rows = searchRows([a, a.slice(0, 1)]);
  assert.deepEqual(compare(rows, 2), { perRule: [{ matched: 2, only: 1 }, { matched: 1, only: 0 }], any: 2, all: 1, none: 0 });
  assert.deepEqual(parsePreview(''), []);
});

test('Copy PowerShell shows the same commands and removes what it creates', () => {
  const ps = searchPowerShell([ruleA, ruleB], 'megan@contoso.com', {}, Date.UTC(2026, 10, 29, 6, 5, 9));
  for (const which of ['a', 'b']) {
    const name = `ex360-backtest-20261129-060509-${which}`;
    assert.ok(ps.includes(`New-ComplianceSearch -Name '${name}' -ExchangeLocation 'megan@contoso.com'`));
    assert.ok(ps.includes(`Remove-ComplianceSearch -Identity '${name}' -Confirm:$false`));
  }
  assert.match(classifyPowerShell([ruleA], 'megan@contoso.com'), /Test-DataClassification -TextToClassify \$messageBody -ClassificationNames \$names/);
});

test('an existing DLP rule loads with its counts and confidence', () => {
  const r = ruleFromDlpRule({ name: 'PCI', sensitiveTypeDetails: [{ name: 'Credit Card Number', minCount: 5, confidenceLevel: 'High' }] });
  assert.deepEqual(r.types, [{ name: 'Credit Card Number', id: '', custom: false, min: 5, confidence: 'high' }]);
  assert.deepEqual(ruleFromDlpRule({ name: 'Old', sensitiveTypes: ['ABA Routing Number'] }).types, [{ name: 'ABA Routing Number', id: '', custom: false, min: 1, confidence: 'medium' }]);
});

test('the seed .eml opens as a draft and Ex360 never sends it', () => {
  const eml = seedEml('megan@contoso.com\r\nBcc: x@evil.test');
  assert.match(eml, /^To: megan@contoso\.comBcc: x@evil\.test\r\n/, 'no header injection');
  assert.match(eml, /\r\nX-Unsent: 1\r\n/);
  assert.match(eml, /4111 1111 1111 1111/);
  for (const file of ['public/dlp-backtest-page.js', 'server/dlp-backtest.mjs', 'lib/dlp-backtest.js']) assert.doesNotMatch(read(file), /sendMail|\/send\b|Send-MailMessage/);
});

test('server: HTML bodies become text, rules are parsed safely, demo runs both engines', async () => {
  assert.equal(bodyText({ contentType: 'html', content: '<p>Card&nbsp;4111</p><style>x{}</style><br>next' }), 'Card 4111\nnext');
  assert.deepEqual(parseRules('not json'), []);
  assert.equal(parseRules(JSON.stringify([ruleA, ruleB, ruleA, ruleB, ruleA, ruleB, ruleA])).length, 6, 'at most six rules');
  const c = await loadClassify({ demo: true, rules: parseRules(JSON.stringify([ruleA, ruleB])) });
  assert.equal(c.ok, true);
  assert.deepEqual(c.summary, { perRule: [{ matched: 2, only: 1 }, { matched: 1, only: 0 }], any: 2, all: 1, none: 3 });
  const s = await runSearch({ demo: true, rules: parseRules(JSON.stringify([ruleA])), now: Date.UTC(2026, 10, 29) });
  assert.equal(s.searches[0].name, 'ex360-backtest-20261129-000000-a');
  const bad = await loadClassify({ demo: false, rules: parseRules(JSON.stringify([ruleA])), mailbox: "x'; Remove-Mailbox" });
  assert.equal(bad.ok, false);
});

test('Engine 2 script: only compliance search cmdlets, every name checked, removal only of what it created', () => {
  const ps = read('server/Invoke-Ex360Backtest.ps1');
  const verbs = [...new Set((ps.match(/\b(New|Set|Remove|Enable|Disable|Update|Start|Stop|Invoke|Clear|Add)-[A-Za-z0-9]+/g) || []))].sort();
  assert.deepEqual(verbs, ['New-ComplianceSearch', 'New-ComplianceSearchAction', 'New-Object', 'Remove-ComplianceSearch', 'Remove-ComplianceSearchAction', 'Remove-Ex360Backtest', 'Start-ComplianceSearch', 'Start-Sleep']);
  assert.match(ps, /\$namePattern = '\^ex360-backtest-\\d\{8\}-\\d\{6\}-\[a-f\]\$'/);
  assert.match(ps, /if \(\$name -notmatch \$namePattern -or -not \$created\.Contains\(\$name\)\) \{ return 'skipped' \}/);
  assert.match(ps, /if \(\[string\]\$s\.name -notmatch \$namePattern\) \{ throw/);
  assert.doesNotMatch(ps, /-Purge|-Export|PurgeType|New-ComplianceSearchAction[^\n]*-(Purge|Export)/);
  // Engine 1 stays in the Get-only script: Test-DataClassification classifies text and stores nothing.
  const cmd = read('server/Invoke-Ex360Command.ps1');
  assert.match(cmd, /Test-DataClassification @p/);
  assert.doesNotMatch(cmd, /ComplianceSearch/);
});

test('the page sits right under Message trace, links its portals, and every button gives feedback', () => {
  const ids = PAGES.filter(p => p.section === 'Single recipient').map(p => p.id);
  assert.equal(ids[ids.indexOf('mb-messages') + 1], 'dlp-backtest');
  assert.equal(PANE_PORTALS['dlp-backtest'], 'dlp-backtest');
  assert.ok(portalsFor('dlp-backtest').links.length >= 2);
  const page = read('public/dlp-backtest-page.js');
  const buttons = (page.match(/el\('button'/g) || []).length;
  const feedback = (page.match(/busy\(e\.currentTarget|flash\(/g) || []).length;
  assert.ok(feedback >= buttons, `${buttons} buttons, ${feedback} with busy() or flash()`);
  assert.match(page, /busy\(e\.currentTarget, 'Classifying messages…'/);
  assert.match(page, /busy\(e\.currentTarget, 'Searching… \(can take a few minutes\)'/);
  assert.match(page, /text: 'Run compliance search', disabled: ''/, 'the search button starts disabled until the tick');
  assert.doesNotMatch(page, /open: ''/, 'no pane starts open');
});

// ---- DLP live test kit
import { PACK, scoreRun, demoTrace, sendScript, parseSubject, subjectOf, actualOutcome, runIds } from '../lib/dlp-livetest.js';

test('live test pack: unique IDs, every expectation is block, tag or allow, every subject is tagged', () => {
  assert.equal(new Set(PACK.map(m => m.id)).size, PACK.length);
  for (const m of PACK) {
    assert.ok(['block', 'tag', 'allow'].includes(m.expect), m.id);
    assert.ok(['external', 'internal', 'both'].includes(m.to), m.id);
    assert.deepEqual(parseSubject(subjectOf(m, '2611290630')), { id: m.id, runId: '2611290630' });
  }
});

test('score: trace status plus DLP events give the actual result; the demo run has one miss', () => {
  assert.equal(actualOutcome({ Status: 'Failed' }, [{ Event: 'DLP rule' }]), 'block');
  assert.equal(actualOutcome({ Status: 'Delivered' }, [{ Event: 'DLP rule' }]), 'tag');
  assert.equal(actualOutcome({ Status: 'Delivered' }, [{ Event: 'Deliver' }]), 'allow');
  assert.equal(actualOutcome({ Status: 'Pending' }, []), 'pending');
  const d = demoTrace('2611290630');
  const s = scoreRun({ runId: '2611290630', ...d });
  assert.deepEqual([s.pass, s.fail, s.wait], [PACK.length - 1, 1, 0]);
  assert.equal(s.rows.find(r => r.id === 'T03').verdict, 'fail');
  assert.equal(s.rows.find(r => r.id === 'T15').recipient, 'alex@fabrikam.com', 'the outside copy is scored');
  assert.deepEqual(runIds(d.trace), ['2611290630']);
  assert.equal(scoreRun({ runId: '2611290630', trace: [] }).wait, PACK.length);
});

test('send script: lists by default, sends only with -Send as the signed-in person, nothing else', () => {
  const ps = sendScript({ from: 'you@contoso.com', externalTo: "x'; Remove-Mailbox", internalTo: 'shared@contoso.com', runId: '2611290630' });
  assert.match(ps, /if \(-not \$Send\) \{ Write-Host 'List only/);
  assert.match(ps, /Connect-MgGraph -Scopes 'Mail\.Send' -NoWelcome/);
  assert.match(ps, /\[string\]\$ExternalTo = ''/, 'an unsafe address is dropped');
  const verbs = [...new Set((ps.match(/\b(New|Set|Remove|Send|Update|Invoke|Add|Enable|Disable)-[A-Za-z0-9]+/g) || []))].sort();
  assert.deepEqual(verbs, ['Send-Ex360DlpTestPack', 'Send-MgUserMail']);
  assert.match(ps, /order-form\.txt/);
});

test('live test page: never sends or creates anything itself, every button gives feedback', () => {
  const page = read('public/dlp-livetest-page.js');
  assert.doesNotMatch(page, /method:\s*'POST'|sendMail|New-DlpCompliance/);
  const buttons = (page.match(/el\('button'/g) || []).length;
  const feedback = (page.match(/busy\(e\.currentTarget|flash\(/g) || []).length;
  assert.ok(feedback >= buttons);
  const ids = PAGES.filter(p => p.section === 'Single recipient').map(p => p.id);
  assert.equal(ids[ids.indexOf('dlp-backtest') + 1], 'dlp-livetest');
});

// ---- Any number of rules, any sensitive info type (owner ask, 2026-11-29)
import { shapeTypes, MAX_RULES, ruleLetter } from '../lib/dlp-backtest.js';
import { loadTypes } from '../server/dlp-backtest.mjs';

test('up to six rules, lettered a-f, each with its own compliance search', async () => {
  assert.equal(MAX_RULES, 6);
  const six = Array.from({ length: 6 }, (_, i) => ({ name: `R${i}`, types: [{ name: 'Credit Card Number', min: i + 1 }] }));
  const ps = searchPowerShell(six, 'megan@contoso.com', {}, Date.UTC(2026, 10, 29, 6, 5, 9));
  for (const l of 'abcdef') assert.ok(ps.includes(`ex360-backtest-20261129-060509-${l}'`), l);
  assert.equal(ruleLetter(5), 'f');
  const s = await runSearch({ demo: true, rules: parseRules(JSON.stringify(six)), now: Date.UTC(2026, 10, 29) });
  assert.deepEqual(s.searches.map(x => x.name.slice(-1)), ['a', 'b', 'c', 'd', 'e', 'f']);
  assert.equal(s.summary.perRule.length, 6);
  assert.match(read('server/Invoke-Ex360Backtest.ps1'), /-gt 6\) \{ throw 'Send one to six searches\.' \}/);
});

test('every sensitive info type from the tenant; custom types are searched by ID', async () => {
  const fakeId = ['1'.repeat(8), '2'.repeat(4), '3'.repeat(4), '4'.repeat(4), '5'.repeat(12)].join('-');
  const types = shapeTypes([{ Name: 'Credit Card Number', Publisher: 'Microsoft Corporation' }, { Name: 'Contoso Employee ID', Id: fakeId.toUpperCase(), Publisher: 'Contoso' }]);
  assert.deepEqual(types.map(t => [t.name, t.custom]), [['Contoso Employee ID', true], ['Credit Card Number', false]]);
  const custom = types[0];
  assert.equal(kqlFor({ types: [{ ...custom, min: 1, confidence: 'high' }] }), `SensitiveType:"${fakeId}|1..|85..100"`);
  assert.equal(kqlFor({ types: [{ ...types[1], min: 1, confidence: 'high' }] }), 'SensitiveType:"Credit Card Number|1..|85..100"');
  const demo = await loadTypes({ demo: true });
  assert.ok(demo.types.length > 8, 'more than the 8 common types');
  assert.match(read('server/Invoke-Ex360Command.ps1'), /Invoke-Read 'types' \{ Get-DlpSensitiveInformationType \|/);
  const page = read('public/dlp-backtest-page.js');
  assert.match(page, /\/api\/dlp-backtest\/types/);
  assert.match(page, /text: 'Add rule'/);
  assert.doesNotMatch(page, /COMMON_TYPES\.map\(typeRow\)|\.\.\.COMMON_TYPES, \.\.\.custom/, 'not limited to the 8 listed');
});

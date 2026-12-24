// Run with `node --test` in the directory above; no package is needed (Node 22.7 or later reads these as modules).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { RULES_MOST, candidatesOf, ruleProblem } from '../js/waf/edit/candidates.js';
import { CRS_SETUP, RuleDraft } from '../js/waf/edit/draft.js';
import { NUMBER_FIRST, NUMBER_LAST, argOk, dayOf, exclusionText, fileName, hostOk, methodOk, nextNumber, pathOk, tuneProblem } from '../js/waf/edit/tune.js';

const record = (patch = {}) => ({
  ts: '2026-12-13T01:00:00.000Z',
  type: 'request',
  id: '9f3a51c0e2b47d18-2a',
  client: '192.0.2.1',
  method: 'PATCH',
  host: 'shop.example:8443',
  path: '/orders/v1.json',
  class: 'blocked',
  engine: 'coraza',
  mode: 'block',
  generation: '0123456789abcdef',
  rule: 949110,
  rules: [911100],
  ...patch,
});

// ---- the candidates ----

test('requests are counted by engine, generation, mode, host, path, method and rule, a rule once for a request, and the key does not run values into one', () => {
  const found = candidatesOf([
    record({ id: 'a-1', rules: [911100, 911100, 932120] }),
    record({ id: 'a-2', rules: [911100] }),
    record({ id: 'a-3', rules: [911100], engine: 'modsecurity' }),
    record({ id: 'a-4', rules: [911100], generation: 'fedcba9876543210' }),
    record({ id: 'a-5', rules: [911100], mode: 'detect' }),
    // The values of the key are told apart even where the texts that they are made of would run into one.
    record({ id: 'a-6', rules: [911100], host: 'a', path: '/b' }),
    record({ id: 'a-7', rules: [911100], host: 'a/b', path: '' }),
  ]);
  assert.deepEqual([found.seen, found.skipped, found.unrecorded], [7, 0, 0]);
  const rows = found.candidates.map((row) => [row.engine, row.generation, row.mode, row.host, row.path, row.method, row.rule, row.count]);
  assert.deepEqual(rows[0], ['coraza', '0123456789abcdef', 'block', 'shop.example:8443', '/orders/v1.json', 'PATCH', 911100, 2]);
  // The rule that decided is told apart from the rule that matched.
  assert.deepEqual([found.candidates[0].decided, found.candidates[0].rule], [[949110], 911100]);
  assert.equal(rows.length, 7);
  assert.equal(rows.filter((row) => row[6] === 932120).length, 1);
  assert.equal(rows.filter((row) => row[3] === 'a' || row[3] === 'a/b').length, 2);
});

test('the requests that had an `Upgrade` header are rows of their own, and only the value `true` says that there was one', () => {
  const found = candidatesOf([record({ id: 'b-1', upgrade: true }), record({ id: 'b-2' }), record({ id: 'b-3', upgrade: 'true' }), record({ id: 'b-4', upgrade: true })]);
  assert.deepEqual(found.candidates.map((row) => [row.upgrade, row.count, row.latestId]).sort(), [[false, 2, 'b-2'], [true, 2, 'b-1']]);
});

test('the first and the last time are those of the records, the latest request is the one of the latest time, and the clients are the different ones', () => {
  const found = candidatesOf([
    record({ id: 'c-1', ts: '2026-12-13T01:00:00Z', client: '192.0.2.1' }),
    record({ id: 'c-2', ts: '2026-12-13T03:00:00Z', client: '192.0.2.2' }),
    record({ id: 'c-3', ts: '2026-12-13T02:00:00Z', client: '192.0.2.1' }),
    record({ id: 'c-4', ts: 'yesterday', client: '' }),
  ]);
  const [row] = found.candidates;
  assert.deepEqual([row.count, row.clients, row.first, row.last, row.latestId], [4, 2, Date.parse('2026-12-13T01:00:00Z'), Date.parse('2026-12-13T03:00:00Z'), 'c-2']);
  // The range of the page is that of the records that were counted.
  assert.deepEqual([found.first, found.last], [row.first, row.last]);
  // With no time at all the latest request is the first that the API gave, and a request number that is not of the form is none.
  const timeless = candidatesOf([record({ id: 'd-1', ts: undefined }), record({ id: 'd-2', ts: undefined })]).candidates[0];
  assert.deepEqual([timeless.first, timeless.last, timeless.latestId], [null, null, 'd-1']);
  assert.equal(candidatesOf([record({ id: 'bad id' })]).candidates[0].latestId, null);
});

test('the rows are in the order of the most requests and then the latest, and a record that names no rule that matched is counted apart', () => {
  const found = candidatesOf([
    record({ id: 'e-1', rules: [1], ts: '2026-12-13T05:00:00Z' }),
    record({ id: 'e-2', rules: [2], ts: '2026-12-13T06:00:00Z' }),
    record({ id: 'e-3', rules: [3], ts: '2026-12-13T04:00:00Z' }),
    record({ id: 'e-4', rules: [3], ts: '2026-12-13T03:00:00Z' }),
    record({ id: 'e-5', rules: [], ts: '2026-12-13T07:00:00Z' }),
    record({ id: 'e-6', rules: undefined, ts: '2026-12-13T08:00:00Z' }),
  ]);
  assert.deepEqual(found.candidates.map((row) => [row.rule, row.count]), [[3, 2], [2, 1], [1, 1]]);
  assert.equal(found.unrecorded, 2);
});

test('the rule of an evaluation that is listed with the rule that matched is no row, and a record that has no other rule is counted apart', () => {
  // The rule that matched and the rule of the evaluation that blocked: one row, for the one that can be excluded.
  const both = candidatesOf([record({ id: 'f-1', rule: 949110, rules: [942100, 949110] })]);
  assert.deepEqual(both.candidates.map((row) => [row.rule, row.count]), [[942100, 1]]);
  assert.equal(both.unrecorded, 0);
  // The rule that decided is a cause when it is no rule of an evaluation: a rule that denies, or a CRS that blocks by one match; one number that is both the rule and one of the rules that matched counts once.
  const decider = candidatesOf([record({ id: 'f-4', rule: 920350, rules: undefined })]);
  assert.deepEqual([decider.candidates.map((row) => [row.rule, row.count, row.decided]), decider.unrecorded], [[[920350, 1, [920350]]], 0]);
  const both2 = candidatesOf([record({ id: 'f-5', rule: 920350, rules: [920350, 942100] })]);
  assert.deepEqual(both2.candidates.map((row) => [row.rule, row.count]).sort(), [[920350, 1], [942100, 1]]);
  // A record with only the rules of an evaluation or the rules that the proxy keeps for itself names no cause.
  const only = candidatesOf([record({ id: 'f-2', rules: [949110] }), record({ id: 'f-3', rules: [959100, 980130, 4000001] })]);
  assert.deepEqual([only.candidates.length, only.unrecorded], [0, 2]);
});

test('what is not a request that a rule judged is skipped, and what a record holds that is not of the form is not trusted', () => {
  const found = candidatesOf([
    null,
    'text',
    [],
    record({ type: 'tunnel' }),
    record({ rule: undefined }),
    record({ rule: 0 }),
    record({ rule: -5 }),
    record({ rule: 1.5 }),
    record({ rule: 2 ** 53 }),
    record({ rule: '949110' }),
    record({ id: 'f-1', rules: [911100, 0, -1, 1.5, '3', null, 2 ** 53, 942100] }),
  ]);
  assert.deepEqual([found.seen, found.skipped], [1, 10]);
  assert.deepEqual(found.candidates.map((row) => row.rule), [911100, 942100]);
  // Not a list of records: nothing.
  assert.deepEqual(candidatesOf(undefined), { candidates: [], unrecorded: 0, seen: 0, skipped: 0, first: null, last: null });
  // The 16 numbers that the proxy keeps are read; a hostile longer list is not read further.
  const long = candidatesOf([record({ rules: Array.from({ length: 40 }, (_, at) => 1000 + at) })]);
  assert.equal(long.candidates.length, RULES_MOST);
  // A value that is not text is no value; matched rules that were not listed and a field held in part are marked.
  const odd = candidatesOf([record({ host: 5, rules_more: true, cut: ['path'] }), record({ host: 5, cut: 'host' })]).candidates[0];
  assert.deepEqual([odd.host, odd.more, odd.cut, odd.count], ['', true, ['?', 'path'], 2]);
});

// ---- when an exclusion is made ----

const CURRENT = '0123456789abcdef'.padEnd(64, '0');
const candidate = (patch = {}) => ({ engine: 'coraza', generation: '0123456789abcdef', mode: 'block', host: 'shop.example:8443', path: '/orders/v1.json', method: 'PATCH', rule: 911100, cut: [], latestId: '9f3a51c0e2b47d18-2a', ...patch });
const problem = (patch = {}, role = 'operator', current = CURRENT) => tuneProblem({ role, candidate: candidate(patch), current });

test('an exclusion is made by an operator, of a rule that the record names, for the generation that is chosen now', () => {
  assert.equal(problem(), null);
  assert.equal(problem({}, 'owner'), null);
  assert.equal(problem({}, 'viewer'), 'role');
  assert.equal(problem({ engine: 'other' }), 'engine');
  assert.equal(problem({}, 'operator', null), 'unknown');
  assert.equal(problem({}, 'operator', 'abc'), 'unknown');
  // The first 16 digits of the generation: the last one that agrees and the first that does not.
  assert.equal(problem({ generation: '0123456789abcdef' }, 'operator', `0123456789abcdef${'f'.repeat(48)}`), null);
  assert.equal(problem({ generation: '0123456789abcdee' }), 'generation');
  assert.equal(problem({ generation: '' }), 'generation');
  assert.equal(problem({ rule: 949110 }), 'rule');
  // An exclusion never works for a request with an `Upgrade` header, so that is told before what another record could mend.
  assert.equal(problem({ upgrade: true, generation: '' }), 'upgrade');
  assert.equal(problem({ upgrade: false }), null);
  assert.equal(problem({ cut: ['path'] }), 'cut');
  assert.equal(problem({ cut: undefined }), 'cut');
  // A candidate whose records have no request number that can be named is refused, and not at the text.
  assert.equal(problem({ latestId: null }), 'request');
  assert.equal(problem({ latestId: 'a b' }), 'request');
  assert.equal(problem({ host: '' }), 'host');
  assert.equal(problem({ path: '/a//b' }), 'path');
  assert.equal(problem({ method: 'get' }), 'method');
  assert.equal(tuneProblem({ role: 'operator', candidate: null, current: CURRENT }), 'engine');
});

test('the rules that are not excluded are the ones that are not rules, the reserved ones and the ones that judge', () => {
  for (const rule of [0, -1, 1.5, 2 ** 53, '911100', null, undefined]) assert.equal(ruleProblem(rule), 'invalid', String(rule));
  assert.deepEqual([4000000, 4000001, 4000011, 4000012].map(ruleProblem), [null, 'reserved', 'reserved', null]);
  assert.deepEqual([948999, 949000, 949110, 949999, 950000].map(ruleProblem), [null, 'evaluation', 'evaluation', 'evaluation', null]);
  assert.deepEqual([958999, 959000, 959100, 959999, 960000].map(ruleProblem), [null, 'evaluation', 'evaluation', 'evaluation', null]);
  assert.deepEqual([979999, 980000, 980999, 981000].map(ruleProblem), [null, 'evaluation', 'evaluation', null]);
  assert.deepEqual([1, 911100, 932120].map(ruleProblem), [null, null, null]);
});

test('a host, a path, a method and the name of an argument are taken in the forms that are named, at the limit and not one past it', () => {
  const label = (n) => 'a'.repeat(n);
  // A host is 1 to 253 bytes; the port is 1 to 65535 with no leading zero; no empty label, no dot at the end, and no other character.
  const host253 = `${label(63)}.${label(63)}.${label(63)}.${label(61)}`;
  assert.equal(host253.length, 253);
  assert.deepEqual([hostOk(host253), hostOk(`${host253}a`), hostOk('a'), hostOk('')], [true, false, true, false]);
  for (const host of ['shop.example', 'Shop.Example:8443', 'a-b.c9:1', 'shop.example:65535', 'xn--e1afmkfd.example']) assert.equal(hostOk(host), true, host);
  for (const host of ['shop.example\n', 'shop.example:65536', 'shop.example:0', 'shop.example:08443', 'shop.example:', 'shop.example.', 'a..b', '.a', 'a b', 'a_b', '[::1]', 'a:1:2', ':80', 'shop.example/', 'é.example', 'a"b', 'a\nb', 'a%41', '*.example']) assert.equal(hostOk(host), false, JSON.stringify(host));
  // A path is 1 to 255 bytes and starts with `/`.
  const path255 = `/${'a'.repeat(254)}`;
  assert.deepEqual([pathOk(path255), pathOk(`${path255}a`), pathOk('/'), pathOk('/a/'), pathOk('/a/b.c-d_e~f'), pathOk('/..a'), pathOk('/.well-known/x')], [true, false, true, true, true, true, true]);
  for (const path of ['', '/a\n', 'a', '*', '//', '/a//b', '/./a', '/a/.', '/a/..', '/../a', '/a/../b', '/a%2e', '/a%', '/a;b', '/a\\b', '/a b', '/a"b', "/a'b", '/a\nb', '/a+b', '/a*b', '/a?b', '/a(b)', '/a[b]', '/a{b}', '/a|b', '/a^b', '/a$b', '/é']) assert.equal(pathOk(path), false, JSON.stringify(path));
  // A method is 1 to 32 capital letters; CONNECT is not one.
  assert.deepEqual([methodOk('A'), methodOk('A'.repeat(32)), methodOk('A'.repeat(33)), methodOk('PATCH'), methodOk('CONNECT'), methodOk('get'), methodOk('GE T'), methodOk('M-SEARCH'), methodOk('GET1'), methodOk(''), methodOk('GET\n')], [true, true, false, true, false, false, false, false, false, false, false]);
  // The name of an argument is 1 to 128 characters of the form that is named.
  assert.deepEqual([argOk('a'), argOk('_'), argOk('a'.repeat(128)), argOk('a'.repeat(129)), argOk('path'), argOk('a-b_c9')], [true, true, true, false, true, true]);
  // A capital is kept as it is written, and a name of a member of a JSON body has its names joined with a dot.
  for (const arg of ['userName', 'Path', 'user.name', 'json.order.name', 'json.0.id', 'a.-b']) assert.equal(argOk(arg), true, arg);
  for (const arg of ['', 'path\n', '9a', '-a', '.a', 'a.', 'a..b', 'ARGS:a', 'a:b', '/a/', 'a/b', 'a b', 'a;b', 'a\nb', '%{x}', 'a"b', 'a[0]', 'a[b]', 'a.b.', '.']) assert.equal(argOk(arg), false, JSON.stringify(arg));
  // Nothing that is not text is a value, not even what a test of a pattern would turn into text.
  for (const value of [undefined, null, 5, ['a'], ['/a'], { toString: () => 'a' }]) assert.deepEqual([hostOk(value), pathOk(value), methodOk(value), argOk(value)], [false, false, false, false]);
});

// ---- the number ----

test('the number is the smallest of the range that no file of the rules has in its name', () => {
  assert.equal(nextNumber([]), NUMBER_FIRST);
  assert.equal(nextNumber(undefined), NUMBER_FIRST);
  assert.equal(nextNumber(['rules/fp-4001001.conf', 'rules/fp-4001003.conf']), 4001002);
  assert.equal(nextNumber(['rules/fp-4001001.conf', 'rules/fp-4001002.conf']), 4001003);
  // A file of another name takes no number, and neither does a number of another range.
  assert.equal(nextNumber(['rules/mine.conf', 'rules/fp-4001001.data', 'rules/x/fp-4001001.conf', 'rules/fp-1000.conf', 'rules/fp-4001001.conf.bak', 5, null]), NUMBER_FIRST);
  const all = Array.from({ length: NUMBER_LAST - NUMBER_FIRST + 1 }, (_, at) => `rules/${fileName(NUMBER_FIRST + at)}`);
  assert.equal(all.length, 999);
  // The last one that is free, and none free.
  assert.equal(nextNumber(all.slice(0, -1)), NUMBER_LAST);
  assert.equal(nextNumber(all), null);
  assert.equal(nextNumber(all.slice(1)), NUMBER_FIRST);
});

// ---- the text ----

const input = (patch = {}) => ({ number: 4001001, rule: 911100, request: '9f3a51c0e2b47d18-2a', day: '2026-12-13', host: 'shop.example:8443', path: '/orders/v1.json', method: 'PATCH', ...patch });

test('the text of an exclusion of a rule is the fixed one, and so is that of an argument', () => {
  assert.deepEqual(exclusionText(input()), {
    ok: true,
    name: 'fp-4001001.conf',
    text: [
      '# tukuyomi-core exclusion: rule 911100, request 9f3a51c0e2b47d18-2a, 2026-12-13',
      'SecRule REQUEST_HEADERS:Host "@streq shop.example:8443" "id:4001001,phase:1,pass,nolog,t:none,chain"',
      'SecRule REQUEST_METHOD "@streq PATCH" "t:none,chain"',
      'SecRule &REQUEST_HEADERS:Upgrade "@eq 0" "t:none,chain"',
      'SecRule REQUEST_URI_RAW "@rx ^/orders/v1[.]json([?]|$)" "t:none,ctl:ruleRemoveById=911100"',
      '',
    ].join('\n'),
  });
  assert.deepEqual(exclusionText(input({ number: 4001999, rule: 932120, host: 'Shop.example', path: '/report/', method: 'GET', arg: 'path' })), {
    ok: true,
    name: 'fp-4001999.conf',
    text: [
      '# tukuyomi-core exclusion: rule 932120, request 9f3a51c0e2b47d18-2a, 2026-12-13',
      'SecRule REQUEST_HEADERS:Host "@streq Shop.example" "id:4001999,phase:1,pass,nolog,t:none,chain"',
      'SecRule REQUEST_METHOD "@streq GET" "t:none,chain"',
      'SecRule &REQUEST_HEADERS:Upgrade "@eq 0" "t:none,chain"',
      'SecRule REQUEST_URI_RAW "@rx ^/report/([?]|$)" "t:none,ctl:ruleRemoveTargetById=932120;ARGS:path"',
      '',
    ].join('\n'),
  });
  // The name of an argument is written as it is, with its capitals and the dots of a member of a JSON body.
  assert.equal(exclusionText(input({ rule: 932120, arg: 'json.order.name' })).text.split('\n')[4], 'SecRule REQUEST_URI_RAW "@rx ^/orders/v1[.]json([?]|$)" "t:none,ctl:ruleRemoveTargetById=932120;ARGS:json.order.name"');
  assert.equal(exclusionText(input({ arg: 'userName' })).text.includes('ctl:ruleRemoveTargetById=911100;ARGS:userName"'), true);
  // Every dot of the path is a dot that is not any character, and the text is ASCII with LF only and one at the end.
  const dotted = exclusionText(input({ path: '/a.b.c' })).text;
  assert.equal(dotted.includes('^/a[.]b[.]c([?]|$)'), true);
  assert.deepEqual([/^[\x20-\x7e\n]+$/.test(dotted), dotted.includes('\r'), dotted.endsWith('\n'), dotted.endsWith('\n\n')], [true, false, true, false]);
  assert.equal(dayOf(new Date(Date.UTC(2026, 11, 13, 23, 59, 59))), '2026-12-13');
});

test('what the text is made of is checked in the function that makes it, and a request does not choose more than the forms that are named', () => {
  const refused = (patch, code) => assert.deepEqual(exclusionText(input(patch)), { ok: false, code }, JSON.stringify(patch));
  // The number: the first and the last, and one past each.
  assert.equal(exclusionText(input({ number: NUMBER_FIRST })).ok, true);
  assert.equal(exclusionText(input({ number: NUMBER_LAST })).ok, true);
  for (const number of [NUMBER_FIRST - 1, NUMBER_LAST + 1, 1000102, 4001001.5, '4001001', null, undefined]) refused({ number }, 'number');
  for (const rule of [949110, 959100, 4000001, 0, -1, 1.5, '911100', 'x', null, undefined]) refused({ rule }, 'rule');
  // A line that ends, a quote, a `%`, a space and the like in the lines that a request fills in end in a refusal and not in a text.
  for (const request of ['', 'a'.repeat(41), 'A-1', 'a b', 'a\nSecRule x', 'a"', 'a%41', 5, undefined]) refused({ request }, 'request');
  assert.equal(exclusionText(input({ request: 'a'.repeat(40) })).ok, true);
  for (const day of ['2026-1-1', '2026-13-01', '2026-12-32', '2026-12-13\n', '2026-12-13 ', 'today', 5, undefined]) refused({ day }, 'day');
  for (const host of ['', 'a"b', 'a\nb', 'a b', 'a%41', 'a;b', 'a\\b', 'a.', 'a:0', 'a:65536', 'a'.repeat(254), undefined, ['a']]) refused({ host }, 'host');
  for (const path of ['', 'a', '/a"b', '/a\nb', '/a b', '/a%41', '/a;b', '/a\\b', '/a+b', '/a(b)', '/a|b', '/a$', '/a//b', '/a/../b', `/${'a'.repeat(255)}`, undefined, ['/a']]) refused({ path }, 'path');
  for (const method of ['', 'get', 'CONNECT', 'GE T', 'GET\n', 'A'.repeat(33), undefined]) refused({ method }, 'method');
  // An argument that is not of the form is refused, and the exclusion is not made for the whole rule instead.
  for (const arg of ['', '.a', 'a.', 'a..b', 'ARGS:a', 'a b', 'a;b', 'a[0]', 'a/b', 'a\nb', 'a"b', '%{x}', '/x/', 'a'.repeat(129), 5]) refused({ arg }, 'arg');
  assert.equal(exclusionText(input({ arg: 'a'.repeat(128) })).ok, true);
  // No argument at all is the rule as a whole.
  assert.equal(exclusionText(input({ arg: undefined })).text.includes('ruleRemoveById=911100'), true);
  // The path and the host at the limit are taken, and the one past it is not.
  assert.equal(exclusionText(input({ path: `/${'a'.repeat(254)}` })).ok, true);
  assert.equal(exclusionText(input({ host: `${'a'.repeat(63)}.${'a'.repeat(63)}.${'a'.repeat(63)}.${'a'.repeat(61)}` })).ok, true);
  // Only the characters that are named are in a text that was made.
  for (const patch of [{ host: 'a-b.c:80', path: '/a-b_c.d~e/' }, { arg: 'x_y-z' }]) assert.equal(/^[\x20-\x7e\n]+$/.test(exclusionText(input(patch)).text), true);
});

// ---- the draft ----

const SETUP = { path: CRS_SETUP, size: 40, sha256: 's0' };
const rulesOf = ['rules/before.conf', 'rules/fp-4001001.conf'];
const detail = (engine) => ({
  fingerprint: 'a'.repeat(64),
  mode: 'block',
  engine,
  made: 1,
  load: [CRS_SETUP, ...rulesOf, 'crs/rules/REQUEST-901-INIT.conf', 'crs/rules/REQUEST-949-BLOCK.conf', 'rules/after.conf'],
  files: [SETUP, { path: 'crs/rules/REQUEST-901-INIT.conf', size: 100, sha256: 'c1' }, { path: 'crs/rules/REQUEST-949-BLOCK.conf', size: 200, sha256: 'c2' }, { path: 'rules/after.conf', size: 30, sha256: 'r2' }, ...rulesOf.map((path) => ({ path, size: 10, sha256: path }))],
  routes: [],
});

test('the file of an exclusion is added last among the rules that come before the CRS, and an engine that wants a line end finds no fault in it', () => {
  for (const engine of ['coraza', 'modsecurity']) {
    const draft = new RuleDraft({ detail: detail(engine) });
    const made = exclusionText(input({ number: nextNumber(draft.rules.map((file) => file.path)) }));
    assert.equal(made.name, 'fp-4001002.conf', engine);
    assert.deepEqual(draft.add({ name: made.name, placement: 'before', text: made.text }), { ok: true });
    const built = draft.build();
    assert.equal(built.faults, undefined, `${engine}: ${JSON.stringify(built.faults)}`);
    assert.deepEqual(built.body.load, [CRS_SETUP, 'rules/before.conf', 'rules/fp-4001001.conf', 'rules/fp-4001002.conf', 'crs/rules/REQUEST-901-INIT.conf', 'crs/rules/REQUEST-949-BLOCK.conf', 'rules/after.conf'], engine);
    assert.equal(Buffer.from(built.body.put[0].data, 'base64').toString(), made.text);
  }
});

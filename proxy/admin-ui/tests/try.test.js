// Run with `node --test` in the directory above; no package is needed (Node 22.7 or later reads these as modules).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { DEFAULT_ARG, LIMITS, bodyBytes, faultWords, fieldsMost, headerLines, probeOf, probePathOk, tooLarge, tryBody, viewOf } from '../js/waf/edit/try.js';

const form = (patch = {}) => ({ host: 'shop.example', method: 'POST', path: '/cart/add', arg: '', protocol: 'h1', query: '', headers: '', cookie: '', authorization: '', bodyType: '', body: '', client: '', ...patch });
const faultsOf = (patch) => probeOf(form(patch)).faults?.map((fault) => `${fault.field}:${fault.code}${fault.line === undefined ? '' : `@${fault.line}`}`);

// ---- the lines of the headers ----

test('a line of the headers is a name and a value, a blank line is left out, and the fields that the API makes from the body are dropped and told', () => {
  const got = headerLines('Referer: http://x/?a=b\r\n\r\n  X-Test :  a: b \nContent-Length: 5\ncontent-encoding: gzip\nTransfer-Encoding: chunked', { hasBody: false });
  assert.deepEqual(got.fields, [{ name: 'Referer', value: 'http://x/?a=b' }, { name: 'X-Test', value: 'a: b' }]);
  assert.deepEqual([got.dropped, got.faults, got.type], [['Content-Length', 'content-encoding', 'Transfer-Encoding'], [], null]);
  // A Content-Type line is the type of the body when there is one, and an ordinary field when there is none.
  assert.deepEqual(headerLines('Content-Type: application/json', { hasBody: true }).type, 'application/json');
  assert.deepEqual(headerLines('Content-Type: application/json', { hasBody: true }).fields, []);
  assert.deepEqual(headerLines('Content-Type: text/plain', { hasBody: false }).fields, [{ name: 'Content-Type', value: 'text/plain' }]);
  // A value may hold a tab, and an empty value is a value.
  assert.deepEqual(headerLines('X-A: a\tb\nX-B:', { hasBody: false }).fields, [{ name: 'X-A', value: 'a\tb' }, { name: 'X-B', value: '' }]);
});

test('a line that is not a field is a fault with its number: no colon, a name that is not a token, a control byte, and a field that has a place of its own', () => {
  const got = headerLines('no colon here\nX A: b\n:x\nX-C: a\u0000b\nX-D: a\u007fb\nCookie: a=b\nAuthorization: Bearer x\ncookie : y\nX-E: fine', { hasBody: false });
  assert.deepEqual(got.faults, [
    { code: 'header_line', line: 1 },
    { code: 'header_name', line: 2 },
    { code: 'header_line', line: 3 },
    { code: 'header_value', line: 4 },
    { code: 'header_value', line: 5 },
    { code: 'secret', line: 6 },
    { code: 'secret', line: 7 },
    { code: 'secret', line: 8 },
  ]);
  assert.deepEqual(got.fields, [{ name: 'X-E', value: 'fine' }]);
});

test('a name of 256 bytes and a value of 4096 bytes are fields, and one byte more is a fault; the bytes are counted, not the characters', () => {
  assert.deepEqual(headerLines(`${'a'.repeat(256)}: ${'b'.repeat(4096)}`, { hasBody: false }).faults, []);
  assert.deepEqual(headerLines(`${'a'.repeat(257)}: b`, { hasBody: false }).faults, [{ code: 'header_name', line: 1 }]);
  assert.deepEqual(headerLines(`a: ${'b'.repeat(4097)}`, { hasBody: false }).faults, [{ code: 'header_value', line: 1 }]);
  // 1366 characters of 3 bytes are 4098 bytes.
  assert.deepEqual(headerLines(`a: ${'あ'.repeat(1366)}`, { hasBody: false }).faults, [{ code: 'header_value', line: 1 }]);
  assert.deepEqual(headerLines(`a: ${'あ'.repeat(1365)}`, { hasBody: false }).faults, []);
});

// ---- the form ----

test('with nothing pasted, the probe is the host, the method and the path, and the samples are all that is tried', () => {
  const got = probeOf(form());
  assert.deepEqual(got, { probe: { host: 'shop.example', method: 'POST', path: '/cart/add' }, dropped: [] });
  // The name of the samples is sent only when it is not the one that the API takes without it, and so is the protocol.
  assert.deepEqual(probeOf(form({ arg: DEFAULT_ARG })).probe.arg, undefined);
  assert.deepEqual([probeOf(form({ arg: 'user.name', protocol: 'h2' })).probe.arg, probeOf(form({ protocol: 'h3' })).probe.protocol, probeOf(form({ protocol: 'h9' })).probe.protocol], ['user.name', 'h3', undefined]);
});

test('what is pasted goes in `request`: the query, the headers with the secrets last, the body in base64 with its type, and the client', () => {
  const got = probeOf(form({ query: 'a=1&b=%3Cx%3E', headers: 'Referer: http://x/\nContent-Length: 9', cookie: 'sid=1', authorization: 'Bearer t', bodyType: 'application/json', body: '{"a":"é"}', client: '203.0.113.5' }));
  assert.deepEqual(got.dropped, ['Content-Length']);
  assert.deepEqual(got.probe.request, {
    query: 'a=1&b=%3Cx%3E',
    headers: [{ name: 'Referer', value: 'http://x/' }, { name: 'Cookie', value: 'sid=1' }, { name: 'Authorization', value: 'Bearer t' }],
    body: { type: 'application/json', data: Buffer.from('{"a":"é"}').toString('base64') },
    client: '203.0.113.5',
  });
  // A Content-Type line of the headers is the type of the body when none is given.
  assert.deepEqual(probeOf(form({ headers: 'Content-Type: text/xml', body: '<a/>' })).probe.request.body.type, 'text/xml');
  assert.deepEqual(probeOf(form({ headers: 'Content-Type: text/xml', bodyType: 'application/json', body: '{}' })).probe.request.body.type, 'application/json');
  // Only the secrets: the request is there, with them.
  assert.deepEqual(probeOf(form({ cookie: 'a=b' })).probe.request, { headers: [{ name: 'Cookie', value: 'a=b' }] });
});

test('a body of multipart/form-data is sent with CRLF at the end of each line, and no other type is changed', () => {
  const lines = '--b\nContent-Disposition: form-data; name="a"\n\nx\n--b--\n';
  assert.equal(new TextDecoder().decode(bodyBytes('multipart/form-data; boundary=b', lines)), lines.replaceAll('\n', '\r\n'));
  assert.equal(new TextDecoder().decode(bodyBytes(' Multipart/Form-Data ;boundary=b', 'a\r\nb\rc\nd')), 'a\r\nb\r\nc\r\nd');
  assert.equal(new TextDecoder().decode(bodyBytes('application/x-www-form-urlencoded', 'a=1\nb=2')), 'a=1\nb=2');
  assert.equal(new TextDecoder().decode(bodyBytes('application/json', '{\n}')), '{\n}');
});

test('what is wrong with the form is named by its field, and nothing is made of a form that has a fault', () => {
  assert.deepEqual(faultsOf({ host: 'a b' }), ['host:host']);
  assert.deepEqual(faultsOf({ method: 'get' }), ['method:method']);
  assert.deepEqual(faultsOf({ method: 'CONNECT' }), ['method:method']);
  assert.deepEqual(faultsOf({ path: 'cart' }), ['path:path']);
  for (const path of ['/a?b', '/a#b', '/a b', '/é', '']) assert.deepEqual(faultsOf({ path }), ['path:path'], path);
  assert.deepEqual(faultsOf({ arg: '9a' }), ['arg:arg']);
  assert.deepEqual(faultsOf({ query: 'a=b c' }), ['query:query']);
  assert.deepEqual(faultsOf({ query: 'a=b#c' }), ['query:query']);
  assert.deepEqual(faultsOf({ headers: 'x\nCookie: a' }), ['headers:header_line@1', 'headers:secret@2']);
  assert.deepEqual(faultsOf({ cookie: 'a\nb' }), ['cookie:secret_value']);
  assert.deepEqual(faultsOf({ authorization: 'a'.repeat(4097) }), ['authorization:secret_value']);
  assert.deepEqual(faultsOf({ body: 'x' }), ['bodyType:body_type']);
  assert.deepEqual(faultsOf({ body: 'x', bodyType: 'a\nb' }), ['bodyType:body_type_form']);
  assert.deepEqual(faultsOf({ client: '999.1.1.1' }), ['client:client']);
  assert.deepEqual(faultsOf({ client: '2001:db8::1' }), undefined);
  assert.deepEqual(faultsOf({ client: '01.2.3.4' }), ['client:client']);
  // A fault of each field is told in words, with the number of the line where there is one.
  for (const code of ['host', 'method', 'path', 'arg', 'query', 'headers_many', 'secret_value', 'body_type', 'body_type_form', 'body_big', 'client', 'secret', 'set_cookie', 'header_host', 'header_line', 'header_name', 'header_value']) {
    assert.equal(faultWords({ code, line: 3 }).text().length > 0, true, code);
  }
});

test('the limits are met at the limit and refused one past it: the path with the query, the fields, the body', () => {
  // The path is at most `LIMITS.path` bytes, so that the longest sample still fits in the target of 4096 bytes.
  assert.deepEqual([probePathOk(`/${'a'.repeat(LIMITS.path - 1)}`), probePathOk(`/${'a'.repeat(LIMITS.path)}`), probePathOk('/')], [true, false, true]);
  // The path and the query make a target of at most 4096 bytes: a `?` between them counts.
  assert.deepEqual(faultsOf({ path: '/a', query: 'b'.repeat(4093) }), undefined);
  assert.deepEqual(faultsOf({ path: '/a', query: 'b'.repeat(4094) }), ['query:query']);
  const many = (count) => Array.from({ length: count }, (_, at) => `X-${at}: v`).join('\n');
  // The head holds 64 fields, and the `Host` is one of them: 63 are written; 62 for a `POST`, `PUT` or `PATCH`, which is shown a `Content-Length: 0`; 61 with a body, which brings a `Content-Type` and a `Content-Length`. The fields of the secrets count.
  assert.deepEqual([fieldsMost('GET', false), fieldsMost('POST', false), fieldsMost('PATCH', false), fieldsMost('GET', true), fieldsMost('POST', true)], [63, 62, 62, 61, 61]);
  assert.deepEqual(faultsOf({ method: 'GET', headers: many(63) }), undefined);
  assert.deepEqual(faultsOf({ method: 'GET', headers: many(64) }), ['headers:headers_many']);
  assert.deepEqual(faultsOf({ headers: many(62) }), undefined);
  assert.deepEqual(faultsOf({ headers: many(63) }), ['headers:headers_many']);
  assert.deepEqual(faultsOf({ headers: many(61), cookie: 'a=b' }), undefined);
  assert.deepEqual(faultsOf({ headers: many(62), cookie: 'a=b' }), ['headers:headers_many']);
  assert.deepEqual(faultsOf({ method: 'GET', headers: many(61), bodyType: 'text/plain', body: 'x' }), undefined);
  assert.deepEqual(faultsOf({ method: 'GET', headers: many(62), bodyType: 'text/plain', body: 'x' }), ['headers:headers_many']);
  assert.deepEqual(faultsOf({ bodyType: 'text/plain', body: 'a'.repeat(LIMITS.body) }), undefined);
  assert.deepEqual(faultsOf({ bodyType: 'text/plain', body: 'a'.repeat(LIMITS.body + 1) }), ['body:body_big']);
  // A multipart body is counted as it is sent: the CRLF is two bytes where the line feed was one.
  assert.deepEqual(faultsOf({ bodyType: 'multipart/form-data; boundary=b', body: '\n'.repeat(LIMITS.body / 2 + 1) }), ['body:body_big']);
});

test('a body that the admin process would not read is told before it is sent', () => {
  const body = tryBody({ base: 'a'.repeat(64) }, { host: 'a', method: 'GET', path: '/' });
  assert.deepEqual(Object.keys(body), ['base', 'probe']);
  assert.equal(tooLarge(body), false);
  assert.equal(tooLarge({ ...body, put: [{ path: 'rules/a.conf', data: 'x'.repeat(12 << 20) }] }), true);
});

// ---- what an answer says ----

const seen = (patch = {}) => ({ kind: 'block', rule: 949110, status: 403, rules: [941100, 941110], fixed: [949110], more: false, score: 20, severity: 2, ...patch });
const answer = (patch = {}) => ({
  base: 'a'.repeat(64),
  edited: 'b'.repeat(64),
  engine: 'coraza',
  edited_engine: 'coraza',
  mode: 'block',
  edited_mode: 'block',
  request: { effect: 'still_stopped', base: seen(), edited: seen({ rules: [941110], score: 15 }) },
  samples: { tried: 27, newly_passing: [], newly_stopped: [], not_stopped_by_base: [], differ: [] },
  changed: true,
  ...patch,
});

test('the rules that stop a request are told apart: the ones that an exclusion takes away, and the evaluation and reserved ones, which it does not', () => {
  const view = viewOf(answer({ request: { effect: 'still_stopped', base: seen(), edited: seen({ rule: 949110, rules: [941110, 4000003, 959100, 980130, 5000] }) } }));
  assert.equal(view.request.state, 'still_stopped');
  // The numbers of the candidates (`ruleProblem`): 949000-949999, 959000-959999, 980000-980999 and 4000001-4000013 are not taken away; a rule of the user's own is.
  assert.deepEqual(view.request.edited.open, [941110, 5000]);
  assert.deepEqual(view.request.edited.fixed, [{ rule: 949110, why: 'evaluation' }, { rule: 4000003, why: 'reserved' }, { rule: 959100, why: 'evaluation' }, { rule: 980130, why: 'evaluation' }]);
  // What stops a request may be only such rules.
  const only = viewOf(answer({ request: { effect: 'still_stopped', base: seen(), edited: seen({ rule: 4000003, rules: [] }) } }));
  assert.deepEqual([only.request.edited.open, only.request.edited.fixed], [[], [{ rule: 4000003, why: 'reserved' }]]);
  // The rule of a user that decided is one that an exclusion takes away.
  assert.deepEqual(viewOf(answer({ request: { effect: 'newly_stopped', base: seen({ kind: 'allow', rule: null, rules: [] }), edited: seen({ rule: 4001001, rules: [] }) } })).request.edited.open, [4001001]);
  // The limit of the numbers at the edges.
  const edges = viewOf(answer({ request: { effect: 'still_stopped', base: seen(), edited: seen({ rule: null, rules: [948999, 949000, 949999, 950000, 4000000, 4000001, 4000013, 4000014] }) } })).request.edited;
  assert.deepEqual(edges.open, [948999, 950000, 4000000, 4000014]);
  assert.deepEqual(edges.fixed.map((one) => one.rule), [949000, 949999, 4000001, 4000013]);
});

test('an answer is read for every value, and one that is not in the form is no answer', () => {
  assert.equal(viewOf(null), null);
  assert.equal(viewOf({}), null);
  assert.equal(viewOf(answer({ changed: 'yes' })), null);
  assert.equal(viewOf(answer({ request: { effect: 'maybe', base: seen(), edited: seen() } })), null);
  assert.equal(viewOf(answer({ request: { effect: 'passes', base: seen({ kind: 'weird' }), edited: seen() } })), null);
  assert.equal(viewOf(answer({ request: [] })), null);
  // Numbers that are not whole numbers of rules are not kept, and a sample of a place that is not known keeps the name of the place as text.
  const odd = viewOf(answer({ request: { effect: 'still_stopped', base: seen(), edited: seen({ rule: -1, rules: [1.5, '941100', 941110, null], score: 'x' }) }, samples: { tried: 'x', newly_passing: [{ name: 'XSS', place: 'header' }, { name: 7 }, 'x'], differ: 'x' } }));
  assert.deepEqual([odd.request.edited.open, odd.request.edited.score, odd.samples.tried, odd.samples.newlyPassing, odd.samples.differ], [[941110], null, 0, [{ name: 'XSS', place: 'header' }], 0]);
});

test('the states of the request: none, passes, the proxy refuses it, and a request that the base does not stop', () => {
  assert.equal(viewOf(answer({ request: null })).request, null);
  assert.deepEqual(viewOf(answer({ request: { proxy_answer: 415, reason: 'body type not supported' } })).request, { state: 'proxy', status: 415, reason: 'body type not supported', engine: '', run: 'edited' });
  // The engine and the run that the proxy refused it for are kept when they are ones that are known.
  assert.deepEqual(viewOf(answer({ request: { proxy_answer: 415, reason: 'x', engine: 'modsecurity', run: 'base' } })).request, { state: 'proxy', status: 415, reason: 'x', engine: 'modsecurity', run: 'base' });
  const passes = viewOf(answer({ request: { effect: 'passes', base: seen(), edited: seen({ kind: 'bypassed', rule: null, rules: [], score: null }) } }));
  assert.deepEqual([passes.request.state, passes.request.edited.kind], ['passes', 'bypassed']);
  assert.equal(viewOf(answer({ request: { effect: 'not_reproduced', base: seen({ kind: 'allow' }), edited: seen({ kind: 'allow' }) } })).request.state, 'not_reproduced');
});

test('the samples are listed by name and place, and the modes and engines that differ are told', () => {
  const view = viewOf(
    answer({
      mode: 'block',
      edited_mode: 'detect',
      edited_engine: 'modsecurity',
      samples: { tried: 27, newly_passing: [{ name: 'SQL injection: always true', place: 'query' }], newly_stopped: [{ name: 'PHP code', place: 'cookie' }], not_stopped_by_base: [{ name: 'SSRF: cloud metadata', place: 'cookie' }], differ: [{}, {}, {}] },
    }),
  );
  assert.deepEqual([view.samples.tried, view.samples.newlyPassing, view.samples.newlyStopped, view.samples.notStopped, view.samples.differ], [27, [{ name: 'SQL injection: always true', place: 'query' }], [{ name: 'PHP code', place: 'cookie' }], [{ name: 'SSRF: cloud metadata', place: 'cookie' }], 3]);
  assert.deepEqual([view.detect, view.engines], [true, ['coraza', 'modsecurity']]);
  assert.deepEqual([viewOf(answer()).detect, viewOf(answer()).engines], [false, null]);
});

test('a line of the headers with a secret, a Set-Cookie or a Host of another value is refused, and a Host of the host is left out', () => {
  for (const name of ['Cookie', 'authorization', 'Proxy-Authorization', 'X-API-Key']) assert.deepEqual(faultsOf({ headers: `${name}: a` }), ['headers:secret@1'], name);
  assert.deepEqual(faultsOf({ headers: 'Set-Cookie: a=b' }), ['headers:set_cookie@1']);
  assert.deepEqual(faultsOf({ headers: 'Host: other.example' }), ['headers:header_host@1']);
  const same = headerLines('host: shop.example\nX-A: b', { hasBody: false, host: 'shop.example' });
  assert.deepEqual([same.fields, same.dropped, same.faults], [[{ name: 'X-A', value: 'b' }], ['host'], []]);
  // The values of the four secrets go as fields of the request, in the order of the form, after the lines of the box.
  const probe = probeOf(form({ headers: 'X-A: b', cookie: 'c=1', authorization: 'Bearer t', proxyAuthorization: 'Basic p', apiKey: 'k' })).probe;
  assert.deepEqual(probe.request.headers, [{ name: 'X-A', value: 'b' }, { name: 'Cookie', value: 'c=1' }, { name: 'Authorization', value: 'Bearer t' }, { name: 'Proxy-Authorization', value: 'Basic p' }, { name: 'X-API-Key', value: 'k' }]);
  assert.deepEqual(faultsOf({ apiKey: 'a\nb' }), ['apiKey:secret_value']);
});

test('the modes of the two generations are kept, and a change of the mode is told', () => {
  const same = viewOf(answer());
  assert.deepEqual([same.mode, same.editedMode, same.baseDetect, same.detect, same.modeChange], ['block', 'block', false, false, false]);
  const toBlock = viewOf(answer({ mode: 'detect', edited_mode: 'block' }));
  assert.deepEqual([toBlock.baseDetect, toBlock.detect, toBlock.modeChange], [true, false, true]);
  const toDetect = viewOf(answer({ mode: 'block', edited_mode: 'detect' }));
  assert.deepEqual([toDetect.baseDetect, toDetect.detect, toDetect.modeChange], [false, true, true]);
  // A mode that the API does not give is read as the one that stops.
  assert.equal(viewOf(answer({ mode: 'weird', edited_mode: undefined })).modeChange, false);
  // The places of the samples are the ones that the API names, and a method with no body has no form.
  assert.deepEqual(viewOf(answer({ samples: { tried: 18, places: ['query', 'cookie', 'header'], newly_passing: [], newly_stopped: [], not_stopped_by_base: [], differ: [] } })).samples.places, ['query', 'cookie']);
});

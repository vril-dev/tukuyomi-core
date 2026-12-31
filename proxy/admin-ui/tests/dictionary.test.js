// Run with `node --test` in the directory above; no package is needed (Node 22.7 or later reads these as modules).
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

import { dictionaries, pickLanguage, sentence, setLanguage, t } from '../js/i18n.js';

const scripts = new URL('../js/', import.meta.url);
const scriptNames = readdirSync(scripts, { recursive: true }).filter((name) => name.endsWith('.js'));
const isWords = (name) => /[/-]words\.js$/.test(name);

test('the two dictionaries have the same keys, and every text is filled', () => {
  assert.deepEqual(Object.keys(dictionaries.ja).sort(), Object.keys(dictionaries.en).sort());
  for (const [code, words] of Object.entries(dictionaries)) {
    for (const [key, text] of Object.entries(words)) {
      assert.ok(typeof text === 'string' && text.trim() !== '', `${code}: ${key}`);
    }
  }
});

test('a text has the same values to fill in, in both languages', () => {
  const names = (text) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const key of Object.keys(dictionaries.en)) {
    assert.deepEqual(names(dictionaries.ja[key]), names(dictionaries.en[key]), key);
  }
});

test('a key is written in one file of the dictionaries only', () => {
  const unquoted = (text) => text.replace(/\\(.)/g, '$1');
  const keysOf = (source) => new Set([...source.matchAll(/^ {2}(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"):/gm)].map((match) => unquoted(match[1] ?? match[2])));
  const seen = new Map();
  for (const name of scriptNames.filter((file) => file === 'i18n.js' || isWords(file))) {
    for (const key of keysOf(readFileSync(new URL(name, scripts), 'utf8'))) {
      assert.equal(seen.get(key), undefined, `${key}: in ${seen.get(key)} and in ${name}`);
      seen.set(key, name);
    }
  }
  // Every key of the dictionaries was seen above, so that a key that the reading above missed cannot pass.
  assert.equal(seen.size, Object.keys(dictionaries.en).length);
});

test('every key that a script asks for with t() or w() is in the dictionaries', () => {
  for (const name of scriptNames) {
    const source = readFileSync(new URL(name, scripts), 'utf8');
    for (const [, key] of source.matchAll(/(?<![\w.])[tw]\(\s*'([^']+)'/g)) {
      assert.ok(Object.hasOwn(dictionaries.en, key), `${name}: ${key}`);
    }
  }
});

test('the sentences that the API gives for the engines have their words in both languages, spelled as the API gives them', () => {
  const sentences = [
    'the proxy does not report its engines',
    'the current generation records of the engine disagree',
    'the current generation record cannot be removed',
    'an upstream engine is not coraza or modsecurity',
    'kernel.engines has no inspector for the engine of an upstream',
    'two upstreams with a server at the same address have different engines',
    'no generation is chosen for the engine of an upstream',
  ];
  for (const text of sentences) {
    setLanguage('ja');
    assert.notEqual(sentence(text), text, text);
    assert.equal(Object.hasOwn(dictionaries.en, text), true, text);
  }
  setLanguage('en');
});

test('the sentences that the API gives for the host policies, and for what the main file may not hold while it has managed, have their words in both languages, spelled as the API gives them', () => {
  const sentences = [
    'a host policy has none of access, rate_limit, expose_waf_debug_headers, block_response, upstream_error_response and reputation',
    'the configuration has access or rate_limit while it has managed',
    'the configuration has host_policies while it has managed',
    'the configuration has expose_waf_debug_headers while it has managed',
  ];
  for (const text of sentences) {
    setLanguage('ja');
    assert.notEqual(sentence(text), text, text);
    assert.equal(Object.hasOwn(dictionaries.en, text), true, text);
  }
  setLanguage('en');
});

test('the sentences that the API gives for the two response bodies have their words in both languages, spelled as the API gives them', () => {
  const sentences = [];
  for (const key of ['block_response', 'upstream_error_response']) {
    sentences.push(
      `the configuration has ${key} while it has managed`,
      `a host policy ${key} is neither empty nor content_type and body`,
      `${key} content_type is not text/html, text/plain or application/json`,
      `${key} body is empty or over 4096 bytes`,
      `${key} body has more than one ::REQUEST_ID::`,
      `${key} body with the longest request id is over 4096 bytes`,
      `${key} body is not valid JSON with unique keys and ::REQUEST_ID:: only in string values`,
    );
  }
  for (const text of sentences) {
    setLanguage('ja');
    assert.notEqual(sentence(text), text, text);
    assert.equal(Object.hasOwn(dictionaries.en, text), true, text);
    setLanguage('en');
    assert.notEqual(sentence(text), text, text);
  }
  setLanguage('en');
});

test('the sentences that the API gives for the IP reputation have their words in both languages, spelled as the API gives them', () => {
  const sentences = [
    'the configuration has reputation while it has managed',
    'reputation_store dir is not an absolute clean path of at most 3840 bytes',
    'reputation_store feed url_file is not an absolute clean path of at most 3840 bytes',
    'reputation_store feed ca_file is not an absolute clean path of at most 3840 bytes',
    'reputation_store max_age_ms is not 60000 to 2592000000',
    'reputation_store exempt_cidrs has more than 256 entries',
    'reputation_store exempt_cidrs has an entry that is not a network',
    'reputation_store exempt_cidrs has a /0 network',
    'reputation is enabled while reputation_store is left out',
    'the reputation_store dir overlaps another working directory',
    'a reputation file is inside a working directory',
    'a reputation secret file is used more than once',
    'reputation_store cannot change while running',
  ];
  for (const text of sentences) {
    setLanguage('ja');
    assert.notEqual(sentence(text), text, text);
    assert.equal(Object.hasOwn(dictionaries.en, text), true, text);
    setLanguage('en');
    assert.notEqual(sentence(text), text, text);
  }
  setLanguage('en');
});

test('the sentences that the configuration file and a reading of it again give about the notifications have their words in both languages, spelled as the API gives them', () => {
  const path = 'is not an absolute clean path of at most 3840 bytes';
  const sentences = [
    'notifications requires status',
    `notifications dir ${path}`,
    'notifications window_ms is not a multiple of 10000 from 10000 to 3600000',
    'notifications active is not 1 to 1000000000',
    'notifications escalated is not 1 to 1000000000',
    'notifications escalated is not greater than active',
    'notifications cooldown_ms is not 10000 to 86400000',
    'notifications webhook format is not signed_json or slack',
    'notifications webhook signed_json requires secret_file',
    'notifications webhook slack does not take secret_file',
    `notifications webhook url_file ${path}`,
    `notifications webhook ca_file ${path}`,
    `notifications webhook secret_file ${path}`,
    'the notifications dir overlaps another working directory',
    'a notification file is inside a working directory',
    'a notification secret file is used more than once',
    'notifications cannot change while running',
  ];
  for (const text of sentences) {
    setLanguage('ja');
    assert.notEqual(sentence(text), text, text);
    assert.equal(Object.hasOwn(dictionaries.en, text), true, text);
    setLanguage('en');
    assert.notEqual(sentence(text), text, text);
  }
  setLanguage('en');
});

test('the sentences that the API gives for the capture of a route have their words in both languages, spelled as the API gives them', () => {
  const sentences = ['a route capture is not off or judged', 'a route has capture judged while the file has no capture object'];
  for (const text of sentences) {
    setLanguage('ja');
    assert.notEqual(sentence(text), text, text);
    assert.equal(Object.hasOwn(dictionaries.en, text), true, text);
    setLanguage('en');
    assert.notEqual(sentence(text), text, text);
  }
  setLanguage('en');
});

test('the sentences that the API gives for the response inspection of a route have their words in both languages, spelled as the API gives them', () => {
  const sentences = [
    'a route inspect_response is not off, block or detect',
    'a route has inspect_response while its upstream has the engine modsecurity',
    'a route has inspect_response and a stream',
    'a route has inspect_response while kernel.response_queue is 0',
    'a route has inspect_response and a server at the address of the admin process',
    'max_buffered_bytes is below what a request and its response hold',
    'inspect_response_body is too long for verdict_wait_ms',
    'inspect_response_wait_ms is above request_total_ms',
  ];
  for (const text of sentences) {
    setLanguage('ja');
    assert.notEqual(sentence(text), text, text);
    assert.equal(Object.hasOwn(dictionaries.en, text), true, text);
    setLanguage('en');
    assert.notEqual(sentence(text), text, text);
  }
  setLanguage('en');
});

test('the language is the saved one, else the first language of the browser that we have, else English', () => {
  assert.equal(pickLanguage('ja', ['en-US']), 'ja');
  assert.equal(pickLanguage(null, ['fr-FR', 'ja-JP']), 'ja');
  assert.equal(pickLanguage('xx', ['de']), 'en');
  assert.equal(pickLanguage(null, undefined), 'en');
});

test('a key gives its words with the values filled in, and a sentence that is not ours stays as it is', () => {
  setLanguage('ja');
  assert.equal(t('table.range', { from: 1, to: 50, total: 120 }), '1–50 件目（全 120 件）');
  assert.equal(sentence('invalid credentials'), dictionaries.ja['invalid credentials']);
  assert.equal(sentence('a sentence nobody knows'), 'a sentence nobody knows');
  assert.equal(sentence('constructor'), 'constructor');
  setLanguage('en');
  assert.equal(t('no.such.key'), 'no.such.key');
});

/** The text of the argument that starts at `at` in `source` and ends at the next `,` or `)` that is not inside a bracket or a string. */
function argumentAt(source, at) {
  let depth = 0;
  for (let i = at; i < source.length; i += 1) {
    const char = source[i];
    if (char === "'" || char === '"' || char === '`') {
      i += 1;
      while (source[i] !== char) i += source[i] === '\\' ? 2 : 1;
    } else if ('([{'.includes(char)) depth += 1;
    else if (')]}'.includes(char) && depth === 0) return source.slice(at, i);
    else if (')]}'.includes(char)) depth -= 1;
    else if (char === ',' && depth === 0) return source.slice(at, i);
  }
  return source.slice(at);
}

/** The names that an object written in the call gives (`null` when the call gives something else, or spreads another object). */
function givenNames(text) {
  const body = text.trim();
  if (!body.startsWith('{') || !body.endsWith('}')) return null;
  const names = [];
  let at = 1;
  while (at < body.length - 1) {
    const entry = argumentAt(body.slice(0, -1), at);
    const match = /^\s*(?:'([^']*)'|(\w+))/.exec(entry);
    if (entry.trim().startsWith('...') || match === null) return null;
    names.push(match[1] ?? match[2]);
    at += entry.length + 1;
  }
  return names;
}

test('a call of t() or w() that gives its values in the call gives all that the text of its key asks for', () => {
  const asked = (key) => [...new Set([...dictionaries.en[key].matchAll(/\{(\w+)\}/g)].map((m) => m[1]))];
  let checked = 0;
  for (const name of scriptNames.filter((file) => file !== 'i18n.js' && !isWords(file))) {
    const source = readFileSync(new URL(name, scripts), 'utf8');
    for (const match of source.matchAll(/(?<![\w.])[tw]\(\s*'([^']+)'/g)) {
      const wanted = asked(match[1]);
      const rest = source.slice(match.index + match[0].length);
      const second = rest.trimStart().startsWith(',') ? argumentAt(source, match.index + match[0].length + rest.indexOf(',') + 1) : null;
      const given = second === null ? [] : givenNames(second);
      // A call that passes a value made elsewhere (`w('out.switched', ids(outcome))`) cannot be read here.
      if (given === null) continue;
      checked += 1;
      assert.deepEqual(wanted.filter((value) => !given.includes(value)), [], `${name}: ${match[1]} is called without a value that its text asks for`);
    }
  }
  assert.ok(checked > 100);
});

// The try of an edit, before it is saved: the request that was blocked (as far as the access log does not hold it) and the
// edit go to `POST /api/try`, which inspects the same requests with the base generation and with the one that the edit
// makes, and tells how they differ. Nothing is saved and no generation is made. The module has the form of the request that
// the user fills in (`probeOf`: the checks and the body of the request), what an answer says (`viewOf`), and the panel that
// shows both (`TryPanel`). The panel is used where an exclusion is made from a candidate (`TunePanel`) and in the editor of
// a draft (`EditScreen`); the one who uses it gives the edit as the body of `POST /api/generations` (`edit`).
//
// What the user pastes is held only in the fields of the panel, for as long as the panel lives: it is not kept in the storage
// of the browser, the address, the draft or the result, and the request is made when the button is pressed and given up
// when the call ends. The values of `Cookie` and `Authorization` have fields of their own that do not show what is typed,
// and they are emptied when the call ends, whatever its end is, and when the panel is let go of (`stop`). The answer holds
// numbers of rules and the names of samples, and the panel draws no more than that. Nothing runs when the module is loaded.

import { ApiError } from '../../api.js';
import { button, el, mount, notice } from '../../dom.js';
import { sentence, t, w } from '../../i18n.js';
import { Field, checkFields, kv, row, setBusy, textInput } from '../../parts.js';
import { toBase64 } from '../import.js';
import { BODY_MAX as REQUEST_MAX } from './save.js';
import { ruleProblem } from './candidates.js';
import { argOk, hostOk, methodOk } from './names.js';

/** The name that the sample attacks are put under when the panel is not told another: an argument and a cookie of this name. */
export const DEFAULT_ARG = 'q';

/** The limits of the API (see `admin::waf::tryout`): the fields of the head, and the body of the request that was written. */
export const LIMITS = { fields: 64, name: 256, value: 4096, target: 4096, path: 3908, body: 1 << 20 };

/**
 * The most fields that are written, as the API takes them (`fields_most` of `inbound::conn::probe`): the head holds 64 and the `Host`
 * is one of them. A body brings a `Content-Type` and a `Content-Length`, and a `POST`, `PUT` or `PATCH` with no body is shown a
 * `Content-Length: 0`.
 */
export const fieldsMost = (method, hasBody) => LIMITS.fields - 1 - (hasBody ? 2 : ['POST', 'PUT', 'PATCH'].includes(method) ? 1 : 0);

/** The fields that the API makes from the body and does not take: a line of the headers with one of these names is left out. */
const FRAMING = ['content-length', 'transfer-encoding', 'content-encoding'];
/**
 * The fields whose values the capture of the proxy does not keep by default (`redact_headers`): the values of these have fields of
 * their own that do not show what is typed, and a line of the box of the headers with one of these names is refused. `Set-Cookie`
 * is a field of a response: there is no place for it.
 */
const SECRETS = ['cookie', 'authorization', 'proxy-authorization', 'x-api-key'];
const SECRET_FIELDS = [
  ['cookie', 'Cookie'],
  ['authorization', 'Authorization'],
  ['proxyAuthorization', 'Proxy-Authorization'],
  ['apiKey', 'X-API-Key'],
];

const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const encoder = new TextEncoder();
const ENGINE_NAMES = { coraza: 'Coraza', modsecurity: 'ModSecurity' };
const bytesOf = (text) => encoder.encode(text).length;
/** A control byte other than HTAB, which a value of a field may not have. */
const CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f]/;

/**
 * The lines of the box of the headers, one `name: value` each; a blank line is left out. Gives `{ fields, dropped, faults }`:
 * `fields` are `{ name, value }`, `dropped` the names of the lines that are left out (the fields that the API makes from the
 * body, a `Content-Type` when there is a body: its value is `type`, which the form takes when the user gave no type of the
 * body, and a `Host` of the value of `host`), and `faults` the codes of what is wrong, each with the number of the line (from 1).
 */
export function headerLines(text, { hasBody, host = null }) {
  const out = { fields: [], dropped: [], faults: [], type: null };
  const lines = String(text).split(/\r\n|\r|\n/);
  lines.forEach((line, at) => {
    if (line.trim() === '') return;
    const colon = line.indexOf(':');
    const name = colon < 1 ? '' : line.slice(0, colon).trim();
    const value = colon < 1 ? '' : line.slice(colon + 1).trim();
    const fault = (code) => out.faults.push({ code, line: at + 1 });
    if (name === '') return fault('header_line');
    if (!TOKEN.test(name) || bytesOf(name) > LIMITS.name) return fault('header_name');
    if (CONTROL.test(value) || bytesOf(value) > LIMITS.value) return fault('header_value');
    const lower = name.toLowerCase();
    if (SECRETS.includes(lower)) return fault('secret');
    if (lower === 'set-cookie') return fault('set_cookie');
    // The host is the host of the request: a line with the same value is left out, and another one is a fault.
    if (lower === 'host') {
      if (host !== null && value !== host) return fault('header_host');
      out.dropped.push(name);
      return undefined;
    }
    if (FRAMING.includes(lower)) {
      out.dropped.push(name);
      return undefined;
    }
    if (lower === 'content-type' && hasBody) {
      out.type = value;
      out.dropped.push(name);
      return undefined;
    }
    out.fields.push({ name, value });
    return undefined;
  });
  return out;
}

/** The bytes of a body that was typed: UTF-8, and for `multipart/form-data` with CRLF at the end of each line, as a client sends it. */
export function bodyBytes(type, text) {
  const multipart = /^\s*multipart\/form-data\s*(;|$)/i.test(type);
  return encoder.encode(multipart ? text.replace(/\r\n|\r|\n/g, '\r\n') : text);
}

/** The path of a request as the API takes it: `/`, then visible ASCII, no `?` and no `#`, and at most `LIMITS.path` bytes, which leaves room for the query of the longest sample in a target of 4096 bytes. */
export function probePathOk(path) {
  return typeof path === 'string' && path.startsWith('/') && path.length <= LIMITS.path && /^[\u0021-\u007e]+$/.test(path) && !/[?#]/.test(path);
}

/** Whether `text` is an IPv4 or an IPv6 address, in the forms that a log and a person write. */
function ipOk(text) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) return text.split('.').every((part) => Number(part) <= 255 && (part === '0' || !part.startsWith('0')));
  return text.includes(':') && /^[0-9A-Fa-f:.]+$/.test(text) && text.length <= 45 && (text.match(/::/g) ?? []).length <= 1;
}

/**
 * What the form holds, as the `probe` of the body of the request, or what is wrong with it. `form` has `host`, `method`,
 * `path`, `arg`, `protocol` (`h1`, `h2` or `h3`), `query`, `headers` (the text of the box), `cookie`, `authorization`,
 * `bodyType`, `body` and `client`, all text. Gives `{ probe, dropped }` or `{ faults }`, each fault being `{ field, code,
 * line? }`; `field` is the name of the field of the panel that it belongs to. The `request` of the probe is there when the
 * user gave any of its parts.
 */
export function probeOf(form) {
  const faults = [];
  const fault = (field, code, extra = {}) => faults.push({ field, code, ...extra });
  const text = (name) => String(form[name] ?? '');
  if (!hostOk(text('host'))) fault('host', 'host');
  if (!methodOk(text('method'))) fault('method', 'method');
  if (!probePathOk(text('path'))) fault('path', 'path');
  const arg = text('arg') === '' ? DEFAULT_ARG : text('arg');
  if (!argOk(arg)) fault('arg', 'arg');
  const protocol = ['h1', 'h2', 'h3'].includes(form.protocol) ? form.protocol : 'h1';
  const query = text('query');
  const body = text('body');
  const hasBody = body !== '';
  const headers = headerLines(text('headers'), { hasBody, host: text('host') });
  for (const one of headers.faults) fault('headers', one.code, { line: one.line });
  const secret = SECRET_FIELDS.map(([key, name]) => [key, name, text(key)]).filter(([, , value]) => value !== '');
  if (headers.fields.length + secret.length > fieldsMost(text('method'), hasBody)) fault('headers', 'headers_many');
  for (const [key, , value] of secret) if (CONTROL.test(value) || bytesOf(value) > LIMITS.value) fault(key, 'secret_value');
  if (query !== '' && (!/^[\u0021-\u007e]+$/.test(query) || query.includes('#') || bytesOf(text('path')) + 1 + bytesOf(query) > LIMITS.target)) fault('query', 'query');
  const type = text('bodyType').trim() === '' ? (headers.type ?? '') : text('bodyType').trim();
  let data = null;
  if (hasBody) {
    if (type === '') fault('bodyType', 'body_type');
    else if (CONTROL.test(type) || bytesOf(type) > LIMITS.value) fault('bodyType', 'body_type_form');
    const bytes = bodyBytes(type, body);
    if (bytes.length > LIMITS.body) fault('body', 'body_big');
    else data = bytes;
  }
  const client = text('client').trim();
  if (client !== '' && !ipOk(client)) fault('client', 'client');
  if (faults.length > 0) return { faults };
  const probe = { host: text('host'), method: text('method'), path: text('path') };
  if (arg !== DEFAULT_ARG) probe.arg = arg;
  if (protocol !== 'h1') probe.protocol = protocol;
  const fields = [...headers.fields];
  for (const [, name, value] of secret) fields.push({ name, value });
  if (query !== '' || fields.length > 0 || hasBody || client !== '') {
    probe.request = {};
    if (query !== '') probe.request.query = query;
    if (fields.length > 0) probe.request.headers = fields;
    if (hasBody) probe.request.body = { type, data: toBase64(data) };
    if (client !== '') probe.request.client = client;
  }
  return { probe, dropped: headers.dropped };
}

/** The body of the request to `POST /api/try`: the edit (the body of an import with a `base`) and the probe. */
export function tryBody(edit, probe) {
  return { ...edit, probe };
}

/** Whether `body` is too large for the admin process to read (the limit of an import, which this takes too). */
export function tooLarge(body) {
  return bytesOf(JSON.stringify(body)) > REQUEST_MAX;
}

// ---- what an answer says ----

const plain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const numbers = (list) => (Array.isArray(list) ? list.filter((rule) => Number.isSafeInteger(rule) && rule > 0) : []);
const KINDS = ['allow', 'detected', 'block', 'bypassed'];
const EFFECTS = ['passes', 'still_stopped', 'not_reproduced', 'newly_stopped'];
const PLACES = ['query', 'form', 'cookie'];
const MODES = ['block', 'detect'];
const ENGINES = ['coraza', 'modsecurity'];

/** A rule matched the request: it was stopped (`block`), or it only matched, as in a generation that only detects (`detected`). */
const matched = (kind) => kind === 'block' || kind === 'detected';

/** What one run says of a request, checked: the kind, and the numbers of the rules that stop it, apart from the ones that no exclusion takes away. */
function seenOf(seen) {
  if (!plain(seen) || !KINDS.includes(seen.kind)) return null;
  const decided = Number.isSafeInteger(seen.rule) && seen.rule > 0 ? [seen.rule] : [];
  // The rule that decided and the rules that matched are what stops the request. Of them the user can take away those that an exclusion is made of (`ruleProblem`, as in the candidates); the others are told apart, with the reason.
  const all = [...new Set([...decided, ...numbers(seen.rules)])];
  const fixed = all.filter((rule) => ruleProblem(rule) !== null);
  return {
    kind: seen.kind,
    open: all.filter((rule) => ruleProblem(rule) === null),
    fixed: fixed.map((rule) => ({ rule, why: ruleProblem(rule) })),
    more: seen.more === true,
    score: Number.isSafeInteger(seen.score) ? seen.score : null,
  };
}

/** One sample in one place: its name (a sample of the API: shown as text) and its place. */
function sampleOf(item) {
  return plain(item) && typeof item.name === 'string' ? { name: item.name, place: PLACES.includes(item.place) ? item.place : String(item.place ?? '') } : null;
}

const samplesOf = (list) => (Array.isArray(list) ? list.map(sampleOf).filter((item) => item !== null) : []);

/**
 * What an answer of `POST /api/try` comes to, every value checked, or null for an answer that is not in the form: `request` is
 * `null` (none was pasted), `{ state: 'proxy', status, reason, engine, run }` (the proxy answers before the rules, for the
 * engine of that run), or `{ state, base, edited }` with `state` one of `passes`, `still_stopped`, `not_reproduced`,
 * `newly_stopped` (what the rules judge: a request that only matched in a generation that only detects is counted as matched);
 * `samples` the counts, the places and the lists; `changed`; the modes (`mode` and `editedMode`, `modeChange` when they differ)
 * and the engines.
 */
export function viewOf(answer) {
  if (!plain(answer) || !plain(answer.samples) || typeof answer.changed !== 'boolean') return null;
  let request = null;
  if (plain(answer.request)) {
    if (Number.isSafeInteger(answer.request.proxy_answer)) {
      request = {
        state: 'proxy',
        status: answer.request.proxy_answer,
        reason: typeof answer.request.reason === 'string' ? answer.request.reason : '',
        engine: ENGINES.includes(answer.request.engine) ? answer.request.engine : '',
        run: answer.request.run === 'base' ? 'base' : 'edited',
      };
    } else if (EFFECTS.includes(answer.request.effect)) {
      const [base, edited] = [seenOf(answer.request.base), seenOf(answer.request.edited)];
      if (base === null || edited === null) return null;
      request = { state: answer.request.effect, base, edited };
    } else {
      return null;
    }
  } else if (answer.request !== null) {
    return null;
  }
  const { samples } = answer;
  const [mode, editedMode] = [MODES.includes(answer.mode) ? answer.mode : 'block', MODES.includes(answer.edited_mode) ? answer.edited_mode : 'block'];
  return {
    request,
    samples: {
      tried: Number.isSafeInteger(samples.tried) ? samples.tried : 0,
      places: Array.isArray(samples.places) ? samples.places.filter((place) => PLACES.includes(place)) : [],
      newlyPassing: samplesOf(samples.newly_passing),
      newlyStopped: samplesOf(samples.newly_stopped),
      notStopped: samplesOf(samples.not_stopped_by_base),
      differ: Array.isArray(samples.differ) ? samples.differ.length : 0,
    },
    changed: answer.changed,
    mode,
    editedMode,
    baseDetect: mode === 'detect',
    detect: editedMode === 'detect',
    modeChange: mode !== editedMode,
    engines: typeof answer.engine === 'string' && typeof answer.edited_engine === 'string' && answer.engine !== answer.edited_engine ? [answer.engine, answer.edited_engine] : null,
  };
}

// ---- the words ----

const PLACE_WORDS = { query: () => w('try.place.query'), form: () => w('try.place.form'), cookie: () => w('try.place.cookie') };
const placeWords = (place) => (Object.hasOwn(PLACE_WORDS, place) ? PLACE_WORDS[place]() : place);
/** The samples that the API names, in the words of the page; one that is not known here is shown by its name. */
const SAMPLE_WORDS = {
  'SQL injection: always true': () => w('try.sample.sql_true'),
  'SQL injection: UNION SELECT': () => w('try.sample.sql_union'),
  'XSS: script element': () => w('try.sample.xss_script'),
  'XSS: event handler': () => w('try.sample.xss_event'),
  'path traversal': () => w('try.sample.traversal'),
  'shell command': () => w('try.sample.shell'),
  'PHP code': () => w('try.sample.php'),
  'Java JNDI lookup': () => w('try.sample.jndi'),
  'SSRF: cloud metadata': () => w('try.sample.ssrf'),
};
const sampleWords = (name) => (Object.hasOwn(SAMPLE_WORDS, name) ? SAMPLE_WORDS[name]() : name);
const WHY_WORDS = { evaluation: () => w('try.fixed.evaluation'), reserved: () => w('try.fixed.reserved') };

/** The places of the samples as one text, in the language of the page now. */
const placesText = (places) => places.map((place) => placeWords(place).text()).join(t('try.sep'));

/** The list of samples, one line each: the name and where it was put. */
function sampleList(list) {
  return el('ul', { class: 'tc-list' }, list.map((item) => el('li', {}, el('span', {}, sampleWords(item.name)), ' ', el('span', { class: 'tc-muted' }, `(${placeWords(item.place).text()})`))));
}

/** The rules that stop a request, told as the rules that an exclusion can take away and the ones that it cannot, each with its reason. */
function rulesView(seen) {
  const parts = [];
  if (seen.open.length > 0) parts.push(el('p', {}, seen.kind === 'detected' ? w('try.rules.open_detect', { list: seen.open.join(', ') }) : w('try.rules.open', { list: seen.open.join(', ') })));
  if (seen.open.length === 0 && seen.fixed.length > 0) parts.push(el('p', {}, w('try.rules.only_fixed')));
  if (seen.fixed.length > 0) {
    parts.push(
      el(
        'ul',
        { class: 'tc-list' },
        seen.fixed.map((one) => el('li', {}, el('span', { class: 'tc-mono' }, String(one.rule)), ' ', WHY_WORDS[one.why]())),
      ),
    );
  }
  if (seen.more) parts.push(el('p', { class: 'tc-muted tc-small' }, w('try.rules.more')));
  return parts;
}

/**
 * What the request that was pasted comes to, by how each generation ended it: the tone of the box, the words, and whether the
 * rules that match are listed. A request that only matched in a generation that only detects was not stopped: it is told as
 * matched, in every sentence.
 */
function requestWords(request) {
  const [before, after] = [request.base.kind, request.edited.kind];
  if (after === 'bypassed') return { tone: 'ok', words: w('try.req.bypassed'), rules: false, note: false };
  if (before === 'bypassed') return { tone: 'warn', words: w('try.req.base_bypassed'), rules: matched(after), note: false };
  if (matched(before) && !matched(after)) return { tone: 'ok', words: before === 'block' ? w('try.req.passes') : w('try.req.passes_detect'), rules: false, note: true };
  if (!matched(before) && !matched(after)) return { tone: 'warn', words: w('try.req.not_reproduced'), rules: false, note: false };
  const words = {
    'block block': () => w('try.req.still'),
    'detected detected': () => w('try.req.still_detect'),
    'block detected': () => w('try.req.to_detect'),
    'detected block': () => w('try.req.to_block'),
    'allow block': () => w('try.req.newly_stopped'),
    'allow detected': () => w('try.req.newly_detected'),
  };
  return { tone: 'warn', words: words[`${before} ${after}`](), rules: true, note: false };
}

/** The part of the result about the request that was pasted. */
function requestView(request) {
  if (request === null) return null;
  const title = el('h3', {}, w('try.req.title'));
  if (request.state === 'proxy') {
    const run = request.run === 'base' ? w('try.run.base') : w('try.run.edited');
    const engine = Object.hasOwn(ENGINE_NAMES, request.engine) ? ENGINE_NAMES[request.engine] : request.engine;
    return el('div', { class: 'tc-stack' }, title, notice('info', w('try.req.proxy', { run: run.text(), engine, status: request.status, reason: sentence(request.reason) })), el('p', { class: 'tc-muted tc-small' }, w('try.req.proxy_note')));
  }
  const { edited } = request;
  const shown = requestWords(request);
  const score = edited.score === null ? null : el('p', { class: 'tc-muted tc-small' }, w('try.score', { base: request.base.score ?? 0, edited: edited.score }));
  return el('div', { class: 'tc-stack' }, title, notice(shown.tone, el('span', {}, shown.words), shown.note ? el('span', { class: 'tc-notice__next' }, w('try.req.passes_note')) : null), ...(shown.rules ? rulesView(edited) : []), score);
}

/** The part of the result about the sample attacks. */
function samplesView(view) {
  const { samples } = view;
  // Where a generation only detects, a sample is not stopped: it matches, or it does not.
  const only = view.baseDetect || view.detect;
  const out = [el('h3', {}, w('try.samples.title'))];
  if (samples.newlyPassing.length > 0) out.push(notice('bad', only ? w('try.samples.newly_matched') : w('try.samples.newly'), sampleList(samples.newlyPassing)));
  if (samples.newlyStopped.length > 0) out.push(notice('info', only ? w('try.samples.matched_new') : w('try.samples.stopped_new'), sampleList(samples.newlyStopped)));
  if (samples.notStopped.length > 0) out.push(notice('warn', only ? w('try.samples.not_matched_base') : w('try.samples.not_base'), sampleList(samples.notStopped)));
  const places = placesText(samples.places);
  // The line that says that nothing changed is only for two generations that do the same with a match.
  if (samples.newlyPassing.length === 0 && samples.notStopped.length === 0 && !view.modeChange) {
    out.push(notice('ok', view.detect ? w('try.samples.same_detect', { n: samples.tried, places }) : w('try.samples.same', { n: samples.tried, places })));
  } else {
    out.push(el('p', { class: 'tc-muted tc-small' }, w('try.samples.tried', { n: samples.tried, places })));
  }
  if (samples.differ > 0) out.push(el('p', { class: 'tc-muted tc-small' }, w('try.samples.differ', { n: samples.differ })));
  return el('div', { class: 'tc-stack' }, ...out);
}

/** The result of a try, as nodes: `view` is what `viewOf` gave; `dropped` the names of the headers that were left out. */
export function resultView(view, { dropped = [] } = {}) {
  const nodes = [];
  if (dropped.length > 0) nodes.push(notice('info', w('try.dropped', { names: dropped.join(', ') })));
  if (view.engines !== null) nodes.push(notice('info', w('try.engines', { from: ENGINE_NAMES[view.engines[0]] ?? view.engines[0], to: ENGINE_NAMES[view.engines[1]] ?? view.engines[1] })));
  // A change of the mode changes what a match does, and the whole result is to be read with it.
  if (view.modeChange) nodes.push(notice('warn', view.detect ? w('try.mode.to_detect') : w('try.mode.to_block')));
  else if (view.detect) nodes.push(notice('info', w('try.mode.detect')));
  const request = requestView(view.request);
  if (request !== null) nodes.push(request);
  nodes.push(samplesView(view));
  if (!view.changed) nodes.push(notice('info', view.request === null ? w('try.changed.none_samples') : w('try.changed.none')));
  return nodes;
}

/** The words for a call that failed, as one notice. */
export function failureView(error, describe) {
  if (!(error instanceof ApiError)) return notice('bad', describe(error));
  const body = error.body;
  if (error.status === 422 && plain(body)) {
    const run = body.run === 'edited' ? w('try.failed.edited') : w('try.failed.base');
    return notice(
      'bad',
      el('span', { class: 'tc-notice__title' }, w('try.failed')),
      el('span', {}, run, typeof body.failure === 'string' ? [' ', body.failure] : null),
      typeof body.detail === 'string' ? el('span', { class: 'tc-small' }, w('import.trial.detail'), ' ', el('code', {}, body.detail)) : null,
    );
  }
  // An answer with no sentence of its own, and a 403, is the proxy in front or its WAF; the admin process gives a sentence with every refusal.
  if (error.status === 403 && error.sentence === '') return notice('warn', w('try.waf'));
  if (error.status === 404) return notice('bad', w('try.base_gone'));
  const subject = plain(body) && typeof body.subject === 'string' ? body.subject : null;
  return notice(error.kind === 'conflict' ? 'warn' : 'bad', describe(error, { change: false }), subject === null ? null : [' ', el('code', {}, subject)]);
}

// ---- the panel ----

/** The fields that the user pastes into. */
const PASTED = ['query', 'headers', 'cookie', 'authorization', 'proxyAuthorization', 'apiKey', 'bodyType', 'body', 'client'];

const FAULT_WORDS = {
  host: () => w('try.fault.host'),
  method: () => w('try.fault.method'),
  path: () => w('try.fault.path'),
  arg: () => w('try.fault.arg'),
  query: () => w('try.fault.query'),
  headers_many: () => w('try.fault.headers_many'),
  set_cookie: () => w('try.fault.set_cookie'),
  secret_value: () => w('try.fault.secret_value'),
  body_type: () => w('try.fault.body_type'),
  body_type_form: () => w('try.fault.body_type_form'),
  body_big: () => w('try.fault.body_big'),
  client: () => w('try.fault.client'),
};
const LINE_FAULTS = {
  header_host: (line) => w('try.fault.header_host', { line }),
  header_line: (line) => w('try.fault.header_line', { line }),
  header_name: (line) => w('try.fault.header_name', { line }),
  header_value: (line) => w('try.fault.header_value', { line }),
};

/** The words for a fault of the form: the code and, for a line of the headers, its number. */
export function faultWords(fault) {
  if (fault.code === 'secret') return w('try.fault.secret');
  if (Object.hasOwn(LINE_FAULTS, fault.code)) return LINE_FAULTS[fault.code](fault.line);
  return FAULT_WORDS[fault.code]();
}

/**
 * The panel of the try. `fixed` is `{ host, method, path, arg() }` when the request that the edit is for is known (an
 * exclusion made from a candidate of the log) and the user does not change it, else null, and the user fills them in (`hint`
 * is `{ host, method, path, arg }` to start them with: the values of the log, nothing that was pasted). `edit()` gives the
 * edit that is tried: `{ body }` (the body of an import with a `base`) or `{ words }` for why there is none, which the panel
 * shows. `node` is the panel; `stop()` empties it and lets go of what is on its way.
 */
export class TryPanel {
  constructor(ctx, { fixed = null, hint = null, edit, note = null }) {
    this.ctx = ctx;
    this.fixed = fixed;
    this.edit = edit;
    this.alive = true;
    this.busy = false;
    /** Counts the changes of what a result is made of; a result is shown only for the count that it started at. */
    this.turn = 0;
    /** A result is on the screen. */
    this.shown = false;
    const start = hint ?? {};
    this.fields = {};
    const field = (name, label, control, options = {}) => {
      this.fields[name] = new Field(label, control, options);
      return this.fields[name];
    };
    const input = (name, attributes = {}) => textInput({ name: `try-${name}`, autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', ...attributes });
    const area = (name, rows, attributes = {}) => el('textarea', { class: 'tc-input tc-input--lines', name: `try-${name}`, rows, autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', wrap: 'off', ...attributes });
    // `autocomplete="new-password"`, as the password of a new user has it: a browser does not take `off` for a field of a password, and fills it in or offers to keep it.
    const secret = (name) => el('input', { class: 'tc-input', type: 'password', name: `try-${name}`, autocomplete: 'new-password', autocapitalize: 'none', spellcheck: 'false' });
    const where = fixed === null ? [field('host', w('try.host'), input('host')), field('method', w('try.method'), input('method')), field('path', w('try.path'), input('path'))] : [];
    if (fixed === null) {
      this.fields.host.control.value = start.host ?? '';
      this.fields.method.control.value = start.method ?? '';
      this.fields.path.control.value = start.path ?? '';
    }
    const arg = fixed === null ? field('arg', w('try.arg'), input('arg', { placeholder: DEFAULT_ARG }), { hint: w('try.arg_hint') }) : null;
    if (arg !== null) arg.control.value = start.arg ?? '';
    this.protocol = el('select', { class: 'tc-select tc-select--auto', name: 'try-protocol' }, ['h1', 'h2', 'h3'].map((name) => el('option', { value: name }, { h1: 'HTTP/1.1', h2: 'HTTP/2', h3: 'HTTP/3' }[name])));
    this.fields.protocol = new Field(w('try.protocol'), this.protocol);
    field('query', w('try.query'), input('query'));
    field('headers', w('try.headers'), area('headers', 5), { hint: w('try.headers_hint') });
    field('cookie', w('try.cookie'), secret('cookie'), { hint: w('try.secret_hint') });
    field('authorization', w('try.authorization'), secret('authorization'), { hint: w('try.secret_hint') });
    field('proxyAuthorization', w('try.proxy_authorization'), secret('proxy-authorization'), { hint: w('try.secret_hint') });
    field('apiKey', w('try.api_key'), secret('api-key'), { hint: w('try.secret_hint') });
    field('bodyType', w('try.body_type'), input('body-type', { placeholder: 'application/x-www-form-urlencoded' }));
    field('body', w('try.body'), area('body', 6), { hint: w('try.body_hint') });
    field('client', w('try.client'), input('client'), { hint: w('try.client_hint') });
    for (const one of Object.values(this.fields)) one.control.addEventListener(one.control.tagName === 'SELECT' ? 'change' : 'input', () => this.invalidate());
    this.run = button('primary', w('try.run'), () => this.try());
    this.clear = button('small quiet', w('try.clear'), () => this.clearAll());
    this.status = el('div', { class: 'tc-stack', 'aria-live': 'polite' });
    this.results = el('div', { class: 'tc-stack', 'aria-live': 'polite' });
    this.notes = el('div', { class: 'tc-stack' });
    this.pasted = el(
      'details',
      { class: 'tc-details' },
      el('summary', {}, w('try.request')),
      el(
        'div',
        { class: 'tc-stack' },
        el('p', { class: 'tc-muted tc-small' }, w('try.request_hint')),
        notice('warn', w('try.capture_hint')),
        ...PASTED.map((name) => this.fields[name].node),
        el('div', { class: 'tc-actions' }, this.clear),
      ),
    );
    this.node = el(
      'div',
      { class: 'tc-stack' },
      el('p', {}, w('try.intro')),
      note,
      fixed === null ? null : kv(row(w('try.host'), el('span', { class: 'tc-mono' }, fixed.host)), row(w('try.method'), el('span', { class: 'tc-mono' }, fixed.method)), row(w('try.path'), el('span', { class: 'tc-mono' }, fixed.path))),
      ...where.map((one) => one.node),
      arg === null ? null : arg.node,
      this.fields.protocol.node,
      this.pasted,
      this.notes,
      el('div', { class: 'tc-actions' }, this.run),
      this.status,
      this.results,
    );
  }

  /** The text of the field `name`. */
  value(name) {
    return this.fields[name]?.control.value ?? '';
  }

  /** The form as `probeOf` takes it. */
  form() {
    const form = {
      protocol: this.protocol.value,
      query: this.value('query'),
      headers: this.value('headers'),
      cookie: this.value('cookie'),
      authorization: this.value('authorization'),
      proxyAuthorization: this.value('proxyAuthorization'),
      apiKey: this.value('apiKey'),
      bodyType: this.value('bodyType'),
      body: this.value('body'),
      client: this.value('client'),
    };
    if (this.fixed === null) {
      Object.assign(form, { host: this.value('host'), method: this.value('method'), path: this.value('path'), arg: this.value('arg') });
    } else {
      Object.assign(form, { host: this.fixed.host, method: this.fixed.method, path: this.fixed.path, arg: this.fixed.arg() ?? '' });
    }
    return form;
  }

  /** Empties the fields that hold a value that is not to stay: the values of the fields that keep a secret. */
  clearSecrets() {
    for (const [key] of SECRET_FIELDS) this.fields[key].control.value = '';
  }

  /**
   * Empties every field that the user pasted into, and the result. What was pasted stays in the fields after a try, so that a
   * second one can follow with a small change (the secrets do not stay); this, or leaving the screen, empties them.
   */
  clearAll() {
    for (const name of PASTED) this.fields[name].control.value = '';
    this.invalidate(false);
    mount(this.status);
  }

  /**
   * What the result was made of has changed (the scope, the argument, the draft, a field): the result is of the earlier input, so
   * it is taken away, and the user is told that it was (`say`). A try that is on its way gives its result to the input that it
   * started from, so it tells that when it ends.
   */
  invalidate(say = true) {
    this.turn += 1;
    if (!this.shown) return;
    this.shown = false;
    mount(this.results, say ? notice('info', w('try.stale')) : null);
  }

  stop() {
    this.alive = false;
    this.clearAll();
  }

  /** Shows the faults of the form at the fields, and moves the focus to the first one. */
  showFaults(faults) {
    const by = new Map();
    for (const one of faults) if (!by.has(one.field)) by.set(one.field, one);
    const entries = Object.entries(this.fields)
      .filter(([name]) => name !== 'protocol')
      .map(([name, field]) => [field, by.has(name) ? faultWords(by.get(name)) : null]);
    // A fault of a field that the panel does not show (a fixed host) is told in a notice.
    const hidden = faults.filter((one) => this.fields[one.field] === undefined);
    // The fields that were pasted into are in a part that may be closed: it is opened where a fault is in it.
    if (faults.some((one) => PASTED.includes(one.field))) this.pasted.open = true;
    mount(this.notes, hidden.map((one) => notice('bad', faultWords(one))));
    checkFields(entries);
  }

  async try() {
    if (this.busy || !this.alive) return;
    mount(this.notes);
    this.shown = false;
    mount(this.results);
    const edit = this.edit();
    if (edit.words !== undefined) {
      mount(this.notes, notice('warn', edit.words));
      return;
    }
    const made = probeOf(this.form());
    if (made.faults !== undefined) {
      this.showFaults(made.faults);
      return;
    }
    this.showFaults([]);
    let body = tryBody(edit.body, made.probe);
    if (tooLarge(body)) {
      body = null;
      mount(this.notes, notice('bad', w('try.fault.total')));
      return;
    }
    const turn = this.turn;
    this.busy = true;
    setBusy(this.run, true);
    mount(this.status, notice('info', el('span', { class: 'tc-running' }, el('span', { class: 'tc-spinner', 'aria-hidden': 'true' }), w('try.running'))));
    let answer = null;
    let error = null;
    try {
      answer = await this.ctx.api.call('POST', '/api/try', body);
    } catch (failure) {
      error = failure;
    } finally {
      // The request is given up and the values of the secrets are emptied, whatever the end of the call is.
      body = null;
      this.clearSecrets();
      this.busy = false;
      if (this.alive) setBusy(this.run, false);
    }
    if (!this.alive) return;
    mount(this.status);
    // What the result is of changed while the try was on its way: it is not shown as the result of what is on the screen now.
    if (turn !== this.turn) {
      mount(this.results, notice('info', w('try.stale')));
      return;
    }
    if (error !== null) {
      if (error instanceof ApiError && error.kind === 'session') return;
      this.shown = true;
      mount(this.results, failureView(error, this.ctx.describe));
      return;
    }
    const view = viewOf(answer);
    this.shown = true;
    mount(this.results, view === null ? notice('bad', w('try.unreadable')) : resultView(view, { dropped: made.dropped }));
  }
}

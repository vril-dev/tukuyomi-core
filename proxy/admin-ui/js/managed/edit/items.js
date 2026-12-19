// The items of a draft of the managed configuration and how each goes to and from a version: the groups of upstreams with
// their servers, their health check and their sticky sessions, the access control, the rate limit, the WAF detection
// headers, the two response bodies, the sites and the host policies. An item holds the text that was typed and a number of its own (`cid`) that never leaves the page; what is
// built from it starts from the object that it was read from, so a key that no form holds stays as it was. Nothing runs
// when the module is loaded.

import { w } from '../../i18n.js';
import { emptyField } from '../../parts.js';

/** A name of a group of upstreams, as the API takes it. */
export const NAME = /^[A-Za-z0-9_-]{1,64}$/;
// A number of the kind `u32` is written with at most 9 digits, and any other with at most 15: a number past what the
// API can read is refused about the whole item, so it is told here at its field.
const U32 = /^[0-9]{1,9}$/;
export const WIDE = /^[0-9]{1,15}$/;
// The forms of a line of a list; what is in a line that has the form is for the check of the API.
const NETWORK = /^[0-9A-Fa-f:.]+\/[0-9]{1,3}$/;
const COUNTRY = /^([A-Z]{2}|UNKNOWN)$/;

const SERVER_NUMBERS = [
  ['weight', U32, 9],
  ['max_fails', U32, 9],
  ['fail_timeout_ms', WIDE, 15],
];
// The keys of the health check of a group that are numbers, and the fields of a group that hold it: the range of the status codes is two fields.
const HEALTH_NUMBERS = ['interval_ms', 'timeout_ms', 'fails', 'passes'];
export const HEALTH_FIELDS = ['health_path', 'health_host', 'health_interval_ms', 'health_timeout_ms', 'health_fails', 'health_passes', 'health_from', 'health_to'];
// The fields of a group that hold its sticky sessions: the last is a choice that is on unless the version turns it off.
export const STICKY_FIELDS = ['sticky_cookie', 'sticky_ttl_ms', 'sticky_path', 'sticky_domain', 'sticky_same_site', 'sticky_http_only'];
const RATE_NUMBERS = [
  ['rate', U32, 9],
  ['burst', U32, 9],
  ['keys', WIDE, 15],
];
/** The types of a response body, in the order of their choice, as the API takes them. */
export const RESPONSE_TYPES = ['text/html', 'text/plain', 'application/json'];
/** The mark of the ID of the request in a body, as the API takes it, and the most bytes that a body has once the longest ID of a request (33 bytes) is written in the place of the mark. */
export const REQUEST_ID_MARK = '::REQUEST_ID::';
export const RESPONSE_MAX = 4096;
const LONGEST_ID = 33;
// What is wrong with a body, in the words of the sentences that the API gives for the same: a body that has nothing, or is over its size, and so on.
const RESPONSE_FAULTS = {
  block_response: {
    type: () => w('block_response content_type is not text/html, text/plain or application/json'),
    size: () => w('block_response body is empty or over 4096 bytes'),
    twice: () => w('block_response body has more than one ::REQUEST_ID::'),
    longest: () => w('block_response body with the longest request id is over 4096 bytes'),
    json: () => w('block_response body is not valid JSON with unique keys and ::REQUEST_ID:: only in string values'),
  },
  upstream_error_response: {
    type: () => w('upstream_error_response content_type is not text/html, text/plain or application/json'),
    size: () => w('upstream_error_response body is empty or over 4096 bytes'),
    twice: () => w('upstream_error_response body has more than one ::REQUEST_ID::'),
    longest: () => w('upstream_error_response body with the longest request id is over 4096 bytes'),
    json: () => w('upstream_error_response body is not valid JSON with unique keys and ::REQUEST_ID:: only in string values'),
  },
};
const networkLine = (line) => w('edit.fault.network', { line });
const countryLine = (line) => w('edit.fault.country', { line });
const ACCESS_LISTS = [
  ['deny_cidrs', NETWORK, networkLine],
  ['allow_cidrs', NETWORK, networkLine],
  ['deny_countries', COUNTRY, countryLine],
  ['allow_countries', COUNTRY, countryLine],
];

export const plain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

/** Whether the key `key` of the object `raw` is left out or a boolean. */
export const readableFlag = (raw, key) => !Object.hasOwn(raw, key) || typeof raw[key] === 'boolean';

/** Whether `value` is a list of strings. */
export const texts = (value) => Array.isArray(value) && value.every((item) => typeof item === 'string');

let serial = 0;

export function nextCid() {
  serial += 1;
  return serial;
}

/** A fault of a field: the screen, the panel that holds it (null: none), the item and the field it is about, and its words. */
export const fault = (screen, panel, cid, field, words) => ({ screen, panel, cid, field, words });

export const linesText = (list) => (Array.isArray(list) ? list.join('\n') : '');

/** The lines of a list as it was typed, without what is blank, each with its number in the box (from 1). */
export function linesOf(text) {
  return text
    .split('\n')
    .map((line, at) => ({ text: line.trim(), line: at + 1 }))
    .filter((entry) => entry.text !== '');
}

/** The number that `text` holds, or 0 with the fault told to `report`. */
export function numberOf(text, pattern, digits, report) {
  const value = text.trim();
  if (value === '') {
    report(emptyField());
    return 0;
  }
  if (!pattern.test(value)) {
    report(w('edit.fault.number', { digits }));
    return 0;
  }
  return Number(value);
}

/** The object `built` with the list `values` under `key`: a key that was written stays when the list is empty, and one that was not is written for lines only. */
export function withList(built, item, key, values) {
  if (values.length > 0 || Object.hasOwn(item.raw, key)) built[key] = values;
}

/** The object `built` with `text` under `key`, which is not written when it is empty. */
export function withText(built, key, text) {
  const value = text.trim();
  if (value === '') delete built[key];
  else built[key] = value;
}

/** The values of the list under `key` of `item`, with a fault of the screen and the panel at the first line that is not in the form of its list. */
function builtList(screen, panel, item, key, pattern, problem, faults) {
  const lines = linesOf(item[key]);
  const wrong = lines.find((entry) => !pattern.test(entry.text));
  if (wrong !== undefined) faults.push(fault(screen, panel, item.cid, key, problem(wrong.line)));
  return lines.map((entry) => entry.text);
}

// ---- the groups of upstreams ----

function serverOf(raw) {
  return {
    cid: nextCid(),
    address: String(raw.address ?? ''),
    weight: String(raw.weight ?? ''),
    max_fails: String(raw.max_fails ?? ''),
    fail_timeout_ms: String(raw.fail_timeout_ms ?? ''),
    backup: raw.backup === true,
    raw,
  };
}

/** A new server: the values of a server of nginx that says nothing else. */
export function newServer() {
  return { cid: nextCid(), address: '', weight: '1', max_fails: '1', fail_timeout_ms: '10000', backup: false, raw: {} };
}

/** Whether the kind of key `policy` of a hash is a header or a cookie, and so has the name of one. */
export const keyHasName = (policy) => policy === 'header' || policy === 'cookie';

/** The kind of key and the name of the hash of `group`, or null for a group that does not hash. */
function hashOf(group) {
  if (group.balance !== 'hash') return null;
  return { policy: group.hash_policy, key: keyHasName(group.hash_policy) ? group.hash_key : '' };
}

/** The fields of the health check of `group`, or null for a group that has none: what is typed while it is turned off stays in the draft and does not count. */
function healthTexts(group) {
  return group.health ? HEALTH_FIELDS.map((field) => group[field]) : null;
}

/** The fields of the sticky sessions of `group`, or null for a group that has none: what is typed while they are turned off stays in the draft and does not count. */
function stickyTexts(group) {
  return group.sticky ? STICKY_FIELDS.map((field) => group[field]) : null;
}

/** What a group holds as text, to tell whether it has changed since the draft was made: of its hash, only what its method uses, and of its health check and its sticky sessions, only what they use. */
export function snapshot(group) {
  const servers = group.servers.map((server) => [server.address, server.weight, server.max_fails, server.fail_timeout_ms, server.backup]);
  return JSON.stringify([group.name, group.tls, group.ca, group.server_name, group.engine, group.balance, hashOf(group), servers, healthTexts(group), stickyTexts(group)]);
}

/**
 * The `balance`, `hash_policy` and `hash_key` of `group` written over `built`. The weighted round robin is what a group
 * does when it names no method, so it is not written unless the version did; a key that the method or the kind of key
 * does not use is left out. A hash with no kind of key, and a header or a cookie with no name, are told in `faults`.
 */
export function withBalance(built, group, faults) {
  if (group.balance === 'round_robin' && group.raw.balance !== 'round_robin') delete built.balance;
  else built.balance = group.balance;
  const hash = hashOf(group);
  withText(built, 'hash_policy', hash === null ? '' : hash.policy);
  withText(built, 'hash_key', hash === null ? '' : hash.key);
  if (hash === null) return;
  if (hash.policy === '') faults.push(fault('upstreams', group.cid, group.cid, 'hash_policy', w('edit.fault.hash_policy')));
  else if (keyHasName(hash.policy) && hash.key.trim() === '') faults.push(fault('upstreams', group.cid, group.cid, 'hash_key', emptyField()));
}

export function groupOf(name, raw) {
  const tls = Object.hasOwn(raw, 'tls') ? raw.tls : {};
  const health = Object.hasOwn(raw, 'health') ? raw.health : {};
  // The range of the status codes is two fields, which stay empty for a version that leaves the range out.
  const status = Array.isArray(health.status) ? health.status : [];
  const sticky = Object.hasOwn(raw, 'sticky') ? raw.sticky : {};
  const group = {
    cid: nextCid(),
    fresh: false,
    name,
    servers: raw.servers.map(serverOf),
    tls: Object.hasOwn(raw, 'tls'),
    ca: typeof tls.ca === 'string' ? tls.ca : '',
    server_name: typeof tls.server_name === 'string' ? tls.server_name : '',
    // The empty text is no engine of its own: the default engine.
    engine: typeof raw.engine === 'string' ? raw.engine : '',
    // A group that names no method has the weighted round robin. The kind of key and its name are held whatever the method is.
    balance: typeof raw.balance === 'string' ? raw.balance : 'round_robin',
    hash_policy: typeof raw.hash_policy === 'string' ? raw.hash_policy : '',
    hash_key: typeof raw.hash_key === 'string' ? raw.hash_key : '',
    // The fields of the health check are held whether it is turned on or not.
    health: Object.hasOwn(raw, 'health'),
    health_path: typeof health.path === 'string' ? health.path : '',
    health_host: typeof health.host === 'string' ? health.host : '',
    health_interval_ms: String(health.interval_ms ?? ''),
    health_timeout_ms: String(health.timeout_ms ?? ''),
    health_fails: String(health.fails ?? ''),
    health_passes: String(health.passes ?? ''),
    health_from: String(status[0] ?? ''),
    health_to: String(status[1] ?? ''),
    // The fields of the sticky sessions are held whether they are turned on or not. The cookie is `HttpOnly` unless the version says it is not.
    sticky: Object.hasOwn(raw, 'sticky'),
    sticky_cookie: typeof sticky.cookie === 'string' ? sticky.cookie : '',
    sticky_ttl_ms: String(sticky.ttl_ms ?? ''),
    sticky_path: typeof sticky.path === 'string' ? sticky.path : '',
    sticky_domain: typeof sticky.domain === 'string' ? sticky.domain : '',
    sticky_same_site: typeof sticky.same_site === 'string' ? sticky.same_site : '',
    sticky_http_only: sticky.http_only !== false,
    raw,
  };
  group.origin = snapshot(group);
  return group;
}

export function newGroup() {
  return {
    cid: nextCid(),
    fresh: true,
    name: '',
    servers: [newServer()],
    tls: false,
    ca: '',
    server_name: '',
    engine: '',
    balance: 'round_robin',
    hash_policy: '',
    hash_key: '',
    health: false,
    health_path: '',
    health_host: '',
    health_interval_ms: '',
    health_timeout_ms: '',
    health_fails: '',
    health_passes: '',
    health_from: '',
    health_to: '',
    sticky: false,
    sticky_cookie: '',
    sticky_ttl_ms: '',
    sticky_path: '',
    sticky_domain: '',
    sticky_same_site: '',
    sticky_http_only: true,
    raw: {},
  };
}

export function builtServer(group, server, faults) {
  const report = (key) => (words) => faults.push(fault('upstreams', group.cid, server.cid, key, words));
  const built = { ...server.raw, address: server.address.trim(), backup: server.backup };
  if (built.address === '') report('address')(emptyField());
  for (const [key, pattern, digits] of SERVER_NUMBERS) built[key] = numberOf(server[key], pattern, digits, report(key));
  return built;
}

/** The `tls` of a group, or undefined when the group does not use TLS. */
export function builtTls(group, faults) {
  if (!group.tls) return undefined;
  if (group.ca === '') faults.push(fault('upstreams', group.cid, group.cid, 'ca', w('edit.fault.ca')));
  const built = { ...group.raw.tls, ca: group.ca };
  withText(built, 'server_name', group.server_name);
  return built;
}

/**
 * The `health` of a group, or undefined when the group has no health check. The path is required; a number or the host
 * that is left empty is not written, and the range of the status codes is written when either of its two fields holds
 * something, so that the one that is empty is told. The range of each is for the check of the API.
 */
export function builtHealth(group, faults) {
  if (!group.health) return undefined;
  const report = (key) => (words) => faults.push(fault('upstreams', group.cid, group.cid, key, words));
  const built = { ...group.raw.health };
  if (group.health_path.trim() === '') report('health_path')(emptyField());
  built.path = group.health_path.trim();
  withText(built, 'host', group.health_host);
  for (const key of HEALTH_NUMBERS) {
    const text = group[`health_${key}`];
    if (text.trim() === '') delete built[key];
    else built[key] = numberOf(text, U32, 9, report(`health_${key}`));
  }
  if (group.health_from.trim() === '' && group.health_to.trim() === '') delete built.status;
  else built.status = [numberOf(group.health_from, U32, 9, report('health_from')), numberOf(group.health_to, U32, 9, report('health_to'))];
  return built;
}

/** Whether the `health` of a group of a version (`raw`, or undefined) has the form that its fields are made from: an object whose path and host are text, whose numbers are numbers and whose status is two of them. */
export function readableHealth(raw) {
  if (raw === undefined) return true;
  if (!plain(raw)) return false;
  const text = (key) => !Object.hasOwn(raw, key) || typeof raw[key] === 'string';
  const number = (key) => !Object.hasOwn(raw, key) || typeof raw[key] === 'number';
  const range = !Object.hasOwn(raw, 'status') || (Array.isArray(raw.status) && raw.status.length === 2 && raw.status.every((value) => typeof value === 'number'));
  return text('path') && text('host') && HEALTH_NUMBERS.every(number) && range;
}

/**
 * The `sticky` of a group, or undefined when the group has no sticky sessions. Every key is optional: one that is left
 * empty is not written, and `{}` is the sticky sessions with every default. `http_only` is on by default, so it is not
 * written when it is on unless the version wrote it (as the weighted round robin is for `balance`). The lifetime is
 * written in milliseconds, and its largest value has more digits than a number of the kind `u32` is written with.
 */
export function builtSticky(group, faults) {
  if (!group.sticky) return undefined;
  const built = { ...group.raw.sticky };
  withText(built, 'cookie', group.sticky_cookie);
  withText(built, 'path', group.sticky_path);
  withText(built, 'domain', group.sticky_domain);
  withText(built, 'same_site', group.sticky_same_site);
  if (group.sticky_ttl_ms.trim() === '') delete built.ttl_ms;
  else built.ttl_ms = numberOf(group.sticky_ttl_ms, WIDE, 15, (words) => faults.push(fault('upstreams', group.cid, group.cid, 'sticky_ttl_ms', words)));
  if (group.sticky_http_only && group.raw.sticky?.http_only !== true) delete built.http_only;
  else built.http_only = group.sticky_http_only;
  return built;
}

/** Whether the `sticky` of a group of a version (`raw`, or undefined) has the form that its fields are made from: an object whose cookie, path, domain and `same_site` are text, whose lifetime is a number and whose `http_only` is a boolean. */
export function readableSticky(raw) {
  if (raw === undefined) return true;
  if (!plain(raw)) return false;
  const kind = (key, type) => !Object.hasOwn(raw, key) || typeof raw[key] === type;
  return ['cookie', 'path', 'domain', 'same_site'].every((key) => kind(key, 'string')) && kind('ttl_ms', 'number') && kind('http_only', 'boolean');
}

// ---- the access control and the rate limit ----

/** The item of an access control that a version holds as `raw` (or does not hold). */
export function accessOf(raw, cid) {
  return {
    cid,
    on: raw !== undefined,
    deny_cidrs: linesText(raw?.deny_cidrs),
    allow_cidrs: linesText(raw?.allow_cidrs),
    deny_countries: linesText(raw?.deny_countries),
    allow_countries: linesText(raw?.allow_countries),
    raw: raw ?? {},
  };
}

/** The item of a rate limit that a version holds as `raw` (or does not hold). */
export function rateOf(raw, cid) {
  return {
    cid,
    on: raw !== undefined,
    rate: String(raw?.rate ?? ''),
    burst: String(raw?.burst ?? ''),
    keys: String(raw?.keys ?? ''),
    exempt_cidrs: linesText(raw?.exempt_cidrs),
    raw: raw ?? {},
  };
}

/** The `access` of a screen and a panel, or undefined when it is turned off. */
export function builtAccess(access, screen, panel, faults) {
  if (!access.on) return undefined;
  return accessLists(access, screen, panel, faults);
}

/** The lists of `access` written over the object that it was read from. */
function accessLists(access, screen, panel, faults) {
  const built = { ...access.raw };
  for (const [key, pattern, problem] of ACCESS_LISTS) withList(built, access, key, builtList(screen, panel, access, key, pattern, problem, faults));
  return built;
}

/** The `rate_limit` of the policy screen and the panel `panel` (null: none), or undefined when it is turned off. */
export function builtRate(rate, panel, faults) {
  if (!rate.on) return undefined;
  return rateNumbers(rate, panel, faults);
}

/** The numbers and the list of `rate` written over the object that it was read from. */
function rateNumbers(rate, panel, faults) {
  const built = { ...rate.raw };
  for (const [key, pattern, digits] of RATE_NUMBERS) {
    built[key] = numberOf(rate[key], pattern, digits, (words) => faults.push(fault('policy', panel, rate.cid, key, words)));
  }
  withList(built, rate, 'exempt_cidrs', builtList('policy', panel, rate, 'exempt_cidrs', NETWORK, networkLine, faults));
  return built;
}

/** The item of a switch that is off by default (the WAF detection headers, the IP reputation) that a version holds as `raw` (`true`, `false`, or undefined when it leaves the key out). */
export function switchOf(raw, cid) {
  return { cid, on: raw === true, raw };
}

/**
 * The value of a switch of the policy screen (`expose_waf_debug_headers`, `reputation`), or undefined when it is left
 * out. It is off by default, so the key is not written when it is off unless the version wrote `false` (as
 * `builtSticky` does for `http_only`, which is on by default).
 */
export function builtSwitch(item) {
  if (item.on) return true;
  return item.raw === false ? false : undefined;
}

// ---- the response bodies ----

/**
 * The item of a response body (`key`: `block_response` or `upstream_error_response`) that a version holds as `raw` (or
 * does not hold). Its body is kept as it was written and is never trimmed, so that one that was not edited is built
 * again byte for byte; its type is plain text until it says otherwise.
 */
export function responseOf(raw, cid, key) {
  return { cid, key, on: raw !== undefined, content_type: raw?.content_type ?? 'text/plain', body: raw?.body ?? '', raw: raw ?? {} };
}

/** Whether the response body `raw` of a version (or undefined) has the form that its item is made from: one of the three types and a body that is text; a host policy may also hold `{}`, which is not to use it. */
export function readableResponse(raw, host = false) {
  if (raw === undefined) return true;
  if (!plain(raw)) return false;
  if (host && Object.keys(raw).length === 0) return true;
  return RESPONSE_TYPES.includes(raw.content_type) && typeof raw.body === 'string';
}

/** The size of the body `text` as the API counts it: its `bytes` in UTF-8, how many `marks` of the ID of a request it has (2 for more than one), and the bytes `total` that it has with the longest ID written in the place of its one mark. */
export function responseSize(text) {
  const bytes = new TextEncoder().encode(text).length;
  const first = text.indexOf(REQUEST_ID_MARK);
  const marks = first === -1 ? 0 : 1 + Number(first !== text.lastIndexOf(REQUEST_ID_MARK));
  return { bytes, marks, total: marks === 1 ? bytes - REQUEST_ID_MARK.length + LONGEST_ID : bytes };
}

/** Whether `text` is JSON that has no mark of the ID of a request in a key (a key written twice in an object is for the API to tell). */
function jsonWithoutMarkInKey(text) {
  let inKey = false;
  try {
    JSON.parse(text, (key, value) => {
      if (key.includes(REQUEST_ID_MARK)) inKey = true;
      return value;
    });
  } catch {
    return false;
  }
  return !inKey;
}

/** The words of what is wrong with the body `text` of the response body `key` of the type `type`, as the API checks it, or null. */
export function responseFault(key, type, text) {
  if (text === '') return emptyField();
  if (!text.isWellFormed()) return w('edit.response.not_utf8');
  const { bytes, marks, total } = responseSize(text);
  const words = RESPONSE_FAULTS[key];
  if (bytes > RESPONSE_MAX) return words.size();
  if (marks > 1) return words.twice();
  if (total > RESPONSE_MAX) return words.longest();
  return type === 'application/json' && !jsonWithoutMarkInKey(text) ? words.json() : null;
}

/** The response body of the policy screen and the panel `panel` (null: none), or undefined when it is turned off. */
export function builtResponse(item, panel, faults) {
  if (!item.on) return undefined;
  return responseValue(item, panel, faults);
}

/** The type and the body of `item` written over the object that it was read from; a type that is none of the three, and a body that the API would refuse, are told at their fields. */
function responseValue(item, panel, faults) {
  if (!RESPONSE_TYPES.includes(item.content_type)) faults.push(fault('policy', panel, item.cid, 'content_type', RESPONSE_FAULTS[item.key].type()));
  const words = responseFault(item.key, item.content_type, item.body);
  if (words !== null) faults.push(fault('policy', panel, item.cid, 'body', words));
  return { ...item.raw, content_type: item.content_type, body: item.body };
}

// ---- the sites ----

/** What a site holds as text, to tell whether it has changed since the draft was made: of its certificate, only what its kind uses. */
export function siteText(site) {
  const certificate = site.kind === 'acme' ? [site.renew_before_days] : [site.chain, site.key];
  return JSON.stringify([site.name, site.hosts, site.kind, certificate]);
}

/** The item of a site of a version. A certificate is held by its kind: the two files, or the days of the renewal. */
export function siteOf(raw) {
  const { certificate } = raw;
  const acme = Object.hasOwn(certificate, 'acme');
  const site = {
    cid: nextCid(),
    fresh: false,
    name: raw.name,
    hosts: linesText(raw.hosts),
    kind: acme ? 'acme' : 'file',
    chain: acme ? '' : certificate.chain,
    key: acme ? '' : certificate.key,
    renew_before_days: acme ? String(certificate.acme.renew_before_days ?? '') : '',
    raw,
  };
  site.origin = siteText(site);
  return site;
}

/** A new site, whose certificate is in files until it says otherwise. No value of the renewal is suggested. */
export function newSite() {
  return { cid: nextCid(), fresh: true, name: '', hosts: '', kind: 'file', chain: '', key: '', renew_before_days: '', raw: {} };
}

/** Whether the site `raw` of a version has the form that its item is made from. */
export function readableSite(raw) {
  if (!plain(raw) || typeof raw.name !== 'string' || !texts(raw.hosts) || !plain(raw.certificate)) return false;
  const { certificate } = raw;
  if (Object.hasOwn(certificate, 'acme')) return plain(certificate.acme) && !Object.hasOwn(certificate, 'chain') && !Object.hasOwn(certificate, 'key');
  return typeof certificate.chain === 'string' && typeof certificate.key === 'string';
}

/**
 * The site as the version holds it. Its `certificate` is made whole for its kind and not copied over the one that was
 * read: a version holds either the two files or `acme`, and never both.
 */
export function builtSite(site, faults) {
  const report = (key) => (words) => faults.push(fault('sites', site.cid, site.cid, key, words));
  const name = site.name.trim();
  if (name === '') report('name')(emptyField());
  const hosts = linesOf(site.hosts).map((entry) => entry.text);
  if (hosts.length === 0) report('hosts')(emptyField());
  let certificate;
  if (site.kind === 'acme') {
    certificate = { acme: { renew_before_days: numberOf(site.renew_before_days, U32, 9, report('renew_before_days')) } };
  } else {
    if (site.chain === '') report('chain')(w('edit.fault.chain'));
    if (site.key === '') report('key')(w('edit.fault.key'));
    certificate = { chain: site.chain, key: site.key };
  }
  return { ...site.raw, name, hosts, certificate };
}

// ---- the host policies ----

/** Whether an `access` that a version holds turns nobody away: none of its lists has an entry. */
const holdsNoEntry = (raw) => ACCESS_LISTS.every(([key]) => !Array.isArray(raw[key]) || raw[key].length === 0);

/**
 * The state of the `access` of a host policy, from what the version holds (`raw`, or undefined): `inherit` (left out:
 * the global one holds), `off` (an `access` that turns nobody away, as `{}` does) or `own`.
 */
function accessMode(raw) {
  if (raw === undefined) return 'inherit';
  return holdsNoEntry(raw) ? 'off' : 'own';
}

/** The state of the `rate_limit` of a host policy, from what the version holds: `inherit`, `off` (`{}`) or `own`. */
function rateMode(raw) {
  if (raw === undefined) return 'inherit';
  return Object.keys(raw).length === 0 ? 'off' : 'own';
}

/** The state of a switch (`expose_waf_debug_headers`, `reputation`) of a host policy, from what the version holds (`raw`, or undefined): `inherit` (left out: the global one holds), `on` (`true`) or `off` (`false`). */
function switchMode(raw) {
  if (raw === true) return 'on';
  return raw === false ? 'off' : 'inherit';
}

/** The state of a response body of a host policy, from what the version holds: `inherit`, `off` (`{}`) or `own`. */
function responseMode(raw) {
  if (raw === undefined) return 'inherit';
  return Object.keys(raw).length === 0 ? 'off' : 'own';
}

/** A part of a host policy: the item of an access control, a rate limit or a response body, with the state `mode` in the place of its switch (`on`). */
const hostPart = ({ on, ...fields }, mode) => ({ ...fields, mode });

/** What a host policy holds as text, to tell whether it has changed since the draft was made: of each part, only what its state uses. */
export function hostPolicyText(policy) {
  const { access, rate, block, upstreamError } = policy;
  const lists = access.mode === 'own' ? ACCESS_LISTS.map(([key]) => access[key]) : null;
  const numbers = rate.mode === 'own' ? [rate.rate, rate.burst, rate.keys, rate.exempt_cidrs] : null;
  const body = (part) => (part.mode === 'own' ? [part.content_type, part.body] : null);
  return JSON.stringify([policy.name, policy.hosts, access.mode, lists, rate.mode, numbers, policy.expose, block.mode, body(block), upstreamError.mode, body(upstreamError), policy.reputation]);
}

/** The item of a host policy of a version. Its four parts have numbers of their own, made from its number, so that a refusal of a part as a whole goes when the part is written to. */
export function hostPolicyOf(raw) {
  const cid = nextCid();
  const policy = {
    cid,
    fresh: false,
    name: raw.name,
    hosts: linesText(raw.hosts),
    access: hostPart(accessOf(raw.access, `${cid}.access`), accessMode(raw.access)),
    rate: hostPart(rateOf(raw.rate_limit, `${cid}.rate`), rateMode(raw.rate_limit)),
    expose: switchMode(raw.expose_waf_debug_headers),
    block: hostPart(responseOf(raw.block_response, `${cid}.block`, 'block_response'), responseMode(raw.block_response)),
    upstreamError: hostPart(responseOf(raw.upstream_error_response, `${cid}.upstream_error`, 'upstream_error_response'), responseMode(raw.upstream_error_response)),
    reputation: switchMode(raw.reputation),
    raw,
  };
  policy.origin = hostPolicyText(policy);
  return policy;
}

/** A new host policy, which inherits its two parts, the WAF detection headers, the two response bodies and the IP reputation until it says otherwise. */
export function newHostPolicy() {
  const cid = nextCid();
  return {
    cid,
    fresh: true,
    name: '',
    hosts: '',
    access: hostPart(accessOf(undefined, `${cid}.access`), 'inherit'),
    rate: hostPart(rateOf(undefined, `${cid}.rate`), 'inherit'),
    expose: 'inherit',
    block: hostPart(responseOf(undefined, `${cid}.block`, 'block_response'), 'inherit'),
    upstreamError: hostPart(responseOf(undefined, `${cid}.upstream_error`, 'upstream_error_response'), 'inherit'),
    reputation: 'inherit',
    raw: {},
  };
}

/** Whether the host policy `raw` of a version has the form that its item is made from. */
export function readableHostPolicy(raw) {
  const part = (key) => !Object.hasOwn(raw, key) || plain(raw[key]);
  return plain(raw) && typeof raw.name === 'string' && texts(raw.hosts) && part('access') && part('rate_limit') && readableFlag(raw, 'expose_waf_debug_headers') && readableResponse(raw.block_response, true) && readableResponse(raw.upstream_error_response, true) && readableFlag(raw, 'reputation');
}

/**
 * The `access` of a host policy, or undefined when it is inherited. Off, it is `{}`, or the object that was read when
 * that one turned nobody away either, so that a policy that was not touched is built as it was read. Its own, it is
 * written over what was read, and with no line in any list it would turn nobody away, which is what off is for: that is
 * told at the part.
 */
function builtHostAccess(policy, faults) {
  const { access, raw } = policy;
  if (access.mode === 'inherit') return undefined;
  if (access.mode === 'off') return Object.hasOwn(raw, 'access') && holdsNoEntry(raw.access) ? { ...raw.access } : {};
  if (ACCESS_LISTS.every(([key]) => linesOf(access[key]).length === 0)) faults.push(fault('policy', policy.cid, access.cid, 'notice', w('edit.fault.host_lists')));
  return accessLists(access, 'policy', policy.cid, faults);
}

/** The `rate_limit` of a host policy, or undefined when it is inherited: `{}` when it is off, and its numbers written over what was read when it is its own. */
function builtHostRate(policy, faults) {
  const { rate } = policy;
  if (rate.mode === 'inherit') return undefined;
  if (rate.mode === 'off') return {};
  return rateNumbers(rate, policy.cid, faults);
}

/** A switch (`expose_waf_debug_headers`, `reputation`) of a host policy in the state `state`, or undefined when it is inherited: both `true` and `false` are explicit overrides, and leaving the key out inherits the global setting. */
function builtHostSwitch(state) {
  if (state === 'on') return true;
  return state === 'off' ? false : undefined;
}

/** The response body `part` (`block` or `upstreamError`) of a host policy, or undefined when it is inherited: `{}` when it is off, and its type and body written over what was read when it is its own. */
function builtHostResponse(policy, part, faults) {
  const item = policy[part];
  if (item.mode === 'inherit') return undefined;
  if (item.mode === 'off') return {};
  return responseValue(item, policy.cid, faults);
}

/** The host policy as the version holds it. A part that is inherited is not written. */
export function builtHostPolicy(policy, faults) {
  const report = (key) => (words) => faults.push(fault('policy', policy.cid, policy.cid, key, words));
  const name = policy.name.trim();
  if (name === '') report('name')(emptyField());
  const hosts = linesOf(policy.hosts).map((entry) => entry.text);
  if (hosts.length === 0) report('hosts')(emptyField());
  const built = { ...policy.raw, name, hosts };
  for (const [key, value] of [
    ['access', builtHostAccess(policy, faults)],
    ['rate_limit', builtHostRate(policy, faults)],
    ['expose_waf_debug_headers', builtHostSwitch(policy.expose)],
    ['block_response', builtHostResponse(policy, 'block', faults)],
    ['upstream_error_response', builtHostResponse(policy, 'upstreamError', faults)],
    ['reputation', builtHostSwitch(policy.reputation)],
  ]) {
    if (value === undefined) delete built[key];
    else built[key] = value;
  }
  return built;
}

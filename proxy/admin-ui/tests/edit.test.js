import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mock, test } from 'node:test';

import { ApiError } from '../js/api.js';
import { lazy, setLanguage } from '../js/i18n.js';
import { BODY_MAX, EditScreen, FILES_MAX, bodySize, checkFinding } from '../js/managed/edit/bar.js';
import { Screen } from '../js/managed/screen.js';
import { changesBetween, notReached, sitesToIssue } from '../js/managed/edit/changes.js';
import { Draft, caKey, forgetDraft, heldDraft, holdDraft, isOwnJob, readableVersion, savingRuns, settleSaving, settleSent, siteFileKey, syncDraft, watchDraft } from '../js/managed/edit/draft.js';
import { barFault as barFaultOf, faultAt, locate } from '../js/managed/edit/locate.js';
import { PEM_MAX, pemFromBytes, pickPem } from '../js/managed/edit/pem.js';
import { headerPair, queryPair, routeTags } from '../js/managed/edit/route-items.js';
import { certificateIndex, certificateOf } from '../js/managed/edit/screens/sites.js';

const FP = 'a'.repeat(64);
const OTHER = 'b'.repeat(64);

// A draft that holds changes makes the page ask before it goes away: node has no such thing, so the handlers land here.
const beforeunload = new Set();
globalThis.addEventListener = (type, handler) => {
  if (type === 'beforeunload') beforeunload.add(handler);
};
globalThis.removeEventListener = (type, handler) => {
  if (type === 'beforeunload') beforeunload.delete(handler);
};

/** A version with what the drafts of these tests carry: a site, two groups (one with TLS), an empty list and a key left out. */
function sampleVersion() {
  return {
    sites: [{ name: 'main', hosts: ['a.example'], certificate: { acme: { renew_before_days: 30 } } }],
    upstreams: {
      app: { servers: [{ address: '127.0.0.1:8080', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false }] },
      api: {
        servers: [
          { address: 'api.internal:443', weight: 5, max_fails: 0, fail_timeout_ms: 5000, backup: true },
          { address: 'api2.internal:443', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false },
        ],
        tls: { ca: 'c'.repeat(64), server_name: 'api.internal' },
      },
    },
    routes: [{ path: '/', upstream: 'app', rewrite: { request_headers: { set: [{ name: 'x-token', value: 'TOP-SECRET' }] } } }],
    default_upstream: 'app',
    access: { allow_cidrs: ['10.0.0.0/8'], deny_countries: [] },
  };
}

const draftOf = (version, more = {}) => new Draft({ base: FP, baseVersion: version, source: version, ...more });
const describeError = (error) => lazy(() => error.sentence);
const groupNamed = (draft, name) => draft.groups.find((group) => group.name === name);

test('a draft with no change gives the version it was made from, with its empty list and what was left out', () => {
  const version = sampleVersion();
  assert.deepEqual(draftOf(version).build().version, version);
  // A list that was written stays even when it is empty, and an optional key that was not written is not added.
  const built = draftOf(version).build().version;
  assert.deepEqual(built.access.deny_countries, []);
  assert.equal(Object.hasOwn(built.access, 'deny_cidrs'), false);
  assert.equal(Object.hasOwn(built, 'rate_limit'), false);
  const bare = { ...version };
  delete bare.access;
  bare.rate_limit = { rate: 10, burst: 5, keys: 2048 };
  const carried = draftOf(bare).build().version;
  assert.equal(Object.hasOwn(carried, 'access'), false);
  assert.equal(Object.hasOwn(carried.rate_limit, 'exempt_cidrs'), false);
  assert.deepEqual(carried, bare);
});

test('the engine of a group is built back as it was read, the default engine leaves the key out, and a word that is no engine stays for the check to refuse', () => {
  const version = sampleVersion();
  const server = { address: '127.0.0.1:9000', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false };
  version.upstreams.app.engine = 'coraza';
  version.upstreams.api.engine = 'modsecurity';
  version.upstreams.odd = { servers: [server], engine: 'Coraza' };
  version.upstreams.plain = { servers: [server] };
  const draft = draftOf(version);
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  // The default engine is no key; an engine is written for a group that had no key, and what is written is a change.
  draft.write(groupNamed(draft, 'app'), 'engine', '');
  assert.equal(Object.hasOwn(draft.build().version.upstreams.app, 'engine'), false);
  assert.equal(draft.groupChanged(groupNamed(draft, 'app')), true);
  assert.equal(draft.changed, true);
  draft.write(groupNamed(draft, 'plain'), 'engine', 'modsecurity');
  assert.equal(draft.build().version.upstreams.plain.engine, 'modsecurity');
  // A version whose engine is not a text is not edited.
  assert.equal(readableVersion({ ...version, upstreams: { app: { ...version.upstreams.app, engine: 7 } } }), false);
  forgetDraft();
});

test('the method of a group is built back as it was read, and a key that the method or the kind of key does not use is not written', () => {
  const version = sampleVersion();
  const server = { address: '127.0.0.1:9000', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false };
  version.upstreams.plain = { servers: [server] };
  version.upstreams.turns = { servers: [server], balance: 'round_robin' };
  version.upstreams.least = { servers: [server], balance: 'least_conn' };
  version.upstreams.ip = { servers: [server], balance: 'hash', hash_policy: 'client_ip' };
  version.upstreams.named = { servers: [server], balance: 'hash', hash_policy: 'header', hash_key: 'X-User' };
  const draft = draftOf(version);
  // A group that names no method has the weighted round robin and stays without the key; one that wrote it keeps it.
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  assert.equal(groupNamed(draft, 'plain').balance, 'round_robin');
  const built = (name) => draft.build().version.upstreams[name];
  const [plain, turns, named, ip] = ['plain', 'turns', 'named', 'ip'].map((name) => groupNamed(draft, name));
  draft.setBalance(plain, 'round_robin');
  assert.equal(Object.hasOwn(built('plain'), 'balance'), false);
  draft.setBalance(turns, 'hash');
  draft.setBalance(turns, 'round_robin');
  assert.equal(built('turns').balance, 'round_robin');
  // The name of the key is written for a header or a cookie only, and what was typed stays when the kind is changed back.
  draft.setBalance(named, 'least_conn');
  assert.deepEqual(built('named'), { servers: [server], balance: 'least_conn' });
  assert.equal(draft.groupChanged(named), true);
  draft.setBalance(named, 'hash');
  assert.deepEqual(built('named'), version.upstreams.named);
  assert.equal(draft.groupChanged(named), false);
  draft.setHashPolicy(named, 'client_ip');
  assert.deepEqual(built('named'), { servers: [server], balance: 'hash', hash_policy: 'client_ip' });
  draft.setHashPolicy(named, 'cookie');
  assert.deepEqual(built('named'), { servers: [server], balance: 'hash', hash_policy: 'cookie', hash_key: 'X-User' });
  // A hash with no kind of key, and a header with no name, are told at their fields and nothing is built.
  const toldAt = () => draft.build().faults.map((one) => [one.cid, one.field]);
  draft.setHashPolicy(named, '');
  assert.deepEqual(toldAt(), [[named.cid, 'hash_policy']]);
  draft.setHashPolicy(named, 'header');
  draft.write(named, 'hash_key', '  ');
  assert.deepEqual(toldAt(), [[named.cid, 'hash_key']]);
  draft.write(named, 'hash_key', 'X-Id');
  draft.setBalance(ip, 'hash');
  assert.equal(draft.groupChanged(ip), false);
  // The group is one line of what a saving changes, and a method of another kind is not edited.
  assert.deepEqual(changesBetween(version, draft.build().version).map((line) => [line.area, line.action, line.label]), [['upstream', 'change', 'named']]);
  assert.equal(readableVersion({ ...version, upstreams: { plain: { servers: [server], balance: 7 } } }), false);
  assert.equal(readableVersion({ ...version, upstreams: { ip: { servers: [server], hash_policy: 7 } } }), false);
  // What was told of the kind and of the name goes when the method or the kind changes.
  const told = (field) => ({ screen: 'upstreams', panel: named.cid, cid: named.cid, field, words: lazy(() => 'wrong') });
  draft.putFaults([told('balance'), told('hash_policy'), told('hash_key')]);
  draft.setHashPolicy(named, 'cookie');
  assert.deepEqual(draft.faults.map((one) => one.field), ['balance']);
  draft.putFaults([told('hash_policy'), told('hash_key')]);
  draft.setBalance(named, 'least_conn');
  assert.deepEqual(draft.faults, []);
  forgetDraft();
});

test('the health check of a group is built back as it was read, a number or a host left empty is not written, and what is typed while it is off stays', () => {
  const version = sampleVersion();
  const server = { address: '127.0.0.1:9000', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false };
  version.upstreams.plain = { servers: [server] };
  version.upstreams.checked = { servers: [server], health: { path: '/healthz', host: 'app.internal', interval_ms: 2000, timeout_ms: 500, fails: 3, passes: 2, status: [200, 204] } };
  version.upstreams.bare = { servers: [server], health: { path: '/up' } };
  const draft = draftOf(version);
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  const [plain, checked, bare] = ['plain', 'checked', 'bare'].map((name) => groupNamed(draft, name));
  const built = (name) => draft.build().version.upstreams[name];
  assert.deepEqual([plain.health, checked.health, bare.health], [false, true, true]);
  // A group with no health check gets one by turning it on, and the path is required: it is told at its field and nothing is built.
  const toldAt = () => draft.build().faults.map((one) => [one.cid, one.field]);
  draft.write(plain, 'health', true);
  assert.deepEqual(toldAt(), [[plain.cid, 'health_path']]);
  draft.write(plain, 'health_path', ' /ping ');
  assert.deepEqual(built('plain'), { servers: [server], health: { path: '/ping' } });
  // What was left empty is not written, and one that was written is taken away when it is emptied.
  draft.write(checked, 'health_host', ' ');
  draft.write(checked, 'health_interval_ms', '');
  assert.deepEqual(built('checked').health, { path: '/healthz', timeout_ms: 500, fails: 3, passes: 2, status: [200, 204] });
  assert.equal(draft.groupChanged(checked), true);
  draft.write(checked, 'health_host', 'app.internal');
  draft.write(checked, 'health_interval_ms', '2000');
  assert.deepEqual(built('checked'), version.upstreams.checked);
  assert.equal(draft.groupChanged(checked), false);
  // The range of the status codes is written when either end is typed, and the end that is empty is told.
  draft.write(bare, 'health_from', '200');
  assert.deepEqual(toldAt(), [[bare.cid, 'health_to']]);
  draft.write(bare, 'health_to', '299');
  assert.deepEqual(built('bare').health, { path: '/up', status: [200, 299] });
  draft.write(bare, 'health_to', '29x');
  assert.deepEqual(toldAt(), [[bare.cid, 'health_to']]);
  draft.write(bare, 'health_from', '');
  draft.write(bare, 'health_to', '');
  assert.deepEqual(built('bare'), version.upstreams.bare);
  // Turned off, the group has no `health` and keeps what was typed; turned on again, it is as it was.
  draft.write(checked, 'health', false);
  assert.equal(Object.hasOwn(built('checked'), 'health'), false);
  assert.equal(draft.groupChanged(checked), true);
  draft.write(checked, 'health', true);
  assert.deepEqual(built('checked'), version.upstreams.checked);
  assert.equal(draft.groupChanged(checked), false);
  // A key of the version that no field holds stays as it was.
  const kept = draftOf({ ...version, upstreams: { plain: { servers: [server], health: { path: '/up', later: 1 } } } });
  assert.deepEqual(kept.build().version.upstreams.plain.health, { path: '/up', later: 1 });
  // A version whose health check is not in the form of its fields is not edited.
  const odd = (health) => readableVersion({ ...version, upstreams: { plain: { servers: [server], health } } });
  assert.equal(odd({ path: '/up', status: [200, 399] }), true);
  for (const health of [null, 'x', [], { path: 7 }, { path: '/up', host: 7 }, { path: '/up', fails: '3' }, { path: '/up', status: [200] }, { path: '/up', status: '200-399' }]) assert.equal(odd(health), false, JSON.stringify(health));
  // The group is one line of what a saving changes.
  assert.deepEqual(changesBetween(version, draft.build().version).map((line) => [line.area, line.action, line.label]), [['upstream', 'change', 'plain']]);
  forgetDraft();
});

test('the sticky sessions of a group are built back as it was read, a key left empty is not written, http_only is written only when it is off or the version wrote it, and what is typed while they are off stays', () => {
  const version = sampleVersion();
  const server = { address: '127.0.0.1:9000', weight: 1, max_fails: 1, fail_timeout_ms: 10000, backup: false };
  version.upstreams.plain = { servers: [server] };
  version.upstreams.bare = { servers: [server], sticky: {} };
  version.upstreams.full = { servers: [server], sticky: { cookie: 'pin_a', ttl_ms: 2592000000, path: '/app', domain: 'app.example', same_site: 'none', http_only: false } };
  version.upstreams.on = { servers: [server], sticky: { http_only: true } };
  const draft = draftOf(version);
  // `{}`, a lifetime of ten digits and both values of `http_only` come back as they were read.
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  const [plain, bare, full, on] = ['plain', 'bare', 'full', 'on'].map((name) => groupNamed(draft, name));
  const built = (name) => draft.build().version.upstreams[name];
  assert.deepEqual([plain.sticky, bare.sticky, full.sticky], [false, true, true]);
  assert.deepEqual([plain.sticky_http_only, full.sticky_http_only, on.sticky_http_only], [true, false, true]);
  // A group with no sticky sessions gets them by turning them on: every key is optional, and the lifetime is checked at its field.
  draft.write(plain, 'sticky', true);
  assert.deepEqual(built('plain'), { servers: [server], sticky: {} });
  draft.write(plain, 'sticky_cookie', ' pin_p ');
  draft.write(plain, 'sticky_same_site', 'strict');
  draft.write(plain, 'sticky_http_only', false);
  assert.deepEqual(built('plain').sticky, { cookie: 'pin_p', same_site: 'strict', http_only: false });
  draft.write(plain, 'sticky_http_only', true);
  assert.deepEqual(built('plain').sticky, { cookie: 'pin_p', same_site: 'strict' });
  draft.write(plain, 'sticky_ttl_ms', '1000x');
  assert.deepEqual(draft.build().faults.map((one) => [one.cid, one.field]), [[plain.cid, 'sticky_ttl_ms']]);
  draft.write(plain, 'sticky_ttl_ms', '2592000000');
  assert.equal(built('plain').sticky.ttl_ms, 2592000000);
  // What was left empty is not written, and one that was written is taken away when it is emptied; `http_only` that the version wrote stays.
  draft.write(full, 'sticky_domain', ' ');
  draft.write(full, 'sticky_ttl_ms', '');
  draft.write(full, 'sticky_same_site', '');
  assert.deepEqual(built('full').sticky, { cookie: 'pin_a', path: '/app', http_only: false });
  assert.equal(draft.groupChanged(full), true);
  draft.write(full, 'sticky_domain', 'app.example');
  draft.write(full, 'sticky_ttl_ms', '2592000000');
  draft.write(full, 'sticky_same_site', 'none');
  assert.deepEqual(built('full'), version.upstreams.full);
  assert.equal(draft.groupChanged(full), false);
  assert.deepEqual(built('on').sticky, { http_only: true });
  // Turned off, the group has no `sticky` and keeps what was typed; turned on again, it is as it was.
  draft.write(full, 'sticky', false);
  assert.equal(Object.hasOwn(built('full'), 'sticky'), false);
  assert.equal(draft.groupChanged(full), true);
  draft.write(full, 'sticky', true);
  assert.deepEqual(built('full'), version.upstreams.full);
  assert.equal(draft.groupChanged(full), false);
  // A key of the version that no field holds stays as it was, and a word of `same_site` that is none of the three is kept for the check to refuse.
  const kept = draftOf({ ...version, upstreams: { plain: { servers: [server], sticky: { cookie: 'a', later: 1, same_site: 'other' } } } });
  assert.deepEqual(kept.build().version.upstreams.plain.sticky, { cookie: 'a', later: 1, same_site: 'other' });
  // A version whose sticky sessions are not in the form of its fields is not edited.
  const odd = (sticky) => readableVersion({ ...version, upstreams: { plain: { servers: [server], sticky } } });
  assert.equal(odd({ cookie: 'a', ttl_ms: 1000, http_only: false }), true);
  for (const sticky of [null, 'x', [], { cookie: 7 }, { ttl_ms: '1000' }, { path: null }, { same_site: 1 }, { http_only: 'yes' }]) assert.equal(odd(sticky), false, JSON.stringify(sticky));
  forgetDraft();
});

test('a draft from a version and a new base leave the sites and the routes as the draft carried them', () => {
  const source = sampleVersion();
  source.routes.push({ path: '/other/', upstream: 'api' });
  const baseVersion = sampleVersion();
  const draft = new Draft({ base: FP, baseVersion, source, fromVersion: true });
  assert.equal(draft.changed, true);
  assert.deepEqual(draft.build().version.sites, source.sites);
  assert.deepEqual(draft.build().version.routes, source.routes);
  const newest = sampleVersion();
  newest.sites = [];
  draft.rebase(OTHER, newest);
  assert.equal(draft.base, OTHER);
  assert.equal(draft.baseVersion, newest);
  assert.deepEqual(draft.build().version.sites, source.sites);
  assert.deepEqual(draft.build().version.routes, source.routes);
});

test('a group named __proto__ is read and written like any other', () => {
  const server = { address: '127.0.0.1:1', weight: 1, max_fails: 1, fail_timeout_ms: 1, backup: false };
  const text = `{"sites":[],"upstreams":{"__proto__":{"servers":[${JSON.stringify(server)}]}},"routes":[{"upstream":"__proto__"}],"default_upstream":"__proto__"}`;
  const version = JSON.parse(text);
  const draft = draftOf(version);
  const [group] = draft.groups;
  assert.equal(group.name, '__proto__');
  assert.equal(draft.uses(group.cid).routes, 1);
  const built = draft.build();
  assert.equal(JSON.stringify(built.version), text);
  assert.equal(Object.getPrototypeOf(built.version.upstreams), Object.prototype);
  assert.equal(built.map.groups.get('__proto__').cid, group.cid);
});

test('a route and the default follow their group through a rename, and through a name that another group had for a while', () => {
  const version = { sites: [], upstreams: { a: sampleVersion().upstreams.app, b: sampleVersion().upstreams.app }, routes: [{ upstream: 'a' }, { upstream: 'b' }], default_upstream: 'b' };
  const passing = draftOf(version);
  passing.write(groupNamed(passing, 'a'), 'name', 'b');
  passing.write(passing.groups[0], 'name', 'bc');
  const renamed = passing.build().version;
  assert.deepEqual(renamed.routes.map((route) => route.upstream), ['bc', 'b']);
  assert.equal(renamed.default_upstream, 'b');
  const swapped = draftOf(version);
  const [a, b] = swapped.groups;
  swapped.write(a, 'name', 'x');
  swapped.write(b, 'name', 'a');
  swapped.write(a, 'name', 'b');
  const built = swapped.build().version;
  assert.deepEqual(built.routes.map((route) => route.upstream), ['b', 'a']);
  assert.equal(built.default_upstream, 'a');
  assert.deepEqual(Object.keys(built.upstreams).sort(), ['a', 'b']);
});

test('a group that a route or the default uses, and the last group, cannot be taken away', () => {
  const draft = draftOf(sampleVersion());
  const app = groupNamed(draft, 'app');
  const api = groupNamed(draft, 'api');
  // `app` is the route's and the default's.
  assert.equal(draft.mayRemove(app.cid), false);
  assert.equal(draft.removeGroup(app.cid), false);
  // `api` is used by neither, and goes.
  assert.equal(draft.removeGroup(api.cid), true);
  assert.equal(draft.groups.length, 1);
  // A group that is left alone is the last one, even with nothing using it.
  const lone = draftOf({ sites: [], upstreams: { z: sampleVersion().upstreams.app }, routes: [], default_upstream: '' });
  assert.equal(lone.mayRemove(lone.groups[0].cid), false);
});

test('what is not in its form is told at its field and nothing is built, and the first fault opens its panel', () => {
  setLanguage('ja');
  const draft = draftOf(sampleVersion());
  const [app, api] = draft.groups;
  draft.write(api.servers[1], 'weight', 'ten');
  draft.write(api.servers[0], 'max_fails', '1234567890');
  draft.write(api, 'name', 'app');
  draft.write(draft.access, 'deny_cidrs', '10.0.0.0/8\n\nnot-a-network');
  const { faults, version } = draft.build();
  assert.equal(version, undefined);
  const about = (field) => faults.find((one) => one.field === field);
  assert.equal(about('name').cid, api.cid);
  assert.equal(about('weight').cid, api.servers[1].cid);
  // Ten digits of a u32 are told as a number that is too long; nine go on to the check of the API.
  assert.equal(about('max_fails').cid, api.servers[0].cid);
  draft.write(api.servers[0], 'max_fails', '123456789');
  assert.equal(draft.build().faults.some((one) => one.field === 'max_fails'), false);
  // The line of the list is told from 1, counting the lines of the box.
  assert.match(String(about('deny_cidrs').words), /^3 行目/);
  draft.putFaults(faults);
  assert.equal(draft.firstFault('upstreams').cid, api.cid);
  assert.equal(draft.openPanels.upstreams, api.cid);
  assert.notEqual(draft.openPanels.upstreams, app.cid);
  // Writing the field takes its fault away, and leaves the others.
  draft.write(api, 'name', 'fine');
  assert.equal(draft.faults.some((one) => one.field === 'name'), false);
  assert.equal(draft.faults.length, faults.length - 1);
  setLanguage('en');
});

test('a place in a refusal is found in the request as it was sent', () => {
  setLanguage('ja');
  const draft = draftOf(sampleVersion());
  const [app, api] = draft.groups;
  draft.write(app, 'tls', true);
  draft.useFile(app, 'ca', { sha256: 'd'.repeat(64), text: 'pem', name: 'ca.pem', size: 3 });
  const { map } = draft.build();
  assert.deepEqual(locate('upstreams.api.servers[1].address', map), { screen: 'upstreams', panel: api.cid, cid: api.servers[1].cid, field: 'address' });
  assert.deepEqual(locate('upstreams.app', map), { screen: 'upstreams', panel: app.cid, cid: app.cid, field: 'name' });
  assert.deepEqual(locate('upstreams.app.engine', map), { screen: 'upstreams', panel: app.cid, cid: app.cid, field: 'engine' });
  for (const field of ['balance', 'hash_policy', 'hash_key']) assert.deepEqual(locate(`upstreams.api.${field}`, map), { screen: 'upstreams', panel: api.cid, cid: api.cid, field });
  // A refusal about the health check is told at the field that holds the key; the range of the status codes is told at its first field.
  for (const [key, field] of [['path', 'health_path'], ['host', 'health_host'], ['interval_ms', 'health_interval_ms'], ['timeout_ms', 'health_timeout_ms'], ['fails', 'health_fails'], ['passes', 'health_passes'], ['status', 'health_from']]) {
    assert.deepEqual(locate(`upstreams.api.health.${key}`, map), { screen: 'upstreams', panel: api.cid, cid: api.cid, field }, key);
  }
  assert.equal(locate('upstreams.api.health', map), null);
  assert.equal(locate('upstreams.api.health.other', map), null);
  // A refusal about the sticky sessions is told at the field that holds the key; `http_only` has no refusal of its own.
  for (const key of ['cookie', 'ttl_ms', 'path', 'domain', 'same_site']) {
    assert.deepEqual(locate(`upstreams.api.sticky.${key}`, map), { screen: 'upstreams', panel: api.cid, cid: api.cid, field: `sticky_${key}` }, key);
  }
  assert.equal(locate('upstreams.api.sticky', map), null);
  assert.equal(locate('upstreams.api.sticky.http_only', map), null);
  assert.deepEqual(locate('rate_limit.keys', map), { screen: 'policy', panel: null, cid: 'rate', field: 'keys' });
  assert.deepEqual(locate('files[0]', map), { screen: 'upstreams', panel: app.cid, cid: app.cid, field: 'ca' });
  assert.equal(locate('files[1]', map), null);
  // What the table does not hold, and a number past what the request held, goes to the band with the sentence alone.
  const sentence = lazy(() => 'refused');
  for (const at of ['routes[3].path', 'sites[64].name', 'sites[0].hosts[64]', 'routes[1024]', 'routes[0].rewrite', null]) {
    const told = faultAt(at, map, sentence);
    assert.equal(told.screen, null, String(at));
    assert.equal(String(told.words), 'refused', String(at));
  }
  // The name of a group is looked for only among the names that were sent: what every object has is no group.
  assert.equal(locate('upstreams.__proto__.servers[0].address', map), null);
  assert.equal(locate('upstreams.constructor', map), null);
  assert.equal(locate('upstreams.__proto__.engine', map), null);
  assert.equal(locate('upstreams.__proto__.hash_key', map), null);
  assert.equal(locate('upstreams.__proto__.health.path', map), null);
  assert.equal(locate('upstreams.__proto__.sticky.cookie', map), null);
  assert.equal(locate('upstreams.nothing.health.path', map), null);
  assert.equal(locate('upstreams.nothing.engine', map), null);
  // A line that was taken away after the request does not shift what the answer means.
  const kept = api.servers[1].cid;
  draft.removeServer(api, api.servers[0].cid);
  assert.equal(locate('upstreams.api.servers[1].address', map).cid, kept);
  setLanguage('en');
});

test('the answer of a check is put on no field when the draft has moved on since it was asked', () => {
  const draft = draftOf(sampleVersion());
  const asked = { revision: draft.revision, map: draft.build().map };
  const refused = new ApiError('refused', 400, 'a server port is 0', { at: 'upstreams.app.servers[0].address' });
  assert.equal(checkFinding(draft, asked, { answer: { version: OTHER }, error: null }, describeError).kind, 'passed');
  assert.equal(checkFinding(draft, asked, { answer: { version: FP }, error: null }, describeError).kind, 'same');
  // What a check says of the groups that a generation of detection inspects goes on to the confirmation, by name.
  assert.deepEqual(checkFinding(draft, asked, { answer: { version: OTHER, detect: [{ upstream: 'app', engine: 'coraza' }] }, error: null }, describeError).detect, ['app']);
  assert.deepEqual(checkFinding(draft, asked, { answer: { version: OTHER }, error: null }, describeError).detect, []);
  const finding = checkFinding(draft, asked, { answer: null, error: refused }, describeError);
  assert.equal(finding.kind, 'refused');
  assert.equal(finding.fault.field, 'address');
  draft.edited();
  assert.equal(checkFinding(draft, asked, { answer: { version: OTHER }, error: null }, describeError).kind, 'stale');
  assert.equal(checkFinding(draft, asked, { answer: null, error: refused }, describeError).kind, 'stale');
  assert.deepEqual(draft.faults, []);
  forgetDraft();
});

test('the size of a body stops it only past the limits of the admin process', () => {
  const frame = JSON.stringify({ version: '', files: [] }).length;
  const fits = { version: 'x'.repeat(BODY_MAX - frame), files: [] };
  assert.equal(bodySize(fits, null).tooLarge, false);
  assert.equal(bodySize({ version: `${fits.version}x`, files: [] }, null).tooLarge, true);
  // A body over the limit of the proxy in front is told and sent, for the page may be connected past the proxy.
  assert.deepEqual([bodySize(fits, BODY_MAX - 1).overProxy, bodySize(fits, BODY_MAX - 1).tooLarge], [true, false]);
  assert.equal(bodySize(fits, BODY_MAX).overProxy, false);
  assert.equal(bodySize({ version: '', files: Array(FILES_MAX).fill('') }, null).tooMany, false);
  assert.equal(bodySize({ version: '', files: Array(FILES_MAX + 1).fill('') }, null).tooMany, true);
});

test('a file of PEM is named by its text, with or without a byte order mark, and one that is not UTF-8 is refused', async () => {
  const text = '-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n';
  const bytes = new TextEncoder().encode(text);
  const marked = new Uint8Array([0xef, 0xbb, 0xbf, ...bytes]);
  const expected = createHash('sha256').update(text).digest('hex');
  assert.deepEqual(await pemFromBytes(bytes), { text, sha256: expected });
  assert.deepEqual(await pemFromBytes(marked), { text, sha256: expected });
  assert.equal(await pemFromBytes(new Uint8Array([0xff, 0xfe])), null);
  const draft = draftOf(sampleVersion());
  holdDraft(draft);
  const read = async () => bytes;
  const atLimit = await pickPem(draft, 'k', { name: 'ca.pem', size: PEM_MAX }, read);
  assert.equal(atLimit.pem.sha256, expected);
  assert.deepEqual(await pickPem(draft, 'k', { name: 'ca.pem', size: PEM_MAX + 1 }, read), { problem: 'size' });
  forgetDraft();
});

test('a reading that a new choice or the end of the draft has passed by is dropped, and buttons wait while files are read', async () => {
  const draft = draftOf(sampleVersion());
  holdDraft(draft);
  const key = caKey(draft.groups[0].cid);
  let finish;
  const slow = pickPem(draft, key, { name: 'old.pem', size: 3 }, () => new Promise((resolve) => (finish = resolve)));
  assert.equal(draft.reading, 1);
  const chosen = await pickPem(draft, key, { name: 'new.pem', size: 3 }, async () => new TextEncoder().encode('new'));
  assert.equal(chosen.pem.name, 'new.pem');
  finish(new TextEncoder().encode('old'));
  assert.equal(await slow, null);
  assert.equal(draft.reading, 0);
  // The draft is given up while a file is read.
  const dropped = pickPem(draft, key, { name: 'x.pem', size: 3 }, () => new Promise((resolve) => (finish = resolve)));
  forgetDraft();
  finish(new TextEncoder().encode('x'));
  assert.equal(await dropped, null);
});

test('only the files that the version names are sent, and a content chosen twice goes once', () => {
  const version = sampleVersion();
  delete version.upstreams.api.tls;
  const draft = draftOf(version);
  const [app, api] = draft.groups;
  const pem = { sha256: 'd'.repeat(64), text: 'pem', name: 'ca.pem', size: 3 };
  draft.write(app, 'tls', true);
  draft.useFile(app, 'ca', pem);
  draft.write(api, 'tls', true);
  draft.useFile(api, 'ca', pem);
  assert.equal(draft.files.size, 1);
  const twice = draft.build();
  assert.deepEqual(twice.files, ['pem']);
  // The file is told at the first field that chose it.
  assert.equal(twice.map.files[0].cid, app.cid);
  // A file that the version does not name stays in the draft and is not sent.
  draft.write(app, 'tls', false);
  draft.write(api, 'tls', false);
  assert.deepEqual(draft.build().files, []);
  assert.equal(draft.files.size, 1);
});

test('how a saving ended is told by what a read of the state finds', () => {
  const sent = { to: OTHER, revision: 3, prior: null };
  const mine = { kind: 'apply', actor: 'ann', from: FP, to: OTHER, started: 100, state: 'ended', result: 'applied' };
  const after = (job, current = OTHER, revision = 3) => settleSent({ sent, revision, current, job, user: 'ann', workingName: null });
  assert.equal(after(mine), 'took');
  assert.equal(after({ ...mine, result: 'refused' }, FP), 'failed');
  // No job to see: the state alone tells, and only for the same draft.
  assert.equal(after(null), 'took');
  assert.equal(after(null, OTHER, 4), 'failed');
  assert.equal(after(null, FP), 'failed');
  assert.equal(after({ ...mine, state: 'running', result: null }, FP), 'waits');
  assert.equal(settleSent({ sent, revision: 3, current: FP, job: null, user: 'ann', workingName: 'managed-apply' }), 'waits');
  // A job that was known before the saving was sent is not its job, even with the same version.
  const known = { kind: 'apply', actor: 'ann', to: OTHER, started: 100 };
  assert.equal(isOwnJob(mine, { ...sent, prior: known }, 'ann'), false);
  assert.equal(isOwnJob({ ...mine, started: 200 }, { ...sent, prior: known }, 'ann'), true);
  assert.equal(isOwnJob(mine, sent, 'bob'), false);
});

test('a draft with no change follows the selected version, one with changes stays and cannot be saved until it is told what to do', () => {
  const version = sampleVersion();
  assert.equal(syncDraft(FP, version, null), 'made');
  const draft = heldDraft();
  const cid = draft.groups[0].cid;
  // Reading the same version again keeps the numbers of the items.
  assert.equal(syncDraft(FP, version, null), 'same');
  assert.equal(heldDraft().groups[0].cid, cid);
  const newer = sampleVersion();
  assert.equal(syncDraft(OTHER, newer, null), 'made');
  const remade = heldDraft();
  assert.equal(remade.base, OTHER);
  remade.write(remade.groups[0], 'name', 'renamed');
  assert.equal(syncDraft(FP, version, null), 'moved');
  assert.equal(heldDraft(), remade);
  const screen = { busy: () => false, data: { state: { current: FP } } };
  assert.equal(EditScreen.prototype.maySave.call(screen, remade), false);
  assert.equal(EditScreen.prototype.moved.call(screen, remade), true);
  // A new base takes in the selected version; the draft keeps what it holds.
  const held = remade.groups.map((group) => group.name);
  remade.rebase(FP, version);
  assert.equal(remade.base, FP);
  assert.deepEqual(remade.groups.map((group) => group.name), held);
  assert.equal(EditScreen.prototype.maySave.call(screen, remade), true);
  // A base that holds what the draft builds leaves nothing to save, and the page no longer asks before it goes away.
  remade.rebase(OTHER, remade.build().version);
  assert.deepEqual([remade.changed, beforeunload.size], [false, 0]);
  forgetDraft();
});

test('forgetting the draft says whether it held changes, and the page asks before it goes away only while it does', () => {
  assert.equal(forgetDraft(), false);
  const draft = draftOf(sampleVersion());
  holdDraft(draft);
  assert.equal(beforeunload.size, 0);
  assert.equal(forgetDraft(), false);
  holdDraft(draft);
  draft.write(draft.groups[0], 'name', 'renamed');
  assert.equal(beforeunload.size, 1);
  assert.equal(forgetDraft(), true);
  assert.equal(beforeunload.size, 0);
  assert.equal(heldDraft(), null);
});

test('a draft holds a change only while the version it builds is not its base, and a field that is not in its form is one', () => {
  // A part turned on and off again builds the base, though something was typed.
  const draft = draftOf(sampleVersion());
  draft.write(draft.rate, 'on', true);
  assert.equal(draft.changed, true);
  draft.write(draft.rate, 'on', false);
  assert.deepEqual([draft.revised, draft.changed], [true, false]);
  // A number typed and typed back is no change, and what is not a number is one.
  const limited = draftOf({ ...sampleVersion(), rate_limit: { rate: 10, burst: 5, keys: 2048 } });
  limited.write(limited.rate, 'rate', '11');
  assert.equal(limited.changed, true);
  limited.write(limited.rate, 'rate', '10');
  assert.equal(limited.changed, false);
  limited.write(limited.rate, 'rate', 'ten');
  assert.equal(limited.changed, true);
  // A draft made from a version with the content of the base holds no change (one with other content does, see above).
  assert.equal(new Draft({ base: FP, baseVersion: sampleVersion(), source: sampleVersion(), fromVersion: true }).changed, false);
  // A draft that was typed in and typed back is not made again for a new selected version.
  assert.equal(syncDraft(FP, sampleVersion(), null), 'made');
  const typed = heldDraft();
  typed.write(typed.groups[0], 'name', 'renamed');
  typed.write(typed.groups[0], 'name', 'app');
  assert.equal(typed.changed, false);
  assert.equal(syncDraft(OTHER, sampleVersion(), null), 'moved');
  assert.equal(heldDraft(), typed);
  assert.equal(forgetDraft(), false);
});

test('an edit keeps the session alive at most once in 30 seconds, and a time without edits asks for nothing', () => {
  mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  let asked = 0;
  const draft = draftOf(sampleVersion(), {
    session: () => {
      asked += 1;
      return Promise.resolve({});
    },
  });
  holdDraft(draft);
  draft.edited();
  assert.equal(asked, 0);
  mock.timers.tick(29_999);
  draft.edited();
  assert.equal(asked, 0);
  mock.timers.tick(1);
  draft.edited();
  assert.equal(asked, 1);
  mock.timers.tick(60_000);
  assert.equal(asked, 1);
  draft.edited();
  assert.equal(asked, 2);
  forgetDraft();
  mock.timers.reset();
});

test('the lines of what a change does name the items and no value, and the order of the keys is no change', () => {
  const before = sampleVersion();
  const reordered = JSON.parse(JSON.stringify(before));
  const { servers, tls } = reordered.upstreams.api;
  reordered.upstreams.api = { tls, servers };
  reordered.routes[0] = { rewrite: reordered.routes[0].rewrite, upstream: 'app', path: '/' };
  assert.deepEqual(changesBetween(before, reordered), []);
  const after = JSON.parse(JSON.stringify(before));
  after.routes[0].rewrite.request_headers.set[0].value = 'ANOTHER-SECRET';
  after.upstreams.renamed = after.upstreams.api;
  delete after.upstreams.api;
  after.default_upstream = 'renamed';
  delete after.access;
  const lines = changesBetween(before, after);
  assert.deepEqual(lines.map((line) => [line.area, line.action, line.label]), [
    ['upstream', 'remove', 'api'],
    ['upstream', 'add', 'renamed'],
    ['default', 'change', ''],
    ['access', 'remove', ''],
    ['route', 'change', '* /'],
  ]);
  assert.doesNotMatch(JSON.stringify(lines), /SECRET/);
});

test('a path and a regular expression of the same text are two routes, and a regular expression is told with ~', () => {
  const before = sampleVersion();
  before.routes = [{ host: 'a.example', path: '/a', upstream: 'app' }, { path_regex: '^/b', upstream: 'app' }];
  const after = JSON.parse(JSON.stringify(before));
  after.routes[0] = { host: 'a.example', path_regex: '/a', upstream: 'app' };
  after.routes[1].priority = 3;
  assert.deepEqual(changesBetween(before, after).map((line) => [line.area, line.action, line.label]), [
    ['route', 'remove', 'a.example /a'],
    ['route', 'change', '* ~ ^/b'],
    ['route', 'add', 'a.example ~ /a'],
  ]);
});

test('the engine of a group is a line of its own: the engine that inspects it changes, or only how it is written, and the group is not told twice', () => {
  const before = sampleVersion();
  const change = (edit, name = 'coraza') => {
    const after = JSON.parse(JSON.stringify(before));
    edit(after.upstreams);
    return changesBetween(before, after, name).map((line) => [line.area, line.action, line.label]);
  };
  assert.deepEqual(change((groups) => (groups.app.engine = 'modsecurity')), [['engine', 'change', 'app']]);
  // The engine that is written is the one that the default is: what changes is the writing, which matters when the default is changed.
  assert.deepEqual(change((groups) => (groups.app.engine = 'coraza')), [['engine_key', 'change', 'app']]);
  assert.deepEqual(change((groups) => (groups.app.engine = 'coraza'), 'modsecurity'), [['engine', 'change', 'app']]);
  assert.deepEqual(change((groups) => (groups.app.engine = 'modsecurity'), 'modsecurity'), [['engine_key', 'change', 'app']]);
  // When it is not known which engine is the default, every change of the writing is told as a change of the engine.
  assert.deepEqual(change((groups) => (groups.app.engine = 'coraza'), null), [['engine', 'change', 'app']]);
  // What else changes in the group is one line, and the engine another.
  assert.deepEqual(
    change((groups) => {
      groups.app.engine = 'modsecurity';
      groups.app.servers[0].weight = 2;
    }),
    [['upstream', 'change', 'app'], ['engine', 'change', 'app']],
  );
  assert.deepEqual(change(() => {}), []);
});

test('a reading that fails ends like any other, so that the buttons that wait for it come back', async () => {
  const draft = draftOf(sampleVersion());
  holdDraft(draft);
  const key = caKey(draft.groups[0].cid);
  const file = { name: 'ca.pem', size: 3 };
  const failedRead = await pickPem(draft, key, file, async () => {
    throw new Error('the file is gone');
  });
  assert.deepEqual(failedRead, { problem: 'read' });
  assert.equal(draft.reading, 0);
  const digest = mock.method(globalThis.crypto.subtle, 'digest', async () => {
    throw new Error('no digest');
  });
  const failedDigest = await pickPem(draft, key, file, async () => new TextEncoder().encode('pem'));
  digest.mock.restore();
  assert.deepEqual(failedDigest, { problem: 'read' });
  assert.equal(draft.reading, 0);
  forgetDraft();
});

test('a version whose lists are not lists of objects is not edited', () => {
  assert.equal(readableVersion(sampleVersion()), true);
  assert.equal(readableVersion({ ...sampleVersion(), sites: ['main'] }), false);
  assert.equal(readableVersion({ ...sampleVersion(), routes: [null] }), false);
  assert.equal(readableVersion(null), false);
});

test('a saving that a read finds ended is taken off the draft, whichever screen read it', () => {
  const job = { kind: 'apply', actor: 'ann', from: FP, to: OTHER, started: 100, state: 'ended', result: 'applied' };
  const sent = { to: OTHER, revision: 0, prior: null };
  const heldWith = () => {
    const draft = draftOf(sampleVersion());
    draft.sent = { ...sent };
    holdDraft(draft);
    return draft;
  };
  assert.equal(settleSaving({ current: OTHER, job: null }, 'ann', null), 'none');
  heldWith();
  assert.equal(settleSaving({ current: OTHER, job }, 'ann', null), 'seen');
  assert.equal(heldDraft(), null);
  heldWith();
  assert.equal(settleSaving({ current: OTHER, job: null }, 'ann', null), 'unseen');
  assert.equal(heldDraft(), null);
  const refused = heldWith();
  assert.equal(settleSaving({ current: FP, job: { ...job, result: 'refused' } }, 'ann', null), 'failed');
  assert.equal(heldDraft(), refused);
  assert.equal(refused.sent, null);
  const running = heldWith();
  assert.equal(settleSaving({ current: FP, job: { ...job, state: 'running' } }, 'ann', null), 'waits');
  assert.notEqual(running.sent, null);
  forgetDraft();
});

test('a read that began before a saving left no longer counts, and leaves the button that reads again free', async () => {
  let finish;
  let followed = 0;
  const screen = {
    alive: true,
    reads: 0,
    loading: false,
    data: null,
    error: null,
    read: () => new Promise((resolve) => (finish = resolve)),
    showRunning() {},
    drawBody() {},
    afterLoad() {},
    follow() {
      followed += 1;
    },
  };
  const load = Screen.prototype.load.call(screen);
  assert.equal(screen.loading, true);
  const draft = draftOf(sampleVersion());
  EditScreen.prototype.noteSending.call(screen, draft, { to: OTHER }, null);
  assert.deepEqual(draft.sent, { to: OTHER, revision: 0, prior: null });
  assert.equal(screen.loading, false);
  finish({ state: { managed: true, current: FP, job: null } });
  await load;
  assert.equal(followed, 0);
  assert.equal(screen.data, null);
  assert.notEqual(draft.sent, null);
});

test('saving and checking are off in each state that holds them, and a saving runs only while it is this user\'s', () => {
  const draft = draftOf(sampleVersion());
  holdDraft(draft);
  const free = { busy: () => false, locked: () => false, data: { state: { current: FP } } };
  const maySave = (screen) => EditScreen.prototype.maySave.call(screen, draft);
  const mayCheck = (screen) => EditScreen.prototype.mayCheck.call(screen, draft);
  assert.equal(maySave(free), false);
  draft.write(draft.groups[0], 'name', 'renamed');
  assert.equal(maySave(free), true);
  assert.equal(maySave({ ...free, busy: () => true }), false);
  assert.equal(maySave({ ...free, data: { state: { current: OTHER } } }), false);
  assert.equal(mayCheck(free), true);
  assert.equal(mayCheck({ ...free, locked: () => true }), false);
  draft.setChecking(true);
  assert.deepEqual([maySave(free), mayCheck(free)], [false, false]);
  draft.setChecking(false);
  const mark = draft.startReading('k');
  assert.deepEqual([maySave(free), mayCheck(free)], [false, false]);
  draft.endReading('k', mark);
  assert.deepEqual([maySave(free), mayCheck(free)], [true, true]);
  const job = { kind: 'apply', actor: 'ann', from: FP, to: OTHER, started: 5, state: 'running' };
  const runs = (workingName, watching, seen) => savingRuns({ workingName, watching, job: seen, user: 'ann' });
  assert.equal(runs('managed-apply', false, null), true);
  assert.equal(runs(null, true, job), false);
  draft.sent = { to: OTHER, revision: draft.revision, prior: null };
  assert.equal(runs(null, true, job), true);
  assert.equal(runs(null, false, job), false);
  assert.equal(runs(null, true, { ...job, actor: 'bob' }), false);
  assert.equal(runs('managed-activate', false, null), false);
  forgetDraft();
});

test('what is hidden or about the old base is told no more', () => {
  const draft = draftOf(sampleVersion());
  const words = lazy(() => 'wrong');
  draft.putFaults([barFaultOf(words), { screen: 'policy', panel: null, cid: 'rate', field: 'keys', words }, { screen: 'policy', panel: null, cid: 'access', field: 'deny_cidrs', words }]);
  draft.clearFaultsOf('rate');
  assert.deepEqual(draft.faults.map((one) => one.cid), [null, 'access']);
  draft.rebase(OTHER, sampleVersion());
  assert.deepEqual(draft.faults.map((one) => one.cid), ['access']);
  // A fault of a field takes the place of the one before it.
  draft.putFault({ screen: 'policy', panel: null, cid: 'access', field: 'deny_cidrs', words: lazy(() => 'newer') });
  assert.equal(draft.faults.length, 1);
  assert.equal(String(draft.faults[0].words), 'newer');
});

/** A version with what the forms of the sites and of the routes read: a site of files beside the site of `sampleVersion`, and routes with nested parts, some empty. */
function routedVersion() {
  const version = sampleVersion();
  version.sites.push({ name: 'files', hosts: ['b.example', '*.c.example'], certificate: { chain: 'e'.repeat(64), key: 'f'.repeat(64) } });
  version.routes = [
    {
      host: 'a.example',
      path: '/app/',
      upstream: 'app',
      access: { deny_cidrs: [] },
      stream: { idle_ms: 5, total_ms: 9, websocket: true },
      max_body: 0,
      records: 'security',
      capture: 'judged',
      rewrite: { host: 'b.internal', query: { remove: ['x'], set: [{ name: 'a', value: '' }] }, request_headers: {}, response_headers: { add: [{ name: 'X-A', value: 'a:b=c' }] } },
    },
    { path: '/', upstream: 'api' },
    { upstream: 'app', rewrite: {} },
  ];
  return version;
}

test('a site and a route whose form was opened build back to what the version held, and opening a form is no edit', () => {
  const version = routedVersion();
  const draft = draftOf(version);
  assert.deepEqual(draft.build().version, version);
  holdDraft(draft);
  let told = 0;
  const stop = watchDraft(() => {
    told += 1;
  });
  for (const route of draft.routes) draft.routeForm(route);
  stop();
  assert.equal(told, 0);
  assert.equal(draft.revision, 0);
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.routes.some((route) => draft.routeChanged(route)), false);
  // A form is made once, and a route with no form has not changed.
  const [first] = draft.routes;
  assert.equal(draft.routeForm(first), first.form);
  draft.write(first.form, 'host', 'c.example');
  assert.equal(draft.routeChanged(first), true);
  assert.equal(draft.routeChanged({ form: null }), false);
  forgetDraft();
});

test('a part of a rewrite that the version did not write is written only when it holds something', () => {
  const draft = draftOf(routedVersion());
  const route = draft.routes[1];
  const form = draft.routeForm(route);
  draft.write(form.query, 'set', 'a=b');
  assert.deepEqual(draft.build().version.routes[1], { path: '/', upstream: 'api', rewrite: { query: { set: [{ name: 'a', value: 'b' }] } } });
  draft.write(form.query, 'set', '');
  assert.deepEqual(draft.build().version.routes[1], { path: '/', upstream: 'api' });
  // A max body left empty is not written, and 0 is written.
  draft.write(form, 'max_body', '0');
  assert.equal(draft.build().version.routes[1].max_body, 0);
  draft.write(form, 'max_body', ' ');
  assert.equal(Object.hasOwn(draft.build().version.routes[1], 'max_body'), false);
});

test('a line of a rewrite is cut at its first separator, and is written back as it was read', () => {
  const version = sampleVersion();
  version.routes = [{ upstream: 'app', rewrite: { query: { add: [{ name: 'q', value: '' }] }, response_headers: { set: [{ name: 'X', value: 'a:b=c' }, { name: 'Empty', value: '' }] } } }];
  const draft = draftOf(version);
  const form = draft.routeForm(draft.routes[0]);
  assert.equal(form.query.add, 'q=');
  assert.equal(form.response_headers.set, 'X: a:b=c\nEmpty:');
  assert.deepEqual(draft.build().version, version);
  assert.deepEqual(queryPair('a=b=c'), { name: 'a', value: 'b=c' });
  assert.deepEqual(headerPair('X : a:b '), { name: 'X', value: 'a:b' });
  assert.equal(queryPair('nothing'), null);
  assert.equal(headerPair(': no name'), null);
});

test('a line with no separator is told by its line, a route with no group and a stream without its numbers are told at their fields', () => {
  setLanguage('ja');
  const draft = draftOf(routedVersion());
  const route = draft.routes[2];
  const form = draft.routeForm(route);
  draft.write(form.query, 'set', 'ok=1\n\nnothing');
  draft.write(form.stream, 'on', true);
  route.ref = { text: '' };
  const { faults, version } = draft.build();
  assert.equal(version, undefined);
  const about = (cid, field) => faults.find((one) => one.cid === cid && one.field === field);
  assert.match(String(about(form.query.cid, 'set').words), /^3 行目/);
  assert.equal(about(form.query.cid, 'set').panel, route.cid);
  assert.equal(about(form.stream.cid, 'idle_ms').panel, route.cid);
  assert.equal(about(route.cid, 'upstream').screen, 'routes');
  setLanguage('en');
});

test('a part of a route takes away what was told about the part as a whole when it is written to', () => {
  const draft = draftOf(routedVersion());
  const route = draft.routes[0];
  const form = draft.routeForm(route);
  for (const [part, field] of [[form.query, 'remove'], [form.response_headers, 'add'], [form.access, 'deny_cidrs'], [form.stream, 'idle_ms']]) {
    draft.putFault({ screen: 'routes', panel: route.cid, cid: part.cid, field: 'notice', words: lazy(() => 'wrong') });
    assert.equal(draft.faults.length, 1);
    draft.write(part, field, part[field]);
    assert.equal(draft.faults.length, 0);
  }
});

test('the capture of a route is written as it is chosen, and left unset it is not written', () => {
  const draft = draftOf(routedVersion());
  const [first, second] = draft.routes;
  assert.equal(draft.routeForm(first).capture, 'judged');
  assert.equal(draft.routeForm(second).capture, '');
  draft.write(draft.routeForm(second), 'capture', 'off');
  assert.equal(draft.build().version.routes[1].capture, 'off');
  draft.write(draft.routeForm(second), 'capture', 'judged');
  assert.equal(draft.build().version.routes[1].capture, 'judged');
  draft.write(draft.routeForm(second), 'capture', '');
  assert.equal(Object.hasOwn(draft.build().version.routes[1], 'capture'), false);
  draft.write(draft.routeForm(first), 'capture', '');
  assert.equal(Object.hasOwn(draft.build().version.routes[0], 'capture'), false);
  // The list tells the capture of a route as one of its settings.
  assert.deepEqual(routeTags({ capture: 'off' }), ['capture']);
  assert.deepEqual(routeTags({ records: 'security', capture: 'judged' }), ['records', 'capture']);
  assert.deepEqual(routeTags({}), []);
});

test('the response inspection of a route is written as it is chosen, and left unset it is not written', () => {
  const draft = draftOf(routedVersion());
  const [first, second] = draft.routes;
  assert.equal(draft.routeForm(first).inspect_response, '');
  for (const word of ['off', 'block', 'detect']) {
    draft.write(draft.routeForm(second), 'inspect_response', word);
    assert.equal(draft.build().version.routes[1].inspect_response, word);
  }
  draft.write(draft.routeForm(second), 'inspect_response', '');
  assert.equal(Object.hasOwn(draft.build().version.routes[1], 'inspect_response'), false);
  // The list tells it as one of the settings of a route.
  assert.deepEqual(routeTags({ inspect_response: 'detect' }), ['inspect_response']);
  assert.deepEqual(routeTags({ capture: 'off', inspect_response: 'block' }), ['capture', 'inspect_response']);
  // A route of a version that has it is read, and one that has it as another type is not.
  const routeWith = (more) => ({ ...sampleVersion(), routes: [{ upstream: 'app', ...more }] });
  assert.equal(readableVersion(routeWith({ inspect_response: 'block' })), true);
  assert.equal(readableVersion(routeWith({ inspect_response: 1 })), false);
});

test('the path of a route is written as a path or as a regular expression by its choice, and a priority left empty is not written', () => {
  const version = sampleVersion();
  version.routes = [
    { path_regex: '^/api/[0-9]+$', priority: -5, upstream: 'app' },
    { path: '/static/', upstream: 'api' },
  ];
  const draft = draftOf(version);
  assert.deepEqual(draft.build().version, version);
  const [first, second] = draft.routes;
  // The regular expression is in the one field of the path, and the choice is on.
  const form = draft.routeForm(first);
  assert.deepEqual([form.path, form.regex, form.priority], ['^/api/[0-9]+$', true, '-5']);
  assert.deepEqual(draft.build().version, version);
  // Turned off, the same text is written as `path` and `path_regex` is left out; turned on, it goes back.
  draft.setRouteRegex(first, false);
  assert.deepEqual(draft.build().version.routes[0], { path: '^/api/[0-9]+$', priority: -5, upstream: 'app' });
  draft.setRouteRegex(first, true);
  assert.deepEqual(draft.build().version.routes[0], version.routes[0]);
  const other = draft.routeForm(second);
  assert.deepEqual([other.path, other.regex, other.priority], ['/static/', false, '']);
  draft.setRouteRegex(second, true);
  assert.deepEqual(draft.build().version.routes[1], { path_regex: '/static/', upstream: 'api' });
  // An empty priority leaves the key out, 0 is written when it is typed, and what is no whole number is told at its field.
  draft.write(form, 'priority', ' ');
  assert.equal(Object.hasOwn(draft.build().version.routes[0], 'priority'), false);
  draft.write(form, 'priority', '0');
  assert.equal(draft.build().version.routes[0].priority, 0);
  draft.write(form, 'priority', '1.5');
  assert.deepEqual(draft.build().faults.map((one) => [one.cid, one.field]), [[first.cid, 'priority']]);
  // A change of the choice takes away what was told of the path and of the parts that a regular expression cannot have.
  const told = (cid, field) => ({ screen: 'routes', panel: first.cid, cid, field, words: lazy(() => 'wrong') });
  draft.putFaults([told(first.cid, 'path'), told(form.access.cid, 'notice'), told(first.cid, 'rewrite_path'), told(first.cid, 'host')]);
  draft.setRouteRegex(first, false);
  assert.deepEqual(draft.faults.map((one) => one.field), ['host']);
});

test('the first fault of a screen opens the panel of that screen alone', () => {
  const draft = draftOf(routedVersion());
  const words = lazy(() => 'wrong');
  draft.putFaults([{ screen: 'routes', panel: 77, cid: 77, field: 'host', words }]);
  assert.equal(draft.firstFault('routes').panel, 77);
  assert.deepEqual(draft.openPanels, { upstreams: null, sites: null, routes: 77, policy: null });
});

const pemOf = (sha) => ({ sha256: sha.repeat(64), text: `text-of-${sha}`, name: 'file.pem', size: 3 });

test('a file that no field names is let go, one that a field still names stays, and a certificate is written whole for its kind', () => {
  const version = routedVersion();
  const draft = draftOf(version);
  holdDraft(draft);
  const api = groupNamed(draft, 'api');
  // A file chosen in the place of another; and a group taken away with its file. The file of a group with TLS turned off stays (see above).
  draft.useFile(api, 'ca', pemOf('1'));
  draft.useFile(api, 'ca', pemOf('2'));
  assert.deepEqual([...draft.files.keys()], ['2'.repeat(64)]);
  // The route that uses `api` is taken away from the version, so the group can be.
  draft.routes = draft.routes.filter((route) => route.ref.cid !== api.cid);
  assert.equal(draft.removeGroup(api.cid), true);
  assert.equal(draft.files.size, 0);
  const [, one] = draft.sites;
  // A second site with the same key: taking one away leaves the file with the other.
  const other = { ...one, cid: 9999, name: 'other' };
  draft.sites.push(other);
  draft.useFile(one, 'key', pemOf('3'));
  draft.useFile(other, 'key', pemOf('3'));
  draft.removeSite(other.cid);
  assert.deepEqual([...draft.files.keys()], ['3'.repeat(64)]);
  // To ACME: the key goes from the draft, and what is being read for the field no longer counts. The certificate is `{acme}` alone.
  const mark = draft.startReading(siteFileKey(one.cid, 'key'));
  draft.setSiteKind(one, 'acme');
  assert.equal(draft.files.size, 0);
  assert.equal(draft.endReading(siteFileKey(one.cid, 'key'), mark), false);
  assert.equal(draft.reading, 0);
  draft.write(one, 'renew_before_days', '7');
  assert.deepEqual(draft.build().version.sites[1].certificate, { acme: { renew_before_days: 7 } });
  // Back to files: the names of the version it was read from, and no reading of the fields counts.
  draft.setSiteKind(one, 'file');
  assert.deepEqual(draft.build().version.sites[1].certificate, version.sites[1].certificate);
  // The file sent for a chain and a key is told at its field.
  draft.useFile(one, 'chain', pemOf('4'));
  const built = draft.build();
  assert.deepEqual(built.files, ['text-of-4']);
  assert.deepEqual(built.map.files[0], { screen: 'sites', panel: one.cid, cid: one.cid, field: 'chain' });
  // What the other kind of certificate held does not count as a change once the site is back on its own kind.
  assert.equal(draft.siteChanged(one), true);
  draft.useFile(one, 'chain', { ...pemOf('4'), sha256: version.sites[1].certificate.chain });
  assert.equal(one.renew_before_days, '7');
  assert.equal(draft.siteChanged(one), false);
  // The key of a site read as ACME, once it is of files, has to be chosen.
  const [acme] = draft.sites;
  draft.setSiteKind(acme, 'file');
  const missing = draft.build().faults.filter((fault) => fault.cid === acme.cid).map((fault) => fault.field);
  assert.deepEqual(missing, ['chain', 'key']);
  forgetDraft();
});

test('a version whose sites and routes are not in their forms is not edited', () => {
  const site = (more) => ({ ...sampleVersion(), sites: [{ name: 'x', hosts: ['a.example'], certificate: { acme: {} }, ...more }] });
  assert.equal(readableVersion(site({})), true);
  assert.equal(readableVersion(site({ hosts: 'a.example' })), false);
  assert.equal(readableVersion(site({ certificate: { acme: {}, chain: 'c', key: 'k' } })), false);
  assert.equal(readableVersion(site({ certificate: { chain: 'c' } })), false);
  const route = (more) => ({ ...sampleVersion(), routes: [{ upstream: 'app', ...more }] });
  assert.equal(readableVersion(route({})), true);
  assert.equal(readableVersion(route({ upstream: 1 })), false);
  assert.equal(readableVersion(route({ host: 7 })), false);
  assert.equal(readableVersion(route({ max_body: '7' })), false);
  assert.equal(readableVersion(route({ capture: 'judged' })), true);
  assert.equal(readableVersion(route({ capture: 1 })), false);
  assert.equal(readableVersion(route({ path_regex: '^/a', priority: -3 })), true);
  assert.equal(readableVersion(route({ path_regex: 7 })), false);
  assert.equal(readableVersion(route({ priority: '1' })), false);
  assert.equal(readableVersion(route({ access: { deny_cidrs: 'x' } })), false);
  assert.equal(readableVersion(route({ stream: { idle_ms: 1, total_ms: '2', websocket: true } })), false);
  assert.equal(readableVersion(route({ rewrite: { query: { set: ['a=b'] } } })), false);
  assert.equal(readableVersion({ ...sampleVersion(), host_policies: [{ name: 'x', hosts: 'a.example', access: {} }] }), false);
});

test('what was read of a file is wiped once it has served, on the way out of a refusal as well', async () => {
  const draft = draftOf(sampleVersion());
  holdDraft(draft);
  const good = new TextEncoder().encode('pem');
  assert.equal((await pickPem(draft, 'a', { name: 'a.pem', size: 3 }, async () => good)).pem.text, 'pem');
  assert.deepEqual([...good], [0, 0, 0]);
  const bad = new Uint8Array([0xff, 0xfe]);
  assert.deepEqual(await pickPem(draft, 'b', { name: 'b.pem', size: 2 }, async () => bad), { problem: 'utf8' });
  assert.deepEqual([...bad], [0, 0]);
  forgetDraft();
});

test('a fault of a field in a closed part opens the part before the focus goes there', () => {
  const part = { open: false };
  let focused = false;
  const box = { control: { focus: () => { assert.equal(part.open, true); focused = true; } } };
  const screen = { places: new Map(), faultsShown: null, showFaults() {}, placeField: EditScreen.prototype.placeField, openFault: EditScreen.prototype.openFault };
  screen.placeField(5, 'remove', box, part);
  screen.openFault({ cid: 5, field: 'remove' }, null);
  assert.equal(focused, true);
});

test('what the configuration file says of ACME, the records, the capture, the inspector of ModSecurity and the host of the admin route is read when it can be', async () => {
  const reading = (call) => Screen.prototype.readFile.call({ ctx: { api: { call } } });
  const read = await reading(async () => ({ sha256: FP, acme: { directory: 'x' }, admin: { route: { host: 'admin.example' } }, kernel: { engines: { modsecurity: { inspector: true } } } }));
  assert.deepEqual([read.acme, read.records, read.capture, read.adminHost, read.modsecurity], [true, false, false, 'admin.example', true]);
  assert.equal((await reading(async () => ({ sha256: FP, capture: { dir: '/x' } }))).capture, true);
  assert.equal((await reading(async () => ({ sha256: FP, kernel: { inspector: true } }))).modsecurity, false);
  const refused = await reading(async () => {
    throw new Error('gone');
  });
  assert.deepEqual([refused.acme, refused.records, refused.capture, refused.adminHost, refused.modsecurity], [null, null, null, null, null]);
});

test('a refusal about a site or a route is found at its field, at the note of its part, or at its panel', () => {
  setLanguage('ja');
  const version = routedVersion();
  const draft = draftOf(version);
  const [first, second] = draft.sites;
  draft.write(second, 'hosts', '\nb.example\n\n*.c.example');
  const { map } = draft.build();
  const sentence = lazy(() => 'refused');
  assert.deepEqual(locate('sites', map), { screen: 'sites', panel: null, cid: 'sites', field: 'notice' });
  assert.deepEqual(locate('sites[0]', map), { screen: 'sites', panel: first.cid, cid: first.cid, field: 'notice' });
  assert.deepEqual(locate('sites[1].certificate.key', map), { screen: 'sites', panel: second.cid, cid: second.cid, field: 'key' });
  assert.deepEqual(locate('sites[1].certificate.acme', map), { screen: 'sites', panel: second.cid, cid: second.cid, field: 'renew_before_days' });
  // The number is of the hosts that were sent, and the line of the box is what the user sees: blank lines are counted there.
  const line = faultAt('sites[1].hosts[1]', map, sentence);
  assert.deepEqual([line.field, line.panel], ['hosts', second.cid]);
  assert.equal(String(line.words), '4 行目: refused');
  assert.deepEqual([...map.sites[1].hostLines], [2, 4]);
  const [route] = draft.routes;
  assert.deepEqual(locate('routes[0]', map), { screen: 'routes', panel: route.cid, cid: route.cid, field: 'notice' });
  assert.deepEqual(locate('routes[0].host', map), { screen: 'routes', panel: route.cid, cid: route.cid, field: 'host' });
  assert.deepEqual(locate('routes[0].rewrite.path', map), { screen: 'routes', panel: route.cid, cid: route.cid, field: 'rewrite_path' });
  // The regular expression is typed in the field of the path.
  assert.deepEqual(locate('routes[0].path_regex', map), { screen: 'routes', panel: route.cid, cid: route.cid, field: 'path' });
  assert.deepEqual(locate('routes[0].priority', map), { screen: 'routes', panel: route.cid, cid: route.cid, field: 'priority' });
  assert.deepEqual(locate('routes[0].capture', map), { screen: 'routes', panel: route.cid, cid: route.cid, field: 'capture' });
  assert.deepEqual(locate('routes[0].rewrite.query', map), { screen: 'routes', panel: route.cid, cid: `${route.cid}.query`, field: 'notice' });
  assert.deepEqual(locate('routes[0].access', map), { screen: 'routes', panel: route.cid, cid: `${route.cid}.access`, field: 'notice' });
  assert.deepEqual(locate('routes[0].stream', map), { screen: 'routes', panel: route.cid, cid: `${route.cid}.stream`, field: 'notice' });
  setLanguage('en');
});

test('a new site needs its files, a new route its group, and neither gets a key it does not need', () => {
  setLanguage('ja');
  const draft = draftOf(routedVersion());
  const site = draft.addSite();
  const route = draft.addRoute();
  assert.equal(draft.openPanels.sites, site.cid);
  assert.equal(draft.openPanels.routes, route.cid);
  const { faults } = draft.build();
  assert.deepEqual(faults.filter((one) => one.cid === site.cid).map((one) => one.field).sort(), ['chain', 'hosts', 'key', 'name']);
  assert.deepEqual(faults.filter((one) => one.cid === route.cid).map((one) => one.field), ['upstream']);
  // Once it is filled in, the new route is written with its keys and no others.
  draft.setRouteUpstream(route, draft.groups[0].cid);
  draft.writeRoute(route, route.form, 'path', '/new/');
  draft.write(site, 'name', 'next');
  draft.write(site, 'hosts', 'n.example');
  draft.useFile(site, 'chain', pemOf('5'));
  draft.useFile(site, 'key', pemOf('6'));
  const built = draft.build();
  assert.deepEqual(built.version.routes.at(-1), { upstream: draft.groups[0].name, path: '/new/' });
  assert.deepEqual(built.version.sites.at(-1), { name: 'next', hosts: ['n.example'], certificate: { chain: '5'.repeat(64), key: '6'.repeat(64) } });
  assert.deepEqual(built.files, ['text-of-5', 'text-of-6']);
  // A route taken away goes with what was told of it, and the list is told that it changed.
  const seen = draft.routeList;
  draft.putFault({ screen: 'routes', panel: route.cid, cid: route.cid, field: 'path', words: lazy(() => 'wrong') });
  draft.removeRoute(route.cid);
  assert.deepEqual(draft.faults, []);
  assert.equal(draft.openPanels.routes, null);
  assert.equal(draft.routeList > seen, true);
  setLanguage('en');
});

test('a confirmation counts the sites that need a new certificate by the set of their hosts', () => {
  const acme = (name, hosts) => ({ name, hosts, certificate: { acme: { renew_before_days: 30 } } });
  const files = (name, hosts) => ({ name, hosts, certificate: { chain: 'e'.repeat(64), key: 'f'.repeat(64) } });
  const before = { sites: [acme('a', ['a.example', 'b.example']), files('f', ['f.example'])] };
  const count = (sites) => sitesToIssue(before, { sites });
  // A new order of the hosts and a new name need nothing.
  assert.equal(count([acme('renamed', ['b.example', 'a.example']), files('f', ['f.example'])]), 0);
  // A new site, a host added or taken away, and a site that used files need one each.
  assert.equal(count([acme('a', ['a.example', 'b.example']), files('f', ['f.example']), acme('new', ['n.example'])]), 1);
  assert.equal(count([acme('a', ['a.example', 'b.example', 'c.example'])]), 1);
  assert.equal(count([acme('a', ['a.example'])]), 1);
  assert.equal(count([acme('a', ['a.example', 'b.example']), acme('f', ['f.example'])]), 1);
});

test('what is in a key file reaches neither the lines of a change nor the version that is sent, only the files', () => {
  const version = routedVersion();
  const draft = draftOf(version);
  const site = draft.sites[1];
  const pem = { sha256: 'a'.repeat(64), text: '-----BEGIN PRIVATE KEY-----SECRETKEYTEXT', name: 'k.pem', size: 3 };
  draft.useFile(site, 'key', pem);
  const built = draft.build();
  const lines = changesBetween(version, built.version);
  assert.deepEqual(lines, [{ area: 'site', action: 'change', label: 'files' }]);
  assert.doesNotMatch(JSON.stringify(lines), /SECRETKEYTEXT/);
  assert.doesNotMatch(JSON.stringify(built.version), /SECRETKEYTEXT/);
  assert.deepEqual(built.files, [pem.text]);
  assert.deepEqual(built.map.files[0], { screen: 'sites', panel: site.cid, cid: site.cid, field: 'key' });
  assert.equal(draft.choseChain(), false);
  draft.useFile(site, 'chain', { ...pem, sha256: 'b'.repeat(64) });
  assert.equal(draft.choseChain(), true);
});

test('every part that holds a fault is opened when the faults are shown, and one that holds none stays as it was', () => {
  const box = { valid() {}, invalid() {}, control: { focus() {} } };
  const parts = { a: { open: false }, b: { open: false }, c: { open: false } };
  const screen = { screen: 'routes', places: new Map(), faultsShown: null, placeField: EditScreen.prototype.placeField, showFaults: EditScreen.prototype.showFaults };
  screen.placeField('1.access', 'deny_cidrs', box, parts.a);
  screen.placeField('1.stream', 'idle_ms', box, parts.b);
  screen.placeField('1.query', 'set', box, parts.c);
  const words = lazy(() => 'wrong');
  screen.showFaults({ faults: [{ screen: 'routes', panel: 1, cid: '1.access', field: 'deny_cidrs', words }, { screen: 'routes', panel: 1, cid: '1.stream', field: 'idle_ms', words }] });
  assert.deepEqual([parts.a.open, parts.b.open, parts.c.open], [true, true, false]);
});

test('a certificate of the store is matched with a site by what is in it, and its state only while the key is the same too', () => {
  const chain = 'c'.repeat(64);
  const key = 'd'.repeat(64);
  const version = { ...sampleVersion(), sites: [{ name: 'main', hosts: ['a.example'], certificate: { chain, key } }, { name: 'auto', hosts: ['b.example', 'c.example'], certificate: { acme: { renew_before_days: 30 } } }] };
  const answer = {
    name: FP,
    sites: [
      { name: 'main', kind: 'files', chain, key, state: 'present', names: ['a.example'], more: 0, not_after: 2_000_000_000, expired: false },
      { name: 'auto', kind: 'acme', hosts: ['b.example', 'c.example'], state: 'issued', names: ['b.example', 'c.example'], more: 0, not_after: 2_000_000_000, expired: false },
    ],
  };
  const index = certificateIndex([null, answer]);
  const draft = draftOf(version);
  const [files, acme] = draft.sites;
  // A new name and a new order of the hosts are no new certificate.
  draft.write(files, 'name', 'renamed');
  draft.write(acme, 'hosts', 'c.example\nb.example');
  assert.deepEqual(certificateOf(files, index), { answer: answer.sites[0], whole: true });
  assert.deepEqual(certificateOf(acme, index), { answer: answer.sites[1], whole: true });
  // A key chosen again keeps what follows from the chain and not the state; a chain chosen again keeps nothing.
  draft.write(files, 'key', 'e'.repeat(64));
  assert.deepEqual(certificateOf(files, index), { answer: answer.sites[0], whole: false });
  draft.write(files, 'chain', 'f'.repeat(64));
  assert.equal(certificateOf(files, index), null);
  // Another set of hosts is another certificate of ACME.
  draft.write(acme, 'hosts', 'b.example');
  assert.equal(certificateOf(acme, index), null);
  assert.equal(certificateOf(acme, null), null);
});

/** A version with host policies: one whose access turns nobody away though it writes a list, one that counts nothing, and one with both parts of its own. */
function hostedVersion() {
  return {
    ...sampleVersion(),
    rate_limit: { rate: 10, burst: 5, keys: 2048 },
    host_policies: [
      { name: 'open', hosts: ['open.example'], access: { deny_cidrs: [] } },
      { name: 'free', hosts: ['*.free.example'], rate_limit: {} },
      { name: 'own', hosts: ['own.example', 'www.own.example'], access: { allow_cidrs: ['10.0.0.0/8'] }, rate_limit: { rate: 5, burst: 1, keys: 1024 } },
    ],
  };
}

test('host policies build back to what the version held, and a draft from a version without them writes none', () => {
  const version = hostedVersion();
  assert.equal(readableVersion(version), true);
  const draft = draftOf(version);
  assert.deepEqual(draft.hostPolicies.map((policy) => [policy.access.mode, policy.rate.mode]), [['off', 'inherit'], ['inherit', 'off'], ['own', 'own']]);
  assert.deepEqual(draft.build().version, version);
  // An access that turns nobody away, put in another state and back, is written as it was read: the draft holds no change.
  const [open] = draft.hostPolicies;
  draft.setHostMode(open, 'access', 'own');
  draft.setHostMode(open, 'access', 'off');
  assert.deepEqual(draft.build().version, version);
  assert.deepEqual([draft.revised, draft.changed], [true, false]);
  const carried = new Draft({ base: FP, baseVersion: version, source: sampleVersion(), fromVersion: true });
  assert.equal(Object.hasOwn(carried.build().version, 'host_policies'), false);
});

test('each part of a host policy is left out, {} or written whole by its state, and a list of its own with no line is told at the part', () => {
  const draft = draftOf(hostedVersion());
  const own = draft.hostPolicies[2];
  draft.setHostMode(own, 'access', 'inherit');
  draft.setHostMode(own, 'rate', 'off');
  assert.deepEqual(draft.build().version.host_policies[2], { name: 'own', hosts: ['own.example', 'www.own.example'], rate_limit: {} });
  draft.setHostMode(own, 'access', 'off');
  assert.deepEqual(draft.build().version.host_policies[2].access, {});
  // Back to their own, the parts are written with what their fields kept.
  draft.setHostMode(own, 'access', 'own');
  draft.setHostMode(own, 'rate', 'own');
  assert.deepEqual(draft.build().version.host_policies[2], hostedVersion().host_policies[2]);
  const fresh = draft.addHostPolicy();
  assert.equal(draft.openPanels.policy, fresh.cid);
  draft.write(fresh, 'name', 'new');
  draft.write(fresh, 'hosts', 'new.example');
  draft.setHostMode(fresh, 'access', 'own');
  assert.deepEqual(
    draft.build().faults.map((one) => [one.screen, one.panel, one.cid, one.field]),
    [['policy', fresh.cid, `${fresh.cid}.access`, 'notice']],
  );
  draft.write(fresh.access, 'deny_cidrs', '192.0.2.0/24');
  assert.deepEqual(draft.build().version.host_policies[3], { name: 'new', hosts: ['new.example'], access: { deny_cidrs: ['192.0.2.0/24'] } });
});

test('a change of a global part names the host policies that hold one of their own, which it does not reach', () => {
  const before = hostedVersion();
  const after = { ...hostedVersion(), access: { deny_cidrs: ['192.0.2.0/24'] } };
  // `open` has the state off, `own` its own, and `free` inherits.
  assert.deepEqual(notReached(before, after, 'access'), ['open', 'own']);
  assert.deepEqual(notReached(before, after, 'rate_limit'), []);
  // The draft compares the global part alone with its base, and one that is not in its form changes.
  const draft = draftOf(hostedVersion());
  assert.deepEqual(draft.unreached('rate_limit'), []);
  draft.write(draft.rate, 'rate', 'ten');
  assert.deepEqual(draft.unreached('rate_limit'), ['free', 'own']);
});

test('a refusal about a host policy is found at its field, at the note of its part, or at the line of its host', () => {
  setLanguage('ja');
  const draft = draftOf(hostedVersion());
  const own = draft.hostPolicies[2];
  draft.write(own, 'hosts', '\nown.example\n\nwww.own.example');
  const { map } = draft.build();
  assert.deepEqual(locate('host_policies', map), { screen: 'policy', panel: null, cid: 'host_policies', field: 'notice' });
  assert.deepEqual(locate('host_policies[2]', map), { screen: 'policy', panel: own.cid, cid: own.cid, field: 'notice' });
  assert.deepEqual(locate('host_policies[2].access', map), { screen: 'policy', panel: own.cid, cid: `${own.cid}.access`, field: 'notice' });
  assert.deepEqual(locate('host_policies[2].rate_limit.keys', map), { screen: 'policy', panel: own.cid, cid: `${own.cid}.rate`, field: 'keys' });
  const sentence = lazy(() => 'refused');
  const line = faultAt('host_policies[2].hosts[1]', map, sentence);
  assert.deepEqual([line.panel, line.field, String(line.words)], [own.cid, 'hosts', '4 行目: refused']);
  // A number past what the request held goes to the band.
  for (const at of ['host_policies[3].name', 'host_policies[2].hosts[2]']) assert.equal(faultAt(at, map, sentence).screen, null, at);
  setLanguage('en');
});

test('the lines of what a change does name the host policies that are added, taken away and changed', () => {
  const after = hostedVersion();
  after.host_policies[0] = { ...after.host_policies[0], access: {} };
  after.host_policies.splice(1, 1);
  after.host_policies.push({ name: 'added', hosts: ['added.example'], rate_limit: {} });
  const lines = changesBetween(hostedVersion(), after).map((line) => [line.area, line.action, line.label]);
  assert.deepEqual(lines, [
    ['host_policy', 'change', 'open'],
    ['host_policy', 'remove', 'free'],
    ['host_policy', 'add', 'added'],
  ]);
  // A version that leaves them out has none.
  assert.deepEqual(changesBetween(sampleVersion(), { ...sampleVersion(), host_policies: [] }), []);
});

/** A version whose global WAF detection headers are written as `false`: three host policies inherit the global setting, one enables the headers and one disables them. */
function exposedVersion() {
  const version = hostedVersion();
  version.expose_waf_debug_headers = false;
  version.host_policies.push(
    { name: 'on', hosts: ['on.example'], expose_waf_debug_headers: true },
    { name: 'off', hosts: ['off.example'], expose_waf_debug_headers: false },
  );
  return version;
}

test('the WAF detection headers are built back as the version held them: left out stays out, false stays, and a draft that was only opened holds no change', () => {
  const version = sampleVersion();
  const draft = draftOf(version);
  assert.deepEqual([draft.expose.on, draft.changed], [false, false]);
  assert.equal(Object.hasOwn(draft.build().version, 'expose_waf_debug_headers'), false);
  // On is written as `true`; off again is as the version had it, which is no key.
  draft.write(draft.expose, 'on', true);
  assert.equal(draft.build().version.expose_waf_debug_headers, true);
  assert.equal(draft.changed, true);
  draft.write(draft.expose, 'on', false);
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  // A version that wrote `false` keeps it when it is opened and when the switch is turned on and off again; a version that wrote `true` loses the key when it is turned off.
  const written = { ...version, expose_waf_debug_headers: false };
  const kept = draftOf(written);
  assert.deepEqual([kept.expose.on, kept.changed], [false, false]);
  assert.deepEqual(kept.build().version, written);
  kept.write(kept.expose, 'on', true);
  assert.equal(kept.build().version.expose_waf_debug_headers, true);
  kept.write(kept.expose, 'on', false);
  assert.deepEqual(kept.build().version, written);
  assert.equal(kept.changed, false);
  const live = draftOf({ ...version, expose_waf_debug_headers: true });
  assert.equal(live.expose.on, true);
  live.write(live.expose, 'on', false);
  assert.equal(Object.hasOwn(live.build().version, 'expose_waf_debug_headers'), false);
  // Another field edited in a version that does not have the key does not add it, and a new base changes neither what the draft carries nor what it holds.
  draft.write(groupNamed(draft, 'app'), 'engine', 'coraza');
  assert.equal(Object.hasOwn(draft.build().version, 'expose_waf_debug_headers'), false);
  kept.rebase(OTHER, sampleVersion());
  assert.equal(kept.build().version.expose_waf_debug_headers, false);
  forgetDraft();
});

test('a version whose WAF detection headers are not a boolean is not edited', () => {
  const version = exposedVersion();
  assert.equal(readableVersion(version), true);
  for (const value of [null, 'false', 'true', 0, 1, {}, []]) {
    assert.equal(readableVersion({ ...version, expose_waf_debug_headers: value }), false, JSON.stringify(value));
    const hosts = version.host_policies.map((policy, at) => (at === 3 ? { ...policy, expose_waf_debug_headers: value } : policy));
    assert.equal(readableVersion({ ...version, host_policies: hosts }), false, JSON.stringify(value));
  }
});

test('a host policy chooses to inherit the WAF detection headers, to turn them on or to turn them off, and a policy that says only that is built whole', () => {
  const version = exposedVersion();
  const draft = draftOf(version);
  assert.deepEqual(draft.hostPolicies.map((policy) => policy.expose), ['inherit', 'inherit', 'inherit', 'on', 'off']);
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  const [open, , , on, off] = draft.hostPolicies;
  // Each state is written as it is: `false` is a value and not a key that is left out.
  draft.write(open, 'expose', 'off');
  draft.write(on, 'expose', 'inherit');
  draft.write(off, 'expose', 'on');
  const hosts = draft.build().version.host_policies;
  assert.equal(hosts[0].expose_waf_debug_headers, false);
  assert.equal(Object.hasOwn(hosts[3], 'expose_waf_debug_headers'), false);
  assert.equal(hosts[4].expose_waf_debug_headers, true);
  assert.deepEqual([open, on, off].map((policy) => draft.hostPolicyChanged(policy)), [true, true, true]);
  // Back to what they were: no change, and the policy that had nothing else is not changed either.
  draft.write(open, 'expose', 'inherit');
  draft.write(on, 'expose', 'on');
  draft.write(off, 'expose', 'off');
  assert.deepEqual(draft.build().version, version);
  assert.deepEqual([open, on, off].map((policy) => draft.hostPolicyChanged(policy)), [false, false, false]);
  // A word that is none of the three is not read as `true`: the policy inherits.
  draft.write(open, 'expose', 'false');
  assert.equal(Object.hasOwn(draft.build().version.host_policies[0], 'expose_waf_debug_headers'), false);
  // A new policy inherits, and one that is turned on holds a key of its own.
  const fresh = draft.addHostPolicy();
  assert.equal(fresh.expose, 'inherit');
  draft.write(fresh, 'name', 'new');
  draft.write(fresh, 'hosts', 'new.example');
  draft.write(fresh, 'expose', 'on');
  assert.deepEqual(draft.build().version.host_policies[5], { name: 'new', hosts: ['new.example'], expose_waf_debug_headers: true });
  forgetDraft();
});

test('the warning about a change of the global WAF detection headers lists the per-host overrides of the version after the change, and only when the global headers switch on or off', () => {
  const before = exposedVersion();
  // Left out and `false` are the same for the requests: no change, and no warning.
  const omitted = { ...exposedVersion() };
  delete omitted.expose_waf_debug_headers;
  assert.deepEqual(notReached(before, omitted, 'expose_waf_debug_headers'), []);
  // Turned on, it does not reach the host policies that say `true` or `false`, and does reach those that say nothing. The hosts that are listed are those of the version after: one that was taken away is not, and one that was added is.
  const turnedOn = { ...exposedVersion(), expose_waf_debug_headers: true };
  turnedOn.host_policies = [...turnedOn.host_policies.filter((policy) => policy.name !== 'off'), { name: 'added', hosts: ['added.example'], expose_waf_debug_headers: false }];
  assert.deepEqual(notReached(before, turnedOn, 'expose_waf_debug_headers'), ['on', 'added']);
  assert.deepEqual(notReached(before, turnedOn, 'access'), []);
  // The draft gives the same answer for what it holds now.
  const draft = draftOf(exposedVersion());
  assert.deepEqual(draft.unreached('expose_waf_debug_headers'), []);
  draft.write(draft.expose, 'on', true);
  assert.deepEqual(draft.unreached('expose_waf_debug_headers'), ['on', 'off']);
  draft.write(draft.hostPolicies[4], 'expose', 'inherit');
  assert.deepEqual(draft.unreached('expose_waf_debug_headers'), ['on']);
  // The lines of a saving tell a key that is left out and a `false` apart, though the requests do not tell them apart.
  assert.deepEqual(changesBetween(before, omitted).map((line) => [line.area, line.action]), [['waf_headers', 'remove']]);
  assert.deepEqual(changesBetween(omitted, before).map((line) => [line.area, line.action]), [['waf_headers', 'add']]);
  assert.deepEqual(changesBetween(before, turnedOn).map((line) => [line.area, line.action]), [['waf_headers', 'change'], ['host_policy', 'remove'], ['host_policy', 'add']]);
  // A draft made from a version that wrote `false`, on a base that left the key out: it holds a change and the lines say that the key is added, but no warning says that the change does not reach, for the headers are off in both (the confirmation asks `notReached` as it is asked here).
  const fromVersion = new Draft({ base: FP, baseVersion: omitted, source: before, fromVersion: true });
  assert.equal(fromVersion.changed, true);
  assert.deepEqual(changesBetween(omitted, fromVersion.build().version).map((line) => [line.area, line.action]), [['waf_headers', 'add']]);
  assert.deepEqual(notReached(omitted, fromVersion.build().version, 'expose_waf_debug_headers'), []);
  assert.deepEqual(fromVersion.unreached('expose_waf_debug_headers'), []);
  forgetDraft();
});

test('a refusal about the WAF detection headers is found at the note of the global part, at the note of its policy, or at its choice', () => {
  const draft = draftOf(exposedVersion());
  const { map } = draft.build();
  const policy = draft.hostPolicies[3];
  assert.deepEqual(locate('expose_waf_debug_headers', map), { screen: 'policy', panel: null, cid: 'expose', field: 'notice' });
  assert.deepEqual(locate('host_policies[3]', map), { screen: 'policy', panel: policy.cid, cid: policy.cid, field: 'notice' });
  assert.deepEqual(locate('host_policies[3].expose_waf_debug_headers', map), { screen: 'policy', panel: policy.cid, cid: policy.cid, field: 'expose' });
  assert.equal(locate('host_policies[5].expose_waf_debug_headers', map), null);
});

/** A version with both response bodies at the top, and host policies that inherit, turn off and write their own: a body with the spaces, the three kinds of line break, a letter of four bytes and the text of markup that a body may have. */
function bodiedVersion() {
  const version = hostedVersion();
  version.block_response = { content_type: 'text/html', body: '  <p>Blocked 😀</p>\r\n<!-- ::REQUEST_ID:: -->\r<br>\n  ' };
  version.upstream_error_response = { content_type: 'application/json', body: '{"id":"::REQUEST_ID::"}' };
  version.host_policies.push(
    { name: 'quiet', hosts: ['quiet.example'], block_response: {}, upstream_error_response: {} },
    { name: 'api', hosts: ['api.example'], block_response: { content_type: 'application/json', body: '{"error":"blocked"}' } },
  );
  return version;
}

/** The faults of what `draft` builds, as `[panel, cid, field, words]`. */
const faultsOf = (draft) => (draft.build().faults ?? []).map((one) => [one.panel, one.cid, one.field, String(one.words)]);

test('a response body is built back as the version held it, the body byte for byte, and a key that was left out stays out', () => {
  setLanguage('en');
  const version = bodiedVersion();
  assert.equal(readableVersion(version), true);
  const draft = draftOf(version);
  assert.deepEqual(draft.hostPolicies.map((policy) => [policy.block.mode, policy.upstreamError.mode]), [['inherit', 'inherit'], ['inherit', 'inherit'], ['inherit', 'inherit'], ['off', 'off'], ['own', 'inherit']]);
  // The spaces, the three kinds of line break and the markup are not trimmed, changed or made into anything.
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  // The same when the draft is made from another version, and when its base alone is another.
  const other = sampleVersion();
  const carried = new Draft({ base: FP, baseVersion: other, source: version, fromVersion: true });
  assert.deepEqual(carried.build().version, version);
  assert.equal(carried.changed, true);
  const rebased = draftOf(version);
  rebased.rebase(OTHER, other);
  assert.deepEqual(rebased.build().version, version);
  assert.equal(Object.hasOwn(draftOf(hostedVersion()).build().version, 'block_response'), false);
  // Turned off, a global body is taken out of the version, and turned on again it is as it was.
  draft.write(draft.block, 'on', false);
  assert.equal(Object.hasOwn(draft.build().version, 'block_response'), false);
  assert.equal(draft.changed, true);
  draft.write(draft.block, 'on', true);
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  // One that the version left out is turned on with plain text and no body, which is told at the body until it has one.
  const bare = draftOf(hostedVersion());
  assert.deepEqual([bare.block.on, bare.block.content_type, bare.block.body], [false, 'text/plain', '']);
  bare.write(bare.block, 'on', true);
  assert.deepEqual(faultsOf(bare), [[null, 'block', 'body', 'Fill in this field.']]);
  bare.write(bare.block, 'body', 'Blocked');
  assert.deepEqual(bare.build().version.block_response, { content_type: 'text/plain', body: 'Blocked' });
  forgetDraft();
});

test('a version whose response body is not a type and a body, or not {} for a host policy, is not edited', () => {
  const version = bodiedVersion();
  const hosts = (key, value) => version.host_policies.map((policy, at) => (at === 4 ? { ...policy, [key]: value } : policy));
  for (const value of [null, 'text', 7, [], { body: 'x' }, { content_type: 'text/plain' }, { content_type: 'text/xml', body: 'x' }, { content_type: 'text/plain', body: 1 }]) {
    assert.equal(readableVersion({ ...version, block_response: value }), false, JSON.stringify(value));
    assert.equal(readableVersion({ ...version, upstream_error_response: value }), false, JSON.stringify(value));
    assert.equal(readableVersion({ ...version, host_policies: hosts('upstream_error_response', value) }), false, JSON.stringify(value));
  }
  // `{}` is not to use it, for a host policy and not for the whole proxy.
  assert.equal(readableVersion({ ...version, host_policies: hosts('upstream_error_response', {}) }), true);
  assert.equal(readableVersion({ ...version, upstream_error_response: {} }), false);
});

test('a body is checked as the API checks it: its bytes in UTF-8, the one mark of the ID of a request, and the form of JSON', () => {
  setLanguage('en');
  const mark = '::REQUEST_ID::';
  const draft = draftOf(hostedVersion());
  draft.write(draft.block, 'on', true);
  const told = (type, body) => {
    draft.write(draft.block, 'content_type', type);
    draft.write(draft.block, 'body', body);
    const [only] = faultsOf(draft);
    return only === undefined ? null : only[3];
  };
  const size = 'The body of the block response must be 1 to 4096 bytes.';
  const longest = 'The body of the block response is over 4096 bytes when ::REQUEST_ID:: is replaced by the longest request ID (33 bytes). When you use ::REQUEST_ID::, keep the body to 4077 bytes or less.';
  // The size is the bytes and not the characters: a body of 1366 characters of 3 bytes is over, one of 1365 characters is not.
  assert.equal(told('text/plain', 'a'.repeat(4096)), null);
  assert.equal(told('text/plain', 'a'.repeat(4097)), size);
  assert.equal(told('text/plain', 'あ'.repeat(1365)), null);
  assert.equal(told('text/plain', 'あ'.repeat(1366)), size);
  assert.equal(told('text/plain', '😀'.repeat(1024)), null);
  assert.equal(told('text/plain', '😀'.repeat(1025)), size);
  // With a mark the limit is 4077 bytes, for the longest ID has 19 bytes more than the mark.
  assert.equal(told('text/plain', mark + 'a'.repeat(4077 - mark.length)), null);
  assert.equal(told('text/plain', mark + 'a'.repeat(4078 - mark.length)), longest);
  assert.equal(told('text/plain', `${mark} ${mark}`), 'The body of the block response can have ::REQUEST_ID:: only once.');
  // Two marks that share their colons are two.
  assert.equal(told('text/plain', '::REQUEST_ID::REQUEST_ID::'), 'The body of the block response can have ::REQUEST_ID:: only once.');
  // What is empty is the only body that is told as a field to fill in, and a letter that UTF-8 cannot write is told as it is.
  assert.equal(told('text/plain', ''), 'Fill in this field.');
  assert.equal(told('text/plain', 'a\ud800b'), 'The body has a character that cannot be written in UTF-8.');
  // JSON is read as JSON; the mark may be in a value and not in a key; a key that is written twice only the API can tell.
  const json = 'The body of the block response must be valid JSON. An object cannot have the same key twice, and ::REQUEST_ID:: can be written only inside a string value.';
  assert.equal(told('application/json', `{"id":"${mark}","n":[1,true,null]}`), null);
  assert.equal(told('application/json', `["${mark}"]`), null);
  for (const body of [`{"id":${mark}}`, `{"${mark}":"x"}`, `{"\\u003a\\u003aREQUEST_ID\\u003a\\u003a":"x"}`, '{"a":1', '', 'text', '{"a":1}{"b":2}']) {
    assert.equal(told('application/json', body), body === '' ? 'Fill in this field.' : json, body);
  }
  // The same body as plain text or HTML is not read as JSON.
  assert.equal(told('text/html', '{"a":1'), null);
  // A type that is none of the three is told at its field, whatever the body is.
  draft.write(draft.block, 'content_type', 'text/xml');
  draft.write(draft.block, 'body', 'Blocked');
  assert.deepEqual(faultsOf(draft), [[null, 'block', 'content_type', 'The content type of the block response must be HTML, plain text or JSON.']]);
  // What is told at a body is judged again for the type that is chosen, and nothing is told for a body that was not.
  draft.write(draft.block, 'content_type', 'application/json');
  draft.write(draft.block, 'body', 'hello');
  draft.putFaults(draft.build().faults);
  assert.deepEqual(draft.faults.map((one) => one.field), ['body']);
  draft.setResponseType(draft.block, 'text/plain');
  assert.deepEqual(draft.faults, []);
  draft.setResponseType(draft.block, 'application/json');
  assert.deepEqual(draft.faults, []);
  forgetDraft();
});

test('a host policy chooses to inherit a response body, to use its own or to turn it off, and what was typed stays while it is not used', () => {
  setLanguage('en');
  const version = bodiedVersion();
  const draft = draftOf(version);
  const [open, , , quiet, api] = draft.hostPolicies;
  const hostOf = (policy) => draft.build().version.host_policies.find((one) => one.name === policy.name);
  // Each state is written as it is: left out, `{}` or the type and the body.
  draft.setHostMode(open, 'block', 'off');
  draft.setHostMode(quiet, 'block', 'inherit');
  assert.deepEqual(hostOf(open).block_response, {});
  assert.equal(Object.hasOwn(hostOf(quiet), 'block_response'), false);
  assert.deepEqual(hostOf(quiet).upstream_error_response, {});
  draft.setHostMode(api, 'upstreamError', 'own');
  // A body of its own with no body is told at the part, and its fields are not checked while it is not its own.
  assert.deepEqual(faultsOf(draft), [[api.cid, `${api.cid}.upstream_error`, 'body', 'Fill in this field.']]);
  draft.write(api.upstreamError, 'body', 'Down');
  draft.write(api.upstreamError, 'content_type', 'text/html');
  assert.deepEqual(hostOf(api).upstream_error_response, { content_type: 'text/html', body: 'Down' });
  draft.setHostMode(api, 'block', 'inherit');
  draft.write(api.block, 'body', '');
  assert.deepEqual(faultsOf(draft), []);
  draft.setHostMode(api, 'block', 'own');
  assert.deepEqual(faultsOf(draft), [[api.cid, `${api.cid}.block`, 'body', 'Fill in this field.']]);
  // What was typed, which is not what was read, stays when the state goes and comes back.
  draft.write(api.block, 'content_type', 'text/html');
  draft.write(api.block, 'body', '<p>blocked</p>');
  draft.setHostMode(api, 'block', 'off');
  assert.deepEqual(draft.build().version.host_policies[4].block_response, {});
  draft.setHostMode(api, 'block', 'own');
  assert.deepEqual(draft.build().version.host_policies[4].block_response, { content_type: 'text/html', body: '<p>blocked</p>' });
  // What was read is written as it was read once it is typed again.
  draft.write(api.block, 'content_type', 'application/json');
  draft.write(api.block, 'body', '{"error":"blocked"}');
  draft.setHostMode(open, 'block', 'inherit');
  draft.setHostMode(quiet, 'block', 'off');
  draft.setHostMode(api, 'upstreamError', 'inherit');
  assert.deepEqual(draft.build().version, version);
  assert.deepEqual(draft.hostPolicies.map((policy) => draft.hostPolicyChanged(policy)), [false, false, false, false, false]);
  // A change of the type alone, or of a body by a letter of the same size, is a change of the policy.
  draft.write(api.block, 'content_type', 'text/plain');
  assert.equal(draft.hostPolicyChanged(api), true);
  draft.write(api.block, 'content_type', 'application/json');
  draft.write(api.block, 'body', '{"error":"blockeD"}');
  assert.equal(draft.hostPolicyChanged(api), true);
  // A new policy inherits both, and one that has only a body of its own is built whole.
  const fresh = draft.addHostPolicy();
  assert.deepEqual([fresh.block.mode, fresh.upstreamError.mode], ['inherit', 'inherit']);
  draft.write(fresh, 'name', 'new');
  draft.write(fresh, 'hosts', 'new.example');
  draft.setHostMode(fresh, 'upstreamError', 'own');
  draft.write(fresh.upstreamError, 'body', 'Please wait');
  assert.deepEqual(draft.build().version.host_policies[5], { name: 'new', hosts: ['new.example'], upstream_error_response: { content_type: 'text/plain', body: 'Please wait' } });
  forgetDraft();
});

test('a refusal about a response body is found at its type, its body or the note of its part, at the top and in a host policy', () => {
  const draft = draftOf(bodiedVersion());
  const { map } = draft.build();
  const api = draft.hostPolicies[4];
  assert.deepEqual(locate('block_response', map), { screen: 'policy', panel: null, cid: 'block', field: 'notice' });
  assert.deepEqual(locate('block_response.content_type', map), { screen: 'policy', panel: null, cid: 'block', field: 'content_type' });
  assert.deepEqual(locate('upstream_error_response.body', map), { screen: 'policy', panel: null, cid: 'upstream_error', field: 'body' });
  assert.deepEqual(locate('host_policies[4].block_response', map), { screen: 'policy', panel: api.cid, cid: `${api.cid}.block`, field: 'notice' });
  assert.deepEqual(locate('host_policies[4].block_response.body', map), { screen: 'policy', panel: api.cid, cid: `${api.cid}.block`, field: 'body' });
  assert.deepEqual(locate('host_policies[4].upstream_error_response.content_type', map), { screen: 'policy', panel: api.cid, cid: `${api.cid}.upstream_error`, field: 'content_type' });
  // A key that is not one of the two, and a number past what the request held, are no place of a body.
  for (const at of ['block_response.length', 'upstream_error_response.', 'host_policies[4].block_response.x', 'host_policies[9].block_response.body']) assert.equal(locate(at, map), null, at);
  forgetDraft();
});

test('the lines of a saving tell a change of a body, of its type or of one letter of it, and never show the body; the warning names the host policies that do not inherit it', () => {
  const before = bodiedVersion();
  // One letter is put in the place of another of the same size.
  const letter = { ...bodiedVersion(), upstream_error_response: { content_type: 'application/json', body: '{"iD":"::REQUEST_ID::"}' } };
  assert.deepEqual(changesBetween(before, letter).map((line) => [line.area, line.action, line.label]), [['upstream_error_response', 'change', '']]);
  const retyped = { ...bodiedVersion(), block_response: { ...before.block_response, content_type: 'text/plain' } };
  assert.deepEqual(changesBetween(before, retyped).map((line) => [line.area, line.action]), [['block_response', 'change']]);
  const none = { ...bodiedVersion() };
  delete none.block_response;
  assert.deepEqual(changesBetween(before, none).map((line) => [line.area, line.action]), [['block_response', 'remove']]);
  assert.deepEqual(changesBetween(none, before).map((line) => [line.area, line.action]), [['block_response', 'add']]);
  // `quiet` has {} and `api` has a body of its own: the change of the global body does not reach them; `upstream_error_response` is held by `quiet` only.
  assert.deepEqual(notReached(before, retyped, 'block_response'), ['quiet', 'api']);
  assert.deepEqual(notReached(before, letter, 'upstream_error_response'), ['quiet']);
  assert.deepEqual(notReached(before, before, 'block_response'), []);
  const draft = draftOf(bodiedVersion());
  assert.deepEqual(draft.unreached('block_response'), []);
  draft.write(draft.block, 'body', '<p>Blocked</p>');
  assert.deepEqual(draft.unreached('block_response'), ['quiet', 'api']);
  // The same for the draft: a body of the same size is a change, and the host policies that it does not reach are named.
  draft.write(draft.upstreamError, 'body', '{"iD":"::REQUEST_ID::"}');
  assert.equal(draft.changed, true);
  assert.deepEqual(draft.unreached('upstream_error_response'), ['quiet']);
  // The global body that does not have the form of one is told as a change, whatever it holds.
  draft.write(draft.upstreamError, 'body', '');
  assert.deepEqual(draft.unreached('upstream_error_response'), ['quiet']);
  forgetDraft();
});

/** A version whose global IP reputation is written as `false`: three host policies inherit it, one turns it on and one turns it off, and the last has nothing else. */
function reputedVersion() {
  const version = hostedVersion();
  version.reputation = false;
  version.host_policies.push({ name: 'on', hosts: ['on.example'], reputation: true }, { name: 'off', hosts: ['off.example'], reputation: false });
  return version;
}

test('the IP reputation is built back as the version held it: left out stays out, false stays, true goes when it is turned off, and a value that is not a boolean is not edited', () => {
  const version = sampleVersion();
  const draft = draftOf(version);
  assert.deepEqual([draft.reputation.on, draft.changed], [false, false]);
  assert.equal(Object.hasOwn(draft.build().version, 'reputation'), false);
  draft.write(draft.reputation, 'on', true);
  assert.equal(draft.build().version.reputation, true);
  draft.write(draft.reputation, 'on', false);
  assert.deepEqual(draft.build().version, version);
  assert.equal(draft.changed, false);
  // A version that wrote `false` keeps it, and one that wrote `true` loses the key when it is turned off; the other switch of the screen is not touched.
  const written = { ...version, reputation: false, expose_waf_debug_headers: true };
  const kept = draftOf(written);
  assert.deepEqual(kept.build().version, written);
  kept.write(kept.reputation, 'on', true);
  kept.write(kept.reputation, 'on', false);
  assert.deepEqual([kept.build().version, kept.changed], [written, false]);
  const live = draftOf({ ...version, reputation: true });
  live.write(live.reputation, 'on', false);
  assert.equal(Object.hasOwn(live.build().version, 'reputation'), false);
  // Made from another version, or with another base, it holds what that version wrote.
  const carried = new Draft({ base: FP, baseVersion: version, source: written, fromVersion: true });
  assert.deepEqual([carried.build().version.reputation, carried.changed], [false, true]);
  kept.rebase(OTHER, version);
  assert.equal(kept.build().version.reputation, false);
  for (const value of [null, 'false', 'true', 0, 1, {}, []]) {
    assert.equal(readableVersion({ ...version, reputation: value }), false, JSON.stringify(value));
    const hosts = reputedVersion().host_policies.map((policy, at) => (at === 3 ? { ...policy, reputation: value } : policy));
    assert.equal(readableVersion({ ...reputedVersion(), host_policies: hosts }), false, JSON.stringify(value));
  }
  forgetDraft();
});

test('a host policy chooses to inherit the IP reputation, to turn it on or to turn it off; a change of the global one names the host policies that hold a value, and a refusal is found at its place', () => {
  const version = reputedVersion();
  assert.equal(readableVersion(version), true);
  const draft = draftOf(version);
  assert.deepEqual(draft.hostPolicies.map((policy) => policy.reputation), ['inherit', 'inherit', 'inherit', 'on', 'off']);
  assert.deepEqual([draft.build().version, draft.changed], [version, false]);
  const [open, , , on, off] = draft.hostPolicies;
  // Each state is written as it is: `false` is a value, and inheriting is no key.
  draft.write(open, 'reputation', 'off');
  draft.write(on, 'reputation', 'inherit');
  draft.write(off, 'reputation', 'on');
  const hosts = draft.build().version.host_policies;
  assert.deepEqual([hosts[0].reputation, Object.hasOwn(hosts[3], 'reputation'), hosts[4].reputation], [false, false, true]);
  assert.deepEqual([open, on, off].map((policy) => draft.hostPolicyChanged(policy)), [true, true, true]);
  draft.write(open, 'reputation', 'inherit');
  draft.write(on, 'reputation', 'on');
  draft.write(off, 'reputation', 'off');
  assert.deepEqual(draft.build().version, version);
  assert.deepEqual([open, on, off].map((policy) => draft.hostPolicyChanged(policy)), [false, false, false]);
  // A word that is none of the three is not read as `true`, and a new policy inherits and, with only this choice, is built whole.
  draft.write(open, 'reputation', 'false');
  assert.equal(Object.hasOwn(draft.build().version.host_policies[0], 'reputation'), false);
  const fresh = draft.addHostPolicy();
  assert.equal(fresh.reputation, 'inherit');
  draft.write(fresh, 'name', 'new');
  draft.write(fresh, 'hosts', 'new.example');
  draft.write(fresh, 'reputation', 'on');
  assert.deepEqual(draft.build().version.host_policies[5], { name: 'new', hosts: ['new.example'], reputation: true });
  forgetDraft();
  // Turned on, the global switch does not reach the host policies that say `true` or `false`; left out and `false` are the same for the requests.
  const before = reputedVersion();
  const omitted = { ...reputedVersion() };
  delete omitted.reputation;
  const turnedOn = { ...reputedVersion(), reputation: true };
  assert.deepEqual(notReached(before, omitted, 'reputation'), []);
  assert.deepEqual(notReached(before, turnedOn, 'reputation'), ['on', 'off']);
  assert.deepEqual(changesBetween(before, omitted).map((line) => [line.area, line.action]), [['reputation', 'remove']]);
  assert.deepEqual(changesBetween(before, turnedOn).map((line) => [line.area, line.action]), [['reputation', 'change']]);
  const now = draftOf(reputedVersion());
  assert.deepEqual(now.unreached('reputation'), []);
  now.write(now.reputation, 'on', true);
  assert.deepEqual(now.unreached('reputation'), ['on', 'off']);
  // The top is told at the note of its panel, a policy at its note, and the choice of a policy at its choice.
  const { map } = now.build();
  const policy = now.hostPolicies[3];
  assert.deepEqual(locate('reputation', map), { screen: 'policy', panel: null, cid: 'reputation', field: 'notice' });
  assert.deepEqual(locate('host_policies[3]', map), { screen: 'policy', panel: policy.cid, cid: policy.cid, field: 'notice' });
  assert.deepEqual(locate('host_policies[3].reputation', map), { screen: 'policy', panel: policy.cid, cid: policy.cid, field: 'reputation' });
  assert.equal(locate('host_policies[5].reputation', map), null);
  forgetDraft();
});

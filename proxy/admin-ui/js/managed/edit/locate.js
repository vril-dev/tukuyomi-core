// Where the refusal of a check belongs. The API names the place of what it refuses as the path of a key of the request
// (`at`: `upstreams.app.servers[1].address`), and the table here gives the screen, the panel and the field of the draft
// for it. Names and numbers are read with what the request held when it was sent (`map`, see `Draft.build`), so a line
// that was taken away since does not shift the answer onto another. A place that the table does not hold is told in the
// band, in words only. Nothing runs when the module is loaded.

import { lazy, t } from '../../i18n.js';

const SERVER_FIELD = /^upstreams\.([A-Za-z0-9_-]{1,64})\.servers\[([0-9]{1,3})\]\.(address|weight|max_fails|fail_timeout_ms)$/;
const TLS_FIELD = /^upstreams\.([A-Za-z0-9_-]{1,64})\.tls\.(ca|server_name)$/;
const BALANCE_FIELD = /^upstreams\.([A-Za-z0-9_-]{1,64})\.(balance|hash_policy|hash_key)$/;
const HEALTH_FIELD = /^upstreams\.([A-Za-z0-9_-]{1,64})\.health\.(path|host|interval_ms|timeout_ms|fails|passes|status)$/;
const STICKY_FIELD = /^upstreams\.([A-Za-z0-9_-]{1,64})\.sticky\.(cookie|ttl_ms|path|domain|same_site)$/;
const SERVERS = /^upstreams\.([A-Za-z0-9_-]{1,64})\.servers$/;
export const ENGINE_FIELD = /^upstreams\.([A-Za-z0-9_-]{1,64})\.engine$/;
const GROUP = /^upstreams\.([A-Za-z0-9_-]{1,64})$/;
const RATE_FIELD = /^rate_limit\.(rate|burst|keys|exempt_cidrs)$/;
const RESPONSE_FIELD = /^(block_response|upstream_error_response)\.(content_type|body)$/;
const FILE = /^files\[([0-9]{1,3})\]$/;
const SITE = /^sites\[([0-9]{1,4})\](?:\.(name|hosts|certificate|certificate\.chain|certificate\.key|certificate\.acme))?$/;
const SITE_HOST = /^sites\[([0-9]{1,4})\]\.hosts\[([0-9]{1,4})\]$/;
const ROUTE = /^routes\[([0-9]{1,4})\](?:\.(host|path|path_regex|priority|upstream|max_body|records|capture|inspect_response|access|stream|rewrite\.host|rewrite\.path|rewrite\.query|rewrite\.request_headers|rewrite\.response_headers))?$/;
const HOST_POLICY = /^host_policies\[([0-9]{1,4})\](?:\.(name|hosts|access|rate_limit|rate_limit\.rate|rate_limit\.burst|rate_limit\.keys|rate_limit\.exempt_cidrs|expose_waf_debug_headers|block_response|block_response\.content_type|block_response\.body|upstream_error_response|upstream_error_response\.content_type|upstream_error_response\.body|reputation))?$/;
const HOST_POLICY_HOST = /^host_policies\[([0-9]{1,4})\]\.hosts\[([0-9]{1,4})\]$/;

// The places that are a key alone. A `Map`, so that a name from outside cannot find what every object has.
const FIXED = new Map([
  ['upstreams', { screen: 'upstreams', panel: null, cid: 'groups', field: 'notice' }],
  ['default_upstream', { screen: 'upstreams', panel: null, cid: 'default', field: 'default' }],
  ['access', { screen: 'policy', panel: null, cid: 'access', field: 'notice' }],
  ['rate_limit', { screen: 'policy', panel: null, cid: 'rate', field: 'notice' }],
  ['expose_waf_debug_headers', { screen: 'policy', panel: null, cid: 'expose', field: 'notice' }],
  ['block_response', { screen: 'policy', panel: null, cid: 'block', field: 'notice' }],
  ['upstream_error_response', { screen: 'policy', panel: null, cid: 'upstream_error', field: 'notice' }],
  ['reputation', { screen: 'policy', panel: null, cid: 'reputation', field: 'notice' }],
  ['sites', { screen: 'sites', panel: null, cid: 'sites', field: 'notice' }],
  ['routes', { screen: 'routes', panel: null, cid: 'routes', field: 'notice' }],
  ['host_policies', { screen: 'policy', panel: null, cid: 'host_policies', field: 'notice' }],
]);

// What a key of the health check of a group stands for, as the field of its panel. The range of the status codes is two
// fields, and a refusal of it is told at the first. A `Map`, for the same reason as above.
const HEALTH_FIELDS = new Map([
  ['path', 'health_path'],
  ['host', 'health_host'],
  ['interval_ms', 'health_interval_ms'],
  ['timeout_ms', 'health_timeout_ms'],
  ['fails', 'health_fails'],
  ['passes', 'health_passes'],
  ['status', 'health_from'],
]);

// What a key of the sticky sessions of a group stands for, as the field of its panel. A `Map`, for the same reason as above.
const STICKY_FIELDS = new Map([
  ['cookie', 'sticky_cookie'],
  ['ttl_ms', 'sticky_ttl_ms'],
  ['path', 'sticky_path'],
  ['domain', 'sticky_domain'],
  ['same_site', 'sticky_same_site'],
]);

// What a key under a site stands for, as the field of its panel. A `Map`, for the same reason as above.
const SITE_FIELDS = new Map([
  ['name', 'name'],
  ['hosts', 'hosts'],
  ['certificate', 'certificate'],
  ['certificate.chain', 'chain'],
  ['certificate.key', 'key'],
  ['certificate.acme', 'renew_before_days'],
]);

// What a key under a route stands for: a part that is told as a whole has a number of its own, made from the number of the route.
const ROUTE_FIELDS = new Map([
  ['host', 'host'],
  ['path', 'path'],
  // The path and the regular expression are typed in one field.
  ['path_regex', 'path'],
  ['priority', 'priority'],
  ['upstream', 'upstream'],
  ['max_body', 'max_body'],
  ['records', 'records'],
  ['capture', 'capture'],
  ['inspect_response', 'inspect_response'],
  ['rewrite.host', 'rewrite_host'],
  ['rewrite.path', 'rewrite_path'],
]);
const ROUTE_PARTS = new Map([
  ['access', 'access'],
  ['stream', 'stream'],
  ['rewrite.query', 'query'],
  ['rewrite.request_headers', 'request_headers'],
  ['rewrite.response_headers', 'response_headers'],
]);

function placeOfRoute(cid, key) {
  if (key === undefined) return { screen: 'routes', panel: cid, cid, field: 'notice' };
  if (ROUTE_PARTS.has(key)) return { screen: 'routes', panel: cid, cid: `${cid}.${ROUTE_PARTS.get(key)}`, field: 'notice' };
  return { screen: 'routes', panel: cid, cid, field: ROUTE_FIELDS.get(key) };
}

// What a key of a response body stands for at the top: the number of the body, which the screen gives its fields.
const RESPONSE_CIDS = new Map([
  ['block_response', 'block'],
  ['upstream_error_response', 'upstream_error'],
]);

// What a key under a host policy stands for: the field of the policy (the choices of the WAF detection headers and of the IP reputation are two), or of one of its four parts (null: the policy),
// which have numbers of their own, made from the number of the policy. A part as a whole is told above its fields.
const HOST_POLICY_FIELDS = new Map([
  ['name', { part: null, field: 'name' }],
  ['hosts', { part: null, field: 'hosts' }],
  ['access', { part: 'access', field: 'notice' }],
  ['rate_limit', { part: 'rate', field: 'notice' }],
  ['rate_limit.rate', { part: 'rate', field: 'rate' }],
  ['rate_limit.burst', { part: 'rate', field: 'burst' }],
  ['rate_limit.keys', { part: 'rate', field: 'keys' }],
  ['rate_limit.exempt_cidrs', { part: 'rate', field: 'exempt_cidrs' }],
  ['expose_waf_debug_headers', { part: null, field: 'expose' }],
  ['block_response', { part: 'block', field: 'notice' }],
  ['block_response.content_type', { part: 'block', field: 'content_type' }],
  ['block_response.body', { part: 'block', field: 'body' }],
  ['upstream_error_response', { part: 'upstream_error', field: 'notice' }],
  ['upstream_error_response.content_type', { part: 'upstream_error', field: 'content_type' }],
  ['upstream_error_response.body', { part: 'upstream_error', field: 'body' }],
  ['reputation', { part: null, field: 'reputation' }],
]);

function placeOfHostPolicy(cid, key) {
  if (key === undefined) return { screen: 'policy', panel: cid, cid, field: 'notice' };
  const { part, field } = HOST_POLICY_FIELDS.get(key);
  return { screen: 'policy', panel: cid, cid: part === null ? cid : `${cid}.${part}`, field };
}

/**
 * The place of `at` in the draft: `{ screen, panel, cid, field }`, with `line` the line of its box (from 1) for one host
 * of a site or of a host policy, or null for a place that the table does not hold. A number past what the request held
 * is such a place.
 */
export function locate(at, map) {
  if (typeof at !== 'string') return null;
  if (FIXED.has(at)) return FIXED.get(at);
  let match = RATE_FIELD.exec(at);
  if (match !== null) return { screen: 'policy', panel: null, cid: 'rate', field: match[1] };
  match = RESPONSE_FIELD.exec(at);
  if (match !== null) return { screen: 'policy', panel: null, cid: RESPONSE_CIDS.get(match[1]), field: match[2] };
  match = FILE.exec(at);
  if (match !== null) return map.files[Number(match[1])] ?? null;
  match = SITE_HOST.exec(at);
  if (match !== null) {
    const site = map.sites[Number(match[1])];
    const line = site?.hostLines[Number(match[2])];
    return line === undefined ? null : { screen: 'sites', panel: site.cid, cid: site.cid, field: 'hosts', line };
  }
  match = SITE.exec(at);
  if (match !== null) {
    const site = map.sites[Number(match[1])];
    if (site === undefined) return null;
    return { screen: 'sites', panel: site.cid, cid: site.cid, field: match[2] === undefined ? 'notice' : SITE_FIELDS.get(match[2]) };
  }
  match = ROUTE.exec(at);
  if (match !== null) {
    const cid = map.routes[Number(match[1])];
    return cid === undefined ? null : placeOfRoute(cid, match[2]);
  }
  match = HOST_POLICY_HOST.exec(at);
  if (match !== null) {
    const policy = map.hostPolicies[Number(match[1])];
    const line = policy?.hostLines[Number(match[2])];
    return line === undefined ? null : { screen: 'policy', panel: policy.cid, cid: policy.cid, field: 'hosts', line };
  }
  match = HOST_POLICY.exec(at);
  if (match !== null) {
    const policy = map.hostPolicies[Number(match[1])];
    return policy === undefined ? null : placeOfHostPolicy(policy.cid, match[2]);
  }
  match = SERVER_FIELD.exec(at);
  if (match !== null) {
    const group = map.groups.get(match[1]);
    const server = group?.servers[Number(match[2])];
    return server === undefined ? null : { screen: 'upstreams', panel: group.cid, cid: server, field: match[3] };
  }
  match = TLS_FIELD.exec(at);
  if (match !== null) return placeOfGroup(map, match[1], match[2]);
  match = BALANCE_FIELD.exec(at);
  if (match !== null) return placeOfGroup(map, match[1], match[2]);
  match = HEALTH_FIELD.exec(at);
  if (match !== null) return placeOfGroup(map, match[1], HEALTH_FIELDS.get(match[2]));
  match = STICKY_FIELD.exec(at);
  if (match !== null) return placeOfGroup(map, match[1], STICKY_FIELDS.get(match[2]));
  match = ENGINE_FIELD.exec(at);
  if (match !== null) return placeOfGroup(map, match[1], 'engine');
  match = SERVERS.exec(at);
  if (match !== null) return placeOfGroup(map, match[1], 'servers');
  match = GROUP.exec(at);
  if (match !== null) return placeOfGroup(map, match[1], 'name');
  return null;
}

function placeOfGroup(map, name, field) {
  const group = map.groups.get(name);
  return group === undefined ? null : { screen: 'upstreams', panel: group.cid, cid: group.cid, field };
}

/** The fault of what the band tells, not tied to a field. */
export function barFault(words) {
  return { screen: null, panel: null, cid: null, field: 'bar', words };
}

/** The fault for a refusal in `words` about the place `at`. */
export function faultAt(at, map, words) {
  const place = locate(at, map);
  if (place === null) return barFault(words);
  if (place.line !== undefined) {
    const { line, ...rest } = place;
    return { ...rest, words: lazy(() => `${t('edit.at.line', { n: line })} ${words}`) };
  }
  return { ...place, words };
}

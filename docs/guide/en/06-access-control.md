# Chapter 6. Access Control and Rate Limiting

This chapter describes the policies that refuse requests before a route is chosen: the global access control (`access`), the global rate limit (`rate_limit`), IP reputation (`reputation`), the host policies (`host_policies`), and the country database (`geo`). It also describes the WAF detection headers (`expose_waf_debug_headers`), which add the rule IDs that the WAF reports to a response, and the bodies of the responses to a blocked request and to an upstream error (`block_response` and `upstream_error_response`). These two do not refuse anything, but the global value and the per-host values combine in the same way as for the access control and the rate limit, so they are described here.

It first shows where the policies take effect in the order of request checks. It then goes through the setting keys one by one and shows how the host policies combine with the global settings. The full rules for the setting keys are in Appendix A (Operator Reference), so this chapter refers you there.

## 6.1 Overview

The top-level `access`, `rate_limit`, `reputation`, `host_policies`, and `geo` of the configuration file define the policies that refuse requests before a route is looked up.

| Setting key | Content |
|---|---|
| `access` | The global access control. It refuses clients by network and by country |
| `rate_limit` | The global rate limit. It sets the number of requests per second that one client may keep making |
| `reputation` | IP reputation. It refuses requests from IP addresses on the reputation list (see section 6.12) |
| `reputation_store` | The store for the reputation lists, the networks that are excluded from the IP reputation check, and the place to fetch the list from (`feed`). Write it when you use IP reputation (see section 6.12) |
| `host_policies` | The host policies. They apply to each host instead of the global settings |
| `geo` | The country database. It determines the country of the client address when a country list is used |
| `expose_waf_debug_headers` | The WAF detection headers. They add the rule IDs that the WAF reports to the response of the upstream |
| `block_response` | The body of the response to a request that a rule blocked (a status code of 400 to 599) |
| `upstream_error_response` | The body of the 502 that the proxy returns because the upstream failed |

- **Omitting**: all nine are optional. An omitted `access`, `rate_limit`, or `host_policies` is not applied. An omitted `reputation` or `expose_waf_debug_headers` is off (`false`). An omitted `reputation_store` means that there is no store for the lists, so IP reputation cannot be used. To turn `reputation` on globally or for any host, `reputation_store` is needed. An omitted `block_response` or `upstream_error_response` means that no body of that kind is added.
- **A configuration with `managed`**: `access`, `rate_limit`, `reputation`, `host_policies`, `expose_waf_debug_headers`, `block_response`, and `upstream_error_response` are written in the version, not in the configuration file (see Chapter 5). The configuration file cannot have `reputation` or `expose_waf_debug_headers` even as `false`. `geo` and `reputation_store` are written in the configuration file.
- **Loading**: the values are read at start and at a configuration reload (see Chapter 9). After a successful reload or apply, new connections use the new settings. Existing connections keep the previous settings (see section 9.2). With a managed configuration, the selected and running versions can differ (see section 5.13).
- **`access` of a route**: a separate setting that takes effect after a route is chosen. Its form and its rules for refusing are the same as those of the global `access`. See "`forward`" in Appendix A (Operator Reference).
- **Admin route**: `admin.route` gets none of these policies. The only network restriction that applies to it is `admin.route.access`. Neither the WAF detection headers nor the configured response bodies are added to the responses of this route. The responses of the admin process are forwarded as they are.

## 6.2 Order of Request Checks

To see where the policies take effect, start with the order of the checks. The proxy checks a request in the following order, and the first check that refuses the request decides its response.

| Order | Check | Response | `reason` in the log |
|---|---|---|---|
| 1 | Header section checks | 400, 414, 431, and so on | A fixed phrase for each violation of the header section |
| 2 | ACME challenge (on a normal listener and a redirect listener, when there is a certificate that has `acme`) | 200 with the challenge file as the body, or 404 | `acme challenge` |
| 3 | Admin route (in a configuration with `managed`, when `Host` is `admin.route.host`). Whether a TLS connection used the certificate of the admin route in the handshake, whether the connection is not plain, and whether `admin.route.access` allows it | 421, 404, 403 | `admin host on another certificate`, `admin host over plain http`, `denied by route access` |
| 4 | The access control that applies to the request (the `access` of the host policy whose hosts match the `Host`, or the global `access` if there is none) | 403 | `denied by access` |
| 5 | The IP reputation that applies to the request (likewise, the `reputation` of the host policy or the global one). The client address is on the reputation list | 403 | `denied by reputation` |
| 6 | The rate limit that applies to the request (likewise, the `rate_limit` of the host policy or the global one) | 429 (`Retry-After: 1`) | `too many requests` |
| 7 | Whether the `Host` of a TLS connection is among the hosts of the certificate used in the handshake | 421 | `host not covered by the certificate` |
| 8 | Route (the default upstream if there is none) | 404 | `no route matches` |
| 9 | The `access` of the route | 403 | `denied by route access` |
| 10 | `Content-Length` and the `max_body` of the route | 413 | `body over the limit of the route` |
| 11 | Body type | 415 | `body type not supported` |

This chapter is about checks 4 to 6. A request that falls under check 3 does not go through checks 4 to 10 and is forwarded to the admin process. The redirect listener responds with a redirect or 404 after check 6, and does not read the body. The admin host skips checks 4 to 6.

- **Settings that apply in checks 4 to 6**: the `Host` of the request decides them (see section 6.6).
- **Where they apply**: checks 4 to 6 apply in the same way to requests that match a bypass route, to the redirect listener, and to requests to an upstream that uses a detect-only generation. Even if the inspector process is stopped, the refusing response does not change. They do not apply to the monitoring listener.
- **What is not counted**: a request refused in check 1 and a challenge answered in check 2 are not counted by the access control, IP reputation, or the rate limit. A request refused in check 4 or 5 is not counted in the rate limit table of check 6 either.
- **Body and connection**: a request refused in checks 3 to 10 gets its response before the body is read. On an HTTP/1.1 connection, when a request with a body is refused, the connection is closed after the response.
- **Checking that the log can be kept**: on a route whose `records` is `required`, the proxy checks after check 10 that it can keep the log. If it cannot, for example because the records shipper is behind, it refuses the request with 503 before the body is read, and `reason` in the log is `records cannot be kept` (see section 7.4).
- **Logs and metrics**: a refused request appears in the log (`class` is `rejected`). A request refused in check 4, 5, or 6 is counted in `tukuyomi_policy_refusals_total` in `/metrics`, whether the global settings or a host policy refused it (see Chapter 9).
- **WAF detection headers and response bodies**: the responses to requests refused here get neither. The response to a request that a rule blocked gets no WAF detection headers, and gets the body of `block_response` if you set one and the status code is 400 to 599 (see sections 6.7 and 6.8).

## 6.3 Client and Country

The `access`, `rate_limit`, and `reputation` of the global settings and of the host policies, the `access` of a route, and `admin.route.access` all look at the same client address. The country is also determined from that address.

How the client address is decided depends on the peer that sent the request.

- For a request from a peer in `trusted_proxies`, it is decided from `X-Forwarded-For`.
- For a request from a peer that is not trusted, that peer is the client. What that peer claims in `X-Forwarded-For` and similar headers is discarded.

On a listener with `proxy_protocol`, the peer is the source address in the PROXY protocol header, or the address that the connection came from when the header has no address. `trusted_proxies` is checked against that peer (see section 3.9).

For the full rules, see "Client Address" in Appendix A (Operator Reference).

The case that needs care is an intermediary placed in front of the proxy.

- **An intermediary that does not add an `X-Forwarded-For` line**: it is the client, whether or not it is in `trusted_proxies`.
- **An intermediary that does not pass on the client address**: the clients behind it cannot be told apart. The country is decided by the address of the intermediary, and the rate limit counts them as one client. IP reputation also checks the address of the intermediary, so if that address is on the list, all the clients that come through the intermediary are refused together (see section 6.12).

## 6.4 Access Control (`access`)

Write the global access control in `access`. It has the same form as the `access` of a route and refuses by the same rules.

```text
{"deny_cidrs"?, "allow_cidrs"?, "deny_countries"?, "allow_countries"?}
```

| Setting key | Content |
|---|---|
| `deny_cidrs`, `allow_cidrs` | A list of networks. Written in the same way as `trusted_proxies` |
| `deny_countries`, `allow_countries` | A country list. A country is two uppercase letters of ISO 3166-1 alpha-2 (such as `JP`) or `UNKNOWN` |

For the range of each setting key, see "`access`" in Appendix A (Operator Reference).

- **Omitting**: all four are optional. An omitted setting key is an empty list, and if all four are empty, nobody is refused.
- **Refused clients**: a client is refused if any of the following applies.
  - It is in `deny_cidrs`
  - Its country is in `deny_countries`
  - `allow_cidrs` is not empty and the client is not in it
  - `allow_countries` is not empty and the country of the client is not in it
- **Both `allow_cidrs` and `allow_countries`**: only the clients that are in both pass. There is no way to let a network through regardless of its country.
- **Refusing response**: 403 with an empty body, without `Retry-After`.
- **Country lists and `geo`**: a country list needs `geo` (see section 6.9).

For example:

```json
"access": {
  "deny_cidrs": ["198.51.100.0/24"],
  "allow_countries": ["JP", "UNKNOWN"]
}
```

This example refuses clients of `198.51.100.0/24` and clients of countries other than `JP` and `UNKNOWN`.

The global `access` applies to requests that passed the header section checks (except ACME challenges and the admin route). If a host policy has its own `access`, though, requests to the hosts of that policy get that `access` instead of the global one (see section 6.6).

## 6.5 Rate Limits (`rate_limit`)

Write the global rate limit in `rate_limit`.

```text
{"rate", "burst", "keys", "exempt_cidrs"?}
```

| Setting key | Meaning |
|---|---|
| `rate` | The number of requests per second that one client may keep making |
| `burst` | The burst allowance: the number of requests let through back to back after an idle period. Up to `burst + 1` requests in a row pass, and refusal starts from the next one |
| `keys` | The maximum number of clients tracked |
| `exempt_cidrs` | Clients that are not counted (excluded networks). Written in the same way as `trusted_proxies`. Empty if omitted |

For the range of each setting key, see "Rate Limits (`rate_limit`)" in Appendix A (Operator Reference).

For example:

```json
"rate_limit": {
  "rate": 50,
  "burst": 100,
  "keys": 65536,
  "exempt_cidrs": ["192.0.2.0/24"]
}
```

This example lets one client make up to 50 requests per second. A client that has been idle gets up to 101 requests (`burst + 1`) through back to back. Up to 65536 clients are tracked, and clients in `192.0.2.0/24` are not counted.

Counting works as follows.

- **Unit of counting**: requests are counted one by one, not connections. In HTTP/2 and HTTP/3, each stream is counted.
- **Requests that pass**: a client that has been idle gets up to `burst + 1` requests through back to back, and the next one is refused. After that, one more request passes for each 1/`rate` seconds of waiting. A refused request does not change that client's count.
- **Unit of a client**: clients are counted per address for IPv4 and per upper 64 bits (/64) for IPv6. Changing the address within the same /64 does not increase the count.
- **Refusing response**: 429 with an empty body and a `Retry-After` whose value is always `1`.
- **Clients that are not counted**: the clients in `exempt_cidrs`, such as monitoring programs. They are not excluded from the access control, which applies before the rate limit.

Note the following about the size of the table that counts clients.

- **`keys` and memory**: `keys` is the maximum number of clients counted at the same time. One client takes about 100 bytes, so a `keys` of 1048576 takes about 100 MB. The total of the global `keys` and the `keys` of the host policies that have their own table also has a maximum.
- **When the table is full**: if the oldest client still has a count in the table, that client is removed to make room for the new one. A new client is never refused for lack of room. A removed client starts as a new client the next time it comes and again passes up to `burst + 1` requests, so the limit for that client is loosened once.
- **Number of removed clients**: it appears in `tukuyomi_rate_limit_evicted_total`. If requests come from many addresses, real clients are removed from the table and the limit is loosened, so make `keys` sufficiently larger than the number of clients that come at the same time.
- **Restart and reload**: the table is in the proxy's memory and is emptied by a restart. At a configuration reload, the global table continues if both the old and the new configuration have the global `rate_limit` and `keys`, `rate`, and `burst` are all the same. If any of them differs, or one of the two has no global `rate_limit`, counting starts from 0 in a new table, and the proxy writes a `reload: rate limit table started anew` line.

## 6.6 Host Policies (`host_policies`)

Write the host policies in `host_policies`. They are per-host settings that apply in place of the global access control, rate limit, IP reputation, WAF detection headers, and response bodies.

```text
[{"name", "hosts", "access"?, "rate_limit"?, "reputation"?, "expose_waf_debug_headers"?, "block_response"?, "upstream_error_response"?}, ..]
```

| Setting key | Meaning |
|---|---|
| `name` | The name. Two entries cannot have the same name. It is used to carry over rate limit tables |
| `hosts` | The hosts to apply to. The same form as the `host` of a route, without a port (a lowercase name, or `*.` and a name) |
| `access` | The access control for these hosts. The same form as the global `access` |
| `rate_limit` | The rate limit for these hosts. The same form as the global `rate_limit` with all of `rate`, `burst`, and `keys` written, or `{}` |
| `reputation` | IP reputation for these hosts: `true` (on) or `false` (off). If omitted, the global value is inherited (see section 6.12) |
| `expose_waf_debug_headers` | The WAF detection headers for these hosts: `true` (on) or `false` (off). If omitted, the global value is inherited (see section 6.7) |
| `block_response` | The body for the blocked requests of these hosts: `{"content_type", "body"}` or `{}`. If omitted, the global body is inherited (see section 6.8) |
| `upstream_error_response` | The body for the upstream errors of these hosts. The same form as `block_response` (see section 6.8) |

- **Hosts that cannot be written**: the same host cannot be written twice, not even in different entries, and the host of the admin route (`admin.route.host`) cannot be written. The number of entries and the number of hosts each have a maximum.
- **Empty entries**: an entry that has none of `access`, `rate_limit`, `reputation`, `expose_waf_debug_headers`, `block_response`, and `upstream_error_response` is rejected. A `false` or a `{}` counts as written.
- **How an entry is chosen**: by the `Host` that the proxy received, in the same way as for routes. Case is ignored, one trailing `.` is dropped, and a valid port is not used in the comparison. A named host matches before a `*.` host, and a longer `*.` host before a shorter one. Only one entry is chosen. If the proxy can read the `Host` but no entry matches, the global settings apply.
- **When the `Host` cannot be read**: the proxy checks the global settings and the `access` and `rate_limit` of every entry. It also checks IP reputation if it is on globally or in any entry. In this case the response does not get the WAF detection headers or a body from `block_response` or `upstream_error_response`.

Access control and rate limiting each take one of the following three forms. The table also shows the wording on the admin screens.

| How to write | Admin screen wording | Access control | Rate limit |
|---|---|---|---|
| Do not write the setting key | Inherit | The global `access` applies | Counted in the global table. Requests from the same client are counted together with those to other hosts |
| Write a value | Settings for this host | This `access` applies instead of the global one | Counted in the table of this host policy instead of the global one |
| `{}` | Not used | Nobody is refused | Not counted |

The value of `expose_waf_debug_headers` and of `reputation` is only `true` or `false`; `{}` and `null` are rejected.

`block_response` and `upstream_error_response` also take the same three forms as the access control. If you do not write one, the global body is used. `{}` gives no body for these hosts. Writing both `content_type` and `body` gives these hosts their own body. Writing only one of the two is rejected.

For example:

```json
"host_policies": [
  {"name": "app", "hosts": ["app.example.com"], "access": {"allow_cidrs": ["203.0.113.0/24"]}},
  {"name": "api", "hosts": ["api.example.com", "*.api.example.com"], "rate_limit": {"rate": 20, "burst": 40, "keys": 65536}},
  {"name": "status", "hosts": ["status.example.com"], "access": {}, "rate_limit": {}}
]
```

In this example, the hosts are handled as follows.

- `app.example.com`: only clients in `203.0.113.0/24` can use it (the global `access` does not apply). Its rate limit is counted in the global table.
- `api.example.com` and `*.api.example.com`: the global `access` applies. Their rate limit is counted in the table of this entry.
- `status.example.com`: neither access control nor a rate limit applies.

Three points need care.

- **Each setting is inherited on its own**: global refusals by `access` (including a `deny_cidrs` added in a hurry) do not take effect for hosts whose access control is set to "Settings for this host" or "Not used". When you change the global `access`, also review those host policies.
- **Requests that arrive with another `Host`**: a host policy applies only to requests that arrive with its `Host`. Requests with a `Host` that no entry matches (a name that is in no entry, an IP address, and so on) may reach the same upstream through the default upstream, a route without `host`, or a `*.` route, and only the global settings apply to them. Writing a route for each host and leaving the default upstream empty avoids this.
- **Adding an entry for one host**: only one entry is chosen for a request, and a setting key that the added entry does not write comes from the global settings, not from another matching `*.` entry. For example, when the `*.example.com` entry has an `access`, adding an `app.example.com` entry that writes only one of `rate_limit`, `reputation`, and `expose_waf_debug_headers` means that the `access` of `*.example.com` no longer applies to `app.example.com`; the global `access` does. The same holds for the WAF detection headers: if you turn them on globally and off in the `*.example.com` entry, a host `app.example.com` that has an entry with only `access` follows the global value, so it gets the headers. IP reputation is the same. For example, if it is off globally and on only in the `*.example.com` entry, adding an entry for `app.example.com` with only `access` makes that host inherit the global value, so IP reputation is off for it. The bodies (`block_response` and `upstream_error_response`) are the same: if the added entry does not write them, the global body is used.
  To make an entry for one host:
  - If an entry names only this host, add the settings there.
  - If the host is listed with other hosts, remove it from that entry and move it to its own entry.
  - If only a `*.` entry matches, add an entry for the exact host name. A wildcard and an exact host name that it matches can be in different entries, for example `*.example.com` and `app.example.com`.

  In every case, copy the settings that the host still needs, such as `access`, to the new entry. A `rate_limit` in the new entry has its own counter.

Only an entry whose `rate_limit` has `rate`, `burst`, and `keys` has its own rate limit table. An entry that omits `rate_limit` shares the global table, and an entry with `{}` does not count requests. Because the tables count separately, the requests of one client to several hosts together can exceed the global `rate`.

At a configuration reload, a dedicated table is carried over when an entry with the same `name` has a dedicated table both before and after, and `keys`, `rate`, and `burst` are all the same. Any other dedicated table starts counting from empty.

For the detailed rules, such as how a `Host` that is an IPv6 address is handled, see "Host Policies (`host_policies`)" in Appendix A (Operator Reference).

## 6.7 WAF Detection Headers (`expose_waf_debug_headers`)

When you look into a false positive, for example in detect-only mode, you may want to see which rules a request matched without opening the log. When `expose_waf_debug_headers` is on and the WAF reports at least one rule ID for a request that passes inspection, the proxy adds the WAF detection headers to the response of the upstream.

```text
X-WAF-Hit: 1
X-WAF-RuleIDs: 942100,949110
```

`X-WAF-Hit` is always `1`, and `X-WAF-RuleIDs` lists the reported rule IDs joined with `,` (the value here is only an example). The two headers always come together.

`X-WAF-RuleIDs` lists the IDs in the same order as `rules` in the request log. In detect-only mode, the proxy appends the ID of the rule that would have blocked the request (`rule` in the log) if that ID is positive and is not already in the list. If this would exceed 16 IDs, it keeps the first 15 and the appended ID. Nothing shows that IDs were cut. You can find the log line with the `X-Request-ID` of the response (see Chapter 7).

The headers are not added to the response to a request that a rule blocked, to a 403 from the access control or IP reputation, to a 429 from the rate limit, to a response of a bypass route, to a response that the proxy makes itself, or to a response of the admin route (`admin.route`). If the upstream returns a header of the same name, the proxy removes it, even when this setting is off. Editing these two headers in the `rewrite.response_headers` of a route does not change what the client receives: the values of `set` and `add` are not sent, and `remove` cannot suppress the headers that the proxy adds.

Clients can see the rule IDs. They show which rule a request hit, so they are a clue for an attacker. If a CDN or another cache serves a stored response to a different client, that client can see the IDs too. After you turn the headers off, or after a 304 that revalidates the response, the IDs in a stored response may remain. There is no setting to limit the headers by the client address. Turn them on only for the host that you are checking, only while you check, and turn them off when you are done.

They are off when omitted. To turn them on for one host only, do not write the global setting. Write `expose_waf_debug_headers` in the entry of that host in `host_policies`. For how to make that entry, see section 6.6. The following example assumes that there are no other host policies.

```json
"host_policies": [
  {"name": "check", "hosts": ["check.example.com"], "expose_waf_debug_headers": true}
]
```

This is an excerpt of a configuration. In this example, only the responses for `check.example.com` get the headers, and the other hosts follow the global value (off, because it is omitted). To turn them on for all hosts, write `"expose_waf_debug_headers": true` at the top level of the configuration file (or at the top level of the version, in a configuration with `managed`). Then `false` in a host policy turns them off for all the hosts to which that entry applies.

When you turn the headers off, check the running version of the managed configuration as well (see section 5.13).

Note the following.

- **Relation to the log**: when the `records` of the route is `security`, the log of a request that matched a rule and was let through as usual is not written, so a response can have the headers and have no log line. A request that was let through in detect-only mode although a rule would have blocked it is logged.
- **Metrics**: in `tukuyomi_waf_rule_hits_total`, `block` counts the requests that a rule blocked, and `detect` counts the requests that a rule would have blocked but that were let through in detect-only mode (`reason` is `detected by a rule` in the log). These counts do not match the number of responses that got the headers.

For the detailed conditions and the order of the IDs, see "WAF Detection Headers" in Appendix A (Operator Reference).

## 6.8 Response Bodies (`block_response` and `upstream_error_response`)

When a rule blocks a request, or when the proxy returns 502 because the upstream failed, the response has no body by default. The response still has an `X-Request-ID` header. Including an explanation and the request ID in a body lets users report a problem without having to inspect the headers. The following two setting keys add a body to these two kinds of response.

| Setting key | The response that gets the body |
|---|---|
| `block_response` | The response to a request that a rule blocked (a status code of 400 to 599) |
| `upstream_error_response` | The 502 that the proxy returns because of the upstream |

At the top level, omitting either setting leaves that body off by default. To configure a body, specify both `content_type` and `body`. In a host policy, omitting the setting inherits the global value, and `{}` disables the body for that host (see section 6.6).

```text
{"content_type", "body"}
```

- **`content_type`**: `text/html`, `text/plain`, or `application/json`.
- **`body`**: 1 to 4096 bytes (UTF-8). It is sent as written.
- **`::REQUEST_ID::`**: you can include it once in the body. The proxy replaces it with the request ID from the `X-Request-ID` header of the response. The `id` field in the log has the same value. The body must stay within 4096 bytes even with the longest ID (33 bytes), so a body that includes `::REQUEST_ID::` can be at most 4077 bytes.
- **A JSON body**: it must be one valid JSON value, and an object cannot have the same key twice. `::REQUEST_ID::` can be written only inside a string value.

`block_response` is added to the response to a request that a rule blocked, when the status code is 400 to 599. It is not added when a rule blocks with another status code, such as 200 or 302. In detect-only mode the rules of the operator do not block, so nothing is added for them. A block by a rule of the inspector process itself (for example, when the request body cannot be parsed) gets it even in detect-only mode.

`upstream_error_response` is added when the proxy returns 502 because of the upstream: there is no server it can use, it cannot connect, or the response headers do not arrive in time or are invalid (including headers that are too large). If the proxy tries another server, it uses this body only if it ultimately returns 502 because of an upstream failure. It is also added on a bypass route. Once forwarding of the response has begun, a failure does not replace it with a 502 response. If the time limit for the whole request expires, the proxy returns 503, and this body is not added.

Neither configured body is used for the following responses: a 403 from the access control or IP reputation, a 429 from the rate limit, a 404 when no route matches, a 503 when the request cannot be inspected, a 503 for congestion, the responses of the admin route (`admin.route`), and the responses to requests whose `Host` cannot be read. On `admin.route`, no configured body is used even when a rule blocks the request or the proxy cannot connect to the admin process. A response that already has a body keeps it, such as the HTML and JSON that the admin process returns and the file for an ACME challenge. Of two 403 responses, the one from a rule gets the body and the one from the access control or IP reputation does not. The body of a response that the upstream returned itself (403, 502, 503, and so on) is not replaced.

For a response whose body the proxy makes from these settings, it sets `Content-Type` and `Content-Length`, and also `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Pragma: no-cache`. For HTML, it also sets a `Content-Security-Policy` that restricts running scripts and loading CSS, images, and fonts from outside. The `<style>` element and `style` attributes in the page, images from `data:` URLs, and links can be used. Form submission and embedding in another page do not work. You cannot change these headers, and editing them in the `rewrite.response_headers` of a route has no effect. The response to HEAD has the same headers as for GET and no body.

The following example writes an HTML body globally and a JSON body only for the API host (`data.example.com`). The body does not change with the `Accept` header, so give the API host a JSON body in its host policy.

```json
"block_response": {
  "content_type": "text/html",
  "body": "<!doctype html><title>Access denied</title><h1>Access denied</h1><p>Your request could not be accepted. When you contact us, please tell us this ID.</p><p>ID: ::REQUEST_ID::</p>"
},
"upstream_error_response": {
  "content_type": "text/html",
  "body": "<!doctype html><title>Temporarily unavailable</title><h1>Temporarily unavailable</h1><p>Please try again later. When you contact us, please tell us this ID.</p><p>ID: ::REQUEST_ID::</p>"
},
"host_policies": [
  {
    "name": "data-api",
    "hosts": ["data.example.com"],
    "block_response": {"content_type": "application/json", "body": "{\"error\": \"blocked\", \"request_id\": \"::REQUEST_ID::\"}"},
    "upstream_error_response": {"content_type": "application/json", "body": "{\"error\": \"upstream_unavailable\", \"request_id\": \"::REQUEST_ID::\"}"}
  }
]
```

This is an excerpt of a configuration. In this example, every host except `data.example.com` returns the HTML body, both when a rule blocks a request and when the upstream fails, and `data.example.com` returns the JSON body. For how to make the entry for `data.example.com`, see section 6.6.

Note the following.

- **Anyone can see the body**: it is shown under the name of the site that the proxy protects. Do not write secrets, customer information, internal contact details, or the detailed reason for a failure. A person who can change the settings decides the text and the links that appear under the name of the site. Do not put the request ID in an external URL, such as the query string of a link.
- **Users of an API**: have them read the body according to `Content-Type`. If they decide the form of the body from the status code alone, they may read an HTML body as JSON.
- **The kind of response may show**: clients may be able to tell a rule block, an access control refusal, and an upstream failure apart from whether there is a body and what it says. Even for HEAD, `Content-Length` can be a clue. If you do not want this to be known, do not set the bodies.
- **More data is sent**: even a small blocked request gets a body of up to 4 KiB.
- **A CDN or cache in front of the proxy**: check whether it caches error responses or replaces them with its own error pages.
- **The log**: to find the log line from a request ID that a user gives you, see section 7.2. The body itself is not logged.

For the detailed conditions and rules, see "Response Bodies for Blocked Requests and Upstream Errors" in Appendix A (Operator Reference).

## 6.9 Country Database (`geo`)

`geo` is the database that determines the country of the client address when you use a country list (`deny_countries` and `allow_countries`). Write both of its setting keys, `country_db` and `sha256`.

```text
{"country_db", "sha256"}
```

For example (the value of `sha256` is an example; write the value that `sha256sum` prints for your file):

```json
"geo": {
  "country_db": "/etc/tukuyomi-core/country.mmdb",
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

- **Setting keys**: `country_db` is the absolute path of the country database file. `sha256` is the SHA-256 of that file (64 lowercase hexadecimal digits).
- **Preparing the file**: the file is in the MaxMind DB format (version 2). The proxy does not include a database and does not download one; the operator prepares it and places it. The operator is responsible for following the license terms of the database's provider.
- **How the country is decided**: by `country.iso_code` of the address record (`registered_country.iso_code` if that is missing). If neither exists, or if the code is not two uppercase letters, the country is `UNKNOWN`.
- **Addresses that become `UNKNOWN`**: loopback, private, link-local, and unspecified addresses, and addresses that the database does not know. With a database that has only IPv4 addresses, all IPv6 clients become `UNKNOWN`.
- **Whether to write `UNKNOWN`**: if you do not write `UNKNOWN` in `allow_countries`, clients with private addresses (such as monitoring on the same network) and IPv6 clients with an IPv4-only database are all refused. If you write `UNKNOWN` in `deny_countries`, those clients are refused.
- **Without `geo`**: a configuration with a country list (in the global `access`, the `access` of `host_policies`, or the `access` of a route) is rejected (`access has a list of countries while geo is left out`).

The proxy checks and loads the whole file at start and at every reload. The commands that read the whole configuration (`config check`, `acme renew`, `managed import`, `managed activate`) and `rules deactivate` do the same, so the OS user of the service must be able to read the file. The admin process, `reputation import`, and `reputation fetch` do not read the database.

Replace the database with these steps.

1. Place the new file under another name.
2. Change `country_db` and `sha256` together, in one write of the configuration file.
3. Check with `config check`.
4. Reload the proxy (SIGHUP, `systemctl reload`).

If you replace only the file, under the same name, then as long as `sha256` does not match it, the commands that read the whole configuration reject the configuration. A proxy that restarts also rejects it, and a reload of the proxy is refused. For all the checks, see "Country Database (`geo`)" in Appendix A (Operator Reference).

## 6.10 Editing in the Admin Screens

When you use the managed configuration, edit the global access control, rate limits, IP reputation, WAF detection headers, and response bodies, and the host policies, in the admin screens. Use the Access control and rate limits screen in the Policy menu, which an operator or above can use.

This screen shares one draft of the managed configuration with the Sites, Upstreams, and Routes screens. A change has no effect until you press "Save and apply" (see Chapter 5).

From the top, the screen has the following.

1. The notice "The global settings and the per-host settings do not apply to the admin route."
2. The panels for the global access control, rate limits, WAF detection headers, IP reputation, block response, and upstream error response
3. The list of host policies, with "Add a per-host setting"
4. The panel for editing the host policy that is open

The panel for the WAF detection headers has the check box "Add WAF detection headers to upstream responses".
The panel for IP reputation has the check box "Refuse requests from IP addresses on the reputation list". On this screen you can change only whether IP reputation is used. You cannot import or fetch the list, change `exempt_cidrs`, or change `reputation_store`, which decides the store and the place to fetch from, here. If the configuration file has no `reputation_store`, the panel says so. When you write it, restart both the proxy and the admin process.

For a global response body, select "Return a body when a rule blocks a request" or "Return a body when the upstream fails". For a host policy, choose "Settings for this host". In the fields that appear, choose the content type (HTML, plain text, or JSON) and enter the body. The number of bytes is shown under the field, and if you include `::REQUEST_ID::`, also the size with the longest request ID substituted. The screen shows the body only as text and does not render it as HTML.

In the editing panel, write a name and the hosts (one per line). For access control, rate limiting, the block response, and the upstream error response, choose "Inherit", "Settings for this host", or "Not used". These correspond to the three forms in the table in section 6.6. For the WAF detection headers and IP reputation, choose "Inherit", "Enabled", or "Disabled", which correspond to not writing the setting key, `true`, and `false`. Your input stays in the draft when you switch.

The screen shows the following.

- **When you change the global settings**: when you change a global setting, its panel and the confirmation of "Save and apply" show "Per-host settings that do not inherit the global access control: {n} ({names}). This change does not apply to them." if the draft has host policies that do not inherit that setting (`{n}` is the number and `{names}` are the names). The access control, the rate limit, the WAF detection headers, IP reputation, the block response, and the upstream error response are checked separately. For example, global changes to `access` (including an urgent denial) do not take effect for hosts whose access control is "Settings for this host" or "Not used". The WAF detection headers and IP reputation show the notice only when you turn the global setting on or off, and a change between an omitted setting and an explicit `false` does not show it. The comparison table in the confirmation of "Save and apply" shows the state of these two as "Enabled", "Disabled", or "Disabled (default)".
- **Panel of the WAF detection headers**: the panel shows "Clients can see the rule IDs. If a CDN or another cache stores the response, other clients may see them too."
- **Panels of the response bodies**: the panels always say that the body does not change with the `Accept` header, and that for an API host you set a JSON body in the host policy. When you choose HTML, the panel also says that scripts cannot run and files cannot be loaded from outside, and that the body is shown under the name of the site that the proxy protects. When you choose JSON, it says to write valid JSON.
- **List of host policies**: the list shows the following notes.
  - Only one per-host setting is chosen for a request, and an item set to "Inherit" uses the global setting.
  - If you add a setting for a host that the setting for `*.example.com` also covers, that host no longer uses the setting for `*.example.com`. Depending on the global settings, this can loosen the access control or the rate limit, turn the refusals by IP reputation on or off, add WAF detection headers that show rule IDs to clients, or change whether a body is returned.
  - Only the global settings apply to requests whose host matches no per-host setting. Such requests can reach the same upstream through the default upstream, a route whose host starts with `*.`, or a route without a host. If the Host header of a request cannot be read, the response has neither WAF detection headers nor a body set here.
  - It recommends writing a route for each host and setting the default upstream to "None".
- **Where check errors point**: if you write a country list while the configuration file has no `geo`, the `at` of the check points to the access control of that host policy. If you write the same host as the admin route, the `at` of the check points to that row.

For the setting keys of a host policy, the rules for comparing hosts, and how the policies are layered, see "Host Policies (`host_policies`)" in Appendix A (Operator Reference). For the description of the screen, see "Admin Screens" in Appendix B (Admin Reference).

## 6.11 Operational Notes

Here are the points to watch when you manage access control and rate limits.

- **Changing the global `access`**: also review the host policies whose access control is "Settings for this host" or "Not used", because global refusals do not take effect for those hosts.
- **`allow_countries` and `UNKNOWN`**: when you write `allow_countries`, consider whether `UNKNOWN` is needed. Without `UNKNOWN`, clients with private addresses (such as monitoring on the same network) are refused.
- **Size of `keys`**: make `keys` of `rate_limit` sufficiently larger than the number of clients that come at the same time. If it is too small, real clients are removed from the table and the limit is loosened. The memory is about 100 bytes per client.
- **Finding the cause of a refusal**: the `reason` (`denied by access`, `denied by reputation`, `too many requests`) and `host` in the log show the cause. Check the number of refusals with `tukuyomi_policy_refusals_total` in `/metrics` (see Chapter 7 and Chapter 9).
- **WAF detection headers**: turn them on only while you check, and only for the host that you check. Clients can see the rule IDs, and a cache in front of the proxy may keep them (see section 6.7).
- **Response bodies**: anyone can see them. Do not write secrets, customer information, or internal information, and do not put the request ID in an external URL (see section 6.8).
- **IP reputation**: before you turn it on, check `reputation_store.exempt_cidrs` and the paths in front of the proxy. For what to do when many clients are refused by mistake, see section 6.12.
- **Admin screens without `managed`**: the global settings and the host policies apply to the host that forwards to the admin screens (see section 5.3). Set them to suit how many people use the admin screens and how often they send requests. For the headers and bodies that the responses of the admin screens get, see section 5.3.
- **Combination with an earlier build**: an earlier build that does not know `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, or `reputation` rejects a configuration file or a version that has them, as having an unknown setting key. This is the same when `expose_waf_debug_headers` or `reputation` is `false` or a body setting is `{}`. The records shipper also reads the configuration file, so before you write any of them in the configuration file, replace the records shipper with the same build as the proxy. For going back to the previous version, see section 9.4.

## 6.12 IP Reputation (`reputation`)

IP reputation refuses requests from IP addresses that are on a reputation list, with 403. A reputation list is a text file with one IP address or network per line, for the addresses that you want to refuse. You can use a public list of IP addresses that are used for attacks, for example. The proxy reads the usual form of such lists, including a note at the end of a line, but it cannot import or fetch a list that does not fit the format or the limits.

You provide the list yourself. No list is included. There are two ways to put a list in: import a file with `tukuyomi-proxy reputation import`, or fetch a list that is published over HTTPS with `tukuyomi-proxy reputation fetch`. The fetch is run by a command, for example from a systemd timer. The proxy never goes to fetch a list by itself. When you use a public list, check the terms of use of that list and how often you may fetch it.

The check comes after the access control and before the rate limit, and before the route is chosen (see section 6.2). It also applies to requests to bypass routes and to upstreams that use a detect-only generation. There is no mode that only records a request without refusing it. It does not apply to the admin route, to ACME challenges, or to the monitoring listener.

Before you start, install the same build of the proxy, the inspector processes, the admin process, and the records shipper (if you use it), and make sure that the build supports IP reputation (see section 9.4). The paths and the OS user name follow the examples in Chapter 3. If you fetch the list, go straight to the steps of "Fetching the List". To import a file, follow these steps.

1. Create the directory that holds the list (the store). Make the OS user of the service its owner, and set the permissions to exactly 0700. Use it only for the store, and do not put other files in it.

   ```bash
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-reputation
   ```

2. Write `reputation_store` in the configuration file. Write the directory from step 1 in `dir`, and write the networks that must not be refused in `exempt_cidrs`: the CDNs and load balancers in front of the proxy, the addresses that you use for monitoring and administration, and the fixed IP addresses of your own company. Write a single IP address with `/32` for IPv4 or `/128` for IPv6. The networks in `exempt_cidrs` are excluded from the IP reputation check. Refusals by `access` and the like still apply.

   ```json
   "reputation_store": {
     "dir": "/var/lib/tukuyomi-reputation",
     "exempt_cidrs": ["198.51.100.40/32"]
   }
   ```

   You can also write `max_age_ms`, the time after which the proxy warns that the list is old (24 hours when omitted). Do not write `reputation` yet. Check the file with `config check` (see section 3.6), and then restart the proxy and, if you use it, the admin process. A change to `reputation_store` needs a restart, and so does adding to `exempt_cidrs`. The start log has the line `start: reputation list is not chosen yet`, which means that no list has been imported yet.

3. Import the list. Run the command as the OS user of the service (it does not run as root). Use a regular file of at most 8 MiB that this user can read; a symbolic link cannot be used. The directory `/var/lib/tukuyomi-core/import/` in the example is not in the table of Chapter 3, so create it beforehand, or replace the path with the path of your file.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy reputation import /etc/tukuyomi-core/config.json /var/lib/tukuyomi-core/import/reputation-list.txt
   ```

   The first successful import prints a line with the SHA-256 of the list and `created` on the standard output, followed by a line with the counts of the entries. If the store already has the same list, the line says `existing`, and if the stored copy was broken and was written again, it says `repaired, the stored copy was broken`. The list that you import is used from then on; there is no separate step to choose it. If the command refuses the input, the selected list does not change. An error in a particular line comes with its line number.

4. Check in the proxy log that the list was loaded. The running proxy looks at the store about once a second, so it needs neither a restart nor SIGHUP. When it switches to a list with a different SHA-256, the log gets a line `reputation: list <SHA-256>`. Check that the SHA-256 is the same as in the output of the command. If you import a list that has the same SHA-256, this line does not appear.

5. Set `reputation` to `true` and reload. Without `managed`, write it at the top level of the configuration file. With `managed`, write it at the top level of the version and apply the version (see sections 5.13 and 6.10); when you apply it on the admin screens, no further reload is needed. To set it to `true` globally, or only for one host, `reputation_store` is needed.

   ```json
   "reputation": true
   ```

   Without `managed`, or when you chose the version with the `managed activate` command, run `sudo systemctl reload tukuyomi-core.service` with the unit in Chapter 3, and check for `reload: configuration replaced <sha256>` (followed by `managed <version>` with `managed`) in the log.

6. Check that it works. If `status` is configured, `tukuyomi_reputation_loaded` in `/metrics` is 1. This value shows only that a list is loaded; check separately whether IP reputation is on in the settings. After you turn it on, look for requests whose `reason` in the log is `denied by reputation`, and for `policy="reputation"` in `tukuyomi_policy_refusals_total`. Test the refusal itself on a separate test proxy that has its own store. Do not replace the list of a running production proxy with a test list.

### Fetching the List

`reputation fetch` fetches the list once over HTTPS from the URL that is written in the file that `feed.url_file` in the configuration points to. It chooses the fetched list only when the list passes the same checks as an import; there is no separate step to choose it. It runs even when the proxy is not running, and a running proxy loads the list in about a second, as it does after an import. Usually you run it from a systemd timer, once a day or so (see section 3.5).

To start, follow these steps. In this order, the proxy is restarted only once.

1. Check the terms of use of the provider and how often you may fetch the list. Decide the interval of the timer from this.
2. Create two directories. `/var/lib/tukuyomi-reputation` is the store, and `/etc/tukuyomi-reputation` is where the URL and CA files go. If the store already exists, use it as it is; do not empty it. The lines of `InaccessiblePaths=-…` in step 4 skip a path that does not exist when the service starts, so create both before you restart any service.

   ```bash
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-reputation
   sudo install -d -m 0755 /etc/tukuyomi-reputation
   ```

3. Write `feed` in `reputation_store`, and check it with `config check` (see section 3.6).

   ```json
   "reputation_store": {
     "dir": "/var/lib/tukuyomi-reputation",
     "max_age_ms": 172800000,
     "exempt_cidrs": ["198.51.100.40/32"],
     "feed": {
       "url_file": "/etc/tukuyomi-reputation/feed.url",
       "ca_file": "/etc/tukuyomi-reputation/roots.pem"
     }
   }
   ```

   Do not write the URL in the configuration; write only the path of the file. The 48 hours of `max_age_ms` is an example that suits a fetch once a day. Do not write `reputation` yet (step 9). For `feed`, `config check` does not open the URL or CA file, and it does not fetch anything. A CA file that you share with an upstream is opened by the check of the upstream, so prepare it before `config check`, in a place that every service that shares it can read. A configuration reload that adds, removes, or changes `feed` is refused as a whole (`reputation_store cannot change while running`), so the restart in the next step applies it.
4. Save the service and the timer of the fetch as `/etc/systemd/system/tukuyomi-core-reputation.service` and `/etc/systemd/system/tukuyomi-core-reputation.timer` as root, and add lines to the existing units that you use (see section 3.5). Then run `sudo systemctl daemon-reload` and restart the proxy and, if you use them, the admin process, the records shipper, and the notification process. If a run of `tukuyomi-core-acme.service` is in progress, wait for it to finish before you go on to step 5. Do not enable the timer of the fetch yet (step 8).
5. Place the URL and CA files. Create the file that holds the URL with an editor, in a place that only root can read (for example, `/root/feed.url`). Do not write the URL on a command line, because it stays in the shell history. Write only one URL in the file. It starts with `https://`, and the only port is 443. A URL with user information (`user:pass@`) cannot be used, and no `Authorization` header is sent. A token in the path or the query of the URL is sent to the provider. Put in the CA file (`roots.pem`) the PEM of the CA that verifies the certificate of the provider (1 to 100 certificates, up to 1 MiB).

   ```bash
   sudo install -m 0600 -o tukuyomi -g tukuyomi /root/feed.url /etc/tukuyomi-reputation/feed.url
   sudo install -m 0644 -o root -g root roots.pem /etc/tukuyomi-reputation/roots.pem
   ```

   Keep the original files in `/root` as a copy in a protected place, or delete them. The backup before an update does not include the URL and CA files (see section 9.4). The whole URL is a secret. Do not put it where the users of the admin screens can read it.
6. Use the outbound rules of the host (the firewall) to limit the connections of the fetch to name resolution and to port 443 of the provider. Do not allow your own public IP address, internal routes, the admin screens, or the metadata address of a cloud. When the proxy listens on all addresses, the fetch command cannot tell your own public IP address; the details are the same as in "Conditions for the Installation" of section 9.10. The fetch runs as the same OS user as the proxy, so a rule for that OS user alone also affects the connections that the proxy makes to upstreams.
7. Run the fetch once and check the result.

   ```bash
   sudo systemctl start tukuyomi-core-reputation.service
   sudo journalctl -u tukuyomi-core-reputation.service
   ```

   If it succeeded, the journal has a line with the SHA-256 of the list and `created` (`existing` if the store already had the same list), followed by a line with the counts of the entries. The proxy log has the line `reputation: list <SHA-256>` only when the SHA-256 differs from the list that the proxy has loaded (see step 4 of the steps to import a file). If it is the same, check on the card that the time of the last confirmation is new.
8. Enable the timer, and check the time of the next run.

   ```bash
   sudo systemctl enable --now tukuyomi-core-reputation.timer
   systemctl list-timers tukuyomi-core-reputation.timer
   ```

9. Set `reputation` to `true` and reload (see step 5 of the steps to import a file).

When a fetch fails, the command makes one attempt and ends without retrying. The next fetch is the work of the timer. When the fetch, the check of the list, or the check of the difference fails, the selected list and the time it was last confirmed do not change, and the proxy keeps using the previous list. When it fails while writing, the selection may already have changed even though the exit value is 1; check the selected list and the time it was confirmed. If no fetch succeeds until `max_age_ms` has passed, the proxy warns that the list is old. It keeps refusing. The reason is in the journal of the fetch service, in lines that begin with `reputation fetch:`. They do not show the URL or the name of the provider.

- `reputation fetch: the fetch failed: <kind>`: `<kind>` is one of `dns`, `address`, `connect`, `tls`, `timeout`, `invalid_response`, and `local`. When the final status is 201 to 599, a number follows, such as `http 403`.
- `the reputation list differs too much from the current list`: the check of the difference below refused it.

When the URL file or the CA file cannot be used, a line that names one of them appears. The exit value is 0 for success, 1 for a failure, and 2 for a wrong argument or a configuration file that cannot be read or checked, including one without `reputation_store` or `feed`. For the list of the lines, see "IP Reputation" in Appendix A (Operator Reference).

A fetched list is compared with the selected list. For IPv4 and for IPv6 each, it is refused when the number of ranges or the number of addresses is half or less, or twice or more, of the selected list. It is also refused when a family that had none now has some. This keeps a change in the format of the provider, or a list that was cut short, from replacing the list in use with a very different one. It does not check whether the addresses themselves are the same. When the change of the provider is right, check the content of the list and then put it in with `reputation import`. An import has no such check. The first fetch, when no list is selected yet, is not checked this way. When the selected list is broken, the fetch fails without connecting.

Choose the provider by these conditions.

- The answer must be 200 and must not be compressed. Redirects are not followed.
- The length of the body (`Content-Length`) must be known, or the body must be chunked and arrive to its end. The body can be at most 8 MiB.
- The certificate must match the name in the URL and be verified by the CA in `ca_file`.

A body that is cut off or does not match its length is not used.

### The Format of the List and Other Behavior

Write the list in ASCII characters only. Its form is as follows.

- One entry per line: an IP address (IPv4 or IPv6), or a network written as `address/length`.
- From `#` or `;` to the end of the line is a comment, and it can start in the middle of a line. Empty lines are ignored.
- A line that starts with `!` (`!203.0.113.0/24`) is checked for its form and then dropped. It does not cancel the refusal of any other line.
- A host name, a range written as `a-b`, a port, a URL, and an IPv4-mapped IPv6 address (`::ffff:...`) cannot be written.

```text
; a list of networks
# another kind of comment
192.0.2.0/24 ; comment
198.51.100.7
2001:db8::/32
!203.0.113.0/24
```

This example illustrates the format. A list that contains only documentation addresses cannot be imported. A line that has only special-purpose addresses (private addresses, loopback, documentation addresses, and so on) is not used. A client with a special-purpose address is not refused even if the list has it. The size of the file, the number of lines, the number of entries, and the width of the networks have limits, and a list over a limit cannot be imported or fetched.

The networks in `trusted_proxies`, in `allow_cidrs` of `access`, in `exempt_cidrs` of `rate_limit`, and in `trusted_cidrs` of `proxy_protocol` are not excluded from the IP reputation check automatically. When you put a CDN or a load balancer in front of the proxy, check `client` in the log for each path before you turn IP reputation on (see section 6.3). If several clients are recorded with the same address and that address is on the list, all the clients on that path are refused together.

The rest of the behavior is as follows.

- **Host policies**: to turn IP reputation on globally and off for one host, write `reputation` as `false` in the entry of that host. For how to make an entry, and for the fact that a setting key that the entry does not write comes from the global settings, see section 6.6.

  ```json
  "host_policies": [
    {"name": "partner", "hosts": ["partner.example.com"], "reputation": false}
  ]
  ```

- **Client address**: the proxy uses the same address as in section 6.3. A client with an IPv4-mapped IPv6 address is matched as an IPv4 address.
- **Response and log**: the response is a 403 with an empty body. Neither the body of `block_response` nor the WAF detection headers are added. In the log, `class` is `rejected`, `reason` is `denied by reputation`, and `client` is the address that was checked. The refusal is counted in `tukuyomi_policy_refusals_total` with `policy="reputation"`. It is not counted as a block by a rule, and it does not enter the rate limit table.
- **When the list is old**: when `max_age_ms` or more has passed since the import or the fetch, `tukuyomi_reputation_stale` becomes 1. The log gets `start: reputation list is old` at start, or `reputation: list is old` while the proxy is running. The proxy keeps refusing even when the list is old. Importing or fetching the same list again starts counting the age again.
- **When the list is broken**: if the list in use or the store is broken at start, the proxy does not start and writes a line that begins with `start: reputation store refused:`. `config check` writes a line that begins with `config check: reputation store refused:`. It never chooses another, older list by itself. If the running proxy cannot load a new list, it continues using the last list it loaded. When it finds the same failure in two checks in a row, it writes the problem to the log and counts it in `tukuyomi_reputation_reload_errors_total`, and it does not record the same failure again for 30 seconds. A running proxy does not read the list file again while its SHA-256 is the same, so if only that file is broken, you do not notice it while the proxy runs; the state API reads it again and returns 503. The next `config check` or start finds it too. While no list has ever been imported or fetched, or no list is usable, nobody is refused.
- **When many clients are refused by mistake**: do the following, in the order of urgency.
  1. Set `reputation` to `false` and reload. Do this globally and in every host policy that has `true`. With `managed`, correct the version and apply it.
  2. If you use the fetch, stop and disable the timer with `sudo systemctl disable --now tukuyomi-core-reputation.timer`, also when the wrong list was put in by hand, and wait for a running `tukuyomi-core-reputation.service` to finish. If you do not, the next run may fetch the wrong list again.
  3. If you put in a wrong list, import the right list file again. The previous list is not kept, so import an earlier list from the original file that you saved.
  4. To add an exemption, write it in `exempt_cidrs` and restart.

  Deleting the list file does not stop the refusals of a running proxy. If something in the store, such as the owner, the permissions, or a file name, is wrong, the import and the fetch are refused, and with the unit in Chapter 3, `systemctl reload` stops at `config check` and does not send SIGHUP. In that case, apply from the admin screens (see section 5.13) or send SIGHUP yourself (see section 3.7).
- **The list and versions**: the list is not part of a `managed` version. Going back to an earlier version does not bring back the list. Keep the original file of the list.
- **Changing settings**: you change `reputation_store` (including `feed`) by restarting the proxy and, if you use it, the admin process, `reputation` by a configuration reload, and the list only by `reputation import` and `reputation fetch`. To stop the fetch, stop and disable the timer, and then remove `feed` and restart the proxy.
- **The store**: do not put it on a network file system. It cannot be the same as, inside, or around any of the other directories in section 3.4 or `kernel.tmp_root`.

### Checking the State of the List

Check the state of the list with `GET /api/reputation` of the admin API (viewer or above; an API token also works) and with the "IP reputation" card on the Overview screen. The list that the store has selected (selected) and the list that the proxy has loaded (loaded) are shown separately. For about a second after an import or a fetch, the two may differ until the proxy loads the list. If they stay different, check the proxy log. The card shows whether the check is on, the SHA-256 of the two lists (the first 12 digits and `…`, with a button to copy all of it), the numbers of IPv4 and IPv6 ranges, the time of confirmation and how long ago, and whether the list is old. "Enabled" means that the check is on globally or for some hosts. The time of the last confirmation is the time of the import or the fetch, not the time that the provider updated the list. The time of the last attempt to fetch and a failed fetch are not shown; check the journal of the fetch service. When the store cannot be read, the API returns 503 and the card says "Cannot be read". An operator or an owner also sees the buttons "Fetch the list" and "Import the list" and the last run, when the configuration names `admin.reputation_socket` and the unit behind it is installed (see "Socket Units for the Admin Screen" in section 3.5). The admin process does not fetch or write the list itself: it asks that unit, whose command (`reputation serve`) fetches or imports the list as the commands by hand do. A fetch is not possible within 10 minutes of the time the selected list was put in. An import from the screen is checked against the selected list as a fetched list is, and a list that is far from it can be put in as it is only after a second confirmation. Without the socket, the card shows the commands to run on the host. For the details, see "IP Reputation" in Appendix A (Operator Reference) and "IP Reputation" and "Admin Screens" in Appendix B (Admin Reference).

For the detailed rules of the list format, the limits, the list of special-purpose addresses, the output and exit values of `reputation import` and `reputation fetch`, and how to fix a broken store, see "IP Reputation" and the "`reputation`" subsection of "Commands" in Appendix A (Operator Reference). To go back to an earlier version, see section 9.4.

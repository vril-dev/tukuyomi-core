# Chapter 1. Introduction to tukuyomi core

This chapter explains what kind of product tukuyomi core is. It looks at the processes that make it up, what each of them is responsible for, and what each of them does not have. It also lists what 0.5.2 implements, what it does not implement, and what is not decided.

Concrete settings and commands come from Chapter 2 on. The goal here is to get the overall picture and the main terms.

## 1.1 What tukuyomi core Is

tukuyomi core is an HTTP/HTTPS reverse proxy with a built-in WAF. It inspects incoming requests with Coraza or ModSecurity v3 and forwards them to upstreams. Inspection uses rule sets such as the OWASP Core Rule Set (CRS).

Main features:

- Receiving HTTP/1.1 requests, and HTTP/2 and HTTP/3 requests over TLS, and forwarding them to upstreams
- Request inspection with Coraza or ModSecurity v3 (managing rule set generations, and a detect-only mode)
- Response inspection with Coraza, for the routes that you choose (off when omitted; the start of a response is inspected before it is sent)
- Access control by IP address and country, and rate limiting (global and per host)
- IP reputation, which refuses requests from IP addresses on a list that the operator provides (off when omitted; global and per host; the list is put in by import or by a fetch over HTTPS)
- WAF detection headers, which show in the response headers the rule IDs that the WAF reports for a request that passed inspection (off when omitted; global and per host)
- Bodies that you set for the response to a request that a rule blocked with a status code of 400 to 599, and for the 502 that the proxy returns when the upstream fails (no body when omitted; global and per host)
- Request capture, which writes the requests that a rule blocked, or would have blocked in detect-only mode, with their query, headers, and the beginning of the body, to files of their own (off when omitted; per route)
- Notifications through a webhook of a surge of refusals, inspection that is unavailable, and the state of the proxy (starting, stopping, or cannot be read) (not used when omitted)
- Certificate issuance and renewal with ACME (HTTP-01)
- Admin API and admin screens (editing the managed configuration and applying it without stopping the proxy, operations on rule set generations, log search, summarizing possible false positives and making exclusions from them, and an audit log)
- Log files, and log shipping to PostgreSQL / MySQL

It has been tested only on Linux x86_64 with Landlock and seccomp filters enabled. The inspector processes use Landlock and a seccomp filter to restrict their own privileges. The product as a whole has not had a security review yet.

## 1.2 Components

tukuyomi core runs not as one process but as several processes, each with its own role. All of them come in the same release tarball.

| Component | Role | Boundary |
|---|---|---|
| Proxy (`tukuyomi-proxy`) | Receives and forwards HTTP/HTTPS requests, and starts, stops, and restarts the inspector processes | The proxy process does not connect to a DB, and does not write to the managed store |
| Inspector process (Coraza, `tukuyomi-inspector`) | Inspects requests with Coraza | Has no listening port |
| Inspector process (ModSecurity v3, `tukuyomi-inspector-modsecurity`) | Inspects requests with ModSecurity v3. Needed only when you use ModSecurity | Has no listening port |
| Admin process (`tukuyomi-proxy admin`) | Provides the admin API and the admin screens, and works with rule set generations and the managed configuration | Listens on a loopback address. It is reached from outside through the proxy |
| Records shipper (`tukuyomi-records-ship`) | Ships the lines of the proxy's log files to a PostgreSQL or MySQL table. Needed only when you ship logs to a DB | Has no listening port |
| Search process (`tukuyomi-records-ship search`) | Reads the log table in the DB and answers the searches that the admin process asks for. Needed only when you search the logs in the DB from the admin screens. The same executable as the records shipper | Has no listening port. Listens on a Unix domain socket that only the OS user of the service can use. It connects to the DB with a connection string of its own, for a user that can only read |
| Notification process (`tukuyomi-proxy notify`) | Reads the state of the monitoring listener and sends notifications through a webhook. Needed only when you use notifications. It is a command of the same executable as the proxy, not a separate executable | Has no listening port. It connects to the monitoring listener, to DNS, and to the destination |

### Proxy

The proxy is the main part: it receives requests and forwards them to upstreams. It has 1 to 8 listeners, of three kinds: plain HTTP, TLS (1.2 and 1.3), and redirect to https. TLS listeners can also handle HTTP/2 and HTTP/3. The proxy connects to upstreams with HTTP/1.1.

The proxy embeds a part called the inspection kernel (a Rust library), which starts, stops, and restarts the inspector processes. For each request, the inspection kernel asks an inspector process to inspect it and receives one of three results: allow, block, or uninspectable.

Besides the proxy, the same executable provides the following commands, which are used from Chapter 2 on.

- The rules store commands (`rules`)
- The certificate command (`acme renew`)
- The configuration check (`config check`)
- The managed configuration commands (`managed`)
- The notification command (`notify`)
- The commands for importing an IP reputation list (`reputation import`) and for fetching it over HTTPS (`reputation fetch`)
- The admin process (`admin`)

### Inspector Processes

An inspector process inspects requests, and, in a Coraza generation, the responses of the routes that ask for it. The proxy starts it as a child process, and the two communicate over a pair of Unix domain sockets that the inspector process inherits from the proxy. It has no listening port.

There are two inspection engines. The Coraza inspector process is written in Go. The ModSecurity v3 inspector process is written in Rust and C++, and statically links libmodsecurity 3.0.19 into the executable.

The ModSecurity inspector process is needed only when you use a ModSecurity generation or set `modsecurity` as the default engine or an upstream engine. On hosts that do not use it, you can leave it out.

At start, after reading the rule set generation, an inspector process restricts itself with Landlock so that it cannot reach files outside its temporary directory, with a seccomp filter so that it cannot make a new socket, and by dropping its capabilities. Chapter 3 explains what this restriction covers and what it cannot restrict.

### Admin Process

The admin process runs separately from the proxy and provides the admin API and the admin screens built into the executable. It listens for plain HTTP connections on a loopback address, and is reached from outside through a TLS listener of the proxy.

The admin process lists, imports, and chooses rule set generations, rolls back to the previous generation, saves and applies managed configuration versions, and so on. It sends requests to the running proxy over a Unix domain socket (the control socket). On this socket, the proxy responds to only these kinds of request: status queries, queries about the upstreams and their servers, generation switches, reloads with a specified version of the managed configuration, and operations on one upstream server (drain, weight, and clearing its failure counts). For the requests, see "Control Socket" in Appendix A (Operator Reference).

The admin process also holds users, roles (`viewer`, `operator`, `owner`), sessions, API tokens, MFA (TOTP), and the audit log. Chapter 5 explains them in detail.

### Records Shipper

The records shipper reads the log files that the proxy writes and ships their lines to a DB table. The libraries that connect to the DB and the DB password exist only in this process; the proxy, which receives external requests, has neither. When the records shipper cannot connect to the DB, it waits, and once the connection returns, it continues from where it stopped. Chapter 7 explains it in detail.

### Search Process

The search process reads the log table in the DB and answers the admin process over a Unix domain socket, so that the admin screens and the admin API can search logs that are older than the log files hold. It is the same executable as the records shipper, started with another argument. The admin process holds no connection string and does not connect to the DB. Only an operator or above can use the search. Chapter 7 explains it in detail.

### Process Boundaries

All the processes run as the same OS user as the proxy, and none of them runs as root. The start and every command are refused if any of the user IDs is 0.

Running the processes as different OS users is not implemented in 0.5.2, so the processes are separate but share one OS user. Where each process keeps its files, and with what permissions, is decided on this basis (see Chapter 3).

## 1.3 How a Request Is Handled

A request from a client is handled in the following order. Only the main stages are shown here; for the exact order, see "Order of Request Checks" in Appendix A (Operator Reference).

1. **Header checks**: before HTTP parsing, the header section is strictly checked for its format and limits. A request that breaks them is refused with a fixed response that has no body (400, 408, 413, 414, 415, 417, 431), and nothing is sent to the upstream.
2. **Access control, IP reputation, and rate limits**: a request refused by access control by IP address and country gets 403, a request from an IP address on the reputation list also gets 403, and a request over the rate limit gets 429. All three checks come before the route is chosen. If there are host policies (`host_policies`), they apply in place of the global settings (they can also inherit the global settings).
3. **Route selection**: the upstream is chosen by the `Host` and path of the request. If no route matches and there is no default upstream, the response is 404.
4. **Inspection**: on a route that is inspected, the inspector process of the engine that the destination upstream uses inspects the URI, the headers, and the start of the request body. The result is one of three: allow, block, or uninspectable. A request that matches a bypass route is forwarded without inspection.
5. **Forwarding**: allowed requests, and requests that a rule would have blocked in detect-only mode, are forwarded to the upstream. A blocked request is not forwarded, and the proxy responds with the status code of the rule. If the status code is 400 to 599, you can set a body for that response (see Chapter 6). On a host that has the WAF detection headers on, the forwarded response gets the rule IDs that the WAF reports (see Chapter 6).

Keep the following in mind when you run tukuyomi core:

- **A request that cannot be inspected is not allowed**: when inspection fails for a technical reason, such as an unavailable inspector process or a full inspection queue, the proxy responds with 503 and does not forward the request. Not inspecting on purpose, as on a bypass route, is handled separately from failing to inspect.
- **Only the start of the body is inspected**: the proxy inspects the body up to the configured number of bytes (at most 1 MiB), and after allowing the request, passes the rest to the upstream without inspection. On an inspected route, a gzip body is decompressed and inspected as a whole, so the proxy refuses it with 413 unless both its compressed length and its decompressed length fit within the inspected length. The body types that can be inspected are also limited (XML is inspected only in Coraza generations). For details, see "Request Body Limits and Inspected Length" and "Body Types" in Appendix A (Operator Reference).
- **Responses are inspected only on the routes that you choose, and only the start of them**: a route inspects responses only when it has `inspect_response`, and only a Coraza generation does it. The proxy inspects the first part of the body of a response (16 KiB when omitted), and a response with `Content-Encoding`, or of a type that is not text, JSON, or XML, is not inspected. For details, see "Response Inspection" in Appendix A (Operator Reference).
- **Upstream failures get 502**: the proxy can return 502 if it cannot connect to the upstream or does not receive the response headers in time. You can set a body for that response (see Chapter 6). If the time limit for the whole request expires, the proxy returns 503. Once forwarding of the response has begun, a failure does not replace it with a 502 response.

## 1.4 The Configuration File and the Processes

The proxy, the admin process, the records shipper, and the notification process read the same configuration file. The file is one JSON object in UTF-8, up to 256 KiB. The top-level setting keys are as follows.

```text
{"proxy": {..}, "forward": {..}, "kernel": {..}, "rules": {"store": {..}}, "acme": {..}, "status": {..}, "records": {..}, "capture": {..}, "access": {..}, "rate_limit": {..}, "reputation_store": {..}, "reputation": .., "host_policies": [..], "expose_waf_debug_headers": .., "block_response": {..}, "upstream_error_response": {..}, "geo": {..}, "admin": {..}, "managed": {..}, "notifications": {..}}
```

Of these, `acme`, `status`, `records`, `capture`, `access`, `rate_limit`, `reputation_store`, `reputation`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `geo`, `admin`, `managed`, and `notifications` are optional. Every setting key must be written unless it is defined as optional. The effect of omitting a setting key depends on the setting key and where it appears. Omitting the top-level `expose_waf_debug_headers` turns the headers off. Omitting it from a host policy inherits the global value. With `managed`, some settings belong in a version (see Chapter 5). The first configuration file is long because many setting keys must be written (see Chapter 2).

Keep the following in mind about the configuration file:

- An unknown setting key, a duplicate of the same setting key, and a value of the wrong type are rejected. The ranges of values and the relations between values are checked at start. The `config check` command runs the same checks before start.
- The proxy, the admin process, the records shipper, and the notification process read the same configuration file, and none of them accepts an unknown setting key, so write a new setting key only after replacing all the executables with the same build (see Chapter 9).
- `admin` contains setting keys that the proxy uses (`listen`, `control`, `route`) and setting keys that the admin process uses. For the other setting keys, the proxy only checks the values.
- The records shipper and the notification process do not read the versions of the managed configuration.

For all the setting keys, see "Overall Structure" and "Example" under "Configuration File" in Appendix A (Operator Reference).

## 1.5 Rule Set Generations and the Managed Configuration

Two mechanisms come up throughout this book. Their names are similar, so this section tells them apart first.

### Rule Set Generations

A rule set generation is the whole rule set that `rules import` creates. It represents the combination of rules and settings in effect at a point in time, and is identified by the fingerprint of its content (the SHA-256 of the manifest). A generation never changes after it is created; each update makes a new generation.

- A generation has the engine that inspects with it (Coraza or ModSecurity) and a mode. The mode is either block mode or detect-only mode, which also lets through a request that a rule would have blocked, and records it in the log. A generation can also have bypass routes (Host and path).
- An import starts one inspector process, which inspects fixed requests (the trial), and only a rule set that passes becomes a generation. An imported generation is not used until `rules activate` chooses it; one generation is chosen for each engine.
- Choosing a generation with the command does not switch the running proxy. The proxy switches when it receives SIGUSR1, and it keeps running during the switch. The admin screens and the admin API choose the generation and then ask the proxy to switch over the control socket.
- The engine that inspects can be chosen for each upstream (the `engine` of the upstream; if omitted, the default engine).

The CRS is not bundled. It is fetched with a script that pins the version and the checksum (see Chapter 2). Chapter 4 explains how generations are handled.

### Managed Configuration

The managed configuration moves part of the configuration out of the configuration file, so that it can be changed from the admin screens and the admin API. It covers sites and certificates, upstreams, routes, the default upstream, the global access control, rate limits, WAF detection headers, response bodies, and whether to use IP reputation, and host policies. For IP reputation, a version stores only the setting for whether to use it. The list, `exempt_cidrs`, and the place to fetch from (`feed`) are not part of a version. These are saved as versions in the managed store (the directory set in `managed.dir` in the configuration).

- The name of a version is the SHA-256 of its content, and the content of a saved version does not change. A version is not the same thing as a rule set generation.
- From the admin screens and the admin API, you can check and save a version and apply it to the running proxy without stopping it. Saved versions remain, so you can go back to a previous version.
- The managed configuration is used when `managed` is written in the configuration file; without it, the proxy runs with the configuration file alone. Turning it on or off requires restarting the proxy and the admin process. With `managed`, some setting keys can no longer be written in the configuration file.

To decide whether to use the managed configuration or run with the configuration file alone, see Chapter 5 and "Whether to Use the Managed Configuration" in Appendix A (Operator Reference).

## 1.6 Relation to Upstream tukuyomi

tukuyomi core is derived from tukuyomi (the tukuyomi WAF) and aims to be a product focused on the WAF. The main implementation language is Rust.

However, the documentation states that the criteria for which tukuyomi features to keep and which to remove are only partly decided: the Center of tukuyomi is out of scope, and the other features are decided one by one. Section 1.7 shows what is implemented now. The version of tukuyomi to port from is decided (see the table of open points in System Overview).

To find out whether a feature or setting of tukuyomi exists in tukuyomi core, check section 1.7 and "Current Status" in System Overview (`docs/detailed-design/00_overview/system-overview.md`). The product code covers only the scope listed in section 1.7.

## 1.7 What Is Implemented and What Is Not

This section summarizes what 0.5.2 implements, following the items of "Current Status" in System Overview. For each implemented part, the documentation notes that it "does not mean the WAF is complete".

### Implemented

| Item | Content |
|---|---|
| Request inspection | The inspection kernel inspects the URI, the headers, and the start of the body of each request on an inspected route. The body types that can be inspected are limited (XML is inspected only in Coraza generations) |
| Response inspection | On a route with `inspect_response`, the inspection kernel inspects the start of the body and the header section of the response of the upstream before it is sent. In `block`, a response that a rule stops is replaced with the status code of the rule; in `detect`, the response is sent and the rules only record what they found. Only Coraza generations do it (see "Response Inspection" in Appendix A) |
| Rule generations | Importing rule sets, choosing and switching generations for each engine, choosing the inspection engine for each upstream, detect-only mode, and bypass routes. The admin API and the admin screens can also import, choose, switch, and roll back, and make a new generation from a generation by editing its files or upgrading its CRS. On the admin screens, you can also summarize possible false positives from the access log, and make a rule exclusion from one and add it to the draft in Edit rules |
| HTTP/HTTPS receiving and forwarding | Listeners for plain HTTP, TLS, and redirect to https. A TLS listener can also receive HTTP/2 and HTTP/3 (HTTP/3 over QUIC, on a UDP socket at the address and port of the listener), and the responses of a listener that receives HTTP/3 carry an `Alt-Svc` header that names the port of HTTP/3. A listener can also be one that a TCP load balancer sends its connections to with the PROXY protocol (`proxy_protocol`), and it takes the client address from the header. TLS connections to each upstream, server selection by weight, marking failing servers as failed, and forwarding of WebSocket (opened with `Upgrade` on HTTP/1.1, and on HTTP/2 and HTTP/3 with an extended CONNECT, which the proxy always tells clients that it accepts; frames are not inspected). An upstream can choose how a server is picked (`balance`: `round_robin`, `least_conn`, or `hash`), keep a client on one server (`sticky`), and check its servers (`health`), and an operator can drain a server and override its weight while the proxy runs. A route can match the path with a regular expression (`path_regex`) and can have a `priority` |
| Access control and rate limits | Global allow and deny by IP address and country, and per-client rate limits. Both can be set differently for each host with host policies. The country database is not bundled; the operator provides it |
| Response bodies | The proxy adds a body that you set to the response to a request that a rule blocked (with a status code of 400 to 599), and to the 502 that it returns because the upstream failed (HTML, plain text, or JSON). There is no body when they are omitted, and they are switched with the global settings and the host policies. Anyone can see the body |
| IP reputation | The operator puts in a reputation list with `reputation import` or fetches it over HTTPS with `reputation fetch`, and the proxy refuses requests from the IP addresses on it with 403. You can set networks that are excluded from the IP reputation check, and switch IP reputation on or off with the global settings and the host policies. The list is not bundled. The fetch is a command that you run, for example from a systemd timer. The admin API and the Overview screen show the state of the list |
| WAF detection headers | The proxy adds the headers `X-WAF-Hit` and `X-WAF-RuleIDs` to the response of the upstream, with the rule IDs that the WAF reports for a request that passed inspection. They are off when omitted, and are switched with the global settings and the host policies. Clients can see the rule IDs |
| Managed configuration | Sites and certificates, upstreams, routes, and so on are saved as versions. They are changed from the admin screens and the admin API and applied without stopping the proxy |
| Logs | One JSON object per line is written to standard error and, if configured, also to log files. The records shipper can ship the lines to PostgreSQL or MySQL. The admin API and the admin screens can search the log files, and the logs in the DB through the search process |
| Monitoring | `/healthz`, `/readyz`, and `/metrics` (Prometheus text format) on the monitoring listener, and notifications to systemd (`Type=notify`) |
| Restart without refused connections | Optional. With a socket unit of systemd and `proxy.socket_activation`, the proxy takes its TCP listening sockets from systemd, and the connections that arrive while it restarts wait instead of being refused. Some connections and the state in memory are still lost (see "Socket Unit" in section 3.5) |
| Request capture | The proxy writes the requests that a rule blocked, or would have blocked in detect-only mode, to files of their own, with the query, the headers, and the beginning of the body that the logs do not record. You choose the routes with `capture` in the configuration file and in the routes. Nothing is sent anywhere, and the admin process does not read the files |
| Notifications | The notification process reads the state of the monitoring listener and tells you through a webhook (signed JSON or Slack-compatible) of a surge of refusals, inspection that is unavailable, and the state of the proxy (starting, stopping, or cannot be read). Delivery is not guaranteed. You choose whether to use it with `notifications` in the configuration file |
| Certificates | Placed as files, or issued and renewed with `acme renew` (ACME HTTP-01). Reloaded with SIGUSR2 |
| Admin process | Admin API and admin screens (Japanese and English). Users, roles, sessions, API tokens, MFA (TOTP), a limit on login attempts, and an audit log |
| Privilege restriction on the OS | Does not run as root. At start, an inspector process restricts itself with Landlock and a seccomp filter and by dropping capabilities |
| Distribution | Since 0.1.0, the four executables for Linux x86_64 have been bundled into one tarball and distributed through GitHub releases. The product can also be built from source |

For the changes since 0.1.0, see Appendix C (Release Notes).

### Not Implemented

- Parts of HTTP receiving and forwarding outside the scope above (plain HTTP/2, HTTP/2 and HTTP/3 to the upstream, request trailers, relaying of 1xx responses (except the 101 of WebSocket), response caching)
- In HTTP/3: 0-RTT, datagrams, WebTransport, and server push
- Inspection of the following bodies: XML bodies in ModSecurity generations, JSON types other than `application/json` and `application/<name>+json` (such as `text/json`), and bodies with a Content-Encoding other than `gzip`
- Response inspection
- Notifications by e-mail. Notifications go only through a webhook
- Sending the captured requests to another system by the product itself (a program of your own reads the files), and keeping the whole body of a blocked request (the capture keeps the beginning that was inspected)
- Fetching or importing the reputation list from the admin screens or the admin API. The list is put in with the `reputation fetch` or `reputation import` command, and the admin screens only show its state
- Editing the configuration file itself through the admin API or the admin screens. What the admin screens can edit is the managed configuration; the configuration file is only displayed
- The admin process, the records shipper, and the notification process changing the values of their own configuration while running
- Replacing the executables without dropping connections
- Issuing the ACME certificate for a managed configuration version before that version is applied
- Handling the TLS private key in a process separate from the proxy
- Signed audit logs and tracing
- Storing users, API tokens, and history anywhere other than files
- Storing logs anywhere other than PostgreSQL and MySQL
- Built executables for environments other than Linux x86_64
- Running the inspector processes as services independent of the proxy
- Running each process as a different OS user

### Not Decided

The documentation states that these are undecided, and the 0.5.2 implementation does not settle them.

- The criteria for which features to keep and which to remove (partly decided: the Center of tukuyomi is out of scope, and the other features are decided one by one)
- Whether to inspect responses, and if so, the scope
- How far to reuse and improve the admin screens, and which version to base them on
- The distribution form, the supported environments, and the deployment structure
- How settings, rules, and logs are stored (partly decided: the rules store and the admin store are files for now, and the kinds of database for them are undecided). The policy on how long logs are kept and how much space they use
- The security of the product as a whole (it has not been evaluated)

The current implementation runs on a single Linux host, and a systemd example is provided (see Chapter 3).

### Status of the Documentation

Of the documentation in the repository, the documents in `docs/detailed-design/` are initial drafts that record goals, assumptions, candidates, and open points. Content marked "candidate" or "proposal" is not an adopted decision. The implemented scope is only what "Current Status" in System Overview shows, and this book also covers only that implemented scope.

## 1.8 Bridge to the Next Chapter

This chapter has given the overall picture of tukuyomi core. At its center is the proxy, which passes each request to an inspector process for inspection and forwards it to an upstream. The admin process, the records shipper, and the notification process are separate processes. Operations center on two mechanisms: rule set generations and the managed configuration.

In Chapter 2, you start tukuyomi core by hand on a single Linux host before building any production setup, and use the logs to confirm that an ordinary request passes and that an SQL injection request is blocked. If you have not used tukuyomi core before, working through Chapter 2 before going on to Chapter 3 helps you understand what the setting keys mean.

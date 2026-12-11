# Appendix C. Release Notes

The release notes as they were published, newest first.

## 0.3.0

### Summary

- **An upstream can choose how a server is picked, and can keep a client on one server.**
  - `balance` is `round_robin` (how servers were picked before, and the value when it is omitted), `least_conn`, or `hash`.
  - `least_conn` picks the server with the fewest requests in progress for its weight.
  - `hash` picks a server from a key: the client address, a header, or a cookie (`hash_policy` and `hash_key`). When a server cannot be used, only its keys move to other servers.
  - `sticky` sets a signed cookie that brings a client back to the server that answered it. The cookie does not show the address of the server.
- **An upstream can check its servers while the proxy runs.**
  - `health` sends a `GET` to each server every `interval_ms`.
  - A server that fails `fails` checks in a row is not chosen. It is chosen again after `passes` passed checks in a row.
  - A check uses a new connection each time and does not follow redirects. It does not count toward the exclusion by `max_fails`.
  - An upstream that has only one server is checked too. When that server is unhealthy, the proxy does not use it and answers 502.
- **An operator can drain a server, override its weight, and clear its failure counts without a reload.**
  - A drained server gets no new request. A weight override is from 1 to 100, and it replaces `weight` for every `balance`.
  - A drain and an override stay through a configuration reload for the same server, and they are gone when the proxy restarts.
  - The admin screens have a new Upstream status screen. The admin API has `GET /api/upstreams`, `GET /api/upstreams/<name>`, and `POST /api/upstreams/<name>/drain`, `weight`, and `clear`. The control socket has the matching requests `upstreams`, `servers`, `drain`, `weight`, and `clear`.
  - `/metrics` shows the state of each server in five new gauges, `tukuyomi_upstream_server_usable`, `tukuyomi_upstream_server_excluded`, `tukuyomi_upstream_server_draining`, `tukuyomi_upstream_server_unhealthy`, and `tukuyomi_upstream_server_requests_in_progress`.
  - The operator reference now shows how to send a small share of requests to a server of a new version, with a small weight, an override, and a drain.
- **A route can match the path with a regular expression, and can have a priority.**
  - `path_regex` takes the place of `path`, and at most 32 routes can have one. The expression is built into a DFA when the configuration is read, so matching takes time in proportion to the length of the path, whatever the expression is.
  - `priority` is from -1000 to 1000, and it is 0 when omitted. It is compared after the host and before the path. Routes that have neither key are chosen as before.
  - A request to a route with `path_regex` must also pass the `access` of the route that would have been chosen without `path_regex` and `priority`, so a regular expression cannot be used to get around `access`.
- **A listener can take the PROXY protocol from a load balancer.**
  - `proxy_protocol` with `trusted_cidrs` reads a version 1 or version 2 header and takes the client address from it.
  - The header is required. A connection from a peer that is not in `trusted_cidrs` is closed without reading anything.
  - `tukuyomi_proxy_protocol_refusals_total` counts the refused connections by reason.
- **A WebSocket can be opened over HTTP/2 and HTTP/3.**
  - A browser opens it with an extended CONNECT on a connection it already has. The proxy turns the request into an HTTP/1.1 handshake to the upstream.
  - A route decides whether a WebSocket goes through, as with HTTP/1.1. A route that does not allow it answers 400.
  - An extended CONNECT whose `:protocol` is not `websocket` gets 501.
- **A TLS listener can take HTTP/3.**
  - Write `http3` in the `tls` of a listener. The proxy then also opens a UDP socket at the address and port of the listener, takes QUIC connections (TLS 1.3, ALPN `h3`), and adds an `Alt-Svc` header to the responses of the listener.
  - When `max_unvalidated_handshakes` handshakes are in progress with clients whose addresses are not verified, a new client gets a Retry.
  - The proxy sends `GOAWAY` to a connection that has open requests, and closes the connection after the responses have reached the client. A stop or a reload does the same.
  - The request log shows `h3` in `proto`, and three new counters, `tukuyomi_quic_retries_total`, `tukuyomi_quic_refusals_total`, and `tukuyomi_quic_handshake_failures_total`, count what happens before a request.
  - 0-RTT, datagrams, WebTransport, and server push are not supported.
- **An inspector process can no longer make a new socket.**
  - At start, an inspector process installs a seccomp filter that makes `socket`, `socketpair`, and `io_uring_setup` fail.
  - On Linux 6.12 or later, it also cannot connect to an abstract Unix socket or send a signal to a process outside it. For the Go inspector process, the signal restriction also needs a kernel that has the fix for a known fault of Landlock.
  - A Linux that cannot install the filter is no longer supported (see the upgrade notes).
- **Rule generations can be read and made from other generations.**
  - `GET /api/generations/<fingerprint>/file?index=<n>` returns a file of a generation (operator or above).
  - `rules import --base <fingerprint>`, and an import with `base` in the admin API, make a new generation from an existing one. They put, remove, and choose the files to load, and change the bypass routes and the mode, without collecting every file again.
  - `--rules-before` (`rules_before` in the admin API) loads rule files before the rules of the CRS, so that a rule can remove or change a first-phase rule of the CRS.
  - `--base` with `--crs` upgrades the CRS of a generation and keeps the rest of it.
  - The new Edit rules screen edits a generation as a draft, and saves it as a new generation after a trial. The Rule generations screen can upgrade the CRS, and the Rule import screen has a field for the rules read before the CRS.
- **The admin screens have fields for the new settings.**
  - The Upstreams and Routes screens, which edit the managed configuration, have fields for `balance`, `hash_policy`, `hash_key`, `sticky`, `health`, `path_regex`, and `priority`.
- **Fixes.**
  - When an HTTP/2 client resets a stream or sends `GOAWAY` in the middle of a request body, the proxy no longer answers 400. It closes without an answer, as it does for HTTP/1.1.
  - A stream that the HTTP/2 implementation resets because the client broke the protocol is still answered with 400.
  - The locks of the rules store, the managed store, and the admin store are now released before the files are closed. Before, when another thread was starting a child process at that moment, a lock could stay held for a moment after the file was closed, and a command that followed at once was refused as in use.
- **Dependencies and documentation.**
  - `quinn` (QUIC), `regex-automata` and `regex-syntax` (path regular expressions), and `h2` are new direct dependencies of the proxy. The records shipper contains the proxy as a library, so the same crates are added to its dependencies too.
  - The operator reference, the admin reference, and the build and deployment guide describe the new settings, screens, and API paths. The operations guide has new sections 9.5 to 9.8 on taking a server out of service, servers that fail the health check, keeping a client on one server, and sending a small share of requests to a new version.
  - In the example configurations, `kernel.wait_queue` is now 62 (it was 16). The admin screens request about 50 files at once when they first load, and with a smaller value some of them can get 503. `records` must be at least `slots` plus `wait_queue`, so the examples keep `records` at 64.
  - The README and the "Admin Screens" section of the admin reference now show samples of the main screens.

### Upgrade notes

- **Updates are supported from 0.2.2.** Until 1.0, only updates from the previous release are supported.
  - The configuration file and the stores of 0.2.2 are read as they are. No new setting key is required.
  - Some behaviors changed (see "These behaviors changed" below). Check any runbook, script, or monitoring that depends on them.
- **Before you update from 0.2.2, take a backup.**
  - The steps are in "Backup Before an Update" in the operator reference.
  - After taking the backup, replace all the executables with those of this release. The admin process, the proxy, and the records shipper must be of the same release.
  - Start the admin process, the proxy, and the records shipper in this order, and then start the certificate renewal timer.
  - Write a new setting key only after all three are replaced. The records shipper and an earlier proxy reject a configuration file that has a setting key they do not know.
- **If you run 0.2.1 or earlier, update to 0.2.2 first.** Follow the upgrade notes of the 0.2.2 release.
- **To use HTTP/3, open the UDP port.**
  - A listener with `http3` uses a UDP socket at the same port as the listener. Allow that port in the firewall and in any load balancer in front of the proxy.
  - The details are in `proxy.listeners` in the operator reference and "Requirements" in the build and deployment guide.
- **The inspector processes now need seccomp filters.**
  - The Linux kernel must support seccomp filters, and the environment must not refuse the `seccomp` system call. A container profile can refuse it.
  - Without it, the inspector process does not start (exit 14), and neither does the proxy.
  - The details are in "Requirements" and "Restricting the Inspector Processes" in the build and deployment guide.
- **These behaviors changed.**
  - A configuration reload now carries over which upstream servers are excluded, with their failure counts, for each server that is the same as before. It used to start them all anew. For each upstream that has servers counted anew, the proxy writes one `reload: upstream <name>: failure counts started anew, servers <number>` line. A drain or an override of a server that is gone is dropped, and for each upstream that had such servers the proxy writes one `reload: upstream <name>: drain and weight overrides dropped, servers <number>` line. See "SIGHUP (Configuration Reload)" in the operator reference.
  - When an HTTP/2 client resets a stream or sends `GOAWAY` in the middle of a request body, the proxy now closes without an answer. The request log has `class` `closed`, `status` 0, and `reason` `peer closed during the body`. It used to answer 400.
  - An import through the admin API (`POST /api/generations`) now refuses `null` for `routes` or `engine` with 400. It used to read `null` as a key that was left out. See "Import" in the admin reference.
  - `/metrics` has nine more metric families: 37 in all (38 when `records.ship` is set), up from 28 (29). See "Metrics (`/metrics`)" in the operator reference.
  - A TLS listener with `http2` now always tells HTTP/2 clients that it accepts an extended CONNECT, so a browser opens a WebSocket on its HTTP/2 connection and not on a new HTTP/1.1 connection. The request log shows `status` 200 and `proto` `h2` (it was 101 and `h1`). The tunnel takes one of the `max_streams` of its connection and does not count toward `max_conns`. A route that does not allow a WebSocket answers 400 (on HTTP/1.1, the proxy forwards the request without `Upgrade`). See "Streaming Responses and WebSocket (`stream`)" in the operator reference.
  - The text of the admin screens changed in English and Japanese. Check any runbook or script that relies on that text.
- **To go back to 0.2.2, restore the backup taken before the update.**
  - The steps are in "Going Back to the Previous Version" in the operator reference. Changes made after the update, such as generations imported or chosen and users created, are lost.
  - Putting back only the executables is not enough once you have written a new setting key. 0.2.2 rejects a configuration file that has one with `configuration has an unknown key` (exit 2), and it refuses a managed configuration version that has one.
  - The new setting keys are `balance`, `hash_policy`, `hash_key`, `health`, and `sticky` of an upstream, `path_regex` and `priority` of a route, and `proxy_protocol` and the `http3` of `tls` of a listener. Remove them before you go back if you do not restore the backup.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 1133 unit tests and 165 process tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 189 admin UI tests also passed.
- The admin screens, including the new rule editing screen, were checked in a browser at 1280 and 390 px wide, in English and Japanese, in the light and dark themes, with Coraza generations.
- HTTP/3 was checked with the release executables: the QUIC handshake with ALPN `h3`, the refusal of a server name that has no certificate, no early data on a resumed session, Retry, HTTP/1.1 and HTTP/2 on the TCP listener of the same port, and stopping. Requests and WebSocket over HTTP/3 are covered by the process tests.
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - The dependencies changed from 0.2.2 in the proxy and the records shipper, as written in the summary. The Go inspector and the ModSecurity inspector have the same dependencies as in 0.2.2.
  - Requirements: Linux x86_64 with Landlock (5.13 or later) and seccomp filters, glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- Built the EPUB and PDF books from the same commit as the tarball. Two builds of each EPUB are byte-identical.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it. The SHA-256 values of the PDFs are in `tukuyomi-core_v0.3.0_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.2.2...v0.3.0

## 0.2.2

### Summary

- **Log lines about the inspection kernels now name the engine.**
  - With two engines running, it was not clear which engine a line was about.
  - Four lines changed: `driver: inspector incarnation changed, engine <engine>, inc <n>, restarts <n>`, `stop: the kernel failed, engine <engine>: <reason>`, `reload: generation <fingerprint> retired, engine <engine>, clean <bool>`, and `stop: kernel <phase>, engine <engine>, bye …`.
  - The `retired` line appears at every switch of a generation, not only when the proxy stops.
- **Confirmation dialogs on the admin screens now ask a question.**
  - For example, the title is now "Apply this version?" instead of "Apply this version". The buttons did not change.
- **The table on the "Rule generations" screen now fits the screen.**
  - On screens narrower than 1280 px, each row is shown as a box, as in the other long tables.
  - In a row of the list, the button for choosing a generation is now "Switch". In a generation's details, it is still "Switch to this generation".
- **Other fixes on the admin screens.**
  - English sentences with a count no longer use "(s)", so they read correctly for one item.
  - The message shown when the proxy does not answer a question about its state now gives the real cause: its control socket was at its limit of connections, or the proxy is an earlier build than the admin process.
  - When the proxy refuses to apply a managed configuration version, the detail is shown in the screen's language when the screens know that sentence.
  - Long names without hyphens no longer push notices past the edge of a dialog or a panel.
- **Documentation.**
  - The admin reference now says that the admin API answers 500 when the record of an engine's chosen generation is broken or the two records disagree, and that `rules activate` fixes it.
  - The operator reference heading "What Logs Keep" is now "How Logs Are Kept".

### Upgrade notes

- **Updates are supported from 0.2.1.** Until 1.0, only updates from the previous release are supported.
  - Setting keys, commands, and the admin API are the same as in 0.2.1, so the 0.2.1 configuration file and stores are used as they are.
  - Four log lines changed (see above). If you watch the logs for these lines, update the patterns.
  - The text of the admin screens changed in English and Japanese. Check any runbook or script that relies on that text.
- **Before you update from 0.2.1, take a backup.**
  - The steps are in "Backup Before an Update" in the operator reference.
  - After taking the backup, replace all the executables with those of this release. The admin process, the proxy, and the records shipper must be of the same release.
  - Start the admin process, the proxy, and the records shipper in this order, and then start the certificate renewal timer.
- **If you run 0.2.0 or earlier, update to 0.2.1 first.** Follow the upgrade notes of the 0.2.1 release.
- **To go back to 0.2.1, restore the backup taken before the update.** The steps are in "Going Back to the Previous Version" in the operator reference. Changes made after the update, such as generations imported or chosen and users created, are lost.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 942 unit tests and 112 process tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 156 admin UI tests also passed.
- The admin screens were checked in a browser at 761, 1279, and 1280 px wide, in English and Japanese, with Coraza and ModSecurity generations.
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - The dependencies are the same as in 0.2.1.
  - Requirements: Linux x86_64 with Landlock (5.13 or later), glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- Built the EPUB and PDF books from the same commit as the tarball. Two builds of each EPUB are byte-identical.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it. The SHA-256 values of the PDFs are in `tukuyomi-core_v0.2.2_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.2.1...v0.2.2

## 0.2.1

### Summary

- **The operations guide, the documentation rearranged as a book, is now available in English and Japanese.**
  - Each release now comes with the book as EPUB and PDF: `tukuyomi-core_v0.2.1_guide_en.epub`, `tukuyomi-core_v0.2.1_guide_en.pdf`, `tukuyomi-core_v0.2.1_guide_ja.epub`, and `tukuyomi-core_v0.2.1_guide_ja.pdf`.
  - The book has a preface, nine chapters, and three appendices: the operator reference, the admin reference, and the release notes of earlier releases.
  - The books are not in the tarball, but the tarball's `docs/` now includes their sources and build scripts in `docs/guide/`.
  - `tukuyomi-core_v0.2.1_SHA256SUMS` has a line for the tarball and for each of the four books. The files are described in "Release Tarball" in the build and deployment guide.
- **The documentation is now in English and Japanese.** In 0.2.0, it was in Japanese only.
  - Each document has an English file, `foo.md`, and a Japanese file, `foo.ja.md`, with links at the top to switch between them.
  - The Japanese documents, which were `foo.md` in 0.2.0, are now `foo.ja.md`.
  - `README.md` links to the English documents, and `README.ja.md` to the Japanese ones.
- **The English text of the admin screens now reads naturally and uses the same terms as the documentation.**
  - For example, "Sign in" and "Sign out" are now "Log in" and "Log out", and "Serving" is now "Running".
  - "Not reachable" is now "Unreachable", and "Not known" is now "Unknown".
- **Descriptions on the admin screens that did not match the actual behavior were corrected, in English and Japanese.**
  - The screens now say correctly which APIs an API token can use and what each role allows.
  - They now describe correctly how the proxy closes connections when a managed configuration version is applied, and when to replace the records shipper as you start using the managed configuration.
  - They also correct which engine inspects requests to the admin screens, what a generation's fingerprint is, and the message for a control socket at its connection limit.
  - English row counts now read correctly for a single row ("Rows: 1").
- **Going back to the previous version now means restoring the backup taken before the update.**
  - The operator reference no longer has separate steps for going back to each version.
  - Instead, it describes one procedure for every version: before an update, back up the configuration file and the stores, such as the rules store; to go back, restore that backup.
  - It also states that, until 1.0, only updates from the previous release are supported.
- **Other documentation fixes.**
  - The first lines of a start, written before the log files are opened, go only to standard error, and the operator reference now says so.
  - The records shipper deletes old lines from the DB only when `records.ship.retention_days` is not 0.
  - `SSL_CERT_FILE` takes the certificate of the certificate authority that issued the DB server's certificate.
  - The English and Japanese text was rewritten to read more naturally.

### Upgrade notes

- **Updates are supported from 0.2.0.** Until 1.0, only updates from the previous release are supported.
  - Setting keys, commands, log lines, and the admin API are the same as in 0.2.0, so the 0.2.0 configuration file and stores are used as they are.
  - Inside the executables, only the text of the admin screens changed.
- **Before you update from 0.2.0, take a backup.**
  - The steps are in "Backup Before an Update" in the operator reference. The 0.2.0 documentation does not have this section.
  - Going back to 0.2.0 means restoring this backup.
  - After taking the backup, replace all the executables with those of this release. The admin process, the proxy, and the records shipper must be of the same release.
  - Start the admin process, the proxy, and the records shipper in this order, and then start the certificate renewal timer.
- **If you run 0.1.0, update to 0.2.0 first.** Follow the upgrade notes of the 0.2.0 release and "Updating from 0.1.0" in the operator reference.
- **To go back to 0.2.0, restore the backup taken before the update.** The steps are in "Going Back to the Previous Version" in the operator reference. Changes made after the update, such as generations imported or chosen and users created, are lost.
- The English text of the admin screens changed, so check any runbook or script that relies on that text. In Japanese, only the corrected descriptions changed, and the admin API did not change.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 942 unit tests and 112 process tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 155 admin UI tests also passed.
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - The dependencies are the same as in 0.2.0.
  - Requirements: Linux x86_64 with Landlock (5.13 or later), glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- Built the EPUB and PDF books from the same commit as the tarball. Two builds of each EPUB are byte-identical.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it. The SHA-256 values of the PDFs are in `tukuyomi-core_v0.2.1_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.2.0...v0.2.1

## 0.2.0

### Summary

- **Each upstream can choose its inspection engine.** In 0.1.0, one generation was chosen, and its engine inspected every request.
  - An upstream names its engine with `engine`: `coraza` or `modsecurity`.
  - An upstream without `engine` uses `kernel.default_engine`, which is `coraza` when it is not set.
  - The proxy runs one inspection kernel for each started engine, and inspects each request only with the engine of the upstream it goes to.
  - Upstreams with a server at the same address must use the same engine; a configuration that gives them different engines is rejected.
- **The rules store keeps one chosen generation for each engine.**
  - `rules activate` chooses a generation for its engine.
  - `rules list` can mark two generations as `current`.
  - The new `rules deactivate <config> <engine>` clears the chosen generation of an engine.
  - A `current` file written by 0.1.0 is read as the chosen generation for that generation's engine.
- **SIGUSR1 switches the engines one at a time.**
  - The default engine goes first, then the others by name.
  - SIGUSR1 also starts an engine that has a chosen generation but is not running.
  - A reload (SIGHUP or the control socket's `reload`) is refused while an upstream names an engine that is not running.
- **The admin API and screens handle each engine.**
  - `GET /api/status` reports `default_engine` and `engines`.
  - `POST /api/rollback` takes `engine`.
  - History rows carry `engine`.
  - The log search filters by engine.
  - The screens show the state of each engine, start an engine, and choose an upstream's engine.
  - With a 0.1.0 proxy, the admin process refuses to choose or roll back a generation (`409 the proxy does not report its engines`).
- **An import without an engine becomes a generation of the default engine.** This covers `rules import` without `--engine` and an admin API import without `engine`.
- `/metrics` adds `tukuyomi_inspector_engine_up` and `tukuyomi_inspector_engine_restarts_total` for each engine.

### Upgrade notes

- **Replace the admin process, the proxy and the records shipper with the same release.** The 0.1.0 records shipper does not accept `kernel.default_engine` or an upstream's `engine`. Write those keys only after it is replaced.
- **If 0.1.0 had a ModSecurity generation chosen, add `"default_engine": "modsecurity"` to `kernel`.** Without it, startup and `config check` are refused with `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine`. If a Coraza generation was chosen, nothing needs to be added.
- **Going back to 0.1.0**: 0.1.0 reads only `current`.
  - If nothing has been chosen with 0.2.0 and the new keys have not been written, putting back the 0.1.0 executables is enough.
  - After `rules activate` with 0.2.0, follow the steps in the operator reference, section 「バージョンの更新」 (the documents are in Japanese).
- Each started engine runs its own inspector process, so starting a second engine adds one process and the memory it uses. The measured values are in the operator reference, section 「検査エンジンの選択」.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 942 unit tests and 112 process tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 155 admin UI tests also passed.
- The new behaviour was checked with release executables:
  - two engines with the OWASP Core Rule Set, each passing ordinary requests and blocking SQL injection, with its own engine in the logs;
  - a reload refused until SIGUSR1 started the engine;
  - `kernel.default_engine` set to `modsecurity`;
  - a 0.1.0 proxy with the new admin process (409, nothing changed);
  - going back to 0.1.0 and forward again.
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - The dependencies are the same as in 0.1.0.
  - Requirements: Linux x86_64 with Landlock (5.13 or later), glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.1.0...v0.2.0

## 0.1.0

The release notes of 0.1.0 were published in Japanese only. They are on the GitHub release page of v0.1.0 (<https://github.com/vril-dev/tukuyomi-core/releases/tag/v0.1.0>).

[English](admin-reference.md) | [日本語](admin-reference.ja.md)

# Admin Reference

This document is a reference for the admin process, the setting key `admin`, the admin API, and the admin screens, as they are currently implemented. For the proxy's setting keys and commands, see the [operator reference](operator-reference.md). For deployment and example systemd units, see the [build and deployment guide](../build/binary-deployment.md).

The paths and names in this document (`/etc/tukuyomi-core/config.json`, the OS user `tukuyomi`, `admin.example.com`, `192.0.2.0/24`, and so on) are examples.

## Components

The admin process runs separately from the proxy, as the `admin` command of the same executable, `tukuyomi-proxy`. It responds to requests both for the admin screens, which you open in a browser, and for the admin API, which programs use.

| Component | Content |
|---|---|
| Admin process | `tukuyomi-proxy admin <config>`. It serves the admin screens and the admin API on a loopback listener, without TLS |
| Admin screens | Screens built into the executable (Japanese and English). The admin process serves them |
| Admin store | `admin.store.dir` in the configuration. The directory that holds the users, API tokens, audit log, switch history, and configuration history |
| Control socket | `admin.control` in the configuration. A Unix domain socket that the proxy creates. The admin process uses it to ask for the proxy's state and the state of the upstream servers, to request a generation switch for each engine, to request a configuration reload with a managed configuration version, and to change the state of an upstream server (draining, a weight override, and clearing failure counts) (for the proxy side, see "Control Socket" in the [operator reference](operator-reference.md)) |
| Log files | `records.dir` in the configuration. The proxy puts copies of its logs there. The admin process reads them (see "Log Files (`records`)" in the [operator reference](operator-reference.md)) |
| Search process | `tukuyomi-records-ship search <config>`, a separate process (only when the configuration has `records.search`). It reads the log table in the DB and answers the searches that the admin process asks for over the Unix domain socket `records.search.socket`. The admin process does not hold its connection string (see "Searching the Logs in the DB" in the [operator reference](operator-reference.md)) |
| Managed store | `managed.dir` in the configuration (only for a configuration that has `managed`). The directory that holds the managed configuration versions and the files they use, such as certificates. The admin process saves and removes versions. The proxy only reads them (see "Managed Store and Versions" in the [operator reference](operator-reference.md)) |

- The admin process and the proxy read the same configuration file. The admin process reads values such as `admin` only once, at start, and does not read them again. The exceptions, which read the configuration file again each time, are `GET /api/config` (which returns the values in the configuration file) and checking or changing the managed configuration (see "Managed Configuration Operations" below). The proxy reloads its configuration on SIGHUP, but `admin` is a setting key that cannot be changed while the proxy is running (see "SIGHUP (Configuration Reload)" in the [operator reference](operator-reference.md)).
  - Of the setting keys in `admin`, the proxy uses `listen` and `control`, and also `route` in a configuration that has `managed`. Only the proxy uses `route`, not the admin process. The proxy also validates the ranges of the other setting keys, but does only that, so that both processes accept the same file or both reject it.
  - After you change a setting key in `admin`, restart the admin process. The proxy refuses to reload a configuration with a different `admin`, so restart the proxy too. For what the proxy does when `admin.route` is changed, see "`admin`" and "SIGHUP (Configuration Reload)" in the [operator reference](operator-reference.md).
- The admin process keeps working while the proxy is stopped. You can still read generations and logs, import, manage users, and read, check, and remove managed configuration versions. Generation switches, rollbacks, and applying the managed configuration are requests to the proxy, so they are refused if the proxy cannot be reached. In that case, the managed configuration's "Save and apply" does not save the version either (see "Generation Operations" and "Managed Configuration Operations" below).
- If the configuration has no `admin`, the admin process does not start (exit 2), and the proxy does not create the control socket.

## Admin Process

### `admin`

```text
tukuyomi-proxy admin <config>
```

- Pass the configuration file as an absolute path (the same rule as for "Commands" in the [operator reference](operator-reference.md)).
- At start, it does the following, in order.
  1. It runs the checks before start (not running as root, SIGCHLD, and file descriptors), which are the same as for the proxy (see "Checks Before Start" in the [build and deployment guide](../build/binary-deployment.md)).
  2. It reads the configuration file.
  3. It opens the admin store and takes the lock on `process.lock`.
  4. It opens the audit log.
  5. It binds the listener.
- After it binds the listener, it writes an `admin: listening` line and, if `NOTIFY_SOCKET` is in the environment, sends `READY=1`.
- Only one admin process can run on an admin store. While one admin process holds `process.lock`, no other admin process can start on the same store (exit 1). This keeps two processes from both accepting the same verification code in the same time window, or the same recovery code.
- Run it as the same OS user as the proxy. It uses the rules store, the admin store, the log file directory, and the managed store (`managed.dir`) only if each is a directory owned by that OS user, with no permissions for the group or other users. The proxy makes the same check on the control socket's directory when it creates the socket. An import trial starts an inspector process, so the admin process also uses the same `kernel` value as the proxy (the inspector process's executable and work directory).
- The exit codes are as follows.

| Exit code | Meaning |
|---|---|
| 0 | Stopped by a signal |
| 1 | Any other exit: started as root, a failed check before start, an admin store that cannot be used (including one that another admin process is using), an audit log that cannot be opened, an `admin.listen` that cannot be bound |
| 2 | An argument error, a configuration file that was rejected, a configuration file without `admin` |

### `admin bootstrap`

```text
tukuyomi-proxy admin bootstrap <config> <name>
```

Creates the first user, with the role `owner`. It works only when the admin store has no users.

- It reads the password from the first line of standard input. Do not pass it as an argument. Example:

  ```bash
  read -r -s -p 'password: ' PW; echo
  printf '%s\n' "$PW" | sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy admin bootstrap /etc/tukuyomi-core/config.json alice
  unset PW
  ```

- A name is 1 to 32 bytes of lowercase letters, digits, `.`, `_`, and `-`. A password is 12 to 128 bytes of UTF-8.
- On success, it writes `created owner <name>` to standard output and exits with 0. Other lines go to standard error. Except for the audit log line (below), they start with `admin bootstrap:`.
- It writes an audit log line (`action` is `create`, `auth` is `bootstrap`, with no actor and no client address) before it creates the user. If it cannot write the line, it does not create the user. This line is written to standard error as JSON.
- It can run when the admin process is not running.

### `admin reset`

```text
tukuyomi-proxy admin reset <config> <name>
```

Resets the password of a user who is locked out (for example, the only owner, after losing both the password and two-factor authentication).

- It reads the password, checks the name and the password, and writes the standard error lines and the audit log line in the same way as `admin bootstrap`. In the audit log line, `action` is `reset`, `auth` is `reset`, and the target is the user's name.
- On success, it writes `reset password of <name>` to standard output and exits with 0.
- It does the following to the user.
  - It sets the password to the entered value and makes the user change it at the next login.
  - It disables two-factor authentication and the recovery codes.
  - It ends this user's sessions and invalidates all API tokens. If it cannot delete a token file, it writes a line about it to standard error, but the token stays invalid, and it exits with 0.
  - It releases the lockout and resets the failure count to 0.
- It does not enable a disabled user. To make a disabled user usable again, an owner enables the user with `PUT /api/users/<name>`.
- It can also run while the admin process is running. It writes the change while holding the store's lock, and only if the user has not changed since it was read. If it overlaps with another write, it is refused with `the admin store is in use by another process` or `the user was changed since it was read` (exit 1); run it again.

The exit codes and the main standard error lines of `bootstrap` and `reset` are as follows.

| Exit code | Case | Standard error line (after `admin bootstrap:` or `admin reset:`) |
|---|---|---|
| 0 | Success | (the line above, on standard output) |
| 1 | Run as root, a failed check before start | `host check refused: ...` |
| 1 | The password cannot be read | `the password is not 12 to 128 bytes`, `the password line is too long`, `the password is not UTF-8` |
| 1 | An admin store that cannot be used, an audit log that cannot be written | `admin store refused: ...`, `audit log refused: ...`, `the audit log cannot be written` |
| 1 | The user already exists (`bootstrap`), the user does not exist (`reset`) | `the store has a user already`, `the user is not in the store` |
| 2 | The configuration was rejected, there is no `admin` | `configuration refused: ...` |
| 2 | A name error | `the name is not 1 to 32 bytes of a-z, 0-9, '.', '_' and '-'` |
| 2 | An argument error | (a line that starts with `admin:`, followed by a usage line) |

### Listener

The admin process responds to HTTP/1.1 requests on the loopback address of `admin.listen`. It does not use TLS. To use it from outside, go through a TLS listener of the proxy (see "Access from Outside" below).

| Field | Value |
|---|---|
| Concurrent connections | 32. A connection over the limit is accepted and closed at once |
| One connection | It accepts one request, responds to it, and closes (`Connection: close`). It does not wait for the next request |
| Header section | Up to 8 KiB and up to 64 header fields. It must be read within 10 seconds |
| Body | Up to 64 KiB. It must be read within 30 seconds |
| Body of an import, `POST /api/try`, `POST /api/managed/check`, `POST /api/managed/apply`, `POST /api/managed/save`, and `POST /api/reputation/import` | Up to 12 MiB. It is read only for a user who can use that API (an operator or above, with a valid session or token, and not restricted by the state). Otherwise the body is not read, and the request is refused with the 400, 401, 403, 429, or 503 from the checks (400 if both a cookie and a token are present, 429 for a client that has used up its token attempts, 503 if the store cannot be read) |
| Time to build a response | 30 seconds. For an import, a try of an edit, choosing a generation, and a rollback, the time given in "Slow responses" below |
| Lifetime of a connection | Up to the total of the times for the header section, the body, and the response |

- A request whose `Content-Length` is over the limit gets 413 before the credentials are checked, and the body is not read. For a header section that has an error or is over the limit, the HTTP library either returns its own response or returns nothing.
- An API that reads a body returns 415 if `Content-Type` is not `application/json`. A body whose JSON has the wrong form, or that has a key that the API does not recognize, gets 400.
- `HEAD` is handled as `GET`. A path that is not in the table gets 404, and a path in the table with another method gets 405 (with `Allow`).

Slow responses: An import (including the trial), a try of an edit, choosing a generation, and a rollback take time. For these, the time to wait for the response is the longest of the following three times plus 7 seconds, with a minimum of 30 seconds (computed from the time setting keys in `proxy`). A request that times out gets 503 `unavailable`.

- Import: `ready_wait_ms + 4 × inspect_wait_ms + stop_inspect_ms` (the calculation uses the four requests of the Coraza trial for both engines)
- Try of an edit: `2 × (ready_wait_ms + inspect_wait_ms + stop_inspect_ms)` (the two runs, one after the other)
- Choosing a generation and rollback: `ready_wait_ms + stop_inspect_ms + 14 seconds`

With the example values from the operator reference (`ready_wait_ms` 30000, `inspect_wait_ms` 55000, `stop_inspect_ms` 10000), the import gives the longest time, 260 seconds (a try gives 190 seconds, and choosing a generation 54 seconds), so the limit is about 267 seconds. An import or a try that goes smoothly takes far less time than this.

### Stopping and systemd

- It stops on SIGTERM, SIGINT, and SIGHUP. It writes an `admin: stop: <signal>` line, sends `STOPPING=1` if `NOTIFY_SOCKET` is set, and then does the following.
  1. It ends a running import trial as a failure, and a running try with 422, and cleans up their inspector processes and work directories.
  2. It closes the listener.
  3. It waits up to 10 seconds for requests in progress, and cuts off the connections that remain.
  4. It exits with 0.
- The rules for `NOTIFY_SOCKET` are the same as for the proxy (see "Notifications to systemd" in the [operator reference](operator-reference.md)). It handles only these three signals, not SIGUSR1 or SIGUSR2 (if you send one of those, the default action ends the process).
- Sessions, the failure counts and lockout states of the login, the two-factor authentication secret that is being set up, and the managed configuration's apply job are kept only in memory. After a restart, everyone must log in again, and the apply job is lost. API tokens, users, the audit log, the switch history, and the configuration history stay in the store.

Write the admin process's systemd unit to match the proxy's unit (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)), with the following differences.

- Set `ExecStart` to `tukuyomi-proxy admin <config>`, and use the same `User` and `Group` as the proxy.
- Set `Type=notify`. The admin process sends `READY=1` after it binds the listener.
- Set `KillMode=mixed`. With the default `control-group`, SIGTERM also reaches the inspector process of an import trial or of a try, and the admin process cannot stop that inspector process in order (for the same reason as with the proxy).
- Make `TimeoutStopSec` longer than the 10 seconds that the admin process waits when it stops. An import trial or a try may be running at that time, so also add the time to stop its inspector process (`proxy.stop_inspect_ms` and `kernel.kill_grace_ms`).
- If the port of `admin.listen` is 1024 or higher, `AmbientCapabilities` is not needed. `ReadWritePaths` includes the rules store, the admin store, `kernel.tmp_root`, the directory for the control socket, and the managed store (when there is `managed.dir`).
- Set `LogRateLimitIntervalSec=0`. Audit log lines are also written to standard error (the journal), and this keeps journald's rate limit from dropping them.
- The unit does not need to be ordered before or after the proxy's unit.
- Do not copy the proxy's `ExecReload`. For the admin process, SIGHUP is a stop signal, so a reload would stop it.
- If you use notifications, the admin process reads the state directory (`notifications.dir`). In its unit, do not hide that directory with `InaccessiblePaths` as in the unit of the proxy: the API would give 503. Use `ReadOnlyPaths=-/var/lib/tukuyomi-notifications` for the state directory instead, and keep the directory of the URL and key files hidden (see "Notifications Unit" in the [build and deployment guide](../build/binary-deployment.md)).

As with the proxy, logs go to standard error as one JSON object per line (see "Logs" in the [operator reference](operator-reference.md)). The admin process writes `line` entries for the messages that start with `admin:` and `audit` entries for the audit log lines. `audit` entries do not go into the log files of the proxy (`records.dir`).

## Setting Key `admin`

```json
"admin": {
  "listen": "127.0.0.1:9100",
  "control": "/var/lib/tukuyomi-core/control/proxy.sock",
  "store": {"kind": "file", "dir": "/var/lib/tukuyomi-core/admin"},
  "origin": "https://admin.example.com",
  "trusted_proxies": ["127.0.0.1/32"],
  "mfa": "required",
  "session_idle_ms": 1800000,
  "session_total_ms": 43200000,
  "crs_dir": "/var/lib/tukuyomi-core/crs-4.25.3"
},
"records": {"dir": "/var/lib/tukuyomi-core/records", "file_bytes": 16777216, "files": 8}
```

`admin` and `records` are objects at the top level of the configuration file (alongside `proxy`, `forward`, `kernel`, and so on). Both are optional. When you write `admin`, write all setting keys except `crs_dir` and `route`. `route` is required in a configuration that has `managed`, and cannot be written in one that has no `managed`. Unknown setting keys, duplicates, and type mismatches are rejected by the same rules as in "Configuration File" in the [operator reference](operator-reference.md).

| Setting key | Range | Meaning |
|---|---|---|
| `listen` | A loopback IP (`127.0.0.0/8` or `::1`) and a port (0 is not allowed) | The address of the admin process's listener. The `::ffff:127.0.0.1` form is not treated as loopback |
| `control` | An absolute path, up to 107 bytes | The control socket file |
| `store` | `{"kind": "file", "dir"}` | The admin store. At present, `kind` can only be `file`. `dir` is an absolute path of up to 3840 bytes |
| `origin` | `https://` and a host (optionally `:port`) | The origin of the URL at which you open the admin screens. It has the same form as the `host` of a route (a lowercase name), and cannot have a wildcard, a path, a query, or a trailing `/`. It is compared with the `Origin` of requests that change something, such as `POST` |
| `trusted_proxies` | 0 to 256 networks | The peers that the admin process trusts when it takes the client address from `X-Forwarded-For`. Write each in the form `address/prefix`, with the host part set to 0. They are read the same way as for the proxy (see "Client Address" in the [operator reference](operator-reference.md)) |
| `mfa` | `"optional"`, `"required"` | Whether two-factor authentication is required. `required` lets a user who has not set up two-factor authentication do only the setup (see "Login and Two-Factor Authentication" below) |
| `session_idle_ms` | 1 minute to 24 hours | How long a session lasts without being used |
| `session_total_ms` | `session_idle_ms` to 7 days | The longest a session can last |
| `crs_dir` | An absolute path, up to 3840 bytes. Optional | The CRS directory that imports can use: the one fetched with `scripts/fetch-crs.sh` (see "Fetching the CRS" in the [build and deployment guide](../build/binary-deployment.md)). If omitted, imports cannot use the CRS |
| `route` | Only in a configuration that has `managed`, where it is required | The route of the admin screens (host, certificate, `access`). Only the proxy uses it. For its form and rules, see "`admin`" in the [operator reference](operator-reference.md); for how to use it, see "Admin Route with the Managed Configuration" below |

- `listen` must not overlap any listener (`proxy.listeners`) or `status.listen`. The overlap rules are the same as between listeners: the same address and port, or the same port when one of them is `0.0.0.0` or `::`.
- An upstream server's address can be `admin.listen`, so that the admin process can be used from outside through a proxy route (see "Access from Outside" below). It cannot be the address of a listener or of `status.listen`.
- Keep the directories separate. No two of the rules store (`rules.store.dir`), `records.dir` (when present), `capture.dir` (when present), `admin.store.dir`, the directory that holds `admin.control`, `managed.dir` (when present), `acme.challenge_dir` (when present), `reputation_store.dir` (when present), and `notifications.dir` (when present) can be the same directory, and none can be inside another. `admin.control` itself also cannot be inside the rules store, `records.dir`, or `admin.store.dir`.
- If you change `admin.route.host`, the URL you open in the browser changes too, so change `admin.origin` to the new host as well (see "Access from Outside" below) and restart the admin process. The admin process reads `admin.origin` only at start. For what the proxy does, see "`admin`" in the [operator reference](operator-reference.md).
- Create `admin.store.dir` and the directory that holds `admin.control` beforehand. Each must be a directory (not a symbolic link) owned by the proxy's OS user, with no permissions for the group or other users (0700). The admin process creates `users/`, `tokens/`, and `audit/` in the admin store.
- `config check` validates the setting keys in `admin` and `records` and how their values relate. It does not check whether the admin store, the control socket, or the log files can be opened.

The contents of the admin store (files are 0600, directories are 0700):

| Path | Content |
|---|---|
| `users/<name>.json` | A user. It holds the password hash, the two-factor authentication secret, and the recovery code hashes. Up to 1000 users |
| `tokens/<id>.json` | An API token. It holds only the SHA-256 of the token's secret. Up to 50 per owner |
| `audit/` | The audit log (`audit.log` and older, rotated files) |
| `activations.log` | The switch history |
| `managed.log` | The configuration history (see "Configuration History" below) |
| `lock`, `process.lock` | The write lock and the admin process lock |

### Control Socket

When the configuration has `admin`, the proxy creates the control socket `admin.control` at start. For how it is created, who can use it, and the request and response formats, see "Control Socket" in the [operator reference](operator-reference.md). On the admin process side, it works as follows.

- A state query waits 2 seconds for the connection and 2 seconds for the response. If the proxy accepts the connection and closes it without responding (because it has reached its limit of concurrent connections), the admin process asks once more after 250 ms; if the result is the same, it treats the proxy as "Proxy busy" (in `GET /api/status`, `reachable` is `true` and `proxy` is `null`).
- For a state query and for a generation switch request, each of these means "the proxy cannot be reached": there is no socket, no process accepts the connection, the response is not in the defined form, or no response comes in time.
- Generation switches are requested one engine at a time. Each request names the engine to switch (`engine`) and the generation chosen for that engine in the rules store (`expect`). The admin process does not send the request to a proxy that does not return `engines` in its state (the generation, mode, and phase of each engine running in the proxy). Such a proxy is an earlier version that does not support choosing per engine (see "Choosing and Rolling Back" below).
- After a generation switch request, the admin process waits up to `ready_wait_ms + 7 seconds`. The proxy itself waits `ready_wait_ms + 5 seconds` for the response, so the admin process waits 2 seconds longer.
- When the proxy answers a switch request with `busy`, or closes the connection without reading the request, the admin process queries the state every 250 ms and decides the result as follows.
  - If the proxy starts to use the requested generation for the requested engine, the result is `switched`. The admin process tells this from that engine's generation in the state's `engines`.
  - If two state queries in a row show that no switch is in progress and that the requested generation is not in use, the result is `failed`.
  - The result is also `failed` when `stop_inspect_ms + 7 seconds` have passed.
  - If the proxy becomes unreachable in the meantime, the result is `unconfirmed`.
- After a reload request with a managed configuration version (`reload`), the admin process waits up to the time that resolving the upstream server names may take, plus 7 seconds. For that time it uses the `forward.resolve_timeout_ms` that the proxy returns in its state, or, for an old proxy that does not return it, the value in the configuration file that the admin process has read. This is 2 seconds longer than the proxy itself waits.
- If the proxy refuses because of a certificate (`tls`), the admin process sends the request once more after 1 second. This is because a certificate read while the certificate renewal (`acme renew`) is rewriting the files is refused only at that moment.
- For a `reload` request, each of the following leaves the result unknown, because the request may have arrived and the reload may still be going on: there is no socket, no process accepts the connection, the response is not in the defined form, no response comes in time, the connection was closed without a response, or the proxy responded with `busy` (`reload under way`). The admin process then queries the proxy's state every 250 ms, for as long again as it has already waited, until the proxy is no longer reloading.
  - If the proxy is using the requested version and the number of reloads that switched the configuration (`replaced` in `config_reloads`) has grown since before the request, the result is applied.
  - Otherwise the result is `failed`.
  - If the proxy becomes unreachable in the meantime, or if, when the time is up, it is still reloading or still cannot answer a query, the result is `unconfirmed`.
- A change of an upstream server (`drain`, `weight`, or `clear`) is sent again once, after 250 ms, only when the proxy had no room for it: the proxy did not read the change, so nothing was done. A change that may have been taken is not sent again: that is a change for which no answer came in time. The admin process counts its wait of 2 seconds from when it sends the change, and the proxy counts its wait from when it reads it, so the admin process can stop waiting first, and the proxy may still carry out the change. If no answer comes, the result is not known, and the API answers 503 `the result is not known` (see "Upstream Status" below). The API answers the same after a `busy` answer of the proxy (`starting`, `too many orders`, `stopping`, or `no answer`), although the proxy did not carry out the change then, and does not carry it out afterwards.

For how the results are handled, see "Generation Operations" and "Managed Configuration Operations" below. For the order in which an apply proceeds and what happens when it stops halfway, see "Applying" in the [operator reference](operator-reference.md).

### Log File

`GET /api/records` reads the log files that the proxy writes (`records.dir`). For the file names, sizes, and rotation, see "Log Files (`records`)" in the [operator reference](operator-reference.md).

- If the configuration has no `records`, this API returns 404.
- The admin process reads the files as the same OS user as the proxy. It does not read them, and returns 503, if the directory has a different owner, gives permissions to the group or other users, or is not a directory (a symbolic link cannot be used).
- The log files hold client addresses and paths. The admin API lets a viewer or above read them, so decide carefully who gets the viewer role.

## Access from Outside

The admin process does not use TLS, so use it through a TLS listener of the proxy. Cookies are sent with `Secure`, so the admin screens can be used only over https. How you route requests to it depends on whether the configuration file has `managed`.

- A configuration without `managed`: write a route for an admin host in `forward.routes` (see the example below).
- A configuration with `managed`: write the admin screens' route in `admin.route` (see "Overall Structure" and "`admin`" in the [operator reference](operator-reference.md), and "Admin Route with the Managed Configuration" below).

An example for a configuration without `managed`:

```json
"forward": {
  "upstreams": {
    "app": {"servers": [{"address": "127.0.0.1:8080", "weight": 1, "max_fails": 0, "fail_timeout_ms": 10000, "backup": false}]},
    "admin": {"servers": [{"address": "127.0.0.1:9100", "weight": 1, "max_fails": 0, "fail_timeout_ms": 10000, "backup": false}]}
  },
  "routes": [
    {"host": "admin.example.com", "upstream": "admin", "access": {"allow_cidrs": ["192.0.2.0/24"]}}
  ],
  "default_upstream": "app"
}
```

(The other setting keys in `forward` are omitted, and `admin.listen` is `127.0.0.1:9100` in this example.)

- Certificate: put a certificate that has `admin.example.com` in its `hosts` on a TLS listener. A handshake for a name that the certificate does not have fails.
- Upstream: write `admin.listen` as the server's address.
- `engine`: an upstream that forwards to the admin process can also have `engine`, like the other upstreams. If you do not write it, requests are inspected by the default engine. For how to write it, see "`forward`" in the [operator reference](operator-reference.md), and for choosing an engine, see "Choosing the Inspection Engine" in the same document. A bypass route for an import (see "Bypassing Inspection for the Import Route" below) goes into the generations of the engine that inspects this upstream.
- `access`: use `allow_cidrs` to allow only the addresses of the people who use the admin screens. For how the client address is decided and what to watch for when you use `access`, see "Client Address" and "Notes on using `access`" in the [operator reference](operator-reference.md). If any route has `access`, no route can have a port in its `host`.
- The global settings (the global access control, rate limits, and IP reputation) and the host policies also apply to requests for this host, before a route is chosen (see "Access Control and Rate Limits" in the [operator reference](operator-reference.md)). Set them to suit how many people use the admin screens and how often they send requests. Before you turn IP reputation on, make sure that the addresses of the administrators are not on the list, or write them in `exempt_cidrs`. If `expose_waf_debug_headers` is enabled for this host, the responses of the admin screens can also have the WAF detection headers (see "WAF Detection Headers" in the [operator reference](operator-reference.md)).
- The bodies of `block_response` and `upstream_error_response` apply to this host as well (see "Response Bodies for Blocked Requests and Upstream Errors" in the [operator reference](operator-reference.md)), and a response with such a body has no WAF detection headers. The admin screens read the `error` and the `result` of any JSON response as the answer of the admin API, even one that the proxy returned. A JSON body can therefore replace the standard message and the request ID that a screen shows, and the outcome that a screen shows when you choose a generation or roll back. Set both to `{}` in a host policy for this host.
- Do not route this host through a plaintext listener. A route is chosen regardless of the listener, so if there is a plaintext listener that is not `redirect`, the password may be sent unencrypted. Make plaintext listeners `redirect`.

Write the following two in either configuration.

- `admin.trusted_proxies`: write the address from which the proxy connects to the admin process (`127.0.0.1/32` on the same host). Otherwise every client appears to have the proxy's address, so everyone shares the per-client limit on login attempts and the lockout for wrong passwords, and `client` in every audit log line is the proxy's address.
- `admin.origin`: make it exactly the same as the origin of the URL you open in the browser (do not write the port when it is 443). If it differs, requests that change something, including login, get 403.

### Admin Route with the Managed Configuration

In a configuration that has `managed`, write the admin screens' route in `admin.route` in the configuration file; the proxy creates this route itself. For the form of the setting key, the certificate and `access`, the hosts that a managed configuration version cannot contain, and the fact that the global settings and the host policies do not apply to this route, see "`admin`" in the [operator reference](operator-reference.md); for how a request is processed once it is received, see "Order of Request Checks" in the same document. For the body limit, see "Body Size" below.

Requests to the admin route are inspected with the running generation of the default engine (`kernel.default_engine` in the configuration file, or Coraza if it is not written). To edit the managed configuration in the admin screens, make `POST /api/managed/check` (check) and `POST /api/managed/apply` (the "Save and apply" operation) bypass routes. The bodies of these two requests are JSON of up to 12 MiB that can hold PEM certificate chains, private keys, many routes, and the HTML of a response body, and a rule may block them if they are inspected. You can write these two paths in one `--routes` file together with the paths of the rule import and of a try of an edit (see "Bypassing Inspection for the Import Route" below).

```json
[
  {"host": "admin.example.com", "path": "/api/generations", "action": "bypass"},
  {"host": "admin.example.com", "path": "/api/try", "action": "bypass"},
  {"host": "admin.example.com", "path": "/api/managed/check", "action": "bypass"},
  {"host": "admin.example.com", "path": "/api/managed/apply", "action": "bypass"}
]
```

- `path` does not end with `/`, so it matches only that path. The other `/api/managed` paths are inspected.
- A bypass route is part of a generation, so put the same routes into every generation of the default engine. If you choose a generation that lacks them, the bodies of `check` and `apply` are inspected from that generation on. When you change the default engine, put the same routes into a generation of the new default engine, choose that generation, and then change the default engine (for the steps, see "Choosing the Inspection Engine" in the [operator reference](operator-reference.md)).
- If a rule blocks a request to `check` or `apply` with 403 in a generation that has no bypass routes, the admin screens show "The proxy or the WAF refused the request. The WAF can block a request body that contains PEM files or many routes. Check that /api/managed/check and /api/managed/apply are excluded from inspection."

### Bypassing Inspection for the Import Route

The body of `POST /api/generations` (import) is a large JSON document that holds rule files. If it is inspected, the rules may block the import. Make this path a bypass route in the generations (see "Bypass Routes" in the [operator reference](operator-reference.md)). The body of `POST /api/try` (see "Trying an Edit") holds the request that you paste to try an edit, and that request is one that a rule blocked, so a rule blocks it again on the way to the admin process unless this path is a bypass route too.

```json
[
  {"host": "admin.example.com", "path": "/api/generations", "action": "bypass"},
  {"host": "admin.example.com", "path": "/api/try", "action": "bypass"}
]
```

- `path` does not end with `/`, so it matches only this path. `/api/generations/<fingerprint>` (reading and removing a generation) and `/api/generations/<fingerprint>/file` (reading a file of a generation) are inspected.
- Saving a draft on the Edit rules screen and upgrading the CRS on the Rule generations screen send `POST /api/generations` too, so this route is the one they need. "Try this edit" on the Edit rules screen and in the exclusion panel sends `POST /api/try`, so that route is the one it needs. Without it, the proxy refuses a try whose pasted request holds text that looks like an attack: the screen shows "The WAF of the proxy refused this request" and says which path to exclude.
- A bypass route is part of a generation, so put the same route into every generation of the engine that inspects requests for the admin screens. That engine is the default engine in a configuration that has `managed`, and the engine of the upstream that forwards to the admin process in a configuration without `managed` (see "Access from Outside" above). If you choose a generation that lacks the route, imports are inspected from that generation on. When the inspecting engine changes (for example, when you change the default engine), move the same route into a generation of the new engine before you change the engine (see "Choosing the Inspection Engine" in the [operator reference](operator-reference.md)).
- This route takes effect only once the generation that holds it is in use, so import the first generation with this route from the command line (`rules import ... --routes <file>`). An import from the admin screens can also add it: write the host and the path in a row of the table (the body sent is JSON of the same form).
- A bypass route turns the rules off for that one path of the admin host, and for nothing else: not for another path of the admin host, and not for another host. What the admin process itself checks stays: the login (a session or an API token), the CSRF token and `Origin` of a request that changes something, and the role (an operator or above for these paths). The body is read only for a user who passes these checks (see "Body Size" above); a request without them is refused as it is for any other path.
- Make `/api/try` a bypass route before you paste a request that has a cookie or a token. In a configuration without `managed`, the route of the admin host is an ordinary route, and if it copies the requests that the rules judged (`capture`), the copy of a try that a rule blocks on the way holds the body, a JSON document with what you pasted. `redact_headers` hides header fields, not what is in a body. Write `"capture": "off"` in that route too (see "Request Capture" in the [operator reference](operator-reference.md)). Requests to `admin.route` of a configuration with `managed` are never copied.

### CRS Tuning for the Admin Host

If the admin host is inspected with the CRS, the CRS's default settings block the following requests from the admin screens. Tuning that affects only the admin host lets both through, and the inspection of other hosts does not change.

- PUT and DELETE: the CRS allows only `GET`, `HEAD`, `POST`, and `OPTIONS` by default, and blocks other methods with rule 911100. The admin API uses PUT and DELETE to change passwords, to change roles and the enabled or disabled state, to disable two-factor authentication, and to remove API tokens and generations. Without the tuning, a new user cannot make the first password change, and so cannot finish logging in.
- Password fields: the CRS also inspects the values in a JSON body. Depending on the symbols it contains and their order, a correct password may be taken for SQL injection, and the login or password change is blocked (rule 942100 and others).

Put the two tunings into the generation of the engine that inspects the admin host. That engine is the default engine in a configuration that has `managed`, and the engine of the upstream that forwards to the admin process in a configuration without `managed` (see "Access from Outside" above). It has been tested with ModSecurity as the default engine and a generation that has the two tunings of this section: login, creating users and API tokens, `GET /api/status`, importing rules, and displaying the admin screens (Overview, Upstreams, Rule import) pass. PUT and DELETE have not been tested with ModSecurity, so try them before you choose the generation, as the last item of this section says.

Add the method tuning at the end of `crs-setup.conf` in the CRS directory, and then import the generation. It has no effect in the operator's rule files that are loaded after the CRS rules (`--rules`, and `rules` in the body of an import; see "`rules`" in the [operator reference](operator-reference.md)), so the tuning would come after the method rule. A rule that has to act before the CRS rules is given as a rule file before the CRS (`--rules-before`, and `rules_before` in the body of an import; see "Rules Read Before the CRS" in the operator reference). The Rule import screen has the field "Rules read before the CRS" for such files, and the Edit rules screen can put one in a generation that is made from another generation.

```text
SecRule REQUEST_HEADERS:Host "@rx ^admin\.example\.com(?::[0-9]{1,5})?$" \
    "id:1000100,phase:1,pass,nolog,t:none,t:lowercase,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT DELETE'"
```

Write the password field tuning in one of the operator's rule files, and pass it to the import with `--rules` ("Rule files" in the admin screens). It is a phase 1 rule, so even though it is loaded after the CRS, it takes effect before the CRS rules that inspect the body.

```text
SecRule REQUEST_HEADERS:Host "@rx ^admin\.example\.com(?::[0-9]{1,5})?$" \
    "id:1000101,phase:1,pass,nolog,t:none,t:lowercase,\
    ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:json.password,\
    ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:json.current,\
    ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:json.new"
```

- Replace `admin\.example\.com` with the host of `admin.origin`. Write `.` as `\.`.
- Only the three password fields (`password`, `current`, and `new`) are excluded from inspection. The name field, a token's name, the query, and so on are still inspected after the tuning. A name that looks like an attack is blocked, so use another name.
- Use a rule ID that does not overlap other rules (for the IDs that the inspector process uses, see "Settings and Rules Added by the Inspector" in the [operator reference](operator-reference.md)).
- Before you choose a generation that has the tuning, try PUT and DELETE to the admin host and a login with a password that has symbols. For a blocked request, search the logs for the request ID that the screen shows; its `rules` gives the rule ID.

### Body Size

- The request bodies of a rule import (`POST /api/generations`), of a try of an edit (`POST /api/try`), and of the managed configuration's `POST /api/managed/check` and `POST /api/managed/apply` can be up to 12 MiB. Set `proxy.max_body` to 12 MiB (12582912) or more. The `max_body` of a route can only lower `proxy.max_body`, so to limit other routes, write a smaller `max_body` on those routes. The admin route (`admin.route`) has no `max_body`, so `proxy.max_body` is its limit.
- A long body on a bypass route is streamed without buffering, so a 12 MiB body does not use up `max_buffered_bytes` (see "Request Body Limits and Inspected Length" in the [operator reference](operator-reference.md)).
- If the request body of a check is over 12 MiB, or there are more than 192 files, the admin screens do not send it and show a message saying so. If the body is merely larger than `proxy.max_body` in the configuration file (read with `GET /api/config`), the screens send it and show "The request body is larger than proxy.max_body in the configuration file. It is refused if you connect through the proxy." together with the result of the check. For a 413 that the proxy returned because of the body limit, the screens show "The request body exceeded the proxy's limit (proxy.max_body)."

### Slow Responses and Timeouts

- An import, choosing a generation, and a rollback can take tens of seconds or more, and a try of an edit takes as long as its inspector processes need (for the time limit, see "Slow responses" under "Listener"). The proxy's time setting keys cannot be set per route. The wait for the response's header section ends when the first of `upstream_header_ms`, `response_idle_ms`, and `request_total_ms` runs out (see "`proxy`: Times" and "Relations Between Values" in the [operator reference](operator-reference.md)). For a request that streams its body (for example, an import on a bypass route), `response_idle_ms` has no effect until the header section of the response arrives.
- When the wait runs out, the proxy returns 502 to the client (503 for `request_total_ms`). The admin process carries on, and the import, try, choice, or rollback runs to the end; the proxy cutting the connection does not stop it. A try saves nothing, so there is nothing to read afterwards: run it again.
- The admin screens treat a 502 or 504 whose body has no `result` as "Result unknown", and then, depending on the screen, read the state and the history, or the list of generations, again and show them. A response that has `result` (including a 502 with `failed`, and a 503 with `unreachable` or `unconfirmed`) is interpreted by that value. A 503 that has no `result` is taken as a refused change, so make `request_total_ms` comfortably longer than the time to receive the body plus the inspection time plus `upstream_header_ms`. When you use the API directly and get the same responses, check with `GET /api/status` and `GET /api/history` (for an import, `GET /api/generations`).
- Set the time setting keys after you measure how long imports and switches take. A longer `upstream_header_ms` also makes the proxy wait longer when another host's upstream is slow.

## Users and Roles

A user has a name, a role, and a password. A name is 1 to 32 bytes of lowercase letters, digits, `.`, `_`, and `-`. A password is 12 to 128 bytes of UTF-8 (each Japanese character takes 3 bytes). The password is stored as a PBKDF2-HMAC-SHA256 hash (600000 iterations, 16-byte salt).

| Role | What it can do |
|---|---|
| `viewer` | Can read the state of the proxy, the notifications, the reputation list, and the upstream servers, the list of generations and the details of a generation (its list of files), the switch history, and the logs. For the managed configuration, can read the state, the list of versions, the apply jobs, and the configuration history. Can manage their own password, two-factor authentication, and API tokens |
| `operator` | Everything a viewer can do, plus reading the audit log, searching the logs in the DB, reading the content of the files of a generation, importing rules, trying an edit, choosing generations, rolling back, and removing generations. For the upstream servers, also draining them, overriding their weights, and clearing their failure counts. For the managed configuration, also reading the contents of versions, the certificate information, and the values in the configuration file, and checking, saving and applying, applying by name, rolling back, and removing |
| `owner` | Everything an operator can do, plus creating users, changing roles and the enabled or disabled state, resetting other users' passwords and two-factor authentication, and viewing and removing everyone's API tokens |

- Create the first owner with `admin bootstrap`. After that, an owner creates users with `POST /api/users`. Up to 1000 users can be created. When the number reaches 1000, creating a user is refused with 409 `the store has too many users`. Users cannot be removed, so disabled users also count toward the limit.
- There is no API to remove a user, so disable users who are no longer needed. A disabled user cannot log in, and their sessions and API tokens stop working. Even if you enable the user again, the API tokens that were deleted do not come back.
- A user created by an owner, or one whose password an owner set with `POST /api/users/<name>/password`, cannot use other APIs after the next login until they change the password to one of their own.
- The following operations by an owner on themselves, and operations that would leave no owner, are refused.
  - Lowering your own role, disabling yourself: 403
  - Resetting your own password and two-factor authentication: 403 (change them with the account API)
  - A change that would leave no enabled owner: 409
- Inside the admin process, user management operations run one at a time, in order, so two owners cannot lower each other's roles at the same time and leave no owner.
- A change of role or state (changing the role, disabling, enabling, setting the password, disabling two-factor authentication) ends that user's sessions. Lowering the role, disabling, and setting the password also invalidate the user's API tokens.
- A `PUT /api/users/<name>` that changes neither the role nor the enabled or disabled state changes nothing and returns that user with 200. It does not end sessions, and it is not written to the audit log.

## Login and Two-Factor Authentication

Login starts with `POST /api/login` (`{"name", "password"}`). `mfa` in the response shows the next step.

| `mfa` | Meaning | Next action |
|---|---|---|
| `off` | The session can be used | Use the API. If `must_change` is `true`, change the password |
| `verify` | A two-factor verification code is needed | `POST /api/login/mfa` |
| `setup` | `admin.mfa` is `required` and two-factor authentication is not set up | Set up two-factor authentication |

Which APIs a session can use depends on its state. An API that does not fit the state is refused with 403 and the fixed `error` shown below.

| State | Case | Usable APIs | `error` when refused |
|---|---|---|---|
| Waiting for a verification code | The password was correct, and the user has set up two-factor authentication. This state ends after 5 minutes | `POST /api/login/mfa`, `POST /api/logout` | `second factor required` |
| Waiting for a password change | A user created by an owner, or a user whose password was set by an owner or by `admin reset` | `PUT /api/account/password`, `GET /api/session`, `POST /api/logout` | `password change required` |
| Waiting for two-factor setup | A user for whom `admin.mfa` is `required` and two-factor authentication is not set up | `POST /api/account/mfa/setup`, `POST /api/account/mfa/confirm`, `GET /api/session`, `POST /api/logout` | `second factor setup required` |
| Normal | None of the above | All APIs that the role allows | |

- A session that is waiting for both a password change and two-factor setup can use the APIs of both states.
- `GET /api/session` returns the state (`state`: `active`, `must_change`, `mfa_setup`), the remaining time, and the number of remaining recovery codes. For a session that is waiting for a verification code, it returns 403.

Two-factor authentication (MFA):

- It uses time-based one-time passwords (RFC 6238) with HMAC-SHA1, 6 digits, and 30-second time windows. It also accepts the codes of the windows just before and just after the current one. It remembers the window of the code that was used, and rejects codes from that window and earlier windows.
- Setup:
  1. `POST /api/account/mfa/setup` (`{"password"}`) returns the secret (20 random bytes) as a base32 string (`secret`) and as an `otpauth://` address (`uri`). The secret is kept in the session's memory for only 10 minutes.
  2. `POST /api/account/mfa/confirm` (`{"code"}`) verifies the code from the authenticator app, enables two-factor authentication, and returns the recovery codes. This user's other sessions end, and a new session and a CSRF token are returned.
- Refusals: for a user who has already set up two-factor authentication, both starting and confirming the setup are refused with 409 `mfa is set already`. Confirming is also refused with 409 `mfa setup was not started or has run out` if the setup was not started or 10 minutes have passed, and a wrong code gets 403 `the code is wrong`.
- There are 10 recovery codes. Each code is 16 characters (uppercase `A` to `Z` and `2` to `7`) and can be used once. They are returned only once, at setup, and only their SHA-256 is kept in the store. To get new ones before you run out, disable two-factor authentication and set it up again. When `admin.mfa` is `required`, you cannot disable it yourself, so ask an owner to disable it with `DELETE /api/users/<name>/mfa` (an owner asks another owner, or uses `admin reset`).
- To verify a code at login, send either `{"code"}` (6 digits) or `{"recovery"}` (a recovery code, sent in uppercase) to `POST /api/login/mfa`. If it is correct, the session that was waiting for the code ends, and a new session (a new ID and a new CSRF token) is returned.
- Disabling: `DELETE /api/account/mfa` (`{"password", "code"}`; `code` is a verification code or a recovery code). When `admin.mfa` is `required`, it is refused with 403 `mfa is required`. An owner can disable other users' two-factor authentication with `DELETE /api/users/<name>/mfa`.
- With `required`, a user who has not set up two-factor authentication cannot use API tokens.
- The two-factor authentication secret is stored as is in the user's file, because calculating the verification code needs the secret itself. Protect it by making the store directory 0700.

## Lockout and Attempt Limits

| Target | Rule |
|---|---|
| Passwords at login (per user and client) | After 5 wrong passwords in a row for the same user from the same client, logins of that user from that client are locked out for 15 minutes. An attempt during the lockout also counts as a failure and restarts the 15 minutes. Logins from other clients are not affected. The correct password resets the failure count |
| Verification codes, and passwords after the login (per user) | After 5 failures in a row, the user is locked out for 15 minutes, for logins from every client. An attempt during the lockout also counts as a failure and restarts the 15 minutes. A success resets the failure count |
| Per client | Up to 30 attempts per minute. An attempt over the limit is refused with 429 `too many tries` before any hash is calculated, and does not count as a failure for the user. A client is one address for IPv4, and the upper 64 bits (/64) of the address for IPv6 |
| Password checks at the same time | At most 2 passwords are checked at once. The next 8 wait for up to 5 seconds. A check beyond those, and one that gets no turn within 5 seconds, is refused with 503 `too many password checks`. Logins are counted separately from the APIs that verify the password of a logged-in user |

- These count as failed passwords at login: a wrong password, and a login by a disabled or locked-out user. They are counted together with the client so that someone who only knows a user name cannot keep that user out by failing on purpose. If the admin process is behind a reverse proxy, set `admin.trusted_proxies`: without it, every attempt comes from one client, and a lockout applies to everyone. This lockout does not stop someone who guesses passwords from many addresses: use long passwords and two-factor authentication, and limit who can reach the admin screens with the `access` of their route. A login that is refused during a per-user lockout (below) counts as neither kind of failure.
- These count as failures for the user, and only someone who knows the password or is logged in can try them: a wrong verification code at login (`POST /api/login/mfa`), a wrong verification code for disabling two-factor authentication, and a wrong password in an API that verifies the password (changing the password, setting up and disabling two-factor authentication, creating a token). For a user who has set up two-factor authentication, a correct password does not reset this count; a correct verification code does. This keeps someone who knows the password from resetting the failure count at every login and trying verification codes without end. A wrong code when confirming the two-factor setup (`POST /api/account/mfa/confirm`) does not count as a failure for the user or as an attempt for the client, and is not written to the audit log. The response is 403 `the code is wrong`.
- These count toward the client's attempts: a login, a verification code at login, an API that verifies the password (the same ones as above), and an API token that does not match. A request with a correct API token and confirming the two-factor setup are not counted. A login counts even when it succeeds. Once a client has used up its attempts, a request from it with an API token is refused with 429 `too many tries` before the token is verified, even if the token is correct.
- The admin process tracks up to 4096 clients. When the table is full of clients that tried within the last minute, a new client replaces the one whose last attempt is the oldest. The replaced client is counted from 0 when it comes back. The pairs of a user and a client whose failed passwords are counted are also limited to 4096, and when they are full, the pair whose last failure is the oldest is replaced.
- An attempt refused with 503 `too many password checks` counts toward the client's attempts, but not as a failure for the user, and is not written to the audit log. During a flood of login attempts, even a login with the correct password can get this 503. Sessions that are already logged in and API tokens keep working.
- A login gets the same response (401 `invalid credentials`) for a name that does not exist, a disabled user, a locked-out user, and a wrong password. The hash is calculated once even for a name that does not exist or a locked-out user, so the response time does not tell them apart either. A wrong verification code at login also gets the same 401 `invalid credentials`. In other APIs the error is 403: for the password, `the password is wrong` (`the current password is wrong` for a password change), and for the verification code, `the code is wrong`.
- The reason is written only to the audit log (`unknown user`, `disabled`, `locked`, `wrong password`, `wrong code`). A name that does not exist is not written. This keeps a password typed into the name field out of the log.
- The failure counts, the lockout states, and each client's attempt count are kept only in the admin process's memory, and are lost when it restarts.
- When a user is changed (`admin reset`, an owner's operation, a password change, or setting up or disabling two-factor authentication), the lockout is released and counting starts again from the next failure.

## Sessions

- When a login succeeds, a session is created and the cookie `tukuyomi_admin` is returned. The cookie value is 43 characters: 32 random bytes in base64url.

  ```text
  Set-Cookie: tukuyomi_admin=<43-characters>; Secure; HttpOnly; SameSite=Strict; Path=/
  ```

  No expiry is set (the cookie disappears when the browser is closed). At logout, a cookie with `Max-Age=0` is returned to delete it.
- The admin process identifies a session by the SHA-256 of its ID and does not keep the ID itself. The audit log's `session` holds only the first 8 digits of that SHA-256.
- Each session has a CSRF token (another 32 random bytes, 43 characters). It is returned in the response to login and by `GET /api/session`.
- A session ends in these cases:
  - It was not used for `admin.session_idle_ms` (the count restarts at every request)
  - `admin.session_total_ms` has passed since it was created
  - The user logged out
  - The user's password, role, enabled or disabled state, or two-factor authentication was changed (including by `admin reset` or an operation of another admin process). When users change their own password or two-factor authentication, a new session is returned for that request and the other sessions end
  - The user was disabled
  - The admin process was restarted
- A user can have up to 16 sessions that are waiting for a verification code, and up to 16 normal sessions. When a 17th is created, the oldest one ends and `logout` (with `reason` `too many sessions`) is written to the audit log. Repeatedly entering the wait for a verification code does not end normal sessions. The admin process keeps up to 1024 sessions in all; when that is full, no new session can be created (login gets 503).
- A request carries either a session cookie or an API token, and one that has both gets 400. A request with a session cookie and an `Authorization` header also gets 400, even when the header is not Bearer, so if you put HTTP authentication such as Basic authentication in front of the admin screens, requests after login get 400. A request that has the cookie twice is treated as having no session and gets 401.

## CSRF and Origin

Requests other than `GET` and `HEAD` (requests that change something) are checked in two ways.

- `Origin`: if the header is present, there must be only one, and it must be exactly the same as `admin.origin`. Otherwise the request gets 403 `forbidden`. A request without an `Origin` header (a request from a program) passes. This check also applies to the login request.
- `X-CSRF-Token`: a request with a session must have exactly one, with the same value as that session's CSRF token (compared in constant time). If it differs or is missing, the request gets 403 `forbidden`. A request with an API token does not need it, because it does not use a cookie.

For the order of the checks, see "Order of Admin API Checks" under "Response Format".

- The admin screens keep the CSRF token only in memory and attach it to each request that changes something. When you reopen the page, they get the token again with `GET /api/session`. For a session that is waiting for a verification code, `GET /api/session` returns 403 and no CSRF token, so reopening the page takes you back to login.
- A request that was refused because of an `Origin` mismatch or a CSRF mismatch is written to the audit log when the user is known (`reason` is `origin` or `csrf`).

## API Tokens

API tokens let programs use the admin API.

- The form is `tkc_<16-hex-digits>_<43-characters>`. The first part is the token ID, and the last part is the secret (32 random bytes in base64url). The whole token is returned only once, when it is created. Only the SHA-256 of the secret is kept in the admin store.
- Send it as `Authorization: Bearer <token>`. It cannot be sent together with a session cookie (400).
- Creating: `POST /api/account/tokens` (`{"name", "role", "days", "password"}`). A user with a session creates tokens for themselves, and needs the current password.
  - `name`: 1 to 64 printable ASCII bytes
  - `role`: the user's own role or lower. A higher role is refused with 403 `the role is above the role of the user`.
  - `days`: 1 to 365. The token expires this many days after it is created.
  - One user can have up to 50 tokens (more is refused with 409 `the user has too many tokens`). Expired tokens count toward the 50. Expired tokens are not deleted automatically, so delete them with `DELETE /api/account/tokens/<id>`.
  - The response is the token's information (`id`, `owner`, `name`, `role`, `created`, `expires`, `expired`, `last_used`; the times are epoch milliseconds), plus `token` (the whole string).
- APIs it can use: status, the state of the upstream servers, the state of the notifications, the state of the reputation list, generations (including the content of their files), import, trying an edit, choosing, rollback, removal, history, logs, the audit log, the managed configuration, and the values of the configuration file (those with "yes" in the "Token" column of "API Paths" below). It cannot be used for the account APIs or the user management APIs (403). This keeps an owner's token from being used to reset another user's password or two-factor authentication and log in as that user.
- The request has the token's role (the owner's role or lower). A CSRF token is not needed. For a request that changes something, `Origin`, if present, must be the same as `admin.origin`.
- Every time it is used, these are checked:
  - The form is correct, the store has that ID, and the SHA-256 of the secret matches
  - The owner exists, is not disabled, and has a role equal to or higher than the token's role
  - The token was created after the owner's "tokens made before this time are invalid" time
  - The expiry has not passed
  - If `admin.mfa` is `required`, the owner has set up two-factor authentication
- It becomes invalid in these cases (even if the file cannot be deleted, it no longer passes the checks above):
  - It expired, or it was removed (`DELETE /api/account/tokens/<id>`; for an owner, `DELETE /api/tokens/<id>`)
  - The owner was disabled
  - The owner's role was lowered (all of the owner's tokens become invalid)
  - The owner's password was changed (by the owner, by an owner setting it, or by `admin reset`)
- A token that does not match counts toward the client's attempts (see "Lockout and Attempt Limits" above). It is not written to the audit log. This keeps anyone who can send requests from filling the audit log.
- The last-used time (`last_used`) is written at most once every 10 minutes. If it cannot be written, the request still passes.
- An example (with the token in `$TOKEN`):

  ```bash
  curl -sS -H "Authorization: Bearer $TOKEN" https://admin.example.com/api/status
  curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"generation":"<target-fingerprint>","expect":"<current-fingerprint>"}' \
    https://admin.example.com/api/activate
  ```

## Audit Log

The admin process records logins, changes, and refused requests as audit log lines.

| Field | Content |
|---|---|
| `ts`, `type` | The same as in the logs. `type` is `audit` |
| `id` | The request ID (`X-Request-ID`). Not present in lines from the commands (`admin bootstrap`, `admin reset`) |
| `actor` | The name of the verified user. Not present if the user could not be verified. It is not taken from the request headers |
| `session` | The first 8 digits of the SHA-256 of the session ID. The ID itself is not written |
| `auth` | The authentication method when it is not a session: `token:<id>`, `bootstrap`, `reset` |
| `client` | The client address. Not present in lines from the commands |
| `action` | The operation (the table below) |
| `target` | The target of the operation (a user's name, an API token's ID, a generation's fingerprint, or the name of a managed configuration version). Not present for a login with a name that does not exist |
| `result` | `ok`, `denied` (refused), `failed` (the operation was tried and failed) |
| `reason` | A fixed word (`wrong password`, `locked`, `expect`, `store`, and so on) |
| `before`, `after` | Before and after a change: the role, the enabled or disabled state, a generation's fingerprint, or the name of a managed configuration version |

Passwords, API tokens, verification codes, recovery codes, two-factor authentication secrets, and cookies are not written.

| `action` | Case |
|---|---|
| `login` | A successful login (`ok`) and a failed one (`denied`; `reason` is `unknown user`, `wrong password`, `locked`, `disabled`). When a session cannot be created (`failed`, `no session`). When the password of a user who has set up two-factor authentication is correct, `reason` is `second factor pending` |
| `mfa` | A verification code that succeeds or fails (`wrong code`, `locked`). A success with a recovery code has `reason` `recovery code` |
| `lock` | A lockout of a user (`reason` is `too many failures`). One that comes from wrong passwords at login applies only to logins from the client in `client` |
| `logout` | A logout. When a session was ended because there were too many, `reason` is `too many sessions` |
| `password`, `mfa_setup`, `mfa_confirm`, `mfa_disable` | A user's own password; starting and confirming the two-factor setup; disabling two-factor authentication. A wrong password or verification code is `denied` (`wrong password`, `wrong code`, `locked`), except that no line is written for a wrong verification code in `mfa_confirm` |
| `token_create`, `token_revoke` | Creating (`after` is the role) and removing an API token |
| `user_create`, `role`, `disable`, `enable`, `user_password`, `user_mfa` | User management by an owner |
| `import`, `activate`, `rollback`, `remove` | Generation operations (see "Generation Operations" below) |
| `try` | Trying an edit (see "Trying an Edit" above). `target` is the edited generation, and `before` and `after` are the base and the edited generation. Nothing of the request that was written is in the line. When a try fails after the line was written, a `failed` line follows, with `reason` `store` or `trial` |
| `upstream_drain`, `upstream_weight`, `upstream_clear` | Draining an upstream server or stopping the drain, overriding a server's weight or removing the override, and clearing a server's failure counts (see "Upstream Status" below) |
| `records_search` | A search of the logs in the DB (see "Reading Logs in the DB" below). A line is written for every search that was carried out or failed |
| `managed-import` | In `POST /api/managed/apply` (the "Save and apply" operation), before the version is saved (see "Save and Apply" under "Managed Configuration Operations" below) |
| `managed-apply`, `managed-activate`, `managed-rollback` | The "Save and apply", "Apply by name", and "Roll back" operations of the managed configuration (see "Managed Configuration Operations" below) |
| `managed-remove` | Removing a managed configuration version |
| `managed-save` | In `POST /api/managed/save`, before the version is saved without being applied (see "Saving Without Applying" below) |
| `managed-issue` | In `POST /api/managed/issue`, before the unit that issues the certificates is asked (see "Issuing the Certificates of a Version" below). A second line with the result `failed` is written when the run does not end with exit 0; its `reason` is `failed` or `refused` (the command ended with 1 or 2), `missing`, `denied`, `busy`, `timeout`, `cut` (the unit did not answer, see "Socket Units for the Admin Screen" in the [build and deployment guide](../build/binary-deployment.md)), `panic`, or `thread`. The admin process holds nothing of its own for the issue, so there is no line for a request that is held back |
| `reputation-fetch`, `reputation-import` | In `POST /api/reputation/fetch` and `POST /api/reputation/import`, before the unit is asked (see "IP Reputation" below). The target of an import is the SHA-256 of the list. They have the same second line as `managed-issue`. A fetch that is held back (429) is not written. No line has the list, a URL, or a word of the provider |
| `create`, `reset` | The commands `admin bootstrap` and `admin reset` |
| `action` of each API | The name of an API that was refused; a `denied` line is written (see the note below). Besides the `action` values of the generation operations, the upstream server operations, and the managed configuration above, the names are `status`, `upstreams` (`GET /api/upstreams`), `upstream` (`GET /api/upstreams/<name>`), `generations`, `generation` (reading one generation), `generation_file` (reading a file of one), `history`, `records`, `records_search` (`GET /api/records/search`), `notifications` (`GET /api/notifications`), `reputation` (`GET /api/reputation`), `audit`, `session`, `users`, `user_update` (`PUT /api/users/<name>`), `tokens`, `managed` (`GET /api/managed`), `managed-versions`, `managed-version` (reading one version), `managed-job`, `managed-history`, `managed-check`, `managed-certificates`, and `config` (`GET /api/config`) |

- A request refused by an API's checks gets a `denied` line if the user is known. `reason` is `origin`, `csrf`, `token` (an API that cannot use an API token), `role`, `state`, `second factor pending`, `password change`, or `second factor setup`.
- A request refused before the user is known is not written: for example, a request with neither a session nor an API token, an API token that does not match, a login over the client's attempt limit, a login with a wrong `Origin`, and a path that does not exist. This keeps anyone who can send requests from pushing the old lines out.
- A generation operation line has the target generation's fingerprint in `target`. An `ok` line for `activate` and `rollback` also has the previously chosen generation in `before` and the requested generation in `after`. An `ok` line for an `import` that is made from a generation (`base` in the body) has that generation in `before` and the new one in `after`; the files and their names are not written. Reading the content of a file (`generation_file`) writes no line when it succeeds, and a `denied` line with `reason` `role` when a viewer asks. An `ok` line is written before the change, so it does not show success; check how the operation ended from the `failed` line that follows it and from the switch history. The `reason` of `failed` is `expect`, `store`, `refused`, `failed`, `unconfirmed`, or `history` (the history line could not be written), and for an import, `store` and `trial`. When the operation was refused before the change, the line is `denied` and `reason` is `expect`, `engine`, `version` (a proxy that does not return the state of each engine), `busy`, or `unreachable`. For a removal, the `reason` is `chosen` for a chosen generation and `rollback target` for a rollback target.
- An upstream server line has `<upstream>/<index> <address>` in `target` (the upstream's name, and the number and address of the server as the page showed them) and the requested value in `after`: `on` or `off` for `upstream_drain`, and the weight (1 to 100) or `none` for `upstream_weight`. `upstream_clear` has no `after`. The value before the change is not written. The `ok` line is written before the proxy is asked, so it does not show success. When the change is not made, a second line follows with `failed`, and `reason` is `configuration changed` or `server changed` (the page was old; 409), `version` (the proxy does not know the operation; 409), `unknown group` (the proxy does not have the upstream; 404), `busy` (the proxy had no room for the change twice; 503, and nothing was changed), or `unconfirmed` (the result is not known; 503. The change may have taken effect, except when the proxy answered `busy`: then it did not). A change that was made has no `failed` line.
- A search line (`records_search`) is written once, when the search has ended and before the answer is given. `target` has the names of the conditions that the request used, separated by commas, in a fixed order, and never their values: `from,to,client` (and `type`, `class`, `status`, `rule`, `id`, `generation`, `engine`, `ruled`; `after` for a request that continues from the position of `next`). It is `ok` when the search process answered, also with no log, and `failed` when it did not, and then `reason` is the search process's word (`connect`, `login`, `timeout`, `newer`, `missing`, `failed`, `bad request`), `unreachable` (the search process could not be reached), or `answer` (what came back is not an answer). A request that is refused before the search (a query that is not right, or another search under way) writes no line, and a refusal for the role is a `denied` line as for any API.
- A managed configuration line has the target version's name in `target`. An `ok` line for `managed-apply`, `managed-activate`, and `managed-rollback` is written before the apply job asks the proxy, with the version before the change in `before` and the version after it in `after`. It does not show success either, so check how the operation ended from the lines that follow and from the configuration history.
  - When the operation was refused before the change, the line is `denied`, and `reason` is `managed`, `configuration`, `expect`, `unreachable`, `busy`, `unmanaged`, `engine` (in `managed-activate` and `managed-rollback`, when the rules store has no chosen generation for the engine of one of the version's upstreams), or a word for the apply job's result (`current changed`, `no version`, `store`).
  - When the operation failed after the pre-change line was written, the line is `failed`, and `reason` is a word for the apply job's result (`refused`, `busy`, `error`, `failed`, `unconfirmed`, `not recorded`) or `history` (the configuration history line could not be written). When the apply job could not be started, the line is also `failed`, and `reason` is `time`, `stopping`, or `thread`.
  - When `managed-import` fails, `reason` is `store`, `version`, or `configuration`. For a removal, a refusal is `managed`, `configuration`, `chosen` (the selected version), or `rollback target` (the rollback target), and a failure is `store`.
  - A check and the read-only APIs are not changes, so they write no line unless they are refused up front.

How it is written:

- The audit log line is written first, and only then is the change made. If the line cannot be written (for example, the disk is full), the change is not made and the request is refused with 503 `unavailable`. The line is synced to disk and then also written to standard error.
- The exception is logout: it takes authority away, so the session ends even if the line cannot be written.
- When a change fails, a `failed` line is written afterwards (the response does not change even if it cannot be written).
- The audit log is stored in `audit/audit.log` under `admin.store.dir`, one JSON object per line. When a file goes over 16 MiB, writing moves to the next file, and 8 files are kept (`audit.log` and `audit.1.log` to `audit.7.log`). The same lines are also written to standard error (the journal).
- `GET /api/audit` (operator or above, API tokens allowed) returns the newest 200 lines, newest first, as `{"entries": [...]}`. It reads from the end of the file, and reads the older files if it needs more. It reads at most the last 1 MiB of a file; if the file is larger than that, it stops there and does not read the older files. Lines that cannot be read are skipped.

## Generation Operations

A viewer can read the list of generations and the details of one (its list of files). An operator or above can also read the content of a file of a generation, import, choose, roll back, and remove.

### Listing and Contents

- `GET /api/status`: returns the following.
  - `current`: the fingerprint of the generation that the rules store has chosen for the default engine (`null` if there is none)
  - `reachable`: whether the proxy can be reached. A proxy that cannot respond because it has reached its limit of concurrent connections is treated as reachable
  - `proxy`: the proxy's state (`generation`, `mode`, `engine`, `phase`, `switching`, `engines`, `reloading`, `ready`) and numbers (`uptime_ms`, `requests`, `blocked`, `policy_refused`, `upstream_failures`, `config`, `managed`, `resolve_timeout_ms`, `config_reloads`). It is the proxy's response without the `reputation` member that a proxy with a `reputation_store` sends (see "IP Reputation" below), or `null` if it cannot be read. `generation`, `mode`, `engine`, and `phase` are the values the proxy reports for the default engine. `engines` is an array of `{"engine", "generation", "mode", "phase"}` for each engine running in the proxy (sorted by engine name), and `ready` is whether the state is one in which `/readyz` reports the proxy as ready. A proxy of an earlier version does not send `engines`, `reloading`, or the numbers, so anything not sent is `null` (the response is not refused). `reloading` is whether a configuration reload is in progress. The numbers are as follows; for details, see "Control Socket" in the [operator reference](operator-reference.md)
    - `uptime_ms`: milliseconds since the proxy started
    - `requests`: the number of requests (all 7 `class` values in the log)
    - `blocked`: the number of requests that rules blocked
    - `policy_refused`: the number of requests that the global `access`, `rate_limit`, and `reputation`, and the host policies, refused
    - `upstream_failures`: the failure count of the upstream servers in the running configuration. It restarts from 0 when a configuration reload switches the configuration
    - `config`: the SHA-256 of the running configuration file (64 lowercase hexadecimal digits)
    - `managed`: the name of the running managed configuration version (64 lowercase hexadecimal digits). `null` for a configuration without `managed`
    - `resolve_timeout_ms`: `forward.resolve_timeout_ms` in the running configuration
    - `config_reloads`: the number of configuration reloads by SIGHUP and by the control socket's `reload`, as `{"replaced", "refused"}` (the number that switched the configuration and the number refused)
  - `rollback_to`: the generation that would be chosen if a rollback of the default engine were requested now (`null` if there is none)
  - `default_engine`: `kernel.default_engine` when the admin process started (`coraza` or `modsecurity`; `coraza` if it is not written). If only one of the admin process and the proxy was restarted, it may differ from `engine` in `proxy`
  - `engines`: an array of `{"engine", "current", "rollback_to"}` for each engine (in the order `coraza`, `modsecurity`): the generation that the rules store has chosen for that engine, and that engine's rollback target. `current` and `rollback_to` above are this array's values for the engine named in `default_engine`
  - `crs`: `{"available", "files"}`. Whether `admin.crs_dir` exists, and the names of the CRS `.conf` files that an import can leave out
- `GET /api/generations`: `{"reachable", "generations"}`. For each generation, newest first, it returns `fingerprint`, `made` (the time it was made, in seconds since the epoch), `mode` (`block`, `detect`, or `unknown` if the manifest cannot be read), `engine` (`coraza`, `modsecurity`, or `unknown` if the manifest cannot be read), `routes` (the number of bypass routes), `current` (whether the rules store has chosen it for any engine), and `serving` (whether it is running in the proxy for any engine).
- `GET /api/generations/<fingerprint>`: in addition to the above, it returns `load` (the load order) and `files` (`path`, `size`, `sha256`). `routes` here is an array of routes (`host`, `path`, `action`), not a number. If a route has no `host`, `host` is not present. A generation that is not in the rules store gives 404.
- `GET /api/generations/<fingerprint>/file?index=<n>` (operator or above, API tokens allowed): the content of the `n`th file in the `files` of the details of the generation, counted from 0. It returns `{"path", "size", "sha256", "encoding", "data"}`. When the file is UTF-8, `encoding` is `utf8` and `data` is the text as it is (line endings and NUL are not changed). Otherwise `encoding` is `base64` and `data` is the bytes in standard base64 (with padding). The file is checked against the size and the SHA-256 of the manifest before it is returned.
  - A viewer cannot read it, because a rule file may hold a secret (a list of internal addresses, a header value). The refusal is written to the audit log (`action` is `generation_file`, `reason` is `role`).
  - The query has `index` once and nothing else, as 1 to 4 digits without a leading `0` (`0` itself is allowed). Anything else is 400. A name is not used to ask for a file: a name that looks like an attack (the CRS has files with such names) would be blocked by the CRS that inspects the admin host.
  - A path that does not name a generation, a generation that is not in the rules store, and an `n` that is not the number of a file give 404. A generation whose manifest cannot be read, or whose file cannot be read or differs from the manifest, gives 500. A success is not written to the audit log.
  - The answer can be about 12 MB for a file of 2 MiB made of control characters, which JSON writes as `\u00XX`.

The "Chosen" generation and the "Running" generation are different things, and each engine has one of each. A generation chosen in the rules store is not running if the proxy failed to switch to it, or if its engine is not running. The admin screens show a warning when the two differ for any engine while no switch is in progress, or when a generation is chosen but that engine is not running.

### Import

`POST /api/generations` (operator or above, API tokens allowed) creates a generation in the same steps as `rules import`: it collects the files, puts them in the rules store temporarily, runs a trial with an inspector process, and, if the trial passes, makes them a generation. It does not choose the generation.

The body is a JSON object, and all keys are optional. An import is one of three kinds, depending on `base` and `crs`, as with the options of `rules import`.

- A new generation (no `base`) is made from the files of the body.
- An edit (`base`, and no `crs`) is made from the files of the generation `base`, with the changes in `put`, `remove`, `load`, `routes`, and `detect_only` (`rules import --base`).
- An upgrade (`base` and `crs: true`) takes the CRS files from `admin.crs_dir` and keeps the rest of the generation `base` (`rules import --base --crs`). See "Making a Generation from Another Generation" in the [operator reference](operator-reference.md) for what each kind does.

| Key | Content |
|---|---|
| `rules` | The rule files. An array of `{"name", "data"}`, loaded in the order written. `name` is a name without a directory (the same rule as `--rules`), and `data` is standard base64 (with padding). New generation only |
| `data` | The data files. The form is the same as `rules` (it corresponds to `--data`). New generation only |
| `rules_before` | The rule files that are loaded before the rules of the CRS, after `crs/crs-setup.conf`. The form is the same as `rules` (it corresponds to `--rules-before`). They need `crs`. New generation only |
| `crs` | `true` uses the CRS in `admin.crs_dir`. A request cannot give a path. If there is no `admin.crs_dir`, it gives 400. With `base`, it makes an upgrade |
| `crs_off` | An array of names of CRS `.conf` files not to load (it corresponds to `--crs-off`). Needs `crs` |
| `routes` | An array of bypass routes (the same form as a `--routes` file). With an edit, if omitted, the routes of the base, and `[]` leaves none. Not for an upgrade |
| `engine` | The name of the inspection engine (it corresponds to `--engine`). `coraza` or `modsecurity` (lowercase). If omitted, the admin process's default engine (the same value as `default_engine` in `GET /api/status`); for an edit or an upgrade, the engine of the base |
| `detect_only` | `true` makes a detect-only generation, and `false` one that blocks (`--detect-only` and `--block`). With an edit, if omitted, the mode of the base. Not for an upgrade |
| `accept_block` | `true` keeps the import from failing even if trial requests are blocked. It accepts the blocks of all the trial requests (they are in `trial.accepted`), so check each of them |
| `base` | The generation to make the new one from: 64 lowercase hexadecimal digits (it corresponds to `--base`) |
| `put` | An array of `{"path", "data"}`: the files to put (it corresponds to `--put`). `path` is `rules/<name>` or `crs/crs-setup.conf`, and `data` is standard base64 (with padding). A file that replaces a file of the base keeps its place in the loading order, and a file with a `path` that the base does not have is not loaded unless `load` names it. Edit only |
| `remove` | An array of the paths `rules/<name>` of the rule files to take out (it corresponds to `--remove`). Edit only |
| `load` | The whole loading order, an array of paths (it corresponds to `--load`). If omitted, the order of the base without the files that are removed (refused if the order of the base does not have the form of a loading order). Edit only |

- The limits and the rules for names are the same as for `rules import` (see "`rules`" in the [operator reference](operator-reference.md)). Up to 128 files, 2 MiB per file, and 8 MiB in all. A file over 2 MiB is refused before it is decoded. `put`, `remove`, and `load` each have up to 128 entries (`the request has more than 128 entries in put, remove or load`), and `rules`, `data`, and `rules_before` together have up to 128 files. The counts are checked before anything is decoded.
- A key that is given must not be `null`: it is refused with 400 for every key, and it is not read as a key that is left out, because for an edit it would keep the routes of the base when the request asked for none.
- The keys that do not go with the kind are refused with 400 before the rules store is read, with these messages:
  - `base is not 64 lowercase hexadecimal digits`
  - `put, remove and load need base` (a new generation with one of them)
  - `rules, data and rules_before cannot be given with base`
  - `a rules_before file is given but no CRS is given` (`rules_before` without `crs`)
  - `a file of the CRS is turned off but no CRS is given` (`crs_off` without `crs`, also with `base`)
  - `a CRS upgrade takes no put, remove, load, routes or detect_only`
- The changes themselves are refused with 400 and the path as `subject`: `a put names a path that may not be changed` (a path other than `rules/<name>` and the `crs/crs-setup.conf` of the base), `a remove names a path that is not a rules/ file of the base`, `a path is named twice in put and remove`. A `load` that does not have the form of a loading order, and an edit that leaves `load` out when the loading order of the base does not have that form (a generation made by hand), give `load does not start with crs/crs-setup.conf`, `load has a rules/ file among the files of crs/rules/`, `load does not keep the files of crs/rules/ in the order of their names`, or `load names a path that may not be loaded`. An upgrade of a generation that has no CRS gives `the base has no CRS to upgrade`, and of one whose loading order is not the one of a CRS generation, `the load order of the base is not the order of a CRS generation`. The routes that are not an array of routes give the same messages as for a new generation, with `subject` `routes`.
- A `base` that the rules store does not have gives 404 `not found`, and one whose manifest or files cannot be read, or whose file differs from its manifest, gives 409 with the message of the rules store. Nothing is put in the rules store temporarily, no trial is run, and no audit log line is written for these.
- An engine that cannot be used is refused with 400 after the `base` is found and before its files are read. The trial runs with the engine and the mode of the generation that is made.
- If `engine` is not the name of an engine, or if that engine cannot be used, it is refused with 400 before the files are collected: nothing is put in the rules store temporarily, and no trial is run. The message is one of these:
  - `engine is not the name of an engine (coraza or modsecurity)`
  - `kernel.engines has no inspector for the engine of the generation` (the configuration has no inspector process for that engine)
- The trial is the same as for `rules import`: the admin process starts one inspector process and inspects fixed requests (`GET /`, a form `POST /`, a JSON `POST /`, and, for a Coraza generation only, an XML `POST /`). The inspector process is the one for the engine named in `engine` (`kernel.inspector` for `coraza`, `kernel.engines` for `modsecurity`). It uses the values in `kernel`, and `ready_wait_ms`, `inspect_wait_ms`, `stop_inspect_ms`, and `drive_slice_ms` in `proxy`.
- Inside the admin process, imports, choices, rollbacks, and removals run one at a time, in order. If another change is in progress, the request does not wait and gets 409 `a change of the rules is under way`. If a command or another process holds the rules store's lock, it gets 409 `the rules store is in use by another command`.

The response:

| Status code | Case | Body |
|---|---|---|
| 200 | A generation was created | `{"fingerprint", "result", "trial"}`. `result` is `created`, `existing` (the same generation was already there), or `repaired` (a damaged generation with the same fingerprint was made again). An upgrade also has `crs_setup_differs`: `true` if `crs/crs-setup.conf` in `admin.crs_dir` is not the one of the base, which the new generation keeps |
| 400 | The input was refused (including an engine that cannot be used) | `{"error"}`. If an input file's name applies, it is added as `subject` (bytes outside 0x20 to 0x7e are written as `\xNN`, up to 128 bytes) |
| 404 | The generation `base` is not in the rules store | `{"error": "not found"}` |
| 409 | Refused by the rules store (including a `base` that cannot be read), or another change is in progress | `{"error"}` |
| 422 | The trial failed. No generation is created | `{"error": "the trial failed", "trial": {..}}` |
| 500 | The trial could not be run | `{"error"}` |
| 503 | The audit log line could not be written | `{"error": "unavailable"}` |

`trial` is `{"passed": true, "accepted": [..]}` when it passed and `{"passed": false, "failure": <message>}` when it failed. If there is output from the inspector process, `detail` (up to 512 bytes) is added, whatever the value of `passed`. Even if all trial requests passed, if the inspector process or the work directory was not cleaned up, `passed` is `false`, `failure` is `the inspector did not stop cleanly; a process or a directory may be left behind`, the response is 422, and no generation is created. In that case, check that no process or directory is left behind on the host. `accepted` lists the blocks (`{"kind": "block", "probe", "rule", "phase", "status"}`) and detections (`{"kind": "detected", "probe", "rule", "status"}`) that the trial accepted. `probe` is the name of the trial request (`GET /`, `POST / with a urlencoded body`, `POST / with a JSON body`, and, for a Coraza generation, `POST / with an XML body`).

### Trying an Edit

`POST /api/try` (operator or above, API tokens allowed) inspects the same requests with a generation and with the generation that an edit of it would make, and tells how the two results differ. It saves nothing and makes no generation. It informs you; it does not stop you from saving. The Edit rules screen and the "Create an exclusion" panel of the Possible false positives screen use it (see "Possible false positives screen" and "Edit rules screen" below).

The body is a JSON object. It has the keys of an edit of "Import" (`base`, and `put`, `remove`, `load`, `routes`, `engine`, and `detect_only` with the same meaning and the same limits) and the key `probe`. No other key of the import is accepted: `crs`, `crs_off`, `rules`, `data`, `rules_before`, and `accept_block` give 400. A key that is given must not be `null`.

| Key | Content |
|---|---|
| `probe.host`, `probe.method`, `probe.path` | Where the edit is for: the host, the method, and the path of the request in the access log. Required. The host and the method have the same forms as in an exclusion (the host is letters, digits, `-`, and `.`, and a port if there is one, up to 253 bytes; the method is 1 to 32 capital letters, and not `CONNECT`). The path starts with `/`, has only visible ASCII, no `?` and no `#`, and is up to 3908 bytes: the sample attacks add a query to the path, and the whole request target is up to 4096 bytes |
| `probe.arg` | The name of the argument and of the cookie that the sample attacks are put in. If omitted, `q`. For an edit that excludes one argument only, give the name of that argument. It has the form of the name of an argument of an exclusion (up to 128 bytes) |
| `probe.protocol` | How the request came: `h1` (the default), `h2`, or `h3`. The inspector process is told `HTTP/1.1`, `HTTP/2.0`, or `HTTP/3.0`. For `h2` and `h3`, the head is built with the same functions that the proxy uses for the head of a request on a stream |
| `probe.request` | The request that was blocked, as far as the log does not hold it. If omitted, only the sample attacks are tried |

`probe.request` has these keys, all optional:

| Key | Content |
|---|---|
| `query` | The query as it was sent, without the `?`. Visible ASCII only, no `#`. The path and the query together are up to 4096 bytes |
| `headers` | An array of `{"name", "value"}`, up to 63 (62 for a `POST`, `PUT`, or `PATCH`, and 61 when there is a body): the head holds 64 fields, and the `Host` is one of them, so are the `Content-Type` and the `Content-Length` that a body brings, and so is the `Content-Length: 0` that a request of these methods with no body is shown. A name is a token of up to 256 bytes, and a value is up to 4096 bytes. The head as a whole is held to `proxy.max_head_bytes` and the rules of the head check of the proxy. `Host` is not needed: it is the `probe.host`, and a `Host` here is left out if it is the same and refused if it differs |
| `body` | `{"type", "data"}`: the value of `Content-Type`, and the body in standard base64 (with padding), up to 1 MiB. A body longer than `proxy.inspect_body` is cut as the proxy cuts it: the first bytes are inspected, and the `Content-Length` is the length of the whole |
| `client` | The IP address of the client. If omitted, an address reserved for documentation is used |

`Content-Length`, `Transfer-Encoding`, and `Content-Encoding` are refused as headers: the framing of the body is made from the body. `Content-Type` is refused as a header when there is a body: it is the `type` of the body. A CR, an LF, or another control byte but HTAB in the name or the value of a header, in the query, or in the type would start another field, and is refused.

What is tried:

- The request that was written, if there is one. It is made the way the proxy makes the request that it shows the inspector, once for each run, for the engine of that run: the head is checked by the same check as for a request that came in, a body of a type that the inspection does not read is refused as the proxy refuses it (415; Coraza reads an XML body and ModSecurity does not), and the fields that the inspection gets are made by the same function. A request that the proxy would refuse before the rules see it is not an error: `request` of the answer says what the proxy answers. When only one of the two engines would refuse it, neither run gets the request, and only the sample attacks are compared.
- The nine sample attacks (SQL injection: always true, SQL injection: UNION SELECT, XSS: script element, XSS: event handler, path traversal, shell command, PHP code, Java JNDI lookup, and SSRF: cloud metadata), each in the query, in a cookie, and, for a method that has a body (not `GET` and `HEAD`), in the body of a form. That is 18 requests, or 27. They go to the host, the path, and the method of `probe`, with the name of `probe.arg`. With the CRS at paranoia level 1, the base generation stops all of them in the three places (checked with both engines).

The two runs use the inspector processes of the engines of the base generation and of the edited one. The admin process holds the base so that it cannot be removed meanwhile, writes the edited bundle under `tries/` in the rules store without taking the lock of the rules store, and removes it at the end. Because of this, a try neither makes an import, a choice, or a rollback wait nor is made to wait by one. A try that is stopped halfway (the process is killed) leaves a bundle in `tries/`, and the next try removes it. The inspector processes use the values of `kernel` and `proxy` as the trial of an import does. The requests of a run share the time of one verdict (`inspect_wait_ms`), so a try ends within twice the sum of `ready_wait_ms`, `inspect_wait_ms`, and `stop_inspect_ms`. In one measurement with the CRS, a try of 28 requests took about 0.7 seconds with Coraza and about 0.4 seconds with ModSecurity, most of it the start of the inspector processes, and an inspector process used up to about 60 MB and 40 MB.

Inside the admin process, one try runs at a time. If another try is in progress, the request does not wait and gets 409 `a try is under way`. A try does not wait for an import, and an import does not wait for a try. A try keeps going if the browser goes away, and it keeps going if the session ends. When the admin process is stopped, the try ends at once with 422.

The response:

| Status code | Case | Body |
|---|---|---|
| 200 | Both runs ended | See below |
| 400 | The input was refused, or an engine that cannot be used | `{"error"}`, and the name of the header as `subject` for a refusal that is about one |
| 404 | The generation `base` is not in the rules store | `{"error": "not found"}` |
| 409 | Another try is in progress (`a try is under way`), or the rules store refuses: a `base` that cannot be read, one that is being removed (`the base generation is being removed`) or that was removed while the try ran (`the base generation was removed`), or an edited bundle that cannot be written (`the edited rules cannot be written to the rules store`) | `{"error"}` |
| 422 | A run failed: the inspector process could not start with the rules, no verdict came in time, it did not stop cleanly, or the admin process was told to stop | `{"error": "the try failed", "run", "failure", "detail"?}`. `run` is `base` or `edited`, `failure` says why, and `detail` is what the inspector process said (up to 512 bytes, bytes outside 0x20 to 0x7e as `\xNN`) |
| 500 | The runs could not be made | `{"error"}` |
| 503 | The audit log line could not be written. Nothing was started | `{"error": "unavailable"}` |

The messages of 400 are the ones of "Import" for the keys of the edit, and these for `probe`:

- `probe.host is not a host name`, `probe.method is not a method (1 to 32 capital letters, not CONNECT)`, `probe.path is not a path (it starts with / and has no ? or #)`, `probe.path is over 3908 bytes (the sample attacks are added to it)`, `probe.arg is not the name of an argument`, `probe.protocol is not h1, h2 or h3`
- `request.query is not a query (visible ASCII, no #)`, `the path and the query are over 4096 bytes`
- `request.headers has more fields than the head holds (at most 63, 62 for POST, PUT and PATCH, and 61 with a body)`, `a header name is not a token of at most 256 bytes`, `a header value has a control byte or is over 4096 bytes`, `a Host header is not the host of the probe`, `the framing of the body is made from the body: the header is not accepted`
- `request.body.type is not a media type`, `request.body.data is not base64 (the standard alphabet, with padding)`, `request.body.data is over 1 MiB`, `request.client is not an IP address`

The answer of 200 has `base` and `edited` (the fingerprint that the edit would make), `engine` and `edited_engine`, `mode` and `edited_mode`, `request`, `samples`, and `changed`.

- `request` is `null` when no request was written. It is `{"proxy_answer": <status>, "reason": <message>, "engine", "run"}` when the proxy would refuse the request before the rules see it (for example 415 for a body of a type that is not inspected, or 431 for a head that is too large); `engine` and `run` (`base` or `edited`) say for which run it was refused. Otherwise it is `{"effect", "base", "edited"}`. `effect` is `passes` (a rule decided on the request in the base generation and does not in the edited one), `still_stopped` (a rule decides in both), `not_reproduced` (no rule decided in the base generation, so the try cannot show whether the edit works; a request that a route of the base skips, `kind` `bypassed`, is one of these when the edited generation does not decide on it either), or `newly_stopped` (a rule decides only in the edited one). "A rule decides" means that the request was blocked, or matched in a generation that only detects (`kind` `block` or `detected`). Whether such a request is stopped depends on `mode` and `edited_mode`: only a generation in `block` mode stops it, so read `effect` together with the two modes, and do not call a match in a generation that only detects "stopped". When the two modes differ, `still_stopped` can mean that the request was not stopped before and is now.
- `base` and `edited` of `request` and of each entry of `samples.differ` are `{"kind", "rule", "status", "rules", "fixed", "more", "score", "severity"}`. `kind` is `allow`, `detected`, `block`, or `bypassed` (a route of the generation skips the inspection of the request). `rule` is the rule that decided, and `rules` are the rules that matched besides it, in the order they matched, each once, up to 16 (`more` says that there were more). `fixed` are the numbers among them that no exclusion takes away: the rules of the CRS that add up the score and decide on the block (949000 to 949999, 959000 to 959999, and 980000 to 980999) and the numbers that the inspector process keeps for itself (4000001 to 4000013). The rule that decided is one of these in most cases, so look at the other `rules` for the rules that an exclusion can take away. `score` and `severity` are as in the access log (a score of 0 is left out).
- `samples` is `{"tried", "places", "newly_passing", "newly_stopped", "not_stopped_by_base", "differ"}`. `tried` is a number, and `places` are the places that the samples were put in (`query`, `cookie`, and `form` for a method that has a body). `newly_passing` are the samples that the base generation stops and the edit does not, `newly_stopped` the ones that only the edit stops, and `not_stopped_by_base` the ones that the base generation does not stop, which say nothing about the edit (for example when the CRS is set to a higher threshold). Each is an array of `{"name", "place"}` (`place` is `query`, `form`, or `cookie`). `differ` are the samples whose result changed with the edit (`name`, `place`, `effect`, `base`, and `edited`).
- `changed` is `true` when any request that was tried has a different result with the edit: how it ended, the rule that decided, the rules that matched, or the score. When only the samples were tried, a `false` does not say that the edit does nothing for the request in the log.

The answer has numbers of rules, the names of the samples, and the places, and nothing of the request that was written. It is not written to the audit log or to any file, and the admin process keeps it in memory only while the request runs. The audit log line has `action` `try`, the edited generation as `target`, and the base and the edited generation as `before` and `after`, written before anything starts; a try that fails after that writes one more line with `result` `failed` and `reason` `store` or `trial`. A viewer gets 403 (`role`).

What a try does not show: a route of the generation that is in use now (it uses the routes of the two generations), the `max_body` of a route, the access control and the rate limit that the proxy applies before the inspection, a body that is chunked or coded, the real address of the client and of the server, and a state that the rules keep from earlier requests. The head of a request on `h2` and `h3` is made by the same functions as the proxy uses, and it has not been compared with a connection of HTTP/2 or HTTP/3. The limits of the proxy that are read are those of the configuration file that the admin process read when it started, so they are different if the proxy was started with an older file.

### Choosing and Rolling Back

`POST /api/activate` (`{"generation", "expect"}`) and `POST /api/rollback` (`{"engine", "expect"}`; `engine` is optional) change the generation chosen in the rules store and tell the proxy to switch. They need an operator or above, and API tokens can be used. Each switch is for one engine: for `activate`, the generation's engine, and for `rollback`, the engine in `engine` (the admin process's default engine if omitted). Each engine has its own chosen generation and rollback target (see "Chosen Generation per Engine" in the [operator reference](operator-reference.md)).

- A fingerprint is 64 lowercase hexadecimal digits. If not, it gives 400 `a generation is not 64 lowercase hexadecimal digits`.
- If `engine` of `rollback` is not lowercase `coraza` or `modsecurity`, it gives 400 `engine is not the name of an engine (coraza or modsecurity)`.
- `expect` is the "Chosen generation" for that engine, as you saw it on the screen. If someone else or a command has chosen again since you saw the screen, the request is refused with 409, so that choosing again from an old screen does not overwrite that choice.
  - For `activate`, `expect` is the generation chosen for the engine of the generation in `generation`. If no generation is chosen for that engine, write `null`. If you write `null` while a generation is chosen, it is refused with 409.
  - Always write the `expect` key for `activate`; if you omit it, the request gets 400. For `rollback`, `expect` is a 64-character string.
- If no generation is chosen for that engine, you can choose one with `expect` set to `null`. The screen also lets you choose a generation of an engine that has no chosen generation. The proxy needs the default engine's first generation to start, so choose that one with the command (`rules activate`) (see "Choosing the Inspection Engine" in the [operator reference](operator-reference.md)).
- If `generation` is the generation chosen now, the rules store's chosen generation does not change, and only the proxy is told to switch ("Apply to the proxy" in the admin screens). If that engine is not running in the proxy, the engine is started ("Start the engine" in the admin screens). When you give a generation that is not chosen yet, an engine that is not running in the proxy is likewise started with that generation. `rollback` also starts the engine with the rollback target if that engine is not running in the proxy.

Steps:

1. For `activate`, the admin process checks that the generation is in the rules store (if not, 404 `no such generation`). For a rollback, it decides the rollback target (below).
2. It checks that the generation chosen for that engine in the rules store is the same as `expect` (or, if no generation is chosen, that `expect` is `null`). If not, the result is 409: nothing is changed or written to the history, and the audit log gets `denied` with `reason` `expect`.
3. It checks that the engine of the generation to switch to can be used. If not, the result is 409 with `{"error": <message>}`: nothing is changed or written to the history, and the audit log gets `denied` with `reason` `engine`. The message is the same as `kernel.engines has no inspector for the engine of the generation` in the 400 of "Import" above. A generation whose manifest cannot be read is not refused here; it is refused when the rules store chooses the generation.
4. It asks for the proxy's state.
   - The proxy cannot be reached: 503 `the proxy cannot be reached`. The rules store is not changed, and `unreachable` is written to the history (the audit log also gets `denied` with `reason` `unreachable`).
   - The proxy accepts the connection and closes it without responding (the limit of concurrent connections): 503 `the proxy is busy`. The rules store is not changed, and nothing is written to the history (the audit log gets `denied` with `reason` `busy`).
   - The state has no `engines` (an earlier version of the proxy that does not support choosing per engine): 409 `the proxy does not report its engines`. The rules store is not changed, and nothing is written to the history (the audit log gets `denied` with `reason` `version`). Use the same build for the admin process and the proxy (see "Version Updates" in the [operator reference](operator-reference.md)).
5. It writes an audit log line (if it cannot, 503 `unavailable`, and nothing is changed).
6. It chooses the generation in the rules store. The choice is made inside the lock, and `expect` is verified once more. If another process chose in the meantime, that choice is not overwritten, and the result is 409.
7. It asks the proxy to switch, and waits for the switch to end (see "Control Socket" above).
8. It writes one line to the history and returns the response.

The response (the body is `{"result", "engine", "from", "generation", "chosen"}`; a failure also has `error`):

| `result` | Status code | Meaning | `chosen` |
|---|---|---|---|
| `switched` | 200 | The proxy now uses that generation | `true` |
| `unchanged` | 200 | The proxy was already using that generation | `true` |
| `refused` | 409 | The proxy refused (`the proxy refused the switch`). This includes the case where the proxy found that `expect` did not match | `true` |
| `failed` | 502 | The proxy did not switch (`the proxy did not switch`). This includes the case where it did not switch in time | `true` |
| `unreachable` | 503 | The proxy cannot be reached. The rules store was not changed | `false` |
| `unconfirmed` | 503 | The rules store was changed, but the proxy did not report the result (`the proxy did not say how the switch ended`) | `true` |

- `chosen` shows whether that generation is now chosen in the rules store.
- Even if the switch ends in `refused`, `failed`, or `unconfirmed`, the rules store is not changed back. With `refused` and `failed`, the proxy keeps using the previous generation. With `unconfirmed`, which generation the proxy is using is not known, so check that engine's `generation` in `proxy.engines` of `GET /api/status`. When the proxy restarts, each engine starts with the generation chosen in the rules store, so if you do not want to use that generation, choose the previous one again.
- If a line could not be written to the history, `"history": "not written"` is added to the response.
- Only the six cases in the table above have `result` and `chosen`. Other failures have only `{"error": <message>}` as the body. They are: the 409 where `expect` does not match (`the chosen generation is not the one that was expected`), the 503 `the proxy is busy`, the 409 where the rollback target cannot be decided, the 409 where the engine of the generation cannot be used, the 409 for a proxy that does not return the state of each engine, and the 409 where the choice was refused by the rules store itself. Of these, a line (`refused`) is written to the history only when the rules store itself refused the choice.

The rollback target:

- It is the `from` of the newest history line that is for that engine, has the result `switched`, and has different `from` and `to`. A line without `engine` (written by an earlier version of the admin process) counts as a line for that engine only when the generations in `from` and `to` both belong to that engine (it does not count if a generation's engine cannot be read).
- It works only when the `to` of that line is the generation that the rules store has chosen now for that engine. After a failed switch, or after a generation was chosen with a command, the end of the history does not match the chosen generation, so no rollback is possible (409 `the history does not end at the chosen generation`). If there is no `switched` line, it gives 409 `there is no switch to go back from`.
- If the generation to go back to is not in the rules store, it gives 409 `the generation to go back to is not in the store`.
- A rollback is also recorded in the history, as `rollback`, so rolling back again right after returns to the original generation.

### Removal

`DELETE /api/generations/<fingerprint>` (operator or above, API tokens allowed) removes a generation from the rules store. This cannot be undone. Removing the following generations is refused with 409.

| Generation | `error` |
|---|---|
| The generation that the rules store has chosen (for any engine) | `the generation is the one the rules store chooses` |
| A generation that is a rollback target (for any engine) | `the generation is the target of a rollback` |
| A generation that is running in the proxy (for any engine) | `the generation is used by a running proxy` |

A generation that is not in the rules store gives 404. If another change is in progress, it is refused with 409 `a change of the rules is under way` (inside this admin process) or `the rules store is in use by another command` (a command or another process holds the rules store's lock). If a command chose a generation after the removal check, it gives 409 `the generation is the current one`. On success, it returns `{"removed": <fingerprint>}`.

## Managed Configuration Operations

The managed configuration is kept as versions in a managed store, separate from the configuration file, and is changed from the admin screens and the admin API. It covers the sites and certificates, the upstreams, the routes, the default upstream, the global access control and rate limits, the host policies, and the `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` settings. For whether to use the managed configuration, the form of the managed store and versions, the commands, and the order in which a version is applied, see "Managed Configuration" in the [operator reference](operator-reference.md). This section describes the admin API operations.

- A viewer can read the state, the list of versions, the apply jobs, and the configuration history. An operator or above can read the contents of a version, the certificate information, and the values in the configuration file, and can check, save and apply, apply by name, roll back, and remove. All of these can be used with API tokens.
- Version contents and configuration file values are limited to an operator or above because a route's rewrite (`rewrite`) can hold a secret, such as a credential for the upstream.
- These APIs can be used only if the configuration file had `managed` when the admin process started. If it did not, `GET /api/managed` returns `{"managed": false}`, `GET /api/config` works as it does with `managed`, and the other APIs are refused with 409 `the configuration has no managed object`.
- The admin process uses the managed store that `managed.dir` pointed to when it started, and opens it at every request. If the store cannot be opened, the response is 500 with the managed store's message. A check or a change reads the configuration file again, and if `managed.dir` differs from its value at start, the request is refused with 409 `the managed object of the configuration names another directory than at the start`. If you add or remove `managed`, or change `managed.dir`, restart the admin process.

### State and Listing

- `GET /api/managed`: returns the following.
  - `managed`: `true`
  - `current`: the version that the managed store has selected (`null` if there is none)
  - `serving`: the running version, as reported by the proxy on the control socket (`null` if the state cannot be read, or if the proxy is running with a configuration without `managed`)
  - `reachable`: whether the proxy can be reached. A proxy that cannot answer a query because it has reached its limit of concurrent connections is treated as reachable
  - `reloading`: whether the proxy is reloading the configuration (`null` if not known)
  - `rollback_to`: the version that would be applied if a rollback were requested now (`null` if there is none; see "Applying and Rolling Back by Name" below)
  - `job`: the last apply job (`null` if there is none; see "Apply Jobs" below)

  If the configuration history cannot be read, it gives 503.
- `GET /api/managed/versions`: `{"reachable", "versions"}`. For each version, newest first, it returns `name` (the version's name: its SHA-256 as 64 lowercase hexadecimal digits), `made` (the modification time of the version's file, in seconds since the epoch), `current` (whether it is selected), and `serving` (whether it is running).
- `GET /api/managed/versions/<version>` (operator or above): in addition to the above four, it returns `version` (the version's JSON, exactly as it is in the managed store). A version specifies files only by SHA-256, and no response contains file contents. A version that is not in the managed store gives 404, and a version whose contents do not match its name gives 500.

The "Selected" version and the "Running" version are different things. They may differ after an apply stopped halfway, or after a version was selected with a command. Applying either version again makes them the same. When they differ, the admin screens show a notice and two ways to make them the same (see "Admin Screens" below).

### Certificate Information

`GET /api/managed/certificates/<version>` (operator or above) returns the state of the certificates in the managed store for each site of the version, in the version's order. The response is `{"name", "sites"}`, and each site has the following keys.

| Key | Content |
|---|---|
| `name` | The name of the site |
| `kind` | `files` (certificate chain and private key files) or `acme`. `null` if it is in neither form |
| `chain`, `key` | For a `files` site, the names (SHA-256) of the certificate chain and private key files. The contents are not returned |
| `hosts` | The hosts of an `acme` site. Only when it is in a readable form |
| `state` | The table below |
| `not_after`, `expired` | The expiry of the first certificate in the certificate chain (in seconds since the epoch), and whether it has expired by the server's clock. Only when the expiry could be read |
| `names`, `more` | The host names in the certificate (DNS names, up to 100) and the number of other names. Only when the names could also be read. `[]` means that the certificate has no DNS name |

`state` is the first of the following that matches.

| `state` | Meaning |
|---|---|
| `unreadable` | The certificate chain or private key file cannot be read (a symbolic link, not a regular file of 1 MiB or less, a `files` site whose contents do not match the name, and so on). This is also the state of a certificate in neither form |
| `missing` | For a `files` site, the certificate chain or private key file is not in the managed store |
| `waiting` | For an `acme` site, it has not been issued yet (the certificate chain or private key that `acme renew` writes is missing) |
| `unparsed` | The names or the expiry cannot be read from the first certificate in the certificate chain |
| `present` | For a `files` site, the certificate chain can be read and the private key file exists |
| `issued` | For an `acme` site, the certificate chain can be read and the private key file exists |

- The response shows the certificates on disk, not the certificates in the proxy's memory. After `acme renew`, the two differ until the proxy reads the certificates again (SIGUSR2). The version does not have to be the running one.
- `present` and `issued` show only that the files exist and that the certificate chain can be read. They do not verify what the private key contains, whether the certificate chain and the private key are a pair, or whether the certificate includes the site's hosts. The proxy may still refuse a version in which every site is `present`.
- The proxy does not check certificate expiry, and uses an expired certificate as is. The validation in `check` and `apply` does not check expiry either.
- This API does not take the right to run a change or a lock, does not ask the proxy, and does not write to the audit log.

### Configuration File Values

`GET /api/config` (operator or above) returns the current values in the configuration file. It works whether or not the configuration file has `managed`.

- It reads the configuration file again at every request, and responds only when the file passes all of the configuration file validation. If the file cannot be read or is rejected, it responds with 409 and a fixed message.
- The response is `{"sha256", "managed", ...}`. `sha256` is the SHA-256 of the file (the value that appears in `proxy.config` of `/api/status` once the proxy has read it), `managed` is whether the configuration file has `managed`, and the rest are the configuration file's setting keys, with the same names and form as in the file.
- It returns only the setting keys on a fixed list. Path values (certificates, private keys, CA files, directories, inspector processes, sockets, database files) are returned as `true` if they are written and `null` if not; the path strings themselves are not returned. `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, and `reputation` are returned only when the configuration file has them; `expose_waf_debug_headers` and `reputation` are returned with `false` too. In `reputation_store`, `dir` is returned as `true`, `max_age_ms` and `exempt_cidrs` as they are written (a default that is left out is not filled in), and `feed` (only when it is written) as `{"url_file": true, "ca_file": true}`, without the paths. `notifications` is returned when the configuration file has it: `window_ms`, `active`, `escalated`, `cooldown_ms`, and `webhook.format` as they are written (a default that is left out is not filled in), and `dir`, `webhook.url_file`, `webhook.ca_file`, and `webhook.secret_file` as `true`, or `null` if not written. `capture` is returned when the configuration file has it: `file_bytes`, `files`, `queue_bytes`, `body_bytes`, `sync_ms`, `requests`, `redact_headers`, and `redact_body_types` as they are written (a default that is left out is not filled in), and `dir` as `true`. The admin screens use whether `capture` is present only to add a note to the help of the "Capture" field of a route. `judged` can always be chosen, and it is the check of the version, on the server, that refuses it when `capture` is missing. The values in a managed version are not part of this response.
- It is limited to an operator or above because a route's rewrite can hold a secret, and because the response includes server and listener addresses.

### Check

`POST /api/managed/check` (operator or above) validates a version in the same way as `POST /api/managed/apply` and saves nothing. It lets the screen show errors next to their fields before anything is saved.

- The body is `{"version", "files", "expect"}`, in the same form as for `POST /api/managed/apply` (see "Save and Apply" below). `expect` is optional, and its form is not validated even if it is present.
- Steps (the response comes from the first stage that refuses):
  1. It takes the validation slot. If another request holds it, 503 `a check of a managed version is under way`. If `managed` was absent when the admin process started, 409 at once.
  2. It validates the form of the body, the files, and the version. A refusal is 400 (a message and a location).
  3. It reads the configuration file again. If the file has no `managed`, if `managed.dir` differs from its value at start, or if the file is rejected, 409.
  4. It opens the managed store. If the store cannot be opened, 500.
  5. It validates the version and the files against the configuration file, the files in the request, and the files in the managed store. A refusal is 400 (a message and a location). It is also 400 when the rules store has no chosen generation for the engine of one of the version's upstreams (the message is `no generation is chosen for the engine of an upstream`, and `at` is `upstreams.<name>.engine` of the first such upstream). If the rules store cannot be read, 500.
- The response is 200 `{"version", "detect"}`. `version` is the name the version would have if it were saved. `detect` lists, as `[{"upstream", "engine"}, ..]`, the upstreams inspected by an engine whose chosen generation is detect-only (in upstream order; `[]` if there are none). For those upstreams, even a request that matches a rule is not blocked.
- It does not take the right to run a change, does not ask the proxy, puts nothing in the managed store, and does not write to the audit log. It works even with a managed store that has no selected version (before the first version is created with a command).
- The validation slot: inside the admin process, only one version validation by `check` or `apply` runs at a time, because it reads the 12 MiB body and the managed store's files again and uses a lot of memory.

### Save and Apply

`POST /api/managed/apply` (operator or above) saves a version in the managed store and applies it to the running proxy. The body is a JSON object, and all three keys are required.

| Key | Content |
|---|---|
| `expect` | The selected version that you saw on the screen (64 lowercase hexadecimal digits) |
| `version` | The version to save, in the managed store's version form (files are specified by SHA-256 and have no path); how it is formatted does not matter. It is saved in one fixed format, and the SHA-256 of the saved form is the version's name |
| `files` | An array of the files to save with the version (PEM strings of the certificate chain, the private key, and the CA files) |

- `files` can hold up to 192 files, each up to 1 MiB. The same file cannot be sent twice, and every file must be one that the version specifies. A file that the version specifies but the request does not include must already be in the managed store.
- The contents of the files are not written to the response, the audit log, or the configuration history.

Steps (the response comes from the first stage that refuses):

1. It takes the validation slot. If another request holds it, 503. This is not written to the audit log.
2. It validates the body: 400 if the JSON form is wrong, if there are too many files or a file is too large, if the version's form is wrong (a repeated setting key, an unknown setting key, a missing setting key, a type mismatch), or if `expect` is not 64 lowercase hexadecimal digits. This is not written to the audit log.
3. It takes the right to run a change, reads the configuration file again, checks the managed store and `expect`, and asks for the proxy's state (the same as 1 to 4 of "Applying and Rolling Back by Name" below). If the proxy cannot accept the version, nothing is saved.
4. It validates the version against the configuration file and the files (the same validation as `managed import`; the country database is not loaded here, and the proxy loads it when it applies the version). It also checks that the rules store has a chosen generation for the engine of each of the version's upstreams (the same as step 5 of "Check"). A refusal is 400 (a message and a location), and is not written to the audit log.
5. It writes a `managed-import` line (the target is the version's name) to the audit log. If it cannot, 503, and nothing is saved.
6. It places the files and the version in the managed store, inside the store's lock. If a command holds the lock, 409 `the managed store is in use by another command`; the managed store's other refusals are also 409. If the version, read together with the files in the managed store, is refused, 400 (no location); if the configuration file is refused, 409. In every case, a failure (`store`, `version`, `configuration`) is written to the audit log.
7. It starts the apply job (step 6 of "Applying and Rolling Back by Name" below). If the apply job cannot be started, the saved version stays in the managed store, which does no harm.

The response is 202, and has `version` (the version's name), `placed` (the result of saving: `created`, `existing` if the same version was already there, or `recreated` if a damaged copy was replaced), and `job` (the apply job that was started).

### Saving Without Applying

`POST /api/managed/save` (operator or above, API tokens allowed) saves a version in the managed store and does not apply it: `current` is not changed, the proxy is not asked, and no job starts. The body is the one of `POST /api/managed/apply`, but `expect` is optional and its form is not validated, as for `check`. Use it to have a version in the store before it is in force, for example to issue its certificates first (see "Issuing the Certificates of a Version" below).

- The steps are those of "Save and Apply" above, without the proxy: it takes the validation slot (503), validates the body (400), takes the right to run a change (409, or 503 for a process that stops), reads the configuration file again (409; a `denied` line `managed`, `configuration`), checks the version against the configuration file and the files (400 with `at`), writes the `managed-save` line (the target is the version's name; 503 and nothing saved if it cannot), and places the files and the version in the store (409 for a store that is in use, 400 for a refusal of the version; a `failed` line `store`, `version`, `configuration`).
- The response is 200 with `version` and `placed` (`created`, `existing`, or `recreated`). A version that is saved and never applied is removed like any other (`DELETE /api/managed/versions/<version>`), and the certificates that were issued for it are cleaned up with it when no other version names their hosts.

### Issuing the Certificates of a Version

`POST /api/managed/issue` (operator or above, API tokens allowed) asks for the certificates of the ACME sites of a version of the managed store to be issued before the version is applied, and `GET /api/managed/issue` tells the state. The admin process does not issue them. It asks the socket unit that `admin.acme_socket` names, whose command (`acme serve`) reaches the CA and writes the certificates (see "Socket Units for the Admin Screen" in the [build and deployment guide](../build/binary-deployment.md)). The DNS names of the hosts must already point to port 80 of the proxy, because the CA checks with HTTP-01 (see "ACME Sites" in the [operator reference](operator-reference.md)).

- `POST` has the body `{"version"}` (64 lowercase hexadecimal digits). Steps, and the response comes from the first that refuses: the body (400); a configuration that had no `managed` at start (409) or that names no `acme_socket` (409 `the configuration names no acme_socket`); the store (500) and the version (404); the right to run (409 for a run under way, 503 for a process that stops); the `managed-issue` line (503 and the unit is not asked if it cannot be written). Then the run starts on a thread, and the response is 202 `{"version", "run"}`.
- `GET` is 200 `{"configured", "run"}`: whether the configuration names the socket, and the last run (`null` before the first). The run is `{"kind", "actor", "target", "started", "ended", "state", "result", "reason", "lines"}`: `kind` is `issue`; `target` the version; `started` and `ended` seconds since the epoch; `state` `running` or `ended` (`ended`, `result`, `reason` and `lines` are `null` while it runs); `result` `done`, `failed`, `refused`, or `unreachable`; `reason` `missing`, `denied`, `busy`, `timeout`, `cut` (for `unreachable`), or `panic`; `lines` the lines that the command wrote before its last line (at most 255 lines of 1,024 bytes, printable ASCII). Only the last run is kept, in memory.
- The result `done` is exit 0 of the command, `failed` exit 1, `refused` exit 2 (a version that the store does not have, a request that was not taken). What each site came to is in the lines (`site <name> renewed`, `valid`, or `failed`) and in `GET /api/managed/certificates/<version>`.
- The run takes up to `acme.timeout_ms` and the start of the unit. The admin process holds nothing of its own for the issue (there is no 429): the command records the failed validations of each host and refuses, for a site one of whose hosts the CA found wrong 3 times in the last hour, with the time from which a new try is allowed (see "`acme renew`" in the [operator reference](operator-reference.md)). A unit that is not there, a refused configuration, and a run that is under way are not held.

### Applying and Rolling Back by Name

`POST /api/managed/activate` (`{"expect", "version"}`) applies a version in the managed store, given by name, to the running proxy, and `POST /api/managed/rollback` (`{"expect"}`) applies the rollback target version to it. A rollback does not bring back the previous list of IP reputation (see "IP Reputation" in the [operator reference](operator-reference.md)). They need an operator or above, and API tokens can also be used.

- `expect` and `version` are 64 lowercase hexadecimal digits. If not, it gives 400 `a version is not 64 lowercase hexadecimal digits`.
- `expect` is the selected version that you saw on the screen. If another user or a command has selected again since you saw the screen, the request is refused with 409, so that an old screen does not overwrite that selection.
- In a managed store that has no selected version, nothing can be applied because `expect` does not match. Create and select the first version with commands (`managed import` and `managed activate`) (see "First Start with the Managed Configuration" in the [operator reference](operator-reference.md)).

Steps (step 3 of "Save and Apply" above runs the same checks; the response comes from the first stage that refuses):

1. It takes the right to run a change. Inside the admin process, changes run one at a time, each until its apply job ends. If another change (including removing a version) is in progress, 409 `a change of the managed configuration is under way`; if the admin process is stopping, 503. This is not written to the audit log.
2. It reads the configuration file again. If the file has no `managed` (including when there was none when the admin process started), if `managed.dir` differs from its value at start, or if the file is rejected, 409, and a refusal (`managed`, `configuration`) is written to the audit log.
3. It checks the managed store. If the store cannot be opened, or if the file that records the selected version (`current`) cannot be read, 500. If the selected version is not `expect` (including when there is none), 409 `the chosen managed version is not the one that was expected` (a refusal, `expect`, in the audit log). For a rollback, it decides the rollback target here. If there is none, 409, and if the configuration history cannot be read, 503 (neither is written to the audit log).
4. It asks for the proxy's state on the control socket.
   - The proxy cannot be reached: 503 `the proxy cannot be reached`. An `unreachable` line is written to the configuration history (a refusal, `unreachable`, in the audit log).
   - The proxy accepts the connection and closes it without responding (the limit of concurrent connections): 503 `the proxy is busy` (a refusal, `busy`, in the audit log).
   - The running configuration has no `managed`: 409 `the configuration in force has no managed object` (a refusal, `unmanaged`, in the audit log).
5. For apply by name and rollback, it checks that the version is in the managed store. If not, apply by name gives 404, and rollback gives 409 `the version to go back to is not in the store`. If it is, it checks that the rules store has a chosen generation for the engine of each of the version's upstreams. If not, 409 `no generation is chosen for the engine of an upstream` with `at` (`upstreams.<name>.engine` of the first such upstream), and a refusal (`engine`) is written to the audit log. If the rules store cannot be read, 500. `POST /api/managed/apply` saves the version at this stage (4 to 6 of "Save and Apply" above).
6. It starts the apply job. If 5 seconds or less are left of the response time (30 seconds), or if the admin process began to stop after step 1, 503 (a failure, `time`, `stopping`, in the audit log). If a thread cannot be created, 503 (a failure, `thread`, in the audit log).

The response is 202, and has `version` (the version to apply) and `job`.

The rollback target:

- It is the `from` of the newest line in the configuration history whose result is `applied` and whose `from` and `to` differ.
- It works only when the `to` of that line is the version selected now. After an apply that did not end in `applied`, or after a version was selected with a command, the end of the history does not match the selected version, so no rollback is possible (409 `the history does not end at the chosen version`). If there is no `applied` line, it gives 409 `there is no change to go back from`.
- A rollback is also recorded in the history, as `rollback`, so rolling back again right after returns to the original version.

### Apply Jobs

A change ("Save and apply", "Apply by name", "Roll back") gets the 202 response as soon as it has passed the stages above, and the apply continues inside the admin process as an apply job (`job`), because an apply may take longer than one response can wait. You can see how it ended with `GET /api/managed/job` (viewer or above; `{"job"}`, or `null` if there is none) or with `job` of `GET /api/managed`.

- The admin process keeps only the last apply job, and only in memory, so it is lost when the admin process restarts. A running apply job ends with the admin process, and the managed store's lock is released with the process.
- An apply job cannot be cancelled. It does not stop even if the requesting user's role changes.
- An apply job holds the right to run a change until it ends. Until then, other changes and removing versions get 409.
- For the order of an apply (the managed store's lock, the reload request to the proxy, and when the selected version is moved forward) and what happens when it stops halfway, see "Applying" in the [operator reference](operator-reference.md). For how long the admin process waits on the control socket, see "Control Socket" above.

| Key | Content |
|---|---|
| `kind` | `apply` (Save and apply), `activate` (apply by name), `rollback` |
| `actor` | The name of the user who requested it |
| `from`, `to` | The version before the change (`expect`) and the version after it |
| `started`, `ended` | When it started and when it ended (in seconds since the epoch). While it is running, `ended` is `null` |
| `state` | `running` (applying) or `ended` |
| `result` | How it ended (the table below). While it is running, `null` |
| `reason` | A fixed word. The part that the proxy refused (`configuration`, `version`, `store`, `upstream`, `tls`, `fixed`, `listener`, `thread`), the reasons for `busy` (`store in use`, `proxy busy`, `reload under way`, `starting`, `too many orders`, `stopping`), the reasons for `error`, and the reasons for `not recorded` (`current changed`, `store`) |
| `detail` | The message from the proxy that refused, or from the managed store |
| `config_before`, `config_after` | The SHA-256 of the configuration file that was in use before and after the apply. Only when known |
| `history` | Whether a line was written to the configuration history. `null` for an outcome that writes no line |

| `result` | Meaning | Audit log | Configuration history |
|---|---|---|---|
| `applied` | The proxy runs the new version, and the managed store has selected it | The `ok` line written before the change | A line is written |
| `refused` | The proxy refused. Nothing was changed | A failure | A line is written |
| `busy` | The managed store or the proxy was in use. Nothing was changed | A refusal if it happened before the pre-change line was written, a failure if after | A line is written if after |
| `current changed` | The selected version was no longer `expect` | A refusal | Not written |
| `no version` | The version is not in the managed store | A refusal | Not written |
| `unmanaged` | The configuration of the running proxy has no `managed` | A refusal | Not written |
| `store` | The managed store's lock could not be taken, the file that records the selected version (`current`) is missing or cannot be read, and so on | A refusal | Not written |
| `audit` | The pre-change audit log line could not be written. Nothing was changed | − | Not written |
| `error` | The proxy did not accept the request (`unknown op` means an old proxy that does not support the control socket's `reload`) | A failure | A line is written |
| `unreachable` | The proxy could not be reached | A refusal | A line is written |
| `failed` | The proxy did not switch to the new version | A failure | A line is written |
| `unconfirmed` | The result could not be confirmed | A failure | A line is written |
| `not recorded` | The proxy switched to the new version, but the managed store did not select it (`current changed`: the selected version was changed by hand; `store`: the file that records the selected version (`current`) cannot be written) | A failure | A line is written |

- The `reason` of `refused` is `fixed` when a setting key that cannot change while running differs (`detail` is `<key> cannot change while running`), and when the engine of one of the version's upstreams is not running in the proxy (including while it is starting; `detail` is `the engine of an upstream is not ready (upstream <name>)`). First start the engine that is not running (with "Start the engine" on the Rule generations screen, or with SIGUSR1; see "Chosen Generation per Engine" in the [operator reference](operator-reference.md)), and then apply again.
- The audit log's `ok` line is written before the change (`from` and `to` go into `before` and `after`; the configuration file's SHA-256 goes into the configuration history, not the audit log). It does not show success, so check how the operation ended from the lines that follow and from the configuration history.
- If a line could not be written to the configuration history, a failure (`history`) is written to the audit log.
- If an apply job ends abnormally partway, its result is `unconfirmed`, and the admin process writes one line to its log.
- After `unconfirmed` and `not recorded`, the selected version and the running version may differ. Check `current` and `serving` in `GET /api/managed`, and if they differ, apply either version again.

### Removing Versions

`DELETE /api/managed/versions/<version>` (operator or above, API tokens allowed, no body) removes a version from the managed store. This cannot be undone. It also cleans up the files and ACME certificates that no version specifies any more (for what the cleanup removes, see "Removing Versions" in the [operator reference](operator-reference.md)).

Steps (the response comes from the first stage that refuses):

1. If the name is not 64 lowercase hexadecimal digits, 404.
2. It takes the right to run a change (an apply job also holds it). If another change is in progress, 409, and if the admin process is stopping, 503. This is not written to the audit log.
3. It reads the configuration file again. If the file has no `managed`, if `managed.dir` differs from its value at start, or if the file is rejected, 409 (a refusal, `managed`, `configuration`, in the audit log).
4. If the managed store cannot be opened, 500.
5. A version that is not listed in the managed store gives 404.
6. The selected version is not removed (409, a refusal, `chosen`, in the audit log).
7. The rollback target version is not removed (409, a refusal, `rollback target`, in the audit log). If the configuration history cannot be read, 503.
8. It writes a `managed-remove` line (the target is the version's name) to the audit log. If it cannot, 503, and nothing is removed.
9. It removes the version from the managed store. A refusal is 409 with the managed store's message (a failure, `store`, in the audit log).

| Version | `error` |
|---|---|
| The selected version | `the version is the one the managed store chooses` |
| The rollback target version | `the version is the target of a rollback` |
| A version in use (for which versions are in use, see "Removing Versions" in the [operator reference](operator-reference.md)) | `the managed version is in use` |

- On success, it returns 200 `{"removed", "cleaned"}`. `removed` is the name of the removed version, and `cleaned` is a boolean that says whether the cleanup finished. If `cleaned` is `false`, the cleanup could not finish (for example, another version could not be read). The removal still stands, and the cleanup is tried again at the next removal.
- It does not ask the proxy. A version in use is refused by the managed store.
- A removal reads the other versions one by one, so it takes longer when there are more versions. If the response does not come in time, the request gets 503, but the removal may still complete.
- It writes no line to the configuration history. Lines that name the removed version remain.

## Switch History

`GET /api/history` (viewer or above, API tokens allowed) returns the history of generation choices and rollbacks, newest first, up to 200 lines, as `{"entries": [...]}`.

| Field | Content |
|---|---|
| `ts` | The time (UTC, RFC 3339, to the millisecond) |
| `actor` | The name of the user who requested the switch |
| `from` | The generation that the rules store had chosen before the request, for the engine that the generation in `to` belongs to (the same as `to` if there was none) |
| `to` | The generation that was requested (the rollback target for a rollback) |
| `kind` | `activate`, `rollback` |
| `result` | A word for the result (see the note below) |
| `engine` | The engine of the generation in `to` (`coraza` or `modsecurity`). `null` for a line written by an earlier version of the admin process |

`result` takes the same six values as `result` in the response described in "Choosing and Rolling Back" (`switched`, `unchanged`, `refused`, `failed`, `unreachable`, `unconfirmed`), with the same meanings.

- The history is appended to `activations.log` in `admin.store.dir`, one file for all engines. Each line is synced after it is written, and then the response is returned. The file is not rotated or deleted. Only the last 1 MiB (about 4000 lines) is read back, and older lines are not used for deciding the rollback target either.
- Only switches requested through the admin screens and the admin API are recorded. Choices and switches made with the command (`rules activate`) or with SIGUSR1 are not recorded.
- A line is written to the history only when the proxy could not be reached, and for the outcomes after the audit log line was written (the rules store refusing the choice, and the proxy's response). No line is written for an input error, a generation that does not exist, a rollback target that cannot be decided, another change in progress, an old `expect`, a proxy that did not answer the state query because of its limit of concurrent connections, or an audit log line that could not be written.

## Configuration History

`GET /api/managed/history` (viewer or above, API tokens allowed) returns the history of managed configuration changes ("Save and apply", "Apply by name", "Roll back"), newest first, up to 200 lines, as `{"entries": [...]}`.

| Field | Content |
|---|---|
| `ts` | The time (UTC, RFC 3339, to the millisecond) |
| `actor` | The name of the user who requested the change |
| `kind` | `apply`, `activate`, `rollback` |
| `from` | The version that the managed store had selected at the time of the request |
| `to` | The version that was requested (the rollback target for a rollback) |
| `result` | A word for the result (see the note below) |
| `reason` | A fixed word. `null` if there is none |
| `config_before`, `config_after` | The SHA-256 of the configuration file in use before and after the apply. `null` if not known |

`result` is one of these eight: `applied`, `refused`, `busy`, `error`, `failed`, `unconfirmed`, `not recorded`, `unreachable`. The meanings are the same as in the table in "Apply Jobs" under "Managed Configuration Operations". `reason` also uses the same words as the apply job's `reason`.

- The history is appended to `managed.log` in `admin.store.dir`, one JSON object per line. Each line is synced after it is written. The file is not rotated or deleted. Only the last 1 MiB is read back, and older lines are not used for deciding the rollback target either. Lines that do not match the fixed form are left out.
- Only changes requested through the admin screens and the admin API are recorded. A choice made with the command (`managed activate`) and an apply by SIGHUP are not recorded.
- A line is written only when the proxy could not be reached (`unreachable`), and for the outcomes after the pre-change audit log line was written (see the table in "Apply Jobs"). No line is written for an input error, another change in progress, an old `expect`, a rollback target that cannot be decided, a proxy that did not answer the query because of its limit of concurrent connections, or an audit log line that could not be written.
- Messages from the proxy and the managed store are not written to the history; they appear only in the apply job's `detail`.
- If a line could not be written, the apply job's `history` is `false` and a failure (`history`) is written to the audit log.
- If `managed` was absent when the admin process started, it gives 409, and if the history cannot be read, 503.

## Upstream Status

`GET /api/upstreams` and `GET /api/upstreams/<name>` (viewer or above, API tokens allowed) return the state of the upstream servers in the running configuration, as the proxy reports it. They only read, so they change nothing and write no line to the audit log unless they are refused up front. They do not need the managed configuration. A viewer or an API token can read the addresses of the servers here, as it can in the request log (see "Request Log (`request`)" in the [operator reference](operator-reference.md)). An operator or above can also change the state of a server with three more APIs (see "Draining, Weight Overrides, and Failure Counts" below).

- `GET /api/upstreams?page=<n>`: the upstreams of the running configuration, 16 to a page. They are in the order they are written in the configuration file, or, for a configuration with `managed`, in the byte order of their names (a version keeps the setting keys of each object in byte order).
- `GET /api/upstreams/<name>?page=<n>`: the servers of the upstream `<name>`, in the order they have after their names are resolved, 7 to a page.
- The query is empty or `page=<n>` alone. `page` counts from 0, and a request without a query reads page 0. A query that has another key, a `page` given twice, or a `page` that is not a whole number from 0 to 63 written in digits gives 400. A page past the last one is not an error: the response has an empty list and the right number of pages.
- `<name>` is the name of an upstream in the running configuration. A name that is not 1 to 64 characters of ASCII letters, digits, `_`, and `-`, and a name that the running configuration does not have, give 404. The internal upstream that forwards requests to the admin process (for `admin.route`) is not listed, and naming it gives 404.
- The admin process asks the proxy once for each request. If the proxy has no room to answer, it asks once more after 250 ms, as for `GET /api/status`.

The response is `{"reachable", "older", "proxy"}` with status 200.

| Key | Content |
|---|---|
| `reachable` | `false` when the proxy cannot be reached (see "Control Socket" above for what that means). A proxy that has no room to answer is treated as reachable, and `proxy` is `null` |
| `older` | `true` when the proxy does not know this query, as a proxy of an earlier version does. `proxy` is `null`. Use the same build for the admin process and the proxy |
| `proxy` | The proxy's response, or `null` when it could not be read |

Both responses of the proxy have these values, which say what configuration the page was read from.

| Key | Content |
|---|---|
| `config` | The SHA-256 of the running configuration file (64 lowercase hexadecimal digits) |
| `managed` | The name of the running managed configuration version (64 lowercase hexadecimal digits). `null` for a configuration without `managed` |
| `replaced` | The number of configuration reloads since the proxy started that switched the configuration. It is the same number as `replaced` in `config_reloads` of `GET /api/status` |
| `uptime_ms` | Milliseconds since the proxy started |
| `pages`, `page` | The number of pages, and the number of the page that this response is |

The same configuration file can be read again, and then `config` and `managed` do not change, so `replaced` tells such a reload apart. When the proxy is restarted, `replaced` goes back to 0 and `uptime_ms` gets smaller. Each page is read on its own, so pages that are read at different times can be from different configurations. When you read more than one page, compare these values before you put the pages together.

`GET /api/upstreams` returns `{"groups", "pages", "page", "config", "managed", "replaced", "uptime_ms", "upstreams"}`. `groups` is the number of upstreams. Each item of `upstreams` is as follows.

| Key | Content |
|---|---|
| `name` | The name of the upstream |
| `balance` | `round_robin`, `least_conn`, or `hash`. For how each method chooses a server, see `upstreams` under "`forward`" in the [operator reference](operator-reference.md) |
| `servers` | The number of servers |
| `usable` | The number of servers that can be chosen now. A server that is draining, unhealthy, or excluded is not counted |
| `in_progress` | The total of the requests in progress on all the servers of the upstream. The sum stops at the largest number that can be held |

`GET /api/upstreams/<name>` returns `{"group", "balance", "servers", "pages", "page", "config", "managed", "replaced", "uptime_ms", "entries"}`. `servers` is the number of servers. Each item of `entries` is as follows.

| Key | Content |
|---|---|
| `index` | The number of the server in its upstream. It counts from 0 in the order after the names are resolved, and is the same as the `server` label in `/metrics`. If a server name resolves to a different number of addresses each time, the numbers of the servers after it move |
| `address` | The address and port, as text such as `10.0.0.1:8080` or `[::1]:8080`. An IPv4-mapped IPv6 address (such as `::ffff:192.0.2.1`) is written in the IPv4 form |
| `weight`, `backup`, `max_fails`, `fail_timeout_ms` | The values in the configuration. `weight` is the configured weight even when an override is set |
| `weight_override` | The weight that is used in place of `weight`: a whole number from 1 to 100, or `null` when there is no override |
| `drain` | `true` while the server is draining, otherwise `false` |
| `usable` | Whether the server can be chosen now. It is `false` while the server is draining, while it is unhealthy (it fails its health check), and while failures keep it excluded. A `backup` server that is usable is still not used while a server that is not a backup is usable |
| `excluded_ms` | The time left, in milliseconds, for which failures keep the server from being chosen. Draining and the health check do not change it. 0 when the server is not excluded, and always 0 when `max_fails` is 0. The only server of an upstream is never excluded, so it is 0 even when its failures have reached `max_fails` |
| `fails` | The failures counted in the last window. While the window is open (`fail_timeout_ms` has not passed since the count began) or while the server is excluded, it is that count. Otherwise it is 0, because the next failure opens a new window. For example, with `max_fails` 3 and `fail_timeout_ms` 10000, failures at 0, 4, and 8 seconds exclude the server until 18 seconds, and `fails` is 3 from 8 to 18 seconds, so an excluded server never shows 0 failures. It is 0 when `max_fails` is 0. The failures of the only server of an upstream are counted too |
| `health` | `null` when the upstream has no `health` setting. Otherwise `{"down", "streak", "status", "reason", "checked_ms"}`, the state of the health check of this server (below) |
| `in_progress` | The number of requests in progress. A request counts until its response body or its tunnel ends |

The `health` of an entry is as follows. Each server is checked on its own: two servers with the same address, in one upstream or in different upstreams, are checked and shown separately. For how the check is sent and what counts as a success, see `upstreams` under "`forward`" in the [operator reference](operator-reference.md).

| Key | Content |
|---|---|
| `down` | `true` while the server is unhealthy: its health check failed `fails` times in a row, and has not succeeded `passes` times in a row since. A server counts as healthy (`false`) until it fails, so a server that has not been checked yet is `false` |
| `streak` | The number of checks in a row that count toward changing `down`: failures in a row while `down` is `false`, and successes in a row while it is `true`. A check with the other result sets it to 0 |
| `status` | The status code of the last check. `null` when that check got none (`connect`, `send`, `head`, `invalid`, or `timeout`), and before the first check: the status code of an earlier check is not kept. The screen shows it only when `reason` is `status` or `ok` |
| `reason` | The result of the last check, as one of these words: `ok` (a status code in the range of success), `status` (a status code outside it), `connect` (the connection or the TLS handshake failed), `send` (the request could not be sent, or the server took the connection and then closed or reset it without answering), `head` (the response header section did not come, or was cut off), `invalid` (the response header section is not valid), or `timeout` (the time ran out). `null` before the first check |
| `checked_ms` | The time since the last check, in milliseconds. `null` before the first check |

- In the descriptions and screens of upstream status, "excluded" means that failures keep the server from being chosen. A draining server is not called excluded. If failures also keep it out, it is both draining and excluded. A rule exclusion (see "Possible false positives screen" below) is a different thing.
- "Unhealthy" means that the server fails its health check. It is not "excluded": `excluded_ms` and `fails` count the failures of requests only, and the health check does not change them. A server can be draining, unhealthy, and excluded at the same time. An unhealthy server is not chosen even when it is the only server of its upstream (a failure count never excludes the only server, but a health check does), and then every request to the upstream fails with 502.
- Each number is read on its own, so the values of one server are not necessarily from the same instant.
- Fields may be added in a later version. A program that reads these responses must ignore the fields that it does not know.
- `/metrics` also has, for each server, whether it is usable, whether it is draining, whether it is excluded, whether it is unhealthy, and its requests in progress: `tukuyomi_upstream_server_usable`, `tukuyomi_upstream_server_draining`, `tukuyomi_upstream_server_excluded`, `tukuyomi_upstream_server_unhealthy`, and `tukuyomi_upstream_server_requests_in_progress` (see "Metrics (`/metrics`)" in the [operator reference](operator-reference.md)). The admin process reads the state with the `upstreams` and `servers` requests of the control socket (see "Control Socket" there).

### Draining, Weight Overrides, and Failure Counts

An operator or above can change the state of one server of the running configuration without reloading the configuration: drain it (the proxy sends it no new requests), override its weight, or clear its failure counts. The APIs are `POST /api/upstreams/<name>/drain`, `POST /api/upstreams/<name>/weight`, and `POST /api/upstreams/<name>/clear` (operator or above, API tokens allowed; a session also needs the CSRF token, as for any change). They work with or without the managed configuration. For the requests that the admin process sends to the proxy, and for the proxy's side, see "Control Socket" in the [operator reference](operator-reference.md).

| API | Body | Change |
|---|---|---|
| `POST /api/upstreams/<name>/drain` | `{"index", "address", "replaced", "drain"}` | `drain` is `true` to drain the server, and `false` to stop draining it |
| `POST /api/upstreams/<name>/weight` | `{"index", "address", "replaced", "weight"}` | `weight` is a whole number from 1 to 100 that overrides the server's weight, or `null` to remove the override. The `weight` key is always required: a body without it is 400, and is not read as `null` |
| `POST /api/upstreams/<name>/clear` | `{"index", "address", "replaced"}` | Clears the server's failure counts and its exclusion |

- Every key is required, and a key that is not in the table gives 400. `index` is a whole number from 0 to 63, `address` is the server's address and port as text (such as `10.0.0.1:8080`), and `replaced` is a whole number. Take all three from the page that shows the server: `index` and `address` are the entry's values, and `replaced` is the `replaced` of that page. A `<name>` that is not in the form of an upstream's name gives 404 without asking the proxy.
- The proxy makes the change only when what it has now is what the page showed: its own `replaced` is the same, and the server that has the number `index` has the address `address`. If not, nothing is changed, and the answer is 409 `configuration changed` (the proxy switched its configuration after the page was read) or 409 `server changed` (no server has that number, or it has another address). Read the page again, and try again. When the proxy is restarted, `replaced` goes back to 0, and a change still acts only on the server that has the same number and the same address.
- An upstream that the running configuration does not have gives 404. A proxy of an earlier version does not know these requests, and gives 409 `the proxy does not know this operation`; nothing is changed.
- The admin process checks the body and the name, writes an audit log line (if it cannot, 503 `unavailable`. Usually nothing is changed then, but 503 `unavailable` is also the answer when the 30-second wait of the admin process runs out, and then the change may already have been made. Read the page again to check, and send the change again if it did not take effect; sending it twice is safe, because the values are absolute), and then sends the change to the proxy. If the proxy has no room for it, the admin process sends it once more after 250 ms. If the proxy still has no room, the answer is 503 `the proxy is busy`, and nothing is changed. A change that may have been taken is not sent again. If the proxy cannot be reached, does not answer in time, answers `busy`, or sends no answer, the answer is 503 `the result is not known`. When the proxy answered `busy`, it did not carry out the change, and does not do it afterwards. When no answer came in time, the change may have been carried out: the admin process counts its wait of 2 seconds from when it sent the change, and the proxy counts its wait from when it read it, so the proxy may still carry out a change that the admin process has stopped waiting for.
- The values are absolute: `true` or `false`, a weight or `null`. After a 503, read the page, and send the same change again if it did not take effect. Sending it twice gives the same state.
- On success, the answer is 200 `{"result": "done", "replaced": <n>}`, where `replaced` is the proxy's number now.

What each change does:

- **Draining**: the proxy sends a draining server no new requests, and its `usable` is `false`. Requests in progress and WebSocket tunnels continue, and no request is cut. Idle connections to it are not used, and are closed by their timeouts. A draining `backup` server is not used either. The health check keeps checking a draining server. An upstream with only one server can be drained too. If no other server can be chosen, every request to the upstream fails with 502.
- **Weight override**: the override is used in place of the configured weight by every method (`round_robin`, `least_conn`, and `hash`). Setting, changing, or removing an override starts the weighted rotation of that upstream again from its start. With `hash`, a change of weight moves some keys to other servers (see `upstreams` under "`forward`" in the [operator reference](operator-reference.md)).
- **Failure marks**: clearing them ends the exclusion because of failures, so a server that was only excluded is chosen again at once. It does not change draining, the weight override, or the health check: a server that is unhealthy by its health check is not chosen until its health check has succeeded `passes` times in a row, so clearing its failure counts does not make it usable. For a server whose `max_fails` is 0, there is nothing to clear, and the answer is still `done`.
- **Which server it acts on**: a change acts on the one server that the upstream name, `index`, and `address` name. A server with the same address in another upstream is another server with its own state, and it is not changed. To take an address out of use, drain it in each upstream that has it. The failure counts and the exclusion of a server are also kept for each upstream separately.

How long the state lasts:

- Draining and weight overrides are kept in the proxy's memory. A configuration reload, including applying a managed configuration version and rolling back, keeps them for a server that is still in the upstream of the same name, at the same address. For a server that is gone, they are dropped, and the proxy writes the line `reload: upstream <name>: drain and weight overrides dropped, servers <number>` for each such upstream. A server that comes back (for example, by a rollback) does not get its drain or override back.
- Draining and weight overrides are lost when the proxy restarts. To keep a weight, write it in the configuration.
- In a configuration without `managed`, the admin screens are reached through an upstream of `forward.upstreams` (see "Access from Outside" above). If you drain the last server of that upstream that can be chosen, requests to the admin host fail with 502, and the screens cannot undo it. To undo it, restart the proxy, which clears the drain; send the request to the admin process directly (`admin.listen`); or send the `drain` request on the control socket (see "Control Socket" in the [operator reference](operator-reference.md)). In a configuration with `managed`, the upstream behind `admin.route` is not listed, and it cannot be drained.

## Reading Logs

`GET /api/records` (viewer or above, API tokens allowed) reads the files in `records.dir`, starting from the newest line, and returns the lines that match the conditions. Each line is the JSON object as it was written, and characters that came from a request (such as `path`) stay in the `%XX` form (see "Logs" in the [operator reference](operator-reference.md)). The order of the keys may change.

The conditions (the query) are as follows. Each can be given once, and a value can be written with `%XX` (up to 128 bytes after decoding).

| Condition | Form |
|---|---|
| `from`, `to` | The start and end times. RFC 3339 in UTC, ending in `Z`. Up to 9 fractional digits (cut down to milliseconds), or none |
| `type` | `request`, `connection`, `tunnel`, `line`, `audit`, `dropped` |
| `class` | The result in a request log (1 to 32 characters of lowercase letters, digits, `_`, and `-`) |
| `status` | A status code (1 to 3 digits) |
| `rule` | A rule ID: the rule that decided, or one of the other rules that matched |
| `ruled` | Only `true`. It keeps the logs whose `type` is `request` and whose `rule` is 1 or more (the requests that a rule blocked, and the requests that a rule would have blocked but that were let through in detect-only mode). It can be combined with the other conditions. The "Possible false positives" screen uses it |
| `id` | The request ID |
| `client` | An IP address |
| `generation` | The fingerprint of a generation. The first 16 digits or all 64 (the log has only the first 16 digits) |
| `engine` | The engine that inspected the request. `coraza` or `modsecurity` (lowercase only). A log without `engine` (such as a request that went through a bypass route) does not match this condition |
| `file`, `offset`, `inode` | The position to continue from. It can be used only when all three are given |

- `audit` logs are written to the admin process's standard error and to the audit log in the admin store, and do not go into the proxy's log files, so a search with `type=audit` finds nothing in these files. Read the audit log with `GET /api/audit`.
- The capture files (`capture.dir`) are not read. This API does not return the copies of requests, and no other admin API or admin screen does either (see "Request Capture" in the [operator reference](operator-reference.md)).
- It returns up to 500 lines at a time, and reads up to 256 MiB. When it reaches either limit and logs still remain, `next` in the response holds the position to continue from. If the read limit stops it before any matching line is found, `next` is present even though `records` is empty. Keep reading until `next` is `null`.
- The response is `{"records": [..], "next": null or {"file", "offset", "inode"}}`. `inode` is returned as a string. To continue, add the three values of `next` to the same conditions.
- The position to continue from consists of the file number, the position in the file, and the file's inode. Even if rotation changes the file numbers, the file is found by its inode. If rotation deleted the file, or the position is no longer at the end of a line, the request gets 409 `the continuation names no place in the record files any more`. In that case, read again from the start.
- It reads from the newest line and stops at the first line older than `from`. It does not return a last line that has no newline yet because it is still being written, a line without `ts`, or a line that is too long.
- Failures:
  - The configuration has no `records`: 404 `records are not configured`
  - An error in the conditions (an unknown condition, the same condition twice, a value in the wrong form, or not all three values of the position to continue from): 400. The message is one fixed English sentence
  - The log file directory fails the owner and permission check: 503. The message is the one from that check
  - The file cannot be read: 503 `unavailable`

## Reading Logs in the DB

`GET /api/records/search` (operator or above, API tokens allowed) searches the log table in the DB, through the search process (`tukuyomi-records-ship search`; see "Searching the Logs in the DB" in the [operator reference](operator-reference.md)). The logs in the DB go back as far as `retention_days` allows (as far as the records shipper has sent them, when it is 0), with the client address and the path of every request, so this API is for an operator or above, not for a viewer (`GET /api/records` is open to a viewer, and holds only the logs that the files keep). A viewer's request is refused (403), and the refusal is written to the audit log as for any API.

The admin process neither holds the connection string nor connects to the DB. It sends the search process a request over the socket `records.search.socket`, and gives the answer back as it is. The search process makes each connection read-only and checks every value again, and nothing that the DB said is passed on.

The conditions (the query) are as follows. Each can be given once, and a value can be written with `%XX` (up to 128 bytes after decoding).

| Condition | Form |
|---|---|
| `from`, `to` | The start and end times. RFC 3339 in UTC, ending in `Z`. Up to 9 fractional digits (cut down to milliseconds, as for `GET /api/records`), or none. The years are 1000 to 9999. `to` is the time now when it is left out. The range from `from` to `to` is at most 31 days (both ends are in it) |
| `type`, `class`, `status`, `rule`, `id`, `client`, `generation`, `engine` | As in `GET /api/records` (see "Reading Logs" above), with the same meaning |
| `ruled` | Only `true`. As in `GET /api/records` |
| `after_ts`, `after_id` | The position to continue from: the `ts` and `id` of `next` in the previous response. Both are needed, and only together. The time is within the range |

- A time range is needed. The only search without one is a search by `id` alone: with neither `from` nor `to`, and with `id` (this one is one read, with no slices). When only `from` is given, the admin process fills in `to` with the time now. `to` alone is refused.
- The response is `{"records": [..], "next": null or {"ts", "id"}, "latest": null or <time>}`. `records` has at most 500 logs, newest first, each the JSON object that the proxy wrote (a line that is not an object with a `ts` is left out). `id` of `next` is a string. `latest` is the time of the newest log in the table (RFC 3339 in UTC with 6 fractional digits; `null` for an empty table), which shows how far behind the records shipper is.
- The search reads the range from its newest end, in slices of 6 hours. It stops when it has 500 logs or 2 MiB of lines, or when 5 seconds have passed since it began. When it stops before the range ends, `next` holds where it stopped, and `records` may be empty. To continue, send the same conditions with `after_ts` and `after_id` set to the two values of `next`, and write `to` out as in the first request: a request without `to` gets the time of that moment each time, so the range would not stay the same. Keep reading until `next` is `null`. A statement has 10 seconds in the DB, and only a slice that takes longer fails the search.
- The order is by `ts` and then by the `id` of the row in the table, newest first. A request that continues from `next` neither repeats nor skips a log, also among logs that have the same time. The `ts` of the table is the time of the log (the proxy's clock), and a log whose `ts` was not a good time has the time that the DB stored it.
- One search runs at a time in the admin process. Another one that comes while it runs is refused at once with 503 `a search is under way`.
- Every search that was carried out or failed is written with the action `records_search` (see "Audit Log" above), after the search has ended and before the answer is given. The audit line has the names of the conditions that the request used, and never their values. When the line cannot be written, the answer is 503 `unavailable`, and no log is returned.
- Failures:
  - The configuration has no `records.search`: 404 `records search is not configured`
  - An error in the conditions (an unknown condition, the same condition twice, a value in the wrong form, no `from` (except for a search by `id` alone), `to` before `from`, a range of more than 31 days, only one of `after_ts` and `after_id`, or a position outside the range): 400. The message is one fixed English sentence
  - The search process cannot be reached (there is no socket, nobody answers at it, or no answer came in time): 503 `the search process cannot be reached`
  - The search process cannot connect to the DB, or the certificate of the DB is not accepted: 503 `the search process cannot connect to the database`
  - The DB refused the login: 503 `the database refused the login of the search process`
  - A statement did not end in 10 seconds: 503 `the database did not answer in time`. Make the range shorter or add a condition
  - The tables are newer than this build reads: 503 `the schema of the database is newer than this program`. The tables are not there: 503 `the tables of the records are not in the database, or the user of the search cannot see them`
  - Any other refusal by the DB, such as a missing privilege: 503 `the database refused or failed the search`. The log of the search process has the SQLSTATE
  - What came from the socket is not an answer of the search process: 503 `the answer of the search process is not valid`

## Notifications

`GET /api/notifications` (viewer or above, API tokens allowed) shows the state that the notification process writes (see "Notifications" under "Monitoring" in the [operator reference](operator-reference.md)). The admin process only reads the file `notify.state` in `notifications.dir`. It does not connect to the notification process, does not open the URL file, the key file, or the CA file, and does not send anything. There is no API to send, to test, or to send again. To send a test, run `tukuyomi-proxy notify test <config>` on the host of the proxy, as the OS user of the service. It sends to the configured destination, for real.

- The directory is the `notifications.dir` that the admin process had when it started. After you change it, restart the admin process. (`GET /api/config` rereads the configuration file at every request, but it shows `dir` only as `true`, without the path.)
- The notification process and the admin process must run as the same OS user. The directory (a real directory, permissions 0700) and the file (a regular file, not a link, owned by the same user, with permissions 0600, one name, at most 8 KiB including the line break at its end, and a JSON object of a form that the notification process could have written) are checked when read. A file with another owner or without the final line break also gives 503. The `lock` file in the directory is checked by the notification process at its start, not here.
- The responses are as follows.
  - The configuration has no `notifications`: 200 `{"configured":false}`.
  - The state file does not exist: 200 `{"configured":true,"phase":"unconfirmed"}`. The notification process may not have run yet. `unconfirmed` is also given when the time in the file is later than the time of the admin process, or the time is not known. A directory that does not exist gives 503, not `unconfirmed`.
  - `phase` is `running` or `stopping` and the file has not been updated for 30 seconds or more: 200 `{"configured":true,"phase":"stale","updated_at_ms":...}` and nothing else (the observations and the counts are left out), so that an old "normal" is not taken for the present. A file with the phase `stopped` is shown as it is, however old.
  - The directory or the file cannot be used (see above): 503 `{"error":"unavailable"}`. This is different from `unconfirmed`, which is for a file that does not exist.
  - Otherwise, 200 with the keys in the table below. The admin process builds them again from the words and numbers that it has checked, and does not return the file as it is.

| Key | Content |
|---|---|
| `configured` | `true` |
| `phase` | `running`, `stopping`, or `stopped`, as the notification process wrote it |
| `updated_at_ms` | The time at which the notification process prepared this state (UNIX time in milliseconds). The file is written about every 10 seconds, and when something changes |
| `status` | What the notification process saw of the proxy: `normal`, `starting`, `stopping`, or `unreadable`. It is not there before the first state is decided |
| `inspector` | `up` or `down`. Only while `status` is `normal` |
| `refusals` | `quiet`, `active`, or `escalated`. Only while `status` is `normal` and the window is whole |
| `last_at_ms`, `last_result` | The time (UNIX time in milliseconds) at which the last notification was settled, and its result: `success`, or the kind of failure (`dns`, `address`, `connect`, `tls`, `timeout`, `http`, `invalid_response`, `local`). They come together, after a notification has ended. `http` does not have the status code |
| `waiting` | The number of notifications that wait for their first try (0 to 32). The one that is being sent, or that waits for a retry, is not counted |
| `failed` | The number of notifications that could not be shown to have reached the destination |
| `dropped` | The number of notifications that were thrown away before their delivery ended (including those that waited for a retry) |

- `failed` and `dropped` count from 0 each time the notification process starts. For `stopped`, the values are those at the time it stopped. Because the state is written every 10 seconds, it can be about 10 seconds old.
- The card "Notifications" on the Overview screen shows this information (see "Admin Screens" below).

Examples (the last one is the body of a 503):

```json
{"configured":false}
{"configured":true,"phase":"unconfirmed"}
{"configured":true,"phase":"stale","updated_at_ms":1800000000000}
{"configured":true,"phase":"running","updated_at_ms":1800000000000,"status":"normal","inspector":"up","refusals":"active","last_at_ms":1799999995000,"last_result":"success","waiting":0,"failed":0,"dropped":0}
{"error":"unavailable"}
```

## IP Reputation

`GET /api/reputation` (viewer or above, API tokens allowed) shows which reputation list the store has chosen and which list the proxy uses (see "IP Reputation" under "Access Control and Rate Limits" in the [operator reference](operator-reference.md)). The admin process only reads the reputation store, and asks the proxy for its state through the control socket. It does not write the store, does not take its lock, and does not import or fetch a list. There is no API to do that: run `tukuyomi-proxy reputation import` or `reputation fetch` on the host of the proxy.

- The store is the `reputation_store.dir` that the admin process had when it started. After you change `reputation_store`, restart the admin process as well as the proxy. (`GET /api/config` rereads the configuration file at every request, but it shows `dir` only as `true`, without the path.)
- The admin process, the proxy, and the commands that write the store must run as the same OS user: the store is checked for its owner (the directory 0700, the files 0600, as in the operator reference).
- To give the numbers, the admin process reads the chosen list whole and checks it as the proxy does when it uses it. It does this for one request at a time: a request that comes while another one is reading gets 503.
- The responses are as follows.
  - The configuration has no `reputation_store`: 200 `{"configured":false}`. Neither the store nor the proxy is looked at.
  - The store is read, and the proxy is asked: 200 `{"configured":true,"current":...,"proxy":...}` (the keys are in the table below).
  - The store cannot be read or is not sound (the directory is missing or has the wrong owner or permissions, `current` is broken, the list that `current` names is missing or does not match its record, a list is there and `current` is not, the list is not a list, or another request is reading): 503 `{"error":"unavailable"}`. The response does not say why and does not show a path.

| Key | Content |
|---|---|
| `configured` | `true` |
| `current` | `null` while nothing has ever been put in the store (a normal state, with 200). Otherwise an object with the keys below, which tell the list that the store has chosen |
| `current.sha256` | The SHA-256 of the chosen list (64 lowercase hexadecimal digits) |
| `current.checked_at_ms` | The time of the record `current` of the store (UNIX time in milliseconds): the last time that a command said that this list is the chosen one. `import` and `fetch` set it also for the same list as before. `null` if the time is before 1970 |
| `current.age_ms` | The milliseconds since `checked_at_ms`. `null` if the clock is before it |
| `current.stale` | Whether the age is `max_age_ms` or more (compared before it is rounded to milliseconds). `null` when `age_ms` is `null` |
| `current.ipv4_ranges`, `current.ipv6_ranges` | The ranges of the chosen list after merging (0 to 100000 each, and 1 to 100000 together) |
| `current.allowed` | The number of allow lines (lines that start with `!`) that the list had and that were left out (0 to 99999: the allow lines count in the limit of 100000 entries, and the list needs at least one address to refuse) |
| `proxy` | `null` when the state of the proxy is not known: the proxy cannot be reached, is of an earlier build, has no `reputation_store`, or answers with something that is not a state. Otherwise an object with the keys below |
| `proxy.enabled` | Whether `reputation` is on in the configuration in force, or in any host policy of it |
| `proxy.applied` | The SHA-256 of the list that the proxy uses. `null` means that the proxy answered and uses no list. It is given also while `enabled` is `false` |
| `proxy.age_ms`, `proxy.stale` | The age of that list, and whether it is old, as for `current`, and of the same list as `applied`. Both are `null` when `applied` is `null`, and when the clock is before the time |

- `current` is the list that the store has chosen, and `proxy.applied` is the list that the proxy uses. The proxy takes up a chosen list by itself within about a second, so the two can differ for a moment after a command. They differ for longer if the proxy refuses the list (see "When the List Is Old or Broken" in the operator reference). If the proxy cannot be reached, `proxy` is `null` and the two cannot be compared. The numbers of ranges are those of the chosen list, not of the loaded one.
- `current` and `proxy` are read at two moments, and are not one state.
- The age counts from the time that the list was last imported or fetched, not from the time that the provider made it. The API does not tell when a fetch was last tried or whether it failed. Look at the journal of the service (see "When a Fetch Fails" in the operator reference).
- A list that is old does not stop the refusals, and `enabled` that is `false` does not hide the list.

Examples (the last one is the body of a 503):

```json
{"configured":false}
{"configured":true,"current":null,"proxy":{"enabled":true,"applied":null,"age_ms":null,"stale":null}}
{"configured":true,"current":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","checked_at_ms":1797105600000,"age_ms":3600000,"stale":false,"ipv4_ranges":3421,"ipv6_ranges":18,"allowed":2},"proxy":{"enabled":true,"applied":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","age_ms":3600000,"stale":false}}
{"error":"unavailable"}
```

### Fetching and Importing a List

`POST /api/reputation/fetch`, `POST /api/reputation/import`, and `GET /api/reputation/run` (operator or above, API tokens allowed) fetch a list and import one through the socket unit that `admin.reputation_socket` names, whose command is `reputation serve` (see "Socket Units for the Admin Screen" in the [build and deployment guide](../build/binary-deployment.md), and "From the Admin Screen" under "IP Reputation" in the [operator reference](operator-reference.md)). The admin process has no URL, fetches nothing, and does not write the store.

- `POST /api/reputation/fetch` has no body (400 if there is one). It is 409 for a configuration without `reputation_store`, without its `feed`, or without `reputation_socket`; 429 if a fetch was started less than a minute ago (no line is written; it is the only limit of the admin process on a fetch that failed); 409 for a run under way; 503 if the `reputation-fetch` line cannot be written, and the unit is not asked.
- `POST /api/reputation/import` has the body `{"list", "force"?}`. `list` is the list as text (1 byte to 8 MiB; 400 for an empty list and 413 for a longer one), and `force` is `false` when it is left out. The body of the request may be 12 MiB. The list is checked against the chosen list by the command unless `force` is `true`. The other refusals are as for a fetch (but for 429).
- Both are answered 202 `{"run"}` when the run has started. `GET /api/reputation/run` is 200 `{"fetch", "import", "run"}`: whether a fetch can be asked for (the configuration has the store, its `feed`, and the socket), whether an import can, and the last run, in the form of "Issuing the Certificates of a Version" above (`kind` is `fetch` or `import`; `target` is the SHA-256 of an imported list, or `null`). A list that the command refuses for being far from the chosen list ends with the result `failed`, and the line `reputation import: the reputation list differs too much from the current list`.
- The command refuses a fetch when the chosen list was put in less than 10 minutes before, and the screen disables the button then.

## Admin Screens

The admin screens are served by the admin process. Open `https://admin.example.com/` (`admin.origin`) in a browser.

- The files are in `proxy/admin-ui/`, and are built into the executable. The admin process and the admin screens are always the same version. The admin process serves the screens without reading any HTML, CSS, or JavaScript file of the host.
- The only paths that it serves are `GET /` (the page) and `GET /ui/<ui-version>/<name>` (a style sheet, an icon, and 57 scripts, 59 files in all). A script's name is its path under `proxy/admin-ui/js/` (`js/app.js` is `/ui/<ui-version>/app.js`, and `js/waf/waf.js` is `/ui/<ui-version>/waf/waf.js`). No session is needed (the files contain no secret).
- `<ui-version>` in the path is 16 lowercase hexadecimal digits derived from the names and contents of the 59 files (the first 16 digits of the SHA-256 of a list of each file's name and SHA-256). It is computed once, at the first request for the page or a file, and the page is served with `/ui/` in it replaced by `/ui/<ui-version>/`. As long as the files' contents do not change, `<ui-version>` does not change either.
- `/ui/<name>` without `<ui-version>`, a path with a different `<ui-version>`, and a name that is not one of the 59 all fall through to the API table and get 404. A method other than `GET` and `HEAD` on the page or on the files under `<ui-version>` gets 405 (`Allow: GET, HEAD`).
- The response headers for the page and the files:

| Header | Value |
|---|---|
| `Cache-Control` | The page is `no-store`. The files under `<ui-version>` are `public, max-age=31536000, immutable` |
| `X-Content-Type-Options` | `nosniff` |
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'` |
| `Referrer-Policy` | `same-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Permissions-Policy` | `accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` |

- The page is loaded every time, and refers to the files by the current `<ui-version>` path. The files under `<ui-version>` never change, so the browser uses its cache for up to a year. When you restart the admin process with an executable whose screen files have changed, `<ui-version>` changes, and only then does the browser load the files from the new path.
- The screens' scripts cannot create markup from a string (Trusted Types). The screens can do nothing except load their own scripts, styles, and icons, and call their own API.
- `Referrer-Policy` is `no-referrer` for API responses, and `same-origin` for the screens' files.

Language and storage:

- The languages are Japanese and English. The screens use the saved language if there is one, otherwise the browser language (Japanese if it starts with `ja`, English if it starts with `en`), and English if it is neither. You can switch the language in the bar at the top of the screen.
- The theme (Auto, Light, Dark) and how times are shown (Local or UTC) can also be chosen in the bar at the top of the screen. The screens save only these three things in browser storage (`localStorage`): the language, the theme, and how times are shown. The password, verification code, recovery codes, API token, CSRF token, two-factor authentication secret, managed configuration draft (see "Drafts" below), and rule generation draft (see "Edit rules screen" below) are all kept only in the screen's memory. Those that are returned only once (the recovery codes, an API token, a secret that is being set up) are also discarded when you leave the screen, except that if the response confirming the two-factor setup arrives after you have left the screen, its recovery codes are kept until the next screen shows them. All of these are discarded at logout and when the session ends. They are not put in the URL or the history either.
- When you switch the language, the theme, or how times are shown, the screen is not redrawn; only the text is replaced. The text you entered, the files you selected, and the filters stay as they are.
- The two-factor authentication QR code is drawn within the screen (nothing is sent outside).

Which screens you can use depends on the role. The menu arranges the screens in 7 groups (the "Menu" column of the table below), and shows only the screens that the role can use.

| Menu | Screen | Role | Content |
|---|---|---|---|
| (no name) | Overview | viewer or above | It shows the proxy's numbers (five: "Requests", "Blocked", "Refused by policy", "Upstream failures", and "Config reloads", with the time since start shown under "Requests"; for what they mean, see `GET /api/status` under "Listing and Contents" above), the proxy's state (whether all engines are ready, and whether a generation switch is in progress), the state of each engine's generations, and the SHA-256 of the current configuration file. Each engine's panel shows the engine name (with the badge "Default" for the default engine), the inspection kernel's phase, the chosen generation, the running generation, the mode, the rollback target, and a message about what the two generations are doing. For an engine that has a chosen generation but is not running in the proxy, it shows the badge "Not running" and a message that says to start the engine on the Rule generations screen ("This engine has a chosen generation but is not running in the proxy. Press 'Start the engine' on the Rule generations screen."). An engine that has neither a chosen generation nor a running generation, and is not the default engine, is not shown. When no switch is in progress but the two generations differ for any engine, or when a generation is chosen but that engine is not running, a warning is shown in the bar at the top of the screen. While a switch is in progress, the engine panels say that the generations differ because a switch is in progress. The cards "IP reputation" and "Notifications" are shown as usual. When the managed configuration is used, the "Managed configuration" panel shows the selected version and the running version, and "Matching" or "Different" for the two ("Applying" while an apply job is running), and the link "Open the Configuration versions screen". Below the panels, the card "IP reputation" reads `GET /api/reputation` when the screen is opened and when it is read again, and at no other time (see "IP Reputation" above). It is read apart from the proxy's numbers, so it is shown also when those could not be read. For an operator or above, the card also reads `GET /api/reputation/run`, and has the buttons "Fetch the list" and "Import the list" (a box to paste a list or choose a file, and a confirmation) when the configuration names `admin.reputation_socket`, and the commands to run on the host when it does not. It shows the last run (the result, who asked and when, and the lines of the command), and updates it every 2 seconds until it ends. A list that the command refused for being far from the chosen list can be put in as it is with "Import it as it is, after checking" (`force`), after a second confirmation, from the text that is still in the box. The fetch is disabled for 10 minutes after a list was put in. When the configuration the admin process started with has no `reputation_store`, it is one line that says so, and that using IP reputation needs `reputation_store` in the configuration file and a restart of the proxy and the admin process. Otherwise it has a badge (Enabled, Disabled, Status unknown, or Cannot be read), notices, and these rows: the SHA-256 of the selected list and of the loaded list (the first 12 digits and `…`, which can be copied in full; the badge "Same as the selected list" when they are the same, and "Not loaded" or "None selected" when there is none), the numbers of IPv4 and IPv6 ranges and of allow lines (values of the selected list), when the selection was last confirmed (the time and how long ago, with the badge "Out of date" when it is old), and, whenever a list is loaded, how long ago the loaded list was last confirmed. "Enabled" means that the configuration in force enables IP reputation globally or for at least one host. A notice appears when IP reputation is enabled and no list is loaded (it refuses nothing then), when the selected list is not loaded yet, when the selected list and the loaded list differ, when the store has no selected list while the proxy still has one loaded, when the loaded list is old, and when the proxy's state cannot be confirmed. When IP reputation is disabled, it says that the list refuses nothing. When the state cannot be read (503), the card says so and asks you to reload the screen and, if it continues, to check the place that keeps the lists on the host of the admin process. The card has no button to fetch or import a list, and it shows nothing about where the list is fetched from or whether a fetch has been tried. <br> The card "Notifications" reads `GET /api/notifications` when the screen is opened and when it is read again (see "Notifications" above). When the configuration has no `notifications`, it is one line that says so. Otherwise it shows the phase of the notification process (Running, Stopping, Stopped, Not confirmed, Not updating, or Cannot be read), the last update, what it observes of the proxy, the state of the inspection (the item "Inspector": Running or Unavailable; Unavailable can be a part of the engines only), the refusals (Low, High, or Very high), the last delivery and its result, and the numbers Waiting, Failed, and Dropped. The inspector and the refusals have a value only while the proxy is observed as normal (otherwise a dash). A state that is Not updating shows only the time of the last update, and a state that is Stopped says that the values are those from when it stopped. The card has no button: it says how to send a test (`tukuyomi-proxy notify test <config>` on the host of the proxy, with the absolute path of the configuration file as `<config>`), except when the state cannot be read ("Cannot be read", the case of the 503 above) |
| WAF | Rule generations | viewer or above | It shows the list of generations and each generation's details (files, load order, bypass routes). An operator or above can choose, switch the proxy, start the engine, and remove, for each engine of the generation. The buttons are "Switch to this generation" ("Switch" in a row of the list) for choosing, "Apply to the proxy" for switching when the proxy has not caught up with the chosen generation, and "Start the engine" for starting an engine that has a chosen generation but is not running in the proxy. When a generation's manifest cannot be read, so its engine is not known, the buttons for choosing and starting are not shown. The chosen generation, the running generation, and the rollback target of any engine cannot be removed. An operator or above can also show the content of a file (the "Content" column of the table of files; a viewer has no such column, and the screen does not call the API that reads a file), create the draft of an edit with "Create a draft from this generation" (see "Edit rules screen" below), and upgrade the CRS with "Upgrade the CRS". A generation that is not chosen, not running, and not the rollback target of any engine has the badge "Unused", when the proxy has told what it runs |
| WAF | Rule import | operator or above | Select files in the browser and import them, specifying the inspection engine (Coraza or ModSecurity; the initial value is the default engine, and Coraza if it is not known), whether to use the CRS and which files not to use, the bypass routes, and detect only. Write the bypass routes one per line, as a host (optional) and a path. The description says "Requests to the admin screens are inspected by the default engine when the configuration file has managed, and by the engine of the upstream that forwards to the admin process when it does not. If an import request is blocked by inspection, put a bypass route in a generation of that engine." The action is always `bypass`, and `routes` in the body sent is JSON of the same form as a `--routes` file. A line with only a host is shown as an error, and an empty line is not sent. The rule files that are read before the CRS are chosen in "Rules read before the CRS". They are loaded after `crs/crs-setup.conf` and before the rules of the CRS, as `--rules-before` does, and they need the CRS: without the CRS the screen says so, and the import is not sent. The browser also checks the limits. If the trial is blocked, you can use "Accept the block and import" after a confirmation. Changing the form takes that offer away; if you change it while the import is being sent, the screen says that the block cannot be accepted, and you press "Import" again. The new generation is not chosen |
| WAF | Edit rules | operator or above | It edits the draft of a rule generation and saves it as a new generation (see "Edit rules screen" below). In the menu it comes after Rule import. When there is no draft, it says so and links to the Rule generations screen |
| WAF | Switch history | viewer or above | It shows the switch history (newest first, up to 200; the screen says so too; the "Engine" column shows "—" for old lines that have no `engine`) and each engine's rollback target. An operator or above can roll back ("Roll back") for each engine that has a rollback target |
| Logs | Access log | viewer or above | It searches the logs by conditions. The "Engine" condition (Any, Coraza, ModSecurity) narrows the logs to those that engine inspected. Text that came from a request is shown as it is, in the `%XX` form. For a log that has a request ID, pressing the row's content (the method, host, and path, and so on) opens its details. The request ID appears in the `title` attribute of the content, and in "All fields" and "JSON" in the details. A log without a request ID (such as a connection log or a `line` log of the proxy) opens with "Open" on the row. An opened log first shows the main points (the `class`, `status`, and `reason` of the result, the rule, `score`, the time, the client, the method, host, and path, the generation, and the engine), with "All fields" and "JSON" collapsed below them. In "All fields", if you select "Also show the URL-decoded text", the decoded text is also shown |
| Logs | Log search (database) | operator or above | It searches the log table in the DB (see "Reading Logs in the DB" above) over a range of up to 31 days. "Start" and "End" are written in UTC, and the buttons ("Last hour", "Last 24 hours", "Last 7 days", "Last 31 days") fill them in. The other conditions are those of the Access log screen. The start is needed, except for a search by request ID alone, and the screen checks the range before it asks (the API checks it again). It does not search until you press "Search" (or open an address that has a range). It shows the logs in the form of the Access log screen, and the details of a log open with the button of its row. When the search stops before the range ends, the screen says how far it went back ("The search went back to …"), also when it found no log, and "Next" searches further from there; "Previous" goes back to the newer ones that were loaded. At the end it says that the whole range was searched. It also shows the time of the newest log in the DB, and says that newer logs are on the Access log screen. A failure is shown with its sentence, and a statement that took too long also says to make the range shorter. Without `records.search`, the screen says that the search is not configured (404) |
| Logs | Possible false positives | viewer or above | It counts the requests that a rule judged from one response of `GET /api/records?ruled=true`, and shows the candidates (the number of requests for each host, path, method, and rule ID). An operator or above can make an exclusion from a candidate and add it to the draft in "Edit rules" (see "Possible false positives screen" below) |
| Logs | Audit log | operator or above | It shows the newest 200 lines (newest first; the screen says so too). When the request ID is in the form that the proxy and the admin process generate, you can open the Access log screen from that ID |
| Proxy | Upstream status | viewer or above | It shows each upstream of the running configuration with its load balancing method, its number of servers and of usable servers, and its requests in progress, and, for one upstream, the state of each server: its weight and the override of it, whether it is usable, draining, unhealthy, or excluded, its failures against its limit, and its requests in progress. An operator or above can also drain a server, override its weight, and clear its failure counts (see "Upstream Status" above and "Upstream status screen" below) |
| Proxy | Sites | operator or above | It lists and edits the sites in the managed configuration draft (name, hosts, certificate; the certificate is either certificate chain and private key files, or ACME). The list and the editing panel show the expiry, the state, and the host names of the certificate in the managed store (see "Certificate Information" above) |
| Proxy | Upstreams | operator or above | It edits the draft's default upstream, and lists and edits the upstreams (engine, load balancing method, servers, health check, sticky sessions, TLS, and CA file; see "Upstreams screen" below). The engine is one of "Default engine (Coraza)" (the parentheses hold the default engine's name), "Coraza", and "ModSecurity". The help for the choices points to "ModSecurity Generations" in the [operator reference](operator-reference.md). The list's "Engine" column shows the engine that inspects ("(default engine)" is added for an upstream that follows the default engine). Before saving, a notice is shown when the chosen engine has no chosen generation, is not running in the proxy, or is starting, or when the ModSecurity inspector process is not in `kernel.engines` in the configuration file |
| Proxy | Routes | operator or above | It lists and edits the draft's routes (host, path or a regular expression for it, priority, upstream; and, in the collapsed part, access control, streaming responses, and rewrite; see "Routes screen" below). It loads up to 1024 routes |
| Policy | Access control and rate limits | operator or above | It lists and edits the draft's global access control and rate limits, its global WAF detection headers, IP reputation, block response, and upstream error response settings, and its host policies (see "Host policy screen" below) |
| Configuration | Configuration versions | viewer or above | It shows the selected version and the running version, the proxy's state, the state of the apply, and the list of versions (see "Managed configuration screens" below). An operator or above can show the contents of a version (JSON and certificates), apply by name, remove, and make a draft. The selected version, the running version, and the rollback target cannot be removed |
| Configuration | Configuration history | viewer or above | It shows the configuration history (newest first, up to 200; the screen says so too) and the rollback target. A line where the configuration file differs before and after the apply shows "Changed". An operator or above can roll back ("Roll back to the previous version") |
| Configuration | Configuration file | operator or above | It shows the current values in the configuration file (see "Configuration File Values" above). The values cannot be changed here. Paths are not shown: it shows true if a path is written, and "—" if not. It shows a comparison with the running proxy ("Matching" or "Different (waiting for reload)") |
| Admin | Account | viewer or above | Changing the password, setting up and disabling two-factor authentication, and creating and removing API tokens |
| Admin | Users | owner | Listing and creating users, changing roles, disabling and enabling users, resetting passwords and two-factor authentication, and listing and removing everyone's API tokens |

- When the Overview cannot get the numbers from the proxy, it shows "—" and a short word in place of the numbers, so that they are not mistaken for 0. The reason is shown only once, in the proxy panel, and is one of these: the proxy cannot be reached (`reachable` is `false`), the proxy is busy (`proxy` is `null`), or that proxy does not return the numbers (a proxy of an earlier version, where the value is `null`). The SHA-256 of the configuration file is treated the same way.
- The per-engine display shows these notices.
  - When the default engine differs between the admin process and the proxy (when only one of them was restarted), the "Default" badge is not shown, and "The admin process and the proxy have different default engines. Restart both to make them the same." is shown on the Overview, Rule import, and Upstreams screens.
  - For a proxy of an earlier version (one that does not return `engines`), "This proxy does not report the state of its engines. Use the same build for the admin process and the proxy." is shown on the Overview, Rule generations, and Switch history screens, and the buttons for choosing a generation, applying to the proxy, starting an engine, and rolling back are not shown (see "Version Updates" in the [operator reference](operator-reference.md)).
- Choosing, rolling back, and removing a generation show a confirmation first. The confirmation puts the generation "Now" and the generation "After the switch" ("After the rollback" for a rollback, "After deletion" for a removal) side by side in a table of the fingerprint (first 12 digits), the mode, the engine, and the number of bypass routes, with the values that change in bold. For choosing, "Now" is the chosen generation and "After the switch" is the generation to choose, and if the proxy is using a generation different from the chosen one, that generation is also shown. For a rollback, "After the rollback" is the rollback target, and for a removal, "After deletion" is "Gone" for every item. An unknown value is shown as "—". The confirmation for an engine that is not running in the proxy (including the first choice when the engine has no chosen generation, starting with the chosen generation, and a rollback) also says that the engine will be started, and adds "This engine also starts when the proxy is restarted. If it fails while it runs, the whole proxy stops. When you no longer use it, clear its choice with the rules deactivate command." (see "Chosen Generation per Engine" in the [operator reference](operator-reference.md)). An import is sent without a confirmation; a confirmation is shown only when you accept the trial's block and import again. Saving a draft and upgrading the CRS show a confirmation first (see "Edit rules screen" below). While one of these is running, no other change can be started.
- When the result is not known (a 502 or 504 whose body has no `result`, or a dropped connection), the screen reads again and shows: for a choice or a rollback, the state and the history of the engine that the switch was for; for an import, a saving of a draft, and an upgrade of the CRS, the newest three generations in the list; for a removal, the list of generations. When a managed configuration change was sent and it is not known whether the change started, the screen reads the state again and shows it as "Result unknown".
- The screens never refresh by themselves on a timer. The exception is the managed configuration's apply job: until it ends, the screen reads `GET /api/managed/job` 1 second after the previous response to check the state. If it cannot read a response 3 times in a row, or when the longest time an apply job may take has passed, it stops checking and says so. While it checks, every request counts as using the session, so the session does not end through `admin.session_idle_ms` (it does end through `admin.session_total_ms`). When you use the screens through the proxy and logs are not kept with `security`, each check adds one line to the proxy's log. When you change something from a screen, the related displays are read again. To get the latest data, use "Reload" (the Rule import and Edit rules screens do not have it).
- In a list table, pressing the name of a sortable column sorts by that column (each press switches between ascending and descending, and rows with no value come last). Typing words in the field above the table narrows it to the rows whose visible cell text contains all the words (words are separated by spaces, and case is ignored; the column of operation buttons is not searched). Rows are split into pages of 50, and you move between them with "Previous" and "Next". Sorting and narrowing apply only to the rows that the screen has loaded. Some small tables, such as a generation's bypass route table, have no field for narrowing.
- The Access log screen shows one `GET /api/records` response (up to 500 lines) in pages of 50 lines. If the response has a continuation (`next`), "Next" on the last page loads the older logs that follow. "Previous" on the first page goes back to the newer ones that were loaded before. The position to continue from is not put in the URL, so if you open the URL again, it loads from the start.
- The part of the URL after `#` identifies the screen. It is `#/<screen>` (`overview`, `generations`, `import`, `edit`, `history`, `records`, `search`, `candidates`, `audit`, `upstream-state`, `sites`, `upstreams`, `routes`, `policy`, `managed`, `managed-history`, `config`, `account`, `users`); in addition, a generation's details are `#/generations/<fingerprint>`, a rule generation's draft is `#/edit/<fingerprint>`, a version's contents are `#/managed/<version>`, a single log is `#/records/<id>`, a log search is `#/records?<key>=<value>` (the condition names are the same as for `GET /api/records`, except for the position to continue from and `ruled`), a search in the DB is `#/search?<key>=<value>` (the same conditions with `from` and `to`; the position to continue from is not in the address), a search of possible false positives is `#/candidates?<key>=<value>` (the conditions are `engine`, `generation`, `from`, and `to`), the servers of an upstream are `#/upstream-state/<name>`, and a page of either list of the Upstream status screen is `?page=<n>` (from 0, as in the API). Every move is added to the browser history, so the browser's back and forward buttons work. Opening the URL again shows the same screen.
- The values in the URL are checked for form before they are used. A value in the wrong form, a condition that the screen does not recognize, and extra parts are not used and are removed from the URL, and "Removed the invalid parts of the address." is shown. An unknown screen, or a screen that the role cannot use, opens the Overview. For a single log that is not among the loaded rows, the screen searches for it by that request ID, and if it is not found, says so.
- Times are shown in one form at a time. By default they are local times (in the form `2026-11-04 16:33:56 (JST)`; the parentheses hold the short name of the time zone that the browser returns, such as `JST` or `GMT+8`), and "Time" in the bar at the top of the screen switches them to UTC (`(UTC)`). In a table, the time zone name appears once, in the column name (`Time (JST)` and so on), not in the cells. Only a time in a different time zone from the column name (because of summer time, for example) also has the time zone in its cell. The other form of each time appears in its `title` attribute (the text shown when you hold the pointer over it). The log search's `from` and `to` are always written in RFC 3339 in UTC (ending in `Z`), whichever form is selected.
- After login, while the session is waiting for a password change or for two-factor setup, only that screen is shown.
- The screens call the admin API with the browser's `fetch`, and replace the message in an API response (`error`) with a message in the selected language.
- For a failure whose response has no `error` message (a 403 for a request that a proxy in front blocked by a rule, a 502 where the proxy could not connect to the admin process, and so on), the screen shows the request ID from the response's `X-Request-ID` after the failure message. Searching the Access log screen for that ID finds the rule that blocked the request and so on (see "CRS Tuning for the Admin Host" above). The ID is shown only when it is in the form that the proxy and the admin process generate.

Managed configuration screens:

- When the admin process was started without the managed configuration, the Configuration versions screen and the editing screens show what the managed configuration can do and an outline of the steps to start using it. The steps follow "Moving to the Managed Configuration" in the [operator reference](operator-reference.md).
- The Configuration versions screen shows the selected version, the running version, and the state of the proxy ("Reachable", "Unreachable", "Proxy busy", "Not using the managed configuration", "Reloading"). When the two versions differ, it shows a notice and, to an operator or above, two operations: "Apply the selected version again" and "Select the running version". The former switches the proxy to the selected version, and the latter applies the running version by name and makes it the selected version.
- When the configuration file differs from what the running proxy has read (`sha256` of `GET /api/config` differs from `proxy.config` of `/api/status`), the screen says so. If you apply from this screen, the configuration file's changes are also applied. If the configuration file has an error, or has a setting key that cannot change while running with another value (`reputation_store`, for example), the apply is refused.
- "Apply this version", "Apply the selected version again", "Select the running version", "Roll back to the previous version", and "Remove this version" show a confirmation first. The confirmation puts the version "Now" and the version "After applying" ("After removal" for a removal) side by side in a table showing the number of sites, the number of upstreams, the number of upstreams for each engine ("Coraza upstreams" and "ModSecurity upstreams"; when the default engine is not known, one row "Upstreams that name an engine"), the number of routes, the default upstream, the global access control, the global rate limit, the global WAF detection headers ("Enabled", "Disabled", or "Disabled (default)" when the setting is not written), the global block response and the global upstream error response ("Set", "Not set", or "—" when the value cannot be read; "Gone" in the "After removal" column), the global IP reputation (shown in the same way as the WAF detection headers), and the number of host policies, and for "Apply this version", "Apply the selected version again", "Select the running version", "Roll back to the previous version", and "Save and apply" (not for "Remove this version") it also shows "Applying resets the upstreams' failure counts. A server that is marked as failed stays marked if it has the same address in the same upstream, with the same failure limit, fail timeout, and TLS." and "A server that is unhealthy by its health check stays unhealthy if it has the same address in the same upstream, and the upstream has the same health check and TLS. Otherwise it starts again as not checked yet, and can be chosen until it is checked." For "Apply this version", "Apply the selected version again", "Select the running version", and "Roll back to the previous version", if an engine is running a detect-only generation and the version after the apply has an upstream for that engine, the badge "Currently detect-only" is added to the "After applying" value.
- The editing screens have "Save without applying" next to "Save and apply": it runs the check, shows a confirmation that says that the version is not applied, and sends `POST /api/managed/save`. The draft stays as it is, and the screen says that the version was saved and has a link to open it.
- The contents of a version (below) have the part "Issue certificates" for a version that has a site with ACME. With `acme_socket` it has the button "Issue the certificates" (after a confirmation that says that the DNS must already point to this proxy and that a host that the CA found wrong 3 times in an hour waits), and shows the last run of that version (the result, who asked and when, and the lines of the command) and updates it every 2 seconds until it ends; the table of the certificates is read again then. Without `acme_socket` it shows the command `tukuyomi-proxy acme renew <config> <version>`.
- When you send a change, "Applying" is shown until the apply job ends, and then the screen shows the result ("Applied", "Refused", "Busy", and so on), what happened, and what to do next. When the proxy refused the apply with `fixed`, it shows "A setting key that cannot change while the proxy runs was changed, or an upstream's engine is not running in the proxy." and the next step ("If the engine is not running, start it on the Rule generations screen, then apply again. Otherwise, restore that setting key in the configuration file, or restart the proxy."). When the `at` of a 409 from apply by name or rollback is `upstreams.<name>.engine`, the upstream's name is added before the refusal message, as in "Upstream app:".
- The contents of a version (`#/managed/<version>`) can be opened only by an operator or above. The contents may include secrets, so they are kept in the screen's memory only while they are open. For a version that is not the selected one, "Create a draft from this version" creates a draft from it.

Drafts:

- The four screens (Sites, Upstreams, Routes, and Access control and rate limits) share one draft of the managed configuration. The draft is made from the selected version (it can also be made from another version, on that version's contents screen). A change made here has no effect until you press "Save and apply".
- The draft exists only in this page's memory. It is not put in browser storage, the URL, or the history. It is lost when you log out, when the session ends after a period with no activity, and when you close the tab. If you try to leave the page with a draft that has changes, the browser shows a confirmation.
- While you type into the draft, `GET /api/session` is sent at most once every 30 seconds to extend the session (typing counts as using the session).
- The bar at the top of the screen shows the base version and "Changed" or "No changes". "Changed" appears only when the version that would be made from the draft differs from the base version. A draft that you edited and then changed back shows "No changes". A draft with an input format error shows "Changed".
- "Check" in the bar sends `POST /api/managed/check` and, if it is refused, shows the error in its field (see `at` in "Response Format" below). "Save and apply" runs the check, shows a confirmation, and then sends `POST /api/managed/apply`. A draft with "No changes" cannot be saved (the check says "This is the same as the base version: nothing has changed.").
- The "Save and apply" confirmation lists the changes to save (adding, removing, and changing upstreams, the default upstream, access control, rate limits, WAF detection headers, the block response, the upstream error response, IP reputation, host policies, sites, and routes), each as the kind of change and the name of what changed (up to 20 lines, and the rest as a count), without the values (because a rewrite can hold a secret). The comparison table above shows the values of some settings before and after, such as the global WAF detection headers. A change of an upstream's engine (only for upstreams that are in both versions) is listed as "Upstream engine", and adding or removing only the engine setting while the inspecting engine stays the same is listed as "Upstream engine setting". When some upstreams are inspected by an engine whose chosen generation is detect-only, it shows "Upstreams inspected by an engine whose generation is detect-only: {n} ({names}). Requests that match a rule are not blocked." (`{n}` is the number and `{names}` are the names. Up to 20 names are shown, and the rest are shown as a count such as "3 more"). When a site needs a new ACME certificate (`{n}` is the number of such sites), it shows "Sites that need a new certificate: {n}. Their hosts cannot be reached over TLS until acme renew issues the certificate (at most a little over a day if you leave this to the renewal timer)."
- When the draft's base version is no longer the selected one (because another user or a command changed it first), the draft cannot be saved as it is.
- The certificate chain, private key, and CA PEM files are read in the browser, checked to be UTF-8 text of 1 MiB or less, and specified by the SHA-256 of the text that is sent. File contents are not shown. The SHA-256 is calculated with the browser's cryptography functions, so a file can be selected only over a secure connection (https or localhost). The bytes that were read are overwritten with 0 as soon as they have been used, but the text inside the browser is not, and stays in memory until nothing refers to it.

Possible false positives screen:

- "Possible false positives" in the "Logs" menu (`#/candidates`) summarizes the access log and lists the result. It covers the requests that a rule blocked and the requests that a rule would have blocked in detect-only mode. A viewer or above can read the list and check the original log with "View latest log entry". An operator or above can make a rule exclusion (called an exclusion below) from a candidate and add it to the draft in "Edit rules". The screen does not decide whether a request is a false positive: a large number of requests, or requests from several IP addresses, is no evidence of one. Make an exclusion only when you can reproduce the same result with a legitimate user's request. Excluding an attack lets the attack through.
- **Steps**:
  1. Check with "View latest log entry" that the latest request is a legitimate user's, and press "Create an exclusion" on its row.
  2. Choose "What to exclude" ("Entire rule", or "Argument values by name", for which you also enter the argument name), check the file that the screen builds, and press "Add to draft".
  3. "Edit rules" opens. Check the added file and the changes, and press "Run the trial and save". A new generation is made, and it is not chosen. The trial does not replay the original request.
  4. On the Rule generations screen, press "Switch to this generation" for the new generation (and "Apply to the proxy" too, if the generation is chosen but the proxy has not switched to it).
  5. Repeat the same operation, and check in the log of a new request ID that the ID of the excluded rule is no longer in `rule` or `rules`, and that the upstream responded normally. On a route whose `records` is `security`, a request that was allowed as usual is not logged. On such a route, do not conclude from a candidate count of 0 alone that the exclusion worked: check that the operation finishes normally and that no new log of a block appears for the same operation.
- **Summary**: The screen summarizes one response of `GET /api/records?ruled=true` (up to 500 log entries). You can filter it by engine, generation, and time (`from` and `to`). It does not combine the log entries of older or newer ranges with it: "Summarize older log entries" and "Back to newer log entries" move between ranges, and each range is summarized separately. The screen does not read again by itself; use "Reload". A row is one combination of engine, generation, mode, host, path, method, whether the request had an `Upgrade` header, and rule ID, and the rows are sorted by the number of requests, highest first. The "Request" column of a row of requests that had an `Upgrade` header (the log has `upgrade`) shows "Upgrade". "Client IPs" is the number of distinct `client` values, not a number of people.
- **How rule IDs are counted**: Both `rule` of the log (the rule that decided) and `rules` (the other rules that matched) are counted. When the CRS blocks by the total score, `rule` holds a rule such as 949110 that decides to block from the total, and the rules that caused the block are in `rules`. A request that matched several rules is counted in the row of each of them (the same ID counts once for a request; ModSecurity can record an ID twice). An ID of 0 or less, and the rules that cannot be excluded, are not candidates. The rules that cannot be excluded are 4000001 to 4000013, which the inspector process reserves, and 949000 to 949999, 959000 to 959999, and 980000 to 980999 of the CRS, which total the score. A request for which no excludable rule is left is shown only as a count. `rules` holds at most 16 IDs, and the row says so when some are left out.
- **Responses**: On a route with `inspect_response`, the rules that matched in a response are in `rule` and `rules` of the log, and the screen counts them like those of a request. "Entire rule" works for them: the request that is made up for the response has the host, the method, and the path that the exclusion looks at. "Argument values by name" has no effect on a rule of a response. "Try this edit" inspects the request that you pasted and not a response, so it cannot tell whether the response is let through; after you apply the exclusion, look at the log of the same operation (see "Response Inspection" in the [operator reference](operator-reference.md)).
- **When an exclusion can be made**: only for a row that meets all of these conditions. A row that does not meet them shows the reason (only whether a draft can be made, under "Generation", is shown in the panel that opens).

| Condition | Content |
|---|---|
| Log | It names the engine that inspected the request (Coraza or ModSecurity) and has a request ID, and `cut` (the names of the items that were cut at the limit; see "Request Log (`request`)" in the [operator reference](operator-reference.md)) is empty (the host, path, and method were not cut). The log has no `upgrade` (the request had no `Upgrade` header). The rule ID is one that can be a candidate |
| Generation | The log's generation (first 16 digits of the fingerprint) is the one chosen for that engine, and a draft can be made from it (see "Edit rules screen" below). If not, reproduce the same operation with the chosen generation |
| Host | Letters, digits, `-`, and `.` (no empty label and no `.` at the end; `_` and IPv6 addresses cannot be used). A port (the part after `:`) is 1 to 65535 with no leading 0. Up to 253 characters in all. It is used with the same upper and lower case as in the log |
| Path | Starts with `/`, up to 255 characters. Only letters, digits, and `/ - _ . ~` (not `//`, a segment of `.` or `..`, `%`, `;`, a space, or a quote). A trailing `/` makes a difference |
| Method | 1 to 32 uppercase letters. `CONNECT` is not allowed |
| Argument name | Only when "Argument values by name" is chosen. Letters, digits, `_`, and `-`, starting with a letter or `_`. `.` only between names (not twice in a row). Up to 128 characters. Uppercase and lowercase letters are both allowed. The log does not keep the name or value of the argument that matched, or the `msg` of the rule, so reproduce a legitimate request to find the name |

- **Adding to the draft**: Just before it adds the file, the screen reads the chosen generation again, and adds nothing in these cases:
  - The log's generation differs from the chosen generation.
  - The draft or the file to add changed during that second read.
  - The draft already has the same exclusion. Only the files added in this draft and the files whose content was opened, among those that are loaded, are compared. The screen shows the name of that file.
- When it can add the file, it adds it to the draft of the chosen generation if there is one. If the draft of another generation has changes that are not saved, it shows the same confirmation as "Create a draft from this generation". Adding an exclusion does not change the mode. A draft made from a detect-only generation becomes a generation in block mode when you clear the "Detect only (do not block)" check.
- **The exclusion file**: One exclusion is one file, `rules/fp-<number>.conf`. `<number>` is the smallest number from 4001001 to 4001999 that the draft (including the files to be deleted) does not use. It is also the ID of the rule in the file. When all are used, nothing can be added. If a rule in a file of another name uses the same ID, the trial refuses it (the error message that ModSecurity returns does not name the ID). Keep rules that you write by hand out of this range. The file is put at the end of "Rules read before the CRS" (in a generation that loads no CRS rule files, at the end of "Rules (load order)"). The first line is a comment with the target rule ID, the ID of the request it came from, and the date on which the exclusion was made (UTC); it holds no user name or IP address. The conditions are a chain of four `SecRule`, and the exclusion works only when all four hold: the `Host` is the same as the log's host, the method is the same as the log's method, there is no `Upgrade` header, and `REQUEST_URI_RAW` matches the log's path exactly (after the path comes `?` or the end). The `ctl` is put only in the last rule: Coraza runs a `ctl` as soon as the rule that has it matches, and does not wait for the rest of the chain. To remove an entire rule, use `ctl:ruleRemoveById=<ID>`, and to remove argument values, use `ctl:ruleRemoveTargetById=<ID>;ARGS:<name>`. Both work in Coraza and in ModSecurity.
- Examples: an exclusion that removes rule 941100 for `GET example.com/q`, and one that removes the values of argument `comment` of rule 942100 for `GET example.com/search`.

```text
# tukuyomi-core exclusion: rule 941100, request 0186af5443bddbd9-1, 2026-10-27
SecRule REQUEST_HEADERS:Host "@streq example.com" "id:4001001,phase:1,pass,nolog,t:none,chain"
SecRule REQUEST_METHOD "@streq GET" "t:none,chain"
SecRule &REQUEST_HEADERS:Upgrade "@eq 0" "t:none,chain"
SecRule REQUEST_URI_RAW "@rx ^/q([?]|$)" "t:none,ctl:ruleRemoveById=941100"
```

```text
# tukuyomi-core exclusion: rule 942100, request 0186af5443bddbd9-2, 2026-10-27
SecRule REQUEST_HEADERS:Host "@streq example.com" "id:4001002,phase:1,pass,nolog,t:none,chain"
SecRule REQUEST_METHOD "@streq GET" "t:none,chain"
SecRule &REQUEST_HEADERS:Upgrade "@eq 0" "t:none,chain"
SecRule REQUEST_URI_RAW "@rx ^/search([?]|$)" "t:none,ctl:ruleRemoveTargetById=942100;ARGS:comment"
```

- **Scope**: The exclusion applies to requests that have the same host, path, and method and are inspected with the generation that holds it. The host is as the log records it (case, and the presence and value of the port, make a difference), the path is as it was received (before any `rewrite` of the route; case and a trailing `/` make a difference), and the method must match exactly. Because the query cannot be used to narrow it, it also applies to requests that have a query. It applies whichever listener or upstream receives the request, and it cannot be limited to a user, a client IP, a session, TLS, or the request body.
  - "Entire rule" removes the inspection of that rule. The inspection of other rules remains, so other rules can still block or detect the request.
  - "Argument values by name" removes only the part in which that rule looks at the values of the argument of that name. The inspection of argument names, headers, and cookies, and of other rules, remains. It applies to both the query and the form data, and cannot be limited to one of them. It has no effect on a rule that does not look at arguments. A value in a JSON body is written as `json.` followed by the names, with nested names joined by `.` (for example, `json.order.name`); a JSON key that contains `.` cannot be told from nesting. The names of array elements differ by engine (`json.items.0.name` in Coraza, `json.items.array_0.name` in ModSecurity); there is no form that works in both, and none that names the elements together. Coraza treats argument names as case-insensitive (excluding `path` also excludes `Path`), and ModSecurity treats them as case-sensitive (`Path` is not excluded).
  - It does not apply to a request that has an `Upgrade` header, such as a WebSocket connection, so no exclusion can be made from a row that shows "Upgrade": the row shows the reason instead. A log written by 0.4.0 or earlier does not say whether the request had the header, and a WebSocket connection in it is logged as an ordinary `GET`. An exclusion made from such a log does not apply to the connection; it applies only to ordinary `GET` requests to the same path. The exclusion also has no effect on a rule that an operator added if that rule runs in phase 1 and is loaded before the exclusion file.
- **Undoing**: Before you save, delete the added file in "Edit rules" (a file that was added is gone once deleted). After you saved and switched, make a draft from the chosen generation, delete the file, save, and switch. To go back to an earlier generation as a whole, use a rollback. A saved exclusion stays in the generation after the CRS is upgraded; after an upgrade, check that the target ID still means the same and that the exclusion is still needed.
- There is no API only for exclusions. The browser builds the file, trying it before it is saved is `POST /api/try` (an API for any edit, with `base` and the changed files and the request to try), and saving is `POST /api/generations` (with `base` and the changed files).
- **Trying**: "Try this edit" in the panel tries the exclusion alone, as a draft of the chosen generation that is not kept (the changes of a draft that you already have are not in it), with the host, the method, and the path of the log entry. If the exclusion removes the values of one argument, the samples are put under that name. It uses the same fields as the Edit rules screen (see "Edit rules screen" below). Nothing is added to the draft by a try.

Edit rules screen:

- An operator or above makes the draft of a rule generation with "Create a draft from this generation" in the details of the generation, and the Edit rules screen (`#/edit/<fingerprint>`) edits it. "Create an exclusion" on the Possible false positives screen can also add an exclusion file to the draft of the chosen generation (see "Possible false positives screen" above). As the draft of the managed configuration does (see "Drafts" above), the draft exists only in this page's memory: it is not put in browser storage, the URL, or the history, and it is lost when you log out, when the session ends, and when you close the tab. There is one draft at a time, and if it has changes, "Create a draft from this generation" asks whether to replace it first. While you type, `GET /api/session` is sent at most once every 30 seconds. The draft cannot be made from a generation whose load order is not the form that an edit keeps (a generation made by hand, for example): the button is turned off, and the screen says why.
- The screen shows the files of the generation by the place that they are loaded at: "Rules read before the CRS", the CRS ("CRS setup (crs-setup.conf)" and the table "CRS rule files" with the state of each), "Rules read after the CRS", and "Files that are not loaded". A generation that loads none of the CRS rule files has one list, "Rules (load order)", and its CRS rule files cannot be enabled or disabled. A rule file has "Load" (its place), the buttons that move it up and down in its place, "Edit" (or "View" when the file cannot be edited), and "Delete" ("Revert" gives back a file of the base generation that was deleted; a file that was added in this draft, including an exclusion added from the Possible false positives screen, is gone once deleted and cannot be given back). A CRS rule file can only be enabled or disabled, and cannot be moved, because the CRS depends on the order of its files; the CRS data files are only counted. "Add a file" adds a file of the name that you give under `rules/`, typed or read from a file of your computer (the name of that file is used when the name is empty), in the place that you choose ("Do not load" for a data file).
- The content of one file is edited in a text area. A file that is not UTF-8 text, has a NUL, has a CR that is not followed by an LF, or is larger than 1 MiB cannot be edited. Its content is shown, except that a file that is not UTF-8 text shows only its path, size, and SHA-256. A file that you did not change is not sent, so it keeps its line ends. A file that you changed is saved with CRLF if all its lines ended with CRLF, and with LF if it mixed CRLF and LF (the screen says so). `crs-setup.conf` is edited in the same way, and the new generation keeps it as you saved it.
- "Changes" lists what the draft changes (the files added, deleted, and changed, with the lines added and dropped; the places; the CRS rule files turned on and off; the bypass routes; the mode) and shows the difference of each changed file, line by line, with the lines in a box that moves sideways. It is worked out when you open "Changes", so it says that it is out of date when you change the draft after that. A difference of more than 2,000 lines is shown as one replacement, and the screen shows at most 1,000 lines of a file and 3,000 lines in all.
- "Run the trial and save" checks the draft in the browser (the limits of the files and their sizes, the names, the bypass routes, and, for a ModSecurity generation, a CR or a last line with no line feed in a rule file that is loaded, which that engine refuses), shows a confirmation, and sends `POST /api/generations` with `base` and only what changed (see "Import" above). The confirmation lists the changes, and warns when the base generation is not the one chosen for its engine (the new generation does not have what changed in the chosen one; you can still save it), when there are fewer bypass routes, when the mode becomes blocking, when all the CRS rule files are disabled, and when the body is larger than `proxy.max_body`. The body is not sent when it is over 12 MiB. The new generation is not chosen, and the draft is discarded once the generation is made (also when the same generation already existed), unless you changed the draft while the request was going: then the draft is kept, and the result says that the new generation does not have that change. When the saving fails, the draft stays. A mistake that the browser finds is shown at the file, at the line of the bypass routes, or in the Draft panel. A refusal of the API (a 400) whose `subject` names a file of the draft or the bypass routes is shown at that file or at the bypass routes, and in the result with its message. When the trial blocks a trial request, the block can be accepted with "Accept the block and save" after a second confirmation; changing the draft takes that offer away. When no answer comes, the screen shows the newest three generations, and the draft stays.
- "Try this edit" (a button in the Draft panel, which opens a panel of its own at the bottom of the screen) sends `POST /api/try` with the body that "Run the trial and save" would send, and the request to try (see "Trying an Edit"). The host, the method, the path, and the name for the sample attacks start with the values of the log entry when the draft was made from an exclusion. Under "Content of the blocked request (optional)" you can paste the query, the headers (one `Name: value` per line), the type and the body, and the client address. The values of `Cookie`, `Authorization`, `Proxy-Authorization`, and `X-API-Key` have fields of their own that do not show what is typed, and that the browser is told not to fill in or keep; a line of one of these names, or a `Set-Cookie` line, in the headers box is refused with a hint. The lines for `Content-Length`, `Transfer-Encoding`, and `Content-Encoding`, and a `Host` line that has the value of the host, are left out, and the screen says which; a `Host` line with another value is refused. A line break that you paste into the body box becomes LF, and a `multipart/form-data` body is sent with CRLF at the end of each line. At most 63 headers are accepted (62 for `POST`, `PUT`, and `PATCH`, and 61 with a body). A draft that has a fault is not tried, and the fault is shown where it is.
- The result of a try says, for the request that you pasted, whether it passes after the edit ("With the content you pasted, no rule matches the request after this edit"), which rules still match it, that the base generation does not match it either, that a route of the generation skips its inspection, or that the proxy answers it before the rules see it. A generation that only detects is told as one where a rule matches and the request is let through, not as one that stops it. When the edit changes the mode ("Detect only"), the result says so first ("now only detects" or "now blocks"), the sentences about the request and the samples say what changed in that mode, and the line "all the samples are stopped as before" is not shown. The rules of the CRS that add up the score and decide on the block (949000 to 949999, 959000 to 959999, 980000 to 980999) and the ones that the inspector process keeps for itself (4000001 to 4000013) are shown apart, with the reason, and are never offered as something to exclude. For the sample attacks it lists the ones that no longer match a rule, the ones that newly match, and the ones that the base generation does not match, with the places they were put in (a request with no body, such as `GET`, has no form), and it says when the edit changed no result. A "passes" does not promise that the real request passes. What you paste is held only in the fields of the screen: it is not stored in the browser, not put in the address or the draft, and not written to a log; the fields of `Cookie`, `Authorization`, `Proxy-Authorization`, and `X-API-Key` are emptied when the try ends, and the other fields (the query, the headers, the body, and the client address) stay until you leave the screen, so that you can try again; "Clear what was pasted" empties them at once. When the scope (the host, the method, the path), the name of the argument, the pasted content, or the draft changes after a try, the result is cleared and the screen says so. A try does not save anything and does not change the draft.
- A saving that gets as far as the trial starts an inspector process and writes a line of the audit log, whether the trial ends well or not, and a generation that is made is not removed by itself, so look at "Changes" before you save.
- A 403 with no message of the admin process shows "The proxy or the WAF refused the request." with the request ID: check that `/api/generations` is a bypass route (see "Bypassing Inspection for the Import Route" above). The same 403 on "Try this edit" is shown as "The WAF of the proxy refused this request", and `/api/try` is the path to exclude. Before you paste a cookie or a token, make that route (the screen says so too). A 413 shows that the body exceeded `proxy.max_body`.
- The content of a file is read with `GET /api/generations/<fingerprint>/file?index=<n>`, one file at a time and only when you ask. At first, a text is shown up to 524,288 characters (to the end of a line), and "Show all" shows the rest. The result is checked against the line of the file in the details of the generation, and the screen says to reload the generation when it differs. A file that is not UTF-8 text is not shown: only its path, size, and SHA-256 are.
- "Upgrade the CRS" in the details of a generation makes a generation in which the files in `crs/rules/` are the ones in `admin.crs_dir` (see "Making a Generation from Another Generation" in the [operator reference](operator-reference.md)). The rules, `crs-setup.conf`, the bypass routes, and the mode stay as they are in the generation, and the changes in a draft are not included and the draft is not changed. The confirmation chooses the CRS rule files to turn off: at first, those that the generation had turned off and the host's CRS also has. It says how many rule files the host's CRS has that the generation does not have (they are enabled in the new generation), and how many files that the generation had turned off the host's CRS does not have. When `crs-setup.conf` in `admin.crs_dir` differs from the one of the generation, the result says that it was not used. The button is turned off when `admin.crs_dir` is not set, when the status cannot be read, and when the generation loads no CRS rule file or has no `crs-setup.conf`.

Upstreams screen:

- In the editing panel, "Load balancing method" is one of "Weighted round robin", "Least connections", and "Hash". Least connections writes `least_conn` as `balance`, and Hash writes `hash`. Weighted round robin does not write `balance` (it behaves like an upstream that has no `balance`), except that an upstream whose version writes `"balance": "round_robin"` keeps that.
- When you choose "Hash", "Hash key" appears. Choose "Client IP address", "Header", or "Cookie"; the choice is written to `hash_policy` as `client_ip`, `header`, or `cookie`. It starts as "Choose one"; if you leave it so, "Check" shows an error at "Hash key" and sends no request. When you choose "Header" or "Cookie", "Header or cookie name" appears, and the text you enter is written as `hash_key`; if it is empty, the error is shown at that field in the same way. For "Client IP address", `hash_key` is not written.
- What you entered stays in the draft when you switch the method or the kind of key. A `hash_policy` or `hash_key` that the method or the kind of key does not use is not written to the version. When you switch the method, the refusals shown at "Load balancing method", "Hash key", and "Header or cookie name" are removed. When you switch the kind of key, the refusals at "Hash key" and "Header or cookie name" are removed.
- When the check refuses the draft, a refusal about `balance` is shown at "Load balancing method", one about `hash_policy` at "Hash key", and one about `hash_key` at "Header or cookie name".
- The "Name" column of the list marks an upstream whose method is not weighted round robin. For a hash, the kind of key and, for a header or a cookie, its name follow the mark. An upstream with weighted round robin has no mark. The field above the list also looks in the text of the marks.
- A client sets the value of a header or a cookie, so with either as the key, a client can make its requests go to a particular server. If a request has no key, the key is empty, or the key is longer than 1024 bytes, the server is chosen by weighted round robin. The help under "Hash key" says the same.
- For how each method chooses a server, how the key is read, how the next server is chosen after a failure, and how the number of requests in progress is kept across a configuration reload, see `upstreams` under "`forward`" in the [operator reference](operator-reference.md).
- In the editing panel, "Run a health check" turns the health check of the upstream on and off. While it is on, these fields are shown: "Path" (required), "Host header", "Interval (ms)", "Timeout (ms)", "Failures to mark unhealthy", "Successes to mark healthy", "Lowest success status code", and "Highest success status code". They are written to `health` as `path`, `host`, `interval_ms`, `timeout_ms`, `fails`, `passes`, and `status` (as `[lowest, highest]`). While it is off, `health` is not written, and what you entered stays in the draft.
- A field that is left empty is not written, except "Path". The setting that is left out has its default (see `upstreams` under "`forward`" in the [operator reference](operator-reference.md)); the help under each field says it. The two status code fields are written together: when only one has a value, "Check" shows an error at the one that is empty and sends no request.
- When the check refuses the draft, a refusal about `health.path`, `health.host`, `health.interval_ms`, `health.timeout_ms`, `health.fails`, or `health.passes` is shown at the field of that name, and one about `health.status` at "Lowest success status code". Writing in a field removes the refusal at it, and turning the health check off removes the refusals at all its fields.
- In the editing panel, "Use sticky sessions" turns the sticky sessions of the upstream on and off. While it is on, these fields are shown: "Cookie name", "Cookie lifetime (ms)", "Cookie path", "Cookie domain", "SameSite", and "HttpOnly". They are written to `sticky` as `cookie`, `ttl_ms`, `path`, `domain`, `same_site`, and `http_only`. While it is off, `sticky` is not written, and what you entered stays in the draft.
- A field that is left empty is not written, and the setting that is left out has its default (see `upstreams` under "`forward`" in the [operator reference](operator-reference.md)); the help under each field says it. "SameSite" is one of "Default (Lax)", "Lax", "Strict", and "None"; "Default (Lax)" does not write `same_site`, and a `same_site` that the version holds and that is none of these stays in the choice, so that the check can refuse it. "HttpOnly" is selected by default: it writes `"http_only": false` when you clear it, and writes nothing while it is selected, except that an upstream whose version writes `"http_only": true` keeps that.
- The help under "Use sticky sessions" says that the value of the cookie is signed and does not show the address of the server, and that the cookie has Secure when the request came in on a TLS listener. The help under "SameSite" says that with "None" the proxy sets the cookie only on a TLS listener. For how the cookie is made and read, when it is set again, and the conditions for Secure and `SameSite=None`, see `upstreams` under "`forward`" in the [operator reference](operator-reference.md).
- When the check refuses the draft, a refusal about `sticky.cookie`, `sticky.ttl_ms`, `sticky.path`, `sticky.domain`, or `sticky.same_site` is shown at "Cookie name", "Cookie lifetime (ms)", "Cookie path", "Cookie domain", or "SameSite". The refusal that two upstreams have the same cookie name is also shown at "Cookie name", of the upstream that the check names. Writing in a field removes the refusal at it, and turning the sticky sessions off removes the refusals at all their fields.
- The "Save and apply" confirmation lists an upstream whose method, key, health check, or sticky sessions you changed by name, as a change of that upstream, in the same way as a change of any other setting of the upstream.

Routes screen:

- The "Path" column of the list shows the route's path, or its regular expression. A route whose path is a regular expression has the mark "Regex", and a route that has a `priority` has the mark "Priority {n}" (`{n}` is the value). A route without `priority` has no such mark, and a route with `"priority": 0` shows "Priority 0". The field above the list also looks in the text of these marks.
- In the editing panel, "Path" is one line of text. When "Treat the path as a regular expression" is selected, the text is written as the route's `path_regex` and `path` is not written. When it is not selected, the text is written as `path` and `path_regex` is not written. The text stays when you switch the choice, and the help under "Path" changes with it.
- "Priority" is optional. If it is empty, `priority` is not written (0 is not written for it). Enter an integer from -1000 to 1000. The screen checks only that it is an integer of up to 4 digits; a value out of range is refused by the check, and the refusal is shown at "Priority".
- For the syntax of the regular expression, how it is matched against the path, the limits, how a route is chosen by `priority`, and how `access` applies, see `routes` under "`forward`" in the [operator reference](operator-reference.md).
- A route whose path is a regular expression cannot have access control that refuses anyone, or a path to rewrite to (an access control that refuses no one is the same as none, and can be saved). The screen does not hide or turn off those fields: the check refuses the draft and shows the refusal in the part of the access control or at "Path to rewrite to". When you change the choice of the regular expression, the refusals shown at "Path", in the part of the access control, and at "Path to rewrite to" are removed.
- A refusal of the check about a route's `path_regex` is shown at "Path", and one about `priority` at "Priority".
- "Capture" chooses the `capture` of the route: "Not set", `off`, or `judged`. With "Not set", `capture` is not written in the route, and the route follows `capture.requests` in the configuration file. The help under it says what `judged` does. When the configuration file has no `capture`, the help adds that setting `judged` needs `capture` in the configuration file. For which requests are copied and where, see "Request Capture" in the [operator reference](operator-reference.md).
- A refusal of the check about a route's `capture` is shown at "Capture". `a route capture is not off or judged` is shown as "Capture must be off or judged.", and `a route has capture judged while the file has no capture object` as "To set capture to judged, the configuration file needs capture."
- "Response inspection" chooses the `inspect_response` of the route: "Not set (off)", `off`, `block`, or `detect`. With "Not set", `inspect_response` is not written in the route, and its responses are not inspected. The help under it says what `block` and `detect` do, and that, while the route inspects, the upstream is asked for responses that are not compressed and `Range` is not sent. For what is inspected, what it costs, and what `block` does to a request that the application has already run, see "Response Inspection" in the [operator reference](operator-reference.md).
- A refusal of the check about response inspection is shown at "Response inspection". It is shown for a value that is not `off`, `block`, or `detect`; for an upstream with the engine ModSecurity; for a route that has a `stream`; for a configuration file whose `kernel.response_queue` is 0; for a server at the address of the admin process; and for a draft that does not keep the relations with `max_buffered_bytes`, `kernel.verdict_wait_ms`, and `request_total_ms` that response inspection needs (see "Relations Between Values" in the operator reference).
- The "Save and apply" confirmation names a route by its host and its path. A regular expression is written with `~` before it (for example, `app.example.com ~ ^/api/`). A path and a regular expression with the same text are different routes. A change of only the priority is listed as a change of that route.

Host policy screen:

- From top to bottom, the Access control and rate limits screen has the notice "The global settings and the per-host settings do not apply to the admin route.", the six panels "Global access control", "Global rate limit", "Global WAF detection headers", "IP reputation", "Block response", and "Upstream error response" (the third has the field "Add WAF detection headers to upstream responses", and the fourth has the field "Refuse requests from IP addresses on the reputation list"), the list of host policies with "Add a per-host setting", and the editing panel for the open host policy.
- For a host policy's setting keys, how hosts are compared, and how policies are layered, see "Host Policies (`host_policies`)" in the [operator reference](operator-reference.md).
- In the editing panel, write a name and the hosts (one per line), and, for access control and for rate limits, choose one of these three. What you entered stays in the draft when you switch between them.
  - "Inherit": the global settings also apply to this host. The rate limit is counted with the same counter as the global one.
  - "Settings for this host": the values in this panel apply in place of the global settings. The global access control is not inherited. The rate limit is counted with this host's own counter.
  - "Not used": it does not apply to this host. For access control, even a global refusal does not apply to this host.
- For the WAF detection headers, the editing panel has "Inherit", "Enabled", and "Disabled". "Inherit" uses the global value, and "Enabled" and "Disabled" set `true` and `false` for these hosts. If access control, the rate limit, the WAF detection headers, IP reputation, the block response, and the upstream error response are all "Inherit", the check refuses it, and `at` points to that host policy (`host_policies[1]`, for example).
- For IP reputation, the panel and the editing panel are as follows. The configuration file must have `reputation_store` (see "IP Reputation" in the [operator reference](operator-reference.md)); the screens only choose whether to use it. They do not import or fetch a list and do not show it (the Overview screen shows its state). If the configuration file has no `reputation_store`, the screen says so, and that it must be written in the configuration file and the proxy and the admin process restarted.
  - The panel "IP reputation" has one field, "Refuse requests from IP addresses on the reputation list". It says that the list is imported with `tukuyomi-proxy reputation import` or fetched with `tukuyomi-proxy reputation fetch`, that the paths of the URL file and the CA file (the `feed` of `reputation_store`), `exempt_cidrs`, and `reputation_store` are written in the configuration file, that the check comes after the access control and before the rate limit, and that nothing is refused until a list is loaded (the state is on the Overview screen). The editing panel says the last of these too.
  - The editing panel has "Inherit", "Enabled", and "Disabled" under "IP reputation", in the same way as the WAF detection headers. The list has a column for it.
- For the block response and the upstream error response, the editing panel has the same three choices as access control. "Inherit" uses the global body, "Settings for this host" returns only the body of this panel (the global body is not inherited), and "Not used" returns no body for this host. You choose the type under "Content type" (HTML (text/html), Plain text (text/plain), or JSON (application/json)) and write the body. The number of bytes is shown under the field, and when the body has exactly one `::REQUEST_ID::`, so is the number with the longest request ID. The screen checks the length of the body, the number of `::REQUEST_ID::`, and the JSON syntax itself, and shows an error at the field without sending the check request. It shows the body only as text and never renders it as HTML.
- When you change the global access control, the global rate limit, the global WAF detection headers, the global IP reputation, the global block response, or the global upstream error response, the editing screen and the "Save and apply" confirmation show "Per-host settings that do not inherit the global access control: {n} ({names}). This change does not apply to them." if the draft has host policies that do not inherit that setting (`{n}` is the number and `{names}` are the names. The same form for the other five). The six are judged separately. A host policy does not inherit a setting when it has its own value: "Settings for this host" or "Not used" for access control, the rate limit, and the two bodies, "Enabled" or "Disabled" for the WAF detection headers and IP reputation. A global WAF detection headers or IP reputation setting that is left out and `false` both mean disabled, so only a change between enabled and disabled shows the warning. For access control, this is because a global change (including an urgent denial) does not take effect for hosts with "Settings for this host" or "Not used".
- The list shows "A per-host setting applies to requests whose Host header is one of its hosts. Only one per-host setting is chosen for a request, and an item set to "Inherit" uses the global setting. If you add a setting for a host that the setting for *.example.com also covers, that host no longer uses the setting for *.example.com. Depending on the global settings, this can loosen the access control or the rate limit, add WAF detection headers that show rule IDs to clients, change whether a body is returned, or change whether IP reputation refuses requests.". A second note says that only the global settings apply to requests whose host matches no per-host setting, even when they reach the same upstream (through the default upstream, a route whose host starts with *., or a route without a host), and that the response to a request whose `Host` cannot be read has neither WAF detection headers nor a body set here. It recommends writing a route for each host and setting the default upstream to "None". A host policy is chosen by the `Host` of the request (see "Host Policies (`host_policies`)" in the [operator reference](operator-reference.md)).
- If you write a country list while the configuration file has no `geo`, the check's `at` points to that host policy's access control. If you turn on IP reputation while the configuration file has no `reputation_store`, the check's `at` points to the global setting (`reputation`) or to that host policy's IP reputation (`host_policies[1].reputation`, for example). If you write the same host as the admin route, the check's `at` points to that row.

Upstream status screen:

- The list shows, for each upstream, the name, the load balancing method, the number of servers, the number of usable servers, and the requests in progress. The name is a link that opens the servers of that upstream (`#/upstream-state/<name>`).
- The servers of an upstream are in a table with "No." (the `index` of the API, from 0, the same number as the `server` label in `/metrics`), "Address", "Weight", "State", "Failures / limit", and "Requests in progress", and, for an operator or above, "Actions". A server with `backup` has the mark "Backup" after its address, and when the page has one, the screen says that a backup server is not used while any server that is not a backup is usable.
- "State" is "Usable", "Draining", "Unhealthy", or "Excluded", and the screen looks at them in the order "Draining", "Unhealthy", "Excluded", "Usable". A draining server shows "Draining" first. A server that fails its health check shows "Unhealthy", and, on a line of small text below its badges, "Last health check 12 s ago, status 500": the seconds are rounded down from `health.checked_ms`, and the status code is shown only when `health.reason` is `status` or `ok` (otherwise "Last health check 5 s ago"). When failures also keep a server out, "Excluded" comes after "Unhealthy". An excluded server also shows the seconds left, rounded up from `excluded_ms` ("Excluded (12 s left)"). A server of an upstream that has a health check, and has not been checked yet, shows "Not checked yet" after its state. A server of an upstream with no `health` setting shows neither.
- When a server on the page belongs to an upstream that has a health check, the screen says below the table that an unhealthy server is chosen again after its health check succeeds as many times in a row as the `passes` setting says, that clearing failure counts does not change this, and that a draining server is still checked.
- "Weight" shows the configured weight, and, for a server that has an override, both, as in `2 (override 5)`.
- "Failures / limit" shows `fails` and `max_fails`, as in `2 / 3`. When `max_fails` is 0 it shows "Not counted". For the only server of an upstream whose failures have reached `max_fails`, it adds "It is the only server, so it is not excluded." and failures do not make the server "Excluded".
- An operator or above has the "Actions" column; a viewer does not. For each server it has "Drain" ("Stop draining" for a server that is draining), "Clear failure counts" (turned off while the server has no failure counted and is not excluded), and a field for a weight with "Override" and, for a server that has an override, "Remove override". The field takes a whole number from 1 to 100. Anything else is refused on the screen with "Enter a whole number from 1 to 100.", and nothing is sent. Pressing Enter in the field is the same as pressing "Override". While a change is being sent or the table is being read, the buttons are turned off, and Enter does nothing either.
- "Drain" and "Override" show a confirmation first. For "Drain", it says that the proxy stops sending new requests to the server, and that requests in progress and open tunnels continue. When no other server of the upstream can be chosen, the confirmation also says that every request to the upstream fails with 502 until the drain is undone or another server can be used, and its button is red. This holds even when the server that you drain is itself kept out by failures or by its health check now, because that ends by itself and a drain does not. The screen sees one page of the upstream: when no other server on the page can be chosen but the upstream has servers on other pages, it asks in the same way, and says that it did not check the other pages. For "Override", the confirmation shows the weight now and the new weight, says that "Remove override" returns the server to the configured weight, and, for an upstream that chooses by `hash`, says that some keys move to other servers. Both say that a configuration reload keeps draining and weight overrides for a server that stays in its upstream and drops them for a server that is removed, and that all of them are cleared when the proxy restarts. The same sentence is below the table for an operator, and for a viewer when a server on the page is draining or has an override. "Stop draining", "Remove override", and "Clear failure counts" are sent without a confirmation.
- A change names the server as the page showed it (`index` and `address`) and the `replaced` of the page. While the change is sent and the table is reloading, the buttons are turned off. In every case, the screen then reloads the same page (and nothing else), and shows how the change ended above the table: for success, that the server is draining, is no longer draining, has the override, has no override, or has no failure counts; for a 409, or a 503 `the proxy is busy` (nothing was done), "Not changed", the sentence of the response, and "The table has been reloaded. Check it, then try again."; for 404, "This upstream is not in the running configuration."; for no answer, or any other 503 (`the result is not known`), "Result unknown", "The proxy did not report the result, so it is not known whether the change took effect.", and "The table has been reloaded. Check the result there, and repeat the operation if it did not take effect."; for a 503 `unavailable` (usually nothing was changed, but the change may have been made, for example when the 30-second wait ran out), the same, with "The admin process could not finish the request, so it is not known whether the change took effect." in place of the second sentence; for any other failure, the sentence of the response. The message stays until you press "Reload", change the page, or open another upstream.
- Each page shows when it was read ("Status as of") and a "Running configuration" panel: the SHA-256 of the configuration file and the running version in their short form (the first 12 digits, with the whole value as the title and by "Copy"), and "Reloads that switched the configuration" (`replaced`). The pages are not put together: a page that is read again replaces its table and its panel together. If the proxy reloads its configuration between two pages, they show different configurations.
- The screen reads when it is opened, when the page changes, and when you press "Reload". It does not read again by itself. A page change is a new address in the browser history. The page is in the address (`?page=<n>`), and "Previous" and "Next" move between pages, with "Page n of m" next to them.
- The tables are not sorted or filtered by the screen: the rows are in the order that the proxy gives them, and a page holds only a part of them. A page past the last one shows "This page is past the last page.", and "Previous" goes to the last page.
- When the proxy cannot be reached, the screen shows "The proxy cannot be reached. Check that it is running." For a proxy of an earlier version (`older`), it shows "This proxy does not report the state of its upstreams. Use the same build for the admin process and the proxy." When the proxy has no room to answer, it shows "The proxy is too busy to report its status right now. Wait a moment and reload." In each case there is no table.
- For an upstream that the running configuration does not have (404), the screen shows "This upstream is not in the running configuration." and the link "Back to the list".

### Screen Samples

These are samples of the main screens, shown in English with the light theme. The host names, addresses, and data in them are examples.

**Log in**

![Log in screen](../images/ui-samples/00-login.png)

**Overview**

![Overview screen](../images/ui-samples/01-overview.png)

**Rule generations**

![Rule generations screen](../images/ui-samples/02-rule-generations.png)

**Edit rules**

![Edit rules screen](../images/ui-samples/03-edit-rules.png)

**Access log**

![Access log screen](../images/ui-samples/04-access-log.png)

**Upstream status**

![Upstream status screen](../images/ui-samples/05-upstream-status.png)

**Sites**

![Sites screen](../images/ui-samples/06-sites.png)

**Routes**

![Routes screen](../images/ui-samples/07-routes.png)

## API Paths

The "Token" column shows whether an API token can be used. The "State" column shows the session states in which the API can be used ("Normal" means that the state does not restrict the API; for the states, see "Login and Two-Factor Authentication" above).

| Method | Path | Minimum role | Token | State | Content |
|---|---|---|---|---|---|
| POST | `/api/login` | (none) | no | | Login. `{"name", "password"}` |
| POST | `/api/login/mfa` | viewer | no | Waiting for a verification code | Verify the two-factor code. `{"code"}` or `{"recovery"}` |
| POST | `/api/logout` | viewer | no | Any state | Logout |
| GET | `/api/session` | viewer | no | Not waiting for a verification code | Session information |
| PUT | `/api/account/password` | viewer | no | Normal, waiting for a password change | Change the password. `{"current", "new"}` |
| POST | `/api/account/mfa/setup` | viewer | no | Normal, waiting for two-factor setup | Start the two-factor setup. `{"password"}` |
| POST | `/api/account/mfa/confirm` | viewer | no | Normal, waiting for two-factor setup | Confirm the setup. `{"code"}` |
| DELETE | `/api/account/mfa` | viewer | no | Normal, waiting for two-factor setup | Disable two-factor authentication. `{"password", "code"}` |
| GET | `/api/account/tokens` | viewer | no | Normal | List of your own API tokens |
| POST | `/api/account/tokens` | viewer | no | Normal | Create an API token |
| DELETE | `/api/account/tokens/<id>` | viewer | no | Normal | Remove your own API token. Another user's API token gives 404 |
| GET | `/api/status` | viewer | yes | Normal | State of the proxy and the generations |
| GET | `/api/upstreams` | viewer | yes | Normal | State of the upstreams. A page of 16 (see "Upstream Status" above) |
| GET | `/api/upstreams/<name>` | viewer | yes | Normal | State of the servers of an upstream. A page of 7 |
| POST | `/api/upstreams/<name>/drain` | operator | yes | Normal | Drain a server, or stop draining it. `{"index", "address", "replaced", "drain"}` (see "Upstream Status" above) |
| POST | `/api/upstreams/<name>/weight` | operator | yes | Normal | Override a server's weight, or remove the override. `{"index", "address", "replaced", "weight"}` |
| POST | `/api/upstreams/<name>/clear` | operator | yes | Normal | Clear a server's failure counts. `{"index", "address", "replaced"}` |
| GET | `/api/generations` | viewer | yes | Normal | List of generations |
| GET | `/api/generations/<fingerprint>` | viewer | yes | Normal | Details of a generation |
| GET | `/api/generations/<fingerprint>/file` | operator | yes | Normal | The content of a file of a generation. `?index=<n>` |
| POST | `/api/generations` | operator | yes | Normal | Import |
| POST | `/api/try` | operator | yes | Normal | Try an edit: compare the base generation and the edited one. Saves nothing |
| DELETE | `/api/generations/<fingerprint>` | operator | yes | Normal | Remove a generation |
| POST | `/api/activate` | operator | yes | Normal | Choose a generation and switch the proxy |
| POST | `/api/rollback` | operator | yes | Normal | Roll back to the previous generation. `{"engine", "expect"}` (`engine` is optional) |
| GET | `/api/history` | viewer | yes | Normal | Switch history |
| GET | `/api/managed` | viewer | yes | Normal | State of the managed configuration |
| GET | `/api/managed/versions` | viewer | yes | Normal | List of managed configuration versions |
| GET | `/api/managed/versions/<version>` | operator | yes | Normal | Contents of a version |
| DELETE | `/api/managed/versions/<version>` | operator | yes | Normal | Remove a version |
| GET | `/api/managed/certificates/<version>` | operator | yes | Normal | Certificate information of the sites in a version |
| POST | `/api/managed/check` | operator | yes | Normal | Check a version. `{"version", "files", "expect"}` (`expect` is optional) |
| POST | `/api/managed/apply` | operator | yes | Normal | Save a version and apply it. `{"expect", "version", "files"}` |
| POST | `/api/managed/save` | operator | yes | Normal | Save a version and do not apply it. `{"version", "files", "expect"}` (`expect` is optional) |
| POST | `/api/managed/issue` | operator | yes | Normal | Ask the unit to issue the certificates of a version. `{"version"}` |
| GET | `/api/managed/issue` | operator | yes | Normal | Whether the unit is named, and the last run |
| POST | `/api/managed/activate` | operator | yes | Normal | Apply by name. `{"expect", "version"}` |
| POST | `/api/managed/rollback` | operator | yes | Normal | Roll back to the previous version. `{"expect"}` |
| GET | `/api/managed/job` | viewer | yes | Normal | The last apply job |
| GET | `/api/managed/history` | viewer | yes | Normal | Configuration history |
| GET | `/api/config` | operator | yes | Normal | Values in the configuration file |
| GET | `/api/records` | viewer | yes | Normal | Reading logs |
| GET | `/api/records/search` | operator | yes | Normal | Searching the logs in the DB (see "Reading Logs in the DB" above) |
| GET | `/api/notifications` | viewer | yes | Normal | The state of the notifications (see "Notifications" above) |
| GET | `/api/reputation` | viewer | yes | Normal | The state of the reputation list (see "IP Reputation" above) |
| POST | `/api/reputation/fetch` | operator | yes | Normal | Ask the unit to fetch the list (no body) |
| POST | `/api/reputation/import` | operator | yes | Normal | Ask the unit to import a list. `{"list", "force"?}` |
| GET | `/api/reputation/run` | operator | yes | Normal | What can be asked for, and the last run |
| GET | `/api/audit` | operator | yes | Normal | The newest 200 lines of the audit log |
| GET | `/api/users` | owner | no | Normal | List of users |
| POST | `/api/users` | owner | no | Normal | Create a user. `{"name", "role", "password"}` |
| PUT | `/api/users/<name>` | owner | no | Normal | Change the role or the enabled or disabled state. Either `{"role"}` or `{"disabled"}`, only one of them |
| POST | `/api/users/<name>/password` | owner | no | Normal | Set another user's password. `{"password"}` |
| DELETE | `/api/users/<name>/mfa` | owner | no | Normal | Disable another user's two-factor authentication |
| GET | `/api/tokens` | owner | no | Normal | List of everyone's API tokens |
| DELETE | `/api/tokens/<id>` | owner | no | Normal | Remove anyone's API token |

- An API marked "Normal" cannot be used by a session that is waiting for a password change or waiting for two-factor setup.
- The main response bodies (times are epoch milliseconds for users and API tokens; epoch seconds for `made` of a generation, `made` of a managed configuration version, `started` and `ended` of an apply job, and `not_after` of a certificate; and RFC 3339 for `ts` of the histories and the audit log):
  - `POST /api/login`, `POST /api/login/mfa`: `{"name", "role", "csrf", "mfa", "must_change"}` and a cookie
  - `GET /api/session`: `{"name", "role", "csrf", "mfa", "recovery_left", "must_change", "state", "idle_expires_in_ms", "total_expires_in_ms"}`. `mfa` is whether two-factor authentication is set up
  - `PUT /api/account/password`, `DELETE /api/account/mfa`: `{"csrf"}` and a new cookie. The other sessions end. A password change removes all API tokens
  - `POST /api/account/mfa/setup`: `{"secret", "uri"}`. `POST /api/account/mfa/confirm`: `{"csrf", "recovery"}` and a new cookie
  - `GET /api/users`: `{"users": [..]}` (`name`, `role`, `disabled`, `mfa`, `must_change`, `created`, `changed`). `POST /api/users` and `PUT /api/users/<name>` return that user
  - `GET /api/account/tokens`, `GET /api/tokens`: `{"tokens": [..]}` (newest first; the secret is not included)
  - `GET /api/notifications`: 200 `{"configured", ...}` (see "Notifications" above), or 503 `{"error"}`
  - `GET /api/reputation`: 200 `{"configured", ...}` (see "IP Reputation" above), or 503 `{"error"}`
  - `GET /api/upstreams`, `GET /api/upstreams/<name>`: 200 `{"reachable", "older", "proxy"}` (see "Upstream Status" above)
  - `POST /api/upstreams/<name>/drain`, `POST /api/upstreams/<name>/weight`, `POST /api/upstreams/<name>/clear`: 200 `{"result", "replaced"}` (see "Upstream Status" above)
  - `POST /api/managed/check`: 200 `{"version", "detect"}`. `POST /api/managed/apply`: 202 `{"version", "placed", "job"}`. `POST /api/managed/activate`, `POST /api/managed/rollback`: 202 `{"version", "job"}`. `DELETE /api/managed/versions/<version>`: 200 `{"removed", "cleaned"}` (see "Managed Configuration Operations" above)

## Response Format

### Responses

- Every response is JSON and has these headers (the admin screens' files are different; see "Admin Screens" above): `Content-Type: application/json`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Request-ID` (the request ID).
- The request ID is the `X-Request-ID` of the request when the request comes from a peer in `admin.trusted_proxies` and that value is in the form that the proxy generates (16 lowercase hexadecimal digits, `-`, and 1 to 16 digits). Otherwise the admin process generates an ID of the same form. For a request that went through the proxy, `id` in the proxy's log and `id` in the audit log are the same.
- A failure response is `{"error": "<sentence>"}`. The message is one fixed English sentence for each kind of error, and does not contain any value from the request (only an input file's name is added, as a separate item: `subject` in the 400 of an import). The 422 of an import also has `trial`, and the failures of choosing a generation and of rollback also have the items in the table above. The admin screens replace this message with a message in the selected language.
- The 400 of `POST /api/managed/check` and `POST /api/managed/apply` is `{"error", "at"}`. `at` is the location in the body of the value that was refused, or `null` if there is no location. The 409 that `POST /api/managed/activate` and `POST /api/managed/rollback` give because no generation is chosen for an upstream's engine is also `{"error", "at"}`.
  - A location is written as the path of setting keys in the request body. `files` is for when there are too many files, and `files[k]` is for a file that is too large, that appears twice, or that the version does not specify. A location in the version takes forms such as `sites[1].hosts[0]`, `upstreams.app.servers[2].address`, `upstreams.app.engine`, `sites[0].certificate.key`, and `host_policies[1].rate_limit.keys`. For a value of the wrong type in `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, or `reputation`, `at` is the key itself at the top level of the version, and the whole host policy entry (for example, `host_policies[1]`) in a host policy. For an invalid `content_type` or `body`, `at` points to it, for example `block_response.content_type`, `upstream_error_response.body`, or `host_policies[1].upstream_error_response.body`. If a host policy gives only one of the two, `at` points to that response setting (`host_policies[1].block_response`).
  - Array indexes count from 0.
  - A body whose JSON has the wrong form, and an `expect` that is not 64 lowercase hexadecimal digits, have no location (`null`). A 400 from a check in "Order of Admin API Checks" below has no `at` key.
  - The message is a fixed sentence that does not contain the location. A refusal of the configuration file (409) also has only a message and no location.
- The apply job's `detail` (the message from the proxy that refused) does not put the location in `at`; it writes it inside the message. There, listeners and upstream servers count from 1 (`listener 1 cannot be bound`, `(upstream app, server 1)`, and so on), and a site is given by its name (`site app`). This way of counting differs from the check's `at`.

### Status Codes

| Status code | Case | Main `error` |
|---|---|---|
| 400 | The body is not a JSON object, it has a key that the API does not recognize, there are both a cookie and an API token, an input error | `bad request`, a message for each API. `/api/managed/check` and `/api/managed/apply` also have `at` |
| 401 | There is neither a session nor an API token, the session has ended, the user was changed, an invalid API token. A login error | `unauthorized`, `invalid credentials` |
| 403 | Refused by `Origin`, CSRF, the role, the state, or an API that cannot use an API token. A wrong password or verification code. Other refusals | `forbidden`, `second factor required`, `password change required`, `second factor setup required`, `the password is wrong`, `the current password is wrong`, `the code is wrong`, `mfa is required` |
| 404 | A path that is not in the table, a generation, a managed configuration version, a user, or an API token that does not exist, an upstream that the running configuration does not have (or a name that is not in the form of an upstream name), a configuration without `records` | `not found`, `no such generation`, `records are not configured` |
| 405 | The path does not have that method. `Allow` is added (it includes `HEAD` if there is `GET`) | `method not allowed` |
| 408 | The body does not arrive within 30 seconds | `request timeout` |
| 409 | It overlaps another change, it does not fit the state, a limit on a count, the engine of the generation cannot be used, a proxy that does not return the state of each engine, no generation is chosen for an upstream's engine, the page that a change of an upstream server was read from has moved on, a proxy that does not know that change, there is no managed configuration, the configuration file is rejected | `conflict`, `the name is taken`, `the store has too many users`, `the user has too many tokens`, `the last enabled owner stays`, `the user was changed since it was read`, a generation operation message (`the chosen generation is not the one that was expected`, `the proxy does not report its engines`, and so on), `the configuration has no managed object`, `a change of the managed configuration is under way`, a managed configuration operation message (`no generation is chosen for the engine of an upstream`, and so on), `configuration changed`, `server changed`, `the proxy does not know this operation` |
| 413 | The body is over the limit | `payload too large` |
| 415 | An API that reads a body gets a `Content-Type` that is not `application/json` | `unsupported media type` |
| 422 | An import trial failed | `the trial failed` |
| 429 | The client has used up its attempts | `too many tries` |
| 500 | An inconsistency inside the admin process. The rules store or the managed store cannot be read. The record of a chosen generation is broken, or the records of an engine disagree | `internal error`, the messages from the rules store and the managed store (including `the current generation record is broken` and `the current generation records of the engine disagree`) |
| 502 | The proxy did not switch | `the proxy did not switch` |
| 503 | The store or an audit log line cannot be read or written, the state of the notifications cannot be used (`GET /api/notifications`), the reputation list cannot be used (`GET /api/reputation`), an answer that is not ready in time (30 seconds; longer for the slow responses above; the work may already have been done by then), the proxy cannot be reached, a change of an upstream server whose result is not known, managed configuration checks overlap, too many passwords are being checked | `unavailable`, `too many password checks`, `the proxy cannot be reached`, `the proxy is busy`, `the proxy did not say how the switch ended`, `the result is not known`, `a check of a managed version is under way` |

The admin API cannot repair a 500 with `the current generation record is broken` or `the current generation records of the engine disagree`. `GET /api/generations` and `GET /api/status` answer 500 as well, so the admin screens cannot list or switch generations. Choose a generation for that engine again with `rules activate` (see "Chosen Generation per Engine" in the [operator reference](operator-reference.md)).

A managed configuration change ("Save and apply", "Apply by name", "Roll back") gets the 202 response when it is accepted. Read how it ended from the apply job (see "Managed Configuration Operations" above).

### Order of Admin API Checks

The response comes from the first check that fails.

1. The path (404 if it is not in the table) and the method (405 if the path does not have it)
2. For an API that has a minimum role, the credentials (a session cookie or `Authorization: Bearer`). If both are present, 400; if neither is present or they do not match, 401; for a client that has used up its API token attempts, 429
3. For a request that changes something, `Origin` (403) and, for a session, `X-CSRF-Token` (403)
4. An API token for an API that cannot use an API token (403)
5. The state of the session (403; a fixed message)
6. The role (403)

A request refused at steps 3 to 6 is written to the audit log, because the user is known by then. After these checks, an API that reads a body validates `Content-Type` (415) and the form of the JSON (400).

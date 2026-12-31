# Chapter 9. Operations

This chapter covers operating a running proxy: monitoring (`/readyz`, `/metrics`, notifications to systemd), notifications through a webhook, configuration reloads by signals, stopping, version updates, going back to the previous version, taking an upstream server out of service, servers that fail the health check, keeping a client on the same server, and sending a small share of requests to a new version. You check the results of these operations with log lines and metrics.

## 9.1 Monitoring

### Monitoring Listener

When you write `status` in the configuration, a listener on a loopback address responds to health checks and metrics requests. If `status` is omitted, there is no monitoring listener. Here is an example.

```json
"status": {"listen": "127.0.0.1:9101"}
```

In `listen`, write a loopback IP (`127.0.0.0/8` or `::1`) and a port. The responses are not authenticated, so query them from a monitoring program on the same host. This address cannot overlap any address in `proxy.listeners` or `admin.listen`, and cannot be used as an upstream server address. Change the example port to one that does not overlap other listeners.

| Request | Response |
|---|---|
| `GET /healthz` | 200 `ok`. It shows only that the proxy can respond |
| `GET /readyz` | 200 `ready` if the proxy is ready. Otherwise 503 and a word giving the reason (`starting`, `inspector down`, `stopping`) |
| `GET /metrics` | 200 and the metrics in Prometheus text format |

`/readyz` returns 200 when all of the following hold.

- The inspector processes of all started engines are running
- All the listeners are bound
- A stop has not begun

During a generation switch, the old generation keeps answering, so the proxy stays ready. To check readiness from a load balancer, use `/readyz`.

- Monitoring requests are neither inspected nor forwarded, and are not recorded in the logs. The global `access`, `rate_limit`, and `reputation` and the host policies do not apply to them either.
- The monitoring listener is bound before the inspector processes and is closed partway through a stop. Until it is closed, `/healthz` returns 200.
- For the detailed rules, such as the number of connections that are answered at the same time, see "Monitoring" in Appendix A (Operator Reference).

### Metrics

The `/metrics` counters are held in the proxy's memory, so they start again from 0 after a restart. The age of the IP reputation list is counted from the time of the import or the fetch, so it continues across a restart. Label values are only fixed words or names from the configuration; values that come from requests are not used as labels. The metrics fall into the following groups by what they watch.

- **Request results**: `tukuyomi_requests_total` (the `class` label has the same 7 values as `class` in the request log), `tukuyomi_waf_rule_hits_total` (`decision` is `block` or `detect`; the counts do not match the number of responses that got the WAF detection headers), `tukuyomi_uninspectable_total` (requests that could not be inspected), `tukuyomi_policy_refusals_total` (requests refused by the access control, the rate limit, and IP reputation; the `policy` label is `access`, `rate_limit`, or `reputation`)
- **IP reputation**: `tukuyomi_reputation_loaded` (1 if a list is in use, otherwise 0), `tukuyomi_reputation_age_seconds` (seconds since the list was imported or fetched), `tukuyomi_reputation_stale` (1 if the age is `max_age_ms` or more), and `tukuyomi_reputation_reload_errors_total` (how many times the list could not be read again while running). They appear only when `reputation_store` is written, and the age and stale values are not shown while no list is loaded (see section 6.12)
- **Inspector processes and rule generations**: `tukuyomi_inspector_up` (1 if the inspection kernels of all started engines are ready, 0 otherwise), `tukuyomi_inspector_restarts_total`, `tukuyomi_inspector_engine_up` and `tukuyomi_inspector_engine_restarts_total` for each engine, and `tukuyomi_rules_generation_info`, which shows the generation that is receiving requests
- **Results of operations (the `result` label)**: `tukuyomi_rules_switches_total` (generation switches by SIGUSR1 and by the control socket), `tukuyomi_certificate_reloads_total` (SIGUSR2), `tukuyomi_config_reloads_total` (SIGHUP and `reload` on the control socket)
- **Logs**: `tukuyomi_records_dropped_total`, `tukuyomi_record_write_errors_total`, `tukuyomi_record_file_errors_total`, `tukuyomi_records_refused_total`, `tukuyomi_records_healthy`, `tukuyomi_records_admitting`, `tukuyomi_records_unshipped_bytes` (see Chapter 7), and, when the configuration has `capture`, `tukuyomi_captures_dropped_total` and `tukuyomi_capture_write_errors_total` (see section 7.9)
- **Connections and upstreams**: `tukuyomi_connections_open` (QUIC connections included), `tukuyomi_tls_handshake_failures_total`, `tukuyomi_proxy_protocol_refusals_total` (connections closed for the PROXY protocol header, counted by `reason`), `tukuyomi_upstream_failures_total` (reset to 0 on a configuration reload), `tukuyomi_upstream_server_usable`, `tukuyomi_upstream_server_draining`, `tukuyomi_upstream_server_excluded`, `tukuyomi_upstream_server_unhealthy`, and `tukuyomi_upstream_server_requests_in_progress` (one value for each server of each upstream, with the labels `group` and `server`), and others
- **QUIC (HTTP/3)**: `tukuyomi_quic_retries_total` (connection attempts of clients whose address was not verified, answered with a Retry), `tukuyomi_quic_refusals_total` (connection attempts that were refused), and `tukuyomi_quic_handshake_failures_total` (handshakes that failed or were not finished in time)

For the names, types, and labels of all metrics, see "Metrics (`/metrics`)" in Appendix A (Operator Reference).
The notification process reads `/readyz` and `/metrics` and tells you through a webhook when the state changes (see section 9.10).

### Notifications to systemd

If the environment variable `NOTIFY_SOCKET` is set, the proxy sends notifications to that socket. It sends `READY=1` once after all the listeners are bound, and `STOPPING=1` once when a stop begins.

- If you make the unit `Type=notify`, `systemctl start` waits until the inspection kernels are ready and the listeners are bound (for an example unit, see section 3.5).
- If a notification cannot be sent, the proxy only writes one `notify:` line, and its behavior does not change. If `NOTIFY_SOCKET` is neither an absolute path nor a name that starts with `@`, the proxy writes one `start:` line and runs without sending notifications.
- The inspector processes run with an empty environment, so they never send notifications.

## 9.2 Signals and Configuration Reloads

### Signals

Send signals only to the proxy's main process. For how to send them (`systemctl reload` and `systemctl kill --kill-whom=main`), see section 3.7.

| Signal | What it does |
|---|---|
| SIGTERM, SIGINT | Stops the proxy (see section 9.3) |
| SIGHUP | Reloads the configuration file and switches to the new configuration without stopping |
| SIGUSR1 | Switches each engine to the generation chosen for it in the rules store, one engine at a time (see Chapter 4) |
| SIGUSR2 | Reloads the certificate and key files of all TLS listeners (see Chapter 8) |

### How a Configuration Reload Proceeds

When the proxy receives SIGHUP, it reads the configuration file from the same path as at start, in a separate thread. If `managed` is present, it also reads the version selected at that moment (`current`).

It then runs the start stages that come before the rules store (the configuration file and the version, the name resolution of the upstream servers and `ca_file`, the certificates and keys of the listeners, the ACME challenges, and the country database of `geo`), with the same checks as at start.

- If everything passes and every setting key that cannot change while running (described below) is the same as at start, the proxy switches to the new configuration all at once.
- If anything is refused, the proxy changes nothing and writes a line with the reason.
- Check the result with the log lines and with `tukuyomi_config_reloads_total` (`replaced`, `refused`) in `/metrics`. A success reported by `systemctl reload` does not necessarily mean that the configuration was switched (see section 3.7).

| Log line | Meaning |
|---|---|
| `reload: configuration replaced <sha256>` | Switched. In a configuration with `managed`, the line is `reload: configuration replaced <sha256> managed <version>`. Use this value to check which file and version are in effect |
| `reload: configuration refused: <reason>` | Refused. Other refusal lines include `reload: upstream refused: <reason>` and `reload: tls refused: <reason>`. A refusal line does not contain values from the file |

When the admin process applies a managed configuration version, it sends a `reload` request on the control socket, and the proxy reloads the configuration in the same way (see Chapter 5). Only one reload runs at a time, so a SIGHUP received during a reload only writes a `reload: a configuration reload is in progress, ignored` line.

### What Can Change and What Cannot

A configuration reload can change the following.

- The setting keys of `proxy` (except the setting keys that cannot change, listed below), and the listeners (adding, removing, reordering, TLS and certificates, `http2`, `http3`, `redirect`, `proxy_protocol`). While `socket_activation` is `true`, the addresses of the listeners cannot be added, removed, or changed; the rest of this list still can (see "Connections and Listeners" below)
- `forward` (the upstreams and the routes; with `managed`, the sites, upstreams, routes, and default upstream of the version). The `engine` of an upstream can change if the new engine is running.
- The `ca_file` of an upstream, the certificates and keys of the listeners, and the ACME challenges
- The global `access`, `rate_limit`, `reputation`, `expose_waf_debug_headers`, `block_response`, and `upstream_error_response`, `host_policies`, and `geo`
- The certificate and `access` of the admin route
- `records.keep`
- `capture.requests`, and the `capture` of a route

The setting keys that cannot change while running are as follows. If any of them differs from start, the whole configuration is refused (`reload: configuration refused: <key> cannot change while running`). To change them, restart with `systemctl restart`.

- `proxy.max_conns`, `max_buffered_bytes`, `drive_slice_ms`, `ready_wait_ms`, `stop_inspect_ms`, `stop_wait_ms`, `socket_activation`
- `proxy.listeners`, only while `socket_activation` is `true`: the set of the addresses of the listeners cannot change, and their order can (see "Connections and Listeners" below)
- `records` (everything except `keep`, and whether it is present), `capture` (everything except `requests`, and whether it is present), `status`, `admin`, `admin.route.host`
- `rules.store`, `managed` (whether it is present, and `dir`), `reputation_store` (whether it is present, and everything in it), `notifications` (whether it is present, and everything in it), `kernel` (everything, including `default_engine`)

### Connections and Listeners

Connections accepted after the switch use the new configuration. Open connections keep using the configuration they were accepted with, and are closed without their requests being refused. The same goes for the WAF detection headers (see section 6.7) and the response bodies (see section 6.8): even after you change them, a request received on a connection that was already open still gets the previous setting.

- HTTP/1.1: a connection waiting for its next request after a response is closed at once. A connection in the middle of a response gets `Connection: close` on that response and is then closed.
- HTTP/2: the proxy sends `GOAWAY` and closes the connection after the open streams end.
- HTTP/3: a connection that has no open request is closed at once, without `GOAWAY`. On a connection that has open requests, the proxy sends `GOAWAY` once, and closes the connection after the client has received the responses (for each response, at most `response_idle_ms` after the proxy has written it to its end).
- WebSocket tunnels and responses of routes with `stream` continue with the previous configuration, up to their own timeouts.

When the listeners change, the proxy first binds every address in the new configuration that it is not listening on now, and then switches. If even one cannot be bound, the whole configuration is refused (`reload: configuration refused: listener <number> cannot be bound`).

While `socket_activation` is `true`, the sockets are the ones that systemd passed (see "Socket Unit" in section 3.5), so no address can be added, removed, or changed: the whole configuration is refused (`reload: configuration refused: proxy.listeners cannot change while running`). The listeners can be put in another order, and their other settings can change. To change the addresses, change the socket unit and the configuration together, and restart the socket unit.

An address that overlaps one that is being listened on now (for example, `127.0.0.1:8080` while `0.0.0.0:8080` is being listened on) cannot be bound, so the whole configuration is refused. In that case, split the change into one reload that removes the listener and another that adds the new one, or restart.

A listener with `http3` also has a UDP socket. The proxy binds the new UDP addresses before switching in the same way, and refuses the whole configuration if one cannot be bound (`reload: configuration refused: listener <number> cannot be bound (udp)`). The socket of an address that is removed, or that loses `http3`, stays open until its QUIC connections have ended, and refuses new connection attempts in the meantime (see `http3` under "`proxy.listeners`" in Appendix A (Operator Reference)).

### What Is Carried Over and What Is Left Alone

- Each rate limit table is carried over when its settings have not changed. A table that cannot be carried over is replaced with a new table that counts from 0, and the proxy writes a `reload: rate limit table started anew` line. For the conditions for carrying a table over, see Chapter 6 and "Host Policies (`host_policies`)" in Appendix A (Operator Reference).
- An upstream server that is marked as failed (a server with `max_fails` of 1 or more) stays marked as failed, for the time that remains, if it is the same server as before: at the same address in the upstream of the same name, with the same `max_fails`, `fail_timeout_ms`, and `tls` (for `tls`, the same name to verify and a `ca_file` of the same content). It is used again after `fail_timeout_ms` has passed, or after the proxy is restarted. A server that is not carried over counts from 0. For each upstream that has servers that were in the old configuration and now count from 0, the proxy writes one `reload: upstream <name>: failure counts started anew, servers <number>` line. For the conditions, see "SIGHUP (Configuration Reload)" in Appendix A (Operator Reference).
- Draining and weight overrides of an upstream server are carried over for the same server (at the same address in the upstream of the same name), whatever its other settings are. When a server that had one is gone, the proxy drops them and writes one `reload: upstream <name>: drain and weight overrides dropped, servers <number>` line for its upstream. They are lost when the proxy restarts (see section 9.5).
- The state of the health check of an upstream server (whether it is unhealthy, and the result of the last check) is carried over for the same server (at the same address in the upstream of the same name) when the `health` setting and the `tls` of the upstream are the same as before (for `tls`, the same name to verify and a `ca_file` of the same content). Otherwise the servers of the upstream are healthy and not checked yet again, and, if a server of the upstream was unhealthy, the proxy writes one `reload: upstream <name>: health state started anew, servers <number>` line. For the conditions, see "SIGHUP (Configuration Reload)" in Appendix A (Operator Reference).
- The key that signs the cookies of sticky sessions is made when the proxy starts and does not change on a reload, so the cookies that clients hold keep working for the same server (at the same address in the upstream of the same name), as long as its `cookie` stays the same. Restarting the proxy makes a new key, and the cookies that clients hold then stop working (see section 9.7).
- The number of requests in progress for each upstream server, which the `least_conn` method uses, is carried over for the same server (at the same address in the upstream of the same name) whatever its other settings are. A request that started before the reload lowers the number after the reload when it ends. For the details, see `upstreams` under "`forward`" in Appendix A (Operator Reference).
- The proxy creates the failure total of each upstream (`tukuyomi_upstream_failures_total`), the idle connections to the upstreams, and the TLS sessions of the listeners anew. It does this even when the file content and the version are the same as before, and it closes the idle connections.
- The proxy keeps using the loaded IP reputation list and keeps watching its store across configuration reloads. The list changes only when you run `reputation import` or `reputation fetch` (see section 6.12).
- A reload leaves the rule generations alone: the running generation stays as it is, and the rules store is not read (SIGUSR1 is what switches generations). A reload does not start inspector processes either, so if an upstream in the new configuration uses an engine that is not running, the reload is refused (`reload: configuration refused: the engine of an upstream is not ready (upstream <name>)`). Start that engine with SIGUSR1 first (see Chapter 4).

### What Is Not Reloaded

The setting keys that cannot change while running, listed above, are read at start and stay as they are until the proxy is restarted.

The admin process, the records shipper, the search process, and the notification process do not reload the configuration. For all of them, SIGHUP is a stop signal, so do not put `ExecReload` in their units, and restart these processes after you change the configuration.

## 9.3 Stopping

The proxy stops when it receives SIGTERM or SIGINT. Let t0 be the time when the first reason to stop occurs (a signal, or a failure at start or in the driver). The stop proceeds in the following order.

1. The proxy closes the listeners and refuses new requests. (With a socket unit, the proxy closes only its own descriptors of the sockets. systemd keeps the sockets, and the connections that wait in their queues are accepted by the proxy that starts next.) It also closes the control socket and deletes its file, and closes the connections that are waiting for the next request. A QUIC connection (HTTP/3) that has no open request is closed at once, and one that has open requests gets `GOAWAY` once and is closed after the client has received the responses (for each response, at most `response_idle_ms` after the proxy has written it to its end). The UDP sockets of listeners with `http3` stay open until their QUIC connections have ended (see `http3` under "`proxy.listeners`" in Appendix A (Operator Reference)). `/readyz` starts returning 503 `stopping`, and if `NOTIFY_SOCKET` is set, the proxy sends `STOPPING=1`.
2. Inspection ends by `t0 + stop_inspect`.
3. The proxy waits for connections until `t0 + stop_wait` and then cuts off any that remain. WebSocket tunnels do not end when a stop begins; they are cut off at this point. The proxy then closes the monitoring listener.
4. It waits until `t0 + stop_wait + kill_grace` for the inspection kernels of all the running engines to end.
5. It spends at most 200 ms making the thread that writes the capture write what it holds (when you use `capture`), and at most 200 ms flushing the logs, and exits.

The log has a `driver: stop, engine <engine>, records <count>, held <count>, waiting <count>` line for each running engine. At the end, a `stop: kernel ..., engine <engine>, bye ..., exit_confirmed ..., dir_removed ..., held_left ..., waiting_left ..., results ..., retired_clean ...` line is written.

The exit code is 0 only when both of the following hold.

- The reason to stop is not a failure
- For every stopped inspection kernel, the end of its inspector process and the removal of its work directory were confirmed

Set the unit's `TimeoutStopSec` longer than the sum of `stop_wait_ms`, `kill_grace_ms`, and the 200 ms log flush (another 200 ms when you use `capture`). If it is shorter, systemd sends SIGKILL before the proxy exits (see section 3.5).

The admin process, the records shipper, the search process, and the notification process stop differently from the proxy.

- When the admin process receives a stop signal (SIGTERM, SIGINT, or SIGHUP), it closes the listener and waits up to 10 seconds for requests in progress.
- The records shipper finishes the round in progress, then stops and sends `STOPPING=1`. The stop signal is not handled while a DB call is in progress, so a stop can take 1 to 2 minutes in the worst case. Even if it is stopped with SIGKILL, the next start continues from the position left in the DB (see Chapter 7).
- When the search process receives a stop signal (SIGTERM, SIGINT, or SIGHUP), it sends `STOPPING=1`, takes no new connection from then on, and gives the search under way up to 10 seconds to end. The file of the socket is removed when it ends (see section 7.7).
- When the notification process receives a stop signal (SIGTERM, SIGINT, or SIGHUP), it discards the notifications that are waiting and sends `STOPPING=1`. It then waits up to 5 seconds for the one that is being sent and for the write of the `stopping` state, and up to 5 seconds more for the write of the `stopped` state. It does not retry, and it ends in about 10 seconds at the longest (see section 9.10).

For the detailed order of the stop and the meaning of each item, see "Stopping" in Appendix A (Operator Reference).

## 9.4 Version Updates

Until 1.0, only updates from the previous release are supported. To move up two or more releases, update one release at a time, in order. To go back to the previous version, restore the backup taken before the update. For getting and verifying the executables of a new release, see section 3.3. Install the new executables as before, owned by root with permissions 0711 (see section 3.3), and restart the services after you replace them.

Before an update, check the following.

- 0.5.2 moves to ModSecurity 3.0.19, so a ModSecurity generation newly blocks a multipart body that applications can read in different ways and a multipart body with more than 1000 fields. If you have rules of your own, check them as described in "Updating from 0.5.1" in Appendix A (Operator Reference).
- `scripts/fetch-crs.sh` of 0.5.2 fetches CRS 4.25.3. Updating the executables does not change the CRS in a generation. 4.23.0 lacks the security fixes published since, so upgrade the CRS after the update with the steps in the same section.
- Check that the operator rules loaded by each Coraza generation do not use ID 4000005. From 0.5.1, the inspector process uses this ID, and the proxy does not start with such a generation. 0.5.1 moves to Coraza 3.9.0, which also changes the value of `REQUEST_URI`, what `^` and `$` match in `@rx`, and how an empty line after a `\` at the end of a line is read. If you have rules of your own, check them as described in "Updating from 0.5.0" in Appendix A (Operator Reference).
- Check that the operator rules loaded by each Coraza generation use neither ID 4000012 nor 4000013 nor the reserved variable name `reserved_response` (the name is rejected even inside `msg`). The inspector process uses these IDs, and the proxy does not start with such a generation. The proxy and the inspector processes also speak a new version of the protocol, so replace the four executables together.
- The inspection of responses (see "Response Inspection" in Appendix A) needs nothing from you if you do not use it. If you use it, replace the executables first, and then write `kernel.response_queue`, `inspect_response` of a route, and, if you need them, `proxy.inspect_response_body` and `proxy.inspect_response_wait_ms`. An earlier build rejects them as unknown setting keys, and so do the records shipper and the certificate renewal, which read the same configuration file. It also asks the upstream of the routes that inspect for whole responses that are not compressed (it sends no `Range`, so downloads are not resumed there), which changes the traffic.
- Notifications (see section 9.10) need nothing from you if you do not use them. If you use them, replace the executables first, and then write `notifications`. An earlier build rejects `notifications` as an unknown setting key, and so do the records shipper and the certificate renewal, which read the same configuration file, so they would not start.
- Request capture (see section 7.9) needs nothing from you if you do not use it. If you use it, replace the executables first, and then write `capture`. An earlier build rejects `capture` and the `capture` of a route as unknown setting keys, and so do the records shipper and the certificate renewal, which read the same configuration file.
- The search of the logs in the DB (see section 7.7) needs nothing from you if you do not use it. If you use it, replace the executables first, and then write `records.search`. An earlier build rejects `records.search` as an unknown setting key, and so do the proxy, the admin process, the records shipper, and the certificate renewal, which read the same configuration file, so none of them would start. To go back, remove `records.search` first. The tables in the DB are not changed by the search or by this version.
- IP reputation (see section 6.12) needs nothing from you if you do not use it. If you use it, replace the executables first, and then write `reputation_store` and `reputation`. An earlier build rejects both as unknown setting keys.
- A Coraza generation now inspects XML bodies that the proxy used to refuse with 415, and forwards the request to the upstream if it passes inspection. To refuse XML from the first start of the new proxy, prepare a generation in block mode with the `Content-Type` rule in section 4.10. Import it and choose it with `rules activate` before you start the new proxy (importing alone does not change the chosen generation). If you import it in 0.3.0, the trial has no XML request and `--accept-block` is not needed. If you import it in 0.4.0, see "Accepting a Block in the Trial" in section 4.2.
- Check that the operator rules loaded by each Coraza generation use neither ID 4000004 nor the reserved variable name `reserved_xml_error` (the name is rejected even inside `msg`). From 0.4.0, a `setvar` without a value (`setvar:tx.name` or `setvar:!tx.name`) and the macro `%{JSON}` are also rejected. Give the `setvar` a value (`setvar:tx.name=1` or `setvar:!tx.name=1`), and remove `%{JSON}`. If necessary, correct the rules, import the generation again, and choose it before updating. Using the chosen generation as it is does not run the trial, and `config check` does not show whether the new inspector process can build it.
- Use the same build for the proxy and the inspector process. With the new proxy and the inspector process of 0.3.0, the XML request in the trial cannot be inspected unless a rule blocks it first, and the import fails (`--accept-block` does not accept a failure to inspect a request). If a rule blocks the request first, passing the trial does not establish that the builds match. Between 0.5.0 and 0.5.1, the proxy and the Coraza inspector process cannot be combined: if they do not match, a proxy that uses a Coraza generation does not start. Between 0.5.1 and 0.5.2, the proxy and the ModSecurity inspector process cannot be combined.

For the details, see "Updating from 0.3.0", "Updating from 0.5.0", and "Updating from 0.5.1" in Appendix A (Operator Reference).

### Restarting With a Socket Unit

When the proxy takes its listening sockets from a socket unit (`socket_activation`, see "Socket Unit" in section 3.5), an update does not refuse new connections. Replace the executables, check the configuration with `config check`, and restart the service unit with `systemctl restart tukuyomi-core.service`. Do not restart the socket unit: it closes the sockets. The connections that arrive while the old proxy stops and the new proxy starts wait in the queue of the socket, and the new proxy accepts them when it is ready.

This is not an update without effects. A connection that the old proxy accepted but that sends its first request after the stop began gets 503; at most one connection for each listener that waits for a free slot of `max_conns` is reset; WebSocket tunnels, responses of routes with `stream`, and requests that last beyond `stop_wait_ms` are cut; QUIC connections are cut; and the rate limit tables, the failure counts, drains, and weights of the upstream servers, the key of sticky cookies, and the metrics start again. The monitoring listener and the control socket are closed while the proxy restarts. Section 3.5 lists these, and also shows how to move to a socket unit and how to go back.

### Backup Before an Update

Before an update, back up the configuration file, the rules store (`rules.store.dir`), the managed store (`managed.dir`), and the admin store (`admin.store.dir`), leaving out any that you do not use.

While you take the backup, stop the following. Skip what you do not use.

- The notification process. Stop it before the proxy; if you do not, the stop of the proxy may be notified.
- The admin process, the proxy, and the records shipper.
- The certificate renewal timer, and the timer of the reputation list fetch (`tukuyomi-core-reputation.timer`).

After you stop them, check that a running certificate renewal (`tukuyomi-core-acme.service`), reputation list fetch (`tukuyomi-core-reputation.service`), and manual `reputation import` have finished, and then take the backup. Keep the owners and permissions as they are. The backup also holds password hashes, two-factor authentication secrets, the SHA-256 of API token secrets, private keys, and so on, so put it in a directory that only root can read. With the example directories and units from Chapter 3, the commands are as follows. Remove the units and directories that you do not use from the arguments.

```bash
sudo systemctl stop tukuyomi-core-notifications.service tukuyomi-core-admin.service tukuyomi-core.service tukuyomi-core-records-ship.service tukuyomi-core-acme.timer tukuyomi-core-reputation.timer
systemctl is-active tukuyomi-core-acme.service tukuyomi-core-reputation.service
```

Check that neither result of `is-active` is `activating`. Wait for any that is.

```bash
sudo install -d -m 0700 /var/backups/tukuyomi-core
sudo tar -C / -cpf /var/backups/tukuyomi-core/before-update.tar etc/tukuyomi-core/config.json var/lib/tukuyomi-core/store var/lib/tukuyomi-core/managed var/lib/tukuyomi-core/admin var/lib/tukuyomi-reputation
```

The log directory (`records.dir`) and the work directory (`kernel.tmp_root`) are not included in the backup. The certificates and keys inside the managed store are included, but those that you keep outside the store (for example, `tls/` in Chapter 3) are not, so keep a separate copy of them. The backup also leaves out the URL, key, and CA files of the notifications and their state directory (`notifications.dir`), and the URL and CA files of the reputation list fetch. Keep a separate, protected copy of the URL, key, and CA files. The state files do not need to be kept.

Include the reputation list store (`var/lib/tukuyomi-reputation`) when you use IP reputation. Do not run `reputation import` or `reputation fetch` while you take the backup and while you restore it. Only when you restore the store as well does the list in use go back to the one at the time of the backup. The store from before the restore stays where you moved it.

### Updating from 0.1.0

In 0.2.0, you can choose the inspection engine for each upstream (see Chapter 4). To update, take the backup described above, and then replace the executables. Once the executables are replaced, the 0.1.0 configuration file, rules store, and managed store are read as they are. If you do not write the new setting keys (`kernel.default_engine`, the `engine` of an upstream), the proxy runs with only one engine, as in 0.1.0.

- **If you had chosen a Coraza generation in 0.1.0**: you do not need to write `kernel.default_engine`. The `current` written by 0.1.0 is read as Coraza's chosen generation. `config check` writes `accepted`, and at start only one `start: rules engine coraza` line appears. `current` is not rewritten, and no `current.*` is added.
- **If you had chosen a ModSecurity generation in 0.1.0**: set `kernel.default_engine` to `modsecurity`. Without it, both `config check` and start write the line `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` and are refused (exit 1). The rules store does not change.

Use the same build for the admin process, the proxy, and the records shipper. Note the following.

- The updated admin process does not choose generations or roll back for an earlier version of the proxy (409).
- The records shipper rejects unknown setting keys in the configuration file, so before you write `kernel.default_engine` or the `engine` of an upstream, replace the records shipper with the same build. The 0.1.0 proxy also rejects a configuration file that has `kernel.default_engine`, with `configuration has an unknown key` (exit 2).
- Replace all the executables with those of the same release, and then restart the admin process, the proxy, and the records shipper, in that order. With the admin process restarted first, the updated admin process refuses generation choices and rollbacks for the earlier proxy with 409 during the changeover. It only refuses them, so the rules store and the switch history do not change.

### Going Back to the Previous Version

To go back to the previous version, restore the backup taken before the update and start the executables of the previous version. The steps are the same for every version.

1. If you use notifications, first stop the notification process and disable it with the following command. If you only stop it, the unit starts again when the host next starts, and the executable of the earlier build fails on `notify`.

   ```bash
   sudo systemctl disable --now tukuyomi-core-notifications.service
   ```

   If you fetch the reputation list, do the same for its timer: stop and disable it with `sudo systemctl disable --now tukuyomi-core-reputation.timer`, and wait for a running `tukuyomi-core-reputation.service` to finish. Then stop the admin process, the proxy, the records shipper, and the certificate renewal timer, and wait for a running `tukuyomi-core-acme.service` to finish, if there is one.
2. Move the current configuration file and the directories you backed up aside under other names (keep them; do not delete them).
3. Restore the backup.
4. Put back the executables of the previous version, and confirm that `config check` of the previous version writes `accepted`. When you go back to a build without notification support, also make sure that the restored configuration has no `notifications`.
5. Start the admin process, the proxy, and the records shipper in this order, and start the certificate renewal timer. Only when both the restored build and the configuration support notifications, start the notification process after the proxy with `sudo systemctl enable --now tukuyomi-core-notifications.service`. In the same way, start the timer of the reputation list fetch with `sudo systemctl enable --now tukuyomi-core-reputation.timer` only when both support it.

For the backup taken in the example above, steps 2 and 3 are as follows. Remove the lines of the directories that you did not back up.

```bash
sudo mv /etc/tukuyomi-core/config.json /etc/tukuyomi-core/config.json.after-update
sudo mv /var/lib/tukuyomi-core/store /var/lib/tukuyomi-core/store.after-update
sudo mv /var/lib/tukuyomi-core/managed /var/lib/tukuyomi-core/managed.after-update
sudo mv /var/lib/tukuyomi-core/admin /var/lib/tukuyomi-core/admin.after-update
sudo mv /var/lib/tukuyomi-reputation /var/lib/tukuyomi-reputation.after-update
sudo tar -C / -xpf /var/backups/tukuyomi-core/before-update.tar
```

The following changes made after the update are lost.

- The generations you imported or chose
- The versions and applies of the managed configuration
- The users, API tokens, and sessions you made
- Audit log lines in the admin store

The log directory is not restored, so the logs written after the update remain.

If you wrote `expose_waf_debug_headers`, `block_response`, or `upstream_error_response` after the update, restoring the backup also returns the configuration to what it was before you wrote them. If you go back to the previous version while keeping the updated configuration, remove these setting keys, including explicit `false` values and `{}`, from the configuration file, from the managed version that you select, and from the host policies, because the previous version does not know them. Remove the whole of an entry that has only these setting keys. Then check which entry is chosen and which access control and rate limit apply.

A managed version cannot be changed. Select an existing version that does not have these setting keys, or import a document without them with `managed import` and select that version. If the original version has an explicit `false` for the global `expose_waf_debug_headers`, turning the headers off in the admin screens leaves the `false` in place. Finally, run `config check` with the previous version.

For how to go back after you wrote `reputation_store`, `reputation`, `notifications`, and `capture`, and for other notes, see "Going Back to the Previous Version" in Appendix A (Operator Reference).

## 9.5 Taking an Upstream Server Out of Service

To work on an upstream server (an update, a restart, or maintenance) without failing the requests that it is serving, drain it first. The proxy sends a draining server no new requests, and the requests in progress and the WebSocket tunnels on it continue. You do not edit or reload the configuration: an operator or above drains a server on the Upstream status screen or with the admin API (see "Upstream Status" and "Upstream status screen" in Appendix B (Admin Reference)).

1. Open the upstream on the Upstream status screen, press "Drain" for the server, and confirm. The server's "State" becomes "Draining". If no other server of the upstream can be chosen, the confirmation says that every request to the upstream will fail with 502. In that case, make another server usable first, or cancel. Draining acts on the server of that upstream only: if another upstream has a server at the same address, drain it there too.
2. Wait until the server's "Requests in progress" is 0. The screen does not refresh by itself, so press "Reload". `tukuyomi_upstream_server_requests_in_progress` in `/metrics` shows the same number. A request counts until its response body or its tunnel ends, so a server with a long WebSocket tunnel stays above 0 until the tunnel closes. The proxy does not cut a tunnel. Decide whether to wait for it or to stop the server anyway.
3. Do the work on the server.
4. Press "Stop draining". When the server's "State" is "Usable", it takes requests again. If failures were counted against the server while it was down, it may stay "Excluded" for up to `fail_timeout_ms`. Press "Clear failure counts" to make it usable at once. If the upstream has a health check, the server may also show "Unhealthy" until its check succeeds again. Clearing failure counts does not change that (see section 9.6).

If the upstream has sticky sessions, a request whose cookie names the draining server goes to another server, and the response sets a cookie that names the other server. The later requests of the client then go to that server while it can be chosen (see section 9.7).

Draining and weight overrides are kept in the proxy's memory.

- A configuration reload keeps them for a server that stays in the upstream, so you can apply a managed configuration version while a server is drained.
- Restarting the proxy clears them. A server that was drained takes requests again as soon as the proxy starts, so drain it again if the work is not done.
- To lower a server's share of the requests without taking it out, override its weight (1 to 100) on the same screen. "Remove override" returns it to the configured weight. An override is lost when the proxy restarts, so to keep a weight, write it in the configuration.

## 9.6 Servers That Fail the Health Check

When an upstream has the `health` setting, the proxy sends a request to each server of the upstream at a fixed interval, and does not choose a server that fails the check. For the settings and for what counts as a success, see `upstreams` under "`forward`" in Appendix A (Operator Reference). This section covers how to read the state of such a server and how to tune the check.

A server is healthy until its checks fail. Right after the proxy starts, or after a reload that did not carry the state over, a server is used before its first check, and the Upstream status screen shows "Not checked yet" for it until then.

To see which server fails the check, and why:

1. Open the upstream on the Upstream status screen. A server that fails the health check shows "Unhealthy" in "State", with how many seconds ago it was last checked and, when the last check got a status code, that code. The screen does not refresh by itself, so press "Reload" for the latest state. `tukuyomi_upstream_server_unhealthy` in `/metrics` is 1 for the server.
2. To see why the last check failed, read `health.reason` in the response of `GET /api/upstreams/<name>` (see "Upstream Status" in Appendix B (Admin Reference)). `status` means that the server answered with a status code outside the range that counts as a success (200 to 399 unless you set `status`): request the `path` of the check yourself and see what it returns. `connect`, `send`, `head`, and `invalid` mean that the connection, the request, or the response did not work. `send` also covers a server that takes the connection and then closes or resets it without answering. `timeout` means that the server did not answer within `timeout_ms`.
3. Fix the server, or the `path`, `host`, or `status` setting. When its checks succeed `passes` times in a row, the server is chosen again. Nothing else brings it back: "Clear failure counts" and "Stop draining" do not change an unhealthy server, and a request that succeeds does not either. A draining server is checked as well, so a server that recovers while it is draining is already healthy when you stop draining it.

If every server of an upstream is unhealthy, every request to the upstream fails with 502 until one of them is healthy again. This holds for an upstream with one server too.

To keep a server that goes up and down from coming and going, raise `passes`. A server is chosen again only after its checks succeed that many times in a row, so a server that keeps failing and recovering stays out until it has been stable for about `passes` times `interval_ms`.

## 9.7 Keeping a Client on the Same Server

When an upstream has the `sticky` setting, the proxy sets a cookie on the responses of its servers, and sends a later request that carries the cookie to the server that answered before. Use it when the servers of an upstream keep a session in their own memory, so that a client has to come back to the same server. With the managed configuration, the Upstreams screen edits the setting (see "Admin Screens" in Appendix B (Admin Reference)). For the settings and the cookie, see `upstreams` under "`forward`" in Appendix A (Operator Reference).

- **What the cookie holds**: the server that answered and the time the cookie expires, signed by the proxy. The value does not show the address of the server. The proxy treats a cookie as absent when it was changed, has expired, was set by another upstream, or names a server that is not in the upstream.
- **Which server answers**: when the cookie names a server that can be chosen now, the request goes to that server. Otherwise the server is chosen in the way the upstream uses (`balance`), and the response sets a cookie that names the server that answered. A server that is draining, unhealthy, or excluded cannot be chosen, so a request whose cookie names such a server goes to another server, and the response sets a cookie that names the new server. A cookie that names a backup server is not used while a server that is not a backup can be chosen.
- **When the cookie is set**: when the request had no usable cookie, when the cookie names another server than the one that answered, when less than half of `ttl_ms` is left, and when the cookie expires later than `ttl_ms` from now (after you shorten `ttl_ms`). A response that the proxy makes itself, such as a 502, a 503, or a block, does not set it.
- **Cookies of the same name**: two upstreams that have `sticky` cannot use the same cookie name, and the configuration is refused. When you leave `cookie` out, the name comes from the name of the upstream, so check upstreams whose names differ only in characters that become "_" (for example, `api-v1` and `api_v1`).
- **Changes and restarts**: if you rename the upstream or change `cookie`, the cookies that clients hold stop working, and the next response sets a new one. The same happens to all cookies when the proxy restarts. A reload does not change them (see section 9.2).
- **More than one proxy**: the key that signs the cookies belongs to one proxy process, so a cookie that another proxy made is not used (see `upstreams` under "`forward`" in Appendix A (Operator Reference)). When you put two or more proxies behind a load balancer, a cookie does not go from one proxy to another: the proxy that gets the request takes it for no cookie and sets its own. A client stays with its server only if the load balancer sends it to the same proxy each time.
- **TLS**: the cookie has `Secure` when the request came in on a TLS listener. With `same_site` set to `none`, the proxy sets no cookie on a plain listener, because browsers drop a `SameSite=None` cookie that has no `Secure`.

## 9.8 Sending a Small Share of Requests to a New Version

To try a new version of the application on a small share of the requests, write its server in the same upstream as the servers of the current version, with a small `weight`, and raise the weight step by step (a canary). This needs no setting key of its own. The proxy sends each server a share of the requests that follows its weight: the share of a server is its weight divided by the sum of the weights of the servers that can be chosen now. Because the new server is in the same upstream, the engine that inspects the requests and the bypass routes are the same whichever server a request goes to. For how each `balance` uses the weights, see `upstreams` under "`forward`" in Appendix A (Operator Reference).

With one current server of weight 19, the share of the new server is as follows.

| `weight` of the new server | Share of the new server |
|---|---|
| 1 | 5% |
| 2 | about 9.5% |
| 5 | about 21% |
| 19 | 50% |

These are the shares that the weights give with `round_robin` (the default) and, over many keys, with `hash`. With `least_conn`, the proxy compares the requests in progress divided by the weight, so the weights alone do not fix the share.

1. **Add the new server with a small weight.** Write the new server in the `servers` of the upstream, with every setting key of a server. Write `backup` as `false`, and `max_fails` as 1 or more, because failures are not counted when it is 0 and the server is then never excluded for them.

   ```json
   "servers": [
     {"address": "192.0.2.11:8080", "weight": 19, "max_fails": 3, "fail_timeout_ms": 10000, "backup": false},
     {"address": "192.0.2.12:8080", "weight": 1, "max_fails": 3, "fail_timeout_ms": 10000, "backup": false}
   ]
   ```

   Apply the change. Without `managed`, edit the configuration file, reload with `systemctl reload`, and check the `reload: configuration replaced` line in the log (see section 9.2). With the managed configuration, edit the upstream on the Upstreams screen and press "Save and apply" (see Chapter 5). If the upstream has a health check, a server that was added takes requests before its first check (see section 9.6). If the upstream had only one server, the failures that were counted for it before can exclude it as soon as the second server is added, and then the new server takes every request for up to `fail_timeout_ms`. Check the Upstream status screen right after you apply.
2. **Watch the new server.** Open the upstream on the Upstream status screen. The "State" of the new server is "Usable", and "Weight" and "Requests in progress" show its load. `/metrics` has `tukuyomi_upstream_server_usable`, `tukuyomi_upstream_server_excluded`, `tukuyomi_upstream_server_unhealthy`, and `tukuyomi_upstream_server_requests_in_progress` for it, with its number in "No." as the `server` label. A server that shows "Excluded" or "Unhealthy" gets no requests, and its share goes to the other servers. The proxy does not count a status code that the server returns, 500 for example, as a failure, so it does not take the server out of use for it. To see the errors, count the lines of the request log by `server` and `status` (see section 7.2). `server` is the address of the last server that the proxy tried to connect to for the request.
3. **Raise the share.** An operator or above types a weight (1 to 100) for the new server on the same screen, presses "Override", and confirms (or uses the admin API; see "Upstream Status" in Appendix B (Admin Reference)). It takes effect at once, with no reload, and "Weight" shows it as `1 (override 5)`. Raise it step by step, and watch the new server each time. The override stays through reloads. When the proxy restarts, it is gone, and the new server goes back to the `weight` in the configuration.
4. **Finish.** To leave only the new server in the upstream, do the following.
   1. Drain each current server, and wait until its "Requests in progress" is 0 (see section 9.5). The new server then takes every new request.
   2. In the configuration, delete the current servers, write the `weight` that the new server keeps, and apply it. A reload that takes a server out of the configuration drops its drain.
   3. Press "Remove override" for the new server. An override stays in effect also when you change the `weight` in the configuration, until you remove it or the proxy restarts. If the override and the `weight` are the same, removing it does not change the share.
5. **To go back,** drain the new server (see section 9.5). The proxy sends it no new requests at once, and the requests in progress on it continue. A weight cannot be below 1, so a drain is how you bring its share to 0. When its "Requests in progress" is 0, delete it from the configuration and apply.

To keep a client on the same server every time, use `hash` or `sticky` in the upstream.

- **`hash`**: with `client_ip`, `header`, or `cookie` as the key, a key goes to the same server while the servers that can be chosen stay the same. Raising the weight of the new server moves keys to it only, and the keys that it already has stay with it, so a client does not move back and forth between a current server and the new server as you raise the weight. When the new server cannot be chosen (it is drained, unhealthy, or excluded), its keys go to the other servers until it can be chosen again. A request that is passed on to the next server after a failure is chosen by weight, and not by the key. With `header` and `cookie`, a client can choose which server it goes to by the value that it sends (see `hash` under `upstreams` in Appendix A).
- **`sticky`**: a client whose cookie names a server that can be chosen goes to that server, whatever the weights are (see section 9.7). A change of weight does not move a client that has a cookie, and the weights decide only where a client without a cookie goes. The clients of a server that you drain go to another server, and stay there when the server can be chosen again.

## 9.9 Operational Notes

Here are the points to watch in day-to-day operation.

- **Results of configuration changes**: even when `systemctl reload` reports success, check the result with the `reload: configuration replaced` or `reload: configuration refused` line in the log.
- **Setting keys that cannot change while running**: change them by restarting with `systemctl restart`. When you change setting keys that the admin process, the records shipper, the search process, or the notification process reads, restart those processes too.
- **Rule generations**: a configuration reload does not switch them. Switch generations with SIGUSR1 or in the admin screens.
- **Reloading only certificates and keys**: send SIGUSR2, not SIGHUP. SIGHUP reads the whole configuration file, so it can pick up a configuration that is only half written.
- **Builds of the executables**: use the same build for the admin process, the proxy, the records shipper, the search process, and the notification process.
- **Taking a server out of service**: drain it first, and wait until its requests in progress reach 0 before you start the work. Draining and weight overrides are cleared when the proxy restarts.
- **Servers that fail the health check**: a server that the Upstream status screen shows as "Unhealthy" is not chosen until its checks succeed again. If every server of an upstream fails, requests to it fail with 502 (see section 9.6).
- **Keeping a client on the same server**: drain a server as usual, and its clients move to other servers. Restarting the proxy makes every cookie stop working, and clients get a new one on their next response (see section 9.7).
- **Sending a small share of requests to a new version**: a weight override stays in effect when you change the `weight` in the configuration, so remove it when the rollout is over. The proxy does not take a server out of use for the status codes that it returns, so watch them in the request log (see section 9.8).
- **Backups and going back**: take a backup before an update, and restore it to go back to the previous version.

## 9.10 Notifications (`notifications`)

Notifications check the state of the proxy every 10 seconds and notify you of the following through a webhook.

- **A surge of refusals**: when the total of the requests that a rule blocked and the requests that access control, a rate limit, or IP reputation refused (called the refusals below) reaches a threshold within a set time (the window). You are also notified when it falls below the threshold.
- **Inspection unavailable**: when any inspection engine that is running is not ready. You are also notified when all of them are ready again.
- **The state of the proxy**: when the proxy is starting or stopping, or its state cannot be read. You are also notified when it can be read again.

The notification process, started with `tukuyomi-proxy notify <config>`, sends them. It is a command of the same executable as the proxy, not a separate executable. It reads `/readyz` and `/metrics` of the `status` listener and decides whether to send a notification (see section 9.1). Notifications go only through a webhook, not by e-mail.

A notification is not guaranteed to arrive.

- What happens while the notification process is stopped or restarting is not notified later. The notifications that are waiting are also lost at a restart.
- A notification that fails to send is tried at most 3 times. It is sent again only after `dns`, `connect`, or `timeout`, or after HTTP 408, 429, or 5xx. The second attempt comes 1 second after the first failure, and the third 5 seconds after the second. A notification that has still not been sent 300 seconds after it was made is dropped. A notification that failed and will not be tried again counts as `failed`, and one that was dropped while it waited counts as `dropped`.
- Up to 32 notifications can wait. When the queue is full, notifications are dropped (for the order, see "What Is Not Guaranteed" under "Notifications" in Appendix A (Operator Reference)).
- The same notification may arrive more than once. Even if the receiver accepted it, a connection that is cut before the response arrives is counted as a failure, and the notification is sent again.

### The Two Forms

Choose the form with `format`.

- `signed_json`: signed JSON. It suits a receiver that you write yourself. The body has the ID of the notification (`event_id`), the time, the kind, the state, and so on, with no request path or client address. With the signature in `X-Tukuyomi-Signature`, the receiver can check the sender, and it can detect duplicates by `event_id`. For the steps to check the signature, see "The Webhook" under "Notifications" in Appendix A (Operator Reference).
- `slack`: Slack-compatible `{"text": "..."}`. The text is a single English sentence. There is no signature and no `event_id`, so the sender cannot be verified and duplicates cannot be detected. Anyone who knows the URL can send notifications (see "Conditions for the Installation" below).

With either form, the receiver should return 2xx. A 3xx is treated as a failure, and the process does not follow redirects. It does not read the body of the response.

### Deciding the Thresholds

Decide the thresholds after you have seen the usual numbers. Watch `tukuyomi_waf_rule_hits_total{decision="block"}` and `tukuyomi_policy_refusals_total` in `/metrics` for a while, and find the usual number of refusals within the window (`window_ms`, 60 seconds by default). Set `active` well above that, and `escalated` above `active`.

- The refusals are the sum of the increases in the counters over the window. Below `active` is `quiet`, from `active` up to `escalated` is `active`, and `escalated` or more is `escalated`. Every change of state is notified.
- While a problem continues, the same state is notified again once `cooldown_ms` (15 minutes by default) or more has passed since the previous notification. This is a new notification, and it has a new `event_id`.
- The first values that the notification process reads are only the starting point for counting the increases, and they are not judged. Until the window is complete (about 60 seconds by default), the state of the refusals is not decided. An observation that cannot be read also makes the window start over.
- Requests that were let through in detect-only mode and the 403 of the `access` of a route are not counted.

When the state of the proxy cannot be read, the proxy has not necessarily stopped. The same happens when the process cannot connect to the `status` listener or when a response is broken. The process notifies you when two reads in a row fail. When the proxy itself answers `stopping` at `/readyz`, it means that the proxy is shutting down. Notifications do not tell you that the shutdown has finished.

### Getting Started

The paths and the OS user name follow the examples in Chapter 3. In this order, the proxy is restarted only once if `status` already exists, and the secret files are hidden from the other services before you place them.

1. Prepare `status` (see section 9.1). If you already have it, use its `listen` as it is. If you do not, add it as described in section 9.1 and restart the proxy. The notification process reads the state from this `status.listen`, so you cannot write `notifications` without `status`. Then find the usual number of refusals in `/metrics` and decide the thresholds (see "Deciding the Thresholds" above).
2. Create two empty directories. `/etc/tukuyomi-notifications` is where the URL, key, and CA files go, and `/var/lib/tukuyomi-notifications` is where the notification process keeps its state file (`dir`). The lines of `InaccessiblePaths=-…` in step 4 skip a path that does not exist when the service starts, so create both before you restart any service.

   ```bash
   sudo install -d -m 0755 /etc/tukuyomi-notifications
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-notifications
   ```

3. Write `notifications` in the configuration file, and check it with `config check` (see section 3.6).

   ```json
   "notifications": {
     "dir": "/var/lib/tukuyomi-notifications",
     "window_ms": 60000,
     "active": 100,
     "escalated": 500,
     "cooldown_ms": 900000,
     "webhook": {
       "format": "signed_json",
       "url_file": "/etc/tukuyomi-notifications/webhook.url",
       "ca_file": "/etc/tukuyomi-notifications/roots.pem",
       "secret_file": "/etc/tukuyomi-notifications/webhook.key"
     }
   }
   ```

   Do not write the URL or the key in the configuration; write only the paths of the files. For `slack`, set `format` to `slack` and do not write `secret_file`. You can leave out `window_ms` and `cooldown_ms`. The checks of the notifications do not open the URL, key, or CA file or `dir`. When `notify test` and the notification process start, they check the contents, owner, and permissions of the URL and key files, and the contents of the CA file.

4. Save the unit of the notification process (the example in section 3.5) as `/etc/systemd/system/tukuyomi-core-notifications.service` as root, and add lines to the existing units that you use (see section 3.5). Then run `daemon-reload` and restart the proxy and, if you use them, the admin process and the records shipper.

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl restart tukuyomi-core.service
   sudo systemctl restart tukuyomi-core-admin.service tukuyomi-core-records-ship.service
   ```

   Run the last line only for the units that you use. The certificate renewal (`tukuyomi-core-acme.service`) takes the added lines the next time it runs. If a run of `tukuyomi-core-acme.service` is in progress, or a run of `tukuyomi-core-reputation.service` if you fetch the reputation list, wait for it to finish before you go on to step 5. A configuration reload that adds `notifications` is refused as a whole, so restart the proxy (see "Changing Settings" below). The notification process is not started yet (step 8).

5. Place the URL, key, and CA files. Create the file that holds the URL with an editor, in a place that only root can read (for example, `/root/webhook.url`). Do not write the URL on a command line, because it stays in the shell history. Write only one URL, the destination, in the file. Put in the CA file (`roots.pem`) the PEM of the CA that verifies the certificate of the destination (1 to 100 certificates, up to 1 MiB). The certificate bundle of an OS often has more than 100 certificates, and then you cannot specify it.

   ```bash
   sudo install -m 0600 -o tukuyomi -g tukuyomi /root/webhook.url /etc/tukuyomi-notifications/webhook.url
   sudo install -m 0644 -o root -g root roots.pem /etc/tukuyomi-notifications/roots.pem
   ```

   For `signed_json`, also create and place the signing key file. The key is 32 random bytes written as 64 lowercase hexadecimal digits.

   ```bash
   sudo sh -c 'umask 077; openssl rand -hex 32 > /root/webhook.key'
   sudo install -m 0600 -o tukuyomi -g tukuyomi /root/webhook.key /etc/tukuyomi-notifications/webhook.key
   ```

   Securely provision the same key on the receiver. Keep the original files in `/root` as a copy in a protected place, or delete them. The backup before an update does not include the URL, key, or CA files (see section 9.4).

6. Use the outbound rules of the host (the firewall) to block connections on port 443 to your own public IP address and to the admin route (see "Conditions for the Installation" below). `notify test` and the notification process both run as the OS user of the service, so a rule for that OS user covers both. It also covers the connections that the proxy, which runs as the same OS user, makes to upstreams, and those that `acme renew` makes to the CA, if the destination matches the rule.

7. Use `notify test` to send one test notification to the real destination.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy notify test /etc/tukuyomi-core/config.json
   ```

   The test makes one delivery attempt with a 10-second timeout and does not retry. If it was sent, the standard output has `sent` and the exit value is 0. If it was not sent, the standard error has `notify test: the test notification failed: <kind>` and the exit value is 1. `<kind>` is one of `dns`, `address`, `connect`, `tls`, `timeout`, `invalid_response`, and `local`. When the HTTP status is 300 to 599, the line has `http 404` or the like instead. The exit value is also 1 when the URL, key, or CA file cannot be used, with a line that names the part, such as `notify test: the webhook secret_file cannot be used`. A wrong argument or configuration, and a configuration without `notifications`, give exit 2. The destination gets a real notification, so something real happens there, such as a message in a channel. Run the command with that in mind.

8. Start the notification process.

   ```bash
   sudo systemctl enable --now tukuyomi-core-notifications.service
   ```

   If the log of the notification process has the line `notifications: ready`, it has started. If you use the admin process, refresh the Overview screen after the first observation, and check the state, the observation, and the inspector on the "Notifications" card.

The URL of the destination starts with `https://`, and the only port is 443. The notification process does not send to special-purpose IP addresses (such as private addresses and documentation addresses). For the limit on sending to the proxy itself, see "Conditions for the Installation" below. It looks up the name again each time it sends.

### Conditions for the Installation

- **Outbound rules of the host**: use the outbound rules of the host (the firewall) to stop the notification process from sending to your own public IP address or to the admin route (step 6). The notification process refuses a destination as the proxy itself only when an entry of `proxy.listeners`, `status.listen`, or `admin.listen` in the configuration that it read at its start matches both the IP address and the port of the destination (port 443). A listener on the same IP address at another port does not cause a refusal. When the proxy listens on 443 on all addresses, the configuration does not tell the public IP address of the host itself. So even if the URL points to that IP address, or to the host name of the admin route (a name that resolves to your own public IP address), the notification process cannot tell. After you change the listener addresses, restart the notification process too.
- **The whole URL can be a secret**: anyone who knows a Slack-compatible URL can send to it, so treat the whole URL like a password. Keep the file at 0600, and do not put it where the users of the admin screens can read it. The path of the URL may remain in the access logs of the receiver and of any relay.
- **Where the files go**: keep the URL, key, and CA files outside the `dir` of `notifications`, and do not share the URL and key files with anything else. The URL file and the key file cannot be inside `admin.crs_dir` either: when a CRS is imported, the `.data` files inside are taken into a generation, and the users of the admin screens can read them. Keep the CA file outside `admin.crs_dir` too. If you put, for example, `roots.pem` there, the configuration check passes, but the CRS import is refused. A CA file that you share with the CA of an upstream or of ACME must be in a place that those services can read. If you put it in `/etc/tukuyomi-notifications`, it is hidden from them, and they cannot read it. The `dir` and each file of `notifications` also cannot overlap the rules store, `kernel.tmp_root`, `records.dir`, the admin store, the directory of `admin.control`, the managed store, `challenge_dir` of ACME, or the reputation list store.
- **Where the CA file is**: the owner and permissions of the CA file are not checked. Keep the OS user of the service from changing the file and the directory that holds it. If they can be changed, you can no longer be sure that the destination is the right one.

### Checking the State

Check the state of the notifications with `GET /api/notifications` of the admin API (viewer or above) and with the "Notifications" card on the Overview screen. The notification process writes its state file about every 10 seconds. The Overview screen reads the state only when you open it or refresh it. If a `running` or `stopping` state is 30 seconds old or more, the card shows "Not updating" (`stale`) and only the time of the last update. The process may have stopped, or it may be unable to write its state. The card shows the observation, the inspector, the state of the refusals, the result of the last delivery, and the numbers waiting, failed, and dropped. It has no button to send or test. Run the admin process as the same OS user as the notification process (see section 3.5). For the details, such as what the card shows in each case and when the API returns 503, see "The State File and the Admin API" under "Notifications" in Appendix A (Operator Reference) and "Admin Screens" in Appendix B (Admin Reference).

The log of the notification process goes to the standard error (the journal). Unlike the proxy's logs, it is not written to the `records` files, and it does not appear in the log search of the admin screens (see section 7.2). When the process gives up on a notification, it normally writes the line `notifications: a notice was not delivered: <kind>`.

### Changing Settings

- The notification process reads the configuration and the secret files only once, at start. After you change the URL, key, or CA file, or the configuration, restart the notification process.
- If a running proxy is made to reload a configuration that adds, removes, or changes `notifications`, the whole configuration is refused (`notifications cannot change while running`). If you also add `status`, the refusal names `status` first. `config check` accepts such a change, so be careful. To make the change, restart the proxy. If you use the admin process, restart it too, because it decides at its start the `dir` that `GET /api/notifications` reads.
- Even with `managed`, write `notifications` in the configuration file. It cannot be written in a version.
- To stop only the notifications, stop the unit of the notification process. The proxy and the admin process are not affected. Before you remove `notifications` from the configuration, run `sudo systemctl disable --now tukuyomi-core-notifications.service`. A notification process that starts with a configuration without `notifications` ends with exit 2, and the example unit with `Restart=on-failure` restarts it again and again.

For updating the executables and going back to the previous version, note that the earlier build refuses a configuration file that has `notifications` (see section 9.4).

For the detailed rules of the setting keys, the state file, the admin API, the body that is sent, and how to check the signature, see "Notifications" in Appendix A (Operator Reference).

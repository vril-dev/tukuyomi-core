# Chapter 3. Deployment with systemd

In Chapter 2, you started tukuyomi core by hand from a terminal. This chapter describes how to deploy it so that it keeps running as a systemd service on a single Linux host. For the steps of the first start, see Chapter 2.

This chapter covers the following:

- The requirements, and where to place the executables
- The OS user and the directories
- The six kinds of units (the proxy, the admin process, the records shipper, the certificate renewal timer, the notification process, and the reputation list fetch timer)
- The checks before start
- `systemctl reload`, and how to send signals
- How the inspector process restricts its own privileges
- Placing the proxy behind a load balancer (the PROXY protocol)

## 3.1 Deployment Overview

tukuyomi core runs as several processes with different roles. Under systemd, the proxy, the admin process, the records shipper, and the notification process each run in their own unit. The inspector processes have no unit, because the proxy starts them as child processes.

| Component | Executable | When it is needed |
|---|---|---|
| Proxy | `tukuyomi-proxy` | Always |
| Inspector process (Coraza) | `tukuyomi-inspector` | Specify it with `kernel.inspector` in the configuration. This setting key cannot be omitted, so write it even on a host that uses ModSecurity generations only |
| Inspector process (ModSecurity) | `tukuyomi-inspector-modsecurity` | When you use a ModSecurity generation, or when you set `modsecurity` as the default engine or an upstream engine |
| Admin process | `tukuyomi-proxy admin <config>` | When you use the admin API and the admin screens |
| Records shipper | `tukuyomi-records-ship` | When you ship logs to PostgreSQL or MySQL |
| Notification process | `tukuyomi-proxy notify <config>` | When you send notifications through a webhook |

- The proxy, the admin process, the records shipper, and the notification process read the same configuration file (a single JSON file). Run all four as the same OS user. The inspector processes also run as the same OS user as the proxy.
- The admin process and the notification process use the same executable as the proxy, `tukuyomi-proxy`.
- When you fetch a reputation list, a service that ends quickly also runs `tukuyomi-proxy reputation fetch <config>` with the same configuration file and OS user (see section 3.5).
- For the role of each component, see Chapter 1.

## 3.2 Requirements

The requirements are as follows.

- **Linux**: tested on x86_64 only.
- **Linux with Landlock and seccomp filters enabled**: an inspector process restricts its own privileges with Landlock and a seccomp filter after it reads the rules (see section 3.8).
  - On a Linux without Landlock, or in an environment where the `seccomp` system call fails, the inspector process does not start (exit 14). The proxy does not start either, and the log shows `stop: the kernel failed, engine <engine>: Exit(14)`. Both the `rules import` trial and the admin process's import trial fail. No setting lets it run without the restriction.
  - `rules import` shows the reason in its `the inspector said:` line. When the seccomp filter cannot be installed, the line has `start: sandbox: seccomp:`.
  - For Landlock, you need Linux 5.13 or later, with `landlock` in the LSM list, which you can check in `/sys/kernel/security/lsm`. Which distributions enable Landlock by default has not been checked.
  - For seccomp, the Linux kernel must support seccomp filters (`CONFIG_SECCOMP_FILTER`), and the environment must not refuse the `seccomp` system call. A container profile or another system-call filter can refuse it. Which container profiles allow it has not been checked.
  - What can be restricted depends on the Linux version. Section 3.8 has a table of what each version restricts.
- **glibc and libstdc++**: the release executables need glibc 2.39 or later. The ModSecurity inspector process also needs the libstdc++ symbols `GLIBCXX_3.4.29` and `CXXABI_1.3.15`. On an older Linux, build from source.
- **Shared libraries of the ModSecurity inspector process**: the host that runs it needs only libstdc++, libgcc_s, libc, and libm. libmodsecurity, YAJL, and PCRE2 are statically linked into the executable.
- **Processes and memory**: one proxy always runs, plus one inspector process for each started engine. More inspector processes run during a generation switch and during an import trial. For a guide to memory use, see "Choosing the Inspection Engine" in Appendix A (Operator Reference).
- **Shipping logs to a DB**: you need a PostgreSQL or MySQL server. Shipping has been tested with PostgreSQL 16 and 18 and MySQL 8.0. The file system of the log directory must also return the file creation time (btime of `statx`), and only ext4 has been tested.
- **Building from source**: what the build needs (Rust, a C compiler, Go, and others) is listed in "Requirements" in Build and Deployment (`docs/build/binary-deployment.md`), which is part of the documentation in the repository (`docs/`; English in `foo.md`, Japanese in `foo.ja.md`).

## 3.3 Where to Place the Executables

For downloading the release tarball, checking its SHA-256, extracting it, and placing the executables, see section 2.3. The CRS (OWASP Core Rule Set) is not bundled, so fetch it with the steps in section 2.6. This section covers what to decide for a production deployment.

- Place the executables in a directory that the OS user of the service cannot modify (owned by root), for example `/opt/tukuyomi-core/bin/`. When you use the ModSecurity inspector process (`tukuyomi-inspector-modsecurity`) and the records shipper (`tukuyomi-records-ship`), place them in the same directory.
- The executables were built on Ubuntu 26.04.1 LTS (glibc 2.43, gcc 15.2.0) with `rustc` 1.94.1 and Go 1.27.2, and have been tested only on the host where they were built.
- The inspector process (`tukuyomi-inspector`) and the TLS library (aws-lc) are statically linked.
- For the steps to build from source, see "Building from Source" in Build and Deployment. Always build the inspector process with `CGO_ENABLED=0`. The ModSecurity inspector process must also be built with a specific compiler version.
- Fetch the CRS as the OS user of the service. If you fetch it as root, `rules import` run as the OS user of the service cannot read the files.

## 3.4 OS User and Directories

### OS User

The proxy does not run as root. If any of the four user IDs of the process (real, effective, saved, file system) is 0, the proxy refuses to start and every command refuses to run, writing a `host check refused` line and ending with exit 1.

- Create a dedicated OS user and run both the service and the commands as that OS user, for example with `sudo -u tukuyomi tukuyomi-proxy ...`.
- Run the admin process (`admin`) and its short-lived commands (`admin bootstrap` and `admin reset`) as the same OS user, because the rules store, the log directory, the control socket, and the managed store can be used only by that OS user (0700). If you run them as a different OS user, none of these can be used.
- Run the records shipper as the same OS user too, because it reads the log directory and writes `ship.state` there. The records shipper does not run as root either.
- `acme renew` also refuses to run as root, because the proxy, which runs as another OS user, cannot read keys created by root.

### Directories and Files

The following table shows example directories and files. The paths and the OS user name are examples. Write every path in the configuration as an absolute path.

| Example | Setting key | Owner and permissions |
|---|---|---|
| The executables in `/opt/tukuyomi-core/bin/` | `kernel.inspector`, `kernel.engines.modsecurity.inspector` (can be omitted) | root. A place that the OS user of the service cannot modify |
| `/etc/tukuyomi-core/config.json` | (the start argument) | root. The OS user of the service must be able to read it. Up to 256 KiB |
| `/var/lib/tukuyomi-core/store` | `rules.store.dir` | The OS user of the service. Permissions 0700 |
| `/var/lib/tukuyomi-core/tmp` | `kernel.tmp_root` | The OS user of the service. Permissions 0700. Do not set setgid |
| `/var/lib/tukuyomi-core/managed` | `managed.dir` (when you use the managed configuration) | The OS user of the service. Permissions 0700 |
| `/var/lib/tukuyomi-reputation` | `reputation_store.dir` (when you use IP reputation) | The OS user of the service. Permissions 0700. Only for the reputation list store |
| `/etc/tukuyomi-reputation/feed.url` | `reputation_store.feed.url_file` (when you fetch the list) | The OS user of the service. Permissions 0600. Root manages the directory that holds it, and the OS user of the service cannot change it |
| `/etc/tukuyomi-reputation/roots.pem` | `reputation_store.feed.ca_file` | The OS user of the service cannot change it (for example, root, 0644) |
| `/var/lib/tukuyomi-notifications` | `notifications.dir` (when you use notifications) | The OS user of the service. Permissions 0700. Holds the state file and the lock of the notification process |
| `/etc/tukuyomi-notifications/webhook.url` and `webhook.key` | `notifications.webhook.url_file` and `secret_file` | The OS user of the service. Permissions 0600. Root manages the directory that holds them, and the OS user of the service cannot change it |
| `/etc/tukuyomi-notifications/roots.pem` | `notifications.webhook.ca_file` | The OS user of the service cannot change it (for example, root, 0644) |
| `/var/lib/tukuyomi-core/tls/` | `cert_file` and `key_file` | The OS user of the service (`acme renew` writes them) |
| `/var/lib/tukuyomi-core/acme/account.key` | `acme.account_key_file` | `acme renew` creates it on the first run (0600) |
| `/var/lib/tukuyomi-core/challenges` | `acme.challenge_dir` | The OS user of the service. A directory dedicated to challenges |
| `/var/lib/tukuyomi-core/records` | `records.dir` | The OS user of the service. Permissions 0700 |
| `/var/lib/tukuyomi-core/capture` | `capture.dir` (when you use request capture) | The OS user of the service. Permissions 0700 |
| `/etc/tukuyomi-core/records-db.dsn` | `records.ship.db_dsn_file` (when you use the records shipper) | The OS user of the service. Permissions 0600. Not owned by root |
| `/var/lib/tukuyomi-core/admin` | `admin.store.dir` | The OS user of the service. Permissions 0700 |
| `/var/lib/tukuyomi-core/control` | The directory in which `admin.control` is placed | The OS user of the service. Permissions 0700. The socket path is up to 107 bytes |
| `/var/lib/tukuyomi-core/crs-4.23.0` | `admin.crs_dir` (when you import the CRS through the admin API) | The directory created in section 2.6. The OS user of the service must be able to read it |
| `/etc/tukuyomi-core/country.mmdb` | `geo.country_db` | root. Permissions 0644 |

- Neither the proxy nor the commands create the directories in the table, so create them beforehand. The contents of each directory are created as follows:
  - `generations/`, `staging/`, `using/`, and so on inside the rules store: the commands and the proxy
  - The log files, the capture files, and the control socket: the proxy
  - What is inside the admin store: the admin process
  - What is inside the reputation list store: the `reputation import` and `reputation fetch` commands
  - What is inside the `dir` of the notifications: the notification process
- Use separate directories for the rules store, the log directory, the capture directory, the admin store, the directory for the control socket, the managed store, the reputation list store, the `dir` of the notifications, and `challenge_dir`. A configuration that makes any two of them the same directory, or places one inside another, is rejected. The reputation list store, the `dir` of the notifications, and the capture directory must also be kept apart from the work directory (`kernel.tmp_root`). The URL and CA files of `feed` cannot be inside these directories either, and the URL file cannot be inside `admin.crs_dir`. Overlap is judged by comparing the paths as written, so do not use symbolic links.
- Each of the rules store, the work directory, the log directory, the capture directory, the admin store, the directory for the control socket, the managed store, the reputation list store, and the `dir` of the notifications is checked: it must not be a symbolic link, must be owned by the OS user of the process, and must have no permissions for the group and other users. The checks are made at different times for each directory, and what happens when a condition is not met also differs (some refuse the proxy start, some keep the inspector process from starting, and so on). For details, see "OS User and Directories" in Build and Deployment.
- The parent directories of these directories are not checked. It is the operator's responsibility to keep other OS users from creating or replacing names inside them.
- If setgid is set on the work directory, the directories created inside it inherit that attribute and fail the permission check, so the inspector process cannot start.
- Write `kernel.inspector` in the configuration even on a host that uses ModSecurity generations only. Write `kernel.engines` only when you use ModSecurity generations (see "`kernel`" in Appendix A (Operator Reference)).

### Country Database

You need the country database only when you use country lists (`deny_countries` and `allow_countries` of `access`). The database is not bundled with the proxy, and the proxy does not fetch it. The operator provides a file in MaxMind DB format (version 2) and places it as in the table above. Its contents are verified against the SHA-256 written in `geo.sha256` in the configuration. For where to place it, how to replace it, and how the country is determined, see Chapter 6.

## 3.5 systemd Units

At the first start, you write the configuration file, fetch the CRS, import a rule set and choose its generation, check with `config check`, and then start the service (see Chapter 2).

This section shows the units for running as a service. If you use the admin process, also start its unit and create the first user (see Chapter 5). If you ship logs to a DB, prepare the DB user and the DB, place the connection string file, write `records.ship` in the configuration, and then start the records shipper unit (see Chapter 7). If you use notifications, follow section 9.10: create the directories, write `notifications` in the configuration, and install the units, and then place the secret files and start the notification process unit. If you fetch a reputation list, follow section 6.12.

The unit examples are in this order: the proxy, the admin process, the records shipper, the certificate renewal timer, the notification process, and the reputation list fetch timer. In the rest of this chapter, the proxy unit is named `tukuyomi-core.service`.

### Proxy Unit

```ini
[Unit]
Description=tukuyomi-core WAF
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy /etc/tukuyomi-core/config.json
ExecReload=/opt/tukuyomi-core/bin/tukuyomi-proxy config check /etc/tukuyomi-core/config.json
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
KillSignal=SIGTERM
TimeoutStartSec=90
TimeoutStopSec=60
LogRateLimitIntervalSec=0
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The proxy sends `READY=1` to systemd after the inspection kernels of all the engines to be started are ready and all the listeners are bound. It sends `STOPPING=1` at the beginning of the stop. `systemctl start`, and units ordered after this unit with `After=`, wait until `READY=1` arrives. With `Type=simple`, the service is considered started as soon as the process is launched.
  - Make `TimeoutStartSec` longer than the sum of the upstream name resolution time (`resolve_timeout_ms`) and the time to wait for the inspection kernel to be ready (`ready_wait_ms`). If `READY=1` does not arrive within this time, systemd stops the proxy.
- Use `KillMode=mixed`. With the default `control-group`, the SIGTERM sent to stop the service also reaches the inspector processes. An inspector process does not handle SIGTERM and exits at once, so the proxy cannot stop the inspector processes in order (finishing the remaining inspections and receiving the termination notice). With `mixed`, SIGTERM reaches only the proxy, and the proxy stops the inspector processes itself before it exits.
- Make `TimeoutStopSec` longer than the sum of `stop_wait_ms`, `kill_grace_ms`, and the 200 ms for writing out the logs (another 200 ms when you use `capture`). If it is shorter, systemd sends SIGKILL before the stop finishes. For the stop sequence, see "Stopping" in Appendix A (Operator Reference).
- Specify `LogRateLimitIntervalSec=0`. With journald's default rate limit, request logs are lost before they reach the journal when many requests arrive at once.
- Logs go to the journal. If the configuration has `records`, the same logs are also written to files. The retention period and size are set in the journald configuration (`SystemMaxUse`, `MaxRetentionSec`, and so on in `/etc/systemd/journald.conf`). The logs contain client addresses and paths, so keep the number of OS users in the groups that can read the journal (`adm` and `systemd-journal` on Ubuntu) to a minimum. For the log format, see Chapter 7.
- Listening on ports 80 and 443 (and on UDP port 443, with `http3`) requires `CAP_NET_BIND_SERVICE`. The ambient capability is inherited by the inspector processes too, but an inspector process discards all capabilities at start.
- Make `LimitNOFILE` larger than the sum of the accepted connections (`max_conns`) and the connections to upstreams, because each connection uses a file descriptor.
- Place the log directory, the capture directory, the directory for the control socket, the admin store, and the managed store inside `ReadWritePaths` (under `/var/lib/tukuyomi-core` in the example above). If you place them elsewhere, add them to `ReadWritePaths`. The proxy only reads the reputation list store, so it needs no permission to write there.
- When the start is refused because of a configuration error or the like, `Restart=on-failure` restarts the proxy every `RestartSec`.

### Admin Process Unit

Run the admin process in a unit separate from the proxy. The executable, the configuration file, and the OS user are the same as the proxy's.

```ini
# tukuyomi-core-admin.service
[Unit]
Description=tukuyomi-core admin
After=network.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy admin /etc/tukuyomi-core/config.json
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=60
LogRateLimitIntervalSec=0
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The admin process sends `READY=1` after it binds the listener and `STOPPING=1` at the beginning of the stop.
- Use `KillMode=mixed`. The admin process starts inspector processes for rule import trials. When the SIGTERM sent to stop it reaches only the main process, the admin process finishes the trial that is running and cleans up the inspector process and the work directory.
- When the admin process receives a stop signal (SIGTERM, SIGINT, or SIGHUP), it closes the listener and waits up to 10 seconds for requests in progress. Make `TimeoutStopSec` longer than these 10 seconds. In case an import trial is running, also add the time to stop its inspector process (`proxy.stop_inspect_ms` and `kernel.kill_grace_ms`).
- Specify `LogRateLimitIntervalSec=0`. The audit log is also written to standard error (the journal), so this keeps it from being lost to the rate limit of journald.
- Use the same inspector executable and work directory as the proxy. The inspector process started for an import trial also restricts its own privileges with Landlock and a seccomp filter, as in the proxy's case.
- The admin process listens on the loopback address `admin.listen` with plain HTTP. With a port of 1024 or higher, `AmbientCapabilities` is not needed.
- What the admin process does is decided by the configuration file as it was at start. Unlike the proxy, it does not reload on SIGHUP (for the admin process, SIGHUP is a stop signal). After you change the configuration, check it with `config check` and then restart with `systemctl restart`. Do not set `ExecReload`. `GET /api/config`, however, reads the configuration file again on each request and shows its values.
- The admin process starts even if the proxy is not running, but while the proxy is not running, it cannot ask for a generation switch or for applying the managed configuration.
- To use it from outside, forward from the proxy's TLS listener to the admin process. For how to write the route, see "Access from Outside" in Appendix B (Admin Reference). The admin screens and the managed configuration are covered in Chapter 5.

### Records Shipper Unit

If you ship logs to a DB, run the records shipper in a unit separate from the proxy. The configuration file and the OS user are the same as the proxy's.

```ini
# tukuyomi-core-records-ship.service
[Unit]
Description=tukuyomi-core records shipper
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-records-ship /etc/tukuyomi-core/config.json
KillSignal=SIGTERM
TimeoutStopSec=150
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The records shipper sends `READY=1` after it finishes its checks at start and `STOPPING=1` at the beginning of the stop. It connects to the DB after `READY=1`. It waits and retries when it cannot connect to the DB, so you do not need to order it after the DB unit.
- Make `TimeoutStopSec` long. The stop signal is not handled until the DB call finishes, so a stop can take as long as 1 to 2 minutes. Even if `TimeoutStopSec` is shorter and the process ends with SIGKILL, the lines and the position enter the DB in the same transaction, so the next start continues from where it left off.
- Place the log directory (where `ship.state` is written) inside `ReadWritePaths`.
- If the DB refuses the login, the records shipper ends with exit 1. `Restart=on-failure` then restarts it every `RestartSec`, and this repeats until you fix the connection string.
- If the DB server's certificate was issued by your own certificate authority, pass a file that contains that certificate authority's certificate with `Environment=SSL_CERT_FILE=<path>`.
- The records shipper reads the configuration file and the connection string file only once, at start (it does not reload on SIGHUP). After you change them, restart with `systemctl restart`. Do not set `ExecReload`.
- The records shipper reads the same configuration file as the proxy, and rejects a configuration file that contains an unknown setting key. Before you write a new setting key (`managed`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, `reputation`, `notifications`, `kernel.default_engine`, the upstream `engine`, and so on) in the configuration, replace the records shipper executable with the same build as the proxy.
- The records shipper starts even if the proxy is not running, and ships the logs that are in the files.
- For the table permissions, the format of the connection string, and how shipping works, see Chapter 7.

### Certificate Renewal Timer

Here is an example that runs `acme renew` every day.

```ini
# tukuyomi-core-acme.service
[Unit]
Description=tukuyomi-core certificate renewal (ACME)
After=network-online.target tukuyomi-core.service
Wants=network-online.target

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy acme renew /etc/tukuyomi-core/config.json
ExecStopPost=+/bin/systemctl kill --kill-whom=main -s SIGUSR2 tukuyomi-core.service
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tukuyomi-core
```

```ini
# tukuyomi-core-acme.timer
[Unit]
Description=Daily tukuyomi-core certificate renewal

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

- A running proxy does not notice that the command wrote certificates, so the unit sends SIGUSR2 after the command, and the proxy loads the new certificates.
  - `systemctl reload` is not used because SIGHUP loads the whole configuration file. The unit sends SIGUSR2 instead, which loads only the certificates and keys, so a timer run never loads a half-edited configuration.
- `ExecStopPost` runs even if the command fails. If even one certificate becomes `failed`, the command ends with exit 1, but SIGUSR2 is still sent, so the other certificates that were renewed go into use. The files of a `failed` certificate stay as they were, and SIGUSR2 replaces certificates only when all the certificates it loaded pass the checks, so sending it after a failure causes no problem.
- The `+` at the beginning of `ExecStopPost` makes `systemctl kill` run as root. `acme renew` itself runs as the OS user of the service.
- Do not run two `acme renew` commands with the same configuration at the same time; nothing prevents concurrent runs. systemd timers do not overlap, but if you run it from cron or the like, make sure the runs do not overlap.
- When you apply a managed configuration version that changes the hosts of an ACME site, run this service with `systemctl start tukuyomi-core-acme.service` without waiting for the timer.
- For the steps of the first issue, see Chapter 8.

### Notification Process Unit

To use notifications, run the notification process (`tukuyomi-proxy notify`) in a unit of its own, separate from the proxy. The executable, the configuration file, and the OS user are the same as for the proxy (see section 9.10).

```ini
# tukuyomi-core-notifications.service
[Unit]
Description=tukuyomi-core notifications
After=network-online.target tukuyomi-core.service
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy notify /etc/tukuyomi-core/config.json
KillSignal=SIGTERM
TimeoutStartSec=30
TimeoutStopSec=15
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-core/country.mmdb
InaccessiblePaths=-/etc/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-reputation

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The notification process sends `READY=1` after it writes the first state file, and `STOPPING=1` when it begins to stop.
- `tukuyomi-core.service` in `After=` is only for the order. Do not add `Requires=` or `PartOf=`. If the notification process starts before the proxy is ready and still cannot read the state, it sends the notification that the proxy state cannot be read after about 10 seconds.
- Write only the `dir` of the notifications in `ReadWritePaths`. This is the only place that the notification process writes to. Create the directory before the start (0700, owned by the OS user of the service). If it is missing, systemd may fail to start the notification process at all. When you run the process directly, it writes the line `notifications: the notifications directory cannot be used` and ends with exit 1.
- The notification process uses no special privileges and has no listening port, so `CapabilityBoundingSet=` and `AmbientCapabilities=` are empty.
- The five `InaccessiblePaths=` lines are an example that hides the places the notification process does not read. Decide them to suit your layout. The last two lines are for when you fetch a reputation list; with the `-` at the start, they do no harm when you do not. When you add the fetch or the notifications later, also put lines that hide the files of the features you use in that unit. The notification process reads only the configuration file, the URL, key, and CA files, and its own `dir`. It does not read the DB connection string, the TLS keys, the ACME account key, the admin store, or the control socket.
- The signals TERM, INT, and HUP all stop it in the same way. HUP does not reload the configuration; it stops the process. Do not set `ExecReload`. It takes up to about 10 seconds to stop, and the notifications that are waiting are dropped.
- `Restart=on-failure` is the same as in the unit of the records shipper. If there is an error that does not go away, such as a configuration error or a `dir` or secret file that cannot be used, the process restarts every `RestartSec`, and the same line keeps appearing in the log.
- The configuration and the secret files are read only once, at start. After you change them, restart with `systemctl restart`.
- Before you start the notification process, check that `notify test` succeeds (see section 9.10).

When you use notifications, also add the following lines under `[Service]` in each existing unit that you use (the proxy, the admin process, the records shipper, and the certificate renewal). For the certificate renewal, add them to `tukuyomi-core-acme.service`, not to the timer (`.timer`). Then run `sudo systemctl daemon-reload` and restart the proxy and, if you use them, the admin process and the records shipper. Until you restart, the added lines do not take effect for a running service. For the certificate renewal and the reputation list fetch, wait for a running `tukuyomi-core-acme.service` or `tukuyomi-core-reputation.service` to finish (see section 9.10).

- Add `InaccessiblePaths=-/etc/tukuyomi-notifications` to every unit that you use, so that the URL and key files cannot be seen by anything but the notification process. The other processes only read the paths of `notifications` in the configuration and do not open the files, so they work even when the files cannot be seen. The URL and key files can be read by the notification process and by `notify test`, which you run as the OS user of the service. If you share the CA file with the CA of an upstream or of ACME, do not put it in this directory; put it where those services can read it.
- Add `InaccessiblePaths=-/var/lib/tukuyomi-notifications` to the proxy, the records shipper, and the certificate renewal, because they have no need to read the state file.
- Add `ReadOnlyPaths=-/var/lib/tukuyomi-notifications` to the admin process, which only reads the state file. Do not use `InaccessiblePaths` for it: the process could not read the state, and `/api/notifications` would return 503.
- Run the admin process and the notification process as the same OS user. If you do not, the check of the owner makes `/api/notifications` return 503.

### Reputation List Fetch Unit and Timer

To fetch a reputation list, run `tukuyomi-proxy reputation fetch` in a unit that ends quickly, and start it from a timer (see section 6.12). The executable, the configuration file, and the OS user are the same as for the proxy.

```ini
# tukuyomi-core-reputation.service
[Unit]
Description=tukuyomi-core reputation list update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy reputation fetch /etc/tukuyomi-core/config.json
TimeoutStartSec=60
TimeoutStopSec=10
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-core/country.mmdb
InaccessiblePaths=-/etc/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-notifications
```

```ini
# tukuyomi-core-reputation.timer
[Unit]
Description=Daily tukuyomi-core reputation list update

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

- Use `Type=oneshot`. Do not set `Restart=` or `ExecReload=`. After a failure, it waits for the next run of the timer.
- The fetch works even when the proxy is not running. Do not add `Requires=` or `PartOf=`. Nothing tells the proxy after a fetch; the running proxy looks at the store about once a second.
- `ReadWritePaths` is an exception to the restriction on writing by `ProtectSystem=strict`. Write only the store in it. Create the directory before the start (0700, owned by the OS user of the service).
- The five `InaccessiblePaths=` lines are an example that hides the places the fetch does not read. Decide them to suit your layout. The fetch reads only the configuration file, the URL and CA files, and the store.
- `ProtectSystem=strict` restricts writing, not reading. If you keep secrets anywhere other than in the layout above, hide those places too. `RestrictAddressFamilies=` does not limit the destination. Limit the destination with the firewall of the host (see section 6.12).
- `OnCalendar=daily` of the timer is an example of once a day. `RandomizedDelaySec=1h` spreads the time, and `Persistent=true` runs a missed run after the host starts. So this example does not guarantee a minimum interval of 24 hours. If the provider asks for a minimum interval, set a longer one.
- Match `max_age_ms` in the configuration to this interval. With the default of 24 hours, a warning that the list is old can appear for a while even if every fetch succeeds. The example uses 48 hours.
- Before you enable the timer, run the fetch once with `systemctl start` and check the result (see section 6.12).

When you use the fetch, also add the following lines under `[Service]` in each existing unit that you use. Then run `sudo systemctl daemon-reload` and restart them (see section 6.12).

- Add `InaccessiblePaths=-/etc/tukuyomi-reputation` to every unit that you use (the proxy, the admin process, the records shipper, and the certificate renewal), so that the URL cannot be seen by anything but the fetch. The example of the notification unit already has it. If you share the CA file with the CA of an upstream or of ACME, do not put it in this directory; put it where those services can read it.
- Add `ReadOnlyPaths=-/var/lib/tukuyomi-reputation` to the proxy and the admin process. It makes the store read-only inside that unit. Neither `ReadOnlyPaths` nor `ReadWritePaths` changes the owner or the permissions of a file. Do not use `InaccessiblePaths` for them: they could not read the list.
- Add `InaccessiblePaths=-/var/lib/tukuyomi-reputation` to the records shipper and the certificate renewal, because they have no need to read the store.
- Run the admin process as the same OS user as the owner of the store. If you do not, the check of the owner makes `/api/reputation` return 503.

### Receiving HTTP/3 (the UDP Port)

A TLS listener also receives HTTP/3 when its `tls` has `http3`. A listener without `http3` opens no UDP socket, and nothing in this subsection applies to it.

- **The UDP port**: a listener with `http3` opens a UDP socket at its own address and port. Allow that UDP port in the firewall of the host and in any load balancer in front of the proxy.
- **The settings**: there are no defaults, so write every setting key of `http3`. For the ranges and the relations between values, see `http3` under "`proxy.listeners`" in Appendix A (Operator Reference). The example under "Configuration File" there includes `http3`.
- **The same build**: the proxy, the admin process, the records shipper, and the notification process read the same configuration file, and an earlier build rejects `http3` as an unknown setting key. Use the same build for all the executables before you write `http3` (see Chapter 9).
- **Checking**: send a request to the listener over TCP, for example with `curl -I https://www.example.com/`. The response has exactly one `Alt-Svc` header, such as `h3=":443"; ma=86400`. When a client does use HTTP/3, its requests appear in the request log with `"proto":"h3"` (see section 7.2).
- **Behind a load balancer**: the port in `Alt-Svc` is the port of the listener, so clients must reach the listener at that port number. A deployment in which a NAT or a load balancer changes the port cannot use HTTP/3. A listener with `proxy_protocol` cannot have `http3` (see section 3.9).

## 3.6 Checks Before Start

Two kinds of checks are made before start. Their names are similar, so do not confuse them.

### Configuration Check (`config check`)

`config check` checks the configuration file and the chosen generations in the same way as a start does. Run it as the same OS user as the service.

```bash
sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy config check /etc/tukuyomi-core/config.json
```

- If there is no problem, `accepted` is written to standard output and the command ends with exit 0.
- If you run it before choosing a generation for the default engine, it is refused with `rules store refused: no generation is chosen` (exit 1). It is refused with the same message when an upstream engine has no chosen generation. An error in the configuration file itself gives exit 2.
- It also checks the upstream server names and the TLS certificate and key files. A rejection there also ends with exit 1. You can tell which check refused by the beginning of the line (`upstream refused`, `tls refused`).
- If `notifications` is written, it also checks its values and where its files are placed. The checks of the notifications do not open the URL, key, or CA file or `dir`. When `notify test` and the notification process start, they check the contents, owner, and permissions of the URL and key files, and the contents of the CA file (see section 9.10).
- If `reputation_store` is written, it also reads the reputation list store and the list. It creates no directory or file in the store. If the list in use is broken, it refuses with exit 1 (see section 6.12). For `feed`, it does not open the URL or CA file, and it does not fetch the list. A CA file that you share with an upstream is opened by the check of the upstream, so prepare it first.
- `config check` does not start an inspector process, so it does not check the work directory, the inspector executable, Landlock, or seccomp. Problems with these show up at start.
- The `ExecReload` of the unit also uses this `config check`.

For details, see "`config check`" in Appendix A (Operator Reference).

### Checks Before Start (SIGCHLD and File Descriptors)

The proxy start, `rules import` (which starts an inspector process for the trial), and the admin process commands (`admin <config>`, `admin bootstrap`, and `admin reset`) also check the following conditions by reading `/proc`, and refuse to run if they are not met. `config check` and the other commands check only that the process is not root.

- **SIGCHLD is not ignored**: the inspection kernel waits for the exit of its child processes itself.
- **All file descriptors greater than 2 are close-on-exec**: this keeps unnecessary descriptors from being passed to the inspector processes.

Both conditions are met when you start from systemd.

## 3.7 Configuration Reload and Signals

Send signals for the proxy to its main process only. In the unit's `ExecReload` this is `$MAINPID`, and with `systemctl kill` it is `--kill-whom=main`. `systemctl kill` without `--kill-whom=main` also sends the signal to the inspector processes. An inspector process ignores SIGUSR1 and SIGUSR2, but exits when SIGTERM, SIGINT, or SIGHUP arrives.

### `systemctl reload`

`systemctl reload` runs the two `ExecReload` lines of the unit above in order. It sends SIGHUP only if `config check` passes. On SIGHUP, the proxy reloads the configuration file and switches to the new configuration without stopping.

- With a configuration that `config check` rejects, SIGHUP is not sent and `systemctl reload` returns a failure. While `config check` rejects the chosen generation, `systemctl reload` is refused too (the reload itself does not touch generations).
- When `config check` passes, `systemctl reload` returns success at the moment it sends SIGHUP and does not wait for the reload to finish. When only the running proxy refuses the configuration (a difference in a setting key that cannot change while running, an upstream engine that is not running, or binding a new listener), `systemctl reload` still returns success. A success does not mean that the configuration was switched.
- Check the result in the log lines and in `/metrics`. In the log, look for the `reload: configuration replaced <sha256>` and `reload: configuration refused: <reason>` lines (with a configuration that has `managed`, ` managed <version>` follows the former). In `/metrics`, look at `tukuyomi_config_reloads_total`.
- To change the configuration, rewrite the file (write it under another name and rename it over the old file), run `systemctl reload tukuyomi-core.service`, and check the result in the log lines. If you changed a setting key that cannot change while running, restart with `systemctl restart`. The admin process, the records shipper, and the notification process do not reload the configuration, so restart them when you change a setting key that they read.
- The setting keys that can and cannot change while running are listed in "SIGHUP (Configuration Reload)" in Appendix A (Operator Reference).
- For the order of the steps when you update from 0.1.0, see section 9.4.

### SIGUSR2 and SIGUSR1

To make the proxy reload only the certificates and keys, send SIGUSR2 as follows. The ACME renewal timer in section 3.5 sends the same SIGUSR2 after a renewal.

```bash
sudo systemctl kill -s SIGUSR2 --kill-whom=main tukuyomi-core.service
```

To switch the generation of the rule set, send SIGUSR1 as follows.

```bash
sudo systemctl kill -s SIGUSR1 --kill-whom=main tukuyomi-core.service
```

On SIGUSR1, the proxy switches each engine to its chosen generation, one engine at a time. An engine that has a chosen generation but is not running is started at this point (see "SIGUSR1 (Generation Switch)" in Appendix A (Operator Reference)). For how generations are handled, see Chapter 4.

## 3.8 Restricting the Inspector Processes

At start, an inspector process restricts its own privileges in the following order. Every restriction applies to all threads of the process and cannot be undone.

1. It reads the rule set generation. If it cannot read it, it ends with exit 11. It also cannot read the manifest of another engine's generation, and likewise ends with exit 11.
   - The Coraza inspector process does not read files after this.
   - The ModSecurity inspector process copies the verified files into the temporary directory created for each start (exit 14 if it cannot copy them). After the restriction is applied, it builds the rules from this copy and reads only this copy.
2. It builds the Landlock rule set.
   - It blocks access to files outside the temporary directory created for each start (which is inside the work directory). Other directories inside the work directory are also inaccessible.
   - Inside the temporary directory, only creating, writing, reading, truncating, and deleting files are allowed. Creating and listing directories, renaming to outside the temporary directory, and running programs are not possible.
   - On Linux 6.7 or later (ABI 4 or later), TCP bind and connect are also prohibited.
   - On Linux 6.12 or later (ABI 6 or later), connecting to an abstract Unix socket (a Unix domain socket that has a name instead of a file path) and sending a signal to a process outside the inspector process (such as the proxy) are also prohibited. The Go inspector process prohibits the signals only under a condition (see below the table).
3. It discards the capabilities (empties the ambient set and sets effective, permitted, and inheritable to 0).
4. It sets `no_new_privs`.
5. It installs a seccomp filter.
   - `socket`, `socketpair`, and `io_uring_setup` fail with `EPERM`. From this point, the inspector process cannot make a new socket of any kind (TCP, UDP, Unix domain, or MPTCP). It cannot make an io_uring ring either, because a ring can make a socket without calling `socket`. An MPTCP socket is also made with `socket`, so you do not need to set `net.mptcp.enabled=0` for the inspector process.
   - A system call that does not come through the CPU's own ABI (on x86_64, the 32-bit entry and the x32 entry) kills the process, so that the numbers of another ABI cannot get around the list above.
   - Every other system call is allowed.
6. Finally, it enables Landlock. From this point, the restrictions of step 2 take effect.

If any of steps 2 to 6 fails, the inspector process does not start (exit 14). Once the restrictions are in place, it checks and builds the rules with the engine of that generation and starts accepting requests. If checking or building the rules fails, it ends with exit 11.

What each Linux restricts depends on the Landlock ABI version (you cannot tell from the outside which version was used). The seccomp filter is the same on every Linux on which the inspector process starts.

| Restriction | Required |
|---|---|
| Access to files outside the temporary directory, and running programs | Linux 5.13 or later (Landlock ABI 1 or later) |
| Truncating files outside the temporary directory | Linux 6.2 or later (ABI 3 or later) |
| TCP bind and connect | Linux 6.7 or later (ABI 4 or later) |
| ioctl on device files outside the temporary directory | Linux 6.10 or later (ABI 5 or later) |
| Connecting to an abstract Unix socket | Linux 6.12 or later (ABI 6 or later) |
| Sending a signal to a process outside the inspector process | Linux 6.12 or later (ABI 6 or later). The Go inspector process also needs a Linux kernel that has the fix of Landlock's erratum 2 (see below) |
| Making a new socket of any kind (TCP, UDP, Unix domain, MPTCP), also through io_uring | A Linux kernel and an environment that allow the seccomp filter (the inspector process does not start without it) |

Landlock's signal restriction has a known fault (erratum 2): when the threads of one process are restricted one by one, they may no longer be able to signal each other. The Go inspector process runs many threads and restricts them one by one, so it restricts signals only when the Linux kernel reports that the fault is fixed. If the Linux kernel reports that it is not fixed, or cannot answer, the Go inspector process still starts and applies all the other restrictions. The ModSecurity inspector process runs one thread and restricts signals on every Linux kernel of ABI 6 or later. You cannot tell from the outside whether the signal restriction was applied. Which Linux versions have the fix has not been checked.

Some things cannot be restricted:

- On a Linux that does not apply the signal restriction (see the table), the inspector process can still send signals to the other processes of the same OS user, such as the proxy.
- The answers of the inspector process decide whether a request is let through, so one that has been taken over can make the proxy refuse every request. The restriction does not prevent this, and it does not limit the CPU and the memory that the inspector process uses.
- The inspector process keeps the descriptors it was started with, in particular the connection to the proxy (descriptor 0).
- System V IPC and POSIX message queues are not restricted. This product does not use them.

The proxy is not subject to this restriction. The proxy reads the configuration, the rules store, and the certificates and keys, and holds the listeners and the connections to upstreams. The admin process does not apply this restriction to itself either; only the inspector process that it starts for an import trial applies it.

## 3.9 Placing the Proxy Behind a Load Balancer

When the proxy sits behind a TCP load balancer (such as an AWS Network Load Balancer), the address that a connection comes from is not necessarily the client's. If the load balancer writes a PROXY protocol header at the start of each connection it makes, the proxy can take the client address from that header. To use this, write `proxy_protocol` in the listener that the load balancer sends its connections to. The source address in the header becomes the peer, and the client address decided from it (see section 6.3) is used for `access`, `rate_limit`, IP reputation, the logs, and the `X-Forwarded-For` that the upstream gets.

`trusted_cidrs` lists the networks that the load balancer's connections come from (1 to 256 networks, written as for `trusted_proxies`). The following example is a TLS listener (write `tls` as for any TLS listener).

```json
{"address": "10.0.1.10:443", "tls": {..}, "proxy_protocol": {"trusted_cidrs": ["10.0.0.0/20"]}}
```

Read these two points first.

- Every host in `trusted_cidrs` can make the proxy take any address as the client, because the proxy does not check the address in a header. Write only the networks of the load balancers, and no wider.
- The proxy tells the load balancer from the clients by the address that a connection comes from. If the load balancer connects to the proxy with the client's address as its source, `trusted_cidrs` cannot tell them apart. With an AWS Network Load Balancer, client IP preservation is on by default for a target of the instance type. Turn it off, so that the peer of the proxy is the load balancer.

The listener works as follows.

- **The header is required**: a connection from a trusted network that does not start with a header is closed. A plain HTTP request or a TLS handshake that comes straight to the listener is closed too. The proxy accepts version 1 and version 2 headers.
- **A connection from outside `trusted_cidrs` is closed without anything read**: clients that connect without the load balancer need a listener of their own, without `proxy_protocol`.
- **Closed connections are logged and counted**: a connection that is closed for the header has one `connection` line in the log, and is counted in `tukuyomi_proxy_protocol_refusals_total` (see "Metrics (`/metrics`)" in Appendix A (Operator Reference)).
- **Health checks**: a connection that the load balancer makes itself, such as a health check, has no client. The proxy accepts both forms of a header that has no address (version 2 with the command LOCAL, and with the command PROXY and the family UNSPEC). Which of the two an AWS Network Load Balancer writes for its health check is not confirmed, because AWS does not document it and it has not been tried against a real load balancer. After you deploy, check that the health check of the load balancer passes.
- **A connection that closes after the header**: a health check of the load balancer that sends only the header and then closes the connection is not refused, because the header is accepted and nothing follows it. On a plain listener, that is one `connection` log with the `reason` `closed before the head was complete`. On a listener with `tls`, it is one `connection` log with the `reason` `tls handshake failed`, and it is counted in `tukuyomi_tls_handshake_failures_total`. Neither is counted in `tukuyomi_proxy_protocol_refusals_total`. This happens at every interval of the health check, so the number and the logs grow with it.
- **Changing the setting**: a change of `proxy_protocol` in a configuration reload (section 3.7) is used by the connections accepted after the switch. Because the header is required, the load balancer's connections are closed between the change of the proxy and the change of the load balancer. To avoid the gap, add a listener with `proxy_protocol` at a new port, point the load balancer at the new port, and then remove the old listener.
- **HTTP/3**: a listener with `proxy_protocol` cannot have `http3` in its `tls`, because the PROXY protocol does not go over UDP.
- **ACME**: if a plain listener or a redirect listener has `proxy_protocol`, the connection of the certificate authority for a challenge must also come through the load balancer (see Chapter 8).

For the rest of the rules (the headers that are accepted, the size and time limits, the `reason` of the log lines, and how the client address is decided), see "PROXY Protocol (`proxy_protocol`)" and "Client Address" in Appendix A (Operator Reference).

## 3.10 Operational Notes

To close the chapter, here are the points to watch when you deploy and run the proxy.

- **Run the service and the commands as a dedicated OS user**: they do not run as root. Create the directories in the table in section 3.4 before the start.
- **Check a changed configuration with `config check` first**: a successful `systemctl reload` does not mean that the configuration was switched, so check the result in the log lines.
- **Send signals only to the main process of the proxy**: with `systemctl kill`, add `--kill-whom=main`.
- **The admin process, the records shipper, and the notification process do not reload the configuration**: restart them when you change a setting key that they read.
- **On a Linux without Landlock or seccomp filters, neither the inspector process nor the proxy starts**: check the conditions in section 3.2 before you deploy.
- **HTTP/3 connections**: with `http3`, a restart or a stop of the proxy ends the QUIC connections, because the UDP sockets are not handed over to a new process.
- **Behind a load balancer**: write only the networks of the load balancers in `trusted_cidrs`, and with an AWS Network Load Balancer, turn client IP preservation off. After you deploy, check that the health check of the load balancer passes (see section 3.9).
- **When you use IP reputation**: also write the networks of the load balancers and CDNs in `reputation_store.exempt_cidrs` (see section 6.12).
- **When you fetch the reputation list**: use the outbound rules of the host to limit the connections of the fetch to name resolution and to port 443 of the provider (see section 6.12).
- **When you use notifications**: use the outbound rules of the host to block `notify test` and the notification process from connecting to your own public IP address and to the admin route on port 443, and run `notify test` after you block it (see section 9.10).

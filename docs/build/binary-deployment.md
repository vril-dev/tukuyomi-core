[English](binary-deployment.md) | [日本語](binary-deployment.ja.md)

# Build and Deployment

This document explains how to run the current implementation on a single Linux host. For the meaning and range of the setting keys, and for the commands, signals, logs, and monitoring, see the [operator reference](../operations/operator-reference.md); for the admin process settings and API, see the [admin reference](../operations/admin-reference.md).

The paths in this document (`/opt/tukuyomi-core`, `/etc/tukuyomi-core`, `/var/lib/tukuyomi-core`) and the OS user name (`tukuyomi`) are examples. Write every path in the configuration as an absolute path (a path that contains `.`, `..`, an empty element, or a trailing `/` is rejected).

## Components

| Component | Content |
|---|---|
| `tukuyomi-proxy` (Rust, `proxy/`) | Receives HTTP/HTTPS requests and forwards them. It embeds the inspection kernel (`kernel/`, a Rust library) and starts, stops, and restarts the inspector processes. The same executable also provides the rules store commands (`rules`), the managed configuration commands (`managed`), the notification process and its test (`notify`), the certificate command (`acme renew`, and `acme serve` for the admin screen), the commands for the list of IP reputation (`reputation import`, `reputation fetch`, and `reputation serve` for the admin screen), the configuration check (`config check`), and the admin process (`admin`) |
| `tukuyomi-inspector` (Go, `inspector/`) | Inspects requests with Coraza. The proxy starts it as a child process, and the two communicate over an inherited pair of Unix domain sockets. It has no listening port. Specify it with `kernel.inspector` in the configuration |
| `tukuyomi-inspector-modsecurity` (Rust and C++, `inspector-modsecurity/`) | Inspects requests with ModSecurity v3 (libmodsecurity 3.0.19). It is needed only when you use a ModSecurity generation (`rules import --engine modsecurity`) or when you set `modsecurity` as the default engine or an upstream engine, and hosts that do not use it can omit it. The proxy starts it as a child process, and the two communicate over an inherited pair of Unix domain sockets. It has no listening port. Specify it with `kernel.engines.modsecurity.inspector` in the configuration |
| `tukuyomi-records-ship` (Rust, `records-ship/`) | The records shipper. It ships the lines of the proxy's log files to a PostgreSQL or MySQL table. It is needed only when you ship logs to a DB or search them there, and hosts that do neither can omit it. It runs in a unit separate from the proxy and reads the same configuration file. It has no listening port |
| Search process | `tukuyomi-records-ship search <config>`, the same executable as the records shipper. Run it in a unit separate from the others. It reads the log table in the DB and answers the searches that the admin process asks for over a Unix domain socket. It is needed only when you search the logs in the DB from the admin screens and the admin API (see "Searching the Logs in the DB" in the [operator reference](../operations/operator-reference.md)). It has no listening port |
| Admin process | `tukuyomi-proxy admin <config>`, the same executable. Run it in a unit separate from the proxy. It listens on a loopback address and provides the admin API and the admin screens (already embedded in the executable). It operates on rule generations and asks the proxy to switch them through the control socket |
| Notification process | `tukuyomi-proxy notify <config>`, the same executable. Run it in a unit separate from the proxy. It reads the monitoring listener (`status`) of the proxy and sends notifications to a webhook. It is needed only when you use notifications (see "Notifications" in the [operator reference](../operations/operator-reference.md)). Its notifications are not guaranteed to arrive |
| Reputation list update | `tukuyomi-proxy reputation fetch <config>`, the same executable. A short command that a timer runs, in a unit separate from the proxy. It takes the list for IP reputation from one HTTPS address (`reputation_store.feed`) and chooses it. It is needed only when you fetch the list (see "IP Reputation" in the [operator reference](../operations/operator-reference.md)) |
| Socket units of the admin screen | `tukuyomi-proxy acme serve <config>` and `tukuyomi-proxy reputation serve <config>`, the same executable. Short commands that a socket unit of systemd starts for each connection, in units separate from the proxy and the admin process. The admin screen asks them to issue the certificates of a managed configuration version before it is applied, and to fetch or import a reputation list, so that the admin process needs no way out of the host, no account key, and no URL. They are needed only when you want those buttons (see "Socket Units for the Admin Screen" below) |
| Configuration file | A single JSON file. A setting key that is not optional has no default value, so write it (the optional ones are `acme`, `records`, `capture`, `access`, `rate_limit`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, `reputation`, `geo`, `admin`, and others). The proxy, the admin process, the records shipper, and the notification process read the same file |
| Rules store | The directory that holds the rule set generations (`rules.store.dir` in the configuration). `rules import` creates generations, and `rules activate` chooses the generation to use for each engine (Coraza or ModSecurity). The admin process performs the same operations |
| Inspector work directory | The parent directory in which a temporary directory is created at each start (`kernel.tmp_root` in the configuration) |
| Certificates and keys | Used by the TLS listeners. Either `acme renew` issues and renews them, or the operator places them |
| Log directory | The directory that holds copies of the logs written to standard error (`records.dir` in the configuration). The proxy writes to it, and the admin process and the records shipper read it. The records shipper also writes the shipped position (`ship.state`) here |
| Capture directory | The directory that holds the copies of the requests that a rule blocked (`capture.dir` in the configuration). It is needed only when you use request capture. The proxy writes to it. The admin process and the records shipper do not read it |
| Connection string file | A file that holds the string (including the password) that the records shipper uses to connect to the DB (`records.ship.db_dsn_file` in the configuration). Only the records shipper reads it |
| Search connection string file and search socket | The file that holds the string of the DB user for the search (`records.search.db_dsn_file`), which only the search process reads, and the Unix domain socket that the search process listens on and the admin process asks at (`records.search.socket`) |
| Admin store | The directory in which the admin process keeps users, API tokens, the audit log, and the switch history (`admin.store.dir` in the configuration) |
| Control socket | The Unix domain socket on which the proxy receives requests from the admin process (`admin.control` in the configuration) |
| Notification files | The URL file, the key file, and the CA file of the webhook (`notifications.webhook` in the configuration), and the directory of the notification process (`notifications.dir`). They hold secrets and the state of the notification process |
| Reputation store | The directory that keeps the list for IP reputation (`reputation_store.dir` in the configuration). It is needed only when you use IP reputation. `reputation import` and `reputation fetch` put the list in, and the proxy reads it. The operator prepares the list or chooses the provider; no list is included with the proxy |
| Country database | A file in MaxMind DB format, used for country lists in access control (`access`) (`geo.country_db` in the configuration). The operator provides it |

The inspector processes, the admin process, the records shipper, the search process, and the notification process run as the same OS user as the proxy.

## Requirements

- Linux. It has been tested on x86_64 only.
- Linux with Landlock and seccomp filters enabled.
  - An inspector process restricts its own privileges with Landlock and a seccomp filter after it reads the rules (see "Restricting the Inspector Processes" below).
  - On a Linux without Landlock, or in an environment where the `seccomp` system call fails, the inspector process does not start (exit 14). The proxy does not start either (the log shows `stop: the kernel failed, engine <engine>: Exit(14)`). Both the `rules import` trial and the admin process's import trial fail. There is no setting to run without the restriction.
  - When the seccomp filter cannot be installed, the reason (a line that contains `start: sandbox: seccomp:`) appears in the same lines as the reason for a build with cgo (see "Building from Source" below).
  - For Landlock, you need Linux 5.13 or later, which includes Landlock, and `landlock` must be in the LSM list (you can check it in `/sys/kernel/security/lsm`). We have not checked which distributions enable Landlock by default.
  - For seccomp, the Linux kernel must support seccomp filters (`CONFIG_SECCOMP_FILTER`), and the environment must not refuse the `seccomp` system call. A container profile or another system-call filter can refuse it. We have not checked which container profiles allow it.
  - If the `spec_store_bypass_disable` mode of the Linux kernel applies the speculative store bypass mitigation to seccomp tasks (`/sys/devices/system/cpu/vulnerabilities/spec_store_bypass` shows the mode), installing the filter also turns that mitigation on for the inspector process, which can make it slower on some CPUs.
  - What can be restricted depends on the Linux version. You cannot tell from the outside which Landlock ABI version was used for the restriction. The table in "Restricting the Inspector Processes" below shows what each version restricts.
- The only shared libraries needed on a host that runs the ModSecurity inspector process are libstdc++, libgcc_s, libc, and libm. libmodsecurity, YAJL, and PCRE2 are statically linked into the executable, so you do not need to install them.
- One proxy always runs, plus one inspector process for each started engine (the admin process, the records shipper, the search process, and the notification process are separate processes).
  - With Coraza only, there is one inspector process; if both Coraza and ModSecurity are started, there are two.
  - While an engine's generation is being switched, that engine temporarily has one more inspector process. Only one switch can run at a time across the whole proxy.
  - For each import trial, the admin process starts one inspector process (the `rules import` command does the same).
  - For memory estimates, see "Choosing the Inspection Engine" in the [operator reference](../operations/operator-reference.md).
- If a listener has `http3` (see `http3` under `proxy.listeners` in the [operator reference](../operations/operator-reference.md)), the proxy also takes UDP packets at the address and port of that listener. Allow that UDP port in the firewall of the host and in any load balancer in front of it.
- Needed for the build:
  - Rust 1.94.1 or later (`rust-version` in `proxy/Cargo.toml`)
  - A C compiler (aws-lc-rs, the TLS library, builds C code)
  - Go 1.27.2 (`inspector/go.mod`). The inspector process reports the Go version used for the build to the inspection kernel. The inspection kernel accepts only an inspector built with `go1.27.2`.
- You also need the following, but only to build the ModSecurity inspector process:
  - `rustc` exactly 1.94.1 (the `release:` line of `rustc -vV` is `1.94.1`). Unlike with the proxy, the inspection kernel rejects an inspector process built with a different version (see "ModSecurity Inspector" below).
  - C and C++ compilers, and make
  - libyajl-dev and libpcre2-dev (the static libraries `libyajl_s.a` and `libpcre2-8.a`)
  - bash, curl, sha256sum, and tar (used to fetch libmodsecurity; curl is not needed if you pass the archive with `BUILD_MODSECURITY_ARCHIVE_FILE`)
- Needed to fetch the CRS: bash, curl, sha256sum, and tar
- Needed only when you ship logs to a DB:
  - A PostgreSQL or MySQL server. It has been tested with PostgreSQL 16 and 18 and MySQL 8.0.
  - The file system that holds the log directory must report file creation times (the btime of `statx`). It has been tested on ext4 only.

## Release Tarball

Since 0.1.0, a tarball of executables for Linux x86_64 has been distributed through GitHub releases. Use it if you do not build from source. Since 0.2.1, each release also has the operations guide (the documentation rearranged as a book) as EPUB and PDF, in Japanese and English.

| File | Content |
|---|---|
| `tukuyomi-core_v0.5.2_linux_amd64.tar.gz` | In the directory `tukuyomi-core_v0.5.2_linux_amd64/`: the four executables (see "Components" above), `README.md`, `README.ja.md`, `LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES`, `docs/`, and `scripts/fetch-crs.sh` |
| `tukuyomi-core_v0.5.2_linux_amd64.tar.gz.sha256` | The SHA-256 of the tarball |
| `tukuyomi-core_v0.5.2_guide_ja.epub`, `tukuyomi-core_v0.5.2_guide_ja.pdf` | The operations guide, Japanese edition (EPUB and PDF) |
| `tukuyomi-core_v0.5.2_guide_en.epub`, `tukuyomi-core_v0.5.2_guide_en.pdf` | The operations guide, English edition (EPUB and PDF) |
| `tukuyomi-core_v0.5.2_SHA256SUMS` | The SHA-256 of the tarball and of the four books |

- After downloading, check the SHA-256 before extracting.

  ```bash
  sha256sum -c tukuyomi-core_v0.5.2_linux_amd64.tar.gz.sha256
  tar -xzf tukuyomi-core_v0.5.2_linux_amd64.tar.gz
  ```

- The books are not in the tarball. To check a downloaded book, use its line in `tukuyomi-core_v0.5.2_SHA256SUMS` (for example, `sha256sum -c --ignore-missing tukuyomi-core_v0.5.2_SHA256SUMS` in the directory of the downloaded files).
- The executables were built on Ubuntu 26.04.1 LTS (glibc 2.43, gcc 15.2.0) with `rustc` 1.94.1 and Go 1.27.2. They have been tested only on the host where they were built.
- The host that runs them needs glibc 2.39 or later (`tukuyomi-proxy` uses `GLIBC_2.39` symbols). The ModSecurity inspector process also needs the libstdc++ symbols `GLIBCXX_3.4.29` and `CXXABI_1.3.15`. They do not run on an older Linux, so build from source there (see "Building from Source" below).
- The inspector process (`tukuyomi-inspector`) is statically linked. The TLS library (aws-lc) is also statically linked into the executable.
- Place the executables in, for example, `/opt/tukuyomi-core/bin/`, owned by root with permissions 0711 (see "Installing the Executables" below). From there, the steps are the same as for a build from source (see "OS User and Directories" and "First Start" below).

## Building from Source

Run the commands in this section from the top directory of the source tree. Build the proxy in `proxy/`. The inspection kernel is built together with it.

```bash
(cd proxy && cargo build --release --locked)
```

The executable is produced at `proxy/target/release/tukuyomi-proxy`. This build embeds the admin screen files (`proxy/admin-ui/`) in the executable, so the screens need no separate build or distribution.

Build the inspector process in `inspector/` without cgo.

```bash
(cd inspector && CGO_ENABLED=0 go build -mod=readonly -o tukuyomi-inspector .)
```

Always specify `CGO_ENABLED=0`.

- The inspector process uses Go's `syscall.AllThreadsSyscall` to apply Landlock and the other restrictions to all threads. In an executable that uses cgo, this call returns `ENOTSUP`, so the inspector process does not start (exit 14).
- The reason it does not start (`the inspector is built with cgo and cannot restrict every thread`) does not appear on the standard output or standard error of the inspector process. It appears only in the `the inspector said:` line of `rules import`, and in the `reload: the inspector said:` line when a SIGUSR1 switch fails. At proxy start, only the line `stop: the kernel failed, engine <engine>: Exit(14)` appears.

### ModSecurity Inspector

Build it only when you use ModSecurity generations; hosts that use only Coraza generations do not need it. First build libmodsecurity (ModSecurity v3.0.19) as a static library in a new directory (the prefix), then build the inspector process against that prefix. Give the same absolute path as `<new-dir>` to both commands.

```bash
scripts/build-modsecurity.sh <new-dir>
(cd inspector-modsecurity && TUKUYOMI_MODSECURITY_PREFIX=<new-dir> cargo build --release --locked)
```

The executable is produced at `inspector-modsecurity/target/release/tukuyomi-inspector-modsecurity`.

`scripts/build-modsecurity.sh` behaves as follows:

- The version to fetch (3.0.19) and the sha256 of the distribution archive (`modsecurity-v3.0.19.tar.gz`) (`4e8f62b55980e8fc922750878105be7720a8f3286faafa57a2bf8c3f5a68dc81`) are pinned in the script. You cannot change them with arguments.
- The archive is fetched over https only, and its contents are read only after it matches the pinned sha256. On a host that cannot connect to GitHub, you can pass a copy of the pinned archive with `BUILD_MODSECURITY_ARCHIVE_FILE`. The same sha256 and other checks apply in that case.
- Give a path that does not exist yet. A relative path is resolved from the current directory, and the resulting absolute path may contain only letters, digits, `.`, `_`, `+`, and `-`; no name in it can start with `.`.
- The parent directory of the new directory must already exist and be writable by the OS user that runs the script. The script creates a temporary directory next to it and, at the end, puts the new directory in place with a single rename.
- It does not touch an existing directory. If it fails midway, nothing is left behind.
- It takes a few minutes.
- configure runs with flags that are hard-coded in this script. It does not use curl, Lua, MaxMind, GeoIP, libxml2, LMDB, or ssdeep, and uses only YAJL and PCRE2. If configure reports anything else, the script exits with an error. This is part of the protection that keeps rules from using features such as importing rules from outside, running scripts, referencing databases, and parsing XML, so do not change it.
- The prefix then contains `include/`, `lib/libmodsecurity.a`, `include-src/` (the internal headers of libmodsecurity), and `archive.sha256` (one line with the sha256 of the pinned archive).

Building the inspector process fails with an error in the following cases:

- `TUKUYOMI_MODSECURITY_PREFIX` is missing or is not an absolute path
- The prefix lacks any of `include/modsecurity/modsecurity.h`, `include-src/src/variables/variable.h`, and `lib/libmodsecurity.a`
- `archive.sha256` in the prefix cannot be read, or is not one line of 64 lowercase hexadecimal digits
- The C++ compiler cannot find `libpcre2-8.a` (libpcre2-dev) or `libyajl_s.a` (libyajl-dev)

In its first message at start (HELLO), the inspector process reports to the inspection kernel the compiler version used for the build, the libmodsecurity version, and the archive sha256. The inspection kernel accepts a ModSecurity inspector process only if all three of the following match:

| Field | Accepted value |
|---|---|
| The compiler used for the build | `rustc 1.94.1` |
| The libmodsecurity version | `v3.0.19` |
| The archive sha256 | `4e8f62b5…a68dc81` above |

If they do not match, the inspection kernel writes one of `hello toolchain differs`, `hello engine version differs`, and `hello engine source differs`, rejects the inspector process, and does not restart it. At proxy start, the line `stop: the kernel failed, engine <engine>: Hello("<message>")` appears; with `rules import`, the line `rules import: the trial failed: the inspector could not be started (Hello("<message>"))` appears.

### Records Shipper

Build it only when you ship logs to a DB or search them there (the search process is the same executable). Build it in `records-ship/`; the proxy library is built along with it.

```bash
(cd records-ship && cargo build --release --locked)
```

The executable is produced at `records-ship/target/release/tukuyomi-records-ship`. The requirements are the same as for the proxy (Rust 1.94.1 or later and a C compiler).

### Fetching the CRS

The CRS (OWASP Core Rule Set) is not bundled, so fetch it with `scripts/fetch-crs.sh`. Run the script as the OS user of the service. The CRS is distributed under the Apache License 2.0. The script extracts only the rule files and does not extract the `LICENSE` in the archive.

```bash
sudo -u tukuyomi scripts/fetch-crs.sh /var/lib/tukuyomi-core/crs-4.25.3
```

- The version to fetch (4.25.3) and the sha256 of the distribution archive are pinned in the script. You cannot change them with arguments.
- The archive is fetched over https only, and its contents are read only after it matches the pinned sha256. On a host that cannot connect to GitHub, you can pass a copy of the pinned archive with `FETCH_CRS_ARCHIVE_FILE`. The same sha256 and other checks apply in that case.
- The new directory contains only the following four entries:
  - `crs-setup.conf` (a copy of `crs-setup.conf.example` in which only rule 900510 is turned on)
  - `crs-setup.conf.example`
  - `rules/*.conf`
  - `rules/*.data`
- The script runs with `umask 077`, so only the OS user that ran it can read the directory and files it creates. If you run it as root, `rules import`, which runs as the OS user of the service, cannot read them.
- The parent directory of the new directory must already exist and be writable by the OS user that runs the script. The script creates a temporary directory next to it.
- It does not touch an existing directory. If it fails midway, nothing is left behind.
- The operator can edit `crs-setup.conf` before the import, for example to add body types to accept (see "Rule Sets and Generations" in the [operator reference](../operations/operator-reference.md)).
- Rule 900510 has the rules of the CRS read the attribute values of an XML body as well. When it is off, the CRS takes these values away from its rules on every request, so the inspection of every request takes longer, not only of those with XML (see "Inspection of XML Bodies" in the operator reference).

## OS User and Directories

The proxy does not run as root. If any of the process's four user IDs (real, effective, saved, file system) is 0, the proxy start and every command write a `host check refused` line and refuse to run (exit 1).

- Create a dedicated OS user and run both the service and the commands as that OS user. For example, use `sudo -u tukuyomi tukuyomi-proxy ...`.
- `acme renew` also refuses to run as root, because the proxy, which runs as another OS user, cannot read keys created by root.
- Run the admin process (`admin`) and its short-lived commands (`admin bootstrap` and `admin reset`) as the same OS user, because only that OS user can use the rules store, the log directory, the control socket, and the managed store (0700). None of them can be used if you run as a different OS user.
- Run the records shipper as the same OS user too, because it reads the log directory and writes `ship.state` there. The records shipper does not run as root either.
- Run the search process (`tukuyomi-records-ship search`) as the same OS user too, because the admin process, which runs as that OS user, asks it over a socket that only that OS user can use (0600, in a 0700 directory). The search process does not run as root either.
- Run the notification process (`notify`) and its test (`notify test`) as the same OS user as well, because the admin process reads the state file that the process writes. The notification process does not run as root either.

Examples of directories and files:

| Example | Setting key | Owner and permissions |
|---|---|---|
| `/opt/tukuyomi-core/bin/tukuyomi-proxy`, `/opt/tukuyomi-core/bin/tukuyomi-inspector` | `kernel.inspector` (for the Coraza inspector process) | root, permissions 0711 (see "Installing the Executables" below) |
| `/opt/tukuyomi-core/bin/tukuyomi-inspector-modsecurity` | `kernel.engines.modsecurity.inspector` (for the ModSecurity inspector process; optional) | root, permissions 0711 |
| `/opt/tukuyomi-core/bin/tukuyomi-records-ship` | (the records shipper unit; optional) | root, permissions 0711 |
| `/etc/tukuyomi-core/config.json` | (the start argument) | root. The OS user of the service must be able to read it. The size is up to 256 KiB |
| `/var/lib/tukuyomi-core/store` | `rules.store.dir` | The OS user of the service. Permissions 0700 |
| `/var/lib/tukuyomi-core/tmp` | `kernel.tmp_root` | The OS user of the service. Permissions 0700. Do not set setgid |
| `/var/lib/tukuyomi-core/managed` | `managed.dir` (when you use the managed configuration) | The OS user of the service. Permissions 0700. The commands, the admin process, and `acme renew` create `versions/`, `files/`, `acme/`, and so on inside it |
| `/var/lib/tukuyomi-core/tls/` | `cert_file` and `key_file` of the certificates used by the listeners and by the admin route (`admin.route`) | The OS user of the service (`acme renew` writes them). With the managed configuration, the certificates of ACME sites are in `acme/` in the managed store |
| `/var/lib/tukuyomi-core/acme/account.key` | `acme.account_key_file` | `acme renew` creates it on the first run (0600) |
| `/var/lib/tukuyomi-core/challenges` | `acme.challenge_dir` | The OS user of the service. Use a directory dedicated to challenges |
| `/var/lib/tukuyomi-core/records` | `records.dir` | The OS user of the service. Permissions 0700. The proxy creates `records.log` and the other files inside, and the records shipper creates `ship.state`, all with 0600 |
| `/var/lib/tukuyomi-core/capture` | `capture.dir` (when you use request capture) | The OS user of the service. Permissions 0700. The proxy creates `capture.log` and the other files inside, all with 0600 |
| `/etc/tukuyomi-core/records-db.dsn` | `records.ship.db_dsn_file` (when you use the records shipper) | The owner is the OS user of the service, and the permissions are 0600. Unlike the configuration file, the owner is not root (the records shipper checks the owner and permissions) |
| `/var/lib/tukuyomi-core/admin` | `admin.store.dir` (the admin store) | The OS user of the service. Permissions 0700. The admin process creates `users/`, `tokens/`, `audit/`, and the others inside |
| `/var/lib/tukuyomi-reputation` | `reputation_store.dir` (when you use IP reputation) | The OS user of the service. Permissions 0700 exactly. Use it only for the store. The proxy and the admin process only read it, and `reputation import` and `reputation fetch` create `current`, `lock`, and the list inside, with 0600 |
| `/etc/tukuyomi-reputation/` | The files of `reputation_store.feed`: `url_file` (`feed.url`) and `ca_file` (`roots.pem`) (when you fetch the list) | root owns the directory, and the OS user of the service cannot change it. Hide it from the other units (see "Reputation List Update Timer" below). `feed.url` belongs to the OS user of the service with permissions 0600. `roots.pem` cannot be changed by the OS user of the service |
| `/etc/tukuyomi-notifications/` | The files of `notifications.webhook`: `url_file` (`webhook.url`), `secret_file` (`webhook.key`, only for `signed_json`), and `ca_file` (`roots.pem`) (when you use notifications) | root owns the directory, and the OS user of the service cannot change it. The other units cannot read it (see "Notifications Unit" below). `webhook.url` and `webhook.key` belong to the OS user of the service with permissions 0600. `roots.pem` cannot be changed by the OS user of the service |
| `/etc/tukuyomi-search/records.dsn` | `records.search.db_dsn_file` (when you search the logs in the DB) | The owner is the OS user of the service, and the permissions are 0600 (the search process checks the owner and permissions). Keep it in a directory that only root can change, and hide the directory from the other units (see "Search Process Unit" below). It is a different file from the connection string of the records shipper: it is the DB user that can only read |
| `/var/lib/tukuyomi-search` | The directory in which `records.search.socket` is placed (the example socket is `/var/lib/tukuyomi-search/search.sock`) | The OS user of the service. Permissions 0700. Use it only for the socket. The search process creates the socket with 0600. The socket path is up to 107 bytes |
| `/var/lib/tukuyomi-notifications` | `notifications.dir` (when you use notifications) | The OS user of the service. Permissions 0700 exactly. Use it only for the notification process: it creates `lock` and `notify.state` inside |
| `/var/lib/tukuyomi-core/control` | The directory in which `admin.control` is placed (the example socket is `/var/lib/tukuyomi-core/control/proxy.sock`) | The OS user of the service. Permissions 0700. The proxy creates the socket with 0600. The socket path is up to 107 bytes |
| `/var/lib/tukuyomi-core/crs-4.25.3` | `admin.crs_dir` (when you import the CRS through the admin API) | The directory created in "Fetching the CRS". The OS user of the service must be able to read it |
| `/etc/tukuyomi-core/country.mmdb` | `geo.country_db` | root. Make it readable by the OS user of the service and not modifiable by it (0644). The proxy does not check the owner and permissions |

- Write `kernel.inspector` in the configuration even on a host that uses ModSecurity generations only (it is not an optional setting key). Write `kernel.engines` only when you use ModSecurity generations. Without it, a ModSecurity generation can be neither imported nor chosen, and the proxy rejects it at start as well (see "`kernel`" in the [operator reference](../operations/operator-reference.md)). When you set `kernel.default_engine` to `modsecurity`, you still write `kernel.inspector` (and `kernel.engines` is also needed).
- Create the directories in the table above beforehand. Neither the proxy nor the commands create them. The commands and the proxy create what is inside the rules store (`generations/`, `staging/`, `using/`, and so on; the admin process makes `tries/`, where it writes the edited bundle of a try); the commands, the admin process, and `acme renew` create what is inside the managed store; the admin process creates what is inside the admin store; and the proxy creates the log files, the capture files, and the control socket.
- Use separate directories for the rules store, the log directory, the capture directory, the admin store, the directory for the control socket, the managed store, `challenge_dir`, the reputation store, the directory of the notifications (`notifications.dir`), and the directory of the search socket (`records.search.socket`). They cannot be the same directory or be placed inside one another (the configuration is rejected). The reputation store, the directory of the notifications, the directory of the search socket, and the capture directory must also be separate from `kernel.tmp_root`, with neither directory inside the other. In the example in the table above, they are all separate directories under `/var/lib/tukuyomi-core`, except the directory of the notifications (`/var/lib/tukuyomi-notifications`) and the reputation store (`/var/lib/tukuyomi-reputation`). The notification unit and the unit of the reputation list update hide `/var/lib/tukuyomi-core`, so do not place these two directories under it. Overlap is checked by comparing the paths as written, so do not use symbolic links.
- The example unit in "systemd" below uses `ReadWritePaths=/var/lib/tukuyomi-core` to make the directories under it writable. If you also place the managed store or the capture directory under it, you do not need to change the unit. If you place either elsewhere, add it to `ReadWritePaths`. The proxy and the admin process only read the reputation store, so it does not need to be in `ReadWritePaths` (in the example it is outside `/var/lib/tukuyomi-core`, and the unit of the reputation list update writes it; see "Reputation List Update Timer" below). Run `reputation import` as the OS user of the service, in a place where the store can be written.
- For the rules store, the work directory, the log directory, the capture directory, the admin store, the directory for the control socket, and the managed store, the following are checked: it is a directory and not a symbolic link, it is owned by the OS user of the process, and it has no permissions for the group and other users. When the checks run differs from directory to directory.
  - The rules store is checked at proxy start, in `config check`, and in the `rules` commands, and also when the admin process opens it. If the conditions are not met, the operation is refused with exit 1.
  - The managed store is checked every time it is opened (proxy start and configuration reload, `config check`, the `managed` commands, `acme renew`, and the admin process). If the conditions are not met, it is rejected (proxy start and `config check` end with exit 1).
  - The work directory is checked every time an inspector process is started (proxy start, restart of an inspector process, a SIGUSR1 switch, and the `rules import` trial). If the conditions are not met, the inspector process does not start. At proxy start the proxy ends with exit 1, a SIGUSR1 switch keeps the current generation running, and on a restart of an inspector process the proxy stops.
  - The log directory is checked at proxy start. If the conditions are not met, the proxy does not start (exit 1). It is also checked before the log file is reopened and before rotation.
  - The capture directory is checked in the same way as the log directory: at proxy start (the proxy does not start if the conditions are not met, exit 1), and before a capture file is reopened and before rotation.
  - The directory for the control socket is checked at proxy start. If the conditions are not met, the proxy does not start (exit 1).
  - The admin store is checked at admin process start and in `admin bootstrap` and `admin reset`. If the conditions are not met, they refuse with exit 1.
  - The reputation store is checked at proxy start, in `config check`, in `reputation import`, and in `reputation fetch`, and the proxy looks at the directory and `current` again every second while it runs. It is checked more strictly than the stores above: the permissions of the directory must be exactly 0700, and every file in it must be a regular file owned by the OS user, with permissions 0600 and no other hard link (see "IP Reputation" in the [operator reference](../operations/operator-reference.md)).
  - The directory of the search socket is checked when the search process starts: it is a directory and not a symbolic link, owned by the OS user of the process, with no permissions for the group and other users. If the conditions are not met, the process does not start (exit 1). `config check` checks only that the directory does not overlap the other working directories, and does not open it.
  - The directory of the notifications is checked when the notification process starts: it is a real directory of the OS user of the process with permissions exactly 0700, and `lock` in it is the user's own with 0600. If the conditions are not met, the process does not start (exit 1). The admin process checks the directory and `notify.state` again when it reads the state (`GET /api/notifications`; it gives 503), but not `lock`. `config check` checks only that the directory does not overlap the other working directories, and does not open it.
  - `config check` and `acme renew` do not check the work directory. `config check` does not check the log directory, the capture directory, the directory for the control socket, or the admin store either.
- The parent directories of the directories above are not checked. It is the operator's responsibility to prevent other OS users from creating or replacing names inside them.
- If setgid is set on the work directory, the directories created inside it inherit that attribute and fail the permission check, so the inspector process cannot start.
- `acme renew` writes the certificate, key, and challenge files as temporary files in their own directories (for an ACME site, inside `acme/` in the managed store) and then replaces the targets, so the OS user of the service must be able to write to these directories.
- If you run a command as an OS user that cannot read the configuration file, the configuration is rejected when it is read. If you run it as an OS user other than the owner of the rules store or the managed store, it is rejected when that store is opened.

### Installing the Executables

Install the executables owned by root, with permissions 0711: the owner can read, write, and run them, and the other users can only run them. Do not use 0755. Leave out the executables that you do not use.

```bash
sudo install -d -m 0755 -o root -g root /opt/tukuyomi-core/bin
sudo install -m 0711 -o root -g root tukuyomi-proxy tukuyomi-inspector \
  tukuyomi-inspector-modsecurity tukuyomi-records-ship /opt/tukuyomi-core/bin/
```

- The services run as the same OS user, and the `InaccessiblePaths=` lines of a unit hide a file only in the file system of that unit. A process of another unit that runs as the same OS user could still open the file as `/proc/<pid>/root/<path>` of a process in a unit that can see it (for example, the connection string of the search process). It could also read the environment (`/proc/<pid>/environ`), the memory (`/proc/<pid>/mem`), and the open files (`/proc/<pid>/fd`) of that process.
- When the OS user of the service cannot read the executable, the kernel treats the process started from it as not dumpable, and closes these four paths of the process to the other processes of the same OS user. So the lines hide the file in the file system of the unit, and the mode of the executable closes the way through `/proc`. Both are needed for every unit in this section that hides a file (the search process, the notification process, the reputation list update, and the others).
- A process that is not dumpable also leaves no core dump that the OS user of the service can read: none is written, or only root can read it. That holds when the sysctl `fs.suid_dumpable` is 0 or 2 (with 1, any user can read the dump, so do not use it). To debug on a test host, install the executables with 0755 for the time being.
- Nothing in tukuyomi core reads the executable file. The proxy starts the inspector processes by running the file at the path of `kernel.inspector` (and of the ModSecurity inspector), (also for the trial of `rules import`), and `config check` and the other commands only check the form of the path. When you read an executable yourself (a checksum, `ldd`, a copy), do it as root.
- To check it, run `sudo -u tukuyomi head -c 1 /opt/tukuyomi-core/bin/tukuyomi-proxy`: it must give "Permission denied". While a service runs, `sudo -u tukuyomi ls /proc/$(systemctl show -p MainPID --value tukuyomi-core-search.service)/root/` must give "Permission denied" as well. With 0755, it lists the directory.
- The mode applies to a process when it starts, so restart a service after you replace its executable. This does not keep root out, and it does not replace running each service as a separate OS user.

### Country Database

Needed only when you use country lists (`deny_countries` and `allow_countries` in the global `access`, in the `access` of `host_policies`, and in a route's `access`).

- The database is not bundled with the proxy, and the proxy does not fetch it. The operator provides a file in MaxMind DB format (version 2) and must follow the provider's license terms.
- Location and permissions: make the owner root, and make the file readable by the OS user of the service but not modifiable by it (0644). An example is `/etc/tukuyomi-core/country.mmdb`. The proxy does not check the owner or permissions; it verifies the contents against `geo.sha256`. Do not make it a symbolic link (it is rejected). The file can be up to 256 MiB.
- Every command that reads the whole configuration (proxy start and reload, `config check`, `acme renew`, `rules deactivate`, `managed import`, and `managed activate`) reads all of this file as the OS user of the service. A command run as an OS user that cannot read this file rejects the configuration while reading it. The other `rules` commands, `reputation import`, `reputation fetch`, the `notify` commands, the `admin` commands, the admin process, and the records shipper do not read this file.
- When the configuration has country lists, the proxy keeps the whole verified file in memory. A command that reads the file verifies all of it each time, so a large file costs time and memory.
- Compute the SHA-256 of the file and write it in `geo.sha256` in the configuration. Every command that reads the file rejects the configuration if the values do not match.

  ```bash
  sha256sum /etc/tukuyomi-core/country.mmdb
  ```

- To replace the database, place the new file under a different name, and change both `geo.country_db` and `geo.sha256` in one write of the configuration file. Check it with `config check`, and then reload the proxy (`systemctl reload`). The proxy reads the database at start and at every reload. The admin process does not read the database.
- For the setting keys and how the country is determined (a private address, or an IPv6 address with an IPv4-only database, is `UNKNOWN`), see "Access Control and Rate Limits" in the [operator reference](../operations/operator-reference.md).

## First Start

If you write `managed` in the configuration file (that is, you use the managed configuration), follow the procedure in "First Start with the Managed Configuration" in the [operator reference](../operations/operator-reference.md). To decide whether to use the managed configuration, see "Whether to Use the Managed Configuration" in the same document. That procedure uses steps 2 to 4 and 7 below as they are.

1. Write the configuration file. For the list of setting keys and an example, see the [operator reference](../operations/operator-reference.md). Create the directories in the table above first. If you use country lists, also place the country database and write its `sha256` (see "Country Database" above).
2. Fetch the CRS (see "Fetching the CRS" above).
3. Import the rule set.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --crs /var/lib/tukuyomi-core/crs-4.25.3 --detect-only
   ```

   - The import starts one inspector process for the trial. It inspects three fixed requests for a ModSecurity generation and four for a Coraza generation. Only if the trial passes is a generation created, and `<fingerprint> created` is written to standard output. If a generation with the same content already exists, `already exists` is written.
   - With `--detect-only`, the generation is in detect-only mode: requests that an operator's rule would have blocked are also let through and recorded in the log. We recommend running in this mode first, checking for false positives, and then switching to a generation in block mode.
   - With a generation in block mode, if even one of the trial requests is blocked, the trial fails and no generation is created. If that happens, for example because you made the settings in `crs-setup.conf` stricter, read the log and fix the settings. If the block is intended, add `--accept-block` after you check which rule blocked which request: it accepts the blocks of all the trial requests.
   - To make a ModSecurity generation, add `--engine modsecurity`. `kernel.engines` in the configuration must specify its inspector process. The trial runs with that engine's inspector process.
4. Choose the generation.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules activate /etc/tukuyomi-core/config.json <fingerprint>
   ```

   - Generations are chosen per engine, and the first to choose is the one for the default engine (`kernel.default_engine` in the configuration, or `coraza` if it is not written). If the default engine has no chosen generation, the proxy does not start.
   - To start with ModSecurity only, set `kernel.default_engine` in the configuration to `modsecurity` and choose a ModSecurity generation. If you choose only a ModSecurity generation without writing `kernel.default_engine`, `config check` and the proxy start refuse with `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` (exit 1).
   - For more on choosing per engine, see "Chosen Generation per Engine" in the [operator reference](../operations/operator-reference.md).
5. Check the configuration.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy config check /etc/tukuyomi-core/config.json
   ```

   - If it passes, `accepted` is written to standard output and it ends with exit 0.
   - If you run it before choosing a generation for the default engine, it is refused with `rules store refused: no generation is chosen` (exit 1). It is refused with the same message when an upstream engine has no chosen generation. An error in the configuration itself gives exit 2, so you can also run it after step 1.
   - It also checks the upstream server names and the TLS certificate and key files. A rejection there also ends with exit 1; the beginning of the line (`upstream refused`, `tls refused`) tells you which check failed.
   - It does not start an inspector process, so it does not check the work directory, the inspector executable, Landlock, or seccomp.
6. Start the service (see "systemd" below).
7. If you use the admin process, also start its unit (see "Admin Process Unit" below) and create the first user.

   ```bash
   read -r -s -p 'password: ' PW; echo
   printf '%s\n' "$PW" | sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy admin bootstrap /etc/tukuyomi-core/config.json <name>
   unset PW
   ```

   - The password is read from the first line of standard input (12 to 128 bytes). Do not pass it as an argument. The name is 1 to 32 bytes of `a-z`, `0-9`, `.`, `_`, and `-`.
   - The user it creates has the `owner` role. On success, `created owner <name>` is written. If the admin store already has at least one user, the command is refused (exit 1).
   - You can run it before or after the admin process starts. For a user who has forgotten their password, use `admin reset`.
   - For the admin API, roles, and screens, see the [admin reference](../operations/admin-reference.md).
8. If you ship logs to a DB, prepare the DB user and the DB, and place the connection string file, owned by the OS user of the service, with permissions 0600. Write `records.ship` in the configuration and start the records shipper unit (see "Records Shipper Unit" below). The records shipper creates the table when it first connects. For the table permissions and the connection string format, see "Records Shipper" in the [operator reference](../operations/operator-reference.md).
9. If you use IP reputation, create the directory of the reputation store (permissions 0700, only for the store; the example is `/var/lib/tukuyomi-reputation`), and choose how to put the list in. To fetch it, go to step 1 of "Fetching the List" under "IP Reputation" in the operator reference (see also "Reputation List Update Timer" below): the order there needs one restart of the proxy. To import it by hand, write `reputation_store` in the configuration, run `config check`, restart the proxy and, if you use it, the admin process, and import the list. Turn `reputation` on only after the list is in. For the procedure and the addresses that must not be refused, see "IP Reputation" under "Access Control and Rate Limits" in the [operator reference](../operations/operator-reference.md).
10. If you use notifications, follow "Getting Started" under "Notifications" under "Monitoring" in the [operator reference](../operations/operator-reference.md), in the order given there: make the two directories, write `notifications` in the configuration, add the unit and the lines for the other units (see "Notifications Unit" below), restart the services, put the files, block the connections that the egress rules of the host must block, send a test with `notify test`, and start the unit. A unit that you add later also hides the files of the features that you already use: the example unit has the two lines for the reputation list update. Notifications are not guaranteed to arrive.
11. If you use request capture, follow "Getting Started" under "Request Capture" in the [operator reference](../operations/operator-reference.md): make the directory of the capture (permissions 0700, inside `ReadWritePaths`; the example is `/var/lib/tukuyomi-core/capture`), replace all the executables with the same build, write `capture` in the configuration, run `config check`, and restart the proxy. The capture files hold in plain text what the logs do not record, so read "Cautions" there first.

## systemd

Here is an example service unit. The lines that hide files from the other units (`InaccessiblePaths=`) work together with the mode of the executables (0711): see "Installing the Executables" above.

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
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
LimitNOFILE=65536
InaccessiblePaths=-/run/tukuyomi-core-remote

[Install]
WantedBy=multi-user.target
```

- Use `KillMode=mixed`.
  - With the default `control-group`, the SIGTERM that stops the service also reaches the inspector processes.
  - An inspector process does not handle SIGTERM and exits immediately, so the proxy cannot stop the inspector processes in order (finishing the remaining inspections and receiving the termination notice).
  - With `mixed`, SIGTERM reaches only the proxy. The proxy stops the inspector processes itself and then exits.
- Use `Type=notify`. The proxy sends `READY=1` to systemd once the inspection kernels of all the engines it starts are ready and all the listeners are bound, and sends `STOPPING=1` when it begins to stop. `systemctl start`, and units ordered after this unit with `After=`, wait until then. With `Type=simple`, the service is considered started as soon as it is executed.
  - Only the main process of the proxy sends the notifications, so you can leave `NotifyAccess` at its default (`main`).
  - Make `TimeoutStartSec` longer than the sum of the upstream name resolution time (`resolve_timeout_ms`) and the time to wait for the inspection kernel to be ready (`ready_wait_ms`). If `READY=1` does not arrive within this time, systemd stops the proxy.
- Make `TimeoutStopSec` longer than the sum of `stop_wait_ms`, `kill_grace_ms`, and the 200 ms for writing out the logs (another 200 ms when you use `capture`). If it is shorter, systemd sends SIGKILL first. For the stop sequence, see "Stopping" in the [operator reference](../operations/operator-reference.md).
- Specify `LogRateLimitIntervalSec=0`. With journald's default rate limit, request logs are lost before they reach the journal when many requests arrive at once.
- Logs go to the journal. If the configuration has `records`, the same logs are also written to files (see "OS User and Directories" above). The retention period and size are set in the journald configuration (`SystemMaxUse`, `MaxRetentionSec`, and so on in `/etc/systemd/journald.conf`). The logs contain client addresses and paths, so keep the number of OS users in the groups that can read the journal (`adm` and `systemd-journal` on Ubuntu) to a minimum. For the log format, see "Logs" in the [operator reference](../operations/operator-reference.md).
- If you add a listener for monitoring (`status` in the configuration), a monitoring program on the same host can access `/healthz`, `/readyz`, and `/metrics`. Use `/readyz` for a load balancer's readiness check.
- Send signals only to the main process of the proxy (`$MAINPID` in `ExecReload`, or `systemctl kill --kill-whom=main`).
  - `systemctl kill` without `--kill-whom=main` also sends the signal to the inspector processes.
  - An inspector process ignores SIGUSR1 and SIGUSR2, but exits when SIGTERM, SIGINT, or SIGHUP arrives.
- `systemctl reload` runs the two `ExecReload` lines in order. It sends SIGHUP only if `config check` passes, and the proxy reloads the configuration file and switches to the new configuration without stopping (see "SIGHUP (Configuration Reload)" in the [operator reference](../operations/operator-reference.md)).
  - With a configuration that `config check` rejects, SIGHUP is not sent and `systemctl reload` returns a failure.
  - When `config check` passes, `systemctl reload` returns success as soon as it sends SIGHUP and does not wait for the reload to complete. When only the running proxy refuses the configuration (a difference in a setting key that cannot change while running, an upstream engine that is not running, or binding a new listener), `systemctl reload` still returns success. Check the result in the log lines `reload: configuration replaced <SHA-256>` (with a configuration that has `managed`, ` managed <version>` follows) and `reload: configuration refused: <reason>`, and in `tukuyomi_config_reloads_total` of `/metrics`.
  - While `config check` rejects the chosen generation, `systemctl reload` is also refused (the reload itself does not touch generations).
- To change the configuration: rewrite the file (write it under another name and rename it over the old file), run `systemctl reload tukuyomi-core.service`, and check the result in the log lines. If you changed a setting key that cannot change while running, restart with `systemctl restart`. The admin process, the records shipper, and the notification process do not reload the configuration, so restart them when you change a setting key that they read.
- Replacement order: when you replace an earlier version that stopped on SIGHUP, install the new executable and restart first, and then change `ExecReload` in the unit and run `systemctl daemon-reload` (you may also change both and then restart). If you run `systemctl reload` with the new unit while still on the earlier version, the earlier version stops on SIGHUP. It stops with exit 0, so `Restart=on-failure` does not restart it.
- When you replace an earlier version that does not support choosing per engine, put the admin process, the proxy, and the records shipper on the same build. For the procedure and the order of replacement, see "Version Updates" in the [operator reference](../operations/operator-reference.md).
- To reload only the certificates and keys (SIGUSR2), send the signal as follows:

  ```bash
  sudo systemctl kill -s SIGUSR2 --kill-whom=main tukuyomi-core.service
  ```

- To switch the rule set generation (SIGUSR1), send the signal as follows:

  ```bash
  sudo systemctl kill -s SIGUSR1 --kill-whom=main tukuyomi-core.service
  ```

  SIGUSR1 switches each engine to its chosen generation, one engine at a time, in order. An engine that has a chosen generation but is not running is started (see "SIGUSR1 (Generation Switch)" in the [operator reference](../operations/operator-reference.md)).

- Place the log directory, the capture directory, the directory for the control socket, the admin store, and the managed store inside `ReadWritePaths` (under `/var/lib/tukuyomi-core` in the example above). If you place them elsewhere, add them to `ReadWritePaths`.
- Listening on ports 80 and 443 (and on UDP port 443, with `http3`) requires `CAP_NET_BIND_SERVICE`. The ambient capability is inherited by the inspector processes too, but an inspector process discards all capabilities at start. When a socket unit passes the sockets (see "Socket Unit" below), the proxy does not bind the TCP listeners itself.
- With `http3`, a restart or a stop also ends the QUIC connections. The UDP sockets are not handed over to a new process.
- Make `LimitNOFILE` larger than the sum of the accepted connections (`max_conns`) and the connections to upstreams. Each connection uses a file descriptor.
- When the start is refused because of a configuration error or a similar problem, `Restart=on-failure` restarts it every `RestartSec`. Check the configuration with `config check` before you change it.
- `InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn` hides the connection string file of the records shipper. The proxy does not read it, but every service runs as the same OS user, so a process of the proxy that was taken over could read it. With the `-` at the start, the line does no harm when you do not use the records shipper.

### Socket Unit

With a socket unit, systemd opens the listening sockets and keeps them, and the proxy takes them when it starts (socket activation). A restart of the proxy then does not close the sockets. The connections that arrive while the old proxy stops and the new proxy starts wait in the queue of the socket, and the new proxy accepts them when it is ready. New connections are not refused. This is optional. Without it, the proxy binds its listeners itself, and connections are refused from the time the old proxy closes its listeners until the new proxy listens.

A restart still ends some connections and some state, and "What Is Still Cut" below lists them. It is not an update without effects.

Add a socket unit with the addresses of `proxy.listeners` (here, `tukuyomi-core.socket`):

```ini
[Unit]
Description=tukuyomi-core WAF listening sockets

[Socket]
ListenStream=0.0.0.0:80
ListenStream=0.0.0.0:443

[Install]
WantedBy=sockets.target
```

Then add two lines to the `[Unit]` section of the proxy unit, and set `socket_activation` to `true` in `proxy` of the configuration (see `proxy.socket_activation` in the [operator reference](../operations/operator-reference.md)). The rest of the unit is as above.

```ini
[Unit]
Requires=tukuyomi-core.socket
After=network-online.target tukuyomi-core.socket
```

- `Requires=` is needed. systemd does not make the service depend on its socket unit, so without it the service can start without the sockets, and the proxy then refuses to start (`start: passed sockets refused: proxy.socket_activation is true, and no socket is passed`). With it, stopping or restarting the socket unit stops or restarts the service too.
- `ListenStream=`: write one for each listener, with the address as `proxy.listeners` writes it. The proxy matches the sockets and the listeners one to one by address. `0.0.0.0:80` and `[::]:80` are different addresses. A port alone (`ListenStream=443`) is `[::]:443`, and `BindIPv6Only=` decides whether it takes IPv4 clients too. The proxy accepts `both` and `ipv6-only` for a listener at `[::]`. If the sockets and the listeners do not match, the proxy writes the address that does not match and stops (see `proxy.socket_activation` in the operator reference).
- `FileDescriptorName=`: the proxy does not read it. You can set it as a label, and it changes nothing.
- `FreeBind=yes`: add it to a `ListenStream=` with an IP address of the host, so that the socket can be opened before the address is set on an interface. It is not needed for `0.0.0.0` and `[::]`.
- `Backlog=`: leave it out. The queue then has the length of the `net.core.somaxconn` setting of the host (4096 on a typical host). A proxy that binds itself asks for 128. The connections that arrive while the proxy is stopped wait in this queue. When it is full, the system drops new connection attempts, and the clients try again after about a second. They are not refused. The queue has to hold the new connections that arrive while the proxy restarts: the number per second times the seconds that the restart takes.
- `NoDelay=` and `KeepAlive=`: leave them out. The proxy sets `TCP_NODELAY` on every connection it accepts, and does not set keep-alive probes on client connections.
- `Accept=`: leave the default (`no`). With `yes`, systemd starts a service for each connection and passes connected sockets, and the proxy refuses to start with them. `SocketProtocol=`: do not set `mptcp`. The proxy refuses sockets that are not TCP.
- `Service=`: not needed, because the socket unit and the service unit have the same name.
- `TriggerLimitIntervalSec=` and `TriggerLimitBurst=`: leave the defaults (20 starts in 2 seconds). A connection that arrives while the service is not running starts it. When the limit is exceeded, systemd puts the socket unit in the failed state, and new connections are refused until it is started again. Keep `RestartSec` as in the example, so that a start that keeps failing does not reach the limit.
- Keep the monitoring listener (`status`), the control socket, and the UDP sockets of `http3` out of the socket unit. The proxy binds them itself. The admin process, the records shipper, and the notification process do not take sockets, so do not give them a socket unit.
- The proxy does not bind the TCP listeners then, so it does not need `CAP_NET_BIND_SERVICE` for them. You can leave `AmbientCapabilities` out if no listener has `http3`, and the monitoring listener, the admin process, and the other addresses use ports of 1024 or higher. Do not leave `CapabilityBoundingSet` out: write `CapabilityBoundingSet=` with an empty value, which removes every capability from the proxy (see `systemd.exec(5)`).

Operate it as follows.

- To update, replace the executables, check the configuration with `config check`, and restart the service unit.

  ```bash
  sudo systemctl restart tukuyomi-core.service
  ```

  Do not restart the socket unit for this. It closes the sockets, so the connections that wait in them are dropped, and (because of `Requires=`) it restarts the service as well.
- `systemctl stop tukuyomi-core.service` alone leaves the socket unit active, so the next connection starts the service again (`systemctl` prints a warning). To stop both, name both units.

  ```bash
  sudo systemctl stop tukuyomi-core.socket tukuyomi-core.service
  ```
- To change an address, change `ListenStream=` and `proxy.listeners` together, run `systemctl daemon-reload`, and restart the socket unit. A reload (SIGHUP) cannot add, remove, or change the address of a listener while `socket_activation` is `true` (it is refused with `proxy.listeners cannot change while running`), and the restart of the socket unit refuses connections for the time it takes, as a restart without a socket unit does. You can also split the addresses over several socket units and list the others in `Sockets=` of the service (see `systemd.socket(5)` and `systemd.service(5)`).
- A start that fails leaves the sockets open. The clients that connect wait in the queue until `Restart=on-failure` starts the service again, and are not refused. A load balancer that checks only that the TCP connection to a listener succeeds therefore sees the listener as healthy while the proxy is down. Check `/readyz` of the monitoring listener instead (see "systemd" above).

### What Is Still Cut

New connections are not refused during the restart. The restart still has the following effects.

- New connections wait from the time the old proxy stops accepting until the new proxy is ready. The wait is the time that the old proxy takes to stop, plus the time that the new proxy takes to start (the name lookup and the start of the inspector processes). The first is short when no request is in progress. Otherwise the old proxy waits for the requests up to `stop_wait_ms` (see "Stopping" in the [operator reference](../operations/operator-reference.md)).
- A connection that the old proxy had accepted but that sends its first request after the stop began gets 503 and is closed.
- When all of `max_conns` are in use, the proxy has accepted one more connection for each listener and holds it, waiting for a free slot. That connection is reset when the proxy stops.
- A request in progress is finished until `stop_wait_ms`. WebSocket tunnels, responses of routes with `stream`, and everything else still open at that time are cut.
- QUIC connections of `http3` are cut, and the UDP socket is closed while the proxy restarts. Clients use TCP meanwhile.
- The monitoring listener (`status`) and the control socket are closed while the proxy restarts, so a check against them is refused.
- What the proxy keeps in memory is lost: the rate limit tables, the failure counts, drains, and weights of the upstream servers, the key of sticky cookies, the metrics, and the state of the inspector processes.

### Moving to a Socket Unit

The steps for a proxy that binds its own listeners (0.5.1 and earlier) are as follows. The old proxy cannot hand over its sockets, so this first move refuses connections for a short time. After it, updates do not.

1. Replace all the executables with the new ones (see "Version Updates" in the operator reference). The running proxy goes on with the old files.
2. Check the current configuration with the new `config check`.
3. Add the socket unit, add the two lines to the proxy unit, and run `systemctl daemon-reload`. Enable the socket unit (`systemctl enable tukuyomi-core.socket`), so that it starts at boot; this does not start it. Nothing stops.
4. Add `"socket_activation": true` to `proxy` in the configuration, and check it with `config check`. Do not run `systemctl reload` on the old proxy: it refuses the new setting key as an unknown one.
5. Switch. The connections are refused from the time the old proxy closes its listeners, which is the first thing it does when it stops, until the socket unit has opened the sockets. To keep that time short, ask systemd to stop the old proxy without waiting for it (`--no-block`), and start the socket unit at once. Start it again until it succeeds: it cannot open an address that the old proxy still has.

   ```bash
   sudo systemctl stop --no-block tukuyomi-core.service
   sudo systemctl start tukuyomi-core.socket
   sudo systemctl start tukuyomi-core.service
   ```

   The last command starts the new proxy. It waits until the stop of the old one has ended, and then until the new proxy is ready. Do not use `systemctl kill` to stop the old proxy: it only sends a signal, the unit stays active until systemd sees the process end, and a `start` on a unit that is still active does nothing, so without a client connection the new proxy would not start. The simple way is `systemctl stop tukuyomi-core.service`, `systemctl start tukuyomi-core.socket`, and `systemctl start tukuyomi-core.service`, but the connections are refused for the whole time the old proxy takes to stop.
6. Check with `ss -ltnp` that the listening sockets belong to systemd, and that `/readyz` and the `start: listening` line show that the proxy is ready.

To go back to a proxy without a socket unit:

1. Stop both units (`systemctl stop tukuyomi-core.service tukuyomi-core.socket`). The connections are refused from here on.
2. Restore the configuration file from before, without `socket_activation`. The earlier proxy refuses the setting key as an unknown one (exit 2).
3. Remove the two lines from the proxy unit, and run `systemctl disable tukuyomi-core.socket` and `systemctl daemon-reload`. An earlier proxy refuses to start when a socket is passed to it (`a descriptor above 2 is not close-on-exec`).
4. Restore the earlier executables, and start the service unit. The connections are refused until it listens, as with any restart of such a proxy. Restore the rules store and the other stores as in "Going Back to the Previous Version" in the operator reference.

### Admin Process Unit

Run the admin process in a unit separate from the proxy. It uses the same executable, configuration file, and OS user as the proxy. Here is an example unit.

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
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/var/lib/tukuyomi-core/acme
InaccessiblePaths=-/var/lib/tukuyomi-core/tls
InaccessiblePaths=-/var/lib/tukuyomi-core/challenges
IPAddressDeny=any
IPAddressAllow=localhost
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The admin process sends `READY=1` after it binds the listener, and `STOPPING=1` when it begins to stop.
- Use `KillMode=mixed`. The admin process starts inspector processes for rule import trials. If the SIGTERM that stops it reaches only the main process, the admin process finishes the running trial and cleans up the inspector process and the work directory.
- When the admin process receives a stop signal (SIGTERM, SIGINT, or SIGHUP), it closes the listener and waits up to 10 seconds for requests in progress. Make `TimeoutStopSec` longer than these 10 seconds. In case an import trial is running, also add the time it takes to stop its inspector process (`proxy.stop_inspect_ms` and `kernel.kill_grace_ms`).
- Specify `LogRateLimitIntervalSec=0`. The audit log is also written to standard error (the journal), so this keeps it from being lost to journald's rate limit.
- Use the same inspector executable (`kernel.inspector`; `kernel.engines` for ModSecurity generations) and work directory (`kernel.tmp_root`) as the proxy. The inspector process started for an import trial also restricts its own privileges with Landlock and a seccomp filter, just as under the proxy.
- The admin process listens with plain HTTP on the loopback address in `admin.listen`. With a port of 1024 or higher, `AmbientCapabilities` is not needed.
- The admin process takes its operating settings from the configuration at start (unlike the proxy, it does not reload on SIGHUP). It reads the file again for `GET /api/config` and when it checks or changes the managed configuration. After you change the configuration, check it with `config check` and then restart with `systemctl restart`. Do not set `ExecReload` (for the admin process, SIGHUP is a stop signal).
- The admin process starts even if the proxy is not running. While the proxy is not running, it cannot ask for a generation switch or for the managed configuration to be applied.
- To use it from outside, forward from a route of the proxy's TLS listener to the address in `admin.listen`. `admin.listen` can be specified as an upstream server. With a configuration that has `managed`, forward with `admin.route` instead of a route, and `admin.listen` cannot be specified as an upstream server (see "`admin`" in the [operator reference](../operations/operator-reference.md)). For how to write the route, see "Access from Outside" in the [admin reference](../operations/admin-reference.md); the same document covers how to use the screens and the API.
- Logs go to the journal. The audit log is also written to `audit/` in the admin store.
- The admin unit hides the connection string file of the records shipper in the same way (`InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn`): the admin process does not read it. It also hides the account key, the TLS keys, and the challenge directory (`/var/lib/tukuyomi-core/acme`, `tls`, and `challenges`), which the admin process neither reads nor writes. `IPAddressDeny=any` with `IPAddressAllow=localhost` keeps it from connecting to any address but its own host: the admin process listens on a loopback address only (`admin.listen`; the configuration refuses any other), and reaches the proxy by a Unix socket, so `localhost` (127.0.0.0/8 and ::1) is all that it needs. `RestrictAddressFamilies` leaves it Unix and IP sockets. If you keep the key files elsewhere, hide those places instead. All the units run as one OS user, so a taken-over admin process still has what its unit leaves it (see "Socket Units for the Admin Screen").

### Records Shipper Unit

If you ship logs to a DB, run the records shipper in a unit separate from the proxy. It uses the same configuration file and OS user as the proxy. Here is an example unit.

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
InaccessiblePaths=-/run/tukuyomi-core-remote

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The records shipper sends `READY=1` after it finishes its checks at start, and `STOPPING=1` when it begins to stop. It connects to the DB after `READY=1`. When it cannot connect to the DB, it waits and retries, so you do not need to order it after the DB unit.
- Make `TimeoutStopSec` long. The stop signal is not handled until the DB call finishes, so stopping can take as long as 1 to 2 minutes. Even if the timeout is shorter and the process ends with SIGKILL, the lines and the position are written to the DB in the same transaction, so the next start continues from where it left off.
- Place the log directory (where `ship.state` is written) inside `ReadWritePaths`.
- If the DB refuses the login, the records shipper ends with exit 1, and `Restart=on-failure` restarts it every `RestartSec`. It repeats this until you fix the connection string.
- If the DB server's certificate was issued by your own certificate authority, pass a file that contains that authority's certificate with `Environment=SSL_CERT_FILE=<path>`.
- The records shipper reads the configuration file and the connection string file only once, at start (unlike the proxy, it does not reload on SIGHUP). After you change them, restart with `systemctl restart`. Do not set `ExecReload` (for the records shipper, SIGHUP is a stop signal).
- The records shipper reads the same configuration file as the proxy, and rejects a configuration file that contains an unknown setting key. Before you write a new setting key (`managed`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, `reputation`, `notifications`, `kernel.default_engine`, `kernel.response_queue`, `proxy.inspect_response_body`, `proxy.inspect_response_wait_ms`, the route key `inspect_response`, the upstream keys `engine`, `balance`, `health` and `sticky`, the listener key `proxy_protocol`, and so on) in the configuration, replace the records shipper executable with the same build as the proxy. If it stays on the previous build, the records shipper rejects the configuration at the next start and does not start (see "Starting the Records Shipper" in the [operator reference](../operations/operator-reference.md)).
- The records shipper starts even if the proxy is not running, and ships the logs that are in the files. The proxy shows that the records shipper is not running (`ship.state` is older than 90 seconds) by refusing requests to `required` routes.
- The logs of the records shipper go to the journal.

### Search Process Unit

If you search the logs in the DB from the admin screens, run the search process in a unit separate from the others. It is the `search` command of the same executable as the records shipper, and uses the same configuration file and OS user as the proxy. Write `records.search` in the configuration first (see "Searching the Logs in the DB" in the [operator reference](../operations/operator-reference.md), which also has the DB user and the connection string). Make the directories first, install this unit and the lines for the other units (below), restart the services, and then start this unit. Here is an example unit.

```ini
# tukuyomi-core-search.service
[Unit]
Description=tukuyomi-core log search
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-records-ship search /etc/tukuyomi-core/config.json
KillSignal=SIGTERM
TimeoutStopSec=30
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
ReadWritePaths=/var/lib/tukuyomi-search
InaccessiblePaths=-/var/lib/tukuyomi-core
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-core/country.mmdb
InaccessiblePaths=-/etc/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-notifications
InaccessiblePaths=-/etc/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-reputation

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The search process sends `READY=1` after its checks at start, and `STOPPING=1` when it begins to stop. It does not connect to the DB at start, so you do not need to order it after the DB unit. `TimeoutStopSec=30` is enough: a search under way has up to 10 seconds to end.
- `ReadWritePaths` is the only place where it writes: the directory of the socket (`records.search.socket`). Make the directory before you start the unit (owned by the OS user of the service, permissions 0700; see "OS User and Directories" above). If it does not exist, systemd can fail to prepare `ReadWritePaths` before the process runs. If the process runs and cannot use the directory, it writes `records-search: search socket refused: <reason>` and exits with 1.
- The `InaccessiblePaths=` lines hide the places that the search process does not read: the directories of the proxy (`/var/lib/tukuyomi-core`), the connection string file of the records shipper (the DB user that can write), the country database, and the files and the stores of the notifications and of the reputation list update (they do no harm if you do not use them). It reads `/etc/tukuyomi-core/config.json` and its own connection string file, so do not hide them. Change the lines to fit your layout. The lines hide a file only in the file system of the unit: the way through `/proc` of the process is closed by the mode of the executable (0711, see "Installing the Executables" above), so install the executables as described there. Keep the connection string file of the search (`records.search.db_dsn_file`, `/etc/tukuyomi-search/records.dsn` in the example) where only this unit can read it: the next table hides it from the others.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` is what the process itself uses (`NOTIFY_SOCKET`, the socket, and the connection to the DB). To let it connect only to the DB, add `IPAddressDeny=any` and `IPAddressAllow=<the address of the DB>` (`localhost` for a DB on this host). These lines do not affect Unix domain sockets.
- `User=` is the same OS user as the proxy and the admin process: the socket is 0600 in a 0700 directory, so only that OS user can use it. The search process does not run as root.
- Do not set `ExecReload`: for the search process, SIGHUP is a stop signal, and it does not read the configuration or the connection string again. After you change them, restart it with `systemctl restart`.
- The search process reads the same configuration file as the proxy, and rejects a configuration file that contains an unknown setting key. Replace the records shipper executable with the same build as the proxy before you write `records.search`.
- The search process starts even if the proxy or the DB is not running. A DB that cannot be reached is the answer to the search that meets it, not a reason to stop.
- The log goes to the journal, one JSON line each. It has no client address and no value of a request: the lines are about the process, the DB, and, for each search, the names of its conditions and how many logs it gave (see "Starting the Search Process" in the [operator reference](../operations/operator-reference.md)).

Hide the connection string and the socket of the search from the other units. Add the following lines under `[Service]` in each unit that you use, run `sudo systemctl daemon-reload`, and restart the running services that you changed: the lines take effect at the next start of a unit. A process that could read the connection string could read every log in the DB, and one that could connect to the socket could ask for them, so only the admin process may reach the socket. Both the lines below and the mode of the executable are needed.

| Unit | Lines to add |
|---|---|
| `tukuyomi-core.service` | `InaccessiblePaths=-/etc/tukuyomi-search` and `InaccessiblePaths=-/var/lib/tukuyomi-search` |
| `tukuyomi-core-admin.service` | `InaccessiblePaths=-/etc/tukuyomi-search` |
| `tukuyomi-core-records-ship.service`, `tukuyomi-core-acme.service`, `tukuyomi-core-notifications.service`, and `tukuyomi-core-reputation.service` | The same as `tukuyomi-core.service` |

- The admin process must reach the socket, so do not hide `/var/lib/tukuyomi-search` in its unit. `ProtectSystem=strict` makes the directory read-only in that unit, which does not stop it from connecting to a socket in it.
- The files that the proxy and the admin process read and write are in `/var/lib/tukuyomi-core`, so the directory of the search socket is not under it (the search unit hides `/var/lib/tukuyomi-core`).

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
InaccessiblePaths=-/run/tukuyomi-core-remote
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
- `ExecStopPost` runs even if the command fails. If even one certificate ends up `failed`, the command ends with exit 1, but SIGUSR2 is still sent, so the other certificates that were renewed go into use. The file of a `failed` certificate is left as it was, and SIGUSR2 replaces certificates only when all the certificates it loads pass the check, so it is safe to send it after a failure.
- The `+` at the start of `ExecStopPost` runs `systemctl kill` as root. The command itself runs as the OS user of the service.
- If you have a unit that sends SIGUSR2 with `ExecStartPost=+`, change that line to the `ExecStopPost=+` line above and run `systemctl daemon-reload`. `ExecStartPost` runs only when the command ends with exit 0, so a single `failed` certificate keeps the other renewed certificates out of use until SIGUSR2 or SIGHUP is next sent.
- Two `acme renew` processes with the same configuration are kept apart by a lock (the file `.lock` in `acme.challenge_dir`), which a run takes right before it writes the first file of a challenge. A run with a version (an operator's, or one that the admin screen asked for) that finds it held ends that certificate with `acme renew: <place>: another acme renew is running`. The run of the timer tries once a second for up to 60 seconds, so an operator's run at the time of the timer does not cost a day. systemd timers do not overlap. The lock does not exist in 0.5.1, so during an update do not run the old command and the new one together.
- When you apply a managed configuration version that changes the hosts of an ACME site, run this service with `systemctl start tukuyomi-core-acme.service` without waiting for the timer (see "ACME Sites" in the [operator reference](../operations/operator-reference.md)).
- For how to issue the first certificates, see "ACME" in the [operator reference](../operations/operator-reference.md).

### Notifications Unit

If you use notifications, run the notification process in a unit separate from the proxy. It is the `notify` command of the same executable, and uses the same configuration file and OS user as the proxy. Follow "Getting Started" under "Notifications" in the [operator reference](../operations/operator-reference.md) in the order given there: make the directories first, install this unit and the lines for the other units, restart the services, and only then put the files in place and start this unit. Check the egress rules of the host (see "Requirements" there) before you send the test. Here is an example unit.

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
InaccessiblePaths=-/run/tukuyomi-core-remote

[Install]
WantedBy=multi-user.target
```

- Use `Type=notify`. The notification process sends `READY=1` after it has written its first state file, and `STOPPING=1` when it begins to stop. `TimeoutStopSec=15` is enough: it stops in about 10 seconds at most.
- `After=` orders the two services when both are started (at boot, for example), so that the notification process does not report `unreadable` before the proxy is ready. Do not add `Requires=` or `PartOf=`: when the proxy stops, the notification process must keep running to say so.
- `User=` is the same OS user as the proxy and the admin process. The admin process reads the state file, and the files are checked for their owner. With another user, `GET /api/notifications` gives 503. The notification process does not run as root.
- Do not set `ExecReload`: for the notification process, SIGHUP is a stop signal, and it does not read the configuration or the files again. After you change them, restart it with `systemctl restart`.
- `Restart=on-failure` and `RestartSec=5` are the same as in the unit of the records shipper. An error that does not go away (the directory cannot be used, another process holds the lock, a file cannot be used, a configuration error) restarts it every 5 seconds, and the same line is written to the journal each time. Read the journal.
- `ReadWritePaths` is the only place where it writes: the directory of `notifications.dir`. Make the directory before you restart the other services and start the unit (owned by the OS user of the service, permissions 0700). If it does not exist, systemd can fail to prepare `ReadWritePaths` before the process runs. If the process runs and cannot use the directory, it writes `notifications: the notifications directory cannot be used` and exits with 1.
- The `InaccessiblePaths=` lines hide the places that the notification process does not read: the directories of the proxy (`/var/lib/tukuyomi-core`), the DSN file, the country database, and the files and the store of the reputation list update (`/etc/tukuyomi-reputation` and `/var/lib/tukuyomi-reputation`; they do no harm if you do not fetch the list). If this unit is added after the reputation list update, these two lines keep the URL of the list from it. It reads `/etc/tukuyomi-core/config.json`, so do not hide it. Change the lines to fit your layout.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` is what the process itself uses (`NOTIFY_SOCKET`, the monitoring listener, and the destination).
- This unit does not stop the process from connecting to a public address of the host itself. Set the egress rules of the host (see "Requirements" under "Notifications" in the [operator reference](../operations/operator-reference.md)).
- The log goes to the journal, one JSON line each.

Hide the URL and the key from the other services. Add the following lines under `[Service]` in each of the four units above that you use (for the certificate renewal, edit `tukuyomi-core-acme.service`, not the timer). Run `sudo systemctl daemon-reload`, and restart the running services that you changed: the lines take effect at the next start of a unit. `tukuyomi-core-acme.service` needs no restart, but a run of it that started before the change keeps seeing the files: wait for that run to finish before you put the URL and the key in place. The next run uses the added lines.

| Unit | Lines to add |
|---|---|
| `tukuyomi-core.service` | `InaccessiblePaths=-/etc/tukuyomi-notifications` and `InaccessiblePaths=-/var/lib/tukuyomi-notifications` |
| `tukuyomi-core-admin.service` | `InaccessiblePaths=-/etc/tukuyomi-notifications` and `ReadOnlyPaths=-/var/lib/tukuyomi-notifications` |
| `tukuyomi-core-records-ship.service` | The same as `tukuyomi-core.service` |
| `tukuyomi-core-acme.service` | The same as `tukuyomi-core.service` |

- The admin process reads the state file, so do not use `InaccessiblePaths` for the state directory in its unit: the API would give 503. `ReadOnlyPaths` makes the path read-only inside that unit, and `ProtectSystem=strict` already allows reading.
- If you share the CA file with another unit (the CA file of the upstreams or of ACME), keep it outside the hidden directory, in a place that the service user can read but not change.

### Reputation List Update Timer

If you take the list for IP reputation from a provider (`reputation_store.feed`), run `reputation fetch` from a timer. The service is a short command of the same executable, and uses the same configuration file and OS user as the proxy. Follow "Fetching the List" under "IP Reputation" in the [operator reference](../operations/operator-reference.md) in the order given there. Before you enable the timer, check the terms of use, the update frequency, and the download limits of the provider, and respect its minimum interval. Here is an example that runs once a day.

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
InaccessiblePaths=-/run/tukuyomi-core-remote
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

- Use `Type=oneshot`. The service has no `Restart=`, `ExecReload=`, `ExecStopPost=`, or `RemainAfterExit=`: the command tries once, and the next try is the next run of the timer. It sends no signal to the proxy and does not need the proxy to run. The proxy takes up the new list by itself within a second.
- `ReadWritePaths` makes the store (`reputation_store.dir`) an exception to the limit on writing of `ProtectSystem=strict`, so the command can write there. It does not change the owner or the permissions of the directory. Make the directory before the first run (owned by the OS user of the service, permissions 0700). If it does not exist, systemd can fail to prepare `ReadWritePaths` before the command runs.
- The `InaccessiblePaths=` lines hide the places that the command does not read: `/var/lib/tukuyomi-core` (the rules, the logs, the admin data, the TLS keys, and the control socket), the DSN file, the country database, and the files and the state of the notifications. The command reads `/etc/tukuyomi-core/config.json` and the two files of the `feed`, so do not hide them. Change the lines to fit your layout. Place the store outside `/var/lib/tukuyomi-core`, as in the example, because this unit hides that directory.
- `ProtectSystem=strict` limits writing, and not reading. If you keep another secret in another place, hide that place too. `RestrictAddressFamilies` limits neither the address nor the port: set the egress rules of the host (see "Fetching the List" under "IP Reputation" in the [operator reference](../operations/operator-reference.md)). `AF_UNIX` is kept in the example because the name resolution of the system can use a local socket. Check what your host needs.
- The example timer runs once a day. A run after downtime (`Persistent=true`), the random delay, and a manual run mean that it does not keep 24 hours as a minimum interval. If the provider gives a minimum interval, set a longer one.
- The default `max_age_ms` is 24 hours, so a list that is fetched once a day can be called old for a while before the next run. The example uses 48 hours. Decide it from the update frequency of the provider and the age that you accept.
- Run the first fetch with `sudo systemctl start tukuyomi-core-reputation.service`, check the result, and then enable the timer (`sudo systemctl enable --now tukuyomi-core-reputation.timer`).
- To change the `feed`, the URL file, the CA file, or the unit, stop the timer (`sudo systemctl disable --now tukuyomi-core-reputation.timer`), and wait for a running service to end. A change of `reputation_store` needs a restart of the proxy and the admin process (a reload is refused).
- The log goes to the journal: the two lines of the result, and, when it fails, one line that starts with `reputation fetch:`.

Hide the URL file and the store from the other services. Add the following lines under `[Service]` in each unit below that you use. A unit that you add later hides the files of the features that you already use in the same way: the example of the notification unit has the two lines of `tukuyomi-core-notifications.service` below (see "Notifications Unit" above), and they do no harm if you do not fetch. Run `sudo systemctl daemon-reload`, and restart the running services that you changed (the notification process too). A run of `tukuyomi-core-acme.service` that started before the change keeps seeing the files, so wait for it to finish before you put the URL file in place.

| Unit | Lines to add |
|---|---|
| `tukuyomi-core.service` | `InaccessiblePaths=-/etc/tukuyomi-reputation` and `ReadOnlyPaths=-/var/lib/tukuyomi-reputation` |
| `tukuyomi-core-admin.service` | The same as `tukuyomi-core.service` |
| `tukuyomi-core-records-ship.service` | `InaccessiblePaths=-/etc/tukuyomi-reputation` and `InaccessiblePaths=-/var/lib/tukuyomi-reputation` |
| `tukuyomi-core-acme.service` | The same as `tukuyomi-core-records-ship.service` |
| `tukuyomi-core-notifications.service` | The same as `tukuyomi-core-records-ship.service` (the example in "Notifications Unit" already has them; add them to a unit that you made before) |

- The proxy reads the store, and the admin process reads it for the state of the list. `ReadOnlyPaths` makes the path read-only inside that unit, and changes neither the owner nor the permissions of the files. `ProtectSystem=strict` already allows reading, and they write nothing there. Do not hide the store from these two units with `InaccessiblePaths`: they have to read it. The file permissions alone do not keep the URL file from the other services, which run as the same OS user, and the checks of the paths in the configuration do not keep another process from reading it either: the lines in the table are what hide it, and the mode of the executables closes the way through `/proc` of the process of the unit that can see it (see "Installing the Executables" above).
- If you share the CA file of the `feed` with another unit (the CA file of the upstreams, of ACME, or of the notifications), keep it outside the hidden directory, in a place that the service user can read but not change.

If you use the socket units of the admin screen, hide their directory from every unit in this section too, except the admin unit: add `InaccessiblePaths=-/run/tukuyomi-core-remote` to the proxy, the records shipper, the notification process, the certificate renewal, and the reputation list update (the examples have the line; see "Socket Units for the Admin Screen" below).

### Socket Units for the Admin Screen

The admin screen can issue the certificates of a managed configuration version before you apply the version, and it can fetch or import a reputation list. The admin process does none of this itself. It has no way out of the host, no ACME account key, no certificate key, and no list URL. It asks a socket unit of systemd instead. systemd starts one instance of a service for each connection, with the connection as the standard input, output, and error of the instance, and the command in the instance (`acme serve`, `reputation serve`) does the work. The command checks the request, the configuration, and the store again, as it does when you run it by hand, and the screen shows what the command wrote.

To use this, write the path of the socket of each unit in the `admin` object (see "`admin`" in the [operator reference](../operations/operator-reference.md)): `acme_socket` for the issue of certificates, and `reputation_socket` for the fetch and the import. Both are optional, and only the admin process reads them. Without a key, the admin screen has no button for it, and shows the command to run on the host instead. The proxy refuses a reload that changes `admin`, so after you change them, restart the proxy and the admin process.

Here are the units for the issue of certificates.

```ini
# tukuyomi-core-acme-issue.socket
[Unit]
Description=tukuyomi-core: the admin screen asks for certificates

[Socket]
ListenStream=/run/tukuyomi-core-remote/acme.sock
SocketUser=tukuyomi
SocketGroup=tukuyomi
SocketMode=0600
Accept=yes
MaxConnections=1
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
```

```ini
# tukuyomi-core-acme-issue@.service
[Unit]
Description=tukuyomi-core certificate issue for the admin screen (%i)
After=network-online.target
Wants=network-online.target
CollectMode=inactive-or-failed

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy acme serve /etc/tukuyomi-core/config.json
ExecStopPost=+/bin/systemctl kill --kill-whom=main -s SIGUSR2 tukuyomi-core.service
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutStartSec=700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/tukuyomi-core/managed
ReadWritePaths=/var/lib/tukuyomi-core/acme
ReadWritePaths=/var/lib/tukuyomi-core/challenges
InaccessiblePaths=-/var/lib/tukuyomi-core/admin
InaccessiblePaths=-/var/lib/tukuyomi-core/records
InaccessiblePaths=-/var/lib/tukuyomi-core/capture
InaccessiblePaths=-/var/lib/tukuyomi-core/control
InaccessiblePaths=-/var/lib/tukuyomi-core/tls
InaccessiblePaths=-/etc/tukuyomi-core/records-db.dsn
InaccessiblePaths=-/etc/tukuyomi-reputation
InaccessiblePaths=-/var/lib/tukuyomi-reputation
InaccessiblePaths=-/etc/tukuyomi-notifications
InaccessiblePaths=-/var/lib/tukuyomi-notifications
InaccessiblePaths=-/etc/tukuyomi-search
InaccessiblePaths=-/var/lib/tukuyomi-search
InaccessiblePaths=-/run/tukuyomi-core-remote
```

Here are the units for the fetch and the import of a reputation list.

```ini
# tukuyomi-core-reputation-serve.socket
[Unit]
Description=tukuyomi-core: the admin screen asks for the reputation list

[Socket]
ListenStream=/run/tukuyomi-core-remote/reputation.sock
SocketUser=tukuyomi
SocketGroup=tukuyomi
SocketMode=0600
Accept=yes
MaxConnections=1
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
```

```ini
# tukuyomi-core-reputation-serve@.service
[Unit]
Description=tukuyomi-core reputation list for the admin screen (%i)
After=network-online.target
Wants=network-online.target
CollectMode=inactive-or-failed

[Service]
Type=oneshot
User=tukuyomi
Group=tukuyomi
ExecStart=/opt/tukuyomi-core/bin/tukuyomi-proxy reputation serve /etc/tukuyomi-core/config.json
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutStartSec=90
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
InaccessiblePaths=-/etc/tukuyomi-search
InaccessiblePaths=-/var/lib/tukuyomi-search
InaccessiblePaths=-/run/tukuyomi-core-remote
```

- The configuration then has `"acme_socket": "/run/tukuyomi-core-remote/acme.sock"` and `"reputation_socket": "/run/tukuyomi-core-remote/reputation.sock"` in `admin`. Neither path may be the control socket, the other path, or inside a working directory of the configuration (the rules store, the log directory, the admin store, the directory of the control socket, the managed store, the challenge directory, the reputation list store, or the like). `/run/tukuyomi-core-remote` is made by the socket units, owned by root and readable by every user, but the socket itself is owned by the OS user of the service and has the mode 0600, so no other user can connect. Use the same OS user for the admin process and for the units.
- The directory of the sockets, `/run/tukuyomi-core-remote`, has to belong to root and must not be writable for the OS user of the service. A process of that user that could make or replace a file there could put its own socket in front of the admin process, or remove the socket. A socket unit makes the directories of its path itself, as root with the mode 0755 (`DirectoryMode=`), so you do not need to do anything for this. To have the directory at every boot, also before the socket units start, and to be sure that nobody made it with other rights, add the file `/etc/tmpfiles.d/tukuyomi-core-remote.conf` with the line `d /run/tukuyomi-core-remote 0755 root root -`. The socket files in it belong to the OS user of the service and have the mode 0600.
- Hide that directory from every unit but the admin unit: `InaccessiblePaths=-/run/tukuyomi-core-remote` is in the examples of the proxy, the records shipper, the notification process, the certificate renewal, the reputation list update, and of the two units above. Add it to the unit of the search process too, if you use one. All of them run as one OS user, and a proxy that has been taken over, if it could connect to a socket, could ask for certificates or send `import ... force`. The `-` makes systemd skip the path when it does not exist yet, and the line of tmpfiles above makes it exist before any unit starts. The two units above hide `/var/lib/tukuyomi-search` and `/etc/tukuyomi-search` (the place and the DSN file of the search process) in the same way.
- `Accept=yes` makes systemd start one instance of the service for each connection. `MaxConnections=1` lets one run at a time: systemd closes a second connection at once, and the screen says the unit is busy. The commands refuse to run twice at the same time as well.
- `TriggerLimitIntervalSec=0` turns off the start limit of the socket unit. With the default limit, a few starts in a short time put the socket unit in the failed state, and it stays there until `systemctl reset-failed`. The admin process holds a fetch for a minute from its start and nothing else, and the commands keep their own limits (the lock, the record of the hosts that the CA found wrong, and the 10 minutes after a list was put in; see "ACME Sites" and "IP Reputation" in the operator reference), so the limit of systemd is not needed. A fetch that failed has no other limit than that minute.
- `StandardInput=socket` and `StandardOutput=socket` make the connection the standard input and output of the command, and `StandardError=journal` sends the standard error to the journal. The command writes every line of its answer to both: the admin screen shows what it wrote, and the journal keeps it (`journalctl -u 'tukuyomi-core-acme-issue@*'`), so that a failure can be read later, when the screen shows another run. Do not use `StandardError=socket`: every line would come twice. The exit code of a service does not come back through a connection, so the command writes `exit 0`, `exit 1`, or `exit 2` as the last line, and the admin process takes an answer without that line as a failure.
- The argument of the command is `serve`. It reads one request from the standard input (a line of at most 128 bytes, which names a version of the managed store for the issue, and for the import also the list that follows), within 5 seconds, and refuses everything else with exit 2. The request has no path, URL, or host. The address of the list is only in the files that the configuration names.
- `CollectMode=inactive-or-failed` lets systemd remove an instance that failed. Without it, a failed instance stays loaded, and a later connection from the same peer can be refused.
- `ExecStopPost=+...` is the same as in the certificate renewal timer: when the version in force has new certificates, the proxy loads them. For a version that is not in force yet, it does nothing.
- Make `TimeoutStartSec` of the issue longer than `acme.timeout_ms` (up to 600 seconds). The fetch needs 30 seconds at most, and the import a few seconds.
- The issue service writes only what it needs: the managed store, the directory of the account key, and the challenge directory (`ReadWritePaths`), not all of `/var/lib/tukuyomi-core`. The `InaccessiblePaths` lines hide the admin store (the sessions, the tokens, the audit log), the logs, the capture, the control socket, and the TLS keys, which a run for a version does not read. If you keep the TLS files or the account key elsewhere, change the lines to fit. The reputation service writes only the store of the list. Keep the lines that hide the files that the command does not read, as in the other units.
- The admin unit keeps `ReadOnlyPaths=-/var/lib/tukuyomi-reputation`: the admin process does not write the store, and the command in the unit does. The admin unit also has `IPAddressDeny=any` with `IPAddressAllow=localhost`, and hides the account key (`/var/lib/tukuyomi-core/acme`), the TLS keys (`/var/lib/tukuyomi-core/tls`), and the challenge directory: the admin process reads and writes none of them (it reads the managed store, which has the chains of the issued certificates, and only looks whether a key is there). With the lines, a taken-over admin process cannot connect to any address but its own host, and cannot see the account key, the TLS keys, or the challenges; the code of the admin process keeps to this as well. The managed store stays writable, because the admin process writes the versions in it. What a taken-over process of the same OS user can still do, in the rights that this unit leaves it: read and write the managed store (which holds the keys of the issued certificates of the sites), the rules store, and the admin store, and ask the two socket units for anything that they take, `import ... force` included.

Check the units before you use the screen.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tukuyomi-core-acme-issue.socket tukuyomi-core-reputation-serve.socket
systemctl status tukuyomi-core-acme-issue.socket tukuyomi-core-reputation-serve.socket
# Both say "active (listening)". A request that the command does not take shows that the command runs, and changes nothing:
sudo -u tukuyomi python3 -c '
import socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/tukuyomi-core-remote/reputation.sock")
s.sendall(b"x\n")
s.shutdown(socket.SHUT_WR)
print(s.makefile().read(), end="")
'
```

The answer is `reputation: the request is not one that this command takes` and `exit 2`. Use the path of the other socket to check the issue.

When the unit is missing or does not work, the admin screen says that the unit was not reached, with the reason:

| Reason | Meaning | What to check |
|---|---|---|
| `missing` | There is no socket at the path. | The socket unit is installed, enabled, and `active (listening)`. A socket unit that hit its start limit is `failed`, and its socket is gone: `systemctl reset-failed` and start it. The path in the configuration is the same as `ListenStream`. |
| `denied` | The admin process may not use the socket. | `SocketUser`, `SocketGroup`, and `SocketMode`, and the OS user of the admin process. |
| `busy` | The unit closed the connection before it said anything. | Another run is still going (`MaxConnections=1`), or the start limit was hit. |
| `timeout` | No answer in time. | The instance may still be running: `systemctl list-units 'tukuyomi-core-*@*'`. |
| `cut` | The answer was cut or is not in the form. | The service does not have the three `Standard...=socket` lines, or the command was killed. |

A command that fails is a result of its own: the screen shows what the command wrote, and `failed` (exit 1) or `refused` (exit 2).

## Restricting the Inspector Processes

At start, an inspector process restricts its own privileges in the following order. Every restriction applies to all threads of the process and cannot be undone.

1. It reads the rule set generation. If it cannot read it, it ends with exit 11. It cannot read the manifest of another engine's generation either, so in that case, too, it ends with exit 11.
   - The Coraza inspector process does not read files after this.
   - The ModSecurity inspector process copies the verified files into the per-start temporary directory (exit 14 if it cannot copy them). After the restriction is applied, it builds the rules from this copy and reads only this copy.
2. It builds the Landlock rule set.
   - It makes files outside the per-start temporary directory (which is created inside the work directory) inaccessible. Other directories inside the work directory are also inaccessible.
   - Inside the temporary directory, only creating, writing, reading, truncating, and deleting files are allowed. Creating and listing directories, renaming files out of the temporary directory, and running programs are not possible.
   - On Linux 6.7 or later (ABI 4 or later), TCP bind and connect are also prohibited.
   - On Linux 6.12 or later (ABI 6 or later), connecting to an abstract Unix socket (a Unix domain socket that has a name instead of a file path) and sending a signal to a process outside the inspector process (such as the proxy) are also prohibited. The Go inspector process prohibits the signals only under a condition (see below the table).
3. It discards the capabilities (empties the ambient set and sets effective, permitted, and inheritable to 0).
4. It sets `no_new_privs`.
5. It installs a seccomp filter.
   - `socket`, `socketpair`, and `io_uring_setup` fail with `EPERM`. From this point on, the inspector process cannot make a new socket of any kind (TCP, UDP, Unix domain, or MPTCP). It cannot make an io_uring ring either, because a ring can make a socket without calling `socket`. An MPTCP socket is also made with `socket`, so you do not need to set `net.mptcp.enabled=0` for the inspector process.
   - A system call that does not come through the CPU's own ABI (on x86_64, the 32-bit entry and the x32 entry) kills the process, so that the numbers of another ABI cannot get around the list above.
   - Every other system call is allowed.
6. Finally, it enables Landlock. From this point on, the restrictions from step 2 take effect.

If any of steps 2 to 6 fails, the inspector process does not start (exit 14). After this, it checks and builds the rules with that generation's engine (Coraza or ModSecurity) and starts accepting requests. If checking or building the rules fails, it ends with exit 11. The ModSecurity inspector process ends with exit 14 on an environment problem such as the library not being ready.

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

Landlock's signal restriction has a known fault (erratum 2): when the threads of one process are restricted one by one, they may no longer be able to signal each other. The Go inspector process runs many threads and restricts them one by one, so it restricts signals only when the Linux kernel reports that the fault is fixed. If the Linux kernel reports that it is not fixed, or cannot answer, the Go inspector process still starts and applies all the other restrictions. The ModSecurity inspector process runs one thread and restricts signals on every Linux kernel of ABI 6 or later. You cannot tell from the outside whether the signal restriction was applied. We have not checked which Linux versions have the fix.

Some things cannot be restricted.

- On a Linux that does not apply the signal restriction (see the table), the inspector process can still send signals to the other processes of the same OS user, such as the proxy.
- The answers of the inspector process decide whether a request is let through, so one that has been taken over can make the proxy refuse every request. The restriction does not prevent this, and it does not limit the CPU and the memory that the inspector process uses.
- The inspector process keeps the descriptors it was started with, in particular the connection to the proxy (descriptor 0).
- System V IPC and POSIX message queues are not restricted. This product does not use them.

The proxy itself is not restricted this way. It reads the configuration, the rules store, and the certificates and keys, and holds the listeners and the connections to upstreams. The admin process does not apply this restriction to itself either. Only the inspector process started for an import trial applies the restriction above.

## Checks Before Start

Proxy start, `rules import` (which starts an inspector process for the trial), and the admin process commands (`admin <config>`, `admin bootstrap`, and `admin reset`) also check the following conditions by reading `/proc`, and refuse if they are not met. `config check` and the other commands check only that the process is not root.

- SIGCHLD is not ignored. The inspection kernel itself waits for its child processes to exit.
- All file descriptors greater than 2 are close-on-exec. This keeps unnecessary descriptors from being passed to the inspector processes.

Both conditions are met when you start from systemd. When a socket unit passes sockets to the proxy, the proxy sets close-on-exec on them itself before it makes this check.

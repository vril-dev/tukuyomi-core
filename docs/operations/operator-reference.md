[English](operator-reference.md) | [日本語](operator-reference.ja.md)

# Operator Reference

This document is a reference for the commands, signals, configuration file setting keys, rule set handling, managed configuration, request handling, access control and rate limits, logs, and monitoring of the current implementation. For deployment and systemd examples, see the [build and deployment guide](../build/binary-deployment.md). For the settings and API of the admin process (the `admin` command), see the [admin reference](admin-reference.md). This document covers only what is visible from the proxy.

The paths and names used in this document (`/etc/tukuyomi-core/config.json`, the OS user `tukuyomi`, `example.com`, and so on) are examples.

## Commands

Every command is run with the single executable `tukuyomi-proxy`. Pass the configuration file as an absolute path (a path that contains `.`, `..`, an empty component, or a trailing `/` is rejected).

No command can run as root. If any of the process's four user IDs (real, effective, saved, and file system) is 0, the command writes a `host check refused` line and refuses to run (exit 1). Run commands as the OS user of the service (for example, `sudo -u tukuyomi ...`).

### Start

```text
tukuyomi-proxy <config>
```

- Startup proceeds in this order:
  1. Taking the sockets that systemd passes (see `proxy.socket_activation` below), and the checks before start (not root, SIGCHLD, file descriptors)
  2. The configuration file (if `managed` is present, also the selected version in the managed store and the files it points to; if `geo` is present, also loading and checking the country database)
  3. Upstream server name resolution, and the upstream CA files
  4. The TLS listeners' certificates and keys
  5. The rules store, and the chosen generation of each engine. When the configuration has `reputation_store`, also the reputation store and the list that it has chosen
  6. Opening the log files (when the configuration has `records`) and the capture files (when it has `capture`)
  7. Binding the monitoring listener (when the configuration has `status`)
  8. Binding the control socket (when the configuration has `admin`)
  9. Starting the inspection kernel and preparing the inspector process (for each engine that starts)
  10. Binding the listeners (with `proxy.socket_activation`, starting to accept on the sockets that systemd passes)
- Every engine that has a chosen generation and an inspector process in the configuration starts. The default engine starts first, and the others follow in name order.
  - The default engine and the upstream engines need a chosen generation. If one has none, the proxy writes a `start: rules store refused: no generation is chosen` line and stops (exit 1).
  - If the default engine has no chosen generation but another engine has one, the proxy writes a `start: rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` line and stops (exit 1). Set `kernel.default_engine`, or choose a generation for the default engine.
  - An engine that no upstream uses also starts if it has a chosen generation (see "Choosing the Inspection Engine" below).
- The log files are opened before the inspector processes. If a log file cannot be opened, the proxy writes a `start: record file refused: ...` line and stops without starting the inspector processes (exit 1). The capture files are opened right after them, and if one cannot be opened the proxy writes a `start: capture file refused: <reason>` line and stops in the same way (exit 1).
- The monitoring listener and the control socket are bound before the inspector processes. If either cannot be bound, the proxy stops without starting the inspector processes (exit 1). For the control socket, it writes a `start: control socket refused: ...` line.
- All listeners are bound only after the inspection kernels of every starting engine are ready. If even one cannot be bound, none is used and the proxy stops.
- With `proxy.socket_activation` set to `true`, the listeners are not bound. The sockets that systemd passes are matched with `proxy.listeners` right after step 5, before the log files are opened, and each listener takes the socket that is bound to its address. If they do not match, the proxy writes a `start: passed sockets refused: <reason>` line and stops without starting the inspector processes (exit 1; see `proxy.socket_activation` below). The proxy starts to accept connections on the sockets in step 10. The connections that arrive before that wait in the queue of the socket.
- Signal handling becomes active after step 6. Any signal that arrives earlier (name resolution can take up to `resolve_timeout_ms`) simply ends the proxy.
- The log gets a `start: the kernel is ready` line when the kernels are ready, and a `start: listening` line when the listeners begin to listen (`line` log; see "Logs" below).
- If the environment variable `NOTIFY_SOCKET` is set, the proxy sends `READY=1` after binding all listeners (see "Notifications to systemd" below).
- The exit codes are as follows.

| Exit code | Meaning |
|---|---|
| 0 | Stopped by a signal, and the inspection kernels were confirmed to have stopped (the inspector processes ended and the work directories were removed) |
| 1 | Any other exit. This includes starting as root, a failed check before start, an upstream name that cannot be resolved, an unusable CA file, a rejected certificate or key, a rejected rules store or generation, a rejected reputation store or list, a default engine or upstream engine without a chosen generation, a rejected managed store or version, sockets passed by systemd that are refused, a log file or a capture file that cannot be opened, and a monitoring listener or control socket that cannot be bound (nothing has started in these cases) |
| 2 | An argument error, or a configuration file that was rejected |

### `config check`

```text
tukuyomi-proxy config check <config>
```

- This command runs the same checks as start, up to the chosen generations and the inspection kernel settings (steps 2 to 5 above, and the values of the inspection kernel settings). The only check before start (step 1 above) that it runs is that the process is not root.
  - If everything passes, it writes a single `accepted` line to standard output and exits 0.
  - Other lines go to standard error and begin with `config check:`. Only an argument error gives a line that begins with `config:`, followed by a usage line.
  - The exit codes are the same as for start.
  - It does not look at the sockets that systemd passes. The match with `proxy.listeners` is made only at start.
  - It checks the inspection kernel settings for each engine that has a chosen generation. If the inspection kernel settings of a generation cannot be built, it writes a `config check: rules generation refused: <reason>` line and exits 1. The inspection engines in this build are `coraza` and `modsecurity`. `modsecurity` can be used only when `kernel.engines` in the configuration has an inspector process (see `engines` under "`kernel`" below).
  - With the same messages as start, it rejects a default engine or an upstream engine that has no chosen generation (`config check: rules store refused: no generation is chosen`, `config check: rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine`; both exit 1).
  - If the default engine or an upstream engine is `modsecurity` and the configuration has no `kernel.engines`, it rejects the configuration file or version. An engine that no upstream uses is neither checked nor started if the configuration has no inspector process for it, even when a generation is chosen.
  - For each upstream that points to an engine whose chosen generation is detect-only, it writes a `config check: upstream <name>: engine <engine>, mode detect` line.
- If `managed` is present, it loads and checks the selected version of the managed store (`current`) as start does, and writes a `config check: managed version <version>` line. If no version is selected, it writes a `config check: managed store refused: no managed version is chosen` line and exits 1 (see "Managed Configuration" below). While it is reading the version, that version cannot be deleted.
- If `geo` is present, it also loads and checks the country database as start does (`geo` in "Access Control and Rate Limits").
- If `reputation_store` is present, it also checks the reputation store and reads the list that it has chosen, as start does (see "IP Reputation" under "Access Control and Rate Limits" below). It only reads the store: it does not create the directory or a file in it. If the `feed` is present, it checks its values and the places of its two files, but it does not open the URL file or the CA file and does not connect to the provider (`config check` opens a CA file that is also the `ca_file` of an upstream, for the check of the upstream).
- If `notifications` is present, it checks its values and the places of its files, but it does not open the directory, the URL file, the key file, or the CA file (`config check` opens a CA file that is also the `ca_file` of an upstream, for the check of the upstream; `acme renew` opens one that is also `acme.ca_file`, when it connects to the CA). A file that is missing is found by `notify test` and by the start of the notification process (see "Notifications" under "Monitoring" below).
- What it does not check:
  - SIGCHLD and file descriptors (the parts of step 1 above other than the root check)
  - The work directory (`kernel.tmp_root`). It is checked when an inspector process starts
  - That the inspector process executable can start, and that Landlock and seccomp are available
  - That the generation's engine (Coraza or ModSecurity) can build the rules. This is checked at start. `rules import` runs the trial on the rules before it makes them a generation
  - That the log files and the capture files can be opened (step 6 above)
  - That the ports of the listeners and of the monitoring listener, and the control socket, can be bound
  - systemd settings
  - The reasons a running proxy refuses a configuration reload (a difference in a setting key that cannot change while running, an upstream engine that is not running, and binding a new listener; see "SIGHUP (Configuration Reload)" below)
- The only thing this command writes is a marker. As at start, it creates a marker in the rules store's `using/` (if one is not there yet) to show that the chosen generation of each engine that would start is in use. The lock on the marker is released when the command exits.
- Run the command as the same OS user as the service. Under a different OS user, the command rejects the configuration when it checks the owner of the rules store and the managed store, and when it reads the key files.

### `rules`

```text
tukuyomi-proxy rules import <config> [--crs <dir>] [--crs-off <name>]... [--rules <file>]... [--data <file>]... [--rules-before <file>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]
tukuyomi-proxy rules import <config> --base <fingerprint> [--crs <dir> [--crs-off <name>]...] [--put <path>=<file>]... [--remove <path>]... [--load <path>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]
tukuyomi-proxy rules activate <config> <fingerprint>
tukuyomi-proxy rules deactivate <config> <engine>
tukuyomi-proxy rules remove <config> <fingerprint>
tukuyomi-proxy rules list <config>
tukuyomi-proxy rules openapi <document> --host <host>... --prefix <path> --out <dir> [--name <name>] [--engine <name>] [--block] [--id-base <number>] [--allow-unenforced]
```

Each of these is a short-lived command that runs as a process separate from the running proxy. The running proxy does not notice the changes these commands make, so to have it use a new generation, send it SIGUSR1 (see "Signals" below). The API of the admin process chooses a generation and then asks the running proxy to switch (see the [admin reference](admin-reference.md); for the request, see "Control Socket").

| Command | What it does | Standard output |
|---|---|---|
| `import` | Builds a rule set from the input, or from another generation with `--base`, puts it in the rules store, and makes it a generation if it passes the trial. It does not choose the generation | `<fingerprint> created`, `<fingerprint> already exists`, `<fingerprint> recreated, the stored copy was broken` |
| `activate` | Chooses a generation. One generation can be chosen per engine (see "Chosen Generation per Engine" below). Proxies that start later, and proxies that receive SIGUSR1, use it. If the generation's engine cannot be used, the command refuses without choosing it (exit 2) | `<fingerprint> current` |
| `deactivate` | Clears an engine's chosen generation. The next proxy to start does not start that engine. A running proxy does not stop an engine it has started. For the default engine and for an upstream engine, the command refuses without clearing the choice (exit 1; see "Chosen Generation per Engine" below) | `<fingerprint> deactivated` (the generation that is no longer chosen) |
| `remove` | Deletes a generation that is not chosen for any engine and is not used by any proxy | `<fingerprint> removed` |
| `list` | Lists the generations | The fingerprint, the creation time (seconds since the epoch), the mode (`block`, `detect`, or `unknown` if the manifest cannot be read), the engine (`coraza`, `modsecurity`, or `unknown` if the manifest cannot be read), `routes` and the count if the generation has bypass routes, and `current` on the chosen generation of each engine (if two engines have a chosen generation, two lines have it). When the chosen generation cannot be determined (the file cannot be read, the content is invalid, or `current` and `current.<engine>` disagree), it writes all the generation lines, then writes a `rules list: <reason>` line to standard error and exits 1 |
| `openapi` | Writes rule files from an OpenAPI document, to be imported with `--rules-before` and `--data`. It takes no `<config>`, and does not open the rules store. See "Protecting an API with an OpenAPI Document" | The paths of the files that you import, and the lines to import them |

`import` takes the following input. The paths in the options can also be relative to the current directory.

| Option | Content |
|---|---|
| `--crs <dir>` | The CRS directory fetched with `scripts/fetch-crs.sh`. It must contain only `crs-setup.conf` (and optionally `crs-setup.conf.example`) and the `.conf`, `.data`, and `.example` files in `rules/`. Anything else (hidden files, directories such as `plugins`, other extensions, symbolic links) is rejected |
| `--crs-off <name>` | A `.conf` file in `crs/rules/` that is not loaded. It can be given any number of times. Requires `--crs` |
| `--rules <file>` | An operator rule file. It can be given any number of times, and the files are loaded after the CRS, in the order given |
| `--data <file>` | A data file that the operator rules read. It goes into the rule set but is not loaded as rules |
| `--rules-before <file>` | An operator rule file that is loaded before the rules of the CRS, right after `crs/crs-setup.conf` (see "Rules Read Before the CRS" below). It can be given any number of times, and the files are loaded in the order given. Requires `--crs` |
| `--routes <file>` | The bypass route file (see "Bypass Routes" below). With `--base`, it replaces the routes of the base, and a file that holds `[]` leaves the generation with none |
| `--engine <name>` | The name of the generation's inspection engine: `coraza` or `modsecurity` (lowercase). If omitted, the engine of `kernel.default_engine` in the configuration (`coraza` if `kernel.default_engine` is not set). With `--base` it can be written as well, and if it is omitted the generation keeps the engine of the base. Any other name, and `modsecurity` when `kernel.engines` in the configuration has no inspector process, is rejected without storing anything (exit 2) |
| `--accept-block` | Does not fail the trial even if trial requests are blocked. It accepts the blocks of all the trial requests, so check every `rules import: accepted a block:` line, which names the request and the rule. A failure to inspect a request is not accepted |
| `--detect-only` | Makes a detect-only generation (see "Detect-Only Mode" below). With `--base`, the mode of the base is kept unless this or `--block` is given |
| `--block` | Makes a generation in block mode, which is what `import` makes without `--detect-only`. Use it with `--base` to change a detect-only generation into one that blocks. It cannot be given together with `--detect-only` |
| `--base <fingerprint>` | Makes the generation from the generation with this fingerprint instead of from files (see "Making a Generation from Another Generation" below) |
| `--put <path>=<file>` | With `--base`: puts the content of `<file>` into the rule set as `<path>`. It can be given any number of times |
| `--remove <path>` | With `--base`: takes the rule file `<path>` out of the rule set. It can be given any number of times |
| `--load <path>` | With `--base`: one file of the loading order. Give it once for each file that is loaded, in the order of loading |

- The loading order is `crs/crs-setup.conf`, the `--rules-before` files (in the order given), the `.conf` files in `crs/rules/` (in byte order of the names), and then the operator rule files (in the order given).
- The `--rules`, `--rules-before`, and `--data` files are stored in the rule set as `rules/<name>`, where the name is the file name without its directory.
  - A name is 1 to 128 characters of letters and digits, `.`, `_`, and `-`, and cannot start with `.`.
  - The same name is rejected, even across `--rules`, `--rules-before`, and `--data`.
  - An input file that is a symbolic link is rejected, and so is a `--crs` directory that is a symbolic link.
- One file can be up to 2 MiB, and a whole rule set can have up to 128 files and 8 MiB. Up to 1024 directory entries are read. The manifest can be up to 64 KiB, and the file list and the bypass routes share that size.
- The only files that rules can read (with `@pmFromFile` and the like) are files inside the rule set. In a rule, write them as paths inside the rule set (`rules/<name>` and so on).
- The trial starts one inspector process. It inspects `GET /`, `POST /` with the form body `a=b`, and `POST /` with the JSON body `{"a":"b"}`, and, for a Coraza generation only, `POST /` with the XML body `<a>b</a>`.
  - If the inspector process becomes ready within `ready_wait`, every request is allowed within `inspect_wait`, and the inspector process exits normally, the trial passes.
  - For a generation in block mode, the trial fails if even one trial request is blocked (unless `--accept-block` is given). For a detect-only generation, a match with a rule does not fail the trial.
  - Every import runs the trial, also an import from a base generation (`--base`). In a Coraza generation in block mode, a rule of your own that refuses XML, or CRS settings that do not allow `application/xml`, also block the XML request of the trial (see "Updating from 0.3.0" below).
  - The trial shows that the inspector process starts with the rule set and can inspect the fixed requests. It does not show that the rules are correct.
- If SIGINT (Ctrl-C) or SIGTERM arrives during the trial, the command stops the trial, cleans up the inspector process and the work directory, and exits without making a generation. After the trial, these two signals do not stop the command.
- `import` starts an inspector process, so it also runs the checks before start (see "Checks Before Start" in the [build and deployment guide](../build/binary-deployment.md)).

#### Rules Read Before the CRS

The rules of a request run phase by phase, and within a phase in the order in which they were loaded. A file given to `--rules` is loaded after the CRS, so by the time its first-phase rules run, the first-phase rules of the CRS have already run. Such a file can still take away rules of the CRS that run in a later phase (for example with `ctl:ruleRemoveById`), but not the first-phase rules of the CRS, and a `setvar` in it sets what the CRS reads in the first phase (the paranoia level, for example) too late. The first-phase rules of the CRS include 911100 (a request method that the policy does not allow), 920350 (a `Host` that is an IP address), and, at paranoia level 2 and above, 920200 (too many `Range` fields).

A file given to `--rules-before` is loaded before the rules of the CRS, so a rule in it takes effect on the first-phase rules of the CRS and on the later ones alike. Use it to remove a first-phase rule of the CRS for some requests, or to set the paranoia level for a path:

```text
SecRule REQUEST_URI "@beginsWith /legacy/" \
    "id:1000201,phase:1,pass,nolog,ctl:ruleRemoveById=911100"
```

The next example takes the files of the dynamic routes of Next.js out of rule 932130 of the CRS. CRS 4.25.3 blocks a request whose path has `[` and `]` (also as `%5B` and `%5D`) as a suspected command execution, and Next.js names the files of a dynamic route like `/_next/static/chunks/app/blog/[slug]/page-1a2b.js`. The rule covers only paths below `/_next/static/` or `/_next/data/` that have no `$`, `<`, or `>`. The query and the body are inspected as before.

```text
SecRule REQUEST_FILENAME "@rx ^(?:/[A-Za-z0-9._~-]+)*/_next/(?:static|data)/[^$<>]*$" \
    "id:1000202,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=932130;REQUEST_FILENAME"
```

Use a rule ID that no other rule has (the IDs that the inspector uses are in "Settings and Rules Added by the Inspector" below). IDs 4001001 to 4001999 are used by the exclusions that the "Possible false positives" admin screen makes, so avoid them in rules that you write by hand (see "Possible false positives screen" in the [admin reference](admin-reference.md)). What the inspector does not accept is not accepted in these files either.

An exclusion that is made when the rule set is loaded, such as `SecRuleRemoveById 911100`, goes in a file that is loaded after the CRS (`--rules`), where it takes effect with both engines. In a file before the CRS it takes effect with ModSecurity but not with Coraza, so do not put it there.

The admin API takes rule files for this position as `rules_before` (see the [admin reference](admin-reference.md)). The Rule import screen has the field "Rules read before the CRS" for them, and the Edit rules screen can put them in a generation that is made from another generation (see the admin reference).

#### Making a Generation from Another Generation

`--base <fingerprint>` makes the generation from a generation that is in the rules store, so that you can change a part of it without collecting every file again. A file that you do not name is the file of the base as the rules store has it, checked against the manifest of the base. The CRS is not read from the host again, so a change does not move the version of the CRS. The base can be any generation of the store, chosen or not, and of either engine. If the rules store does not have it, the command writes `rules import: the base generation is not in the store` and exits 1. `--base` cannot be given together with `--rules`, `--data`, or `--rules-before`. To see what the files of a generation hold, read them through the admin API (`GET /api/generations/<fingerprint>/file`, operator or above; see the [admin reference](admin-reference.md)). There are two kinds.

An edit has no `--crs`.

- `--put <path>=<file>` puts the content of the file after the first `=` into the rule set as `<path>`, in place of the file if there is one. `<path>` is `rules/<name>` (one name, with the rules for a name above), or `crs/crs-setup.conf`, which the base must have. Nothing else can be put: not a `.conf` or `.data` file of the CRS, and not a path that has another directory. If the base has a file with the same name, replacing it does not change its place in the loading order. A file with a name that the base does not have goes into the rule set but is not loaded unless `--load` gives the whole loading order (as with `--data`).
- `--remove <path>` takes a `rules/<name>` file of the base out of the rule set and out of the loading order. Files of the CRS cannot be removed.
- `--load <path>` gives the whole loading order, one `--load` for each file. If it is left out, the loading order is the one of the base without the files that were removed (an edit without `--load` is rejected when the loading order of the base does not have the form below, as in a generation that was made by hand). A `.conf` file of the CRS that is left out of the loading order stays in the rule set and is not loaded. Name it again, in its place, to load it again.
- The loading order must have the form in which `import` makes it: `crs/crs-setup.conf` first (if it is loaded), the rule files before the CRS, the `.conf` files of `crs/rules/` in byte order of their names, and the rule files after the CRS. A `.conf` file of the CRS that is out of order, a rule file among the files of the CRS, and a path that is none of `crs/crs-setup.conf`, `crs/rules/<name>.conf`, and `rules/<name>` are rejected. The CRS depends on its order (its first file sets up what the others read, and the rules that decide to block come last), and a generation with the files in another order can let through requests that the same rules would block, which the trial does not show. Without a `.conf` file of the CRS in the loading order, the rule files can be in any order.
- `--routes <file>` replaces the routes of the base, and `--detect-only` or `--block` sets the mode. What is left out stays as the base has it.
- The result is the same generation as the base if nothing changes. The trial still runs, and the output is `<fingerprint> already exists`.

An upgrade has `--base` and `--crs`. It takes the `.conf` and `.data` files of `crs/rules/` from the CRS directory and keeps everything else of the base: `crs/crs-setup.conf`, the operator rule files and their places in the loading order, the mode, and the routes.

- `--crs-off` names the `.conf` files of the new CRS that are not loaded. They stay in the rule set. A `.conf` file that the base did not load is loaded by the upgrade unless `--crs-off` names it, and a name that is not a `.conf` file of the new CRS is rejected. A generation that `--crs-off` made does not keep the names it left out, because those files are not in its rule set, so write them again.
- The base must have `crs/crs-setup.conf` and must load at least one `.conf` file of the CRS in the form above.
- `--put`, `--remove`, `--load`, `--routes`, `--detect-only`, and `--block` cannot be given with it (exit 2). Make that change in a second import.
- `crs/crs-setup.conf` stays the one of the base, because the settings of an operator are in it. If the file in the CRS directory is not the same, the command writes `rules import: crs-setup.conf is the one of the base; the file in the CRS directory differs` to standard error after the generation is made. To take over a setting of the new file, put the changed file with `--put crs/crs-setup.conf=<file>`.

The exit codes are as follows. 0 is success. 1 is any other exit (a rejected rules store or input, a base that the rules store does not have, a failed trial, a rules store in use, a generation whose manifest cannot be read in `list` (the whole list is still written), a rules store whose chosen generation cannot be determined, `deactivate` for an engine that the configuration uses or an engine that has no chosen generation, and running as root). 2 is an argument error (including options that do not go together, such as `--put` without `--base`), a configuration file that was rejected (for `deactivate`, this includes the selected version of `managed`), or an engine that cannot be used (`import` and `activate`). `list` exits 0 for a rules store that has no chosen generation.

### `managed`

```text
tukuyomi-proxy managed import <config> <document>
tukuyomi-proxy managed activate <config> <version>
tukuyomi-proxy managed remove <config> <version>
tukuyomi-proxy managed list <config>
```

These are short-lived commands that work with managed configuration versions (see "Managed Configuration" below), and each runs as a process separate from the running proxy. The commands do not ask the proxy to do anything, so the running proxy loads the selected version at the next SIGHUP (`systemctl reload`) or start. When the admin process applies a version, it asks the proxy over the control socket to reload the configuration and then selects the version (see "Applying" under "Managed Configuration" below). The configuration file must have `managed`. `<version>` is the SHA-256 of the version (64 lowercase hexadecimal digits).

| Command | What it does | Standard output |
|---|---|---|
| `import` | Builds a version from a document and puts it in the managed store. It reads the files that the document points to, checks them in the same way as the proxy, and puts them in `files/`. It does not select the version | `<version> created`, `<version> existing`, `<version> recreated, the stored copy was broken` |
| `activate` | Runs the startup steps that come before the rules store (the configuration file and the version, upstream name resolution and the CA files, the certificates), confirms in the rules store that every engine the version's upstreams use has a chosen generation, and selects the version only if everything passes (it changes `current`). If an upstream uses an engine that has no chosen generation, it writes a `managed activate: rules store refused: no generation is chosen for the engine of an upstream (upstream <name>)` line and refuses without selecting (exit 1). `import` does not make this check | `<version> current` |
| `remove` | Deletes a version that is neither selected nor in use, and cleans up the files that no version points to any longer and the ACME site certificates. It does not check whether the version is a rollback target | `<version> removed` |
| `list` | Lists the versions | The version, the update time of the file (seconds since the epoch), and `current` for the selected version |

- The document path for `import` can also be relative to the current directory. For the document format, see "Managed Store and Versions" below.
- `import` and `activate` also load and check the country database. `remove` and `list` load only the configuration file.
- `import`, `activate`, and `remove` take the managed store lock. If something else holds the lock, for example while the admin process is applying a version, they refuse without waiting (`the managed store is in use by another command`).
- When the certificate of an ACME site is not yet there, `activate` writes a `managed activate: tls certificate not issued yet (site <name>)` line. It does not refuse.
- A version selected with `activate` does not take effect in the running proxy until the next SIGHUP. Run `systemctl reload` right away and check for the `reload: configuration replaced <sha256> managed <version>` line (see "Applying" under "Managed Configuration" below).
- If `remove` cannot finish the whole cleanup, it writes a `managed remove: the files that no version names were not cleaned up` line to standard error and exits 0 (the version has been deleted). The next removal cleans up again.
- Lines other than the result line go to standard error and begin with the name of the command (`managed import: document refused: <reason>` and so on). In a path written in the document, bytes outside 0x20 to 0x7e are printed as `\xNN`.

The exit codes are as follows. 0 is success. 1 is any other exit (a rejected managed store, document, or file, a managed store in use, a name that cannot be resolved or a file that cannot be used in `activate`, a version that `activate` rejects, a version that `remove` refused, a managed store in which `current` cannot be read or in which the version `current` points to does not exist in `list`, and running as root). 2 is an argument error, or a configuration file that was rejected (this includes a configuration file without `managed`).

### `reputation`

```text
tukuyomi-proxy reputation import <config> <file>
tukuyomi-proxy reputation fetch <config>
```

These short-lived commands put a list for IP reputation into the reputation store and choose it (see "IP Reputation" under "Access Control and Rate Limits" below). `import` takes the list from a file. `fetch` takes it from the one HTTPS URL in the file that the `feed` of `reputation_store` names (see "Fetching the List" under "IP Reputation" below). They run as processes separate from the running proxy. The configuration file must have `reputation_store`, and `fetch` needs its `feed` too.

- `<file>` is the list: a regular file of at most 8 MiB (a symbolic link is refused). The path can be relative to the current directory. For the format, see "The List" under "IP Reputation" below. `fetch` takes no argument besides `<config>`.
- Run them as the same OS user as the service. The commands do not create the directory of the store (see "The Reputation Store" below). They refuse to run if a file in the directory is not as the proxy expects it (a wrong owner or permission, or a name that is not its own). They never delete or repair such a file, so fix it by hand.
- The list is chosen as soon as it is written: there is no separate step to choose it. The commands do not tell the running proxy and do not wait for it. The proxy looks at the store every second, so it takes up the new list in about a second (plus the time to read a large list), without a signal or a reload.
- The list is checked before anything is written, and a list that is refused leaves the chosen list as it was. The reason goes to standard error, with the number of the line if it is about a line (`reputation import: <reason> (line N)`). The first run may leave the file `lock` in the store.
- `fetch` makes one try and does not try again: the next try is the next run, which is the work of a timer. It does not need the proxy to run. Once it has the lock, it reads the chosen list, and it makes no connection if that list cannot be read. A fetched list is chosen only if it is near the chosen list (see "When a Fetch Fails" under "IP Reputation" below). `import` has no such check. To put in a list that is far from the chosen list, use `import`.
- If a command ends with exit 1 after it has started to write (for example, it could not remove the old list), the new list may already be chosen. Check which list is chosen, and when it was confirmed, with `config check`, the log of the running proxy, and the Overview screen.
- The store keeps only one list, and all the hosts share it. The list that was chosen before is removed at once, and there is no command to go back to it: import its file again. Keep the file of every list that you use. To try the refusal, use a separate proxy with its own store.
- Importing the same file again, or fetching the same list again, checks it again and starts the age of the list from now (see "When the List Is Old or Broken" below). The running proxy writes no `reputation: list <SHA-256>` line for the same SHA-256. It may write `reputation: list is not old` (when the list stops being old) or `reputation: the store is read again` (when the store is back from a failure that it had written).
- The commands do not wait for the lock of the store. If another `reputation import` or `reputation fetch` is running, the command writes `reputation import: the reputation store is in use` (`reputation fetch: ...` for `fetch`) and exits 1, before it reads the list or makes a connection. A `fetch` holds the lock while it is connected (at most 30 seconds), so an `import` that you start meanwhile is refused.
- If a command is stopped partway, for example by a power failure, run `reputation import` again (see "When the List Is Old or Broken" below). A first run that is stopped after it wrote the list and before it wrote the record of the choice leaves a store that has a list and no record of the chosen one: `fetch` is refused there before it connects, so import a list that you have checked.

| Output | Content |
|---|---|
| Standard output, line 1 | The SHA-256 of the list, and `created`, `existing` (the store already had this list, and the copy was right), or `repaired, the stored copy was broken` |
| Standard output, line 2 | What the list held: `entries` (the lines that are not blank or comments), `blocked` (the entries that do not start with `!`, duplicates and `special` entries included), `allowed` (the lines that start with `!`), `special` (the blocked entries that lie only in special-purpose ranges, which are set aside), `ipv4_ranges` and `ipv6_ranges` (the ranges of the table after merging), and `ipv4_addresses` and `ipv6_addresses` (the number of addresses that the table holds) |
| Standard error | The other lines, each starting with `reputation import:` or `reputation fetch:`. For what `fetch` writes, see "When a Fetch Fails" under "IP Reputation" below. Only an argument error gives a line that begins with `reputation:`, followed by two usage lines. A path that came from the arguments is printed with the bytes outside 0x20 to 0x7e as `\xNN` |

The exit codes are as follows. 0 is success. 1 is any other end (a store that is refused, a list that cannot be read, fetched, or is refused, a list that is too far from the chosen list, a store that is in use, and running as root). 2 is an argument error, or a configuration file that was rejected (this includes a configuration file without `reputation_store`: `reputation import: configuration refused: there is no reputation_store object`, and, for `fetch`, one without its `feed`: `reputation fetch: configuration refused: there is no reputation_store feed object`).

### `reputation serve`

```text
tukuyomi-proxy reputation serve <config>
```

The command that a socket unit of systemd starts for the admin screen (see "Socket Units for the Admin Screen" in the [build and deployment guide](../build/binary-deployment.md)). The standard input, the standard output, and the standard error are the connection. It reads one request within 5 seconds (and, for an import, the list within 30 more seconds), and does what `reputation fetch` or `reputation import` does:

| Request | What it does |
|---|---|
| `fetch` | The same as `reputation fetch`, with one more rule: if the chosen list was put in (or confirmed again) less than 10 minutes ago, it writes `reputation fetch: the list in use was put in less than 10 minutes ago` and exits 1, and makes no connection. A time of the list that is after the clock (the clock was set back) is not held against the fetch. |
| `import <length>` | A list of `<length>` bytes (1 to 8,388,608) follows the line. It is put in as `reputation import` does, but it is checked against the chosen list as a fetched list is: a list that is far from it (see "When a Fetch Fails" under "IP Reputation") is refused. A store whose chosen list cannot be read is refused too. |
| `import <length> force` | The same, without the check against the chosen list, as `reputation import` of a file always is. It is the way to put in a list that you have checked and that is far from the chosen list, and to repair a store whose choice cannot be read. |

The request has no path and no URL. A request that is not one of these, comes late, or is cut short ends with exit 2 and a line `reputation: <reason>`. The command checks everything again, as in a run by hand: the configuration, the store, the lock, and the list. The answer is what the commands write (the two result lines, and the other lines, each starting with `reputation import:` or `reputation fetch:`), and a last line `exit 0`, `exit 1`, or `exit 2`. Every line goes to the connection and also to the standard error, which the unit sends to the journal (`StandardError=journal`; see "`acme serve`"). The store gets no new kind of file: a `reputation serve` and a 0.5.1 command can use the same store.

### `notify`

```text
tukuyomi-proxy notify <config>
tukuyomi-proxy notify test <config>
```

`notify <config>` runs the notification process, which sends notifications to a webhook (see "Notifications" under "Monitoring" below). It runs until it receives SIGTERM, SIGINT, or SIGHUP. `notify test <config>` sends one test notification and ends. They are the same executable as the proxy, not a separate one. The configuration file must have `notifications` (and `status`).

- `<config>` is the absolute path of the configuration file, written without `.`, `..`, an empty component, or a trailing `/`. With no argument, with more arguments, or with a path that is not clean, `notify` writes the log line `notifications: <reason>` followed by the two usage lines (each one a log line), and `notify test` writes `notify test: <reason>` followed by the two usage lines as text to standard error. Both exit 2.
- Neither command runs as root. Run them as the OS user of the service (see "Notifications" below).
- `notify <config>` is meant to run as a service (see "Notifications Unit" in the [build and deployment guide](../build/binary-deployment.md)). It checks the configuration, takes the lock of `notifications.dir`, reads the URL file, the key file, and the CA file, and writes the first state file. It then sends `READY=1` to systemd and writes a `notifications: ready` line. It sends no notification at start.
- `notify test <config>` reads the configuration, the URL file, the key file (for `signed_json`), and the CA file in the same way, and sends one test notification to the real destination, once and without a retry (at most 10 seconds). What the destination does with it is real too, for example a message in a channel. It does not connect to `status`, does not take the lock, does not write the state file, and sends nothing to systemd, so you can run it while the notification process runs. It writes `sent` to standard output and exits 0 if the destination answers with 2xx. If the delivery fails, it writes `notify test: the test notification failed: <kind>` to standard error and exits 1 (see "Sending and Retrying" under "Notifications" below for the kinds; for a final response of 300 to 599, `http` is followed by the status code, and a status outside 200 to 599 is `invalid_response`). If a file cannot be used or the URL is not accepted, it writes a fixed sentence that names the part (`notify test: the webhook url_file cannot be used`, `notify test: the webhook secret_file cannot be used`, `notify test: the webhook ca_file cannot be used`, or `notify test: the webhook URL is invalid`) and exits 1. A configuration without `notifications` gives `notify test: there is no notifications object` and exit 2.
- The exit codes are as follows. 0: the notification process stopped by a signal, or the test was sent. 1: it could not run (it was run as root, `notifications.dir` or a file cannot be used, another notification process holds the lock, the first state file could not be written), or the test could not be sent. 2: an argument error, a configuration file that was rejected, or a configuration file without `notifications`.
- The URL, the key, and the contents of the files are not written in any message or log.

### `acme renew`

```text
tukuyomi-proxy acme renew <config> [<version>]
```

- It checks the certificates that have `acme`, in configuration order (with `managed`, the admin route first and then the version's sites; see "ACME Sites" below). A certificate that meets any of the following needs renewal, and the command places a new order for it with a new key.
  - The certificate or key file cannot be read
  - The key does not match the certificate
  - The certificate does not contain all the hosts
  - The time until the end of the validity period is shorter than `renew_before_days` days (exactly that number of days is not shorter)
- A certificate that needs no renewal is `valid`.
- If any certificate needs renewal, the command loads or creates the account key, and then creates an account with the CA or finds the existing one. The account is created with agreement to the CA's terms of service, with `contact_email` as the contact.
- The whole command (including the responses of the CA and the waiting time) takes at most `timeout_ms`. When the time runs out, the certificates that have not been renewed yet, including those after it, become `failed`. A certificate that needs no renewal stays `valid`.
- The result is one line on standard output for each certificate that has `acme`.
  - Without `managed`, the form is `<listener>.<certificate> renewed|valid|failed`. Both numbers count from 1. The listener number is the position in `proxy.listeners`, and listeners without TLS are counted too.
  - With `managed`, the forms are `admin route renewed|valid|failed` and `site <name> renewed|valid|failed`.
  - A `failed` certificate leaves its files as they were.
- With `managed` and `acme`, if no certificate has `acme` (neither the admin route nor a site of the version), the command writes no result line, writes one line to standard error, and exits 0.
- With `managed`, the command loads the `current` version, and that version cannot be deleted until the command exits. It does not take the managed store lock.
- With `<version>` (64 lowercase hexadecimal digits, the name of a version of the managed store, which need not be the `current` one or the one in force), the command loads that version and checks only its sites that have `acme`. It does not check the certificates of the listeners or the admin route, which the run without a version checks. This issues the certificates of a version before you apply it (see "ACME Sites" below). A version that the store does not have, and a configuration without `managed`, are rejected with exit 2 (`configuration refused`). The DNS name of every host of the version must already point to port 80 of this proxy, because the CA asks there: the command cannot issue a certificate for a host that does not point to this proxy yet.
- The lock of `acme.challenge_dir` (the file `.lock`) is taken, without waiting, right before the first file of a challenge is written, and kept to the end of the run. A run that has nothing to order, one in which every certificate is `valid`, and one that fails before the CA is asked (the CA file or the account key cannot be read, the CA cannot be reached) take no lock and work as before, also when the directory is not there. If another `acme renew` or `acme serve` holds the lock, the certificate that needed it is `failed` with the line `acme renew: <place>: another acme renew is running`, and the later certificates of the run fail the same way at once. A run with a version (an operator's, or one that the admin process asked for) does not wait. The run without a version (the timer) tries once a second for up to 60 seconds, within `timeout_ms`, so that a run of an operator at the time of the timer does not cost a day.
- Failed validations are recorded for each host, in the file `.failed` of `acme.challenge_dir`: the last 3 times, none older than an hour, for at most 512 hosts. A failure counts only when the CA was told to check a challenge and did not find it right. A CA that cannot be reached, a file that cannot be read or written, a refused configuration and a lock that is held count for nothing and are tried again at once. A site whose order fails in this way counts for each of its hosts. A run with a `<version>` does not ask the CA for a site one of whose hosts has failed 3 times in the last hour: the site is `failed`, with the line `acme renew: <place>: the CA found the challenge of <host> wrong 3 times in the last hour, and is not asked again until <UTC time> (in <n> seconds)`, where the time is an hour after the oldest of the three. The run without a version (the timer) is not refused, but its failures are recorded. Every save of a version gives it a new name, but the hosts stay the same, so the record follows the hosts and not the version. The number 3 is the limit of this command; the limits of the CA are on its page (for Let's Encrypt, <https://letsencrypt.org/docs/rate-limits/>). To try again at once, delete `.failed` (at your own risk with the CA).
- For every challenge of an order, the command puts a file `<token>.host` before the file `<token>` in `challenge_dir`: the host to prove, in lowercase. The proxy answers the challenge for a host that its configuration does not have only when this file holds exactly that host (see "Requirements" under "ACME"). Both files are removed when the order ends.
- From what it receives from the CA, the only thing it writes to standard error is the `type` of a problem document.
- When it receives SIGINT or SIGTERM, it deletes the challenge files and exits at once.
- The running proxy does not notice new certificates, so after the command, send it SIGUSR2 (`sudo systemctl kill -s SIGUSR2 --kill-whom=main tukuyomi-core.service`).
- The exit codes are as follows.
  - 0: every certificate is `renewed` or `valid` (also when, with `managed`, no certificate has `acme`)
  - 1: at least one is `failed`, the command was stopped, it could not run, or it was run as root
  - 2: an argument error, a configuration file that was rejected (with `managed`, this includes a managed store, `current`, or version with which the proxy would not start), or a configuration file without `acme`

For the procedure, see "ACME" below.

### `acme serve`

```text
tukuyomi-proxy acme serve <config>
```

The command that a socket unit of systemd starts for the admin screen (see "Socket Units for the Admin Screen" in the [build and deployment guide](../build/binary-deployment.md)). The standard input, the standard output, and the standard error are the connection. It reads one request, `issue <version>` (a line of at most 128 bytes; the version is 64 lowercase hexadecimal digits), within 5 seconds, and runs `acme renew <config> <version>`. Any other request, a request that comes late, and a request that is cut short are refused with `acme renew: <reason>` and exit 2. The request has no path, no host, and no URL. Everything is checked again as in a run by hand: the version is loaded from the managed store, the lock is taken, and the record of the failed versions is looked at.

- The answer is what `acme renew` writes (the result lines and the other lines, in the order they were written), and a last line `exit 0`, `exit 1`, or `exit 2`: the exit code of the command. Every line goes to the connection (standard output) and also to the standard error: with `StandardError=journal` in the unit (see the example), the journal keeps what the command said, so that a failure can be read later, after the admin screen shows another run. With `StandardError=socket` every line would come twice. The exit code of a service does not come back through the connection, so an answer without that last line is a failure.
- The command takes the argument `serve`; it does not guess from its standard input that it was started this way. Do not run it from a terminal.

### `admin` (Admin Process Commands)

```text
tukuyomi-proxy admin <config>
tukuyomi-proxy admin bootstrap <config> <name>
tukuyomi-proxy admin reset <config> <name>
```

- `admin <config>` runs the admin process, and `bootstrap` and `reset` are its short-lived commands. The configuration file must have `admin`. For the setting keys, the API, and what the commands do, see the [admin reference](admin-reference.md).
- The admin process is a separate process from the running proxy. All it can ask the proxy for is a status query, a query about the upstreams and their servers, a generation switch, a configuration reload with a specified version of the managed configuration, and an operation on one upstream server (drain, weight, clear its failure counts) (see "Control Socket" below).
- It runs the same checks before start as the proxy, and like the proxy it cannot run as root (`host check refused`).
- While `admin <config>` runs, the admin process writes its log as JSON to standard error (the journal under systemd). `bootstrap` and `reset` write plain-text lines for people to read.
- The exit codes are as follows. 0 is success, 1 is any other exit, and 2 is an argument error, a configuration file that was rejected, or a configuration file without `admin`.

## Signals

Send signals only to the proxy's main process. The inspector processes ignore SIGUSR1 and SIGUSR2, but exit when SIGTERM, SIGINT, or SIGHUP arrives. Under systemd, use `systemctl reload` (if the unit's `ExecReload` runs `config check` and then sends SIGHUP to the main process) or `systemctl kill --kill-whom=main`.

| Signal | What it does |
|---|---|
| SIGTERM, SIGINT | Stops the proxy (see "Stopping" below) |
| SIGHUP | Reloads the configuration file and switches to the new configuration without stopping |
| SIGUSR1 | Switches each engine to the generation chosen for it in the rules store, one engine at a time. An engine that has a chosen generation and is not running is started |
| SIGUSR2 | Reloads the certificate and key files of all TLS listeners (with `managed`, the certificate of `admin.route` and the certificates of the sites in the managed store) |

Earlier versions stop when they receive SIGHUP. When upgrading from such a version, install the new executable first and then change the unit (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)).

### SIGHUP (Configuration Reload)

- The proxy reads the configuration file from the same path as at start, in a separate thread. If `managed` is present, it also reads the version selected at that time (`current`). It runs the startup steps that come before the rules store (the configuration file and the version, upstream server name resolution and `ca_file`, the listeners' certificates and keys, the ACME challenges, and the `geo` country database) with the same checks as at start, and the log lines begin with `reload:`.
- A `reload` request on the control socket reloads the configuration in the same way (it loads the version that the request specifies instead of `current`; see "Control Socket" below). Only one reload can run at a time.
- If everything passes and every setting key that cannot change while running (below) is the same as at start, the proxy switches to the new configuration in a single step. At the end it writes a `reload: configuration replaced <sha256>` line (with `managed`, `reload: configuration replaced <sha256> managed <version>`). Use this value to check which file and version are in effect.
- If anything is refused, the proxy changes nothing and writes a line with the reason (`reload: configuration refused: <reason>`, `reload: upstream refused: <reason>`, `reload: tls refused: <reason>`, and with `managed`, `reload: managed store refused: <reason>`, `reload: managed version refused: <reason>`, and so on). A refusal line does not contain values from the file.
- The proxy also refuses, changing nothing, when an upstream engine in the new configuration is not running or not ready (`reload: configuration refused: the engine of an upstream is not ready (upstream <name>)`, where `<name>` is the name of that upstream). A reload does not start inspector processes, so start that engine first with SIGUSR1 (see "SIGUSR1 (Generation Switch)" and "Chosen Generation per Engine" below). For a `reload` request on the control socket, this refusal has `reason` `fixed`.
- Both a switch and a refusal are counted in `tukuyomi_config_reloads_total` (`replaced`, `refused`). A reload started with `reload` on the control socket is counted in the same way.
- What can change:
  - The `proxy` setting keys (except those that cannot change, below), and the listeners (adding, removing, reordering, TLS and certificates, `http2`, `http3`, `redirect`, `proxy_protocol`). With `proxy.socket_activation` set to `true`, the addresses of the listeners cannot change; only their order can (see below)
  - `forward` (the upstreams and the routes). The names of the upstream servers are resolved again at every reload. An upstream's `engine` can change if the new engine is running. With `managed`, this means the version's sites, upstreams, routes, and default upstream
  - An upstream's `ca_file`, the listeners' certificates and keys, and the ACME challenges
  - The global `access` and `rate_limit`, `reputation`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `geo` (the country database is loaded). The list of IP reputation is not read by a reload: the proxy takes up a new list by itself (see "IP Reputation" under "Access Control and Rate Limits" below)
  - The admin route's certificate and `access`
  - `records.keep`
  - `capture.requests`, and the `capture` of a route
- Setting keys that cannot change while running: `proxy.max_conns`, `max_buffered_bytes`, `drive_slice_ms`, `ready_wait_ms`, `stop_inspect_ms`, `stop_wait_ms`, `proxy.socket_activation`, `proxy.listeners` (only while `socket_activation` is `true`: the set of the addresses of the listeners; their order can change), `records` (everything except `keep`, and whether it is present), `capture` (everything except `requests`, and whether it is present), `status`, `admin`, `admin.route.host`, `rules.store`, `reputation_store` (everything, and whether it is present), `notifications` (everything, and whether it is present), `managed` (whether it is present, and `dir`), and `kernel` (everything, including `default_engine`). A configuration in which any of them differs from start is refused as a whole (`reload: configuration refused: <key> cannot change while running`). To change them, restart.
  - The admin process and the records shipper also read `records`, `status`, `admin`, `rules.store`, `managed`, and `kernel` from the same file at start, and the notification process reads `status` and `notifications`, so if only the proxy changed them, the values would no longer match. `admin.route.host` is used together with `admin.origin`, which the admin process reads at start, so it cannot change.
- Connections:
  - Connections accepted after the switch use the new configuration. Open connections keep using the configuration they were accepted with, and are closed as follows. Requests are not refused.
  - HTTP/1.1: a connection that is waiting for the next request after a response is closed at once. A connection in the middle of a response is closed with `Connection: close` added to that response. A connection that has just been accepted, or that is in the middle of receiving the header section of the next request, gets a response to that request and is then closed.
  - HTTP/2: the proxy sends `GOAWAY` and closes the connection after the open streams end.
  - HTTP/3: a connection that has no open request is closed at once. On a connection that has open requests, the proxy sends `GOAWAY`, and closes the connection after the client has received their responses (for each response, at most `response_idle_ms` after the proxy has written it to its end) (see `http3` under "`proxy.listeners`" below).
  - WebSocket tunnels and the responses of routes with `stream` continue under the previous configuration until their own timeouts.
- Listeners:
  - Before switching, the proxy binds every address in the new configuration that it is not listening on now. If even one cannot be bound, the whole configuration is refused (`reload: configuration refused: listener <number> cannot be bound`; the number is the position in the new configuration, counted from 1).
  - An address that stays in the new configuration keeps its socket and moves to its new position in the order. Connections to that address are not refused.
  - An address that no longer exists is closed after the switch. Connections that have not started there yet (those in the system backlog, and those waiting for a connection slot) are disconnected. Open connections continue as described above.
  - An address that overlaps an address the proxy is listening on now cannot be bound, so the whole configuration is refused. For example, `127.0.0.1:8080` while `0.0.0.0:8080` is being listened on (and the reverse), or `[::ffff:127.0.0.1]:8080` while `127.0.0.1:8080` is being listened on. To make such a change, split it into one reload that removes the address and another that adds the new one, or restart.
  - `listener` in the log is the listener's number in the configuration under which the connection was accepted. After the order changes, the same number can point to a different listener.
  - A listener with `http3` also has a UDP socket, which is handled as follows.
    - The UDP addresses that the proxy is not listening on now are bound after the TCP addresses, before switching. If one cannot be bound, the whole configuration is refused (`reload: configuration refused: listener <number> cannot be bound (udp)`). The proxy refuses the configuration in the same way if it cannot make the keys that QUIC needs because the system gives it no random numbers (`reload: configuration refused: the keys of QUIC cannot be made`).
    - An address that stays in the new configuration with `http3` keeps its UDP socket, and new connection attempts to it are not refused. The QUIC connections that are open are closed as described above, and connections that start after the switch use the new configuration.
    - The UDP socket of an address that no longer exists, or that no longer has `http3`, stays open until its QUIC connections have ended, and refuses new connection attempts in the meantime. A handshake that is in progress goes on. If a listener with `http3` comes back at that address before then, it uses the same socket again.
- What is carried over:
  - The rate limit tables are carried over table by table (see "Rate Limits (`rate_limit`)" and "Host Policies (`host_policies`)" below). The global table continues if both the old and the new configuration have a global `rate_limit` and `keys`, `rate`, and `burst` are all the same (`exempt_cidrs` uses the new value). If any of them differs, or only one side has it, the new table counts from 0 and the proxy writes a `reload: rate limit table started anew` line.
  - The failure counts of the upstream servers are carried over server by server, and with them which servers are excluded (marked as failed). See "`forward`" below.
    - A server is the same server as before if it is in the upstream of the same name, at the same address, and in the same position among the servers of that upstream at that address (an IPv4 address written in IPv6 form counts as the IPv4 address). If the order in which a name resolves changes, the same address keeps its counts.
    - A server that is the same as before is carried over if its `max_fails` and `fail_timeout_ms` are the same as before and its `tls` is the same: neither has `tls`, or both have it and the server is verified against the same name with a `ca_file` of the same content (the content is compared, not the path).
    - A server that was excluded and is carried over stays excluded for the time that remains (only a server with `max_fails` of 1 or more is excluded). This holds for a file with the same content and for the same version too. The server is used again after `fail_timeout_ms` has passed, or after the proxy is restarted.
    - Any other server counts from 0. For each upstream that has servers that were in the old configuration and count from 0 now, the proxy writes one `reload: upstream <name>: failure counts started anew, servers <number>` line, where `<number>` is how many such servers it has. An upstream that has no such server gets no line. A server that was not in the old configuration (an added server, or any server of an upstream that was added or renamed) counts from 0 and is not in `<number>`.
  - The number of requests in progress on each server (see `balance` under "`forward`" below) is carried over for every server that is the same as before, whether or not its failure counts are. A request that began before the reload and ends after it is taken off the number in the new configuration.
  - The drain and the weight override that an operator set for a server (see "Control Socket" below) are carried over in the same way, for every server that is the same as before, whatever else changed in its settings, and a weight override stays in effect also when the `weight` of the configuration changes. They are not carried over for a server that is not the same as any server of the new configuration (a server that was removed, an upstream that was renamed or removed, or a changed address): they are dropped, and for each upstream that had such servers the proxy writes one `reload: upstream <name>: drain and weight overrides dropped, servers <number>` line, where `<number>` is how many servers had a drain or a weight override. A server of that address that comes back in a later reload, for example by a roll back, does not get them back.
  - What the health check of an upstream has found of a server (see `health` below) is carried over for a server that is the same as before, if the `health` of its upstream is the same as before in every setting key and the server is spoken to in the same way (neither has `tls`, or both have it and the server is verified against the same name with a `ca_file` of the same content): the server stays healthy or unhealthy, and its next check is made `interval_ms` after its last one. Any other server (its upstream has another `health`, or none, its `tls` changed, or it is new) is healthy and not checked yet, and is first checked at a time between 0 and `interval_ms` after the reload. For each upstream that is also in the new configuration and had servers found unhealthy that are not carried over, the proxy writes one `reload: upstream <name>: health state started anew, servers <number>` line, where `<number>` is how many such servers it has; a server that was not in the old configuration is not in `<number>`. An upstream that the new configuration does not have gets no such line. The checks of the old configuration end at the reload, and those of the new one begin. A reload that is refused leaves the checks as they are.
  - The key that signs the cookies of the upstreams with `sticky` (see `sticky` under "`forward`" below) is made when the proxy starts and is not changed by a reload. The cookies that clients have stay good for the servers that are the same as before: a cookie names a server by the name of its upstream, its address and port, and its place among the servers at that address. A restart makes a new key.
  - The following are created anew: the failure total of each upstream (`tukuyomi_upstream_failures_total` counts from 0 again, also when a server stays excluded), the idle connections waiting to be reused for the upstreams, and the listeners' TLS sessions.
  - The rule generations are not touched. The running generation stays as it is, and the rules store is not read (SIGUSR1 switches generations). The proxy does not start engines either; it only checks that the upstream engines of the new configuration are ready (the refusal above).
- Even for a file with the same content and the same version, the proxy carries over and creates anew as above, and closes the waiting connections.
- A SIGHUP received during a reload only writes a `reload: a configuration reload is in progress, ignored` line. A SIGHUP received after signal handling becomes active but before the listeners are bound, or during a stop, also only writes one line. A `reload` request accepted on the control socket during a reload gets the response `busy` (`reload under way`).
- A SIGUSR2 received during a reload loads the certificates of the current configuration after the reload ends (whether it switched or was refused). The `reload: SIGUSR2` line is written at that time.
- If a stop starts during a reload, the reload is discarded.
- A SIGHUP that arrives before SIGHUP handling becomes active (before step 6 of the start) ends the proxy, like the other signals.

### SIGUSR1 (Generation Switch)

- The proxy reads the rules store for each engine and switches the engines whose chosen generation differs from the running one. It switches them one at a time, the default engine first and then the others in name order, and starts on the next engine after the current switch has finished.
  - To switch, it starts a new inspection kernel and inspector process with the chosen generation. When the new one is ready, it sends that engine's new requests to it.
  - The old one inspects the requests it holds until `stop_inspect` and then stops.
  - If the new one fails to start or is not ready within `ready_wait`, the switch fails (the proxy writes a `reload: generation <fingerprint> failed to start: <reason>` line). The old one keeps inspecting as before.
  - The new inspector process starts with the executable of that engine (`kernel.inspector` for Coraza, `kernel.engines` for ModSecurity).
  - If the engine of the chosen generation cannot be used, the proxy does not switch. It writes a `reload: rules store refused: <reason>` line, and the old one keeps inspecting as before. `rules activate` and the admin process do not choose such a generation.
- An engine that has a chosen generation and is not running starts in the same switch. If the start fails, the engine stays not running.
  - For an engine whose chosen generation is the same as the running generation, the proxy writes a `reload: generation <fingerprint> is already running` line and goes on to the next engine.
  - If an engine that is not running has no chosen generation, nothing happens (not even a line).
  - If an engine that is running has no chosen generation (after `rules deactivate`, for example), the proxy writes a `reload: rules store refused: no generation is chosen` line and counts it as `refused` in `tukuyomi_rules_switches_total`. The engine keeps running.
- If an inspection kernel fails after it is ready, the whole proxy stops. This also applies to an engine started by SIGUSR1 and to an engine that no upstream uses (see "`kernel`" and "Choosing the Inspection Engine" below).
- Each engine has its own bypass route table. When the new generation starts accepting requests, that engine's table is replaced along with it.
- During a switch, there is one more inspector process for that engine. Only one switch can run at a time in the whole proxy, so at most one more is added. For memory estimates, see "Choosing the Inspection Engine" below.
- A SIGUSR1 received after signal handling becomes active but before the listeners are bound, during a switch, or during a stop only writes one line to the log and does nothing else (during a switch, `reload: a switch is in progress, ignored`). If an engine is still waiting to be switched by an earlier SIGUSR1, the proxy continues with it after the switch in progress finishes.
- While a generation is in use, the proxy holds a shared lock on each engine's marker for the running generation (`using/<fingerprint>` in the rules store), so `rules remove` cannot delete a generation that is in use.
- The admin process can also ask for the same switch over the control socket, naming the engine (see "Control Socket" below). The switch procedure and the way `tukuyomi_rules_switches_total` is counted are the same as for SIGUSR1.

### SIGUSR2 (Certificate Reload)

- The proxy replaces the certificates and keys all at once, and only when every reloaded certificate and key passes the checks (for the checks, see `cert_file` and `key_file` under `proxy.listeners` below). Handshakes that start after the replacement use the new ones, QUIC handshakes included. Open connections keep using the current ones.
- With `managed`, it reloads the `cert_file` and `key_file` of `admin.route` and the certificates of the sites in the managed store (for an ACME site, the current files under `acme/`). Listeners in such a configuration do not have `certificates`.
- If even one fails, none is replaced, and the log lines show which ones failed.
- If the files of a certificate that has `acme` do not exist, that is not a reason to refuse the replacement. The proxy writes a line, leaves the certificate out of the handshakes, and starts using it at the first SIGUSR2 after the files exist. If you delete the files while running and then send SIGUSR2, that certificate is also left out of the handshakes, and connections to that host fail.
- SIGUSR2 does not reload the upstream CA files (SIGHUP does).
- To reload only certificates and keys (after an ACME renewal, for example), send SIGUSR2, not SIGHUP. SIGHUP reads the whole configuration file, so it can read a configuration that is only half written.
- A SIGUSR2 received after signal handling becomes active but before the listeners are bound, or during a stop, only writes one line to the log. It is independent of SIGUSR1.

### What Is Not Reloaded

The following are read at start and stay as they are until the proxy is restarted.

- The setting keys that cannot change while running, listed under "SIGHUP (Configuration Reload)" above (the location and size of `records`, the setting keys of `capture` other than `requests`, `status`, the control socket path of `admin`, `admin.route.host`, `rules.store`, `reputation_store`, `notifications`, `managed`, `kernel`, and so on)
- The admin process, the records shipper, the search process, and the notification process do not reload the configuration (all four stop on SIGHUP). After you change the configuration, restart them (see the [admin reference](admin-reference.md), "Records Shipper" below, and "Notifications" under "Monitoring" below).

## Stopping

Here, t0 is the time of the first reason to stop (a signal, or a failure at start or in the driver).

1. The proxy closes the listeners and refuses new requests. It also closes the control socket and deletes its file (a client that was waiting for a response does not receive it). It closes the connections that are waiting for the next request. With `proxy.socket_activation`, the proxy only closes its own descriptors of the sockets that systemd passes: systemd keeps the sockets, and the connections that wait in their queues are accepted by the proxy that starts next. The UDP sockets of listeners with `http3` stay open until their QUIC connections have ended, and refuse new connection attempts in the meantime. A QUIC connection that has no open request is closed at once. One that has open requests is sent `GOAWAY`, and is closed after the client has received their responses (for each response, at most `response_idle_ms` after the proxy has written it to its end) (see `http3` under "`proxy.listeners`" below). `/readyz` becomes 503 `stopping`, and if `NOTIFY_SOCKET` is set, the proxy sends `STOPPING=1`.
2. Inspection ends by `t0 + stop_inspect`.
3. The proxy waits until `t0 + stop_wait` for connections to finish, and cuts off the rest. WebSocket tunnels do not end when a stop begins, so they are cut off at this point. After this, it closes the monitoring listener.
4. It waits until `t0 + stop_wait + kill_grace` for the inspection kernels of all running engines to end.
5. It makes the thread that writes the capture write the copies it holds (when the configuration has `capture`), and flushes the logs, each for at most 200 ms, and exits.

At the end, a `stop: kernel ..., engine <engine>, bye ..., exit_confirmed ..., dir_removed ..., held_left ..., waiting_left ..., results ..., retired_clean ...` line is written. If an inspection kernel could not be confirmed to have ended, a `stop: the driver stopped: ...` or `stop: the driver gave no end` line is written instead.

- Before that, a `driver: stop, engine <engine>, records <count>, held <count>, waiting <count>` line is written for each engine that is running.
- There is one `stop: kernel` line. The values `bye`, `exit_confirmed`, `dir_removed`, and so on are those of the running engine that comes first in name order, and `engine` shows its name. The results of the other engines, and of the inspection kernels that stopped earlier in a switch, are combined in `retired_clean`.
- `bye true` shows that the inspector process sent the end notice before it exited.
- The exit code is 0 only if the reason to stop is not a failure and, for every stopped inspection kernel (including those of the other engines and those stopped earlier in a switch), the inspector process was confirmed to have ended and the work directory to have been removed.

## Configuration File

### Overall Structure

This lists every top-level setting key. A configuration file that has `managed` cannot have `access`, `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, or `reputation` (see below).

```text
{"proxy": {..}, "forward": {..}, "kernel": {..}, "rules": {"store": {..}}, "acme": {..}, "status": {..}, "records": {..}, "capture": {..}, "access": {..}, "rate_limit": {..}, "host_policies": [..], "expose_waf_debug_headers": true, "block_response": {..}, "upstream_error_response": {..}, "reputation_store": {..}, "reputation": true, "notifications": {..}, "geo": {..}, "admin": {..}, "managed": {..}}
```

- In the `proxy` object, `socket_activation` can be omitted (see `proxy.socket_activation` below).
- `acme`, `status`, `records`, `capture`, `access`, `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, `reputation`, `notifications`, `geo`, `admin`, and `managed` can be omitted (see the sections below). For `reputation_store` and `reputation`, see "IP Reputation" under "Access Control and Rate Limits" below. For `notifications`, see "Notifications" under "Monitoring" below; it is a setting key of the configuration file also with `managed`, and a version cannot have it. For `capture`, see "Request Capture" below; it too is a setting key of the configuration file also with `managed`, and a version cannot have it (a route of a version can have `capture`).

- The file is one JSON object in UTF-8, up to 256 KiB.
- A setting key that is not described as optional has no default value, so write it. What happens when an optional setting key is omitted is described with that setting key.
- The following are rejected: an unknown setting key, a duplicate of the same setting key, a value of the wrong type, and an array in place of an object. Writing `null` for a setting key that can be omitted is also rejected (omit it, or write a value).
- A rejection message is one fixed English sentence for each kind of error, and does not contain values from the file.
  - Format errors (not JSON, a missing, unknown, or duplicate setting key, a wrong type) do not name the setting key.
  - Range errors and errors in the relation between values name the setting key of the rule that was violated (for example, `max_conns is out of range`).
  - The values are checked in a fixed order, and the first rule that is violated is returned.
- Every path in the configuration is written as an absolute path that does not contain `.`, `..`, an empty component, or a trailing `/`.
- Times are written as integers in milliseconds, in setting keys whose names end in `_ms`.
- For the setting keys that give a number of bytes, 1 KiB is 1024 and 1 MiB is 1048576.
- Without `managed`, write `acme` only when a certificate has `acme`, and in that case it is required. With `managed`, `acme` is required if the admin route's certificate has `acme`, and can be written even if it does not, because the ACME sites are in the version (see "ACME Sites" below).
- Write `geo` whenever there is any country list (`deny_countries` or `allow_countries` in the global `access`, the `access` of `host_policies`, or the `access` of a route). With `managed`, it is also needed for the country lists in the version.
- With `managed`, `forward` has only `resolve_timeout_ms`, and the TLS listeners' `certificates`, the global `access` and `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` cannot be written (they are rejected if written, and so are `expose_waf_debug_headers` and `reputation` with the value `false`). These go in the version. `reputation_store` stays in the configuration file. If `admin` is present, `admin.route` is needed (see "Managed Configuration" below).

### Example

This example shows a TLS listener (with HTTP/2, HTTP/3, and an ACME certificate), a listener that redirects to https, one upstream, a log file, and a rate limit. Of the optional setting keys, the example includes only `acme`, `records`, and `rate_limit`. For the other setting keys, see the sections below. The values are a starting point for running the proxy; the accepted ranges are in the tables below.

```json
{
  "proxy": {
    "listeners": [
      {"address": "0.0.0.0:80", "redirect": {"https_port": 443}},
      {
        "address": "0.0.0.0:443",
        "tls": {
          "min_version": "1.2",
          "certificates": [
            {
              "cert_file": "/var/lib/tukuyomi-core/tls/www.pem",
              "key_file": "/var/lib/tukuyomi-core/tls/www.key",
              "hosts": ["www.example.com"],
              "acme": {"renew_before_days": 30}
            }
          ],
          "http2": {
            "max_streams": 128,
            "stream_window": 65535,
            "connection_window": 262144,
            "max_header_list": 32768,
            "send_buffer": 16384
          },
          "http3": {
            "max_streams": 128,
            "stream_window": 65535,
            "connection_window": 262144,
            "max_header_list": 32768,
            "send_buffer": 16384,
            "idle_timeout_ms": 30000,
            "max_unvalidated_handshakes": 64,
            "alt_svc_max_age_ms": 86400000
          }
        }
      }
    ],
    "max_conns": 256,
    "max_head_bytes": 8192,
    "max_body": 104857600,
    "inspect_body": 16384,
    "max_body_wire": 209715200,
    "max_buffered_bytes": 33554432,
    "upstream_max_headers": 100,
    "upstream_max_head_bytes": 16384,
    "upstream_head_wire": 65536,
    "drive_slice_ms": 1,
    "ready_wait_ms": 30000,
    "head_read_ms": 10000,
    "body_read_ms": 10000,
    "inspect_wait_ms": 55000,
    "upstream_connect_ms": 2000,
    "upstream_header_ms": 30000,
    "request_total_ms": 60000,
    "response_idle_ms": 30000,
    "conn_total_ms": 3700000,
    "stop_inspect_ms": 10000,
    "stop_wait_ms": 20000,
    "keepalive_timeout_ms": 15000,
    "keepalive_requests": 1000,
    "keepalive_time_ms": 3600000,
    "lingering_time_ms": 30000,
    "lingering_timeout_ms": 5000,
    "lingering_bytes": 262144,
    "trusted_proxies": [],
    "upstream_keepalive": 32,
    "upstream_keepalive_timeout_ms": 30000,
    "upstream_keepalive_requests": 1000
  },
  "forward": {
    "resolve_timeout_ms": 5000,
    "upstreams": {
      "app": {
        "servers": [
          {"address": "127.0.0.1:8080", "weight": 1, "max_fails": 0, "fail_timeout_ms": 10000, "backup": false}
        ]
      }
    },
    "routes": [],
    "default_upstream": "app"
  },
  "acme": {
    "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "contact_email": "admin@example.com",
    "account_key_file": "/var/lib/tukuyomi-core/acme/account.key",
    "challenge_dir": "/var/lib/tukuyomi-core/challenges",
    "ca_file": "/etc/tukuyomi-core/acme-roots.pem",
    "timeout_ms": 300000
  },
  "kernel": {
    "inspector": "/opt/tukuyomi-core/bin/tukuyomi-inspector",
    "tmp_root": "/var/lib/tukuyomi-core/tmp",
    "gomaxprocs": 1,
    "gomemlimit": 268435456,
    "slots": 2,
    "wait_queue": 62,
    "records": 64,
    "discard_limit": 8,
    "tick_ms": 20,
    "hello_wait_ms": 20000,
    "frame_io_ms": 1000,
    "verdict_wait_ms": 3000,
    "wait_deadline_ms": 5000,
    "closed_wait_ms": 3000,
    "stop_after_ms": 5000,
    "drain_wait_ms": 3000,
    "exit_wait_ms": 3000,
    "kill_grace_ms": 2000,
    "restarts": 3,
    "restart_window_ms": 60000
  },
  "rules": {
    "store": {"kind": "file", "dir": "/var/lib/tukuyomi-core/store"}
  },
  "records": {
    "dir": "/var/lib/tukuyomi-core/records",
    "file_bytes": 16777216,
    "files": 8
  },
  "rate_limit": {
    "rate": 50,
    "burst": 100,
    "keys": 65536,
    "exempt_cidrs": ["192.0.2.0/24"]
  }
}
```

### `proxy`: Connections and Sizes

| Setting key | Range | Meaning |
|---|---|---|
| `listeners` | 1 to 8 | The listeners (see `proxy.listeners` below) |
| `socket_activation` | `true` or `false`. Can be omitted | If `true`, the proxy takes its TCP listeners from the sockets that systemd passes instead of binding them (see `proxy.socket_activation` below). If omitted, it is `false` |
| `max_conns` | 1 to 65536 | The number of client connections held at the same time. All listeners are counted together. A QUIC connection of a listener with `http3` is counted too, and a new QUIC connection that finds no slot left is refused at once instead of waiting (see `http3` below) |
| `max_head_bytes` | 1024 to 32768 | The maximum size of the request header section (in bytes). Beyond it, 431 (414 if the limit is reached before the end of the request line appears) |
| `max_body` | 1 KiB to 4 GiB | The maximum size of the request body (the length after decompression). Beyond it, 413. A gzip body on a route that is inspected can be up to `inspect_body` (see "Request Body Limits and Inspected Length" below). A gzip body on a bypass route is not decompressed, so it is counted at the length as sent |
| `inspect_body` | 1 KiB to 1 MiB, and at most `max_body` | How many bytes from the start of the body are inspected. For a longer body, the rest is passed on without inspection |
| `max_body_wire` | `max_body` to `2 × max_body + 4 MiB` | The maximum number of bytes on the wire for a chunked body (including the chunk size lines and delimiters). Beyond it, 413 |
| `inspect_response_body` | 1 KiB to 256 KiB. If omitted, 16 KiB | How many bytes from the start of a response body are inspected on a route that has `inspect_response`. The rest of the body is sent without inspection (see "Response Inspection" below) |
| `max_buffered_bytes` | `2 × inspect_body + 24 KiB + 32 KiB` to 4 GiB (plus `2 × inspect_response_body` when a route has `inspect_response`) | The total budget of bytes that requests buffer (see "Request Body Limits and Inspected Length" below). The first part of a response that is inspected is counted in it too. When it runs out, 503 |
| `upstream_max_headers` | 1 to 1024 | The maximum number of fields in the header section of a response from an upstream |
| `upstream_max_head_bytes` | 8192 to 1 MiB | The maximum size of the header section of a response from an upstream (in bytes). It is also the size of the read buffer used on a connection to an upstream |
| `upstream_head_wire` | `2 × upstream_max_head_bytes` to 4 MiB | The maximum number of bytes read from an upstream up to the final response header section (including 1xx) |
| `trusted_proxies` | 0 to 256 networks | The peers whose `X-Forwarded-For` is trusted (see "Client Address" below). If empty, the peer is always the client. Write each as an `address/prefix` whose host part is 0 (`10.1.2.3/24`, and an address without a prefix, are rejected) |
| `upstream_keepalive` | 0 to 1024 | The number of connections per upstream that wait to be reused (counted over all of the upstream's servers). If 0, connections are closed after the response |
| `upstream_keepalive_requests` | 1 to 1000000 | The maximum number of requests sent on one connection to an upstream |
| `keepalive_requests` | 1 to 1000000 | The maximum number of requests accepted on one client connection. The connection is closed with the response to the last request. With HTTP/2 and HTTP/3 it is approximate (see `http2` and `http3` below) |
| `lingering_bytes` | 1 to 4 MiB | The maximum number of bytes read and discarded before a connection is closed. Not used with HTTP/3 |

### `proxy`: Times

Every range is 1 ms to 3600 s, except that `keepalive_timeout_ms` can also be 0, `conn_total_ms` can be up to 24 hours, and `inspect_response_wait_ms` is 1 ms to 60 s.

| Setting key | Meaning |
|---|---|
| `drive_slice_ms` | The time the inspection driver spends in one turn running the inspection kernels of engines that have work. The inspection kernel of an engine that has no work runs at the shortest step (1 ms). New requests are accepted between turns, so when other requests are in progress, a new request waits at most roughly this time multiplied by the number of engines that have work. The recommended value is 1 |
| `ready_wait_ms` | The time to wait for an inspection kernel to be ready (start, a generation switch, the `rules import` trial) |
| `head_read_ms` | The time to finish reading the request header section. The first header section on a connection is counted from `accept` (including the TLS handshake, and the PROXY protocol header of a listener that has `proxy_protocol`), and later ones from their first byte. An HTTP/2 header block is counted from the first byte of the `HEADERS` frame. With HTTP/3, the QUIC handshake and a connection that has had no request yet are counted from `accept`, and the `HEADERS` frame of a request stream is counted from the moment the proxy takes the stream (see `http3` below) |
| `body_read_ms` | The time to finish reading the first part of the body (up to `inspect_body`, or the whole body), counted from the end of the header section. For the rest of a longer body, the connection is cut when the time between reads exceeds this time. With HTTP/3, it is also the time to wait for the end of a stream after a `HEADERS` frame that has `content-length: 0` (see `http3` below) |
| `inspect_wait_ms` | The time a request waits for the inspection result |
| `inspect_response_wait_ms` | On a route that has `inspect_response`, the time from the arrival of the response header section of the upstream to the arrival of the first `inspect_response_body` bytes of the body. If omitted, 3000 (see "Response Inspection" below) |
| `upstream_connect_ms` | The time to connect to an upstream (including the TLS handshake) |
| `upstream_header_ms` | The time from the start of sending the request to the upstream until the response header section is received. It includes the time to send. For a request whose body is streamed, it is counted from when the last piece is handed to the upstream connection |
| `request_total_ms` | The maximum time from the start of a request to the response header section. It includes receiving the body and inspection. It does not include the time to stream the response body. For the first request on a connection it is counted from `accept` (including the TLS handshake), and for later requests from the later of the first byte and the previous response. With HTTP/2 it is counted from the moment the header block has been read, and with HTTP/3 from the moment the proxy takes the stream of the request |
| `response_idle_ms` | The maximum time a connection to an upstream can go without traffic, and the maximum time the client can go without receiving. It applies not only during the response body but also while waiting for the response header section from the upstream (for a request whose body is streamed, it does not apply until the response header section arrives). So for a request whose body is buffered, making `upstream_header_ms` longer than this has no effect |
| `conn_total_ms` | The maximum time one client connection can last (from `accept`). Only the response of a route that has `stream` can continue beyond it |
| `stop_inspect_ms` | At a stop, the time to finish inspection (see "Stopping" above) |
| `stop_wait_ms` | At a stop, the time to wait for connections to end |
| `keepalive_timeout_ms` | After a response, the time to wait for the next request. If 0, the connection is closed after every response. With HTTP/3, it is counted from the end of the last request, and `idle_timeout_ms` closes the connection first if it is shorter (see `http3` below) |
| `keepalive_time_ms` | The time during which a connection can be reused (from `accept`). For a request whose response is sent after this time has passed, the connection is closed with that response. With HTTP/2 and HTTP/3 it is approximate (see `http2` and `http3` below) |
| `lingering_time_ms` | The maximum time spent reading and discarding what the client is still sending before a connection is closed. Not used with HTTP/3 |
| `lingering_timeout_ms` | Likewise, the maximum time to wait for the next read before a connection is closed. With HTTP/2, it is also the time to wait for the client after `GOAWAY` and the time to keep a connection that has no streams. Not used with HTTP/3 |
| `upstream_keepalive_timeout_ms` | The time a connection to an upstream waits to be reused |

### `proxy.listeners`

A listener is `{"address", "tls"?, "redirect"?, "proxy_protocol"?}`.

- `address`: An IP literal and a port (`[..]:port` for IPv6). Port 0 is rejected.
- Neither `tls` nor `redirect` present: a normal listener. It accepts HTTP and forwards to the upstreams.
- `tls` present: it terminates TLS and then does the same.
- `redirect` present: it responds to every request with a redirect to https (308) or 404, and forwards nothing. A client refused by the global `access`, `reputation`, or `rate_limit`, or by a host policy, gets 403 or 429 (see "Access Control and Rate Limits" below).
- `tls` and `redirect` cannot be written together.
- `proxy_protocol` present: the listener takes the connections of load balancers that start each connection with a PROXY protocol header (see "PROXY Protocol (`proxy_protocol`)" below). It can be written with a normal listener, with `tls` (but not when the `tls` has `http3`, see `http3` below), and with `redirect`.
- Rules between listeners:
  - At least one normal listener or `tls` listener is needed.
  - If there is a `redirect` listener, a `tls` listener is also needed.
  - Two listeners cannot have the same address. Nor can two listeners have the same port when one of them has `0.0.0.0` or `::`.
  - With `socket_activation`, each listener needs a socket that systemd passes and that is bound to its address (see `proxy.socket_activation` below).

`tls` is `{"min_version", "certificates", "http2"?, "http3"?}`. With `managed`, it is `{"min_version", "http2"?, "http3"?}`, and writing `certificates` is rejected (`a tls listener has certificates while the configuration has managed`). In that case, write the certificates in the sites of the managed configuration version and in `admin.route` (see "Managed Configuration" below).

| Setting key | Range | Meaning |
|---|---|---|
| `min_version` | `"1.2"`, `"1.3"` | The oldest TLS version accepted. TLS 1.3 is always accepted. QUIC always uses TLS 1.3 (see `http3` below) |
| `certificates` | 1 to 16 | `{"cert_file", "key_file", "hosts", "acme"?}` |
| `cert_file`, `key_file` | Absolute path, up to 3840 bytes | The files of the certificate chain and the private key. They are read at start, at a reload by SIGHUP or by `reload` on the control socket, and at a reload by SIGUSR2 |
| `hosts` | 1 to 64 | Names contained in the certificate (lowercase letters, digits, `-`, `.`), or `*.` and a name. IP literals cannot be written. Within one listener, the same host can appear only once |
| `acme` | `{"renew_before_days"}` (1 to 60) | Marks the certificate as one that `acme renew` issues and renews. `*.` cannot be written in the hosts. The files do not have to exist at start |
| `http2` | Object | Accepts HTTP/2 (see `http2` below). If absent, HTTP/1.1 only |
| `http3` | Object | Accepts HTTP/3 over QUIC, on the UDP port of the listener (see `http3` below). If absent, the listener opens no UDP socket |

- `cert_file` and `key_file` are checked as follows at start, at a reload by SIGHUP or by `reload` on the control socket, and at a reload by SIGUSR2.
  - Both are regular files of up to 1 MiB.
  - The certificate file has 1 to 10 PEM certificates, and the first is the host's certificate. The key file has exactly one key.
  - The key pairs with the first certificate, and the first certificate contains all of `hosts`.
  - The validity period is not checked.
- In the handshake, the certificate is chosen from `hosts` by the server name that the client sent. An exact name matches before a wildcard. A handshake without a server name, and a handshake with no matching host, fail.
- `*.` followed by a name matches exactly one label before the name (`*.a.example` matches `www.a.example`, and does not match `a.example` or `x.y.a.example`). Matching is case-insensitive.
- A request on a TLS connection gets 421 if its `Host` is not among the hosts of the certificate used in the handshake (this check comes after the global `access`, `reputation`, and `rate_limit` and the host policies, and before the route is chosen).

All five setting keys of `http2` must be written.

| Setting key | Range | Meaning |
|---|---|---|
| `max_streams` | 1 to 256 | The number of streams a client can open at the same time |
| `stream_window` | 65535 to 1 MiB | The receive window of a stream |
| `connection_window` | 65535 to 4 MiB | The receive window of a connection |
| `max_header_list` | 1 KiB to `4 × max_head_bytes` | The size of the request header fields after expansion |
| `send_buffer` | 1 KiB to 1 MiB | The number of response bytes per stream waiting to be sent |

- There is also a limit on how much one connection can hold.
  - `connection_window + max_streams × (send_buffer + 32 KiB)` is at most 16 MiB.
  - With `max_header_list` and `upstream_max_head_bytes` added for each stream, the total is still at most 16 MiB.
- This amount is not included in `max_buffered_bytes`. Each connection can hold this much, so in total it is `max_conns` times as much. For example, with the values in the example above it is about 12.3 MiB per connection, and 256 connections could reach about 3 GiB. Decide these values together with `max_conns`.
- With HTTP/2, `keepalive_requests` and `keepalive_time_ms` are approximate.
  - A stream that the client sent in the same write, before the connection-closing notice (`GOAWAY`), counts as accepted.
  - Even after `GOAWAY`, new streams are accepted for `lingering_timeout_ms`.
- HTTP/2 is handled only on TLS listeners, when the client chooses `h2` in the handshake. Plaintext HTTP/2 (h2c) is not handled.
- The proxy always tells the client, in its `SETTINGS` (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, RFC 8441), that it accepts an extended CONNECT, with which a browser opens a WebSocket on an HTTP/2 connection that it already has to the host. There is no setting key for this. A route decides whether a WebSocket goes through, and a route that does not let one through answers it with 400 (see "Streaming Responses and WebSocket (`stream`)" below). An HTTP/2 client that does not use an extended CONNECT is not affected. The proxy also tells clients on HTTP/3 connections that it accepts an extended CONNECT (see `http3` below).

All eight setting keys of `http3` must be written. A listener with `http3` also opens a UDP socket at its address, and takes HTTP/3 connections (over QUIC) there.

| Setting key | Range | Meaning |
|---|---|---|
| `max_streams` | 1 to 256 | The number of request streams a client can open at the same time. The proxy closes the connection of a client that opens more, with a QUIC error |
| `stream_window` | 65535 to 1 MiB | The receive window of a stream |
| `connection_window` | 65535 to 4 MiB | The receive window of a connection |
| `max_header_list` | 1 KiB to `4 × max_head_bytes` | The size of the request header fields after expansion. The proxy tells the client this size in its `SETTINGS`. A `HEADERS` frame larger than this is not read, and the response is 431 |
| `send_buffer` | 1 KiB to 1 MiB | The number of response bytes per stream waiting to be sent |
| `idle_timeout_ms` | 1 ms to 3600 s | The time a connection can go without receiving anything from the client. After this time, the proxy closes the connection |
| `max_unvalidated_handshakes` | 0 to 65535 | The number of handshakes that the listener holds at the same time with clients whose address it has not verified. When all of them are taken, the proxy sends a Retry to a new client (see below). If 0, it sends a Retry to every new client |
| `alt_svc_max_age_ms` | 1 s to 30 days, in whole seconds | How long a client that has seen the `Alt-Svc` header of a response can go on trying HTTP/3 at the port of the listener (the `ma` of the `Alt-Svc` header, written here in milliseconds) |

- There is a limit on how much one connection can hold, the same as for `http2`.
  - `connection_window + max_streams × (send_buffer + 32 KiB)` is at most 16 MiB (`http3 windows and buffers can hold more than 16 MiB`).
  - With `max_header_list` and `upstream_max_head_bytes` added for each stream, the total is still at most 16 MiB (`http3 streams with their fields and a response chunk can hold more than 16 MiB`).
- As with `http2`, this amount is not included in `max_buffered_bytes`. Each connection can hold this much, so in total it is `max_conns` times as much. For example, with the values in the example above it is about 12.3 MiB per connection, and 256 connections could reach about 3 GiB. Decide these values together with `max_conns`.
- Two more relations are checked, and a configuration that breaks one is rejected.
  - `max_header_list` is at most `4 × max_head_bytes` (`http3 max_header_list is above four times max_head_bytes`).
  - The `max_unvalidated_handshakes` of all the listeners add up to less than `max_conns` (`http3 max_unvalidated_handshakes of the listeners add up to max_conns or more`). This leaves at least one slot for clients whose address is verified and for TCP.
- A listener with `proxy_protocol` cannot have `http3`, because the PROXY protocol does not work over UDP (`a listener with proxy_protocol has tls http3`).
- UDP and TLS:
  - The UDP socket has the same address and port as the listener, and the rules between listeners above apply to the UDP address in the same way. Allow the UDP port in the firewall and in any load balancer in front of the proxy (see "Requirements" in the [build and deployment guide](../build/binary-deployment.md)).
  - The proxy supports only QUIC version 1. QUIC uses TLS 1.3 only, even when `min_version` is `"1.2"`, and the ALPN is `h3`. 0-RTT (early data) is not accepted.
  - The certificate is chosen as for TCP, by the server name, and a handshake with no matching host fails. A request whose `Host` is not among the hosts of the certificate gets 421, as over TCP. SIGUSR2 replaces the certificates for QUIC handshakes as well.
- Connections and handshakes:
  - A QUIC connection takes a slot of `max_conns`, as a TCP connection does. A TCP connection waits when no slot is left, but a QUIC connection attempt is refused at once (with CONNECTION_REFUSED) and is counted in `tukuyomi_quic_refusals_total`.
  - While its handshake goes on, a client whose address the proxy has not verified (its first packet has no token that the proxy issued) takes one of the `max_unvalidated_handshakes` slots. If none is left, the proxy sends the client a Retry, and the client has to try again with the token in it, which shows that the client can receive packets at the address it sends from. If `max_unvalidated_handshakes` is 0, the proxy sends a Retry to every new client, and each new connection takes one more round trip. A Retry is counted in `tukuyomi_quic_retries_total`.
  - A Retry and a refusal are not written to the log, because the source address of a UDP packet can be forged. A handshake that fails is logged (see the table below). If the first packet already shows the failure (a server name that matches no certificate, for example) and the client's address is not verified, the failure is only counted.
- `Alt-Svc`: every response of a TLS listener that has `http3` has exactly one `Alt-Svc` header, over TCP (HTTP/1.1 and HTTP/2) and over QUIC. Its value is `h3=":<port>"; ma=<seconds>` (for example `h3=":443"; ma=86400`), where `<port>` is the port of the listener and `<seconds>` is `alt_svc_max_age_ms` in seconds. An `Alt-Svc` header from the upstream, or one set in the `response_headers` of a route, is replaced. A listener without `http3` leaves the `Alt-Svc` header of the upstream as it is.
  - The following responses do not have an `Alt-Svc` header.
    - The response that refuses the header section of the first request on an HTTP/1.1 connection (see "Header Checks" below).
    - The response to a stream that the HTTP/2 implementation of the proxy refuses before the request reaches the proxy's request handling (a header block over `max_header_list`, or a stream beyond `max_streams`, for example).
  - Every other response has it, whatever its status, including a 421 and the response to a `HEAD`.
  - The port in the `Alt-Svc` header is the port of the listener. A deployment where clients reach the listener at another port (a NAT, or a load balancer that changes the port) cannot use HTTP/3.
  - To stop advertising HTTP/3, first shorten `alt_svc_max_age_ms` and reload. Then wait as long as the previous value, and remove `http3`. A client can go on trying HTTP/3 for `ma` seconds after it last saw the `Alt-Svc` header. `alt_svc_max_age_ms` cannot be 0, so this is how to stop advertising HTTP/3.
- Requests:
  - The header fields of a request are converted into an HTTP/1.1 header section and checked with the rules in "Header Checks" below, as for HTTP/2. A refused request is answered on its own stream only. The proxy answers 431 without reading a `HEADERS` frame longer than `max_header_list`. A request whose `HEADERS` frame is not complete within `head_read_ms` gets 408. A request with an invalid field gets 400. An error in the frames or in the header compression (QPACK) closes the connection.
  - The proxy always speaks HTTP/1.1 to the upstream. The `priority` field goes to the upstream as it is. Frames of types that the proxy does not know, which include priority updates, are read and discarded.
  - If a DATA frame comes after the length that `content-length` declares, or a DATA frame with a payload comes after `content-length: 0`, the proxy answers 400 (`malformed body`). A request that has `content-length: 0`, does not end its stream, and sends nothing gets 408 (`body not received in time`) after `body_read_ms`.
  - The proxy treats a request as one that has a body if it has no `content-length` and its end of stream does not arrive together with its `HEADERS` frame. HTTP/2 does the same when the `HEADERS` frame does not carry END_STREAM. If the body turns out to be empty, the request to the upstream, even a `GET`, can have `Content-Length: 0`.
  - The proxy always tells the client, in its `SETTINGS` (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, RFC 9220), that it accepts an extended CONNECT, with which a client can open a WebSocket on an HTTP/3 connection. There is no setting key for this. A route decides whether a WebSocket goes through (see "Streaming Responses and WebSocket (`stream`)" below). A `:protocol` is accepted only on a `CONNECT` request, and a `CONNECT` that is not an extended CONNECT is refused with 400. 0-RTT, datagrams, and WebTransport are not accepted, and the proxy sends no server push.
- How long a connection lives:
  - `keepalive_requests`, `keepalive_time_ms`, `keepalive_timeout_ms`, and `conn_total_ms` apply to a QUIC connection as to a TCP connection. `keepalive_requests` and `keepalive_time_ms` are approximate: the streams that the client opened together with the one that reached the limit are served, and a stream that ends before its `HEADERS` frame also counts toward `keepalive_requests`. The hard limit is `max_streams`. Make `keepalive_requests` clearly larger than the number of requests that a browser sends in parallel, because with a small value some of the parallel requests that arrive at a connection that is closing can fail in the browser.
  - `head_read_ms` is the time for the QUIC handshake, counted from `accept`. A connection that has no open request, and on which no request has ever reached its `HEADERS` frame, is closed when this time has passed since `accept`. A request stream has this long from the moment the proxy takes the stream to send its `HEADERS` frame. After a request, a connection with no open request is closed `keepalive_timeout_ms` after the end of the last one.
  - If `idle_timeout_ms` is shorter than `keepalive_timeout_ms`, `idle_timeout_ms` closes an idle connection, and otherwise `keepalive_timeout_ms` does. The `reason` of the `connection` log shows which: `quic idle timeout` or `quic closed by the proxy`.
  - The proxy does not send PING packets. A connection on which the client sends nothing for `idle_timeout_ms` ends. If the upstream takes longer than that to answer and the client sends nothing in the meantime, the request ends with no response. Make `idle_timeout_ms` longer than the slowest response. A WebSocket tunnel on which nothing goes in either direction for that long also ends the connection, and with it every other request on that connection. The `idle_ms` of a route (at most 24 hours) can be longer than `idle_timeout_ms` (at most 3600 seconds). On such a route, send a message over the WebSocket, a ping for example, at intervals shorter than `idle_timeout_ms`.
  - A client has `response_idle_ms` (the `idle_ms` of the route's `stream`, if it has one) to take in each part of a response, which is the `HEADERS` frame and each piece of the body. If it does not take one in, the proxy closes the connection (`closed while the response was sent`). After the response has been written to its end, the request counts as open until the client has received all of it, for `response_idle_ms` at most. When that time has passed, the request is no longer counted as open. A WebSocket tunnel is an exception: if its writes to the client make no progress for `response_idle_ms`, only the tunnel ends (`idle` in its `tunnel` log), and the connection stays open.
  - The response of a route that has `stream` is the last response on its connection, as with HTTP/1.1 and HTTP/2. The 200 that opens a WebSocket tunnel is not the last response (see "Streaming Responses and WebSocket (`stream`)" below).
  - The proxy closes a connection in these cases.
    - After a reload that replaces the configuration
    - At a stop
    - While a TCP connection waits for a slot of `max_conns`, if the connection has no open request
    - At `keepalive_requests`, `keepalive_time_ms`, or `keepalive_timeout_ms`
    - When the response of a route that has `stream` begins
  - A connection is closed as follows.
    - A connection that has no open request is closed at once, without `GOAWAY`. The client cannot tell whether a request that it sent just as the connection was closed was handled.
    - The proxy sends `GOAWAY` once to a connection that has open requests. It serves the open requests, and closes the connection after the client has received their responses (for each response, at most `response_idle_ms` after the proxy has written it to its end). A stream that the client opens after the `GOAWAY` is refused without being read (`H3_REQUEST_REJECTED`), so the client can send that request again on another connection. At a stop, the proxy waits at most `stop_wait_ms` for this.
- Logs:
  - A `request` log has `proto` `h3`.
  - A QUIC connection has one `connection` log when it ends. `streams` is the number of request streams that reached their `HEADERS` frame, including those answered with 431 (the frame is too large) or 408 (it did not come in time). A stream that the client ended or reset before its `HEADERS` frame is not counted.
  - The `reason` of the `connection` log is one of the following (see also "Other Log Lines" below).

| Log `reason` | Case |
|---|---|
| `quic handshake failed` | The handshake failed (a server name that no certificate has, for example). It is counted in `tukuyomi_quic_handshake_failures_total` |
| `quic handshake not finished in time` | The handshake did not finish within `head_read_ms` of `accept`. It is counted in `tukuyomi_quic_handshake_failures_total` |
| `quic closed by the client` | The client closed the connection |
| `quic idle timeout` | Nothing came from the client for `idle_timeout_ms` |
| `quic closed by the proxy` | The proxy closed the connection (see above), or the UDP socket of the listener was closed while the connection was open |
| `quic connection error` | An error in the QUIC layer |
| `h3 protocol error` | The proxy closed the connection because of an error in the frames, QPACK, or the streams of HTTP/3 |
| `connection time limit` | `conn_total_ms` passed |
| `closed while the response was sent` | The client did not take in a part of a response within `response_idle_ms` |

- Before you write `http3`, replace the admin process, the proxy, and the records shipper with the same build. An earlier build rejects a configuration file that has `http3`, as one with an unknown setting key (`configuration has an unknown key`) (see "Version Updates" below).
- Limitation: QUIC is handled inside the proxy process. If the code that handles QUIC panics while it holds one of its internal locks, the whole proxy process can stop, TCP connections included. In that case, the `quic: a task panicked` line may not be written. With `Restart=on-failure` in the unit, systemd starts the proxy again (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)).

`redirect` is `{"https_port"}` (1 to 65535).

- The redirect target is `https://<host>:<https_port><target>`, where `<target>` is as received. If `https_port` is 443, the port is not written. The port written in `Host` is not used.
- The proxy redirects only when `Host` is among the hosts of a certificate on one of the TLS listeners and a route (or the default upstream) matches the request.
- If `Host` is an IP literal, cannot be read, or does not meet the condition above, the response is 404.
- The body is not read.
- A client refused by the global `access`, `reputation`, or `rate_limit`, or by a host policy, gets neither the redirect nor 404, but 403 or 429 (see "Access Control and Rate Limits" below). This decision is made after the ACME challenge and before the redirect. Requests for the admin route's host (`admin.route`) are redirected without these checks.
- The proxy answers ACME challenge requests before redirecting (see "ACME" below).

#### PROXY Protocol (`proxy_protocol`)

`proxy_protocol` is `{"trusted_cidrs"}`. It is for a listener that a TCP load balancer (such as an AWS Network Load Balancer) sends connections to. The load balancer writes a PROXY protocol header at the start of each connection it makes, and the proxy takes the source address in the header as the client address (see "Client Address" below).

```json
{"address": "10.0.1.10:443", "tls": {..}, "proxy_protocol": {"trusted_cidrs": ["10.0.0.0/20"]}}
```

Read this first.

- Every host in `trusted_cidrs` can make the proxy take any address as the client. The proxy does not check the source address in a header (an unspecified address and a multicast address are accepted too). The client address is used for `access`, `rate_limit`, `reputation`, the logs, and the `X-Forwarded-For` that the upstream gets. Write only the networks of the load balancers, and no wider.
- If the load balancer keeps the client's address as the source of its connections to the proxy, `trusted_cidrs` cannot tell the load balancer from the clients. With an AWS Network Load Balancer, client IP preservation is on by default for a target of the instance type. Turn it off, so that the peer of the proxy is the load balancer. It can be switched on and off in a TCP or TLS target group.
- A network of `/0` (`0.0.0.0/0` and `::/0`) is rejected. This is only a guard against a typing mistake. Two networks that together cover every address (such as `0.0.0.0/1` and `128.0.0.0/1`) are not rejected, and are as wide as `/0`.

| Setting key | Range | Meaning |
|---|---|---|
| `trusted_cidrs` | 1 to 256 networks | The networks that the connections of the load balancers come from. Each is written as for `trusted_proxies` (an `address/prefix` whose host part is 0). It must be written, and an empty list is rejected |

The listener works as follows.

- The header is required. The proxy does not guess whether a header is there: a connection from a trusted peer that does not start with a header is closed. A plain HTTP request or a TLS handshake on such a listener is closed too.
- A connection from a peer that is not in `trusted_cidrs` is closed without reading anything. Nothing is answered, whatever the peer sends.
- Version 1 (a text line `PROXY TCP4 ...` or `PROXY TCP6 ...`) and version 2 (binary) are accepted.
  - For TCP over IPv4 and over IPv6, the source address and the source port in the header are the client's. An IPv4-mapped IPv6 address is taken as the IPv4 address. The destination in the header is not used.
  - Version 2 with the command LOCAL (a connection that the load balancer made itself, such as a health check), version 2 with the command PROXY and the family UNSPEC (no address), and version 1 `PROXY UNKNOWN` carry no address. The peer of the connection is the client.
  - A header with the command PROXY whose family is UDP or a Unix socket is closed. So is a header of a version other than 1 and 2, and one with a command other than LOCAL and PROXY. A header with the command LOCAL is accepted whatever its family says.
  - The TLV vectors after the addresses in version 2 are read and not used. Their checksum (the type `0x03`) is not checked.
  - A header of version 2 is at most 4096 bytes, and a header of version 1 is at most 107 bytes with its CRLF. A header that is longer, or whose format is not exact, is closed (version 1 has one blank between the words, no leading zero or sign in a number, and no zone in an address).
- The proxy reads the header and nothing after it. What follows is the HTTP or the TLS handshake of the client. Only one header is read: a second header after it is a part of that input, and fails as a request (400) or as a handshake.
- The header is read within the time of the first header section, counted from `accept` (see `head_read_ms`). The time that the header takes is taken from the time that the TLS handshake and the first header section have.
- A connection that is closed for the header has one `connection` log, whose `client` is the address that the connection came from (the content of the header is not written in the log), and is counted in `tukuyomi_proxy_protocol_refusals_total` (see "Metrics (`/metrics`)" below). The `reason` of the log is one of the following.

| Log `reason` | `reason` label of the metric | Case |
|---|---|---|
| `proxy protocol from an untrusted address` | `untrusted` | The peer is not in `trusted_cidrs` |
| `proxy protocol header is malformed` | `invalid` | What the peer sent first is not a header that is accepted |
| `proxy protocol header not finished in time` | `timeout` | The header was not whole when the time ran out |
| `connection closed before the proxy protocol header` | `closed` | The peer closed the connection, or the connection failed, before the header was whole |

- A health check of the load balancer that sends the header (LOCAL, or PROXY with the family UNSPEC) and then closes the connection is not refused: the header is accepted, and nothing follows it. On a plain listener that is one `connection` log with the `reason` `closed before the head was complete`. On a listener with `tls` it is one `connection` log with the `reason` `tls handshake failed`, and it is counted in `tukuyomi_tls_handshake_failures_total`. None of them is counted in `tukuyomi_proxy_protocol_refusals_total`. They come at every interval of the health check, so the number and the logs grow with it.
- The address of the load balancer is not written in the logs of the requests.
- Only the listeners of `proxy.listeners` can have `proxy_protocol`. The monitoring listener (`status`) and the listener of the admin process do not read a header.
- A listener with `proxy_protocol` cannot have `http3` in its `tls`, because the PROXY protocol does not work over UDP (see `http3` above).
- Whether the header of a health check of an AWS Network Load Balancer is LOCAL or PROXY with the family UNSPEC is not confirmed, because AWS does not document it and it has not been tried against a real load balancer. The proxy accepts both.
- At a configuration reload (SIGHUP), a change of `proxy_protocol` is used by the connections that are accepted after the switch (see "SIGHUP (Configuration Reload)" above). Because the header is required, a connection of the load balancer is closed in the time between the change of the proxy and the change of the load balancer. To avoid the gap, add a listener with `proxy_protocol` at a new port, point the load balancer at the new port, and then remove the old listener.
- On a normal listener or a redirect listener that has `proxy_protocol`, the connection of the certificate authority for the ACME challenge must also reach the proxy through the load balancer. A connection that comes without the header, or from a peer that is not trusted, is closed (see "ACME" below).

### `proxy.socket_activation`

`socket_activation` can be omitted from `proxy`. It is `true` or `false`, and if omitted it is `false`: the proxy binds its listeners itself. With `true`, the proxy does not bind its TCP listeners. It takes the listening sockets that a socket unit of systemd holds (socket activation), so that a restart of the proxy does not close them (see "Socket Unit" under "systemd" in the [build and deployment guide](../build/binary-deployment.md)). The UDP sockets of `http3`, the monitoring listener (`status`), and the control socket are still bound by the proxy.

- The proxy needs both: `socket_activation` set to `true`, and sockets that systemd passes to it. It knows that sockets are passed from the environment variables `LISTEN_PID` (the process ID of the proxy) and `LISTEN_FDS` (the number of sockets, up to 8; the sockets are the descriptors 3 and up). `LISTEN_FDNAMES` is not read, and the environment is not changed. If only one of the two is there, the proxy stops (exit 1) before it starts the inspector processes.
- Each listener of `proxy.listeners` needs exactly one passed socket, and every passed socket must be the socket of a listener. A socket is matched with a listener by its address and port, as the configuration writes them: `0.0.0.0` and `[::]` are different addresses, and so are `127.0.0.1` and `[::ffff:127.0.0.1]`. A `[::]` socket that systemd opens with `BindIPv6Only=both` takes IPv4 clients too, and one with `ipv6-only` does not. The proxy accepts both for a listener at `[::]`. The order of the sockets does not matter.
- A passed socket must be a listening TCP socket of IPv4 or IPv6. A UDP socket, a Unix socket, a socket that is not listening (a socket unit with `Accept=yes` passes connected sockets), and a socket of another protocol (`SocketProtocol=mptcp`, for example) are refused.
- The proxy sets close-on-exec and non-blocking mode on the sockets it takes. They are not passed to the inspector processes.
- The refusals are written as one `start: passed sockets refused: <reason>` line, and the exit code is 1.

| `<reason>` | Case |
|---|---|
| `proxy.socket_activation is true, and no socket is passed` | `true`, and `LISTEN_PID` and `LISTEN_FDS` do not pass sockets to this process |
| `sockets are passed, and proxy.socket_activation is not true` | Sockets are passed, and the setting key is omitted or `false` |
| `proxy.socket_activation is true, and LISTEN_PID is the process id of another process` | `LISTEN_PID` is not the process ID of the proxy (for example, a script starts the proxy as a child process without `exec`) |
| `LISTEN_PID is not a number`, `LISTEN_FDS is not a number`, `<n> sockets are passed, and the most is 8` | The environment variable cannot be read, or passes more than 8 sockets |
| `descriptor <n> is not open`, `descriptor <n> is not a socket` | `socket_activation` is `true`, and `LISTEN_FDS` is larger than what systemd passed, or names a descriptor that is not a socket |
| `descriptor <n> is not an IPv4 or IPv6 socket`, `descriptor <n> is not a TCP stream socket`, `descriptor <n> is not a listening socket` | The passed socket is of another kind (see above) |
| `descriptor <n>: <call> failed` | A system call on the descriptor failed |
| `two passed sockets are bound to <address>` | Two sockets have the same address (the same socket passed twice, for example) |
| `a passed socket is bound to <address>, which no listener has` | A socket that no listener of `proxy.listeners` uses |
| `the listener <address> has no passed socket` | A listener that has no socket |

- When the proxy cannot start because of the environment (`LISTEN_PID` that names another process, or a value that is not a number) and a passed descriptor is still open, the check before start refuses first with `start: host check refused: a descriptor above 2 is not close-on-exec`, and a `start: passed sockets not taken: <reason>` line follows it with the reason.
- A refused start closes only the descriptors of the proxy. The sockets stay in systemd, and connections that arrive wait in their queues until the service is started again; they are not refused.
- If the key is omitted or `false` and systemd passes no socket, nothing changes. A value of `LISTEN_PID` or `LISTEN_FDS` that cannot be read, that is for another process, or that names a descriptor that is not open, is ignored then. A passed descriptor that is open but is not wanted (a socket passed with the setting key omitted, for example) is still refused, as it was before: by the check before start, or by the line `sockets are passed, and proxy.socket_activation is not true`.
- A configuration reload (SIGHUP) cannot change `proxy.socket_activation`, nor add, remove, or change the address of a listener while it is `true`: the sockets are systemd's, and an address that is left out would stay open with nobody to accept on it. The configuration is refused whole with `reload: configuration refused: proxy.listeners cannot change while running` (or `proxy.socket_activation cannot change while running`). The listeners can be put in another order, and their other settings (TLS, `http2`, `redirect`, and so on) can change. To change the addresses, change the socket unit and the configuration, and restart the socket unit (see "Socket Unit" in the build and deployment guide). A listener with `http3` can be added to or removed from an address that stays.
- The size of the queue of the connections that are not accepted yet is that of the socket unit (`Backlog=`). A proxy that binds itself asks for a queue of 128.
- The admin process, the records shipper, and the notification process read `socket_activation` too (they read the same file), so replace all the executables together. These processes do not take sockets, so do not give them a socket unit.

### `forward`

```text
{"resolve_timeout_ms", "upstreams": {"<name>": {..}}, "routes": [..], "default_upstream"}
```

With `managed`, `forward` is only `{"resolve_timeout_ms"}`, and writing `upstreams`, `routes`, or `default_upstream` is rejected (`forward has upstreams, routes or default_upstream while the configuration has managed`). Write the upstreams, routes, and default upstream in the same form in the managed configuration version (see "Managed Configuration" below).

| Setting key | Range | Meaning |
|---|---|---|
| `resolve_timeout_ms` | 1 ms to 3600 s | The time to finish resolving the upstream server names, at start and at a reload by SIGHUP or by `reload` on the control socket. It also affects how long a `reload` request on the control socket, and the admin process when it applies a version, wait for a response (see "Control Socket" and "Applying" under "Managed Configuration" below) |
| `upstreams` | 1 to 64 | A map from the name of an upstream (1 to 64 characters of letters, digits, `-`, and `_`) to `{"servers", "tls"?, "engine"?, "balance"?, "hash_policy"?, "hash_key"?, "health"?, "sticky"?}` |
| `routes` | 0 to 1024 | The routes that choose an upstream from the `Host` and the path of a request |
| `default_upstream` | The name of an upstream, or an empty string | The upstream for a request that matches no route. If empty, such a request gets 404 |

A server is `{"address", "weight", "max_fails", "fail_timeout_ms", "backup"}`, and every setting key must be written. One upstream can have 1 to 64 servers.

| Setting key | Range | Meaning |
|---|---|---|
| `address` | An IP literal and a port, or a name and a port (`name:port`) | A name is lowercase letters, digits, `-`, `_`, and `.`, up to 253 bytes. Each label is 1 to 63 bytes, and the last label starts with a letter. The port is 1 to 65535 and has no leading 0. The following cannot be written as an IP literal: the unspecified addresses (`0.0.0.0`, `::`), multicast addresses, and the address of a listener (if the listener has an unspecified address, the loopback address on its port). The admin process's listener (`admin.listen`) can be written, so that the admin process can be reached through a proxy route. It cannot be written in a managed configuration version (the admin screens are reached through `admin.route`) |
| `weight` | 1 to 100 | The weight. An operator can override it while the proxy runs (see "Control Socket" below) |
| `max_fails` | 0 to 100 | If the server fails this many times within `fail_timeout_ms`, it is excluded for `fail_timeout_ms`. If 0, failures are not counted |
| `fail_timeout_ms` | 1 ms to 3600 s | The period over which the failures above are counted, and how long the server is excluded |
| `backup` | true, false | Used only when no other server is usable |

- A name is resolved at start and at every reload by SIGHUP or by `reload` on the control socket, and is not resolved again in between (SIGUSR1 does not resolve it again either).
  - If the address of a name changes (a container name, for example), reload with SIGHUP.
  - Every address that a name resolves to becomes an upstream server, with the same values as the server entry that was written. After name resolution, an upstream can have at most 64 servers.
  - If a name cannot be resolved, has no address, points to an unspecified, multicast, or listener address, or cannot be resolved within the time limit, the proxy does not start. A reload by SIGHUP refuses that configuration.
- The server for a request is chosen from the usable ones that the request has not tried yet. For the first try it is the server that the cookie of the request names, if the upstream has `sticky` and that server can be chosen (see `sticky` below), and otherwise the server that the upstream's `balance` says (see below). Without a `balance`, servers are chosen in turn according to their weights (smooth weighted round robin).
- If an upstream has only one server, it is not excluded (it can still be drained, below). A server is usable if it is not drained, is not found unhealthy by the health check of its upstream (see `health` below), and is not excluded. If none of an upstream's servers is usable, the proxy responds with 502 without trying anything.
- The failures of an upstream's only server are counted too (if its `max_fails` is 1 or more), though it is not excluded. When a reload adds a second server, a failure that was counted before can exclude the first server at once. It is used again after `fail_timeout_ms`.
- An excluded server stays excluded when the configuration is reloaded (SIGHUP, a `reload` request on the control socket, or applying a version, the same version included), if it is the same server with the same `max_fails`, `fail_timeout_ms`, and `tls`. It is used again after `fail_timeout_ms` has passed, or after the proxy is restarted. For the conditions, see "SIGHUP (Configuration Reload)" above.
- An operator can drain a server, override its weight, and clear its failure counts while the proxy runs, with the `drain`, `weight`, and `clear` requests of the control socket (see "Control Socket" below), which the admin process sends for the operations of the admin screens and the admin API.
  - A drained server is chosen for no new request. This applies to a `backup` server too, and to the only server of an upstream: if every server that can serve is drained, the proxy responds with 502. A drained `backup` server is not used; a `backup` server that is not drained is used when no server that is not `backup` can be used, even if they are all drained. A drained server does not change what it counts of its failures. Requests in progress on it, WebSocket tunnels, and connections waiting to be reused are not cut off (a waiting connection is closed after its time runs out).
  - A weight override (1 to 100) replaces the `weight` of the configuration in every `balance`: `round_robin`, `least_conn`, and `hash` all use it. When a weight override is set, changed, or removed, the turn of the weighted round robin of that upstream begins again. With `hash`, the share of the keys that a server gets follows its weight, so setting or removing a weight override moves some keys to another server. Removing it puts the `weight` of the configuration back, as it is at that time.
  - Clearing the failures of a server empties what the server counts for its exclusion (the failures, their window, and the time it is excluded until), so a server that was excluded is chosen again at once and needs `max_fails` new failures to be excluded again. A server that the health check found unhealthy is not chosen again by this: it is chosen again when `passes` checks in a row have passed (see `health` below). It does not touch the drain or the weight.
  - Each of these acts on the one server of the upstream that is named, and on no other. The same address in another upstream is another server, with its own drain, weight override, and failure counts (failures are counted for each upstream too). To take a host out of use, drain its server in every upstream that has it.
  - These are kept by the proxy only while it runs. They stay through reloads (see "SIGHUP (Configuration Reload)" above), and are gone when the proxy is restarted.
  - If the admin screens are reached through an upstream of the configuration without `managed` (see "Access from Outside" in the [admin reference](admin-reference.md)), draining the last server of that upstream makes the admin screens unreachable through the proxy. To put it right, restart the proxy (a drain does not survive a restart), connect to the admin process on `admin.listen` directly, or send the `drain` request on the control socket.
- Whether each server is usable, whether it is drained, its weight override, how long it stays excluded, how many failures it has counted, how many requests are in progress on it, and what the health check has found of it are shown by the `upstreams` and `servers` requests of the control socket (see "Control Socket" below), and by the `tukuyomi_upstream_server_*` metrics (see "Metrics (`/metrics`)" below).
- The following count as a server failure.
  - The connection was refused or cut off, the server is unreachable, or the connection cannot be made within `upstream_connect_ms` (a failed TLS handshake is included)
  - The request cannot be sent, the response header section does not arrive within `upstream_header_ms`, or the connection was cut off in the middle of the header section
- An unreadable response, a response that is too large, and a status code that the upstream returned are not counted as a server failure.
- When a server responds and closes the connection before it has read the whole request body (for example, when it refuses an upload that is too large with 413), the proxy returns that response to the client and does not count a server failure. After the body can no longer be sent, the proxy waits up to 500 ms for the response. If none arrives, it is handled in the same way as a request that cannot be sent.
- When a request cannot be sent on a connection that was waiting to be reused, it is not counted as a server failure, because the server may simply have closed the connection while it waited. A request with an idempotent method is sent again once, on a new connection to the same server. Other methods are not sent again, and the proxy responds with 502.
- After a failure, the request is passed on to the next server only in these two cases.
  - The connection could not be made (nothing was sent)
  - The method is idempotent (GET, HEAD, OPTIONS, PUT, DELETE, TRACE)
- A request whose body is streamed is not sent again, except when the connection could not be made.
- In the following cases, the request is not counted as a server failure and is not passed on to another server.
  - The connection was cut because the request time (`request_total_ms`) ran out. This keeps a slow client from getting a server excluded
  - The proxy itself cannot make a connection (file descriptors or ports ran out, for example). It responds with 503

An upstream's `tls` is `{"ca_file", "server_name"?}`.

- The proxy uses TLS to connect to every server of the upstream. It always verifies the server certificate, and there is no setting to turn the verification off.
- `ca_file` is a PEM file that holds the root certificates to trust. It is an absolute path of up to 3840 bytes, the file is up to 1 MiB, and it holds 1 to 100 certificates. It is read at start and at a SIGHUP reload (not by SIGUSR2).
- `server_name` is a lowercase name and must be in a form that can be used in TLS. If present, the server is verified against that name; if absent, against the name written for the server. A server written as an IP literal is verified with that address.
- Connections to the upstream use TLS 1.2 and 1.3, and the only ALPN is `http/1.1` (HTTP/2 is not used to the upstream). The proxy sends no client certificate.

An upstream's `engine` is the name of the engine that inspects requests to that upstream.

- It is `coraza` or `modsecurity` (lowercase). If omitted, the engine of `kernel.default_engine` inspects the requests (`coraza` if `kernel.default_engine` is not set). `null` cannot be written.
- Any other name is rejected with `an upstream engine is not coraza or modsecurity`. `modsecurity` is also rejected, with `kernel.engines has no inspector for the engine of an upstream`, when `kernel.engines` in the configuration has no inspector process.
- Upstreams that have servers with the same address must all use the same engine (see "Relations Between Values" and "Choosing the Inspection Engine" below).
- It can be changed by a configuration reload if the new engine is running (see "SIGHUP (Configuration Reload)" above).

An upstream's `balance` is how the server for a request is chosen. `hash_policy` and `hash_key` say what the key of `hash` is made of.

| Setting key | Meaning |
|---|---|
| `balance` | `round_robin`, `least_conn`, or `hash` (lowercase). If omitted, `round_robin`. `null` cannot be written |
| `hash_policy` | `client_ip`, `header`, or `cookie`. It must be written when `balance` is `hash`, and cannot be written otherwise |
| `hash_key` | The name of a header or of a cookie: 1 to 64 token characters of HTTP (letters, digits, and symbols such as `-`). A header name cannot contain `_`, and a cookie name can. It must be written when `hash_policy` is `header` or `cookie`, and cannot be written otherwise. A header name is not case-sensitive, and a cookie name is |

- `round_robin` chooses servers in turn according to their weights, as described above.
- `least_conn` chooses the server with the fewest requests in progress for its weight: the number of requests in progress on the server, divided by its weight (its weight override, if it has one).
  - If several servers are equal in that, they are chosen in turn according to their weights. When no server has a request in progress, the servers are used in turn, and not the first one only.
  - A request is in progress on a server from the moment the server is chosen until the end of the response body. A response without a body (to a `HEAD` request, or a 204, for example) ends with its header section. A request whose response is dropped before its end (the client went away, for example) stops counting then. A request that fails before the response header section arrives stops counting at once, and when it is passed on to the next server, it counts on that server. A WebSocket counts until its tunnel is over. A connection that is only waiting to be reused is not counted.
  - The number is kept when the configuration is reloaded (see "SIGHUP (Configuration Reload)" above).
- `hash` chooses the server by a key that is made from the request, so the same key goes to the same server.
  - The key is made of the following.
    - `client_ip`: the client address (see "Client Address" below). An IPv6 address is taken by its first 64 bits, so all the addresses of a /64 network have the same key.
    - `header`: the value of the first field with that name, as the client sent it (before the edits of the route). The name cannot contain `_`, because a header whose name contains `_` is neither inspected nor forwarded (see "Header Checks" below).
    - `cookie`: the value of the cookie with that name, read from all the `Cookie` fields of the request (every line of an HTTP/1.1 request, and every field of an HTTP/2 or HTTP/3 request), without the blanks around it. If the name is written more than once, the first is used.
  - A request that has no key (no such field or cookie), an empty key, or a key of more than 1024 bytes is given a server by weight, as with `round_robin`.
  - Each server gets a score from the key and from the server, and the server with the best score is chosen (rendezvous hashing). A server with a greater weight has a greater share of the keys. A server is told from the others by its address and port and its place among the servers at the same address, and not by the name of the upstream or its position in the file.
  - When the server that a key goes to cannot be used (it is excluded, drained, or unhealthy, for example), the key goes to the server with the next best score. Only the keys that server had move, and they come back when it can be used again. A `backup` server is chosen only when no other server can be used.
  - The score uses floating-point numbers. With one build, the same key goes to the same server, also after the proxy restarts. Another build or another CPU may round the last bit differently, and then a key whose two best scores are almost equal may go to the other server. The same key is not promised to go to the same server across builds.
  - With `header` and `cookie`, a client can send its requests to a particular server by choosing the value of the key. The proxy puts no limit on this.
- Only the first try of a request is chosen by `balance` (or by the cookie of `sticky`, below). When a request is passed on to the next server after a failure (see above), that server is chosen by weight from those not yet tried, and not by the key, by the cookie, or by the number of requests in progress.
- A value that is not allowed is rejected with one of the following. When more than one setting key is wrong, the first of `balance`, `hash_policy`, and `hash_key` is reported.
  - `an upstream balance is not round_robin, least_conn or hash`
  - `an upstream with balance hash has no hash_policy`
  - `an upstream hash_policy is not client_ip, header or cookie`
  - `an upstream has a hash_policy without balance hash`
  - `an upstream has a hash_key without balance hash`
  - `an upstream hash_policy header or cookie has no hash_key`
  - `an upstream hash_policy client_ip has a hash_key`
  - `an upstream hash_key is not a name of 1 to 64 token characters`
  - `an upstream hash_key header name has an underscore`
- An earlier build that does not know `balance`, `hash_policy`, and `hash_key` rejects a configuration file or a version that has them, as having an unknown setting key. Be careful when you go back to an earlier build: remove them first. The records shipper also reads the configuration file, so before you write them in the configuration file, replace the records shipper with the same build as the proxy (see "Starting the Records Shipper" below).

An upstream's `health` is a check that the proxy makes of each of its servers while it runs, apart from the requests that it forwards. An upstream without `health` is not checked.

| Setting key | Meaning |
|---|---|
| `path` | The path of the check, written as the `path` of a route (starts with `/`, 1 to 255 bytes), and with no `?`. It must be written |
| `host` | The `Host` of the check: a name in lowercase and an optional port, written as the `host` of a route, with no wildcard. If omitted, see below |
| `interval_ms` | 1000 ms to 3600 s. The next check of a server is due this long after the start of the one before (see below). If omitted, 5000 |
| `timeout_ms` | 1 ms to 3600 s, and not above `interval_ms`. The time a check may take, from when it begins until the head of the answer is read. If omitted, 2000, or `interval_ms` if that is less |
| `fails` | 1 to 100. How many failed checks in a row make a server unhealthy. If omitted, 1 |
| `passes` | 1 to 100. How many passed checks in a row make an unhealthy server healthy again. If omitted, 1 |
| `status` | `[from, to]`: the statuses of a passing check, from `from` to `to` both included, each 100 to 599 and `from` not above `to`. If omitted, `[200, 399]` |

- How a check is made: the proxy makes a new connection to the server (over TLS if the upstream has `tls`, and verified as for a request), sends `GET <path> HTTP/1.1` with a `Host` field and `Connection: close` and no other field (there is no `User-Agent`) and no body, reads the head of the answer and nothing of its body, and closes the connection. It never uses a connection that is waiting to be reused, nor leaves one there. It does not follow a redirect: the status of a redirect is judged like any other status (with the default range, a redirect passes). The request is not inspected. It is not a request of a client: it is not counted among the requests in progress on the server, and it adds nothing to the failures of the server that exclude it or to `tukuyomi_upstream_failures_total`.
- Time: the connection, the TLS handshake, the sending and the wait for the head must all be done within `timeout_ms` of the moment the check begins. A check begins when there is a place for it: at most 32 checks are made at once in the proxy, and at most 8 in one upstream (these are not settings); a check that has to wait begins later, and its time is counted from then. The next check of a server is due `interval_ms` after the start of the one before it, so a check that began late puts the later ones back too: when the places are all taken, or the proxy is busy, the time between two checks of a server is longer than `interval_ms`. A server has one check at a time, because `timeout_ms` is not above `interval_ms`. The first check of each server is made at a time between 0 and `interval_ms` after the proxy begins to listen, which the name of the upstream and the address, port and place of the server decide, so that the servers are not all checked at once; there are no checks before the proxy listens.
- Load: every check makes a new connection, and for an upstream with `tls` it makes a TLS handshake every time, so a check of such an upstream costs more CPU than a check of a plain one. The CPU that the checks use grows with the number of servers divided by `interval_ms`, and it is the CPU that the proxy also uses to accept requests and forward them. With many servers, or with `tls`, make `interval_ms` longer.
- `Host` when it is omitted: for an upstream with `tls`, the name that the server is verified for (the `server_name`, or else the name that the server is written with, or, for an IP address, the address; an IPv6 address is written in brackets), without a port. Otherwise, the address of the server and its port as `ip:port` (`[ip]:port` for IPv6): the name that a server is written with is not kept after name resolution, so a server that tells its sites apart by `Host` needs `host`.
- A check passes when the status of the answer is in `status`. Of the statuses below 200, a check can get 101 only: an answer of 100 or of 102 to 199 is read over, and the status of the answer that follows is the one that is judged (so a `status` of `[100, 199]` passes on a 101 alone). A check fails when the server cannot be reached or the TLS handshake fails (`connect`), the request cannot be sent, or the server takes the connection and closes or resets it without answering (`send`), the head of the answer does not come or is cut off (`head`), the head is not a valid one (`invalid`), the check takes more than `timeout_ms` (`timeout`), or the status is not in `status` (`status`). A check that fails because of the proxy itself (the proxy has no file descriptor or port left to make the connection) is neither a pass nor a failure: it changes nothing, not the last result either. Counting it would make every server unhealthy at once.
- A server is healthy when it has not been checked yet, and also from the start of the proxy until its first check. It becomes unhealthy after `fails` failed checks in a row, and healthy again after `passes` passed checks in a row. Only the checks decide this: a request that succeeds does not make an unhealthy server healthy, a request that fails does not make a server unhealthy (it counts for the exclusion of the server, see above), and clearing the failure counts of a server does not change what the checks found. No line is written to the log when the verdict changes: see `health` of the `servers` request of the control socket (below) and `tukuyomi_upstream_server_unhealthy` for it.
- An unhealthy server is chosen for no new request, as a drained one: this applies to a `backup` server too, and to the only server of an upstream, which is then not used (the proxy responds with 502 if no server can serve). Requests in progress on it, WebSocket tunnels, and connections waiting to be reused are not cut off. It is checked all the same, also while an operator has drained it, so the verdict is a recent one when the drain is taken away. `/readyz` does not depend on the checks.
- A server that is written twice in an upstream, or at the same address in more than one upstream, is checked once for each place where it is written: every one of them has its own verdict, and the backend is asked that many times.
- A check sends nothing but `Host` (and `Connection: close`). A backend that wants credentials answers 401 to it, and the check finds it unhealthy unless 401 is in `status`: write `[200, 401]`, for example, to take the answer as healthy. If `health` is written for an upstream that the admin screens are reached through without `managed` (see "Access from Outside" in the [admin reference](admin-reference.md)), the checks reach the listener of the admin process (`admin.listen`) too.
- A value that is not allowed is rejected with one of the following. When more than one setting key is wrong, the first of `path`, `host`, `interval_ms`, `timeout_ms`, `fails`, `passes`, and `status` is reported. A `null`, a value of the wrong type, and a setting key that is not in the table are not read as these: they are rejected as for any other setting key.
  - `an upstream health has no path`
  - `an upstream health path is malformed`
  - `an upstream health host is malformed`
  - `an upstream health interval_ms is out of range`
  - `an upstream health timeout_ms is out of range`
  - `an upstream health timeout_ms is above its interval_ms`
  - `an upstream health fails is out of range`
  - `an upstream health passes is out of range`
  - `an upstream health status is not a range of 100 to 599`
- An earlier build that does not know `health` rejects a configuration file or a version that has it, as having an unknown setting key. Be careful when you go back to an earlier build: remove it first. The records shipper also reads the configuration file, so before you write `health` in the configuration file, replace the records shipper with the same build as the proxy (see "Starting the Records Shipper" below).
- The state of each server is shown by `health` of the `servers` request of the control socket (below), the admin screens, and `tukuyomi_upstream_server_unhealthy` of `/metrics`.

An upstream's `sticky` is a cookie that brings a client back to the server that answered it before. An upstream without `sticky` sets no cookie. `"sticky": {}` is a `sticky` with every default. It can be written with any `balance`.

| Setting key | Meaning |
|---|---|
| `cookie` | The name of the cookie: 1 to 64 token characters of HTTP (letters, digits, and symbols such as `-`). If omitted, `tky_lb_` followed by the name of the upstream with its letters and digits kept (letters in lowercase) and every other character as `_`, without the `_` at its end, cut to 64 characters (the upstream `api-v1` has `tky_lb_api_v1`) |
| `ttl_ms` | How long a cookie lasts: 1000 ms to 2592000000 ms (30 days), in whole seconds. If omitted, 86400000 (1 day) |
| `path` | The `Path` of the cookie: it starts with `/` and is up to 256 characters of visible ASCII, with no `;` and no `,`. If omitted, `/` |
| `domain` | The `Domain` of the cookie: a lowercase name written as the `host` of a route, with no wildcard and no port. If omitted, the cookie has no `Domain`, and a browser sends it only to the host that set it |
| `same_site` | `lax`, `strict`, or `none` (lowercase). If omitted, `lax` |
| `http_only` | `true` or `false`. If omitted, `true` |

- Do not use a name that starts with `__Host-` or `__Secure-`. A browser keeps such a cookie only if it has `Secure` (and, for `__Host-`, `Path=/` and no `Domain`), so it drops the cookie when the listener is a plain one, and, for `__Host-`, when `domain` is written or `path` is not `/`.
- The value of the cookie is `v1.<identity>.<expiry>.<signature>`. It does not show where the servers are, and it cannot be made or changed by a client.
  - The identity is the first 16 bytes of a keyed hash (HMAC-SHA256) of the name of the upstream and of the address, port, and place among the servers at that address of the server (the same as for `hash` above), in base64url. It tells nothing about where the server is, and a cookie of another upstream does not fit. The order of the servers in the file, or in which a name resolves, does not change the identity of a server. If the name of an upstream changes, its servers get other identities, and the cookies that clients have stop fitting.
  - The expiry is a time in seconds since the epoch, taken from the clock of the host. A cookie expires at that second. If the clock is set back, a cookie lasts longer, until the proxy restarts.
  - The signature is the HMAC-SHA256 of the name of the cookie, the version, the identity, and the expiry, in base64url, and it is compared in constant time before anything else of the cookie is believed. The key is 32 random bytes that the proxy makes when it starts. The proxy does not start if it cannot make it. A reload (SIGHUP, a `reload` request on the control socket, or applying a version) does not change the key, so the cookies of clients stay good through a reload, for the servers that are the same. A restart makes a new key: the cookies from before are not used, and the next answer sets a new one. The key belongs to one proxy process, so a cookie that another proxy made does not fit either. When more than one proxy stands behind a load balancer, a cookie does not go from one proxy to another: the proxy that gets the request takes it for no cookie and sets its own. A client stays with its server only if the load balancer sends it to the same proxy each time.
- A request that comes with a cookie of the name that fits goes first to the server that the cookie names, if that server can be chosen: it is not drained, not excluded, not found unhealthy, and, if it is a `backup` server, no server that is not `backup` can be chosen. Otherwise the server is chosen as `balance` says. When the request is passed on to the next server after a failure, that server is chosen by weight as before (see above).
  - A cookie does not fit, and is the same as no cookie, when it is longer than 128 bytes, is not of the form above, is not version `v1`, was made for another name of the cookie or by another start of the proxy, has ended, or names a server that the upstream does not have. If a request has more than one cookie of the name, only the first is read.
  - A client that was sent to another server, because the server of its cookie could not be chosen, gets a cookie that names the server that answered, and stays there. It does not go back when the first server can be chosen again.
- The answer of a server of the upstream gets a `Set-Cookie` that names the server that answered, with the attributes below, only when the cookie that came with the request is no use as it is.
  - The request had no cookie that fits, or the cookie names another server than the one that answered (after a failure, that is the server that the request was passed on to).
  - The cookie has less than half of `ttl_ms` left, or it expires more than `ttl_ms` from now (`ttl_ms` was made shorter). The proxy sets it again with a lifetime of `ttl_ms` from now.
- A request with a good cookie gets no `Set-Cookie`. The conditions above are the same for the answer to a `HEAD` request, for a 304, and for the 101 of a WebSocket handshake: the `Set-Cookie` is set on them when a condition holds, and not otherwise. None is set on an answer that the proxy makes itself (404, 502, 503, a refused request, and so on). It is set after the edits of the route are made to the response, so a route cannot take it away.
- A `Set-Cookie` of a server that sets a cookie of the same name (the part before the first `=`, with its case) is taken out of every answer of an upstream with `sticky`, whether or not the proxy sets the cookie. This keeps two cookies of that name from being set, and keeps a server from choosing where a client goes next. The other `Set-Cookie` fields are passed on as they are. The cookie goes on to the server with the other `Cookie` fields of the request as the client sent it.
- The attributes are `Path`, `Max-Age` (the `ttl_ms` in seconds), `HttpOnly` (if `http_only` is `true`), `SameSite`, `Domain` (if written), and `Secure`. There is no `Expires`.
  - `Secure` is set when the listener that took the request ends TLS (a listener with `tls`), and not on a plain listener. There is no setting key for it. If TLS is ended in front of the proxy (by a load balancer, for example), the listener is a plain one for the proxy, and `Secure` is not set.
  - A browser does not keep a cookie with `SameSite=None` unless it is `Secure`, so with `same_site` `none` no cookie is set on a plain listener (and the `Set-Cookie` fields of that name from a server are taken out all the same).
  - If `path`, `domain`, `same_site`, or `http_only` is changed, the new attributes are used the next time the cookie is set (when less than half of the time is left, or the server is another). If `path` or `domain` is changed, a browser keeps the cookie with the old attributes until it ends, and may send two cookies of the same name. The first one is read; if it does not fit, the request is chosen as if it had none, and a new cookie is set.
- A client can get the cookie of the server it wants without a cookie: it sends requests without a cookie, and with `round_robin`, for example, the server that answers changes from request to request, until the server it wants answers. It cannot make a cookie of its own.
- No log line is written for a cookie that was read or set, and the records do not say whether a request had a cookie.
- No two upstreams can have the same cookie (written or made from the name: `api-v1` and `api_v1` have the same one). Routes of one host that lead to two upstreams with the same cookie would have each upstream take the cookie of the other for one that does not fit and set it again, so neither would hold a client.
- A value that is not allowed is rejected with one of the following. When more than one setting key is wrong, the first of `cookie`, `ttl_ms`, `path`, `domain`, and `same_site` is reported. A `null`, a value of the wrong type, and a setting key that is not in the table are not read as these: they are rejected as for any other setting key.
  - `an upstream sticky cookie is not a name of 1 to 64 token characters`
  - `an upstream sticky ttl_ms is not whole seconds from 1 s to 30 days`
  - `an upstream sticky path is malformed`
  - `an upstream sticky domain is malformed`
  - `an upstream sticky same_site is not lax, strict or none`
  - `two upstream groups have the same sticky cookie`
- An earlier build that does not know `sticky` rejects a configuration file or a version that has it, as having an unknown setting key. Be careful when you go back to an earlier build: remove it first. The records shipper also reads the configuration file, so before you write `sticky` in the configuration file, replace the records shipper with the same build as the proxy (see "Starting the Records Shipper" below).

Sending a small share of an upstream's requests to a server of a new version (a canary) needs no setting key of its own:

- Write the server of the new version in `servers` of the upstream that has the servers of the current version, with a `weight` that is small beside theirs, and apply the configuration.
- The share of the new server is its weight divided by the sum of the weights of the servers that can be chosen now. A weight override counts in place of the `weight`, and a `backup` server counts only while no server that is not `backup` can be chosen. With a current server of weight 19 and the new server of weight 1, the new server gets about 1 request in 20 (5%). While a current server is drained, unhealthy, or excluded, the share of the new server is greater.
- How closely the share follows the weights depends on `balance`.
  - With `round_robin` (and with no `balance`), the servers are chosen in turn in proportion to their weights.
  - With `hash`, a server has a share of the keys in proportion to its weight. It is a share of the keys and not of the requests: the requests of one key go to one server.
  - With `least_conn`, the server with the fewest requests in progress for its weight is chosen, so the weights alone do not fix the share: it also depends on how many requests are in progress on each server.
- To send the same client to the same server, use `hash` or `sticky`.
  - With `hash`, a key goes to the same server while the servers that can be chosen stay the same. When the new server cannot be chosen, its keys go to the other servers, and they come back when it can be chosen again. A request that is passed on to the next server after a failure is chosen by weight, and not by the key (see above). Raising the weight of the new server moves keys to it only, and the keys that it already has stay with it, because the score of a server does not depend on the weights of the other servers.
  - With `sticky`, a request whose cookie fits goes to the server that the cookie names, whatever the weights are, while that server can be chosen. The weights decide only where a client without such a cookie goes, and a change of weight does not move a client that has one.
- To change the share while the proxy runs, override the weight of the new server (see "Control Socket" below). The override stays through reloads, also when the `weight` of the configuration changes, until it is removed or the proxy restarts. To stop sending requests to the new server, drain it, because a weight cannot be below 1. A reload that takes the server out of the configuration drops its drain and its weight override.
- The failures of the new server are counted, and it is excluded after `max_fails` failures within `fail_timeout_ms`, as any other server of the upstream is (not with a `max_fails` of 0). The health check of the upstream checks it too, and an unhealthy server is not chosen. A server that was added is healthy until its first check, so it can take requests before it.
- A status code that the new server returns (500, for example) is not a failure (see above), so the proxy does not take the server out of use for answering with errors. The request log has `upstream`, `server`, and `status` for each request (see "Request Log (`request`)" under "Logs" below), and counting its lines by `server` shows how the new server is doing.
- The new server is in the same upstream, which has one `engine`, so the generation of that engine (its mode and its bypass routes included) inspects a request in the same way whichever server it goes to.

A route is `{"host"?, "path"?, "path_regex"?, "priority"?, "upstream", "access"?, "rewrite"?, "stream"?, "max_body"?, "records"?, "capture"?, "inspect_response"?}`.

| Setting key | Meaning |
|---|---|
| `host` | A lowercase name, optionally with `:port` (up to 253 bytes including `*.` and the port). If a port is written, it matches only that port; if not, any port. If it starts with `*.`, it matches one or more labels before the name |
| `path` | A path of 1 to 255 bytes that starts with `/`. If it ends with `/`, it matches every path that starts with it; otherwise it matches only that path. The allowed bytes are letters and digits, and `-._~!$&'()*+,=:@/%`, and `%` must be followed by two hexadecimal digits. A form that can be read in more than one way (see "Notes on using `access`" below) cannot be written |
| `path_regex` | A regular expression for the path, written in place of `path` (a route cannot have both). It is 1 to 255 bytes of ASCII characters other than spaces and control characters (`0x21` to `0x7e`), and at most 32 routes can have one (see "Path Regular Expressions and `priority`" below) |
| `priority` | A whole number from -1000 to 1000. If omitted, 0. Of the routes that match, the one with the smaller number is chosen, after the host and before the path (see "Path Regular Expressions and `priority`" below) |
| `upstream` | The name of an upstream |
| `access` | `{"deny_cidrs"?, "allow_cidrs"?, "deny_countries"?, "allow_countries"?}`. Up to 256 networks per list, and up to 256 countries per list (see `access` in "Access Control and Rate Limits" below) |
| `rewrite` | Rewrites the request sent to the upstream and the response returned (see below) |
| `stream` | `{"idle_ms", "total_ms", "websocket"}`. Write all three (see "Streaming Responses and WebSocket (`stream`)" below) |
| `max_body` | The body limit for that route. It is at most `proxy.max_body`, so it can only lower the limit. If 0, no body is accepted |
| `records` | How logs are kept for that route's requests: one of `best_effort`, `required`, and `security`. If omitted, it follows `records.keep` (see "How Logs Are Kept (`keep` and the `records` of a Route)" under "Logs" below) |
| `capture` | Whether the requests that a rule blocked, or would have blocked in detect-only mode, are copied to the capture files: `off` or `judged`. If omitted, it follows `capture.requests`. `judged` needs the setting key `capture` in the configuration file (see "Request Capture" below) |
| `inspect_response` | Whether the responses of the upstream are inspected before they are sent: `off`, `block`, or `detect`. If omitted, `off`. It needs `kernel.response_queue` of 1 or more, and the engine `coraza`, and a route cannot have it together with `stream` (see "Response Inspection" below) |

- A route compares the request's `Host`, and the request target up to the first `?`, as the bytes received.
  - Nothing is decoded or normalized. The path is case-sensitive.
  - The host is case-insensitive, and one trailing `.` is removed from the name.
- Two routes with the same `host` and `path` (or the same `host` and `path_regex`) cannot be written, whatever their `priority`. A `path` and a `path_regex` with the same text are different routes.
- A request target with a path that can be read in more than one way (the forms listed in "Notes on using `access`" below) does not match a route that has `path` or `path_regex`. It goes to a host-only route or to the default upstream.
- When several routes match, the most specific one is used.
  - The host is compared first: a name before a wildcard, a longer wildcard before a shorter one, a route with a port before one without, and a route with a host before one without.
  - Then `priority`: the smaller number first.
  - Then the path: a route for exactly that path before a route with a `path_regex`, a route with a `path_regex` before a prefix, a longer prefix before a shorter one, and a route with a path before one without.
  - Of two routes with a `path_regex` that are equal in all of these, the one written first is used.
- The default upstream has no `access`, `rewrite`, `stream`, `max_body`, `records`, `capture`, or `inspect_response`. The log of a request that goes to the default upstream follows `records.keep`, and whether it is copied follows `capture.requests`.
- Before a route is chosen, the proxy handles the admin route, applies the global `access`, `reputation`, and `rate_limit` and the host policies, and checks `Host` on TLS connections (see "Order of Request Checks" under "Access Control and Rate Limits" below).
- After a route is chosen, and before reading the body or inspecting, the proxy responds as follows.
  - No route matches and there is no default upstream: 404
  - A client refused by `access`: 403
  - `Content-Length` exceeds the route's `max_body`: 413
- `access`: A client is refused if its address (see "Client Address" below) is in `deny_cidrs`, or if its country is in `deny_countries`. It is also refused if `allow_cidrs` is not empty and the client is not in it, or if `allow_countries` is not empty and its country is not in it. If both `allow_cidrs` and `allow_countries` are written, only a client that is in both passes. The country is looked up in the country database of the global `geo`, so a country list requires `geo` (see `geo` in "Access Control and Rate Limits" below).

Path Regular Expressions and `priority`:

- `path_regex` is a regular expression in the syntax of the Rust `regex` crate. It is matched against the request target up to the first `?`, as the bytes received. Nothing is decoded or normalized, as for `path`.
- When the configuration is read, the expression is built into a complete DFA (a table that is looked up once for each byte). An expression whose DFA would grow too large is rejected then (the limits are given below). So matching takes time in proportion to the length of the path, whatever the expression is, and no expression or path can make it slow.
- It matches if it matches anywhere in the path. Write `^` and `$` where you mean the start and the end of the path. `$` ties the end of the expression to the end of the path: `^/api$` matches `/api` but not `/api/`. To match both, write `^/api/?$`.
- It is case-sensitive. `(?i)` at the start of the expression makes it ignore the case of ASCII letters, and the other flags of the crate can be written.
- Unicode is turned off, and a path is matched as bytes. `\w`, `\d`, `\s`, and `\b` match ASCII only. The flag that turns Unicode on (`(?u)`, in any form) and the classes of Unicode (`\p{L}`, `\P{L}`) are rejected, by the proxy and by the records shipper alike. To match a space, a control character, or a byte that is not ASCII, write it as `\xNN`.
- The syntax of the crate differs in details from other regular expression syntaxes, such as Go's RE2. Look-around and backreferences cannot be written. For the syntax, see the documentation of the `regex` crate.
- A route whose `path_regex` is not 1 to 255 bytes, has a character that is not allowed, or is not a valid regular expression is rejected, with `a route path regex is not 1 to 255 bytes`, `a route path regex has a character that is not allowed`, or `a route path regex is not a valid regular expression`.
- An expression is rejected with `a route path regex is too large` if its NFA is over 64 KiB, or if its DFA, or the work to build it, is over 256 KiB. These forms tend to grow and may be rejected: large counted repetitions (`[^/]{1,255}\.php` is rejected), nested repetitions, and an expression that tells the last several bytes of the path apart after an unbounded loop (`[ab]*a[ab]{13}c`). Expressions that are anchored with `^` and have small repetition counts, such as `^/api/v[0-9]+/(users|orders|items)/[0-9]{1,12}(/[a-z_]{1,32})?$`, are far within the limits. If an expression is rejected, anchor it with `^` and make the repetition counts smaller.
- At most 32 routes can have a `path_regex` (`routes has more than 32 entries with a path regex`). Each request is matched against every route that has a `path_regex` and whose `host` matches, so the time to choose the route grows with the number of those routes and the length of the path. Building the DFAs takes time when the configuration is read (at start, at a reload, and when the admin process checks or applies a version): up to about a second for 32 expressions that are near the limits or are rejected.
- A route with a `path_regex` cannot have `access` (`a route with a path regex has an access list`; an `access` that turns nobody away is the same as none, and can be written) or a `rewrite.path` (`a rewrite path is set on a route with a path regex`). The rest of `rewrite` can be written.
- A route with both `path` and `path_regex` is rejected (`a route has both a path and a path regex`). A `priority` outside -1000 to 1000 is rejected (`a route priority is not -1000 to 1000`).
- `priority` is compared after the host. A route without a `host` does not take a request away from a route with a `host`, whatever the priority.
- An earlier build that does not know `path_regex` and `priority` rejects a configuration file or a version that has them, as having an unknown setting key. Be careful when you go back to an earlier build: remove them first. The records shipper also reads the configuration file, so before you write them in the configuration file, replace the records shipper with the same build as the proxy (see "Starting the Records Shipper" below).

Notes on using `access`:

- A route is chosen by the bytes received, but the application behind the upstream may read a different spelling as the same path (for example, reading `/priv%61te/x` as `/private/x`). So while any route has `access`, a request must pass the `access` of every route that the request could be mistaken for. An `access` that has only country lists also counts as `access`. The same holds for the following rules.
- While any route has `access`, the following requests get 403 when the client is outside the `access` of any route whose `Host` matches (including routes that have no host).
  - A request target whose path (before `?`) can be read in more than one way. This is a target that contains `\`, `;`, `//`, a segment of `.` or `..`, or `%2e`, `%2f`, `%5c`, `%00`, or `%25` (in either case), or a target in which replacing an escape produces another escape (such as `%2%65`)
  - An unreadable `Host` (all routes are covered)
- The path of a route that has `access` is written in the canonical form: escapes in uppercase, and bytes that can be written literally are not escaped.
- If any route has `access`, no route can have a port in `host`.
- When the proxy looks for the routes that a request could be mistaken for, it also checks the request path with a trailing `/` added, or, for a path that ends in `/`, with that one `/` removed. So a restriction on the exact-match route `/admin` also applies to `/admin/`. This is not done when the route chosen for the request is for exactly its path: if you write both `/admin` and `/admin/`, only the `access` of each route applies to its own path.
- The path is case-sensitive, so for an upstream that ignores case, the restriction applies only to the spelling that was written.
- The routes that the request could be mistaken for are those that would be chosen by the ranks above, and those that would be chosen by the host and the path alone, as if no route had a `path_regex` or a `priority`. The consequences are as follows.
  - A request that goes to a route with a `path_regex` must also pass the `access` of the route that would have been chosen without `path_regex` and `priority`. So a `path_regex` cannot make a route that anyone may use inside a prefix that has `access`. For example, with `{"path": "/admin/", "access": {"allow_cidrs": ["192.0.2.0/24"], ...}}` and `{"path_regex": "^/admin/status$", ...}`, a request for `/admin/status` is sent to the second route, but a client outside `192.0.2.0/24` is still refused. To let anyone use it, give it a path outside `/admin/`.
  - If a broad route (such as `/`) has `access` and a smaller `priority` than a route inside it (such as `/public/`), a request for `/public/x` is sent to the broad route, because it is chosen first. The `access` of both routes applies to the request.
  - The path with a `/` added or removed is not looked up when the route chosen for the path as received is for exactly that path (see above). When another route is chosen by its `priority` or its `path_regex`, the exception does not apply. For example, if `/admin` (exact) and `/admin/` (prefix, with `access`) are written together with a `path_regex` route that has a smaller `priority` and matches `/admin` but not `/admin/` (such as `^/admin$`), a request for `/admin` must also pass the `access` of `/admin/`. Whether it does depends on the expression: `^/admin` matches `/admin/` too, and then the `access` of `/admin/` is not asked for `/admin`. Because the exception does not apply, more requests may be refused, but never fewer.

`rewrite` is `{"host"?, "path"?, "query"?, "request_headers"?, "response_headers"?}`.

- `host`: The `Host` sent to the upstream. It has the same form as the route's `host`, and a wildcard cannot be written.
- `path`: Replaces the route's path. It can be written only for a route that has `path`. If the route's path ends with `/`, the rest of the request target after it (including the query) is appended unchanged to the new path. The new path also ends with `/`. Otherwise the path is replaced and the query is kept.
- `query`: `{"remove"?, "remove_prefixes"?, "set"?, "add"?}`. Name comparison ignores ASCII case. An item whose name is followed by `[` (such as `debug[]`) is treated as the same name.
- `request_headers`, `response_headers`: `{"remove"?, "set"?, "add"?}`. `remove` is a list of names, and `set` and `add` are lists of `{"name", "value"}`. `set` removes every header with that name and adds one, and `add` appends one after any existing ones.
- The query, the request headers, and the response headers can each have up to 32 items.
- The following cannot be written in request headers.
  - A name that contains `_`
  - Hop-by-hop headers (`Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`, and so on)
  - Headers that carry the client address (`X-Forwarded-For`, `X-Forwarded-Proto`, `X-Real-IP`, `Forwarded`, and so on)
  - `Host`, `X-Forwarded-Host`, `X-Request-ID`
  - Headers that carry the length and type of the body (`Content-Length`, `Content-Type`, `Content-Encoding`)
- In response headers, hop-by-hop headers, `Set-Cookie`, `X-Request-ID`, and headers that carry the length, type and range of the body (`Content-Length`, `Content-Type`, `Content-Encoding`, `Content-Range`) cannot be written. Responses that the proxy generates itself are not rewritten.
- Writing `X-WAF-Hit` or `X-WAF-RuleIDs` in the response headers has no effect (see "WAF Detection Headers" below).
- Rewriting goes in this order: the request headers, `Host`, and the request target (the path, then the query). `X-Forwarded-Host` is built before that, from the `Host` that the client sent.
- Rewriting is done only once, after a route is chosen and the request is inspected. So write the WAF rules and exclusions, the bypass routes, and `access` against the public-side path and `Host` (before rewriting). The host policies, and so the settings in them, are also chosen by the `Host` before rewriting. Even when two public-side prefixes are rewritten to the same internal path, a rule aimed at one public-side path does not apply to the other.
- `query` does not rewrite the parameters in a form body.
- A request that cannot be rewritten (the new request target is too long, for example) is not sent to the upstream, and is not counted as a server failure either.

#### Streaming Responses and WebSocket (`stream`)

- `total_ms` (1 ms to 24 hours): After the response header section, the connection continues for at least this long. A WebSocket tunnel always ends `total_ms` after the 101 (after the 200 on HTTP/2 and HTTP/3).
- `idle_ms` (1 ms to `total_ms`): How long the upstream may send nothing
- `websocket`: Whether to let WebSocket handshakes through
- The response of a route that has `stream` is the last response on that connection (not the 200 of a tunnel on HTTP/2 and HTTP/3, and not the answer to an extended CONNECT that is not a 101: see below). The connection ends at the later of the original end (`conn_total_ms` from `accept`) and `total_ms` after the response header section. Even if `total_ms` is shorter than the connection's remaining time, the response is not cut off at that point.
- The GET of a WebSocket handshake is inspected like other requests (it is not inspected on a bypass route). The WebSocket frames after the 101 are not inspected, only relayed.
- Before the handshake, the proxy reserves the budget for the tunnel (16 KiB). If it cannot, it responds with 503 without sending anything.
- A tunnel ends in these cases.
  - Both directions have ended
  - The upstream sends nothing for `idle_ms`, or a write to either side makes no progress for `response_idle_ms` (while both directions are open, the client may send nothing)
  - The other direction does not end within `idle_ms` after one direction has ended (the tunnel ends however much traffic there is in the meantime)
  - `total_ms` has passed since the 101 (since the 200 on HTTP/2 and HTTP/3)
  - A read or write failed, the upstream connection cannot be taken over, or the 101 cannot be sent to the client
  - The connection was cut off by a stop (a tunnel on HTTP/2 or HTTP/3 is also cut off when its connection ends while the tunnel is running: see below)
- An `Upgrade` request to a route that does not let WebSocket through (this includes `Upgrade: h2c`) does not become a tunnel. The proxy forwards it as an ordinary request without `Upgrade`, and closes the connection after the response. If the upstream returns a 101 that was not asked for, the proxy responds with 502.
- A `CONNECT` that is not an extended CONNECT is refused with 400.
- On an HTTP/2 or HTTP/3 connection, a WebSocket is opened with an extended CONNECT (`:method` `CONNECT` and `:protocol` `websocket`, with `:scheme`, `:path` and `:authority`). A browser does this on an HTTP/2 connection that it already has to the host, and otherwise it opens the WebSocket on a connection of HTTP/1.1. A client that supports WebSocket over HTTP/3 does the same there, because the proxy tells it that it accepts an extended CONNECT. The proxy turns it into the handshake of HTTP/1.1 for the upstream.
  - `websocket` is the only `:protocol` that is accepted (the case of the letters does not matter). A `CONNECT` with another `:protocol` is refused with 501 (`protocol not supported`), or with 400 if the `:protocol` is empty or is not a token.
  - The route has to let a WebSocket through (`websocket` `true`). If the route has no `stream` or has `websocket` `false`, or the request goes to the admin process, the proxy refuses with 400. Once the proxy has begun to stop, no tunnel starts: a request that is inspected gets the 503 that every request gets then, and one that is not inspected gets 400. It does not send the request on as an ordinary request without the handshake, as it does for HTTP/1.1, because a 2xx answer to a `CONNECT` opens a tunnel.
  - The inspection gets the `GET` of a handshake of HTTP/1.1 (`Upgrade: websocket`, `Connection: Upgrade`, and the fields that the client sent), with `proto` `HTTP/2.0` (`HTTP/3.0` on HTTP/3), so the rules decide as they do for a handshake of HTTP/1.1. A client of HTTP/2 or HTTP/3 sends no `Sec-WebSocket-Key` or `Sec-WebSocket-Accept`, and the inspection gets none (one that a client sends all the same is dropped).
  - The upstream is sent a handshake of HTTP/1.1. The proxy makes the `Sec-WebSocket-Key` itself (16 random bytes in base64) once for the request, so every server that the request is tried on gets the same one. It checks the `Sec-WebSocket-Accept` of the 101: there must be one line that is the base64 of the SHA-1 of the key and the GUID of RFC 6455. If it is missing, is repeated, or is another, the proxy responds with 502. `Sec-WebSocket-Version`, `Sec-WebSocket-Protocol`, `Sec-WebSocket-Extensions` and `Origin` that the client sent go on to the upstream, and the proxy does not check the protocol and the extensions that the upstream chooses against what the client offered (the client does).
  - An answer of the upstream that is a 2xx other than the 101 (a 200 or a 204, for example) is refused with 502. Nothing but the checked 101 gives the client a 2xx: a rule that blocks with a status of 200 to 299 gets no such answer to the client either, the proxy resets the stream, and the `request` log has one line with the status of the rule. An answer that is not a 2xx (a 401 or a 403, for example) goes to the client as an answer to any request, and it does not end the connection as the response of a route with `stream` does.
  - The client gets a 200 in place of the 101: without `Connection`, `Upgrade`, `Sec-WebSocket-Accept` and a length, and with the `Sec-WebSocket-Protocol` and `Sec-WebSocket-Extensions` of the upstream. Retries on another server, `drain`, `sticky` and `hash` are as for HTTP/1.1, and the `Set-Cookie` of `sticky` is on the 200. The 200 also has the WAF detection headers when they apply (see "WAF Detection Headers" below).
  - The `request` log has `method` `GET` (the request as it was inspected and sent), `status` 200 and `proto` `h2` (`h3` on HTTP/3). The `tunnel` log is the same as for HTTP/1.1.
  - On HTTP/2, a tunnel is a stream of its connection. The proxy does not send `GOAWAY` because of a tunnel (a browser puts other requests on the connection), and while a tunnel is open the connection is not ended for being idle (`keepalive_timeout_ms`, `lingering_timeout_ms`). When the 200 is sent, the end of the connection is put off to `total_ms` as for the response of a route with `stream`. Up to `max_streams` tunnels can be open on one connection. Each has a connection of its own to the upstream and 16 KiB of the budget, as before, and none counts in `max_conns`. What the stream of a tunnel holds outside the budget is estimated at 40 KiB at most (not measured), which is within what the limit of `http2` above allows for a stream.
  - On HTTP/2, the client ends its side of a tunnel with the end of the stream (`END_STREAM`). A `RST_STREAM` with `NO_ERROR` or `CANCEL` is read as the same end of the client's side, but the writes to the client fail after it, so the `end` of the `tunnel` log may be `error` (the upstream sends something or closes) or `idle` (the upstream stays silent) rather than `closed`. When the proxy ends a tunnel, whatever the reason, the client may see the end of the stream and a `RST_STREAM` with `NO_ERROR`, and the proxy cannot send `CANCEL`. Neither has been tried with a client that does it; they are what the code reads.
  - On HTTP/2, if the connection ends while a tunnel is running, whatever the reason (the client closes the connection, an HTTP/2 error, `conn_total_ms`, and so on), the connection cuts the tunnel off, so the `end` of its `tunnel` log is `stop`. On HTTP/1.1 the same events give `closed` or `error`. If the client ends or resets the stream of the tunnel before the connection ends, the `end` is as in the paragraph above on `RST_STREAM`: `closed` when it ends the stream, and `error` or `idle` when it resets it.
  - On HTTP/2, a `CONNECT` that has a `Content-Length` other than 0 is not accepted by the HTTP/2 implementation of the proxy: it resets the stream and ends the whole connection, before the request reaches the rules. This is so for any `CONNECT`.
  - On HTTP/3, a tunnel is counted as an open request as well. The proxy does not send `GOAWAY` because of a tunnel, and while a tunnel is open the connection is not ended for being idle (`keepalive_timeout_ms`). When the 200 is sent, the end of the connection is put off to `total_ms` as for the response of a route with `stream`. A connection that is closing for another reason (`keepalive_requests`, a reload, a stop) gets `GOAWAY` as usual. Its tunnels go on until they end (at a stop, until `stop_wait_ms`). Up to `max_streams` tunnels can be open on one connection. Each has a connection of its own to the upstream and 16 KiB of the budget, and none counts in `max_conns`. While the upstream is slow to take what the client sends, the bytes stay in the receive window of the connection, and a few such tunnels can fill it, so that the other requests on that connection wait. Only that client's connection is affected.
  - On HTTP/3, a `CONNECT` that has a `Content-Length` other than 0 is refused with 400 on that stream only, and the connection goes on. On both HTTP/2 and HTTP/3, a `Content-Length: 0` is accepted, and the handshake sent to the upstream carries it.
  - On HTTP/3, the client ends its side of a tunnel with the end of the stream (FIN). A reset of the stream (RESET_STREAM, or the client stopping what the proxy sends) ends the tunnel with `error`. The `end` of the `tunnel` log is `closed` when the client ends its stream and the upstream ends its side, and `error` when the client resets it. When the upstream ends its side first, the proxy ends its response and waits for the client to end its stream, for at most `idle_ms` (the `end` is `idle` if it does not). When the proxy ends a tunnel with `idle`, `total` or `error` and has not ended its response yet, it resets the stream of its response, so that the client does not take the end for a clean one. If the upstream closed first, the response was ended already, and it stays ended. If the client ends its stream and then stops reading while the upstream stays silent, the proxy notices only when `idle_ms` ends the tunnel.
  - On HTTP/3, if the connection ends while a tunnel is running, whatever the reason (the client closes the connection, `idle_timeout_ms`, `conn_total_ms`, a stop), the `end` of its `tunnel` log is `stop`, or `error` if the tunnel notices first that its stream is lost.
  - On HTTP/3, if the client sends a frame that a tunnel does not allow (a second `HEADERS` frame, for example), the proxy closes the connection, and every request on it ends. The `reason` of the `connection` log is `h3 protocol error`. A DATA frame with no payload, and a frame of a type that the proxy does not know, are read and discarded. Together with their frame headers, they count toward `max_header_list` for the whole life of the stream (as they do for any request), and the connection is closed when they exceed it.

### Client Address

- For a request from a peer that is in `trusted_proxies`, the proxy reads its `X-Forwarded-For` lines as one list, from right to left.
  - It skips the addresses of trusted proxies and takes the first address that is not a trusted proxy as the client.
  - If all are trusted proxies, the leftmost is the client.
  - If there is an item that is not an IP literal, it stops reading there and takes the peer as the client.
- For a request from a peer that is not trusted, the peer is the client. Claims such as its `X-Forwarded-For` are discarded.
- Even for a trusted peer, if the request has no `X-Forwarded-For` line, the peer is the client.
- On a listener with `proxy_protocol`, the peer is the source address in the PROXY protocol header, or the address that the connection came from if the header has no address. The rules above apply to that peer: `trusted_proxies` is checked against it, and the last item of the `X-Forwarded-For` that the upstream gets is it. For a client behind a CDN and a load balancer that sends the header, write the networks of the CDN in `trusted_proxies`, so that the `X-Forwarded-For` of the CDN is read.
- On an HTTP/3 connection, the peer address of a request is the address that the client is using when the proxy takes the stream of the request. A client can move to another address during one connection, so the `client` of the requests on one connection can differ. The `client` of the `connection` log is the address at the start of the connection.
- This client address is used for inspection, the global `access`, `rate_limit`, `reputation`, the country lookup, route `access`, the key of an upstream whose `balance` is `hash` and `hash_policy` is `client_ip`, and logs.

The following headers are added to the request sent to the upstream.

| Header | Content |
|---|---|
| `X-Forwarded-For` | From a trusted peer: the received line with the peer's address added. Otherwise: only the peer's address |
| `X-Forwarded-Proto` | If a trusted peer sent exactly `http` or `https`, that value. Otherwise: the listener's scheme (`https` for a TLS listener, `http` for the others) |
| `X-Forwarded-Host` | The `Host` that the client wrote (whatever the peer) |
| `X-Request-ID` | The request ID (`id` in "Logs" below). One that the client sent is discarded and replaced, whatever the peer |

### `kernel`

Settings for the inspection kernel and the inspector processes. Every time is in the range 1 ms to 3600 s.

There is one inspection kernel for each engine that has started. `slots`, `wait_queue`, `records`, `restarts`, and `restart_window_ms` apply to each engine's inspection kernel separately, with the same value. For example, `slots` is the number of requests that one engine inspects at the same time.

| Setting key | Range | Meaning |
|---|---|---|
| `inspector` | Absolute path | The executable of the Coraza inspector process. This setting key is required, even on a host that uses only ModSecurity generations |
| `engines` | Optional. In the form `{"modsecurity": {"inspector": <absolute-path>}}`; the setting keys at both levels are required. The path is up to 4095 bytes | The executable of the ModSecurity inspector process. It starts when this setting key is present and a `modsecurity` generation is chosen (whether or not an upstream uses it). If omitted, a `modsecurity` generation is rejected at import and at choosing, with `kernel.engines has no inspector for the engine of the generation`. At start, `modsecurity` that is neither the default engine nor an upstream engine does not start even if a generation is chosen, and no line is written. A configuration that makes the default engine or an upstream engine `modsecurity` is rejected if this is omitted (`kernel.engines has no inspector for kernel.default_engine`, `kernel.engines has no inspector for the engine of an upstream`) |
| `default_engine` | Optional. `coraza` or `modsecurity` (lowercase). If omitted, `coraza` | The engine used when an upstream's `engine` is omitted or when `rules import` is run without `--engine`, and the engine that inspects the admin route when `managed` is present (see "Choosing the Inspection Engine" below). Setting it to `modsecurity` requires `engines`. Any other name is rejected with `kernel.default_engine is not coraza or modsecurity`. `null` cannot be written. It cannot change while running (see "SIGHUP (Configuration Reload)" above) |
| `tmp_root` | Absolute path, up to 3840 bytes | The parent directory in which a work directory is created at each start. It must be a directory that is not a symbolic link, owned by the proxy's OS user, with no permissions for the group and other users, and without setgid |
| `gomaxprocs` | 1 to 65535 | The inspector process's `GOMAXPROCS`. The ModSecurity inspector process runs in one thread and does not use it (it only returns the received value in the first message) |
| `gomemlimit` | 1 to 9223372036854775807 (bytes) | The inspector process's `GOMEMLIMIT`. The ModSecurity inspector process does not use it (it only returns the received value in the first message, and it is not a memory limit) |
| `slots` | 1 to 4 | The number of requests inspected at the same time |
| `wait_queue` | 1 or more, at most `max_conns` | The number of requests waiting for an inspection slot. For each engine, the proxy lets at most this many requests be in inspection or waiting at the same time, and a request beyond that gets 503 (`no inspection permit` in the `reason` of its log line). When the admin screens first load through the proxy, they request about 50 files at once over one HTTP/2 or HTTP/3 connection, so a smaller value can make some of them fail with 503 (the example uses 62) |
| `response_queue` | 0 to 4096, at most `max_conns`. If omitted, 0 | The number of responses that can be in inspection, or waiting for it, at the same time for each engine (see "Response Inspection" below). It is separate from `wait_queue`, so a response never takes the place of a request. A request of a route with `inspect_response` takes its place before it goes to the upstream, so this is also the number of such requests that can be under way at once. A route with `inspect_response` other than `off` is rejected while it is 0. It cannot change while running |
| `records` | At least `slots + wait_queue + response_queue` | The number of request records held at the same time (the records of responses are included). This is a different setting key from the top-level `records` (the log files) |
| `discard_limit` | Less than the maximum value of `u32` | The number of responses that may be discarded in one run of an inspector process. Beyond it, it is treated as a connection error |
| `tick_ms` | Up to 1 s, and at most any other time | The longest wait in one step |
| `hello_wait_ms` | | The time from the start of the inspector process to the first message (HELLO) |
| `frame_io_ms` | | The time to write one frame, and to read after the first byte is received |
| `verdict_wait_ms` | | The time until the inspector process returns a verdict |
| `wait_deadline_ms` | | The time until a request is handed to the inspector process |
| `closed_wait_ms` | | The time from closing a request until the notice that it is closed |
| `stop_after_ms` | | The inspector process is stopped if the inspection slot is still not returned this long after the proxy stopped waiting for the verdict (`verdict_wait_ms` passed) or told the inspector process that inspection ended |
| `drain_wait_ms` | | The time from the instruction to end until the inspector process's end notice (BYE) |
| `exit_wait_ms` | | After the end notice, the time to wait for the inspector process to exit by itself |
| `kill_grace_ms` | | After SIGKILL, the time until the exit is confirmed |
| `restarts` | 0 to 1000 | The number of restarts allowed within `restart_window_ms`. If 0, the inspector process is not restarted |
| `restart_window_ms` | | The window in which the number of restarts is counted |

- Inspector process restarts are limited in number within the window. When the limit is reached, no restart happens until the number of restarts in the window falls below the limit, and requests that wait in the meantime get 503.
- A cause that would make every restart fail, such as an error in the rules, does not lead to a restart. If any engine's inspection kernel stops, the proxy stops too, even when that engine has been given no requests (`stop: the kernel failed`).

### `rules.store`

- Write `{"kind": "file", "dir"}`. For now, `kind` can only be `file`.
- `dir` is an absolute path of up to 3840 bytes. It must be a directory that is not a symbolic link, owned by the proxy's OS user, with no permissions for the group and other users.

### `acme`

Without `managed`, write it only when a certificate has `acme`. With `managed`, see "Overall Structure" above. When you write it, include all the setting keys.

| Setting key | Range | Meaning |
|---|---|---|
| `directory_url` | A URL that starts with `https://`, up to 2048 bytes | The ACME directory of the CA |
| `contact_email` | Up to 254 bytes | The contact passed to the CA. Only the format is checked |
| `account_key_file` | Absolute path | The ACME account key. If it does not exist, the command creates it (0600) |
| `challenge_dir` | Absolute path | The directory in which the challenge files are placed |
| `ca_file` | Absolute path | The root certificates for verifying the CA's server certificate (the same form as an upstream's `ca_file`; 1 to 100 certificates) |
| `timeout_ms` | 1 ms to 600 s | The timeout of the whole command |

- `account_key_file`, `ca_file`, and the `cert_file` and `key_file` of every certificate that has `acme` (including the admin route's certificate) must all be different files. The `cert_file` and `key_file` of certificates without `acme` must also differ from all of these.
- Do not place these files, or the `cert_file` and `key_file` of other certificates, directly under `challenge_dir` (see "Placement Notes" below).
- `challenge_dir` and the rules store, `records.dir`, `capture.dir`, the admin store (`admin.store.dir`), the control socket's directory, the managed store, the reputation store (`reputation_store.dir`), and the directory of the notifications (`notifications.dir`) cannot be the same directory, and none of them can be inside another. This also applies without `managed`. Overlaps are compared by the path as written, so do not use symbolic links (see "Relations Between Values" below).
- With `managed`, `account_key_file` and `ca_file` cannot be placed inside the managed store.
- At least one normal listener or redirect listener is needed, because the CA fetches the challenge over plaintext HTTP.

### `status`

Write it only when you want a monitoring listener (see "Monitoring" below). If omitted, there is no monitoring listener.

| Setting key | Range | Meaning |
|---|---|---|
| `listen` | A loopback IP (`127.0.0.0/8` or `::1`) and a port (0 is not allowed) | The address of the monitoring listener |

- Its responses are not authenticated, so use it from a monitoring program on the same host. The form `::ffff:127.0.0.1` is not regarded as loopback.
- It cannot overlap a listener (`proxy.listeners`) (the same rule as between listeners; `0.0.0.0` or `::` with the same port also overlaps).
- An upstream server cannot have this address, whether as written or after name resolution. It is rejected, just as a listener's address is.
- It is not counted in the number of listeners (1 to 8), nor in "at least one normal or TLS listener".
- The notification process reads `GET /readyz` and `GET /metrics` of this listener every 10 seconds (see "Notifications" under "Monitoring" below). `notifications` cannot be written without `status`.

### `admin`

Settings for the admin process (`tukuyomi-proxy admin`). It is optional. If it is omitted, there is no admin process and the proxy does not create a control socket.

```text
{"listen", "control", "store", "origin", "trusted_proxies", "mfa", "session_idle_ms", "session_total_ms", "crs_dir"?, "acme_socket"?, "reputation_socket"?, "route"?}
```

- The proxy and the admin process read the same configuration file. The proxy uses `listen`, `control`, and `route`, and only checks the values of the other setting keys, so that the proxy and the admin process both accept, or both reject, the same file. For the meaning and ranges of the other setting keys, see the [admin reference](admin-reference.md).

| Setting key | Range | Meaning |
|---|---|---|
| `listen` | A loopback IP (`127.0.0.0/8` or `::1`) and a port (0 is not allowed) | The address of the admin process's listener. The form `::ffff:127.0.0.1` is not regarded as loopback. It cannot overlap a listener (`proxy.listeners`) or the monitoring listener (the same rule as between listeners). Without `managed`, an upstream server can have this address. In a managed configuration version, it cannot |
| `control` | Absolute path, up to 107 bytes | The path of the control socket over which the admin process sends requests to the proxy (below) |
| `acme_socket` | Absolute path, up to 107 bytes. Optional | The socket of the unit that runs `acme serve`. The admin process asks it to issue the certificates of a version of the managed store before the version is applied (see "ACME Sites" below). Without it, the admin screen has no button for it and shows the command to run. Only the admin process reads it; the proxy only checks it |
| `reputation_socket` | Absolute path, up to 107 bytes. Optional | The socket of the unit that runs `reputation serve`. The admin process asks it to fetch the list for IP reputation and to import a list (see "From the Admin Screen" under "IP Reputation"). Without it, the admin screen has no button for it. Only the admin process reads it; the proxy only checks it |
| `route` | `{"host", "certificate", "access"}` | The admin route (below). Required in a configuration file with `managed`, and not allowed in one without `managed` |

- `acme_socket` and `reputation_socket` are not the control socket or each other, and are not inside any of the working directories of the configuration or a file that another part keeps (see "Relations Between Values" below). They are made by the socket units of systemd, not by the proxy. The proxy refuses a reload that changes `admin`: change them with a restart of the proxy and of the admin process. Keep them out of the configuration if you do not use the units: nothing else changes. A 0.5.1 proxy rejects them as unknown setting keys, so remove them before you go back to 0.5.1.
- Overlaps among `rules.store.dir`, `records.dir`, `admin.store.dir`, the directory of `admin.control`, and `managed.dir` are rejected (see "Relations Between Values" below), so that one cannot change the contents of another (for example, log file rotation replacing a socket in the same directory).

With `managed`, `route` is the route through which the proxy forwards requests to the admin process.

| Setting key | Range | Meaning |
|---|---|---|
| `host` | One name (`*.` cannot be written) | The host name of the admin screens. A request whose `Host` is this name is forwarded to `admin.listen` without choosing a route from the version |
| `certificate` | `{"cert_file", "key_file", "acme"?}` | The admin route's certificate. It is checked and loaded in the same way as a listener certificate whose `hosts` is only `host`. With `acme`, `acme renew` issues it, and the files do not have to exist at start (in that case the configuration file needs `acme`) |
| `access` | The same form as a route's `access`. `allow_cidrs` must be written and cannot be empty | The access control that applies to the admin route |

- The global settings (the global `access`, `rate_limit`, and `reputation`) and the host policies do not apply to the admin route, and its responses do not have the WAF detection headers or the bodies of `block_response` and `upstream_error_response`. The only network restriction that applies to the admin route is `access` (see "Order of Request Checks" below). The default engine does the WAF inspection (see "Choosing the Inspection Engine" below).
- A TLS listener chooses the admin route's certificate by SNI, along with the certificates of the version's sites. A request for the admin host is not forwarded: it gets 421 if it arrives on a connection that uses another certificate, and 404 if it arrives on a plaintext listener that is not a redirect listener. A redirect listener redirects it to https.
- The name in `host` cannot be written in the `hosts` of a version's site, a route's `host`, or a host policy's `hosts` (being covered by a `*.` wildcard is fine; the admin route matches first).
- The certificate and `access` can be changed by a configuration reload. `host` cannot change while running, so to change it, restart the proxy and the admin process.
- Without `managed`, an upstream and a route that point to `admin.listen` forward to the admin screens (see "Access from Outside" in the [admin reference](admin-reference.md)). The global settings and the host policies, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` included, apply to that route. Requests are inspected by the upstream's engine (the default engine if `engine` is omitted).

#### Control Socket

A Unix domain socket through which the admin process queries the proxy's status and the state of its upstream servers, and asks it to switch generations, to reload the configuration with a specified managed configuration version, and to drain an upstream server, override its weight, or clear its failure counts.

- How it is made:
  - The socket's directory must be a directory that is not a symbolic link, owned by the proxy's OS user, with no permissions for the group and other users (the same check as for the rules store). The socket is created with 0600.
  - It is bound before the inspection kernels start. If something already exists at the path, it is deleted and recreated only if it is a socket owned by the proxy's OS user with no process listening (connections are refused). If a process is listening on it, if it is not a socket, or if it belongs to another OS user, the proxy writes a `start: control socket refused: ...` line and refuses it (exit 1).
  - At a stop, it is closed together with the listeners, and the file is deleted. The file is deleted only if it is still the one the proxy created.
- Any process that runs as the same OS user as the proxy can use it. There is no authentication beyond the socket, and the only restrictions on use are the directory's permissions and the socket's mode 0600. Run the admin process as the same OS user as the proxy.
- The `drain`, `weight`, and `clear` requests give such a process a power that the other requests do not: it can make the proxy choose none of the servers of an upstream, so that every request to that upstream gets 502, and it can steer the requests of an upstream to the servers it prefers, whatever the configuration file says. With `managed`, the same OS user can already do something close, because it can write `current` in the managed store and send SIGHUP, which puts into effect a version whose upstreams have servers that cannot be used. Without `managed`, a user who cannot write the configuration file did not have this power.
- The inspector processes also run as the same OS user, but they cannot use it. They restrict themselves at start, and after that they can make no new socket; the only socket they hold is the connection to the proxy (see "Restricting the Inspector Processes" in the [build and deployment guide](../build/binary-deployment.md)).
- Each connection sends one line of JSON (up to 4 KiB) within 2 seconds, receives a one-line response, and is closed. The proxy responds on up to 4 connections at the same time, and a connection beyond that is accepted and closed at once. A connection that sends no line, and a connection that was cut off, get no response.

The requests and responses are as follows.

| Request | Response |
|---|---|
| `{"op":"status"}` | `{"generation", "mode", "engine", "phase", "switching", "reloading", "ready", "uptime_ms", "requests", "blocked", "policy_refused", "upstream_failures", "config", "managed", "resolve_timeout_ms", "config_reloads", "engines"}`, and, when the configuration has `reputation_store`, `reputation` between `config_reloads` and `engines`. In order: the fingerprint (64 hexadecimal digits) of the default engine's running generation, that generation's mode (`block`, `detect`), the engine (`coraza` or `modsecurity`), the inspection kernel's phase (`starting`, `ready`, `stopping`, `stopped`, `failed`), whether a switch is in progress, whether a configuration reload (SIGHUP or a `reload` request) is in progress, and whether `/readyz` responds with `ready`. The next nine are the proxy's counts and values (below). The last, `engines`, is the state of each engine that has started, listed in engine name order in the form `[{"engine", "generation", "mode", "phase"}, ..]` |
| `{"op":"switch","engine"?:"<engine>","expect":"<fingerprint>"}` | Only if the generation chosen in the rules store for `engine` (`coraza` or `modsecurity`; if omitted, the default engine) is the same as `expect`, it switches that engine in the same way as SIGUSR1 (an engine that is not running is started). After the switch ends, it responds with `{"result", "reason"?, "generation"}`. `generation` is the generation running on that engine at the time of the response (`null` if it is not running) |
| `{"op":"reload","managed":"<version>"}` | With the configuration file and the specified version, it reloads the configuration in the same way as SIGHUP. It does not read the managed store's `current`. It reloads even for the same version. It responds after the reload ends (below) |
| `{"op":"upstreams","page":<n>}` | The upstreams of the running configuration, 16 to a page (below) |
| `{"op":"servers","group":"<name>","page":<n>}` | The servers of one upstream, 7 to a page (below) |
| `{"op":"drain","group":"<name>","index":<n>,"address":"<address>","replaced":<n>,"drain":<boolean>}` | Drains the server (`true`), or takes the drain away (`false`) (below) |
| `{"op":"weight","group":"<name>","index":<n>,"address":"<address>","replaced":<n>,"weight":<weight or null>}` | Sets a weight override (1 to 100) for the server, or removes it (`null`) (below) |
| `{"op":"clear","group":"<name>","index":<n>,"address":"<address>","replaced":<n>}` | Clears the failure counts and the exclusion of the server (below) |
| Any other line | `{"result":"error","reason":..}`. `reason` is one of `line too long`, `malformed request`, `unknown op`, `bad expect`, `bad engine`, `bad managed`, `bad page`, `bad group`, `bad index`, `bad address`, `bad weight`, `unknown group` |

The `status` counts and values are read when the response is built. Except for `uptime_ms`, `config`, `managed`, `resolve_timeout_ms`, and `reputation`, they are the same as the values that `/metrics` outputs (see "Metrics (`/metrics`)" below).

| Field | Content |
|---|---|
| `uptime_ms` | Milliseconds since the proxy started |
| `requests` | The number of requests. All seven `class` values of the log are counted (the total of `tukuyomi_requests_total`) |
| `blocked` | The number of requests that rules blocked (`block` of `tukuyomi_waf_rule_hits_total`) |
| `policy_refused` | The number of requests refused by access control, IP reputation, and rate limits. These are the 403 responses from access control, the 403 responses from IP reputation, and the 429 responses from rate limits in the global settings and the host policies; 403 responses from a route's `access` and from `admin.route.access` are not counted (the total of `tukuyomi_policy_refusals_total`) |
| `upstream_failures` | The number of failures that occurred on all the upstream servers in the running configuration (the total of `tukuyomi_upstream_failures_total`). When the configuration is switched by a reload, it counts from 0 again, as `/metrics` does |
| `config` | The SHA-256 of the running configuration file (the file read at start or at the last reload that switched) (64 lowercase hexadecimal digits). After a switch by a reload, it is the same as the value in the `reload: configuration replaced` line |
| `managed` | The version of the running managed configuration (64 lowercase hexadecimal digits). `null` for a configuration without `managed` |
| `resolve_timeout_ms` | `forward.resolve_timeout_ms` of the running configuration |
| `config_reloads` | `{"replaced", "refused"}`. The number of configuration reloads by SIGHUP and by `reload` requests, split by whether they switched or were refused (`tukuyomi_config_reloads_total`) |
| `reputation` | Only when the configuration has `reputation_store`: `{"enabled", "applied", "age_ms", "stale"}`. `enabled` is whether the configuration in force, or any host policy of it, has `reputation` on. `applied` is the SHA-256 of the list that the proxy uses (64 lowercase hexadecimal digits), and `null` while it uses none. `age_ms` and `stale` are the milliseconds since the store said that this list is the chosen one, and whether that is `max_age_ms` or more, of the same list as `applied` (both `null` while the proxy uses no list, and when the clock is before that time). `/metrics` has whether a list is in use, its age in seconds, whether it is old, and the number of times that a list could not be taken up (`tukuyomi_reputation_*`). Whether the check is on, and whether the chosen list is the loaded one, are in `GET /api/reputation` and on the Overview screen. `GET /api/status` does not return this member |

- A response without these values comes from a proxy of an earlier build. The admin process treats a missing value as `null` (see "Listing and Contents" in the [admin reference](admin-reference.md)). A response without `reputation` comes from a proxy of an earlier build, or from one whose configuration has no `reputation_store` (see "IP Reputation" in the [admin reference](admin-reference.md)). A response without `engines` also comes from a proxy of an earlier build, which does not return the state of each engine (see "Choosing and Rolling Back" in the [admin reference](admin-reference.md)).

The `result` of `switch` is as follows.

| `result` | `reason` | When |
|---|---|---|
| `switched` | None | The switch ended and the engine is running the chosen generation (an engine that was not running has started) |
| `unchanged` | `already serving` | The chosen generation is already in use |
| `refused` | `current changed` | The chosen generation in the rules store differs from `expect` (also when the engine has no chosen generation). Nothing is done |
| `refused` | `store refused` | The rules store or the configuration was rejected |
| `failed` | `driver did not take the order`, `not switched` | The switch could not be started, or the new generation did not start |
| `busy` | `starting`, `switch under way`, `too many orders`, `stopping` | The inspection kernel is not ready yet, another switch is in progress, there are too many requests, or the proxy is stopping |

- The result of a switch is counted in `tukuyomi_rules_switches_total`, as with SIGUSR1. The only responses not counted are `unchanged`, `busy`, and `current changed`. `store refused` is counted in `refused`, and `driver did not take the order` and `not switched` in `failed`.
- A switch request waits for the response for `ready_wait_ms` plus 5 seconds. After that it responds with `busy` (`switch under way`), and the switch continues.
- When the proxy cannot respond to the status query, or to `upstreams` or `servers`, within 2 seconds (including when there are too many requests and during a stop), it returns `{"result":"error","reason":"no answer"}`.
- Every time the proxy responds to a switch request, one line `control: switch expect <fingerprint>: <result> (<reason>), serving <fingerprint>` is written to the log. This includes a `busy` response. When a switch that got the response `busy` ends later, one more is written at that time. This line does not name the engine. `serving` is the generation running on the engine of the request, or `none` if it is not running.

In every response to `reload`, `managed` is the version running at the time of the response (`null` for a configuration without `managed`).

| `result` | Form | When |
|---|---|---|
| `replaced` | `{"result":"replaced","config":"<sha256>","managed":"<version>"}` | It switched. The two values are the same as in the `reload: configuration replaced <sha256> managed <version>` line |
| `refused` | `{"result":"refused","reason":..,"detail":..,"managed":..}` | Nothing was changed. `reason` says where it was refused: one of `configuration` (the configuration file or the country database), `version` (the check of the version), `store` (the managed store, the names and contents of versions and files), `upstream` (name resolution, the CA of the upstreams), `tls` (the certificates of listeners, sites, the admin route), `fixed` (a setting key that cannot change while running, an upstream of an engine that is not running), `listener` (a new listener could not be bound), or `thread` (the reload thread could not be started, or the thread ended without responding). `detail` is the same text that follows `refused: ` in the log line |
| `refused` | `reason` is `unmanaged`, `detail` is `the configuration in force has no managed object` | The running configuration has no `managed`. It is refused without starting a reload |
| `busy` | `{"result":"busy","reason":..,"managed":..}` | `starting` (before the listeners are bound), `reload under way` (a reload by SIGHUP or by another `reload` is in progress, or this request's reload did not end within its waiting time; in that case too, the reload continues), `too many orders`, `stopping` |

- A `reload` request waits for the response for the running configuration's `forward.resolve_timeout_ms` plus 5 seconds.
- The version in the request must be 64 lowercase hexadecimal digits (anything else is `bad managed`), and cannot point outside the managed store. What this request can do is the same as what the same OS user can do by writing `current` and sending SIGHUP.
- A reload started by a `reload` request is counted in `tukuyomi_config_reloads_total`, as with SIGHUP. A request that did not start a reload (`busy`, `unmanaged`, `error`) is not counted.
- When a request starts a reload, the log gets a `reload: control reload <version>` line, and one `control: reload <version>: <result> (<reason>)` line for each response (`replaced` has no `(<reason>)`). For a request that got the response `busy` because the waiting time ran out, one more line is written when the reload ends.
- For how the admin process uses this request to apply a configuration, see "Applying" under "Managed Configuration" below.

The `drain`, `weight`, and `clear` requests act on one server of the running configuration (see "`forward`" above for what each does).

- A line has all the keys of its request and no others. `weight` is a whole number from 1 to 100, or `null` to remove the weight override; a `weight` request without `weight` is `malformed request`, and is not taken as one that removes the weight override.
- The values are checked as follows. When more than one is wrong, the first of these is reported.
  - `group` must have the form of the name of an upstream, or it is `bad group` (the name of the upstream that the proxy makes for the admin route has not that form).
  - `index` is a whole number from 0 to 63, or it is `bad index`.
  - `address` is an IP address and a port, or it is `bad address`.
  - `weight` is a whole number from 1 to 100 or `null`, or it is `bad weight`.
  - As with `page`, a value of `index`, `weight`, or `replaced` that is not a whole number (a negative number, a number with a fraction, or text), and a `drain` that is not `true` or `false`, cannot be read, and the line is `malformed request`.
- The server is named by `group`, `index`, and `address`, as the `servers` request shows them (`address` in the same form: an IPv4 address is written as an IPv4 address). `replaced` is the `replaced` of the response that showed the server. The proxy does the request only if `replaced` is the number of reloads that have switched the configuration so far, and the upstream has a server at that place with that address. If not, it does nothing. After the proxy is restarted, `replaced` counts from 0 again, and a request made earlier is done if the server at that place has that address.
- The requests are carried out one at a time, in the order they arrive, together with the check above. A reload cannot come between the check and the change.
- Each request sets a value (`true` or `false`, a weight or `null`, a clear), so sending it again is safe.

| `result` | Form | When |
|---|---|---|
| `done` | `{"result":"done","replaced":<n>}` | It was done. `replaced` is the number of reloads that have switched the configuration, as in the `upstreams` response |
| `refused` | `{"result":"refused","reason":..}` | Nothing was done. `reason` is `configuration changed` (`replaced` is not the number now; checked first), `unknown group` (the running configuration has no such upstream), or `server changed` (the upstream has no server at that place, or its address is another) |
| `busy` | `{"result":"busy","reason":..}` | `starting` (before the listeners are bound), `too many orders`, `stopping`, or `no answer` (the proxy did not carry it out within 2 seconds) |

- Nothing was done for `starting`, `too many orders`, and `stopping`. Nothing is done afterwards for a request that got `no answer` either: the proxy does not carry out a request that nobody waits for any more, and it never carries one out and then answers `no answer`. A client that gives up before the proxy answers is another matter. The proxy waits up to 2 seconds from when it read the line, and a client counts its wait from when it sent the line, so the proxy can still carry out a request that the client has stopped waiting for. A client that got no response at all cannot know whether the request was done, so it should read the state again before sending it again.
- Every response to these requests writes one line to the log: `control: drain upstream <name> server <index> <address>: on (<result>[ <reason>])` (`off` for `false`), `control: weight upstream <name> server <index> <address>: <weight> (<result>[ <reason>])` (`none` when the weight override is removed), and `control: clear upstream <name> server <index> <address>: (<result>[ <reason>])`. `<result>[ <reason>]` is `done`, `refused` and its reason, or `busy` and its reason. This includes the `busy` responses that the connection gives itself. A request that nobody waits for any more (it got `no answer`) is not done, and the proxy writes `(dropped)` for it when it takes it up. A line that is an error (`bad group` and the like) writes no log line.

The `upstreams` and `servers` requests show the state of the upstream servers of the running configuration. They only read: they change nothing and write no log line.

- `page` is a whole number from 0 to 63. A whole number of 64 or more is `bad page`. A value that is not a whole number (a negative number, a number with a fraction, or text) cannot be read, and the line is `malformed request`.
- `group` must have the form of the name of an upstream (1 to 64 characters of letters, digits, `-`, and `_`), or it is `bad group`. An upstream that the running configuration does not have is `unknown group`. The upstream that the proxy makes for the admin route (see `admin.route`) is not an upstream of the configuration: it is not shown in either response, and its name cannot be asked for.
- A line has the keys of its request and no others (`malformed request`).
- `upstreams` gives the upstreams in the order they are written in the configuration file, or, for a configuration with `managed`, in the byte order of their names (a version keeps the setting keys of each object in byte order). `servers` gives the servers of one upstream in the order after name resolution. A page after the last one has an empty list, with the numbers of upstreams or servers and of pages right.
- A response is one line of at most 4096 bytes including the line feed, the same limit as for a request.
- Both are answered before the listeners are bound too (as `status` is).
- A response is made from the one configuration that is running when the proxy answers. Pages are asked for one at a time, and a reload between two pages can change the upstreams and the servers. Every response says which configuration it was read from (`config`, `managed`, `replaced`, and `uptime_ms` below), so do not put pages that were read from different configurations together into one table.

The response to `upstreams` is `{"groups", "pages", "page", "config", "managed", "replaced", "uptime_ms", "upstreams": [{"name", "balance", "servers", "usable", "in_progress"}, ..]}`.

| Field | Content |
|---|---|
| `groups`, `pages`, `page` | The number of upstreams, the number of pages, and the page of this response |
| `config`, `managed` | The SHA-256 of the running configuration file and the version of the running managed configuration, as in `status` (`managed` is `null` for a configuration without `managed`) |
| `replaced` | The number of reloads that switched the configuration since the proxy started (`replaced` of `config_reloads` of `status`). Reading a file with the same content again gives the same `config` and `managed`, and this number tells the two apart |
| `uptime_ms` | Milliseconds since the proxy started. When it is smaller than in an earlier response, the proxy was started again |
| `name`, `balance` | The name of the upstream and its `balance` (`round_robin`, `least_conn`, or `hash`) |
| `servers` | The number of servers |
| `usable` | The number of servers that can be chosen now |
| `in_progress` | The number of requests in progress on all the servers of the upstream. The sum stops at the greatest number that the field can hold |

The response to `servers` is `{"group", "balance", "servers", "pages", "page", "config", "managed", "replaced", "uptime_ms", "entries": [{"index", "address", "weight", "weight_override", "backup", "max_fails", "fail_timeout_ms", "drain", "usable", "excluded_ms", "fails", "in_progress", "health"}, ..]}`. `group`, `balance`, `servers`, `pages`, and `page` are the name of the upstream, its `balance`, the number of its servers, the number of pages, and the page of this response. The other fields before `entries` are those of `upstreams`.

| Field of an entry | Content |
|---|---|
| `index` | The place of the server in its upstream, counted from 0 in the order after name resolution (the `server` label of `/metrics` is the same number). When a name resolves to a different number of addresses each time, the numbers after it change |
| `address` | The address and port after name resolution, as `ip:port` (`[ip]:port` for IPv6). An IPv4 address that was written as an IPv6 address is shown as the IPv4 address |
| `weight`, `backup`, `max_fails`, `fail_timeout_ms` | The values of the configuration |
| `weight_override` | The weight override that an operator set for the server (1 to 100), or `null` if there is none. Where there is one, the choice goes by it and not by `weight` |
| `drain` | Whether an operator drained the server |
| `usable` | Whether the server can be chosen now. It is `false` while the server is drained, while the health check has found it unhealthy, and while it is excluded. A `backup` server that is usable is still used only when no server that is not `backup` can be used |
| `excluded_ms` | The time in milliseconds that the server stays excluded because of its failures. 0 if it is not excluded. It is always 0 when `max_fails` is 0, and for the only server of an upstream, which is not excluded even when it has counted failures (see "`forward`"). A drained server is not excluded because it is drained, and shows this as it would if it were not drained |
| `fails` | The number of failures that the server counted in its last window. It is shown while the window is still open (`fail_timeout_ms` has not passed since it began) and while the server is excluded, and is 0 otherwise, because the next failure begins a new window. For example, with `max_fails` 3 and `fail_timeout_ms` 10000, failures at 0, 4, and 8 seconds exclude the server until 18 seconds, and it shows 3 until then, also from 10 to 18 seconds, when the window is over; after 18 seconds it shows 0. 0 when `max_fails` is 0. The only server of an upstream counts its failures too |
| `in_progress` | The number of requests in progress on the server (see `least_conn` of `balance` under "`forward`") |
| `health` | What the health check has found of the server: `null` if its upstream has no `health`, else `{"down", "streak", "status", "reason", "checked_ms"}`. `down` is whether the checks found the server unhealthy. `streak` is how many checks in a row, 0 to 100, have gone against what the server is found to be now (failures while it is healthy, passes while it is not); it is 0 when the last check went with it and when the verdict has just changed. `status` is the status of the last check, or `null` if that check got none (`connect`, `send`, `head`, `invalid`, `timeout`; a check that got none shows none, not the status of an earlier one). `reason` is how the last check went: `ok`, `status`, `connect`, `send`, `head`, `invalid`, or `timeout` (see `health` under "`forward`"). `checked_ms` is how many milliseconds ago the last check ended. `reason` and `checked_ms` are `null` while the server has not been checked yet, and `status` is `null` then too |

- The figures of one server are read one at a time, so they are not necessarily those of one instant: a failure that comes while a server is read may be in some of them and not in others.
- An earlier build that does not know these requests answers `malformed request` to a line that has `page` or `group` (or `index`, `address`, `replaced`, `drain`, or `weight`, for the requests that act on a server) (it refuses the line before it looks at the request). The admin process takes that as a proxy of an earlier build (see "Upstream Status" in the [admin reference](admin-reference.md)).

### Relations Between Values

Besides the range of each value, start and `config check` check the following relations.

| Relation | Reason |
|---|---|
| `inspect_body ≤ max_body` | What is inspected is the first part of the body |
| `max_body ≤ max_body_wire ≤ 2 × max_body + 4 MiB` | A chunked body also carries the chunk size lines and delimiters on the wire |
| `max_buffered_bytes ≥ 2 × inspect_body + 24 KiB + 32 KiB` | The most that one request buffers: the first part to be inspected, the copy for the inspection kernel, the header fields, and the piece being streamed |
| `routes[].max_body ≤ max_body` | A route can only lower it |
| If a route has `inspect_response` other than `off`: `max_buffered_bytes ≥ 2 × inspect_body + 24 KiB + 32 KiB + 2 × inspect_response_body` | A request that is inspected holds the bytes above, and its response holds the first part to be inspected and the copy for the inspection kernel |
| If a route has `inspect_response` other than `off`: `inspect_response_wait ≤ request_total` | A stage within the request time |
| If a route has `inspect_response` other than `off`: `2 × (2 ms + 3 ms × KiB of inspect_response_body) × ceil(slots / gomaxprocs) ≤ verdict_wait` | The time that the inspections of responses that take the slots at once need, with a margin of two times (see "Cost" under "Response Inspection" below). With 16 KiB, 2 slots, and `gomaxprocs` 2, it is 100 ms |
| A route with `inspect_response` other than `off`: its upstream has the engine `coraza`, it has no `stream`, `kernel.response_queue` is 1 or more, and none of the servers of its upstream is at `admin.listen` | Only the engine Coraza reads a response; a stream is not held; the responses need a queue; the screens of the admin process show attacks that the rules would stop |
| `http2.max_header_list ≤ 4 × max_head_bytes`, and the same for `http3.max_header_list` | The size of the header fields after expansion |
| `connection_window + max_streams × (send_buffer + 32 KiB) ≤ 16 MiB`, for `http2` and for `http3` | The amount that one HTTP/2 or HTTP/3 connection can hold |
| The above plus `max_streams × (max_header_list + upstream_max_head_bytes)` is also at most 16 MiB | Same as above (the header fields of each stream, and the piece read from the upstream) |
| The sum of `http3.max_unvalidated_handshakes` over all the listeners is less than `max_conns` | At least one slot of `max_conns` is left for the clients whose address is verified and for TCP |
| `upstream_head_wire ≥ 2 × upstream_max_head_bytes` | Reading the header section from the upstream |
| `drive_slice ≤ tick` | One turn of the driver is shorter than one step of the inspection kernel |
| `ready_wait ≥ hello_wait` | The wait for readiness includes waiting for the inspector process's first message |
| `head_read ≤ request_total`, `body_read ≤ request_total` | Stages within the request time |
| `inspect_wait ≥ wait_deadline + 2 × verdict_wait + 18 × (drive_slice + frame_io)` | The shortest time that one inspection needs |
| `inspect_wait ≤ request_total` | A stage within the request time |
| `upstream_connect + upstream_header < request_total` | The two stages of the exchange with the upstream end within the request time. Making `upstream_header` longer than `response_idle` has no effect for a request whose body is buffered (see `response_idle_ms` above) |
| `request_total ≤ conn_total`, `response_idle ≤ conn_total`, `keepalive_timeout ≤ conn_total` | Stages within the connection time |
| `upstream_keepalive_timeout ≤ response_idle` | The read idle limit also applies to a connection that waits to be reused |
| `keepalive_time + request_total ≤ conn_total` | A request that started before `keepalive_time` receives the response header section within the connection time |
| `lingering_timeout ≤ lingering_time` | Reading before closing |
| `stop_inspect < stop_wait`, `stop_inspect + kill_grace < stop_wait` | The order of the stop stages |
| `wait_queue ≤ max_conns`, `response_queue ≤ max_conns` | One connection holds one inspection |
| `kernel.records ≥ slots + wait_queue + response_queue` | The records of the inspection kernel |
| `tick ≤ 1 s`, and `tick` is at most any other time of the inspection kernel | One step of the inspection kernel |
| An upstream's `engine` and `kernel.default_engine` can only be engines for which the configuration has an inspector process (`modsecurity` needs `kernel.engines`) | An engine without an inspector process cannot inspect |
| Upstreams that have servers with the same address all have the same engine | Otherwise, a client could reach the same server through the upstream with the weakest engine or mode just by choosing `Host` (see "Choosing the Inspection Engine" below) |
| No two upstreams have the same `sticky` cookie (written or made from the name of the upstream) | An answer of one upstream would replace the cookie of the other, and a client of both would not stay with either (see `sticky` under "`forward`" above) |
| If there is a country list (`deny_countries` or `allow_countries` in the global `access`, in the `access` of `host_policies`, or in the `access` of a route), `geo` is also present | A database is needed to look up countries |
| `rules.store.dir`, `records.dir`, `admin.store.dir`, and the directory of `admin.control` are not the same as one another, and none is inside another. `admin.control` itself is not inside any of the first three | Prevents rotating or rewriting one from replacing the contents of another |
| `managed.dir` is not the same as any of the four directories above, is not inside any of them, and does not contain any of them | Same as above |
| `acme.challenge_dir` is not the same as any of the five above (including `managed.dir`), is not inside any of them, and does not contain any of them. This also applies without `managed` | `acme renew` replaces and deletes the challenge files, and a challenge response must never return a file inside another directory |
| `reputation_store.dir` is not the same as any of the other working directories (`rules.store.dir`, `records.dir`, `capture.dir`, `admin.store.dir`, the directory of `admin.control`, `managed.dir`, `acme.challenge_dir`, `kernel.tmp_root`, and `notifications.dir`), is not inside any of them, and does not contain any of them. This also applies without `managed` | `reputation import` and `reputation fetch` check every item in the directory of the reputation store, and refuse a name that is not the store's own. Start, `config check`, and the state API check `current` and the list that it names, and, while there is no `current`, the names, the kinds, and the number of the items. So no other directory can be inside it, around it, or the same |
| If `reputation_store` has `feed`, `feed.url_file` and `feed.ca_file` are not inside any of the working directories (`rules.store.dir`, `kernel.tmp_root`, `records.dir`, `capture.dir`, `admin.store.dir`, the directory of `admin.control`, `managed.dir`, `acme.challenge_dir`, and `reputation_store.dir`) or inside `notifications.dir`; `feed.url_file` is not inside `admin.crs_dir`; `feed.url_file` is different from `feed.ca_file` and from the other secret and kept files of the configuration (the URL file, the key file, and the CA file of the notifications, certificates and keys, the DSN file, the country database, the ACME account key, and the CA files of ACME and of the upstreams); `feed.ca_file` is different from the secret and kept files in the same way, but can be the same file as a CA file of the notifications, ACME, or an upstream; and none of the certificates, the keys, the DSN file, the country database, the ACME account key, and the CA files of ACME and of the upstreams is inside `reputation_store.dir`. This also applies without `managed` | `reputation fetch` reads these files and writes in `reputation_store.dir` as the same OS user as the proxy, so the directory of the store keeps nothing that another part must keep secret, and the URL is not in a place that an import or the store can replace. These checks of the paths do not keep another process from reading the files: hide them with the lines of the units (see "Reputation List Update Timer" in the [build and deployment guide](../build/binary-deployment.md)) |
| If `notifications` is present, `status` is present | The notification process reads the monitoring listener |
| `notifications.dir` is not the same as any of the other working directories (`rules.store.dir`, `kernel.tmp_root`, `records.dir`, `capture.dir`, `admin.store.dir`, the directory of `admin.control`, `managed.dir`, `acme.challenge_dir`, and `reputation_store.dir`), is not inside any of them, and does not contain any of them. The URL file, the key file, and the CA file are not inside any of those directories or inside `notifications.dir`. The URL file and the key file are not inside `admin.crs_dir`, and are different from each other, from the CA file, and from the other files of the configuration (certificates and keys, the DSN file, the country database, the ACME account key, the CA files). Those other files are not inside `notifications.dir`. The CA file is none of the certificates, keys, DSN file, country database, and ACME account key, but it can be the same file as another CA file of the configuration (`acme.ca_file` or the CA file of an upstream) | The URL and the key are hidden from the other services: the notification process, and `notify test` run as the service user, read them, and the admin process reads the state file. No import may read or replace these files or the state directory |
| `capture.dir` is not the same as any of the other working directories (`rules.store.dir`, `kernel.tmp_root`, `records.dir`, `admin.store.dir`, the directory of `admin.control`, `managed.dir`, `acme.challenge_dir`, `reputation_store.dir`, and `notifications.dir`), is not inside any of them, and does not contain any of them. This also applies without `managed` | The proxy writes and rotates the capture files there, and nothing else may write in the directory (see "Request Capture" below) |
| `admin.acme_socket` and `admin.reputation_socket`, when they are written, are different from `admin.control` and from each other, and are not inside any of the working directories (`rules.store.dir`, `kernel.tmp_root`, `records.dir`, `capture.dir`, `admin.store.dir`, the directory of `admin.control`, `managed.dir`, `acme.challenge_dir`, and `reputation_store.dir`), and are not any of the files that another part keeps (certificates, keys, the DSN file, the country database, the ACME account key, the CA files) | The sockets are made by socket units of systemd, and the proxy and the commands write in the working directories: a socket in one of them could be replaced by, or replace, a file of another part |
| `capture.file_bytes` is at least the longest line that `capture.body_bytes` allows, and `capture.queue_bytes` is at least `capture.body_bytes + 28704` | A file always holds one whole line, and the queue always holds the largest copy that one request can make (see "Request Capture" below) |
| If `reputation` is `true` in the configuration file, the version, or any host policy, `reputation_store` is present | The list that the check reads is kept in the reputation store |
| With `managed`, `acme.account_key_file`, `acme.ca_file`, and the `cert_file` and `key_file` of `admin.route` are not inside `managed.dir` | Keeps `acme renew` from overwriting a name inside the managed store |
| `admin.listen` does not overlap `proxy.listeners` and `status.listen` | The same port cannot be bound by two listeners |
| If `records` of a route is `required`, `records` is present | A file to keep the logs in is needed |
| If `capture` of a route is `judged`, `capture` is present | A file to keep the copies in is needed |
| If `records.ship` is present and `records.keep` or the `records` of a route has `required`, `records.files ≥ 3` | Keeps the threshold at which requests are refused because the records shipper lags (`files − 2` files) from becoming 0 |

- In the time relations, the setting key names are written without `_ms`.

## Request Body Limits and Inspected Length

- The recommended values are 100 MiB for `max_body` and 16 KiB for `inspect_body`. The time that an inspection takes depends on the rules, the content of the request, and the CPU of the host, and a larger `inspect_body` makes it longer.
  - If the inspection takes longer than `verdict_wait_ms`, the request gets 503. The inspector process keeps using CPU until that inspection finishes, even after the 503 has been returned.
  - If the inspection also exceeds `stop_after_ms`, the inspector process is stopped and restarted. Until the restart is complete, other requests to that engine also get 503. The restart also counts toward the number of restarts (`restarts`).
- If a body ends within `inspect_body`, the proxy buffers the whole body, inspects it, and forwards it in the inspected form.
- For a longer body, only the first `inspect_body` bytes are inspected. If the request is allowed, the rest is passed to the upstream as the client sends it (without buffering).
  - Nothing after the first part is inspected.
  - A streamed body is sent with the message framing the client used (length or chunked).
- The body of a bypass route is buffered and forwarded if it ends within `inspect_body`, and streamed in the same way if it is longer.
- gzip bodies:
  - Inspected routes: The proxy buffers and decompresses the whole body. Both the gzip length and the decompressed length can be at most `inspect_body` (or the route's `max_body`, if that is smaller). If either exceeds it, the response is 413. A body that cannot be read as gzip, bytes that follow the gzip data, and an empty gzip body get 400. The proxy inspects the decompressed body without `Content-Encoding` and forwards it as it is.
  - Bypass routes: The proxy does not decompress the body. It is handled like other bodies, and the limit applies to the gzip length.
- If `max_body` is exceeded while a chunked body is being streamed, the proxy cannot return 413 (it has already started sending to the upstream). It cuts the request to the upstream, closes the client connection, and writes the reason to the log.
- Budget (`max_buffered_bytes`):
  - A request that streams its body holds the following. During inspection: the first `inspect_body` bytes, the inspection kernel's copy (the first part and the header fields), and a small buffer for streaming (32 KiB). After the verdict: only the first `inspect_body` bytes and the 32 KiB buffer. This does not grow with the length of the body. A bypass route has no copy for the inspection kernel.
  - This amount is needed for each request in progress at the same time, so size the budget for the largest number of simultaneous requests you expect.
  - Outside the budget, the streamed body also occupies the upstream connection's read buffer (up to `upstream_max_head_bytes`). It does not grow with the length of the body, but it grows with the number of requests streamed at the same time.
  - The HTTP/2 and HTTP/3 windows and buffers are also outside the budget (see `http2` and `http3` above).
- Time to send large requests:
  - `request_total_ms` covers the time until the response header section arrives, including the time to receive the body. For example, receiving 100 MiB in 60 seconds (`request_total_ms` 60000) requires about 14 Mbit/s. If you accept large requests, set it larger to match the line speed.
  - `upstream_header_ms` is counted from the moment the last piece of the body is handed to the upstream. Set it larger if the upstream takes a long time to process large requests.
  - While the body is being streamed, the interval between reads from the client can be at most `body_read_ms`.

## Response Inspection

A route with `inspect_response` has the first part of each response from its upstream inspected by the rules of the chosen generation before any of the response is sent to the client. It finds responses that leak what they should not, such as the text of an SQL error or the stack trace of an application. A response that a rule stops is not sent, and the client gets the status code of the rule instead.

- Only a Coraza generation inspects responses. A route to an upstream with the engine `modsecurity` cannot have `inspect_response` (see "Relations Between Values" above).
- The response files of the Core Rule Set (`RESPONSE-950` to `RESPONSE-956`, and `RESPONSE-959` that decides) do the work. Rules of your own in phase 3 (the response header section) and phase 4 (the response body) run too.
- A route that does not have it works as before, and so do a configuration file, a version, and a generation that do not use it.

### Setting Keys

| Setting key | Where | Range | Meaning |
|---|---|---|---|
| `inspect_response` | A route | `off`, `block`, or `detect`. If omitted, `off` | `off`: responses are not inspected. `block`: a response that a rule stops is not sent, and the client gets the status code of the rule (403 with the Core Rule Set). A response that cannot be inspected gets 503. `detect`: the response is always sent as the upstream made it. What the rules found, and an inspection that failed, are only in the log. The default upstream has no `inspect_response` |
| `inspect_response_body` | `proxy` | 1 KiB to 256 KiB. If omitted, 16 KiB | How many bytes from the start of the body are inspected. The rest of the body is sent without inspection |
| `inspect_response_wait_ms` | `proxy` | 1 to 60000. If omitted, 3000 | How long to wait, from the response header section of the upstream, for those bytes of the body. A route with `block` that has seen no byte of the body waits for the first one longer (see "What Happens to a Response" below) |
| `response_queue` | `kernel` | 0 to 4096, and at most `max_conns`. If omitted, 0 | The number of responses that can be in inspection, or waiting for it, at the same time for each engine. It is separate from `wait_queue`, so that a response that waits for a slow upstream never takes the place of a request. A place is also what a request of a route with `inspect_response` takes before it goes to the upstream (see "What Happens to a Response" below). A route with `inspect_response` other than `off` is refused while this is 0 |

- `response_queue` is in `kernel`, so it cannot change while running (see "SIGHUP (Configuration Reload)" above). `inspect_response`, `inspect_response_body`, and `inspect_response_wait_ms` can change with a reload. A route can have `inspect_response` in a managed version, and the Routes screen of the admin screens has a field for it.
- A route cannot have both `inspect_response` and `stream` (a response is held before it is sent, and a stream is not).
- A route cannot have `inspect_response` if one of its upstream's servers is at the address of `admin.listen`: the admin screens show the attacks that the rules block, and the response would be blocked.
- `config check` and the start check the relations in "Relations Between Values" above. They are checked only when some route has `inspect_response`.

### What Happens to a Response

1. The request is inspected as before. A request that a rule stops is not sent to the upstream, so it has no response.
2. Before the request goes to the upstream, the proxy takes a place in `response_queue`, and from `max_buffered_bytes` the bytes for the first part of the response and for the copy that the inspection kernel keeps (`2 × inspect_response_body`). If it cannot, a route with `block` answers 503 (`reason`: `no response inspection permit`, or the reason of the budget) and the upstream is not called, so that the application never runs a request whose response cannot be inspected. A route with `detect` sends the request on, and the response is not inspected (`skipped_busy`). The place is kept until the verdict, so `response_queue` limits the requests of these routes that are on their way to the upstream, being answered by it, or held, all together. Size it as the number of requests per second to these routes times the seconds that the upstream needs to answer, with room for the busiest moment (at most `max_conns`).
3. When the response header section arrives, the response is passed on without inspection in the cases of "Responses That Are Not Inspected" below.
4. Otherwise the proxy reads the first part of the body, up to `inspect_response_body` bytes. It stops waiting `inspect_response_wait_ms` after the header section arrived (and never later than `request_total_ms` from the start of the request). Nothing of the response goes to the client in the meantime. If the body ends first, the whole body is inspected. If it has not ended, the part that has arrived is inspected, and the rest is not (`tukuyomi_response_cut_total`). If not one byte of the body has arrived when the time is up, a route with `detect` passes the response on without inspection (`skipped_wait`), and a route with `block` goes on waiting for the first byte until the time of the request is used up, as it waits for the header section, and then answers 503 (`reason`: `request time used up`). Once one byte is held, the time is the one of `inspect_response_wait_ms`, and the part that has arrived is inspected as it is.
5. The inspection kernel gives the verdict (at most `slots - 1` responses are in the kernel at once; see "Cost" below), and the response is dealt with as follows.

| Verdict | `block` | `detect` |
|---|---|---|
| No rule stops it, or none matched | The response is sent: its header section, the part that was held, and then the rest of the body as it comes | The same |
| A rule stops it | The client gets the status code of the rule (403 with the Core Rule Set) and an empty body, or the body of `block_response` (see "Response Bodies for Blocked Requests and Upstream Errors" below). The response of the upstream is dropped, with the connection to the upstream. `class` is `blocked`, `reason` is `response blocked by a rule` | The response is sent. `class` is `forwarded`, `reason` is `response detected by a rule` |
| It could not be inspected (the inspector process is unavailable, the answer was late, and so on) | 503. `class` is `failed`, `reason` is `response inspection failed` | The response is sent. `reason` is `response inspection failed` |

- A generation that only detects (`--detect-only`) behaves like `detect` for the rules: the response is sent, and the rule that would have stopped it is in the log.
- Only the first `inspect_response_body` bytes are inspected. A leak that begins after them is not found.
- The time that a response is held and inspected counts in `request_total_ms`, so a response that is judged late cannot make a request last longer than that time. It does not count as silence of the upstream: `response_idle_ms` starts again when the response is sent. The place in `response_queue` is given back when the verdict is taken, and the budget of the bytes of the first part when the last of them has been written to the client, so a client that reads slowly does not keep the queue. A stop of the proxy that begins while a response is waited for, held, or judged does not turn it away: the response is judged and sent, or stopped, as it would have been.
- The application has already run the request when its response is stopped. A request that changes data (a `POST`, for example) has changed it, and the client gets 403 or 503. Choose the routes that have `block` with this in mind, or start with `detect`.
- The rest of the connection is as before: HTTP/1.1, HTTP/2, and HTTP/3 are handled alike, and a response that is stopped does not stop the connection of the client.

### Responses That Are Not Inspected

A response in the following cases is sent as the upstream made it, and each case is counted in `tukuyomi_response_inspections_total` under the `result` in the left column.

| `result` | Case |
|---|---|
| `skipped_bypass` | The request matched a bypass route of the generation (see "Bypass Routes" below). The routes of the admin screens are among them |
| `skipped_status` | The request is a `HEAD`, or the status code is 1xx, 204, 205, or 304 (a 206 has a body, which is inspected like the body of any other answer) |
| `skipped_encoding` | The response has a `Content-Encoding` that is not `identity` (see "What the Request to the Upstream Changes" below) |
| `skipped_empty` | `Content-Length` is 0, or the body ended with no byte |
| `skipped_type` | `Content-Type` is none, is written twice, or is not one of `text/html`, `text/plain`, `text/xml`, `application/json`, `application/xml`, and `application/xhtml+xml`, or a type whose name ends in `+json` or `+xml` (`application/problem+json`, `image/svg+xml`; the case and the parameters, such as `charset`, do not matter). A stream of events (`text/event-stream`) and a file for download are not read |
| `skipped_wait` | A route with `detect`: not one byte of the body arrived within `inspect_response_wait_ms` |
| `skipped_busy` | A `detect` route found no place in `response_queue`, or no budget (a `block` route answers 503 instead) |

The other results are `allowed` (sent after the inspection), `detected`, `blocked`, and `failed`. A header section of the response that is larger than the inspector takes (more than 64 fields, a name over 256 bytes, a value over 4096 bytes, or more than 24 KiB in all) is not a reason to skip the body: the inspector is given a cut copy of it, in which a value is cut at its limit and the fields that carry the type, the length, and the coding stay while the others are left out when there is no room for them, and the client gets the header section as it is (`tukuyomi_response_head_cut_total`).

### What the Request to the Upstream Changes

A response with `Content-Encoding` cannot be read by the rules, and a part of a response is not the response that the rules are meant to read, so the proxy changes the request that goes to the upstream on a route with `inspect_response` other than `off`:

- `Accept-Encoding` is `identity`, whatever the client sent. This changes the traffic. An upstream that compressed its responses for the clients now sends them without compression, to the clients too (the proxy does not compress). Look at the bandwidth between the proxy and the upstream and to the clients before you turn it on for a route that carries large pages.
- `Range` and `If-Range` are left out, so that the client cannot have a part of the answer, which an upstream that honours `Range` would send as a 206, in place of the answer. Downloads are not resumed on such a route: a client that asks for a range gets the whole answer with a 200. A conditional request (`If-None-Match`, `If-Modified-Since`) is passed on, and its 304 has no body to inspect.
- If `rewrite.request_headers` of the route sets `Accept-Encoding`, `Range`, or `If-Range`, the proxy leaves the value that you wrote.
- A response that comes back compressed all the same (`Content-Encoding` other than `identity`, because the upstream compresses without being asked or you wrote `Accept-Encoding` yourself) is passed on without inspection (`skipped_encoding`). `Content-Encoding: identity` is no coding, and the body is inspected.
- A 206 that comes all the same (an upstream that does not follow the request, or a `Range` that you wrote) is inspected like any answer: the bytes that the client gets are the bytes that the rules see. It is not turned away, because a 206 is a valid answer, and because letting it through uninspected would be a way around the inspection. A 206 of a type that is not read (`multipart/byteranges`, a file for download) is passed on as any answer of such a type.
- Routes with `off` send the request as the client wrote it.

### What the Rules See

The rules run on a request that the proxy makes up for the response: the method, the path without the query, the protocol, and `Host`, and the addresses of the client and of the listener. It has no other header, no query, and no body.

- The rules of phases 1 and 2 run, so that variables they set are there, but they never stop a response, and what they match is not listed. `REQUEST_URI` and `REQUEST_FILENAME` are the path, and a rule of phase 1 that excludes a rule of the response for some paths works as it does for a request (see below).
- The rules of phase 3 see the status code and the header section of the response. The rules of phase 4 see the first part of the body, as `RESPONSE_BODY`.
- The inspector process tells the proxy the IDs of the rules, and not what matched, as for a request. So a rule with the action `redirect` stops a response with its status (302) and no `Location`, as it does for a request: the address in the rule is not passed on.
- A rule of yours that turns the response body off for a request (`ctl:responseBodyAccess=Off`) makes the response of that request not inspectable. A route with `block` answers it with 503 and a route with `detect` sends it. The trial of an import does not look for this, so a rule set that does it is imported all the same.
- With the Core Rule Set, the rules of the response files add to a score (`tx.blocking_outbound_anomaly_score`), and rule 959100 stops the response when the score reaches `tx.outbound_anomaly_score_threshold` (4 by default), with the status code of the `SecDefaultAction` (403). The rules that matched are in `rules` of the log, and the score is in `score`. With `tx.early_blocking` set to 1, rule 959101 can stop a response as soon as its header section is known.
- The paranoia level of the generation applies. At level 2 and above, the CRS stops a response with a status code of 500 or more (rule 950100), so the error pages of the application are replaced with 403. Use level 1, or take that rule away for the routes that need it.

### False Positives and Exclusions

Ordinary pages and API answers pass with the rules of the CRS at paranoia level 1. A check against 30 samples (a top page, a blog, a product page, a cart, a search, code samples, a page that talks about errors and exceptions, JSON lists and an OpenAPI fragment, `robots.txt`, a CSV file, and so on) stopped none. It is not a guarantee. Start with `detect`, and read the log, before you use `block`. A response that holds one of the following is stopped.

- The text of an error of a database or of a language runtime (an SQL error of MySQL, Oracle, or Java; a PHP `Fatal error`; a Java stack trace; a Ruby `RoutingError`), whether the application leaks it, or a page shows it as an example (a help page, a bulletin board, or a viewer of logs).
- A listing of a directory (`Index of /`), and code in the response (`<?php`, or a first line `#!/bin/sh`).

To let such a route through, add a rule to a file that you give to `--rules` (see "`rules`" above). A rule in phase 1 that matches the path takes a rule of the CRS away for it:

```text
SecRule REQUEST_FILENAME "@beginsWith /support/errors/" \
    "id:1000301,phase:1,pass,nolog,ctl:ruleRemoveById=951230"
```

`SecRuleRemoveById 951230` takes the rule away for every route, and `tx.crs_skip_response_analysis` (set in `crs-setup.conf`) turns off the whole analysis of responses of the CRS. It is better to turn `inspect_response` on only for the routes that need it. `rules import --crs-off <file name>` leaves out a file of the CRS (for example `RESPONSE-951-DATA-LEAKAGES-SQL.conf`). The files named `RESPONSE-` work on responses only, so leaving one out does not change the inspection of requests.

### What a Client Can Still Do

Response inspection is a net for the leaks that show at the start of a response. These are the ways left for a client to get a response that is not read, or read only in part. Decide with them in hand whether a route needs more than this feature.

- Text that the client makes the application repeat before the leak. The first `inspect_response_body` bytes are read, and a leak behind them is not (`inspect_response_body` can be raised, at a cost; see "Cost" below). A search term or a name that the page echoes at the top can be as long as the request allows.
- A type that is not read. The type of the answer is the application's choice, but an application that makes it from the request (an extension, `Accept`, a parameter) lets the client choose a type that is not read, or no type, and such an answer is passed on (`skipped_type`).
- A slow answer. A route with `detect` passes an answer of which no byte came within `inspect_response_wait_ms`; on a route with `block` the answer that comes slowly is held for at most the time of the request. With one byte or more held, what has arrived is inspected, and the rest of the answer, which an application can send late, is not read.
- A response with a coding that the upstream applies on its own, or any response of a bypass route, is passed on (`skipped_encoding`, `skipped_bypass`).
- A request with `HEAD` has no body to read (`skipped_status`).
- A rule that you took away with an exclusion is not applied to the paths of the exclusion.

What the client cannot do any more: ask for a coded answer (`Accept-Encoding` is replaced), ask for a part of the answer (`Range` and `If-Range` are left out), and have a header section that is large skipped (it is cut for the inspector).

### Cost

An inspection of a response uses time of the inspector process (CPU) and an inspection slot (`kernel.slots`), like a request, and it holds the response before the first byte is sent.

- The time before the first byte grows by the time to read the first part of the body, and the time of the inspection. The cost does not grow with the length of the body after the first part, and it is about in proportion to the length of the first part (`inspect_response_body`).
- The CPU time for a response, measured with the CRS (paranoia level 1) and a first part of 16 KiB: about 1 ms for a response with no body, and about 0.4 ms for each KiB of an ordinary page (6 to 8 ms for 16 KiB). The words in the page change it. Rule 951100 of the CRS looks for 171 words of SQL error messages (`Error`, `Warning`, `Exception`, `Driver`, and others), and when a page has one of them, 17 regular expressions read it: 2 to 3 ms for each KiB, 30 ms for 16 KiB. A page that has the word `Warning` once costs about five times as much as the same page without it. The rules are not changed to make it cheaper. These figures were measured on a test host (CPU of the inspector process for one response, found in a test of the inspector alone); the constants of the relation in "Relations Between Values" (2 ms and 3 ms for each KiB) are not measured figures, but values chosen with room above the figures.
- `rules import --crs-off RESPONSE-951-DATA-LEAKAGES-SQL.conf` takes about 85% of this cost away, and the detection of SQL error messages is lost with it. That detection is the main use of this feature, so decide with the pages of your site in hand. The other `RESPONSE-` files cost little (about 0.4 ms for each KiB together).
- The request that is made up for the response runs the rules of phases 1 and 2 too (see "What the Rules See" above). The cost of inspecting requests does not change.
- An example (a test host with 8 CPUs that was shared with other work, HTTP/1.1, 8 connections, `slots` 2, `gomaxprocs` 2, the CRS with paranoia level 1, the default first part of 16 KiB; the figures are a guide and differ by host and by rules): a route with `block` served the same pages as the route with `off` at about one ninth of the requests per second for a page of 1 KiB, about one twentieth for a page of ordinary text of 16 KiB or 256 KiB, and about one fiftieth to one sixtieth for a page with common words of SQL messages. The median time of a response went from about 5 ms to about 50 ms, 110 ms, and 290 to 310 ms. With `slots` 4 and `gomaxprocs` 4, the page of 256 KiB with common words was served twice as often.
- A response never holds every slot. At most `slots - 1` responses (one when `slots` is 1) are in the inspection kernel at once, and the others wait in `response_queue`, for at most `inspect_wait_ms` (a response that has waited that long is dealt with as one that could not be inspected). So a request to another route finds a free slot even while a route with `inspect_response` is busy. In the same test, a plain `GET` of another route took 1.9 ms (median) and 6.4 ms (99th percentile) beside a busy route with `block`, against 1.7 ms and 3.0 ms alone (and 5.7 ms and 11.7 ms beside a busy route with `off`). The price is that fewer responses are inspected at once: with `slots` 2, one. If responses wait too long, raise `slots` (up to 4) and `gomaxprocs`, shorten `inspect_response_body`, or use `inspect_response` on fewer routes, and watch `tukuyomi_responses_waiting`.
- `kernel.verdict_wait_ms` has to be longer than the inspection that waits for all slots (see "Relations Between Values" above). A response whose inspection does not end in `verdict_wait_ms` is answered with 503 on a route with `block` (`reason`: `response inspection failed`), and the inspector process keeps using CPU until it ends.

### Log Lines, Metrics, and Limits

- A request whose response was inspected has one line in the request log. `rule`, `rules`, `severity`, and `score` tell what the response and the request found: `rule` is the rule that decided, `rules` has the IDs of the request and then those of the response (up to 16 in all), and `score` is the outbound score if the response decided. `reason` is `response blocked by a rule`, `response detected by a rule`, or `response inspection failed` (see "Request Log (`request`)" under "Logs" below). The body of the response and the values that matched are not logged.
- `tukuyomi_response_inspections_total`, `tukuyomi_response_cut_total`, `tukuyomi_response_uninspectable_total`, and `tukuyomi_responses_waiting` count and show it (see "Metrics (`/metrics`)" under "Monitoring" below). The WAF detection headers (`X-WAF-Hit`, `X-WAF-RuleIDs`) show the rules of the request only; what the rules found in a response is in the log.
- The request capture (`capture`) copies requests, and does not copy responses.
- The rule's decision is made on the part that was held. A leak that begins after `inspect_response_body` bytes, or after the time `inspect_response_wait_ms`, is not found, and a response that the upstream compresses, or whose type is not in the list, is not read. Use `inspect_response` as a net for the leaks that show at the start of a response, such as an error page, and not as the only protection against leaks.
- The responses of HTTP/2 and HTTP/3 clients are inspected in the same way as those of HTTP/1.1.

## Rule Sets and Generations

- A generation is a complete rule set created by `rules import`. It is identified by its fingerprint (the SHA-256 of the manifest). It does not change after it is created.
- A generation also records the engine that inspects requests with its rules (`rules import --engine`; if omitted, the engine of `kernel.default_engine`; if that is not set, `coraza`). The engines in this build are `coraza` (Coraza) and `modsecurity` (ModSecurity v3). The same files give a different manifest under a different engine, and so a different generation (a different fingerprint). A `modsecurity` generation can be imported, chosen, and started only when `kernel.engines` in the configuration has an inspector process.
- "Settings and Rules Added by the Inspector" applies to Coraza generations. For ModSecurity generations, see "ModSecurity Generations".
- Contents of the rules store:
  - `generations/<fingerprint>/`: the generations
  - `current.<engine>` (`current.coraza`, `current.modsecurity`): the generation chosen for each engine. A `current` written by an earlier version is also read (see "Chosen Generation per Engine" below)
  - `current.<engine>.new`: what is left over when choosing a generation stopped halfway. The next choice for the same engine cleans it up
  - `using/<fingerprint>`: the marker for a generation in use
  - `staging/`: an import in progress
  - `tries/`: the edited bundle of a try of an edit (see "Trying an Edit" in the [admin reference](admin-reference.md)); the next try cleans up what a try that stopped halfway left behind
  - `lock`: the lock for commands
- Only one command or admin process at a time can change the rules store. The next command cleans up what a command that stopped halfway left behind.
- The fingerprint detects accidental corruption and mix-ups, and a start whose contents differ from the fingerprint held by the running proxy. It does not prevent a process running as the same OS user (the inspector process runs as the same OS user) from rewriting the rules store. It is not authentication across restarts either.
- If a file of a generation in use is corrupted after the start, the next restart of the inspector process fails (exit 11 if a file differs from the manifest, a fingerprint mismatch if the manifest has changed). The inspection kernel then stops, treating this as a failure that a restart cannot fix, and the proxy also stops.

### Detect-Only Mode

- A generation created with `rules import --detect-only` also lets through the requests that an operator's rule would have blocked. When the proxy forwards such a request and returns the upstream's response, the request log has `class` `forwarded`, `reason` `detected by a rule`, and the ID of that rule in `rule`. A request that matched only rules that do not block (for example, `pass,log`) is allowed as usual: its `reason` is `forwarded`, and it has no `rule`.
- When `expose_waf_debug_headers` is enabled, the upstream's response to such a request has the WAF detection headers if there is a rule ID to report, and the ID of the rule that would have blocked the request comes last (see "WAF Detection Headers" below).
- It uses the same rule files as a generation in block mode; the only difference is whether it blocks. We recommend running in this form first, checking for false positives, adding exclusions, and then importing the generation in block mode again.
- Even a detect-only generation blocks on the rules in "Settings and Rules Added by the Inspector" below. The response to such a block can have the body of `block_response`. A request that an operator's rule would have blocked is let through, so `block_response` does not apply to it (a 502 for an upstream failure can still have the body of `upstream_error_response`).
- A Coraza detect-only generation adds marker rules (IDs 4000010 and 4000011) before and after the rules. If an operator's rule removes or skips them, the request cannot be inspected and gets 503. It is never silently blocked or passed through. A ModSecurity generation does not add marker rules.

### Settings and Rules Added by the Inspector

In a Coraza generation, the inspector process adds the following after the operator's rules. Operator rules cannot change them (for a ModSecurity generation, see "ModSecurity Generations" below).

- The inspection engine is On, it reads the body, and it refuses a body that exceeds the body limit. JSON nesting is limited to 64 levels.
- The inspector process uses rule IDs 4000001 to 4000005 (in order, they block on a body parse failure, on reaching the limit on the number of arguments, on a URI parse failure, on a parse failure of an XML body that was cut (see "Inspection of XML Bodies" below), and on a multipart body that applications can read in different ways (see "Multipart Bodies" below)). It also uses 4000010 and 4000011 in a detect-only generation, and 4000012 and 4000013 in every Coraza generation (they make a request that is made up for a response never stop it; see "What the Rules See" under "Response Inspection" above). If an operator's rule uses one of these IDs, the rule set of that generation cannot be built. In a generation in block mode, a rule set that uses 4000010 or 4000011 can be built, but it can no longer be imported again as a detect-only generation, so do not use them there either.
- A rule that contains any of the following is rejected. The first two items are checked by the name of the directive. The others are checked on the text with white space and quotation marks removed, ignoring case, so they also match words inside `msg`.
  - `Include`, `SecIgnoreRuleCompilationErrors` (even if the argument is `Off`)
  - Directives whose names start with `SecAuditLog`, `SecDebugLog`, or `SecUpload`
  - `ctl:ruleEngine`, `ctl:requestBodyAccess`, `ctl:requestBodyLimit`
  - `@inspectFile`, `@rbl`, `setenv:`
  - The variable names `reserved_body_cut`, `reserved_xml_error`, and `reserved_response`
  - A `setvar` without a value (`setvar:tx.name` or `setvar:!tx.name`) and the macro `%{JSON}` (also `%{JSON.name}`). Specify a value even when removing a variable, as in `setvar:!tx.name=1`. A comma inside quotation marks also counts as a separator, so a `setvar` whose name has a comma, such as `setvar:'tx.a,b=1'`, is rejected too
- If an operator's rule changes body processing (for example with `ctl:requestBodyProcessor`) or removes one of the rules above at run time, so that the proxy cannot verify that inspection has finished, the request gets 503. For other requests that a ModSecurity generation treats as uninspectable, see "ModSecurity Generations".

### Multipart Bodies

Rule 4000005 blocks a `multipart/form-data` body that applications can read in different ways. In such a body, the rules may see another field or file name than the application does. The rule blocks in a detect-only generation too, and gives 403 (in a Coraza generation, the `status` of a phase 2 `SecDefaultAction` if there is one). With both engines, it blocks a body with any of the following:

- A `boundary` that is not in quotation marks and has a character other than letters, digits, and `+_-.`
- A part with `filename*` but no `filename`
- A backslash in a `name` that is in quotation marks, or `{`, `}`, or `*` in a `name` or `filename` that is not
- A header of a part that is folded onto the next line
- Both CRLF and LF line endings among the boundary lines and the header lines of the parts
- A multipart body inside a part

In a Coraza generation, the rule also blocks a body with one of these:

- No closing boundary (in a ModSecurity generation, rule 4000001 blocks it as a body parse failure)
- More than 100 files (a ModSecurity generation does not limit the number of files)

These lists name the common cases. The rule blocks whenever the engine sets one of these variables:

- Coraza: `MULTIPART_STRICT_ERROR`
- ModSecurity: `MULTIPART_INVALID_QUOTING`, `MULTIPART_INVALID_PART`, `MULTIPART_DUPLICATE_PART_HEADER`, `MULTIPART_HEADER_FOLDING`, `MULTIPART_INVALID_HEADER_FOLDING`, `MULTIPART_CRLF_LF_LINES`, or `MULTIPART_MISSING_SEMICOLON`. The `MULTIPART_STRICT_ERROR` of ModSecurity is not used, because it is also set for bodies that every application reads the same way, such as one whose `boundary` is in quotation marks.

The rule does not block a body that was cut at the inspected length (`inspect_body`), because the cut itself can make parsing fail.

### Operator Responsibilities

- Intentionally removing blocking rules with `ctl:ruleRemoveById`, `SecRuleRemoveById`, and so on is left to the operator's judgment and is not refused.
- Of the ways to skip rules by mistake, the import and the inspector process detect only `SecMarker` mistakes (a `skipAfter` to a `SecMarker` that does not exist or comes earlier, a mistyped name).
- Parsing can fail when a body is cut in the middle. So if an operator adds the rules that look at `REQBODY_ERROR` and `MULTIPART_STRICT_ERROR` (200002, 200003) from the recommended configuration of Coraza or ModSecurity, those rules also block a body that was cut to its first part.
  - Rules 4000001 and 4000005 of the inspector process do not block on a parse failure of a cut body. A parse failure in a cut XML body is blocked by rule 4000004.
  - CRS 4.25.3 has no rule of this kind.
- With its default settings, CRS 4.25.3 allows `application/<name>+json` and `application/soap+xml`, but blocks other `application/<name>+xml` types, such as `application/atom+xml` (rule 920420). To accept a type that the proxy supports, add it to `tx.allowed_request_content_type` (rule 900220) in `crs-setup.conf` before the import. This setting cannot change which types the proxy refuses with 415.

### ModSecurity Generations

A generation created with `rules import --engine modsecurity` inspects requests with libmodsecurity (ModSecurity v3.0.19). The inspector process is a separate executable (`tukuyomi-inspector-modsecurity`), set in `kernel.engines.modsecurity.inspector` in the configuration (see the [build and deployment guide](../build/binary-deployment.md)). The import procedure, `--detect-only`, bypass routes, and the CRS import are the same as for Coraza generations. The trial inspects three requests and omits the XML `POST /`. When the engine is chosen per upstream, the same request can give a different result depending on the engine. The differences are summarized in the second half of this section (for how to choose an engine, see "Choosing the Inspection Engine" below).

Settings and rules added by the inspector process (operator rules cannot change them):

- The inspection engine is On, body reading is enabled, and JSON nesting is limited to 64 levels. The inspector process sets these three after the operator's rules. ModSecurity uses the value that was set last, so writing `SecRuleEngine`, `SecRequestBodyAccess`, or `SecRequestBodyJsonDepthLimit` in a rule has no effect.
- The limits on the body and the arguments are not set in ModSecurity. The inspector process counts them itself. The number of arguments is limited to 1000 each for the query, a form body, a JSON body, and a multipart body. Above that, rule 4000002 blocks (for JSON, the number of values and the number of non-empty arrays are counted separately; for multipart, only the fields are counted, not the files).
- ModSecurity also has a limit of its own that no setting changes. The names and values of the arguments that it makes from a JSON body may take 64 KiB in all, or 8 times the length of the body if that is more. Above that, rule 4000001 blocks the body as a parse failure.
- Of the `SecDefaultAction` directives for one phase, only the ones in the file loaded last have an effect. In a file that is loaded after the CRS, they apply to the CRS rules of that phase as well.
- Rule IDs 4000001 to 4000013 are reserved for the inspector process. If an operator's rule uses one of them, the rule set of that generation cannot be built, whatever the mode. A ModSecurity generation does not add the marker rules (4000010, 4000011), even in a detect-only generation, and does not inspect responses.
- Rules 4000001 (body parse failure), 4000002 (limit on the number of arguments), 4000003 (URI parse failure), and 4000005 (a multipart body that applications can read in different ways; see "Multipart Bodies" above) block with 403, even in a detect-only generation. 4000001 and 4000005 do not block a body that was cut at the inspected length.

In the import trial, the inspector process reads and checks the rule files. If any of the following is present, the inspector process does not start (exit 11) and the import fails. A line that starts with `rules import: the inspector said:` on standard error (the `detail` of `trial` in the admin API) gives the reason and the name of the rule file. Even syntax that ModSecurity can read is rejected unless it is in the fixed form that can be checked, so a harmless rule may be rejected.

- Files: a file with CR at the end of a line (CRLF line endings), a file that contains NUL, and a file that does not end with a newline
- Syntax: anything not in the fixed form. For example, a phase in quotes such as `phase:'request'`.
- Directives: the directives you can use are `SecRule`, `SecAction`, `SecDefaultAction`, `SecMarker`, `SecRuleRemoveById`, `SecRuleRemoveByTag`, `SecRuleRemoveByMsg`, `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag`, `SecRuleUpdateTargetByMsg`, `SecRuleEngine`, `SecRequestBodyAccess`, `SecRequestBodyJsonDepthLimit` (accepted but without effect), `SecComponentSignature`, `SecAuditEngine Off`, and the response body directives (`SecResponseBodyAccess`, `SecResponseBodyLimit`, `SecResponseBodyLimitAction`, `SecResponseBodyMimeType`, `SecResponseBodyMimeTypesClear`). Others are rejected. For example:
  - `Include`, directives whose names start with `SecRemoteRules`, `SecIgnoreRuleCompilationErrors`
  - Directives whose names start with `SecAuditLog`, `SecDebugLog`, or `SecUpload`, `SecTmpSaveUploadedFiles`, `SecDataDir`, `SecTmpDir`
  - Directives that set the limits on the body and the arguments (`SecRequestBodyLimit`, `SecRequestBodyNoFilesLimit`, `SecRequestBodyLimitAction`, `SecRequestBodyInMemoryLimit`, `SecArgumentsLimit`)
  - Directives that ModSecurity does not know
- Actions: the actions you can use are `accuracy`, `allow`, `auditlog`, `block`, `capture`, `chain`, `ctl`, `deny`, `drop`, `expirevar`, `id`, `initcol`, `log`, `logdata`, `maturity`, `msg`, `multiMatch`, `noauditlog`, `nolog`, `pass`, `phase`, `redirect`, `rev`, `setrsc`, `setsid`, `setuid`, `setvar`, `severity`, `skip`, `skipAfter`, `status`, `t`, `tag`, `ver`, and `xmlns`. Others are rejected, including `exec` and `setenv`.
  - The `ctl` settings you can use are `auditEngine`, `auditLogParts`, `forceRequestBodyVariable`, `parseXmlIntoArgs`, `requestBodyProcessor`, `ruleRemoveById`, `ruleRemoveByTag`, `ruleRemoveTargetById`, and `ruleRemoveTargetByTag`. Others are rejected, including `ruleEngine`, `requestBodyAccess`, and `requestBodyLimit`.
  - A rule that has both an action that blocks the request (`deny`, `drop`, `redirect`, `block`) and `nolog` or `noauditlog` is rejected, because it would no longer be clear which rule blocked. `nolog`, `noauditlog`, or `skipAfter` in `SecDefaultAction` is also rejected.
  - A `skipAfter` whose `SecMarker` does not come after it (in the same file or in a file loaded later) is rejected.
- Operators: `@inspectFile`, `@rbl`, `@validateDTD`, `@validateSchema`, `@fuzzyHash`, `@geoLookup`, `@gsbLookup`, `@rsub`, and `@validateHash` are rejected. The operators that read a file (`@pmFromFile`, `@pmf`, `@ipMatchFromFile`, `@ipMatchF`) can be used only for a file in the rule set, written with a path of only letters and digits, `.`, `_`, and `-`. The path is either a path in the rule set (such as `rules/<name>`) or a path relative to the directory of that rule file.
- Variables and lengths: the variable `ENV` is rejected. A list of variables can have up to 256 entries, and rules joined with `chain` can have up to 64.
- Character sequences: separately from the reading above, the inspector process removes whitespace and quotes from the text of a rule and searches it, ignoring case, for `ctl:ruleEngine`, `ctl:requestBodyAccess`, `ctl:requestBodyLimit`, `exec:`, `setenv:`, `@inspectFile`, `@rbl`, `@validateDTD`, `@validateSchema`, and `@fuzzyHash`. A rule is rejected even if the sequence is inside `msg`.
- Mismatch with the reading: the inspector process compares the rules that ModSecurity built with what it read. A rule that does not match is rejected.

Intentionally removing blocking rules with `ctl:ruleRemoveById`, `SecRuleRemoveById`, and so on is left to the operator's judgment and is not refused, as with Coraza generations.

The differences from Coraza generations are as follows. The same rules and requests can give different results.

1. In a detect-only generation, after an operator's rule has decided that a request is to be blocked, ModSecurity skips only the rules that remain in that phase. As a result, `rules` (the matched rules) and `score` in the log can be shorter and smaller than in a Coraza generation. `X-WAF-RuleIDs` can list fewer IDs than it does with a Coraza generation for the same reason.
2. When parsing of a body cut at the inspected length fails, ModSecurity does not pass the part of the body after the point where parsing stopped to the rules. When parsing does not start because of a `Content-Type` parameter (for example, when `Boundary=` is written in capitals), ModSecurity passes no body at all. For a body that was not cut, a parse failure is blocked by 4000001.
3. For a request-blocking rule with `multiMatch`, and for a request-blocking `SecAction` without `msg`, ModSecurity treats every request that they blocked as uninspectable. It gets 503, and the proxy does not let it through.
4. If a regular expression written in a variable selection such as `ARGS:/re/` fails, ModSecurity leaves no failure marker, so the request is not treated as uninspectable. A failure of `@rx`, `@verifyCC`, `@verifyCPF`, `@verifySSN`, or `@verifySVNR` is treated as uninspectable.
5. The values of a JSON body go only into `ARGS`, not into `ARGS_POST` (CRS reads `ARGS`).
6. The multipart bodies that rule 4000005 blocks differ a little (see "Multipart Bodies" above).
7. A non-empty body of an XML type is inspected in a Coraza generation. A route to a ModSecurity generation refuses it with 415 (see "Inspection of XML Bodies" below).

The following requests are treated as uninspectable in a ModSecurity generation and get 503. In a Coraza generation, they are not.

- A request for which the regular expression of a rule failed or reached the match limit (except those in 4)
- A multipart body with an empty boundary (`boundary=` or `boundary=""`). This is because ModSecurity parses nothing of this body.
- A non-empty body with two or more `Content-Type` headers. However, the proxy refuses it first with 415 (see "Body Types"), so it does not reach the inspector process.

As with Coraza generations, a request for which the inspector cannot verify that inspection has finished, for example because body processing was changed, gets 503 (see "Settings and Rules Added by the Inspector").

### Choosing the Inspection Engine

Each upstream can have its own engine for inspecting requests. The engines are `coraza` and `modsecurity`.

- Choose it with the upstream's `engine`. Requests to an upstream that omits it are inspected by the default engine (`kernel.default_engine`; `coraza` if not set). The default engine is also used when `rules import` is run without `--engine`. For the form and the values that are rejected, see "`forward`" and "`kernel`" above.
- A request is inspected by the engine of the upstream it goes to. Only the inspection kernel of that engine is used, and the request is never sent to another engine. If that inspection kernel is unavailable, the proxy responds with 503.
- Depending on the engine, the same request can give a different detection result (see "ModSecurity Generations").
- An upstream that uses an engine whose chosen generation is in detect-only mode does not block a request that an operator's rule would have blocked. At start, reload, and `config check`, the proxy writes an `upstream <name>: engine <engine>, mode detect` line for each such upstream (it starts with `start:`, `reload:`, or `config check:`).

Admin route:

- With `managed`, the admin route (`admin.route`) is inspected by the default engine.
- For the default engine, use a generation in which the import route is a bypass route (for the reason, and for what to do when you change the default engine, see "Bypassing Inspection for the Import Route" in the [admin reference](admin-reference.md)).
- Without `managed`, requests to an upstream that forwards to the admin process are inspected by that upstream's engine (see "`admin`" above).

Servers at the same address:

- A configuration in which upstreams that have a server at the same address use different engines is rejected (`two upstreams with a server at the same address have different engines`). Otherwise, a client could reach the same server through the upstream with the weakest engine or mode, just by choosing `Host`.
- For a server written as an IP literal, addresses are compared by the canonical form of the IP address (an IPv4 address written in IPv6 form is the same as the IPv4 address) and the port. For a server written as a name, they are compared by name and port. Different names that point to the same IP address are not recognized as the same address. The operator must give the same engine to upstreams that reach the same server under different names.

Engines to start:

- The proxy starts every engine that has a chosen generation and has an inspector process in the configuration. The default engine goes first, and the others in name order. It also starts an engine that no upstream uses.
- The default engine and the upstream engines need a chosen generation. If there is none, both start and `config check` reject the configuration with `rules store refused: no generation is chosen`.
- When the default engine has no chosen generation and another engine has one, the configuration is rejected with `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine`. This happens, for example, when you update a host on which a ModSecurity generation was chosen with an earlier version. Write `kernel.default_engine`, or choose a generation for the default engine (see "Version Updates" below).
- An engine that has started keeps running until the proxy stops, even if you run `rules deactivate`.

Number of processes and memory estimates:

- One proxy always runs, plus one inspector process for each engine that has started. When only Coraza is started, there is one inspector process.
- The number of inspector processes increases in the following cases.
  - During a generation switch, that engine has one more inspector process. Only one switch at a time can run in the whole proxy, so there is at most one extra. The inspector processes that are child processes of the proxy therefore number at most the number of started engines plus 1.
  - A trial (`rules import` and an import through the admin API) starts one inspector process.
- The admin process, the records shipper, the search process, and the notification process are separate from these.

The memory estimate has three parts: the values measured for each inspector process, an estimate made by adding them, and a measurement with two engines started. The unit is MiB. The values change with the host and the content of the requests.

- The values measured for each inspector process. They were measured with the executables of this version and CRS 4.25.3 as `scripts/fetch-crs.sh` fetches it, on a Linux host with 4 logical CPUs and 8 GiB of memory, with only one engine started.

  | Process | Right after start | After requests up to 16 KiB | After streaming a 1 MiB body |
  |---|---|---|---|
  | Coraza inspector process | about 57 to 60 | about 69 | about 80 to 88 (maximum about 93). It does not go back to the value for up to 16 KiB |
  | ModSecurity inspector process | about 37 | about 37 | about 37 to 42 (maximum about 49) |

  The 1 MiB column is the value with `proxy.inspect_body` set to 1 MiB and 1 MiB form and JSON bodies streamed. When `inspect_body` is the recommended 16 KiB, the values for up to 16 KiB apply.
- The estimate made by adding. It adds up the values above that were taken under the same conditions, and is not a measured total. The proxy is not included.
  - When two engines are started, about 94 to 106 for ordinary requests (the sum of about 57 to 69 for Coraza and about 37 for ModSecurity). The maximum while a 1 MiB body is streamed is about 142.
  - When one generation switch and one trial overlap, the estimate is about 235 for ordinary requests and about 272 at the maximum while a 1 MiB body is streamed. The figures of about 235 and about 272 include an assumption: the process that runs the trial is assumed to use about 10 itself, the same as the proxy right after start (not measured).
- The measurement with two engines started. A Core Rule Set generation was chosen for both engines, and a few ordinary requests and a few SQL injection requests were sent. After that, the resident memory (VmRSS) was about 11 for the proxy, about 64 for the Coraza inspector process, and about 36 for the ModSecurity inspector process. The conditions (generation and requests) differ from those of the per-process measurements, so the values do not match. No 1 MiB body was streamed. During a generation switch, the number of inspector processes rose from 2 to at most 3.

An engine that no upstream uses:

- An engine may be running that no upstream uses and that is not the default engine, for example when you start ModSecurity to try it out. Even for such an engine, if its inspection kernel fails, the whole proxy stops, writes a `stop: the kernel failed, engine <engine>: <reason>` line, and exits with 1 (see "`kernel`" above). For example, when `kernel.restarts` is 0 and you stop the inspector process of that engine with SIGKILL, the proxy writes a `stop: the kernel failed, engine <engine>: BudgetExhausted` line and stops.
- After trying it out, clear that engine's choice with `rules deactivate`. From the next restart, that engine does not start. The running proxy does not stop an engine that has started, so restart the proxy to stop it (see "Chosen Generation per Engine" below).

Steps to change the default engine:

Changing the default engine also changes the inspection engine of the upstreams that omit `engine`. For an upstream you do not want to change, first write its current engine in `engine`. `kernel` cannot change while running, so changing `kernel.default_engine` requires restarting the proxy. The following example shows the steps to change the default engine from `coraza` to `modsecurity` in a configuration with `managed`. Run the commands as the same OS user as the service.

```text
tukuyomi-proxy rules import <config> --engine modsecurity --crs <crs-dir> --rules <rules-file> --routes <routes-file>   # the generation for the new default engine; do not choose it yet
tukuyomi-proxy managed import <config> <document>         # a version that writes the current engine in engine for every upstream
tukuyomi-proxy managed activate <config> <version>        # select the version made above
kill -HUP <proxy-pid>
   reload: configuration replaced <sha256> managed <version>
tukuyomi-proxy rules activate <config> <fingerprint>      # the generation for the new default engine; do not send SIGUSR1
tukuyomi-proxy rules list <config>                        # two lines have the current marker (the Coraza generation and the ModSecurity generation)
(write "default_engine": "modsecurity" in kernel of the configuration file)
tukuyomi-proxy config check <config>                      # accepted
(restart the proxy and the admin process)
   start: rules engine modsecurity
   start: rules engine coraza
```

- Create the generation for the new default engine with the first `rules import`. Put the CRS tuning for the admin Host (see "CRS Tuning for the Admin Host" in the [admin reference](admin-reference.md)) and the bypass route for the import route (see "Bypassing Inspection for the Import Route" in the admin reference) into that generation as well.
- Choose that generation before you write `kernel.default_engine`. As long as you do not send SIGUSR1, that engine does not start and the proxy keeps running.
- If you write `kernel.default_engine` and run `config check` before you choose the generation, the configuration is rejected with `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` (exit 1). Start also rejects it with the same message.
- SIGHUP to the running proxy is refused with `reload: configuration refused: kernel cannot change while running`, even if `config check` says `accepted`. To make the change, restart.
- After the restart, the `start: rules engine` lines appear with the default engine first. Requests to the admin route are inspected by the new default engine, and requests to an upstream that has `engine` are inspected by the engine written there (`engine` in the request log).
- The admin process also reads `kernel.default_engine` from the configuration file, so restart it together with the proxy (see "Admin Screens" in the [admin reference](admin-reference.md)).

### Chosen Generation per Engine

The rules store holds one chosen generation for each engine.

- The files are `current.coraza` and `current.modsecurity`. The content is the fingerprint of the generation (64 lowercase hexadecimal digits) and a newline, 65 bytes in all.
- `rules activate <config> <fingerprint>` writes `current.<engine>` for the engine of that generation. It writes to `current.<engine>.new`, syncs, and then replaces the file, so half-written content is never read even if the command stops halfway. A `current.<engine>.new` left behind by a command that stopped halfway is never read. The next `rules activate` for the same engine removes it.
- `rules list` puts the `current` marker on the chosen generation of each engine. If generations are chosen for two engines, the marker is on two lines.

The `current` written by an earlier version:

- This version does not write `current`. A `current` written by an earlier version is read as the chosen generation of the same engine. If an engine has no `current.<engine>` and the generation that `current` points to belongs to that engine, that generation is the chosen generation of that engine.
- After writing `current.<engine>`, `rules activate` removes the `current` that points to a generation of the same engine. So once you choose a generation with this version, the earlier version can no longer read that engine's chosen generation (see "Version Updates" below).
- If both `current` and `current.<engine>` exist for the same engine and point to different generations, the proxy uses neither and rejects them with `the current generation records of the engine disagree`. `rules list`, `config check`, start, and SIGUSR1 all behave the same way. This state arises, for example, when you choose again with an earlier version. Choosing that engine's generation again with `rules activate` writes `current.<engine>` and removes `current`, which resolves it.
- If `current.<engine>` points to a generation of another engine, or the content of the file is not valid, the proxy rejects it with `the current generation record is broken`. If the file cannot be read, it rejects it with `the current generation record cannot be read`.

`rules deactivate <config> <engine>`:

- It clears that engine's choice: it deletes `current.<engine>` and the `current` that points to a generation of the same engine, and writes the generation that is no longer chosen in a `<fingerprint> deactivated` line. From the next restart, that engine does not start.
- The running proxy does not stop the inspection kernel of an engine that has started. That engine keeps running until you restart the proxy. A SIGUSR1 before the restart writes a `reload: rules store refused: no generation is chosen` line (see "SIGUSR1 (Generation Switch)" above).
- It reads the configuration file and the selected version of the managed store. If the default engine or any upstream engine is that engine, it writes a `rules deactivate: the configuration uses the engine` line and refuses (exit 1). When the engine has no chosen generation, it also refuses, with a `rules deactivate: no generation is chosen` line (exit 1).
- With `managed`, when the configuration is rejected, for example because the selected version cannot be read, it writes a `rules deactivate: configuration refused: <reason>` line (exit 2). Of the `rules` commands, only this one reads the managed store.

Adding an upstream for an engine that is not running:

Follow these steps to have an upstream use an engine that has a chosen generation but is not running (for example, when no ModSecurity generation was chosen at start). A reload does not start an inspector process and refuses an upstream whose engine is not running, so start that engine with SIGUSR1 first. The following example adds a ModSecurity upstream `mod` to a proxy that has only Coraza running, in a configuration with `managed`.

```text
tukuyomi-proxy rules activate <config> <fingerprint-modsecurity>   # choose the ModSecurity generation; do not send SIGUSR1 yet
tukuyomi-proxy managed activate <config> <version>                 # a version that has the upstream mod; accepted because a ModSecurity generation is chosen
kill -HUP <proxy-pid>
   reload: SIGHUP
   reload: configuration accepted
   reload: configuration refused: the engine of an upstream is not ready (upstream mod)
kill -USR1 <proxy-pid>                                             # ModSecurity starts
   reload: SIGUSR1
   reload: generation <fingerprint-coraza> is already running
   reload: starting generation <fingerprint-modsecurity>
   reload: rules engine modsecurity
   reload: rules mode block
   reload: rules routes 0
   reload: generation <fingerprint-modsecurity> is ready, switched
kill -HUP <proxy-pid>
   reload: SIGHUP
   reload: configuration accepted
   reload: configuration replaced <sha256> managed <version>
```

- The first SIGHUP is refused because ModSecurity is not running. The proxy keeps running with the previous configuration, and the `refused` count of `tukuyomi_config_reloads_total` goes up by 1.
- If you start ModSecurity with SIGUSR1 first and then send SIGHUP, the reload is not refused.
- `managed activate` refuses without selecting the version if an engine used by the version's upstreams has no chosen generation (see "`managed`" above). So run `rules activate` first.

### Bypass Routes

The file for `rules import --routes <file>` is a JSON array of the following form:

```json
[
  {"host": "app.example.com", "path": "/api/uploads", "action": "bypass"}
]
```

- `host` is optional. Other setting keys are rejected. `action` can only be `bypass`.
- A request that matches a route is not inspected and is forwarded to the upstream. Its response does not have the WAF detection headers. The response is not inspected either, also on a route with `inspect_response` (`skipped_bypass`; see "Response Inspection" above).
  - The proxy does its own checks (the header section and the body size limit) before that. It does not check the body type (see "Body Types" below).
  - The upstream is chosen by a `forward` route or the default upstream, not by the bypass route. Matching a bypass route does not change the response to a request that gets 404, 403, or 421 there, a request refused by the global `access`, `reputation`, or `rate_limit` or by the host policies (403, 429), or a request refused by the admin route (`admin.route`) (421, 404, 403).
  - A bypass request does not take an inspection slot, so it passes even when inspection is busy or the inspector process is stopped.
- Routes belong to each engine's generation. A request is affected only by the routes of the running generation of the engine that inspects it (its upstream's engine). Routes in other engines' generations do not make that request a bypass.
- The form and the matching of `path` and `host` are the same as for `forward` routes. In addition:
  - `path` cannot be only `/` (it would remove inspection of all requests). Write it with 2 to 255 bytes.
  - `host` cannot contain a wildcard.
  - `path_regex` and `priority` cannot be written. A mistake in either could skip the inspection of a request that has to be inspected.
  - A generation can have up to 256 routes. The same combination of `host` and `path` cannot be written twice.
- A bypass route with `host` does not match a `Host` with a trailing `.` (`app.example.com.`), and the request is inspected, because the upstream might interpret it as a different host. A route without `host` also matches a `Host` with a trailing `.`.
- A request whose path can be read in more than one way (the forms listed in "Notes on using `access`") does not match a bypass route and is inspected.
- Routes are part of the generation's manifest and of its fingerprint. When the running proxy switches an engine's generation, it switches that engine's routes too.

## Protecting an API with an OpenAPI Document

`tukuyomi-proxy rules openapi` reads an OpenAPI document and writes rule files that make the traffic to an API follow it. You import the files with `rules import` (`--rules-before` and `--data`), so they go through the same steps as any rule set: import, trial, choice, switch with SIGUSR1, and going back to an earlier generation. The command reads no configuration file, does not open the rules store, and starts no inspector process. The proxy itself reads nothing of the document.

The rules only detect, unless you give `--block`. In a generation that blocks, a rule that detects writes a line to the log and lets the request through, and the CRS goes on blocking as before.

### What the Rules Check

The rules check a request only if it is inside the scope (see "The Scope" below). With `--block`, a request that fails a check gets the status in the table. Without it, the request is let through and the number of the rule is in the log.

| Check | Status |
|---|---|
| The path is not a path of the document (it ends in a `/` that the document does not have, it differs in letter case, or it can be read in more than one way, see "The Scope") | 404 |
| The method is not one of the methods of the path. `HEAD` is allowed for a path that has `GET` and no `HEAD`. A request that a browser makes to ask which methods it may use (`OPTIONS` with `Access-Control-Request-Method`) is let through, with none of the other checks, if it asks for a declared method | 405 |
| A parameter of the path is not of its type | 400 |
| The query has a name that the operation does not have (for a parameter that is an object, its own name and the names of its properties are allowed, and `name[...]` for a `deepObject`), a required parameter of the query or of the headers is missing, a parameter that is not an array is given more than once, or a value is not of its type | 400 |
| The request has a body for an operation that has none, or has none for an operation that requires one | 400 |
| The media type of the body is not one of the declared types (a declaration of `*/*` allows every type that the proxy takes at all, see "Body Types"; the proxy answers 415 to any other type before the rules run) | 415 |
| The JSON body does not follow its schema (Coraza only; see "The Two Engines") | 400 |

The type of a value is checked with these keywords: `type` (`integer`, `number`, `boolean`, `string`), `enum`, `format` (`uuid`, `date`, `date-time`, `int32`, `int64`), `minimum`, `maximum`, and the limits that go with them (an integer only), `pattern`, `minLength`, `maxLength`, and, for an array, `items`, `minItems`, `maxItems`, `explode` and `style` (`form`, `simple`, and `deepObject` for the names of the query).

An `integer` is written with digits and an optional `-`. With `format` of `int32` or `int64` the whole range of the type is taken, and no number beyond it. With no `format`, up to 40 digits are taken. The engines compare numbers of up to 18 digits, so with `minimum` or `maximum` a number of 19 digits or more is decided by its sign instead: a positive one is above every maximum and a negative one is below every minimum that the command takes. A limit is written as a whole number from -9007199254740991 to 9007199254740991; one beyond that is declared and not checked. An integer value of 19 digits or more is taken only without zeros at its start (`0000000000000000005` is not taken as 5).

The rules also add the method of each declared operation (`PUT`, `PATCH`, `DELETE`, and so on) to `tx.allowed_methods` of the CRS, for that operation only, so that rule 911100 of the CRS does not block it. Every other request keeps the list that the CRS has.

### What the Rules Do Not Check

- Security (`security` and `securitySchemes`), parameters in cookies, responses, `servers`, callbacks, webhooks, and `allowReserved`. Each is a line of the report, and so is `servers` when a path of it does not fit `--prefix`, and `nullable` where there is no `type` beside it (a null is then refused).
- The properties of an object in the query, and of a `deepObject`: only the names are checked (and, for a `deepObject` and for a name such as `page[size]` that is required, that a name of the parameter is in the query). For a required object of the form style, that any of its properties is there is not checked, and the report says so. If the object allows properties that the document does not name, the names of the query are not checked for that operation, and the report says so.
- A value that is empty in a parameter that has `allowEmptyValue: true`: it is let through.
- The content of a body that is not JSON (`multipart/form-data`, XML, `application/x-www-form-urlencoded`). Its type, and whether there is a body, are checked.
- The schema of a JSON body, when the engine is ModSecurity.
- The schema of a body that is longer than `proxy.inspect_body`: only the first part of such a body is inspected, and the rule that checks the schema does not run on it, so the request is let through.
- `Allow` is not added to the answer to a 405.
- Whether a value is the right length in characters. The rules count bytes. The count is exact for a value that has no character outside ASCII: one that the type, an `enum`, a `format`, or a `pattern` that begins with `^` and ends with `$` holds to ASCII, and any other value that has no byte above 0x7f. A value that has other characters is held to 1 to 4 bytes for a character: `maxLength` of 10 lets through 5 Japanese letters (15 bytes) and stops a value of more than 40 bytes, and stops 11 letters of ASCII. `minLength` stops a value that has fewer bytes than the minimum, and lets through a value of other characters that has enough bytes and too few characters. The report has a note for each place where the length is checked in this way.

### The Two Engines

| | Coraza | ModSecurity |
|---|---|---|
| Path, method, parameters, media type, body or not | Yes | Yes |
| JSON Schema of a body (`@validateSchema`) | Yes. One file for each schema, with `--data` | No. The command says how many operations have a schema that is not checked |
| File to import | `openapi-<name>-coraza.conf` | `openapi-<name>-modsecurity.conf` |

A keyword of a schema of a body that the engine does not read (`format`, for example) is not checked, and the report says so.

Run the command once for each engine that inspects the host. Run both in the same directory with the same `--name`: the two files then have the same numbers for the same checks.

### The Scope

A request is inside the scope when its `Host` is one of the `--host` names (the case, one dot at the end, and the port do not matter; `*.example.com` stands for one label or more, so `a.example.com` and `a.b.example.com` and not `example.com`, as in a route) or is a `Host` that the proxy cannot read (the default upstream may send such a request to the same back end), and its path is one of these. The path is the one after one decoding.

- It starts with the prefix, in any letter case, followed by a `/` or the end of the path.
- Or it does after `//`, `/./` and `/../` are resolved, where `;` and the text after it are allowed after each segment of the prefix, and so are dots and spaces at the end of a segment (`/API/v1`, `//api/v1`, `/x/../api/v1`, `/api;a=b/v1`, `/api./v1`).
- Or it does after the path is decoded a second time (`/%2561pi/v1` is `/%61pi/v1` after one decoding, and `/api/v1` after the second), and resolved as above. A page that is not for the API is affected only if its path, decoded a second time, starts with the prefix.
- Or it has a form that a back end may read in a second way, and that ordinary pages do not have: a control character, `\`, `/.;`, `/..;`, or `%2e`, `%2f`, `%25` or `%5c` that is left after one decoding.

A path inside the scope that can be read in more than one way gets 404 (`\`, `;`, `//`, a segment of `.` or `..`, and `%2e`, `%2f`, `%25`, `%5c` and `%00` in either case, in the target as it was sent; the same forms as in "Notes on using `access`" under "`forward`"). A path outside the scope is not touched. With `--prefix /` every path of the host is inside.

With `--prefix /api/v1`, these paths are inside the scope: `/API/V1/x`, `//api/v1/x`, `/api//v1/x`, `/api/./v1/x`, `/x/../api/v1/x`, `/api;x=1/v1/x`, `/api/v1;jsessionid=1/x`, `/x/..;/api/v1/x`, `/api/v1/..;/v1/x`, `/%61pi/v1/x`, `/%2561pi/v1/x`, `/api%2fv1/x`, `/api%5cv1/x`, `/api\v1/x`, `/api%252fv1/x`, `/api%00/v1/x`, `/api/v1%09/x`, `/api./v1/x`, `/api/v1%20/x`. These are outside: `//images/x.png`, `/shop;jsessionid=1`, `/static/a%20b.png`, `/search/100%25`, `/api/v10/x`, `/other//x`, `/files/a.tar.gz`, `/a;b/c;d`. Not covered: an overlong UTF-8 form of `/` (`%c0%af`), the full-width solidus (`%ef%bc%8f`), short file names of Windows (`API~1`) and names of NTFS streams.

Other hosts that the same engine inspects are not touched. A request with another `Host` is outside the scope even if the default upstream sends it to the same back end: list every `Host` that reaches the API with `--host`.

### Running the Command

```text
tukuyomi-proxy rules openapi <document> --host <host>... --prefix <path> --out <dir> [--name <name>] [--engine <name>] [--block] [--id-base <number>] [--allow-unenforced]
```

| Option | Content |
|---|---|
| `<document>` | An OpenAPI 3.0 or 3.1 document in JSON, a regular file that is not a link, up to 4 MiB. YAML and Swagger 2.0 are not read: convert YAML to JSON with another tool first |
| `--host <host>` | A name of the host (letters, digits, `-`, and `.`), or `*.` and a name, which stands for one label or more before the name. 1 to 16 times. No port |
| `--prefix <path>` | The path under which the API is served, such as `/api/v1`, or `/`. The paths of the document are added to it. Letters, digits, and `. _ ~ - : @ ! $ & ' ( ) * + , =` in segments, no `/` at the end. A `+` is a plus sign: it is not read as a space in a path |
| `--out <dir>` | The directory of the files. It must exist and must not be a link |
| `--name <name>` | 1 to 32 letters, digits, `_` and `-`. The default is `api`. It is in the names of the files and of the markers, so two documents in one generation need two names |
| `--engine <name>` | `coraza` (the default) or `modsecurity` |
| `--block` | Make the rules block. Without it they only detect |
| `--id-base <number>` | The first of 10000 numbers for the rules, a multiple of 10000 from 10000 to 90000 (zeros at the start do not matter). The default is 60000 |
| `--allow-unenforced` | Write the files although the document declares something that no rule checks (see "What the Command Refuses") |

The command does not run as root. It takes a lock on `<dir>/openapi-<name>.lock`, so that two runs do not write the same files, and a second run is refused.

### The Files

All files are written whole under a temporary name and then renamed, and the table last. A name that is taken by something that is not a regular file is refused before anything is written. The command does not delete files.

| File | Content | Use |
|---|---|---|
| `openapi-<name>-<engine>.conf` | The rules | `rules import --rules-before` |
| `openapi-<name>-<n>.json` | A JSON Schema of a body, for Coraza only. One file for each different schema | `rules import --data` |
| `openapi-<name>.table.json` | The table of the numbers of the rules (see "Reading the Numbers in the Log"). Keep it with the document: the next run reads it | Not imported |
| `openapi-<name>-<engine>.report.txt` | What is not checked, what was left out, and the numbers of the rules by operation | Not imported |
| `openapi-<name>.lock` | The lock. It is empty | Not imported |

### Importing, Updating, and Going from Detecting to Blocking

The command writes the paths of the files that you import, and the lines to import them, to the standard output. Fill in `<config>`, `<crs>` and `<fingerprint>`.

```text
$ tukuyomi-proxy rules openapi api.json --host api.example.com --prefix /api/v1 --out oas
oas/openapi-api-coraza.conf
oas/openapi-api-1.json
# The first time (fill in <config> and <crs>, and add the --rules, --data and other options that you use):
tukuyomi-proxy rules import <config> --crs <crs> --rules-before oas/openapi-api-coraza.conf --data oas/openapi-api-1.json
# The next time, from the generation that has the files of the last time (fill in <config> and <fingerprint>):
tukuyomi-proxy rules import <config> --base <fingerprint> --put rules/openapi-api-coraza.conf=oas/openapi-api-coraza.conf --put rules/openapi-api-1.json=oas/openapi-api-1.json
```

1. Make the files, import them, choose the generation, and send SIGUSR1 (see "Rule Sets and Generations"). The rules only detect.
2. Watch the log (see below) and change the document, or the application, until the lines that you did not expect are gone.
3. Run the command again with `--block`, and import with the second line above. The same document and the same table give the same numbers.
4. To go back, choose the earlier generation with `rules activate` and send SIGUSR1.

An update that makes a schema file unused names it in the output (`#   --remove rules/openapi-api-3.json`). The file stays in the generation that you update from. If you want it out, add `--remove` for it to the update line; a generation that does not have the file refuses the command. The command does not delete files in `<dir>`.

A byte of a path that is not 0x20 to 0x7e is written as `\xNN` in the `$'...'` form that bash, zsh and ksh read.

The trial of `rules import` sends `GET /` with the `Host` `example.test`. Rules that block can stop it if `--prefix` is `/` and `--host` is `example.test`; give `--accept-block` to the import then (see "Accepting a Block in the Trial" in section 4.2 of the guide).

A generation that was imported with `--detect-only` lets through the requests that blocking rules would stop, as it does for the CRS: the log has `reason` of `detected by a rule` and the number of the rule in `rule`.

### Reading the Numbers in the Log

The log tells only the number of a rule. When the rules block, `rule` has the number of the check that stopped the request. When they only detect, the numbers are in `rules` (at most 16, and `rules_more` is `true` if there are more; the numbers of the CRS follow those of the rules of the document). Look the number up in `openapi-<name>.table.json` (`checks`), or in the report. Each entry has the operation, the check, and the status that the check gives when it blocks.

The numbers are 60000 to 69999 unless you change `--id-base`. A check keeps its number from run to run, by a key made of the operation and the check, as long as the table is kept. The numbers of checks that are gone are in `retired` and are not given again. If a document needs more checks than the 9999 numbers (500 operations with 8 parameters each do not fit), the command stops and says so. Split the document into parts that have each their own `--host` or `--prefix` (for example `/api/v1/users` and `/api/v1/orders`, with the paths of each part written after its prefix), and run the command for each part with its own `--name` and its own `--id-base`; import the files of all the parts together. Two parts that have the same host and the same prefix stop each other's paths with 404, because each part refuses a path that it does not have. If the table holds the numbers of many checks that are gone, a new table (without the table file) gives all the numbers again, and the checks then get other numbers. If a rule of your own has a number in the range, the import fails (a number twice). The numbers 1 to 99 above the base are the rules that every document has (the scope, the path that is not declared, and so on). The CRS, the inspector process (4000001 to 4000013), and the exclusions of the admin screen (4001001 to 4001999) do not use this range.

### What the Command Refuses

The rule is that a document must not look more protected than it is.

- **Refused** (exit 1; no file of the rules, no schema file and no table is written): a document that is not JSON, that has a key twice in one object, that is nested deeper than 64 levels, or is larger than 4 MiB; an `openapi` that is not 3.0.x or 3.1.x (Swagger 2.0 included); a `$ref` that is not `#/components/<kind>/<name>` of the same document, that has no target, or that is followed more than 16 steps or 100000 times in all; a path that is not allowed (`..`, an empty segment, `%`, `;`, `\`, more than one parameter in a segment, 256 bytes or more, more than 16 segments); two paths that can match one request when neither is the more exact (`/a/{x}/c` and `/a/b/{y}`) or that are the same with other names; two parameters of an operation that the rules cannot tell apart (the names differ only in letter case, or `a.b` and `a_b`); a parameter declared twice; a minimum that is above its maximum (`minLength`, `minItems`, `minimum`); more than 500 operations, 32 parameters in one operation, 60 different schemas of bodies; a byte in a name that is not 0x20 to 0x7e; a file of rules of 2 MiB or more or with a line of 60000 bytes or more; more checks than the range of numbers holds.
- **Declared and not checked** (exit 1 unless you give `--allow-unenforced`; the report lists them all): `pattern` that is not in the part that both engines read in the same way (no `.`, `\s`, `\b`, negated classes, lookaround, flags, lazy repetition, or a repeated group that holds a repetition or an alternative; counts up to 1000); a `pattern` in which a repeat can take the same characters as the repeat next to it, or as a part that may be absent between them (`[a-z]*[a-z]*`, `[a-z]*x?[a-z]*`), or that has more than three parts of this kind (PCRE2 tries every way to divide the value between such repeats, and a long value takes the time of the inspector; write one repeat, or put a character between them); a `pattern` in which a repeat without an end is followed by more than 32 characters that can be what it takes (`^[a-z]+[a-z]{801}`); a `pattern` that does not begin with `^` and has a repeat without an end, or can take more than 32 characters (the engines try it at every place of the value: write `^...$`); `minItems` or `maxItems` of more than 1000; a value in an `enum` that is not a text, number or boolean of 0x20 to 0x7e bytes, or more than 64 values; `multipleOf`, `uniqueItems`, and limits on a number that is not an integer, in a parameter; `style` other than `form`, `simple` and `deepObject`; an object as the value of a parameter (the names of its properties are allowed in the query, and nothing of the values is checked); a parameter with `content`; an array in a path; the name of a query parameter or header that cannot be written as a variable of a rule (its name is allowed, nothing of its value is checked); a keyword of a schema of a body that is not on the list of the command, or that is mistyped; a body whose media types the proxy always answers with 415 (for example `application/octet-stream`).
- **Left out** (a note in the report): `security` and `securitySchemes`, `servers` (and a path of `servers` that does not fit `--prefix`), responses, `allowReserved`, `allowEmptyValue` (an empty value is let through), `nullable` where there is no `type` beside it, lengths that are checked loosely, an operation for which the names of the query are not checked, cookie parameters, `Accept`, `Content-Type` and `Authorization` as parameters (OpenAPI says to leave them out), `format` values that are not checked, the media types with parameters, callbacks and webhooks, the content of bodies that are not JSON.

A body schema is written from a list of keywords, because `@validateSchema` leaves out, without any message, a keyword that it does not know (a mistyped `properties` is a check that is gone) and a `$ref` to an address (the value passes). Only `$ref` to `#/components/schemas/<name>` is written, as `#/$defs/<name>`. OpenAPI 3.0 is written as 2020-12 (`nullable`, the flags of `exclusiveMinimum` and `exclusiveMaximum`), and a property with `readOnly` is not asked for in a request.

### Limits

| Limit | Value |
|---|---|
| Document | 4 MiB, nesting of 64 levels, 500 operations, 32 parameters in an operation |
| Path | 255 bytes, 16 segments. A segment is a literal, or one `{name}` with literal text before and after it (`/users/{id}.json`, `/orders/{id}:cancel`) |
| Names | 128 bytes for a parameter, 64 bytes for `{name}` and for the name of a component |
| `enum` | 64 values of up to 128 bytes |
| `pattern` | 255 bytes, counts up to 1000 and 5000 in all |
| Schemas of bodies | 60 different files of up to 256 KiB. A file may refer to 100 components |
| `$ref` | A chain of 16, and 100000 references in all |
| Hosts | 16, 253 bytes each |
| File of rules | Under 2 MiB (the limit of `rules import`), and no line of 60000 bytes |
| Numbers | 9999 from the base |

### Cost

Every request that the engine inspects goes through the rules of the file, also a request outside the scope, because the engine steps over the rules that it skips. With 500 operations (about 2,200 rules, a file of 0.55 MB) the inspector process used 1 to 2 ms more of CPU for each request with Coraza (up to 2.2 ms for a request in the scope), and 0.6 to 1.2 ms more with ModSecurity, on top of about 1 ms of the CRS alone. The same measurement with 100 operations (about 440 rules) was 0.1 to 1.5 ms. The size of the file is far from the limit of the import. Use the smallest documents that you can, and one host for one engine. The longest value that the proxy takes in a query or in a header is about 4000 bytes. Of about 2,100 different patterns that the command took (drawn at random from the forms that it takes, each tried with 28 values of 3800 characters that do not match it), the slowest request took 3.3 ms with Coraza and 2.8 ms with ModSecurity, where a short value takes 1 ms, the CRS included. The patterns that the command refuses took longer: `^[a-z]*[a-z]*[a-z]*[a-z]*[0-9]$` took 230 ms and ended in a 503 with ModSecurity, and `[a-z]{738,1000}[A-Z][a-f0-9]\d(?:@\.)?` took 40 ms with Coraza.

### Exit Codes and Messages

| Exit | Meaning |
|---|---|
| 0 | The files were written |
| 1 | A document, a limit, a table or a directory was refused; something is declared and not checked and `--allow-unenforced` is not given; a write failed; the process runs as root |
| 2 | A wrong argument |

A line of the standard error starts with `rules openapi:` (a wrong argument starts with `rules:` and is followed by the usage). Text of the document in a message is written with every byte outside 0x20 to 0x7e as `\xNN`. The first line of a successful run has the counts (`39 operations, 323 rules, 10 schema files, 1 not checked`; `1 operation` and `1 schema file` for one). A refusal names the place in the document (`paths./users/{id}.get.parameters[0](id)`) and the reason, and when something is declared and not checked, one line for each (the first 20) and that no file of the rules was written.

### Notes

- A route that lets requests through without inspection (a bypass route) is not checked by these rules.
- The rules only see what the inspector sees. The body that the rules see is the first `proxy.inspect_body` bytes.
- If two documents are used for one engine, give them two names and two `--id-base`.
- The files are plain rule files. Do not edit them: run the command again.

## Managed Configuration

The managed configuration is a mechanism that stores sites (hosts and certificates), upstreams, routes, the default upstream, the global access control and rate limits, host policies, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` as versions in the managed store, outside the configuration file. Write `managed` in the configuration file to use it. You can edit it from the admin screens and the admin API and apply it to the running proxy (see "Managed Configuration Operations" in the [admin reference](admin-reference.md)). For the commands, see "`managed`" above. A configuration file without `managed` is read as before.

### Whether to Use the Managed Configuration

What you can do:

- You can edit the settings listed above in the admin screens and the admin API, check them, save them, and apply them to the running proxy. Applying advances the selected version only after the proxy has reloaded its configuration with that version, so a version that the proxy refused is never used at the next start (see "Applying" below).
- Saved versions remain, and you can go back to an earlier version (rollback, applying by name).
- Applying from the admin screens and the admin API is recorded in the admin process's configuration history, and the operations in the audit log (see "Configuration History" and "Audit Log" in the [admin reference](admin-reference.md)). Changes made with commands are recorded in neither.

What you need instead:

- Some setting keys can no longer be written in the configuration file. `forward` can have only `resolve_timeout_ms`, and the `certificates` of a TLS listener, the global `access` and `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` cannot be written either (the configuration is rejected if you write them). Write these in a version. `reputation_store`, which says where the list of IP reputation is kept, stays in the configuration file, and so does `capture`, which says where the copies of requests are kept (the `capture` of a route is written in a version).
- If the configuration has `admin`, the admin route (`admin.route`) is required (see "`admin`" above). The proxy creates the admin route, and neither the global settings nor the host policies apply to it. The only network restriction that applies to the admin route is `allow_cidrs` of `admin.route.access`.
- `managed` (whether it is present) and `managed.dir` are setting keys that cannot change while running, so when you add or remove `managed`, restart the proxy and the admin process (a configuration reload is refused).
- Requests to the admin route are also inspected by the WAF, with the default engine. Check and save requests from the admin screens can contain a certificate and a private key, and the HTML of a response body, so a generation in block mode can block them. For the default engine, use a generation that has those two paths as bypass routes (see "Admin Route with the Managed Configuration" in the [admin reference](admin-reference.md)). When you change the default engine, put the same routes into the new default engine's generation as well (see "Choosing the Inspection Engine" above).
- For a site whose certificate is issued by ACME, the certificate chain and private key are kept in `acme/` in the managed store, not at a path in the configuration file (see "ACME Sites" below).
- If you use the records shipper, replace it with the same build as the proxy first, and then write `managed` in the configuration file. The records shipper also reads the configuration file, and an earlier build that does not know `managed` does not start, because it rejects a configuration file with unknown setting keys (see "Starting the Records Shipper" below). `kernel.default_engine` and the `engine` of an upstream are also unknown setting keys to an earlier build. Replace it with the same build before you write them (see "Version Updates" below).

If you manage the configuration with the file only and do not change it from the admin screens, you do not need `managed`.

### Managed Store and Versions

The setting key `managed` has only `{"dir"}`. `dir` is the managed store directory, an absolute path of at most 3840 bytes.

- The directory must not be a symbolic link, must be owned by the proxy's OS user, and must have no permissions for the group and other users (0700). Neither the proxy nor the commands create this directory, so create it first. It is checked every time it is opened, and a directory that does not meet the conditions is rejected.
- It cannot be the same directory as the rules store, `records.dir`, `capture.dir`, the admin store directory (`admin.store.dir`), the directory for the control socket, `acme.challenge_dir`, the reputation store (`reputation_store.dir`), or the directory of the notifications (`notifications.dir`), and none of them can be inside another. `acme.account_key_file`, `acme.ca_file`, and the certificate and private key files used by the admin route cannot be placed inside the managed store (see "Relations Between Values" above).

Contents of the managed store:

| Name | Content |
|---|---|
| `versions/<version>.json` | A version. Up to 1 MiB |
| `files/<sha256>` | A certificate chain, private key, or upstream CA file that a version points to. Up to 1 MiB |
| `acme/<hosts-sha256>/chain`, `acme/<hosts-sha256>/key` | The certificate chain and private key of an ACME site (see "ACME Sites" below) |
| `current` | The SHA-256 of the selected version (64 hexadecimal digits) and a newline |
| `lock` | The lock held by the commands and the admin process that change the managed store |

- Versions and files are named by the SHA-256 of their contents (64 lowercase hexadecimal digits) and do not change after they are created. Each time one is read, its name is checked against its contents, and one that does not match is not used.
- If they do not exist, `versions/` and `files/` are created at import, and `acme/` by `acme renew` (0700). Versions, files, and `current` are written under a name ending in `.new`, synced, and then renamed over the old file, so even if a write stops halfway, a reader reads either the old one or the new one in full.
- A version is accepted only in one canonical form (JSON without whitespace, with the setting keys of each object in byte order), so the same contents always give a version with the same name. Do not write a version by hand; create it with `managed import` or in the admin screens.
- The times in `managed list` are the modification times of the version files.

A version is JSON in the following form.

```text
{"sites": [..], "upstreams": {..}, "routes": [..], "default_upstream": "..", "access"?: {..}, "rate_limit"?: {..}, "host_policies"?: [..], "expose_waf_debug_headers"?: true, "block_response"?: {..}, "upstream_error_response"?: {..}, "reputation"?: true}
```

- `upstreams`, `routes`, `default_upstream`, `access`, `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` are written in the same form and with the same rules as `forward` in a configuration file without `managed` (see "`forward`" above) and as in "Access Control and Rate Limits" below, and they are rejected with the same messages. There are two differences. The `tls` of an upstream is `{"ca", "server_name"?}`, and `ca` is the SHA-256 of a file in `files/` of the managed store. The `hosts` of a host policy cannot contain the host of the admin route (`admin.route.host`), but a `*.` host that covers it can. The `engine` of an upstream can be written in the same form as in `forward`.
- `sites` is the list of sites, 0 to 64 of them. A site is written as `{"name", "hosts", "certificate"}`.
  - `name` follows the same rule as the name of an upstream (1 to 64 characters of letters and digits, `-`, and `_`), and the same name cannot be used for two sites.
  - `hosts` has 1 to 64 entries and is written like the `hosts` of a listener's certificate (a name, or `*.` and a name). The same host cannot be written in two sites.
  - `certificate` is either `{"chain", "key"}` (the SHA-256 of the certificate chain and of the private key in `files/` of the managed store) or `{"acme": {"renew_before_days"}}` (see "ACME Sites" below).
- Do not write paths in a version.
- A version is checked together with the configuration file. The `engine` of an upstream is checked against `kernel` in the configuration file (`engines` and `default_engine`), and an upstream that omits `engine` uses the engine of `kernel.default_engine`. A route whose `capture` is `judged` needs `capture` in the configuration file. The host of the admin route (`admin.route.host`) cannot appear in the `hosts` of a site or in the `host` of a route (a `*.` site may contain it; the admin route matches first). An upstream server cannot use the address of `admin.listen` (this also applies to an address that a name resolves to). If there is a TLS listener, at least one certificate is required, from a site or from the admin route.
- Each TLS listener chooses a certificate from those of the admin route and all the sites, by the host that the client sends in SNI. A certificate for exactly that name is chosen before one that covers the name through `*.`.

The document for `managed import` has the same form as a version, but files are written as paths instead of SHA-256. The `certificate` of a site is `{"chain_file", "key_file"}` or `{"acme": {..}}`, and the `tls` of an upstream is `{"ca_file", "server_name"?}`. A path is absolute and at most 3840 bytes. The document can be up to 1 MiB, and its layout, such as whitespace, is up to you.

- The command reads each file that the document points to once (regular files up to 1 MiB) and checks them in the same way as the proxy (the certificate chain matches the private key and covers the hosts of the site; the CA file is usable). If the checks pass, it places the files in `files/`, and a version that points to them by SHA-256 in `versions/`.
- After the import, the document and the certificate chain, private key, and CA files of the sites that the document points to are no longer used. They have been copied into the managed store, so you can delete them.

The admin process keeps its own configuration history of changes made in the admin screens and the admin API (see "Configuration History" in the [admin reference](admin-reference.md)).

### First Start with the Managed Configuration

This section shows how to start the proxy for the first time with a configuration that has `managed`. Without a selected version, both start and `config check` refuse (`config check: managed store refused: no managed version is chosen`, exit 1), so import and select a version before you start. The other steps are the same as in "First Start" in the [build and deployment guide](../build/binary-deployment.md).

The example has a redirect listener, a TLS listener, one site with a certificate in a file, one upstream, and the admin route. For an ACME site, see "ACME Sites" below.

1. Create the directories. In addition to the directories in the table in "OS User and Directories" in the [build and deployment guide](../build/binary-deployment.md), create the managed store directory with 0700.

   ```bash
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-core/managed
   ```

2. Place the certificate files.
   - The certificate and private key of the admin route (for example, `/var/lib/tukuyomi-core/tls/admin.pem` and `admin.key`). The configuration file points to them by these paths.
   - The certificate chain and private key of the site (for example, `/var/lib/tukuyomi-core/import/www.pem` and `www.key`). The import reads them, so place them where the OS user of the service can read them.
3. Write the configuration file. It differs from a configuration file without `managed` as follows (write the other setting keys as usual).

   ```json
   "proxy": {
     "listeners": [
       {"address": "0.0.0.0:80", "redirect": {"https_port": 443}},
       {"address": "0.0.0.0:443", "tls": {"min_version": "1.2"}}
     ]
   },
   "forward": {"resolve_timeout_ms": 5000},
   "managed": {"dir": "/var/lib/tukuyomi-core/managed"},
   "admin": {
     "listen": "127.0.0.1:9100",
     "control": "/var/lib/tukuyomi-core/control/proxy.sock",
     "store": {"kind": "file", "dir": "/var/lib/tukuyomi-core/admin"},
     "origin": "https://admin.example.com",
     "trusted_proxies": ["127.0.0.1/32"],
     "mfa": "required",
     "session_idle_ms": 1800000,
     "session_total_ms": 43200000,
     "route": {
       "host": "admin.example.com",
       "certificate": {
         "cert_file": "/var/lib/tukuyomi-core/tls/admin.pem",
         "key_file": "/var/lib/tukuyomi-core/tls/admin.key"
       },
       "access": {"allow_cidrs": ["203.0.113.0/24"]}
     }
   }
   ```

   - `proxy` shows only `listeners`; its other setting keys are left out here. Do not write `certificates` in a TLS listener (`http2` and `http3` can be written).
   - Write only `resolve_timeout_ms` in `forward`. Write the global `access` and `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` in the version.
   - In the `allow_cidrs` of `admin.route.access`, write the networks that the people who use the admin screens connect from.
4. Write the version document (for example, `/etc/tukuyomi-core/managed-import.json`). Place it where the OS user of the service can read it.

   ```json
   {
     "sites": [
       {
         "name": "www",
         "hosts": ["www.example.com"],
         "certificate": {
           "chain_file": "/var/lib/tukuyomi-core/import/www.pem",
           "key_file": "/var/lib/tukuyomi-core/import/www.key"
         }
       }
     ],
     "upstreams": {
       "web": {"servers": [{"address": "127.0.0.1:8080", "weight": 1, "max_fails": 0, "fail_timeout_ms": 10000, "backup": false}]}
     },
     "routes": [],
     "default_upstream": "web"
   }
   ```

5. Import the rule set and choose a generation (steps 2 to 4 of "First Start" in the [build and deployment guide](../build/binary-deployment.md)). `managed activate` in step 7 checks that each engine that the upstreams of the version use has a chosen generation, so do this step before step 7. `rules import` and `rules activate` read only the configuration file, not the managed store, so they succeed even before `current` exists (you may also run them after step 6). `rules deactivate` also reads the selected version of the managed store (see "Chosen Generation per Engine" above).
6. Import the version.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed import /etc/tukuyomi-core/config.json /etc/tukuyomi-core/managed-import.json
   ```

   - A `<version> created` line is written. The command only places the version and does not select it (`current` does not exist yet).
   - After this, the input files of the site (`www.pem` and `www.key`) are no longer used, so you can delete them.
7. Select the version.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed activate /etc/tukuyomi-core/config.json <version>
   ```

   - The command runs the same checks as start (the configuration file and the version, name resolution of the upstreams and their CA files, the certificates) and selects the version only if the checks pass. A `<version> current` line is written.
8. Check the configuration.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy config check /etc/tukuyomi-core/config.json
   ```

   - If it passes, `accepted` is written to standard output. A `config check: managed version <version>` line is written to standard error.
9. Start the service (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)). A line `start: managed version <version>` appears in the log.
10. Start the admin process and create the first user (step 7 of "First Start" in the [build and deployment guide](../build/binary-deployment.md)). Open the admin screens at the host name in `admin.route.host`, from a network that `admin.route.access` allows. After this, make changes in the admin screens or the admin API (see "Applying" below).

### Moving to the Managed Configuration

These steps move a proxy and an admin process from a configuration file without `managed` to the managed configuration. After the move, the routes and so on in the configuration file go into a version, and the route for the host of the admin screens goes into `admin.route`. There is no conversion command, so write the configuration file and the version document by hand.

If you use the records shipper, first replace it with an executable of the same build as the proxy (see "Whether to Use the Managed Configuration" above).

The settings move as follows.

| Current configuration file | After the move |
|---|---|
| The certificate for the host of the admin screens, among the `certificates` of a TLS listener | `admin.route.certificate` (`cert_file`, `key_file`, and `acme` as they are) |
| Other certificates | Sites of the version. A certificate in a file goes into `chain_file` and `key_file` of the document, and an ACME certificate into `{"acme": {..}}` (do not write paths) |
| The upstream that points to `admin.listen`, among `forward.upstreams` | Remove it (an upstream server in a version cannot use the address of `admin.listen`) |
| Other upstreams | `upstreams` of the version |
| The route for the host of the admin screens, among `forward.routes` | Remove it and copy its `access` to `admin.route.access` (`allow_cidrs` is required) |
| Other routes and `default_upstream` | `routes` and `default_upstream` of the version |
| Global `access` and `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` | The same setting keys of the version. Remove the host of the admin screens from the `hosts` of `host_policies`, and remove an entry that is left without a host (a `*.` host that covers it can stay) |
| `forward.resolve_timeout_ms`, `acme`, `reputation_store`, `notifications`, `capture`, and the other setting keys of `admin` (including `origin`) | Leave them as they are in the configuration file |

- Set `admin.route.host` to the current host of the admin screens (the host of `admin.origin`).
- The global settings do not apply to the admin route, so if you forget to copy the `access` of the current route, who can reach the admin screens changes.

Steps:

1. Create the managed store directory (step 1 of "First Start with the Managed Configuration" above).
2. Write the new configuration file under another name (for example, `/etc/tukuyomi-core/config.managed.json`), and also write the version document (for example, `/etc/tukuyomi-core/managed-import.json`).
3. With the new configuration file, import the version and select it.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed import /etc/tukuyomi-core/config.managed.json /etc/tukuyomi-core/managed-import.json
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy managed activate /etc/tukuyomi-core/config.managed.json <version>
   ```

   - The certificate of the ACME site is not yet in the managed store, so `managed activate` writes a `managed activate: tls certificate not issued yet (site <name>)` line, but it does not refuse.
4. For each ACME site, copy the current certificate chain and private key to `acme/<hosts-sha256>/` (for how to compute `<hosts-sha256>`, see "ACME Sites" below). If you do not copy them, TLS connections to the hosts of that site fail until you run `acme renew` and send SIGUSR2.

   ```bash
   sudo -u tukuyomi mkdir -m 0700 /var/lib/tukuyomi-core/managed/acme
   d=/var/lib/tukuyomi-core/managed/acme/$(printf '%s\n' www.example.com | LC_ALL=C sort | sha256sum | cut -d' ' -f1)
   sudo -u tukuyomi mkdir -m 0700 "$d"
   sudo -u tukuyomi install -m 0600 /var/lib/tukuyomi-core/tls/www.pem "$d/chain"
   sudo -u tukuyomi install -m 0600 /var/lib/tukuyomi-core/tls/www.key "$d/key"
   ```

5. Run `config check` with the new configuration file and check that `accepted` is written and that there is no `not issued yet` line. When you run `acme renew`, a copied certificate shows as `site <name> valid` if it expires in `renew_before_days` days or more. Otherwise, the certificate is issued again and shows as `site <name> renewed`.
6. Keep the configuration from before the move (the original configuration file under a name such as `config.json.before-managed`, and the original executables and units).
7. Put the new configuration file at the original path (for example, `/etc/tukuyomi-core/config.json`). Copy it into the same directory, and then rename it over the original.
8. Restart the admin process, the proxy, and the records shipper, in this order (`systemctl restart`).
   - This procedure adds `admin.route`, so setting keys that cannot change while running (`admin.route.host` and `managed`) differ, and `systemctl reload` refuses (`reload: configuration refused: admin.route.host cannot change while running`; `admin.route.host` is compared first).
   - Between restarting the admin process and restarting the proxy, you can reach the admin screens through the original route, and requests to change the managed configuration are refused with 409 (nothing is changed).
   - While the proxy restarts, connections are cut.
9. Check.
   - A line `start: managed version <version>` appears in the proxy's log, and a line `records-ship: configuration accepted` in the records shipper's log.
   - Every host returns the same certificate as before, and the routes and `access` work as before.
   - You can enter the admin screens through the admin route.

To go back to the configuration from before the move, use what you kept in step 6 above. A site certificate that `acme renew` renewed after the move exists only in the managed store; the file that the original configuration file points to still holds the old certificate.

### Applying

There are two ways to make the running proxy use another version.

1. Applying from the admin screens and the admin API (save and apply, applying by name, rollback): The admin process sends a `reload` request on the control socket (see "Control Socket" above), and the proxy reloads its configuration with that version. The admin process sets `current` to that version only after the proxy's configuration has switched, so a version that the proxy refused does not become `current`. For the operations and responses, see "Managed Configuration Operations" in the [admin reference](admin-reference.md).
   - While applying, the admin process holds the managed store lock, so `managed import`, `managed activate`, and `managed remove` are refused (`the managed store is in use by another command`).
   - The proxy responds when the reload ends, waiting up to the `forward.resolve_timeout_ms` of the running configuration plus 5 seconds. A longer `resolve_timeout_ms` makes applying take longer, and commands are also refused for that time.
   - For how long the admin process waits for the response, and how it handles a refusal in the certificate check (`tls`; for example, when the check overlaps with `acme renew` replacing a certificate), see "Control Socket" in the [admin reference](admin-reference.md).
2. Commands and SIGHUP: `managed activate` runs the same checks as start (it does not check the reputation store or the list) and changes `current`. The command does not send a request to the proxy, so the running proxy reads the `current` version at the next SIGHUP (`systemctl reload`) or start (see "SIGHUP (Configuration Reload)" above).
   - If SIGHUP is refused (for example, because a setting key that cannot change while running differs, an upstream uses an engine that is not running, or a new listener cannot be bound), `current` stays at the version that the running proxy refused, and that version is used at the next start.
   - To change the version of the running proxy, use the admin screens or the admin API. When you change it with a command, run `systemctl reload` immediately and check the line `reload: configuration replaced <sha256> managed <version>`.

Both ways work as follows.

- A reload also reads the configuration file together with the version. If you have rewritten the configuration file and have not yet sent SIGHUP, applying from the admin screens also puts that rewrite into effect. If the configuration file has an error, or has a setting key that cannot change while running with another value (`reputation_store`, for example), applying is also refused (`configuration`).
- The proxy reloads even for the same version. As with SIGHUP, it closes idle keep-alive connections, sends `GOAWAY` to HTTP/2 and HTTP/3 connections, and carries over which upstream servers are marked as failed, with their failure counts, under the same conditions (see "SIGHUP (Configuration Reload)" above), so a server that is excluded stays excluded even when the same version is applied. The drains and weights that an operator set are carried over too, and so is what the health check found of a server, under the conditions given there.
- The log shows `reload: control reload <version>` (when the reload was started by a request on the control socket), the same `reload:` lines as for SIGHUP, and `control: reload <version>: <result> (<reason>)` (see "Other Log Lines" below).

If applying stops halfway:

| State | When it happens | SIGHUP and restart | How to fix |
|---|---|---|---|
| An unused version remains | The admin process stopped after saving in the admin screens and before requesting the reload | Stays at `current` (the previous version) | It does no harm. Remove it if you do not need it (see "Removing Versions" below) |
| Nothing is changed | The proxy stopped during the reload, or the reload was refused | Stays at `current` (the previous version) | If the proxy stopped, restart it and apply again |
| The proxy is on the new version and `current` is the previous version | The admin process stopped after the proxy's configuration switched and before `current` was changed, `current` could not be written, or the proxy's configuration switched later, for an apply whose result was not known | It goes back to the previous version | Apply the same version again (applying the previous version also makes the two match) |
| The proxy is on the previous version and `current` is the new version | A SIGHUP arrived after the proxy's configuration switched and before `current` changed, or the proxy stopped and restarted with the previous version | It switches to the new version | Apply again |

- `managed` in the control socket's `status` shows the running version, and `current` in `managed list` shows the selected version. For how they appear in the admin screens and the admin API, see "Managed Configuration Operations" in the [admin reference](admin-reference.md).
- The proxy and the admin process do not resolve this mismatch automatically, because which version is correct depends on why it stopped.

### Placement Notes

- Use `acme.challenge_dir` only for challenges, and do not put other files in it. Do not put the records shipper's connection string file, the country database, upstream CA files, or the inspector process executables there either.
- Do not use symbolic links for `acme.challenge_dir` and the managed store. The check for overlapping directories compares the paths as written.
- Do not put `acme.account_key_file` and the certificate and private key files used by the admin route inside the rules store, `records.dir`, the admin store directory, or the managed store. `acme renew` rewrites these files.

### ACME Sites

If you set the `certificate` of a site in a version to `{"acme": {"renew_before_days": 30}}` (1 to 60), `acme renew` issues and renews that site's certificate. Write it in the same form in the `managed import` document as well (do not write paths).

- The `hosts` of an ACME site are names only; `*.` cannot be written. The configuration file needs `acme`.
- A configuration file with `managed` can have `acme` even if no certificate in the configuration file has `acme` (because ACME sites are in the version).
- The certificate chain and the private key are in `acme/<hosts-sha256>/chain` and `key` in the managed store. `<hosts-sha256>` is the SHA-256 of the site's `hosts`, sorted in byte order and joined, each followed by a newline. The site name is not included, so the same set of hosts uses the same directory even if the name changes, and in other versions too.

  ```bash
  printf '%s\n' www.example.com app.example.com | LC_ALL=C sort | sha256sum | cut -d' ' -f1
  ```

- `acme/` and the directories in it are created by `acme renew` if they do not exist (0700). If something other than a directory, such as a symbolic link, is in its place, that site becomes `failed` without an order being placed with the CA.
- `acme renew` without a version reads the `current` version. It handles the admin route first, if the route has `acme`, and then the sites of the version. With a version (`acme renew <config> <version>`) it handles the sites of that version only (see "`acme renew`" above). The result lines are `admin route renewed|valid|failed` and `site <name> renewed|valid|failed`.
  - If there is neither an admin route that has `acme` nor an ACME site, it writes no result line, writes one line to standard error, and ends with exit 0 (so that the timer does not fail).
  - If `current` or the version cannot be read, it rejects the configuration and ends with exit 2. It does not renew the certificate of the admin route in the configuration file either.
- While the files of a site do not exist yet, its certificate counts as not issued. Start, a configuration reload, `config check`, and `managed activate` do not refuse; they write a `tls certificate not issued yet (site <name>)` line and refuse handshakes for the hosts of that site. The certificate is used from the first SIGUSR2 after the files exist.
- To have the certificates before you apply a version, save it without applying (`managed import`, or the admin screen's "Save without applying"), issue its certificates (`acme renew <config> <version>`, or the button of the version on the admin screen, see below), and then apply it. The certificates are in `acme/<hosts-sha256>/` already, so the reading of the configuration finds them and no TLS connection fails. This works only for hosts whose DNS names already point to port 80 of this proxy, because the CA checks with HTTP-01: it cannot be used to move a host to this proxy before its DNS is switched.
- When you apply a version that changes the hosts of an ACME site (a host was added to a site or changed, or `{"chain", "key"}` was changed to `acme`) without having issued its certificates, the new directory has no certificate yet, so TLS connections to all the hosts of that site fail (including hosts that could connect before). Run `acme renew` and send SIGUSR2 right after applying (start the service from "Certificate Renewal Timer" in the [build and deployment guide](../build/binary-deployment.md) with `systemctl start tukuyomi-core-acme.service`). If you leave it to the timer, connections fail until the next timer run.
- When you go back to an earlier version (rollback, applying by name), if the old certificate is still in the directory for that set of hosts, it is used without being issued again. The proxy does not check certificate expiry, so it uses an expired certificate too. Run `acme renew` after going back (it issues the certificate again if it is close to expiry).
- The proxy responds to challenges for the host of the admin route, if it has `acme`, and for the hosts of the ACME sites in the running version. These hosts change together with the version when applying switches it. `admin.route.access` does not apply to challenges (because the CA can connect from any address).
  - If you run `acme renew` after selecting a version with the `managed activate` command but before SIGHUP, the hosts that are only in the new version become `failed`, because the proxy does not respond to challenges for them. After `managed activate`, reload the configuration immediately (see "Applying" above).
- When you put `acme` on the certificate of the admin route, write the file locations in `cert_file` and `key_file` in the configuration file (the files need not exist at start). While the files do not exist, handshakes for the admin route are refused. Issue the first certificate as in "First Issue" under "ACME" below.
- When you remove a version, the `acme/` directories for sets of hosts that no remaining version has as a site are also removed (see "Removing Versions" below).

### Removing Versions

Remove a version with `managed remove` (see "`managed`" above) or the admin API (see "Managed Configuration Operations" in the [admin reference](admin-reference.md)).

- The selected version (`current`) and versions in use cannot be removed (`the managed version is the current one`, `the managed version is in use`). A version is in use while the proxy is running it, while a configuration reload is reading it, from when `acme renew` reads it until the command ends, and while `config check` or `managed activate` is reading it. If removal is refused because `acme renew` or a similar command is reading the version, run it again after that command ends. The admin API also does not remove the version that is the rollback target.
- Files that no version points to any more are cleaned up at the same time. The certificate chains, private keys, and CA files in `files/`, and the directories in `acme/` (the certificates and private keys of ACME sites), are also removed. If you later use an ACME site with the same set of hosts, the certificate is issued again (the CA counts this as another issuance).
- When you replace the build of the proxy, restart the proxy with the new build first, and then remove versions.
- Put the managed store on a file system that supports `flock` locks. Removal and reading by the proxy are protected by a lock on the version file, and if the lock cannot be taken, import, removal, and start are refused.

## Request Handling

### Header Checks

Before HTTP parsing, the header section of a request is checked in the following order, and the first rule that is broken decides the response. A header section with more than 64 header fields, however, gets 431 before checks 1 and 2.

1. Line endings are CRLF only. The header section does not start with an empty line.
2. The method is a token of 1 to 32 bytes and is not `CONNECT`. The request target starts with `/`, is 1 to 4096 bytes long, and has no `#`. The path has none of `<`, `>`, and `` ` ``, and the query has none of `"`, `<`, and `>`. The version is `HTTP/1.1` or `HTTP/1.0`. If the request target is too long, the response is 414.
3. There are at most 64 header fields. A name is 1 to 256 bytes, a value is at most 4096 bytes, and the names and values of all the fields together are at most 24 KiB. There are at most 200 cookies in all the `Cookie` headers together; each part between semicolons that is not blank counts as one. A value has no control characters other than HTAB. If a limit is exceeded, the response is 431.
4. There is exactly one non-empty `Host`.
5. `Transfer-Encoding` and `Content-Length` are not both present. `Transfer-Encoding` is exactly one line with `chunked`, and an `HTTP/1.0` request does not have it. `Content-Length` is one line of digits and does not exceed the body limit (if it does, the response is 413).
6. `Expect` is absent or is exactly one line with `100-continue`. Otherwise the response is 417.
7. `Connection` is a list of tokens and does not name `host`, `content-length`, `content-type`, or `content-encoding`.
8. `Content-Encoding` is absent or is exactly one line with `gzip`. Otherwise the response is 415. A request with a `Content-Length` greater than 0 does not have two or more `Content-Type` headers. Otherwise the response is 415.

Other violations get 400. A response that refuses a request has no body.

- For the first request of an HTTP/1.1 connection, the proxy returns the response and closes the connection.
- When the proxy refuses the header section of the second or a later request, it returns no response. It closes the connection after it has finished sending the previous response, and logs a connection log with `class` `closed` and `status` 0.
- The header fields of an HTTP/2 or HTTP/3 stream are also converted into an HTTP/1.1 header section and then checked with the same rules. When the proxy refuses one, it returns a response only for that stream, and the connection continues. An extended CONNECT whose `:protocol` is not `websocket` is refused with 501 (`protocol not supported`) instead of 400, unless the `:protocol` is empty or is not a token.

- A header whose name contains `_` is neither inspected nor forwarded. Many upstream servers read `X_Forwarded_For` and `X-Forwarded-For` as the same variable, so this keeps a client from using such a name to pose as the address that the proxy adds.
- `Expect: 100-continue` is accepted, but it is left out of what is inspected and of the request sent to the upstream. The proxy returns 100 when it starts reading the body.
- Request trailers are rejected (400). The exception is an HTTP/2 or HTTP/3 request whose `Content-Length` is 0 or is greater than `inspect_body`: the proxy does not read what follows the body of such a request, so it drops its trailers and does not forward them.
- On an HTTP/1.1 connection, the following requests are the last request of the connection.
  - A chunked request, and a request with `Upgrade`
  - An HTTP/1.0 request (the response is also returned as HTTP/1.0)
  - A request with `Connection: close`
  - A request whose response was sent before its body was read to the end (for example, a request with a body that was refused with 403, 404, 415, 421, or 429)
- Up to 2 empty lines between requests (after the previous request and before the next header section) are discarded.

### Body Types

The body type is checked after the header section checks, once the route has been chosen (check 11 in "Order of Request Checks" below). The rules differ depending on whether the route is inspected.

- On an inspected route, a non-empty body has exactly one `Content-Type`, which is one of the following (the part before the first `;`, with the white space around it removed, is compared ignoring ASCII case). Otherwise the response is 415.
  - `application/x-www-form-urlencoded`
  - `multipart/form-data`
  - `application/json`
  - `application/<name>+json`
  - `application/xml`, `text/xml`, and `application/<name>+xml`, only on a route to a Coraza generation (see "Inspection of XML Bodies" below)
- The `<name>` of `application/<name>+json` and `application/<name>+xml` is 1 to 122 bytes. It starts with an ASCII letter or digit, and the other characters are ASCII letters, digits, `.`, or `-`. A name that starts with `x-www-form-urlencoded` is refused. For `+xml`, a name that starts with `json` is refused too: `application/json+xml` gets 415, and `application/xml+json` is read as JSON.
- On a bypass route, the type is not checked. A body without `Content-Type` and a body of another type are streamed as they are. However, a non-empty body with two or more `Content-Type` headers gets 415 on any route, because different readers interpret different lines as the type.
- A body with `Content-Length` is checked before the body is read. For a chunked body, whether it is empty is not known until it is read, so it is checked after it is read (for a body longer than the inspected length, after its first part of that length is read). An empty body can have any type.

### Inspection of XML Bodies

On an inspected route, a Coraza generation inspects a non-empty XML body, and a ModSecurity generation refuses it with 415. For an empty body, the proxy skips the body type check and the inspector skips the parsing, but the rules for headers still run. On a bypass route, neither engine inspects the body.

- Types accepted:
  - `application/xml`, `text/xml`, and `application/<name>+xml` (see "Body Types" above for the name). Other types, such as `image/svg+xml`, are not supported XML body types and get 415 on an inspected route.
  - Whether an XML body is inspected depends on the engine configured for the destination upstream. When one proxy has upstreams of both engines, the same XML request is inspected on one and refused with 415 (`body type not supported`) on the other.
  - On a route to a Coraza generation, a chunked body and a gzip body are handled as for the other types (see "Request Body Limits and Inspected Length" above).
- What the rules see:
  - After phase 1, `REQBODY_PROCESSOR` is `XML`. `XML:/*` has the character values, `XML://@*` has the attribute values, and `XML` has both. The values are not added to `ARGS` or `REQUEST_BODY` (the arguments of the query stay in `ARGS`).
  - A character value is the text of an element up to the next tag. Text, CDATA, and references are joined into one value, and a comment or a processing instruction does not split it. A child element does (`<a>x<b/>y</a>` gives `x` and `y`). White space at both ends is removed once, and a value that is then empty is dropped. The standard XML processor of Coraza trims and splits each piece of text, so the results differ: `<a>ad<!-- x -->min</a>` gives `admin`, and `<a>ad <!-- x -->min</a>` gives `ad min`. Only the first matches `@streq admin`.
  - In text and attribute values, character references and the five predefined entities (`&lt;`, `&gt;`, `&amp;`, `&apos;`, `&quot;`) are replaced once (`&amp;lt;` gives `&lt;`). Inside CDATA, nothing is replaced. Each attribute value is a value of its own and is not trimmed. A declaration of a namespace (`xmlns`) is an attribute value too.
  - Rules do not see the names in complete tags, the contents of comments and processing instructions, or the XML declaration.
  - Rule 900510 in `crs-setup.conf` decides whether the rules of CRS 4.25.3 for XSS, SQL injection, command execution, and so on read the attribute values as well. It is on in the `crs-setup.conf` that `scripts/fetch-crs.sh` makes, so these rules read both the character values and the attribute values. For an application that takes XML with HTML or scripts in its attributes, this can give false positives. Check with a detect-only generation.
  - With rule 900510 off, only the rules for Java attacks (`REQUEST-944-APPLICATION-ATTACK-JAVA.conf`) read the attribute values. The CRS then takes these values away from its rules on every request, so the inspection of every request takes longer, not only of those with XML. In our measurements, the mean time of one inspection was about 1.9 times as long as with the rule on in a Coraza generation, and about 2.9 times as long in a ModSecurity generation. A ModSecurity generation does not inspect XML bodies, so its decisions are the same with the rule on.
  - A generation made by an upgrade of the CRS uses the `crs-setup.conf` of its base. After an upgrade from 4.23.0 it does not have rule 900510, so add the rule (see "Updating from 0.5.1" below).
  - To inspect attribute values in a generation without the CRS, write a rule of your own (`XML:/*|XML://@*` reads both kinds). In a generation in block mode, the following rule blocks `<a b="&lt;script&gt;"/>` with 403. In a detect-only generation, it only reports the match.

```text
SecRule XML://@* "@rx (?i)<script" "id:100001,phase:2,deny,status:403,msg:'script in an XML attribute'"
```

- XML that is refused: the inspector process blocks it as a parse failure, and no XML value reaches the rules, not even those read before the failure.
  - A document type declaration (`<!DOCTYPE`), and an entity other than the five predefined ones (`&nbsp;`, for example).
  - A byte sequence that is not UTF-8, a UTF-16 byte order mark, and a character that XML 1.0 does not allow (also inside comments, CDATA sections, and character references).
  - A broken structure: start and end tags that do not match, no root element or two, text other than white space outside the root, an attribute written twice, and a namespace prefix that is not declared.
  - An XML declaration that is not first, whose `version` is not `1.0`, whose `encoding` is written but is not `UTF-8`, or whose `standalone` is written but is not `yes` or `no`.
  - More than 64 open elements, more than 1000 character values, or more than 1000 attribute values (counted separately). These limits are fixed.
  - A `charset` of the `Content-Type` other than UTF-8. Leave `charset` out or give `UTF-8` once. A repeated `charset`, a `charset*` parameter, and a malformed parameter are refused.
  - Rule 4000001 blocks the parse failure of a body that was not cut, and rule 4000004 blocks that of a body that was cut. Both block in a detect-only generation too, and give 403 (4000001 follows the `status` of a phase 2 `SecDefaultAction` if there is one). The `rule` of the request log is that ID, these reserved IDs are not in `rules`, and the WAF detection headers are not added to a blocked response. If another rule has already blocked the request, its decision stands. If a rule of your own removes the reserved rule and the parse failure remains without another block, the request gets 503.
- Long bodies: for an uncompressed body longer than `inspect_body`, the first `inspect_body` bytes are inspected, and the rest is passed on without inspection if the request is allowed. A gzip body has limits on both its lengths (see "Request Body Limits and Inspected Length" above).
  - Cutting a body is not a failure in itself. A parse failure in the inspected part is blocked by 4000004. A duplicate attribute and a wrong namespace prefix are found when the end of the start tag is read.
  - At the cut, an unfinished tag, an unfinished reference, an incomplete `<!`, and a partial UTF-8 character are added as one unchanged character value, which counts toward the 1000. The attributes of an unfinished tag are not in `XML://@*`. An unfinished CDATA section is joined to the text before it, and an unfinished comment, processing instruction, or declaration adds nothing.

### Headers Removed Before Forwarding

The proxy removes the per-connection headers (`Connection` and the headers it names, `Keep-Alive`, `TE`, `Transfer-Encoding`, `Upgrade`, `Expect`, and so on) and `Proxy-Authorization`. It adds the headers in "Client Address" above after this removal, so a client cannot make the proxy remove them by naming them. It does not send the trailers of an upstream response to the client.

### Responses

| Status code | Case |
|---|---|
| The status code of the rule | A rule blocked the request, or the response of the upstream on a route with `inspect_response` `block` (500 if the code is outside 200 to 599). A status code of 400 to 599 can have the body of `block_response` |
| 400, 408, 413, 414, 415, 417, 431 | The header section or the body was refused; or an extended CONNECT for a WebSocket went to a route that does not let one through (`websocket not allowed for the route`) |
| 403 | Refused by the global `access`, the `access` of a host policy, the `access` of a route, or the `admin.route.access` of the admin route (`denied by route access`); or refused by IP reputation (`denied by reputation`) |
| 404 | No route matches and there is no default upstream; a `Host` that is not redirected; or the host of the admin route received on a plain listener that is not a redirect listener (`admin host over plain http`) |
| 421 | The `Host` is not in the TLS certificate; or the host of the admin route was received on a connection that does not use its certificate (`admin host on another certificate`) |
| 429 | Refused by the global `rate_limit` or the `rate_limit` of a host policy. The response has `Retry-After` |
| 501 | An extended CONNECT whose `:protocol` is not `websocket` (`protocol not supported`) |
| 502 | The proxy cannot connect to the upstream, the upstream's response is invalid, the upstream timed out, or no server of the upstream is usable. When the upstream is the cause, the response can have the body of `upstream_error_response` |
| 503 | The request cannot be inspected (the inspector process is unavailable, or the wait for an inspection slot is full or timed out), the budget ran out, the request timed out, or the proxy itself cannot make a connection to the upstream. On a route with `inspect_response` `block`, also when the response cannot be inspected or the queue of the responses is full (see "Response Inspection" above) |
| 500 | An inconsistency occurred inside the proxy (a line `internal fault` also appears in the log) |

A response that the proxy creates itself has an empty body and `Content-Length: 0` (204 and 304 have no `Content-Length`, and the 429 of `rate_limit` also has `Retry-After`). The exceptions are the 200 for an ACME challenge, which has that file as its body, and the responses that have the body of `block_response` or `upstream_error_response` (see "Response Bodies for Blocked Requests and Upstream Errors" below).

Every response that the proxy returns (including upstream responses, blocks, refusals of the header section, and redirects) has exactly one `X-Request-ID` header that carries the request ID. If the upstream response has a header with the same name, the proxy replaces it. The request ID is the same as the `id` in the log of that request, so if someone whose request was refused tells you the ID, you can find the request in the log.

A response from a listener that has `http3` also has exactly one `Alt-Svc` header. If the upstream or a route sets `Alt-Svc`, the proxy replaces it (see `http3` above for the responses that do not have it).

### WAF Detection Headers

When `expose_waf_debug_headers` is enabled and the WAF reports rule IDs for a request that passed inspection, the proxy adds `X-WAF-Hit` and `X-WAF-RuleIDs` (the WAF detection headers) to the upstream's response. You can use them to find out which rules a request hit, for example while you look for false positives in a detect-only generation. It is disabled by default.

| Header | Value |
|---|---|
| `X-WAF-Hit` | `1` |
| `X-WAF-RuleIDs` | The rule IDs in decimal, joined with `,` and without spaces (for example, `942100,949110`) |

A response has both headers, one line each, or neither.

```text
HTTP/1.1 200 OK
X-Request-ID: 0186af5443bddbd9-2
X-WAF-Hit: 1
X-WAF-RuleIDs: 942100,949110
```

- Where to write it:
  - `expose_waf_debug_headers` is `true` or `false`. It is optional, and at the top level, omitting it is the same as `false`. `null`, a string, a number, and `{}` are rejected.
  - Without `managed`, write it at the top level of the configuration file. With `managed`, write it at the top level of the version (a configuration file that has `managed` rejects it, even with `false`).
  - A host policy can have it too (see "Host Policies (`host_policies`)" below). A host policy that omits it uses the top-level value.
  - A configuration reload changes it (see "SIGHUP (Configuration Reload)" above).
- When the headers are added: all of the following hold.
  - `expose_waf_debug_headers` is `true` for the request. The proxy chooses the setting by the `Host` that the client sent, before any rewriting. `rewrite.host` and the host name of the upstream do not change it.
  - The proxy returns the upstream's response to the client. This includes the responses to HEAD requests, 204 and 304 responses, and the response that opens a WebSocket (101 on HTTP/1.1, 200 on HTTP/2 and HTTP/3). HTTP/1.1, HTTP/2, and HTTP/3 work the same way.
  - The rules inspected the request and let it through. In a detect-only generation, this includes a request that an operator's rule would have blocked.
  - There is at least one rule ID to report.
- Rule IDs:
  - The IDs are those in the `rules` of the request log, in the same order (`rules` does not hold the rules with `nolog` and the rules that the inspector process adds). In a detect-only generation, the ID in the `rule` of the request log, the rule that would have blocked the request, is appended if it is greater than 0 and is not in the list yet. So the value can hold only that ID, when `rules` is empty.
  - There are at most 16 IDs. When the ID in `rule` is appended to a list of 16 IDs, it takes the place of the 16th. The value does not show that IDs were left out.
  - If the request was logged, you can find its line with the `X-Request-ID` of the response (see "Request Log (`request`)" below).
- Responses that do not have them:
  - A response to a request that a rule blocked, and the 403 of `access`, the 403 of IP reputation, and the 429 of `rate_limit`
  - A response on a route that is not inspected (a bypass route), and a response to a request that could not be inspected
  - A response that the proxy creates itself (404, 421, 431, 502, 503, and so on), the answer to an ACME challenge, and a redirect to https
  - A response when there is no rule ID to report
  - Any response of the admin route (`admin.route`), and any response to a request whose `Host` cannot be parsed (for example, `www.example.com:0443`). A `Host` that can be parsed but that no host policy covers gets the top-level value. When a normal route forwards to the admin screens, the normal rules apply.
  - The status code does not decide this. A 502 that the upstream returned has the headers when the conditions above hold, and a 502 that the proxy made does not.
- The headers of the same names from the upstream: the proxy always removes `X-WAF-Hit` and `X-WAF-RuleIDs` from the upstream's response, whether the setting is disabled or there is no rule ID. Writing these names in the `response_headers` of a route has no effect: `remove` is not needed, and the values of `set` and `add` are not sent.
- After a reload, a request on a connection that started before the reload follows the setting from before the reload. With `managed`, the selected version and the running version can differ (see "Applying" under "Managed Configuration" above).
- Nothing is added to the log lines or to `/metrics` for these headers. A response can have the headers although its request has no log line: on a route whose `records` is `security`, a request that was allowed as usual is not logged, even if it matched a rule that does not block (see "How Logs Are Kept (`keep` and the `records` of a Route)" below). `tukuyomi_waf_rule_hits_total` is not the number of responses that have the headers.
- Take care of the following when you use it:
  - The IDs are visible to the client, and show an attacker which rules a request hit. Keep it disabled normally, and enable it only for the hosts you are checking, while you check. There is no way to limit it by the client's IP address.
  - If a CDN or another cache in front of the proxy stores the response, other clients can see the IDs too. A stored response can keep its IDs after you disable the setting, and after it is checked again with a 304.

### Response Bodies for Blocked Requests and Upstream Errors

By default, the response to a request that a rule blocked and the 502 that the proxy returns when the upstream fails have an empty body. `block_response` and `upstream_error_response` give them a body, for example a page that tells the user what happened. Both are optional and disabled by default.

| Setting key | Gives a body to |
|---|---|
| `block_response` | The response to a request that a rule blocked, when its status code is 400 to 599 |
| `upstream_error_response` | The 502 that the proxy returns when the upstream is the cause |

```json
"block_response": {
  "content_type": "text/html",
  "body": "<!doctype html><title>Blocked</title><p>This request was blocked. Request ID: ::REQUEST_ID::</p>"
},
"upstream_error_response": {
  "content_type": "text/plain",
  "body": "The service is temporarily unavailable. Request ID: ::REQUEST_ID::"
}
```

- Form: `{"content_type", "body"}`. To set a body, write both setting keys.
  - `content_type` is `text/html`, `text/plain`, or `application/json`, written exactly like this (a parameter such as `; charset=` is rejected). The response has `Content-Type: text/html; charset=utf-8`, `text/plain; charset=utf-8`, or `application/json`.
  - `body` is a string of 1 to 4096 bytes of UTF-8, also for `application/json`. An empty string is rejected. The proxy sends it as written, without changing spaces or line breaks.
  - An `application/json` body must be one JSON value, and no object in it can have the same key twice. A JSON that is nested too deeply or has an extremely large number is rejected. The proxy does not check the syntax of HTML or plain text. The length and `::REQUEST_ID::` limits apply to all three types.
  - The limits of the configuration file (256 KiB) and of a version (1 MiB) are as before, so long bodies for many hosts can reach them.
- `::REQUEST_ID::`: write it at most once in a body. In each response, the proxy replaces it with the request ID of that request (the same as the `X-Request-ID` of the response and the `id` of the request log, at most 33 bytes). The body must be within 4096 bytes after the replacement, so a body that has `::REQUEST_ID::` is at most 4077 bytes. A body that has it twice is rejected. No other `::name::` means anything. In a JSON body, `::REQUEST_ID::` can be written only inside a string value, not in a key.
- Where to write them: without `managed`, at the top level of the configuration file. With `managed`, at the top level of the version (a configuration file that has `managed` rejects them). A host policy can have them too: leaving one out means the global body, and `{}` means no body (see "Host Policies (`host_policies`)" below). A configuration reload changes them, and a request on a connection that started before the reload gets the body from before the reload.
- When `block_response` is used:
  - A rule blocked the request, and the status code is 400 to 599. The status code is the one that the rule decided, and the body does not change it. This includes the rules that the inspector process adds (for example, when the body of the request cannot be parsed).
  - In a detect-only generation, a request that an operator's rule would have blocked is let through, so `block_response` does not apply to it. The rules of the inspector process still block, and their responses have the body.
  - A rule that blocks with a redirect (3xx) or with a 2xx status code gets no body.
  - A WebSocket handshake that a rule blocked gets the body too.
- When `upstream_error_response` is used: the proxy returns 502 because of the upstream before it has received the whole response header section.
  - There is no usable server, the connection fails, or the request cannot be sent to the server.
  - The connection closes before the response header section is complete, the wait for it (`upstream_header_ms`) runs out, or the header section is invalid or over the limit.
  - The response to a WebSocket handshake fails the proxy's checks (the proxy checks `Sec-WebSocket-Accept` only for an extended CONNECT).
  - If the proxy retries, the final outcome decides. A bypass route gets the body too.
  - A failure while the proxy forwards the response body does not give a new 502, so it gets no body.
  - The status code stays 502, and no other status code gets this body.
- Neither body is added to the following responses: the 403 of `access`, the 403 of IP reputation, and the 429 of `rate_limit`, the 404 for a request with no route, the 421 for a host that the certificate does not cover, the refusals by the checks of the header section and the body (400, 413, 415, 431, and so on), the 503 when the request cannot be inspected, the 503 because of congestion, a lack of room for records, or the end of the request time, a 500, 502, or 503 for a failure inside the proxy, the answer to an ACME challenge, a redirect to https, the responses of the admin route (`admin.route`), and the response to a request whose `Host` cannot be parsed. A response that the upstream itself returned (a 403, 502, or 503, for example) keeps its own body.
- The proxy does not look at `Accept`. For a host that serves an API, write a JSON body in a host policy.
- HEAD and the protocols: for a HEAD request, the proxy sends the header fields without the body, and `Content-Length` is the size of the body that it would have sent. HTTP/1.1, HTTP/2, and HTTP/3 work the same way. If reading the upstream response body fails while the proxy forwards it, the proxy closes the HTTP/1.1 connection, and ends the HTTP/2 or HTTP/3 stream. If sending to the client stalls until the time runs out, the proxy closes the connection on all three.
- The response has `Content-Type`, `Content-Length`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Pragma: no-cache`. It has `X-Request-ID` as before and does not have the WAF detection headers. The `response_headers` of a route do not change it.
  - An HTML body also has `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. A `<style>` element, a `style` attribute, and a `data:` image work. A script, an external style sheet, image, or font, a form submission, and embedding in another page do not. A link works. You cannot change this value.
- Log: the class, the status code, and the `reason` of the request log are the same as without a body. `sent` is the number of body bytes (0 for a HEAD request), and the body is not written to the log. If the request was logged, you can find its line by the `id` that equals the `X-Request-ID` of the response. Without `records`, the line is only on standard error. A route that does not keep the request has no line (see "How Logs Are Kept (`keep` and the `records` of a Route)" below).
- Take care of the following when you use them:
  - A body is shown under the name of the site that the proxy protects, and anyone can see it. Do not write a secret, an internal contact, or the details of a failure. A person who can change the configuration decides what the site shows and where its links lead.
  - Do not put the request ID in an external URL (for example, a link parameter).
  - A client of an API reads the body by the `Content-Type` of the response. Do not decide its form by the status code alone.
  - The response has `Cache-Control: no-store`, but a CDN or another intermediary can still cache an error response or replace it with a page of its own. Check how yours handles them.
  - Whether a response has a body, its contents, and its length can tell a block by a rule, a refusal by access control, and an upstream failure apart (`Content-Length` shows a difference for a HEAD request too). If you do not want that, do not set them.
  - A small request that a rule blocked also gets a body of up to 4 KiB (4096 bytes), so the amount that the proxy sends grows.

## Access Control and Rate Limits

The top-level `access`, `rate_limit`, `reputation`, `host_policies`, and `geo` of the configuration file define the policies that refuse requests before a route is looked up. `access`, `rate_limit`, and `reputation` are the global settings (the global access control, the global rate limit, and whether IP reputation is used), and `host_policies` holds the host policies, which apply to each host instead of the global settings. All of them are optional, and a policy that is omitted is not applied. A `reputation` that is `true` also needs `reputation_store`, which says where the list of IP reputation is kept (see "IP Reputation" below). In a configuration with `managed`, `access`, `rate_limit`, `reputation`, and `host_policies` are written in the version, not in the configuration file (see "Managed Store and Versions" above). The values are read at start and at a configuration reload (see "SIGHUP (Configuration Reload)" above). No policy applies to the admin route (`admin.route`).

`expose_waf_debug_headers`, `block_response`, and `upstream_error_response` are written in the same places (the top level and the host policies), but they do not refuse requests: they decide whether a response has the WAF detection headers or a body (see "WAF Detection Headers" above and "Response Bodies for Blocked Requests and Upstream Errors" above).

### Order of Request Checks

A request is checked in the following order. The first check that refuses it decides the response.

| Order | Check | Response | `reason` in the log |
|---|---|---|---|
| 1 | Header section checks (see "Header Checks" above) | 400, 414, 431, 501, and so on | A fixed phrase for each kind of header section violation |
| 2 | ACME challenge (on a normal listener and a redirect listener, when there is a certificate that has `acme`) | 200 with the challenge file as the body, or 404 | `acme challenge` |
| 3 | Admin route (in a configuration with `managed`, when `Host` is `admin.route.host`). Whether a TLS connection used the certificate of the admin route in the handshake, whether the connection is not plain, and whether `admin.route.access` allows it | 421, 404, 403 | `admin host on another certificate`, `admin host over plain http`, `denied by route access` |
| 4 | The access control that applies to the request (the `access` of the host policy whose hosts match the `Host`, or the global `access` if there is none) | 403 | `denied by access` |
| 5 | IP reputation, when it is used for the request (the `reputation` of the host policy or the global one; see "IP Reputation" below) | 403 | `denied by reputation` |
| 6 | The rate limit that applies to the request (likewise, the `rate_limit` of the host policy or the global one) | 429 (`Retry-After: 1`) | `too many requests` |
| 7 | Whether the `Host` of a TLS connection is among the hosts of the certificate used in the handshake | 421 | `host not covered by the certificate` |
| 8 | Route (the default upstream if there is none) | 404 | `no route matches` |
| 9 | The `access` of the route | 403 | `denied by route access` |
| 10 | `Content-Length` and the `max_body` of the route | 413 | `body over the limit of the route` |
| 11 | Body type (see "Body Types" above) | 415 | `body type not supported` |

Check 11 is done before the body is read for a body with `Content-Length`, and after the body is read for a chunked body. After that, the proxy inspects and forwards the request. The redirect listener responds with a redirect or 404 after check 6 and does not read the body.

- A request that check 3 applies to skips checks 4 to 10 and is forwarded to the admin process (it is still inspected by the WAF, and the body limit is `proxy.max_body`). The 421 in check 3 happens when an HTTP/2 or HTTP/3 client sends a request for the host of the admin screens on a connection made for another site's certificate (such as `*.example.com`). The client reconnects with the correct SNI. The redirect listener redirects the host of the admin route to https without applying policies.
- The settings that apply in checks 4 to 6 are decided by the `Host` of the request (see "Host Policies (`host_policies`)" below).
- Checks 4 to 6 work the same way for requests that match a bypass route, for a generation in detect-only mode, and on the redirect listener, and they refuse with the same response even when the inspector process is stopped. They do not apply to the monitoring listener.
- Requests are refused after their header section has been read. Connections from clients that will be refused are still accepted and go through the TLS handshake, and in the meantime they use a `max_conns` slot.
- A request refused in check 1 and a challenge responded to in check 2 are not counted by the access control, IP reputation, or the rate limit. A request refused in check 4 or 5 does not touch the rate limit table (check 6): the client is not counted. A request that the `access` of a route refuses (check 9) has already passed check 6.
- A request refused in checks 3 to 10 gets its response before the body is read. On an HTTP/1.1 connection, when a request with a body is refused, the connection is closed after the response. If the request has no body, the connection continues. In HTTP/2 and HTTP/3, only that stream ends.
- A refused request appears in the log (`class` is `rejected`). A request refused in check 4, 5, or 6 is counted in `tukuyomi_policy_refusals_total` of `/metrics`, whether by the global settings or by a host policy.

### Client and Country

- The global `access`, `rate_limit`, and `reputation`, the `access`, `rate_limit`, and `reputation` of the host policies, the `access` of a route, and `admin.route.access` all look at the address decided in "Client Address" above. The country is also determined from that address.
- Even a peer that is in `trusted_proxies` is the client if it does not add an `X-Forwarded-For` line. The same applies to a peer that is not in `trusted_proxies`. If an intermediary in front of the proxy does not pass on the client address, the clients behind it cannot be told apart, the country is taken from the intermediary's address, the rate limit counts them as one client, and IP reputation checks the address of the intermediary (see "Addresses That Must Not Be Refused" under "IP Reputation" below).

### `access`

```text
{"deny_cidrs"?, "allow_cidrs"?, "deny_countries"?, "allow_countries"?}
```

This is the global access control. It has the same form as the `access` of a route and refuses requests by the same rules. The global `access` applies to requests that passed the header section checks (except ACME challenges and the admin route). However, if a host policy has its own `access`, that `access` applies to requests to the hosts of that policy instead of the global `access` (see "Host Policies (`host_policies`)" below).

| Setting key | Content |
|---|---|
| `deny_cidrs`, `allow_cidrs` | A list of networks. Up to 256. Written in the same way as `trusted_proxies` |
| `deny_countries`, `allow_countries` | A country list. Up to 256. A country is an ISO 3166-1 alpha-2 code in two uppercase letters (such as `JP`), or `UNKNOWN`. Lowercase letters and anything that is not two letters are rejected. The proxy does not check whether the two letters are in the ISO 3166 list |

- All four are optional. An omitted setting key means an empty list, and if all four are empty, nobody is refused.
- The following clients are refused.
  - Those in `deny_cidrs`
  - Those whose country is in `deny_countries`
  - If `allow_cidrs` is not empty, those that are not in it
  - If `allow_countries` is not empty, those whose country is not in it
- If you write both `allow_cidrs` and `allow_countries`, only the clients that are in both pass. There is no way to let a network through regardless of its country.
- A refused request gets 403 with an empty body and no `Retry-After`.
- A country list requires `geo`.

Example:

```json
"access": {
  "deny_cidrs": ["198.51.100.0/24"],
  "allow_countries": ["JP", "UNKNOWN"]
}
```

This example refuses clients in `198.51.100.0/24` and clients from countries other than `JP` and `UNKNOWN`.

### Rate Limits (`rate_limit`)

```text
{"rate", "burst", "keys", "exempt_cidrs"?}
```

This is the global rate limit. If a host policy has its own `rate_limit`, requests to the hosts of that policy are counted in that host policy's table instead of the global table (see "Host Policies (`host_policies`)" below).

| Setting key | Range | Meaning |
|---|---|---|
| `rate` | 1 to 100000 | The number of requests per second that one client may keep making |
| `burst` | 0 to 100000 | The burst allowance: the number of requests let through back to back after an idle period. Up to `burst + 1` requests in a row pass, and refusal starts from the next one |
| `keys` | 1024 to 1048576 | The maximum number of clients tracked (see "Table size" below) |
| `exempt_cidrs` | 0 to 256 networks | Clients that are not counted (excluded networks). Written in the same way as `trusted_proxies`. Empty if omitted |

- How counting works:
  - Requests are counted one by one (not connections; in HTTP/2 and HTTP/3, per stream).
  - A client that has been idle passes up to `burst + 1` requests without a gap. The next one is refused. After that, one more request passes for every 1/`rate` seconds of waiting.
  - 1/`rate` seconds is rounded up to nanoseconds, so a client never exceeds `rate`.
  - A refused request does not change the count of that client.
  - The first request from a new client always passes.
- The unit of a client:
  - For IPv4, each address. For IPv6, each /64 (the upper 64 bits). Changing the address within the same /64 does not increase the count.
  - An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) is counted as IPv4. The port is not looked at.
  - If a trusted peer does not add `X-Forwarded-For`, that peer becomes the client (see "Client and Country" above). In that case, `rate` and `burst` apply to all the clients behind that peer together.
- A refused request gets 429 with an empty body and `Retry-After`. The value is the time until the next request can pass, rounded up to whole seconds, with a minimum of 1. Because `rate` is at least 1, that time never exceeds 1 second, so the value is always `1`.
- Clients in `exempt_cidrs` are not counted, but the access control and IP reputation still apply to them first and can refuse them. Put monitoring programs there, for example.
- Table size:
  - `keys` is the maximum number of clients counted at the same time. One client takes about 100 bytes, so a `keys` of 1048576 takes about 100 MB.
  - The total of the global `keys` and the `keys` of the host policies that have their own table is at most 1048576. If it exceeds that, the configuration is rejected (`the rate limits keep count of more than 1048576 clients in all`).
  - On every request, the proxy examines up to 4 clients from the older end of the table and removes those that have no count left (those whose waiting time has passed). A client with no count left is treated in the same way as a new client, so removing it does not change the result.
  - When the table is full and the oldest client still has a count left, that client is removed to make room for a new client. A removed client starts as a new client the next time it comes and again passes up to `burst + 1` requests. In effect, the limit for that client is loosened once. A new client is never refused for lack of room.
  - The number of removed clients appears in `tukuyomi_rate_limit_evicted_total`, and the number of clients being counted appears in `tukuyomi_rate_limit_keys` (both are totals over all tables). If requests come from many addresses, real clients are removed from the table and the limit is loosened. Set `keys` well above the number of clients that come at the same time.
  - The tables are kept in the proxy's memory and start empty after a restart. At a configuration reload, the proxy decides for each table whether to carry it over. The global table continues if both the old and the new configuration have the global `rate_limit` and `keys`, `rate`, and `burst` are all the same (`exempt_cidrs` uses the new value). If any of them differs, or one of the two has no global `rate_limit`, counting starts from 0 in a new table, and the proxy writes a `reload: rate limit table started anew` line. For the tables of host policies, see "Host Policies (`host_policies`)" below.
- A refused request is counted under `rate_limit` in `tukuyomi_policy_refusals_total`. The `reason` in the log is `too many requests`.

### Host Policies (`host_policies`)

```text
[{"name", "hosts", "access"?, "rate_limit"?, "expose_waf_debug_headers"?, "block_response"?, "upstream_error_response"?, "reputation"?}, ..]
```

These are per-host settings that apply instead of the global access control, rate limit, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation`. They are optional. In a configuration file without `managed`, write them at the top level. In a configuration with `managed`, write them in the version (they are rejected if written in the configuration file).

| Setting key | Range | Meaning |
|---|---|---|
| `name` | 1 to 64 characters of letters and digits, `-`, and `_` | The name. Two entries cannot have the same name. It is used to carry over rate limit tables (below) |
| `hosts` | 1 to 64 entries | The hosts that the entry applies to. The same form as the `host` of a route, without a port (a lowercase name, or `*.` and a name) |
| `access` | The same form as the global `access` | The access control for these hosts |
| `rate_limit` | `{}`, or the same form as the global `rate_limit` with all of `rate`, `burst`, and `keys` written | The rate limit for these hosts |
| `expose_waf_debug_headers` | `true` or `false` | Whether the responses for these hosts have the WAF detection headers (see "WAF Detection Headers" above) |
| `block_response` | `{}`, or the same form as the global `block_response` | The body of the response to a request for these hosts that a rule blocked, with a status code of 400 to 599 (see "Response Bodies for Blocked Requests and Upstream Errors" above) |
| `upstream_error_response` | `{}`, or the same form as the global `upstream_error_response` | The body of the 502 for these hosts when the upstream is the cause |
| `reputation` | `true` or `false` | Whether requests for these hosts are checked against the list of IP reputation (see "IP Reputation" below). `false` turns it off for these hosts even if the global `reputation` is `true` |

- There are at most 64 entries, and at most 1024 hosts in all entries together. The same host cannot be written twice (not even in different entries). The host of the admin route (`admin.route.host`) cannot be written (a `*.` host may contain it; the admin route matches first).
- An entry must have at least one of `access`, `rate_limit`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation`, or it is rejected. An `expose_waf_debug_headers` of `false`, a `reputation` of `false`, and a body of `{}` count as written.
- How matching works: the proxy chooses an entry by the `Host` of the request, in the same way as for routes. Case is ignored, one trailing `.` is dropped, and the port is ignored. A named host matches before a `*.` host, and a longer `*.` host before a shorter one. The global settings apply to a request that matches no entry.
  - Only one entry applies to a request. A setting key that the chosen entry omits takes the global value, not the value of another entry that the `Host` also matches.
  - For example, `*.example.com` has `access`, and you add an entry for `app.example.com` that has only `expose_waf_debug_headers`. The `access` of `*.example.com` no longer applies to `app.example.com`, and the global `access` applies instead. If you need it, write `access` in the new entry too.
  - In the same way, when the global `expose_waf_debug_headers` is `true` and the entry for `*.example.com` has `false`, `app.example.com`, which has an entry with only `access`, inherits the global `true`, so WAF detection headers are enabled for it.
  - The same holds for `reputation`: when the global `reputation` is `true` and the entry for `*.example.com` has `false`, `app.example.com`, which has an entry with only `access`, inherits the global `true`, so IP reputation applies to it.
- How they combine: access control and rate limiting each take one of the following three forms (the table also shows the wording of the admin screens).

| How to write | Admin screen wording | Access control | Rate limit |
|---|---|---|---|
| Do not write the setting key | Inherit | The global `access` applies | Counted in the global table. Requests from the same client are counted together with those to other hosts |
| Write a value | Settings for this host | This `access` applies instead of the global one | Counted in the table of this host policy instead of the global one |
| `{}` | Not used | Nobody is refused | Not counted |

- `expose_waf_debug_headers` also has three ways to write it. Omit it to inherit the global value (admin screens: Inherit), write `true` to enable the WAF detection headers for these hosts (Enabled), or write `false` to disable them (Disabled). `{}` is rejected.
- `reputation` has the same three ways: omit it to inherit the global value (Inherit), write `true` to use IP reputation for these hosts (Enabled), or write `false` to leave it off for them (Disabled). `{}` is rejected. A host policy with `reputation` set to `true` needs `reputation_store`, as the global `reputation` does.
- `block_response` and `upstream_error_response` have three ways to write them too. Omit one to use the global body (admin screens: Inherit). Write `{}` to give these hosts no body (Not used). Write both `content_type` and `body` to use this body for these hosts instead of the global one (Settings for this host). `null`, and an object that has only one of the two keys, are rejected.
- With "Settings for this host" and "Not used" for the access control, refusals by the global `access` (including a `deny_cidrs` added in a hurry) do not apply to that host. When you change the global settings, also review the host policies that do not inherit them.
- A host policy is chosen by the `Host` of the request, whatever upstream the request goes to. A request whose `Host` is in no entry (an IP address, or a name that no entry covers) gets only the global settings, also when it reaches the same upstream as a covered host through the default upstream, a route without `host`, or a `*.` route. If you write a route for each host and leave the default upstream empty, this cannot happen.
  - A `Host` that is an IPv6 address (such as `[2001:db8::1]`) matches no entry. Write an internationalized domain name in Punycode form (a name that starts with `xn--`).
- A request whose `Host` cannot be parsed (it passes the header section checks, but, for example, the port of `www.example.com:0443` starts with `0`) is treated as if it could be for any host. It is refused unless it passes both the global `access` and the `access` of every entry that has its own `access`. If `reputation` is `true` in the global settings or in any entry, the list is checked once after that. For the rate limit, it is counted in the global table and then in the tables of all the entries that have their own table, in order, and counting stops at the first table that refuses it. Its response never has the WAF detection headers, and never has the body of `block_response` or `upstream_error_response`.
- The redirect listener also chooses the applicable settings in the same way. Host policies do not apply to the admin route.
- A country list requires `geo`.
- Rate limit tables:
  - The total of the global `keys` and the `keys` of the entries that have their own table is at most 1048576 (see "Rate Limits (`rate_limit`)" above).
  - Each entry that has its own `rate_limit` has a separate table, which all the hosts of that entry share. A host that inherits the global `rate_limit` uses the global table. Requests that separate tables count are not limited together.
  - At a configuration reload, if an entry with the same `name` has its own table both before and after, and `keys`, `rate`, and `burst` are all the same, the table is carried over (also when only `hosts` is changed). Among the entries that have their own table, an entry that was renamed, switched from "Inherit" or "Not used" to "Settings for this host", or newly added starts counting from empty, and the proxy writes a `reload: rate limit table of host policy <name> started anew` line. If you swap the names of two entries, the tables move with the names.
  - `tukuyomi_rate_limit_keys` and `tukuyomi_rate_limit_evicted_total` in `/metrics` are totals over all tables. Hosts that inherit are counted in the global table, so they are not counted twice.
- Requests that a host policy refuses have the same `reason` in the log (`denied by access`, `denied by reputation`, `too many requests`) and the same labels in `/metrics` as those refused by the global settings. You can tell which host they were for from the `host` in the log.
- An earlier build that does not know the setting key `host_policies` rejects a configuration file or a version that contains it, as having an unknown setting key. Be careful when you go back to an earlier build. The records shipper also reads the configuration file, so before you write `host_policies` in the configuration file, replace the records shipper with the same build as the proxy (see "Starting the Records Shipper" below).
- An earlier build also rejects `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` as unknown setting keys, whatever their values. Replace the records shipper with the same build as the proxy before you write them in the configuration file. To go back to an earlier build, see "Going Back to the Previous Version" below.

Example:

```json
"host_policies": [
  {"name": "app", "hosts": ["app.example.com"], "access": {"allow_cidrs": ["203.0.113.0/24"]}},
  {"name": "api", "hosts": ["api.example.com", "*.api.example.com"], "rate_limit": {"rate": 20, "burst": 40, "keys": 65536}},
  {"name": "status", "hosts": ["status.example.com"], "access": {}, "rate_limit": {}},
  {"name": "check", "hosts": ["check.example.com"], "expose_waf_debug_headers": true},
  {"name": "partner", "hosts": ["partner.example.com"], "reputation": false},
  {"name": "gateway", "hosts": ["gateway.example.com"], "block_response": {"content_type": "application/json", "body": "{\"error\": \"blocked\", \"request_id\": \"::REQUEST_ID::\"}"}, "upstream_error_response": {}}
]
```

In this example, only clients in `203.0.113.0/24` can use `app.example.com` (the global `access` does not apply), and its rate limit is counted in the global table. The global `access` applies to `api.example.com` and `*.api.example.com`, and their rate limit is counted in this entry's table. Neither access control nor a rate limit applies to `status.example.com`. WAF detection headers are enabled for `check.example.com`, and the global `access` and rate limit apply to it. IP reputation is not used for `partner.example.com`, and the global `access` and rate limit apply to it. For `gateway.example.com`, a block by a rule with a status code from 400 to 599 gets a JSON body (a HEAD response carries no body), and an upstream failure gets no body, whatever the global bodies are.

### IP Reputation

IP reputation refuses, with 403, the requests from IP addresses that are on a reputation list. A reputation list is a text file of IP addresses and networks, such as the lists that some organizations publish as blocklists. The operator prepares the list and imports it with `reputation import`, or lets `reputation fetch` take it from a provider on a timer. The proxy does not include a list and never fetches one by itself. Check the terms of use of the list.

There is no mode that only reports. As soon as IP reputation is on for a host, a request from an address on the list is refused. Read "Addresses That Must Not Be Refused" below before you turn it on.

#### Getting Started

To take the list from a provider, follow "Fetching the List" below from step 1: it has these steps in an order that restarts the proxy once. The steps here import a file by hand.

1. Create the directory that keeps the list, owned by the OS user of the service, with permissions 0700. Use it for nothing else (see "The Reputation Store" below).

   ```bash
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-reputation
   ```

2. Write `reputation_store` in the configuration file, with the networks that must never be refused in `exempt_cidrs`. Run `config check` as the OS user of the service, and restart the proxy (and the admin process, if you use it). A reload does not read a change of `reputation_store`. At start, the log has a `start: reputation list is not chosen yet` line, and until you import a list, the proxy refuses no one. Leave `reputation` off everywhere for now.
3. Import the list as the OS user of the service (see "`reputation`" under "Commands" above).

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy reputation import /etc/tukuyomi-core/config.json /var/lib/tukuyomi-core/list.txt
   ```

   The running proxy takes up the list in about a second. Check that the log has a `reputation: list <SHA-256>` line with the same SHA-256 as the first line that the command printed. If `status` is configured, `tukuyomi_reputation_loaded` in `/metrics` is 1.
4. Set `reputation` to `true` (in the configuration file, or in the version with `managed`) and reload (SIGHUP, `sudo systemctl reload tukuyomi-core.service` with the example unit, or apply the version). Check the `reload: configuration replaced <sha256>` line in the log (with `managed`, see "Applying" under "Managed Configuration" above). Connections that are accepted after the reload use the new value, and open connections keep the old value until they end. `tukuyomi_reputation_loaded` being 1 only shows that a list is in use, not that IP reputation is on.

#### Setting Keys

```text
{"reputation_store": {"dir", "max_age_ms"?, "exempt_cidrs"?, "feed"?: {"url_file", "ca_file"}}, "reputation"?: true}
```

| Setting key | Range | Meaning |
|---|---|---|
| `reputation_store.dir` | Required. An absolute path of at most 3840 bytes, written as the other directories are | The directory that keeps the list (see "The Reputation Store" below) |
| `reputation_store.max_age_ms` | 60000 to 2592000000 (60 seconds to 30 days). 86400000 (24 hours) if omitted | How long after its import or fetch the list counts as old (see "When the List Is Old or Broken" below) |
| `reputation_store.exempt_cidrs` | 0 to 256 networks. Empty if omitted | Networks that the list never refuses (see "Addresses That Must Not Be Refused" below). Written as for `trusted_proxies` (a single address is written with `/32` or `/128`), and `/0` is rejected |
| `reputation_store.feed` | An object with `url_file` and `ca_file`, and nothing else. If omitted, the list is put in by hand only | Where `reputation fetch` takes the list from (see "Fetching the List" below). `null`, an array, and any other key are refused |
| `reputation_store.feed.url_file` | Required in `feed`. An absolute path, as for `dir` | The file that has the one URL of the list, and nothing else. Its owner is the OS user of the service, and its permissions are 0600 (see "Fetching the List" below) |
| `reputation_store.feed.ca_file` | Required in `feed`. An absolute path, as for `dir` | The file of the certificate authorities that the provider is checked against |
| `reputation` | `true` or `false`. If omitted, IP reputation is not used | Whether requests are checked against the list. The `reputation` of a host policy replaces it for the hosts of that policy, `false` included (see "Host Policies (`host_policies`)" above) |

- `feed` needs none of `status`, `notifications`, and `managed`. The URL is never in the configuration, a version, a command line, or a unit: write only the paths of the two files. There are no settings for the interval, the number of retries, the time limits, the ratio of the difference check, or compression: the timer sets the interval, and the other values are fixed. A `feed` with IP reputation off everywhere is allowed.
- `reputation_store` is written in the configuration file whether or not `managed` is used. `reputation` is written in the configuration file without `managed`, and in the version with `managed` (a configuration file that has `managed` cannot have `reputation`, `false` included). A version cannot have `reputation_store`.
- At the top level, an omitted `reputation` is `false`. A host policy that omits `reputation` inherits the global value, and `false` in a host policy turns IP reputation off for its hosts. A version that writes the top-level `false` and a version that omits it are different versions (they have different names).
- If `reputation` is `true` globally or in any host policy, `reputation_store` is required, or the configuration is rejected (`reputation is enabled while reputation_store is left out`). `false` alone needs no store. With `reputation_store` alone, the store is checked at start, the list is read, and the metrics are exposed, but nothing is refused.
- `reputation_store` cannot change while running. If the configuration file at a reload has another `reputation_store` (`exempt_cidrs` and `feed` included), the whole reload is refused (`reputation_store cannot change while running`), also when the reload is an apply from the admin screens. Restart the proxy, and the admin process if you use it, to change it. `reputation` changes at a reload. The list changes by `reputation import` and `reputation fetch`, without a reload. `fetch` reads the configuration file at each run, so a changed `feed` is used from the next run even before the restart: stop the timer, and wait for a running fetch to end, before you change it. If you only replace the contents of the URL file or of the CA file (by renaming a new file over it), the next run uses them, and no restart is needed.
- `reputation_store.dir` is checked in the same way as the other directories: it must not be the same as, inside, or around another working directory (see "Relations Between Values" above). The two files of `feed` are checked in the same way as the files of `notifications` (see "Relations Between Values" above).

Example:

```json
"reputation_store": {
  "dir": "/var/lib/tukuyomi-reputation",
  "max_age_ms": 172800000,
  "exempt_cidrs": ["198.51.100.40/32"],
  "feed": {
    "url_file": "/etc/tukuyomi-reputation/feed.url",
    "ca_file": "/etc/tukuyomi-reputation/roots.pem"
  }
},
"reputation": true,
"host_policies": [
  {"name": "no-reputation", "hosts": ["off.example.com"], "reputation": false}
]
```

In this example, the list is fetched from the provider by `reputation fetch`, and a list that was chosen 48 hours ago or more counts as old. Requests are checked against the list for every host except `off.example.com`, and clients at `198.51.100.40` are never refused by the list. (`198.51.100.40` is an address of a documentation range, which IP reputation never refuses anyway, so the example shows the form only.)

#### Fetching the List

`reputation fetch` takes the list from one HTTPS address, checks it, and chooses it, as `reputation import` does for a file. Run it from a timer (see "Reputation List Update Timer" in the [build and deployment guide](../build/binary-deployment.md)). The proxy never fetches by itself, and it need not run when the command does.

Check the terms of use, the update frequency, and the download limits of the provider. The example timer runs once a day. Respect the provider's minimum interval. Avoid downloading more often than the list is updated, or making repeated requests after a failure. If several servers use the list, consider their combined request rate and spread out the downloads. A run after downtime or a manual run can shorten the interval before the next download. No third-party list is included with the proxy.

Follow the steps in this order. The proxy restarts only once, whether or not the configuration file already has `reputation_store`. The order also puts the lines that hide the files into the other units before the URL file exists.

1. Check the provider (see above). Decide how old a list may get. The example timer runs once a day, so the examples use a `max_age_ms` of 48 hours (172800000).
2. Make the two directories, as root. The example uses the OS user `tukuyomi`. The directory of the store belongs to the service user, and the directory of the URL file and the CA file belongs to root. If you have already imported a list by hand, the store exists: leave it as it is, and do not empty it, because an empty store has no chosen list to compare a fetched list with.

   ```bash
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-reputation
   sudo install -d -m 0755 /etc/tukuyomi-reputation
   ```

   Make them before step 4. `InaccessiblePaths=-...` skips a path that does not exist when the service starts, so a directory that you make later is not hidden from a service that is already running.
3. Write only the `reputation_store` of the example in "Setting Keys" above, with its `feed`, in the configuration file. Put the networks that you really exempt in `exempt_cidrs`. Do not copy `reputation` or `host_policies` of the example: leave the check off until step 9 (with `managed`, they are not written in the configuration file). Then run `config check` as the OS user of the service. It checks the values and the places of the paths. The `feed` check does not open the URL file or the CA file and does not connect to the provider, so they need not exist yet. A CA file that an upstream shares is opened by the check of the upstream (see "`config check`" under "Commands" above), so prepare it before `config check`, in a place that all the units that share it can read.
4. Save the example service and timer of the update as `/etc/systemd/system/tukuyomi-core-reputation.service` and `/etc/systemd/system/tukuyomi-core-reputation.timer` (as root), and add the lines that hide the directories to the other units, under `[Service]` (see "Reputation List Update Timer" in the [build and deployment guide](../build/binary-deployment.md)). Run `sudo systemctl daemon-reload`, and restart the proxy and, if you use it, the admin process (a reload cannot take a change of `reputation_store`, and the admin process reads the store for the state of the list). Restart the other services whose unit you changed too (the records shipper and the notification process, if you use them). If a run of `tukuyomi-core-acme.service` that started before the change is still running, wait for it to finish before step 5. Do not enable the timer yet.
5. Put the URL file and the CA file in place. As root, write the URL in `/root/feed.url` with an editor, so that it is not on a command line. Then install the two files. The PEM file has the certificate authority (CA) of the provider (see "The CA File" under "Notifications" below). Keep the file in `/root` in a safe place as your own copy, or delete it.

   ```bash
   sudo install -m 0600 -o tukuyomi -g tukuyomi /root/feed.url /etc/tukuyomi-reputation/feed.url
   sudo install -m 0644 -o root -g root roots.pem /etc/tukuyomi-reputation/roots.pem
   ```

6. In the egress rules of the host, limit the connections of the fetch service to the name resolution and HTTPS (port 443) to the provider. Block its connections to your own public address, the internal networks, the admin networks, and the metadata service of your environment (see "Requirements" under "Notifications" below). A rule that you apply to the whole OS user also affects the connections of the proxy to the upstreams and the DB, the certificate renewal, and the notifications, so make it match this service only. The command itself refuses the special-purpose addresses and a destination whose IP address and port 443 both match a listener of the configuration (see "The Destination Address" under "Notifications" below), but it cannot know the public address of the host.
7. Run the service once, and check the result.

   ```bash
   sudo systemctl start tukuyomi-core-reputation.service
   sudo journalctl -u tukuyomi-core-reputation.service
   ```

   The service ends with exit 0, and the journal has the two lines that `import` writes (the SHA-256 of the list, and the counts). The first line ends with `created` for a new copy, and with `existing` if the store already had the same list. Check the counts against what you expect of the list. If the SHA-256 differs from the list that the proxy uses, check that the running proxy writes `reputation: list <SHA-256>` with it. If it is the same, check that the time of the last confirmation has moved (on the Overview screen or in `GET /api/reputation`). If it fails, see "When a Fetch Fails" below.
8. Enable the timer, and check the time of its next run.

   ```bash
   sudo systemctl enable --now tukuyomi-core-reputation.timer
   systemctl list-timers tukuyomi-core-reputation.timer
   ```

9. Set `reputation` to `true` and reload, as in step 4 of "Getting Started" above.

- **The URL is a secret.** The path and the query of the URL can carry a token of the provider. The URL is in a file (`feed.url_file`), never in the configuration, on a command line, or in a unit. The file belongs to the OS user of the service and has permissions 0600 and one name. The URL in it has 1 to 2048 bytes (one `LF` or `CRLF` at the end of the file is removed, so the file has at most 2050 bytes). A URL with a user name or a password is refused. The command sends no `Authorization` header, but the path and the query of the URL go to the provider, with any token in them. File permissions alone do not keep the URL from the other services that run as the same OS user, so the lines that hide the file from them are needed too (see "Reputation List Update Timer" in the [build and deployment guide](../build/binary-deployment.md)). The command writes no part of the URL, the host name, or the response in any message or log. The URL has the form of the URL of a webhook (see "The Destination Address" under "Notifications" below).
- **Where the files go.** Keep the URL file and the CA file in a directory that you hide from the other services with the lines of their units, and that the service user cannot change (`/etc/tukuyomi-reputation` in the example). They cannot be inside a working directory (the rules store, `kernel.tmp_root`, `records.dir`, `capture.dir`, the admin store, the directory of the control socket, `managed.dir`, `acme.challenge_dir`, and the reputation store), or inside `notifications.dir`. The URL file cannot be inside `admin.crs_dir` either. The URL file is not any other secret, certificate, key, or CA file of the configuration. The CA file may be the same file as a CA file that an upstream, ACME, or the notifications use. In that case, put it where all of them can read it, not in the hidden directory. A certificate, a key, a secret file, a CA file, the DSN file, the country database, or the account key of ACME cannot be inside the directory of the reputation store (see "Relations Between Values" above).
- **The response that is accepted.** The command makes one GET request on a connection of its own. It uses port 443 only, follows no redirect (a 3xx is a failure), and sends `Accept-Encoding: identity`. A list is taken only from a response that is whole, and the response must be:
  - HTTP/1.1, with the status 200 (any other status is a failure);
  - without `Content-Encoding`, `Content-Range`, and `Trailer`;
  - with one `Content-Length`, or with `Transfer-Encoding: chunked` and nothing else (a response with neither, with both, with a repeated line, or with a trailer is refused, because a body that ends with the connection cannot be told from one that was cut off);
  - read to its end: a body that is cut off, or that is not as long as the header says, or that is longer than 8 MiB, is refused (the whole response, with its headers, is at most 9 MiB).

  The certificate chain of the provider must fit the name in the URL, and must be checked from the authorities of `ca_file`. The whole run takes at most 30 seconds, from the lookup of the name to the end of the body. The lookup, the connection, and the TLS handshake each take at most 3 seconds, and a read or a write that makes no progress ends the run after 10 seconds. Choose a provider whose responses meet these conditions: a plain file that is served with its length, or in chunks, without compression.

#### From the Admin Screen

The Overview screen can fetch the list and import a list, if the configuration has `admin.reputation_socket` and the unit behind it is installed (see "Socket Units for the Admin Screen" in the [build and deployment guide](../build/binary-deployment.md)). The admin process does not fetch or write anything: it asks the unit, which runs `reputation serve` (see above), and shows what the command wrote. An operator or an owner can use it (an API token too). Without the key, the screen shows the commands to run on the host.

- **Fetch** asks for `fetch`. It is refused when the chosen list was put in less than 10 minutes ago (the screen disables the button until then), and when the admin process started a fetch less than a minute ago. A fetch that failed has no other limit than that minute: the command refuses only within 10 minutes of a list that was put in, so a provider that fails is asked again as soon as the minute has passed. The list is checked and chosen as `reputation fetch` does. The address is fixed by `feed` and cannot be given from the screen.
- **Import** sends the text that you paste or the file that you choose (at most 8 MiB). The unit checks it as it checks a fetched list: a list that is far from the chosen list is refused, and the screen says so and offers "Import it as it is, after checking" (`force`), which puts the list in without that check. Use it only for a list that you have checked: it takes effect for every request within a second, and the list that was chosen before is not kept.
- The audit log has the line `reputation-fetch` or `reputation-import` before the unit is asked, and a second line with the result `failed` when the run does not end with exit 0. An import has the SHA-256 of the list as its target. No line has the list, the URL, or a word of the provider.
- One run at a time in the admin process (a second request is 409). The store lock decides between the screen and a timer: the one that comes second is refused with `the reputation store is in use`. A list that you put in by the screen makes the difference check of the next timer run work from that list: if it is far from the list of the provider, the timer's fetch is refused until a list that is near it is chosen.
- If the unit is not there or fails, the screen says so with a reason (see "Socket Units for the Admin Screen"): `missing`, `denied`, `busy`, `timeout`, or `cut`.

#### The List

- The file is ASCII text: the bytes 0x20 to 0x7e, and the tab. The line ends are LF or CRLF, and the last line can lack one. A list with any other byte (NUL, another control character, a byte of 0x80 or more including a UTF-8 byte order mark, a CR that is not part of CRLF) is refused as a whole, with the line number.
- One line is one entry: a single IP address (IPv4 or IPv6), or a network written as `address/length`. A network is written as for `trusted_proxies`: the length is decimal digits with no sign and no leading zero (`/08` is refused), and the bits of the address below the length are 0 (`10.0.0.1/24` is refused).
- `#` or `;` starts a comment that runs to the end of the line, also after an entry. A blank line and a line of only a comment are ignored. The white space at both ends of the rest is dropped.
- These are refused: a host name, a range such as `a-b`, a port, a URL, an entry that has white space inside it, and an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`; write it as IPv4). A request whose client address comes in the mapped form is checked as IPv4.
- A line that starts with `!` and has an address or a network right after it is an allow line. It is counted in `allowed` and then ignored: it does not remove the entries that it overlaps, and the limit on the width of a network and the special-purpose ranges are not applied to it. A malformed allow entry (`! 1.2.3.4`) causes the entire list to be rejected.
- Entries that are the same, inside another, or that overlap or touch are merged into one range.
- A list that has no blocked network left (it is empty, has only comments, only allow lines, or only special-purpose ranges below) is refused.

Example of the form (the addresses are from the ranges that are reserved for documentation, which the proxy never refuses, so this list cannot be imported as it is; write the addresses of your list):

```text
# a comment line
; another kind of comment
198.51.100.0/24 ; comment
203.0.113.7
2001:db8:1::/48
!198.51.100.64/26
```

| Limit | Value | Refusal (the line number is added where it is about a line) |
|---|---|---|
| File size | 8 MiB (8388608 bytes) | `reputation import: the list is not a regular file or is over 8 MiB: "<path>"`. A fetched response that is over 8 MiB gives `reputation fetch: the fetch failed: invalid_response`. A copy in the store that is over 8 MiB is refused at start with `a file of the reputation store cannot be read` |
| Lines (blank and comment lines included) | 200000 | `the reputation list has more than 200000 lines` |
| Length of a line | 256 bytes, not counting the line end | `a reputation list line is over 256 bytes` |
| Entries (allow lines and set-aside entries included) | 100000 | `the reputation list has more than 100000 entries` |
| Shortest network of a block entry | IPv4 `/8`, IPv6 `/16` (a network that is wider is refused, unless all of it is in the special-purpose ranges below) | `a reputation list network is too wide` |
| Addresses held after merging | IPv4 2^26 (67108864), IPv6 2^112 | `the reputation list covers too many addresses` |
| A line that is not an entry, or a byte that is not text | | `a reputation list entry is malformed` |
| No blocked network left | | `the reputation list has no blocked address` |

The other refusals are written as `reputation import: <reason>` or `reputation fetch: <reason>` by the command, and as `start: reputation store refused: <reason>` at start (`config check: reputation store refused: <reason>` in `config check`).

- Special-purpose ranges: addresses that cannot be reached from the Internet are never refused, whatever the list says. An entry that lies wholly in these ranges is set aside (counted as `special`), and an entry that overlaps them only in part is kept. When a client is found in the list, the proxy lets it through if its address is in one of these ranges. The ranges are fixed and cannot be changed in the configuration.
  - IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, and `224.0.0.0/3`
  - IPv6: `::/127`, `64:ff9b:1::/48`, `100::/63`, `2001::/23`, `2001:db8::/32`, `3fff::/20`, `5f00::/16`, `fc00::/7`, `fe80::/10`, `fec0::/10`, and `ff00::/8`
  - For example, a list that has `203.0.112.0/23` keeps it (half of it is outside the ranges), and refuses `203.0.112.5` but not `203.0.113.5`.

#### Which Requests Are Refused

- A request is refused if the address of its client (see "Client Address" above) is in the list, and that address is not in `exempt_cidrs` and not in a special-purpose range, and IP reputation is on for the request's host. The check comes after the access control and before the rate limit (see "Order of Request Checks" above). Nothing is refused while no list is chosen yet or the proxy could not take any list up.
- The check works for HTTP/1.1, HTTP/2, and HTTP/3, for each request. It does not look again at a request that is in progress, a stream that is open, or a WebSocket that has started.
- It also works on routes that bypass inspection, in a generation in detect-only mode, while the inspector process is stopped, and on the listener that redirects to https (before it redirects or answers 404).
- It does not work for the answer to an ACME challenge, for the host of the admin route (`admin.route`), or for the monitoring listener. A request that a header section check has already refused is not checked.
- Which hosts: a host policy decides by the `Host` of the request, as for the other settings (see "Host Policies (`host_policies`)" above). A policy that omits `reputation` uses the global value. A request whose `Host` cannot be parsed is checked once, if IP reputation is on globally or in any host policy, after it has passed every `access` that may apply.
- The response is 403 with an empty body (`block_response` is not used), without `Retry-After`, and without the WAF detection headers even if `expose_waf_debug_headers` is on. It has `X-Request-ID` as usual. On an HTTP/1.1 connection, when a request with a body is refused, the connection is closed after the response.
- To find these requests in the log, look for `class` `rejected`, `status` 403, and `reason` `denied by reputation`. `client` is the address that was checked. They are not counted as blocks by a rule, they are not counted by the rate limit, and they are counted in `tukuyomi_policy_refusals_total{policy="reputation"}`.

#### Addresses That Must Not Be Refused

- A client whose address is in `exempt_cidrs` is let through without looking at the list. The other checks (the access control, the rate limit, the route, and the inspection) still apply to it.
- Write in `exempt_cidrs`:
  - Your own fixed addresses (offices, monitoring, health checks, and partners) that may be on a public list.
  - The addresses of a CDN or a load balancer in front of the proxy, if the proxy takes their address as the client.
  - The addresses of the administrators, if they reach the admin screens through a regular route (without `managed`). The admin route of `managed` is not checked.
- If you forget, and the address of a CDN or a load balancer is on the list while the proxy takes it as the client address (the device does not add `X-Forwarded-For`, or its network is not in `trusted_proxies`; see "Client Address" above), every user who comes through that device is refused with 403. Make the proxy see the real client addresses (write the network of the device in `trusted_proxies` and have it add `X-Forwarded-For`, or use `proxy_protocol`), and also write the addresses of the device in `exempt_cidrs`. Before you turn IP reputation on, look at `client` in the log for each path to the proxy: if many users have the same `client`, refusing that address refuses all of them.
- To add networks to `exempt_cidrs` later, change the file, run `config check`, and restart the proxy. A reload is refused as a whole while `reputation_store` differs from the running one, and until the restart the proxy goes on with the old exemptions. So restart the proxy (and the admin process, if you use it) before you import or fetch a new list that has the addresses of those networks.
- Nothing is an exception on its own: `access.allow_cidrs`, `trusted_proxies`, the trusted networks of `proxy_protocol`, `admin.route.access`, and the `exempt_cidrs` of `rate_limit` do not exempt an address from the list. The import does not remove the entries that overlap `exempt_cidrs`, either.
- An address in a special-purpose range (loopback and private addresses, for example) is never refused by IP reputation, whatever the list says (see "The List" above). The other checks still apply to the client.

#### When the List Is Old or Broken

- Old: the age of the list is counted from the time of the last `reputation import` or `reputation fetch` (the update time of `current` in the store; importing or fetching the same list again starts it from now). When it reaches `max_age_ms`, the proxy writes `start: reputation list is old` at start and `reputation: list is old` while running, and `tukuyomi_reputation_stale` is 1. The proxy goes on refusing: an old list does not turn IP reputation off. To renew it, import or fetch the list again. If you use the timer and the list is old, the last confirmation is `max_age_ms` ago or more. Check the interval of the fetches, how the timer has run (`systemctl list-timers`), and the journal of the fetch service and the log of the proxy (see "When a Fetch Fails" below). With the default `max_age_ms` of 24 hours, a list that is fetched every day can be called old now and then, even if every fetch succeeds, because of the random delay of the timer.
- No list yet: the proxy starts and refuses no one (`start: reputation list is not chosen yet`, `tukuyomi_reputation_loaded` is 0), even if `reputation` is `true`. `config check` accepts this too.
- At start and in `config check`, the proxy reads the chosen list in full. If the store or the chosen list is broken (a list file that is gone or damaged included), the proxy does not start and `config check` fails with exit 1 (`start: reputation store refused: <reason>`, or `config check: reputation store refused: <reason>`). The proxy never picks another file by itself. The same happens if the store has a list but no record of the chosen one (`the reputation store has a list and no record of the one that was chosen`), which can be left by the very first import or fetch if it was stopped partway. Import a list that you have checked to fix it.
- `systemctl reload` runs `config check` before it sends SIGHUP (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)). While the store or the chosen list is broken, `config check` fails, so no SIGHUP is sent, until you fix the store. `managed activate`, a direct SIGHUP, and an apply from the admin screens or the admin API do not check the store or read the list again.
- While running, the proxy looks at the directory and `current` every second. If the SHA-256 in `current` is the same as that of the list in use, it does not read the list file again. So if the file of the list in use is deleted or damaged while `current` stays the same, the proxy goes on refusing with the list that it has: `tukuyomi_reputation_loaded` stays 1 and no failure is counted. You find out at the next start, at `config check`, or in `GET /api/reputation` (which reads the list again, and gives 503). If `current` names another list, the proxy reads it and switches to it.
- If the proxy cannot take up a new selection (the directory or a file in the store is no longer as it must be (see "The Reputation Store" below), `current` is broken or gone, or the chosen list is missing or broken), it goes on with the list that it has, or refuses no one if it has none. A failure that is found at two looks in a row, for the same target and reason, is written as a `reputation: <reason>` line and counted once in `tukuyomi_reputation_reload_errors_total`. The same failure is not written or counted again for 30 seconds. A list that failed to load is read again after 30 seconds if its SHA-256 is the same, and a list with another SHA-256 is read at the next look. A failure that is gone at the next look (for example, while an import is running) is not counted.
- After a failure that was written, when the store is as it was again, the proxy writes `reputation: the store is read again`. When it puts a new list in use, it writes `reputation: list <SHA-256>` (importing or fetching the same list again writes nothing for the same SHA-256; the lines `reputation: list is not old` and `reputation: the store is read again` can still appear).
- To fix a broken copy, import the original file again (the output says `repaired, the stored copy was broken`). `reputation fetch` does not repair it: it stops before it connects when the chosen list cannot be read. If the import refuses because a file in the store has the wrong owner or permission, or a name that is not its own, or the directory has more than 32 entries, fix that first, by hand: the command does not delete or change such a file.
- If the clock of the host is set back to before the time of the import or fetch, the age is not shown and the check does not change.

#### When a Fetch Fails

- A fetch that fails in the connection, in the check of the list, or in the difference check changes neither the chosen list nor the time of its last confirmation. The running proxy goes on refusing with the list, and the age of the list goes on growing (see "When the List Is Old or Broken" above). The command tries once and does not try again, and it does not write in the store before the list is whole and checked (the first run may make `lock`). The next try is the next run of the timer. A failure while the command writes can end with exit 1 after `current` was replaced: then the new list is chosen, so check the chosen list and its time of last confirmation. Look at the journal of the service for the cause: `sudo journalctl -u tukuyomi-core-reputation.service`. A service that ends with exit 1 shows as failed in `systemctl status`.
- The standard error has one line that starts with `reputation fetch:`. It has a fixed sentence or the kind of the failure, and nothing of the URL, the host name, the address, or what the provider said.

  | Line | Cause |
  |---|---|
  | `the reputation url_file cannot be used` | The URL file is missing, or it is not a regular file of the OS user, with permissions 0600, one name, and 1 to 2048 bytes |
  | `the reputation URL is invalid` | The URL is not an accepted `https` URL, or its address is refused (a special-purpose address, or an address and port 443 of a listener of the configuration) |
  | `the reputation ca_file cannot be used` | The CA file cannot be read, is not PEM, or has no certificate, or more than 100 (see "The CA File" under "Notifications" below) |
  | `cannot build the runtime` | The command could not start its network part |
  | `the fetch failed: <kind>` | The connection or the response failed. The kinds are below |
  | `the fetch failed: http <status>` | The final status was 201 to 599. A redirect (3xx) is one of them, since it is not followed. A status below 200 or above 599 is `invalid_response` |
  | `the reputation list differs too much from the current list` | The difference check refused the list (below) |
  | the other refusals of the list and of the store | The same sentences as `import` (see "The List" above and "The Reputation Store" below), with the number of the line if it is about a line |

  The kinds are `dns` (the name could not be resolved), `address` (an address of the name is not allowed, or the name has more than 16 addresses), `connect`, `tls` (the certificate does not fit the name, the chain cannot be checked from the authorities of `ca_file`, or another failure of the TLS handshake), `timeout` (30 seconds in all, 10 seconds without progress, or 3 seconds for the lookup, the connection, or the handshake), `invalid_response` (a response that does not meet the conditions in "Fetching the List", or is cut off, or is longer than 8 MiB), and `local`.
- The exit code is 0 when the list was fetched, checked, and chosen. It is 1 for any other end (root, a store in use or not as it must be, a file, a connection, a list, a difference, or a write that failed). It is 2 for an argument error (a line that starts with `reputation:` and two usage lines) and for a configuration file that cannot be read or is refused. A configuration without `reputation_store` gives `reputation fetch: configuration refused: there is no reputation_store object`, and one without its `feed` gives `reputation fetch: configuration refused: there is no reputation_store feed object`. The exit code 0 does not mean that the proxy has taken the list up.
- If the command ends with exit 1 after it has started to write, the new list may already be chosen. Check the chosen list in the same way as after `import` (see "`reputation`" under "Commands" above).
- **The difference check.** A fetched list replaces the chosen list only if it is near it. For each of four numbers (the ranges and the addresses of IPv4, and the ranges and the addresses of IPv6), the new number must be more than half and less than twice the number of the chosen list. A list is refused if one number is at most half or at least twice of the old one. For example, if the chosen list has 1000 IPv4 ranges, a list with 500 or fewer, or with 2000 or more, is refused, and one with 501 to 1999 meets the condition for this number. The other three numbers must meet theirs too. If a number was 0 and is not any more, or the reverse, the list is refused too (for example, a provider that adds IPv6 networks to a list that had IPv4 only). If both are 0, the number is not compared. The numbers are those after the entries are merged, so blank lines, repeated entries, comments, and entries inside other entries do not change them. The addresses themselves are not compared. A small list has little room: from 1 range, a list with 2 ranges is already refused.
  - The chosen list is the one that is chosen when the command takes the lock, whether `fetch` or `import` chose it. After you import a list by hand, the next fetch is compared with that list.
  - With no list chosen yet, the first list that is whole is chosen, with no difference check. This is so also after the store has been lost (see "The Reputation Store" below), so do not remove the store as a way to repair it. Import a list that you have checked.
  - A chosen list that cannot be read stops the command before any connection is made: it does not give up the list in use for one that it cannot compare. This includes a store that has a list and no record of the chosen one, which a first run that was stopped partway can leave. Import a list that you have checked by hand to repair it (see "When the List Is Old or Broken" above).
  - The check does not show that the provider is genuine or that the addresses are right. A list that is changed in a small way meets it.
- **When the list is refused as too different.** Look at the list before you use it: get it from the provider, check that it is the list that you mean, and compare its size and its content with the list in use. If you are sure that it is right, import it by hand (`reputation import` has no difference check). The next fetch is compared with the list that you imported. If the provider changed the list for good, nothing more is needed. If you are not sure, leave the list in use as it is, and ask the provider.

#### When Many Clients Are Refused

In this order, the quickest first:

1. Turn IP reputation off: set `reputation` to `false` globally and in every host policy that has `true`, and reload (with `managed`, in the version: save and apply it, or `managed import` and `managed activate`, and reload). Turning it off only globally leaves it on in the host policies that have `true`.
2. If `systemctl reload` stops at `config check` because of the store, apply from the admin screens (see "Applying" under "Managed Configuration" above), or send SIGHUP to the proxy directly (see "SIGHUP (Configuration Reload)" above). Neither checks the store.
3. If the cause is a wrong list, import the previous list again from your copy of its file. If you fetch the list, first stop the timer (`sudo systemctl disable --now tukuyomi-core-reputation.timer`) and wait for a running `tukuyomi-core-reputation.service` to end, before you import or change the settings: a running fetch holds the lock of the store, and the next fetch is compared with the list that you imported, and replaces it if the new list is near it. This holds also when a wrong list was imported by hand. Rolling back a managed version does not bring the previous list back: a version that has IP reputation on uses the list that is in use now.
4. If the cause is an address that must be let through, write it in `exempt_cidrs`. This needs a restart (see "Addresses That Must Not Be Refused" above). Until then, the proxy goes on with the old exemptions.

Deleting the list file or the store does not stop a running proxy from refusing, because it keeps the list in memory.

#### The Reputation Store

- The directory is created by the operator. The proxy and the command do not create it. If `reputation_store` names a directory that does not exist, start and `config check` refuse (`the reputation store cannot be read`).
- Use a directory owned by the OS user of the service, with permissions exactly 0700. A symbolic link is refused. The files in it must be regular files owned by the same user, with permissions 0600 and no other hard link. `reputation import` and `reputation fetch` check every item in the directory before they write. At start, in `config check`, and in the state API of the admin process, `current` and the list that it names are checked (and, while there is no `current`, the names, the kinds, and the number of the items). While running, the proxy looks at the directory and `current` every second.
- Use it only for the store. A name that is not the store's own makes the proxy refuse to start when no list has been imported yet, and makes `reputation import` and `reputation fetch` refuse. The store has `lock`, `current` (the record of the chosen list), `<64 hexadecimal digits>.list` (the list, named after its SHA-256), and the temporary `list.new` and `current.new`.
- It keeps one list (two for a moment during an import), so it uses at most about 16 MiB. The list that was chosen before is not kept.
- Do not put it on a network file system: if a read stops, the proxy stops looking at the store.
- The proxy only reads the store. `reputation import` and `reputation fetch` are the only things that write in it, so run them as the OS user of the service where the directory can be written. Put the store in a place of its own, outside the directories that the rest of the service writes (the examples use `/var/lib/tukuyomi-reputation`), so that the service that fetches can write only there. While `fetch` is connected, it holds the lock of the store.
- Backup: see "Backup Before an Update" below. The store holds only the list that is chosen, and the original file is yours, so keep it. Do not run `reputation import` or `reputation fetch` during a backup or a restore (stop the timer, and check that no fetch is running: see "Backup Before an Update" below). If the directory is empty, the proxy starts without a list. If you lost the directory, make it again (owned by the OS user of the service, permissions 0700) and import or fetch the list again. If it was restored from a backup, keep the owner and permissions (see above), and note that the age of the list is counted from the update time of `current`.

#### What It Does Not Do

- It does not fetch a list by itself. Only `reputation fetch` fetches, when it runs (from a timer, or by hand), from the one URL in the file of `feed.url_file`. It refuses a URL with a user name or a password, sends no `Authorization` header, follows no redirect, and fetches from no second address. The path and the query of the URL, with any token in them, go to the provider.
- One list is shared by all hosts. There are no lists or exceptions for each host, and no other status code or body for the refusal.
- The admin screens choose whether to use IP reputation (see "Host policy screen" in the [admin reference](admin-reference.md)), and the Overview screen shows the state of the list (see "IP Reputation" in the same document). They do not import or fetch a list, and do not show its addresses. The log and `/metrics` tell whether a list is in use, how old it is, and how many times it could not be taken up; whether the check is on, and whether the chosen list is the one that is loaded, are on the Overview screen and in `GET /api/reputation`.

### Country Database (`geo`)

```text
{"country_db", "sha256"}
```

Write both. When you use a country list (`deny_countries` and `allow_countries`), the proxy uses this database to find the country of the client address.

| Setting key | Content |
|---|---|
| `country_db` | The absolute path of the country database file |
| `sha256` | The SHA-256 of that file. 64 lowercase hexadecimal digits |

Example (the `sha256` value is an example; write the value that `sha256sum` prints for your file):

```json
"geo": {
  "country_db": "/etc/tukuyomi-core/country.mmdb",
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

- The file is in the MaxMind DB format (version 2). The proxy neither includes a database nor downloads one. The operator prepares and places it, and is responsible for following the license terms of the database's provider.
- How the country is determined:
  - The proxy uses `country.iso_code` of the address record, or `registered_country.iso_code` if that is missing. If neither exists, or if the code is not two uppercase letters, it is `UNKNOWN`.
  - Loopback, private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local, and unspecified addresses become `UNKNOWN` without a database lookup. An address that the database does not know is also `UNKNOWN`.
  - An IPv4-mapped IPv6 address is looked up as IPv4.
  - With a database that has only IPv4 addresses (`ip_version` 4 in the metadata), all IPv6 clients become `UNKNOWN`.
- Watch out for `UNKNOWN`. If you do not write `UNKNOWN` in `allow_countries`, clients with private addresses (such as monitoring on the same network) and IPv6 clients with an IPv4-only database are all refused. If you write `UNKNOWN` in `deny_countries`, they are refused.
- Loading:
  - The commands that read the whole configuration read and check the `geo` file. They are the proxy start, `config check`, a reload by SIGHUP or by `reload` on the control socket, `acme renew`, `rules deactivate`, `managed import`, and `managed activate`. For all of them, the OS user of the service must be able to read the file. The commands that read only the configuration file (the other `rules` commands, `managed list` and `managed remove`, `reputation import`, `reputation fetch`, the `notify` commands, the `admin` commands and the admin process, and the records shipper) check only the form of the `geo` values and do not read the file.
  - The proxy checks the following.
    - It is a regular file, not a symbolic link, and at most 256 MiB. It is read in full.
    - The SHA-256 matches `sha256`.
    - It can be read as a MaxMind DB. The metadata version is 2, the record size is 24, 28, or 32 bits, `ip_version` is 4 or 6, and the search tree is not broken. All the records that the tree points to are checked, and the file is rejected if any of them cannot be read.
    - It is a country database. `database_type` contains `Country`, or at least one record has an ISO code.
  - If there is a country list, the proxy keeps the whole checked file in memory. The commands that read the file check all of it every time, so a large file costs time and memory.
  - If there is no country list anywhere (the global `access`, the `access` of `host_policies`, the `access` of a route), the file is read and checked and then discarded without being used. A configuration that has a country list but no `geo` is rejected (`access has a list of countries while geo is left out`).
  - The proxy reads the file at start and at every reload by SIGHUP or by `reload` on the control socket. It does not read it again in between. The whole file is checked at every reload, so a large file costs time and memory at every reload.
- Replacing the database: place the new file under another name, change both `country_db` and `sha256` in one write of the configuration file, check with `config check`, and then reload the proxy (SIGHUP, `systemctl reload`). The admin process does not read the database. If you overwrite the file under the same name, `sha256` no longer matches, and until you fix it, the commands that read the whole configuration and a proxy that restarts reject the configuration, and a reload of the proxy is also refused.

## Logs

Logs are written to standard error, one JSON object per line (to the journal under systemd). If the configuration has `records`, the proxy also writes the same lines to files (except some of the first lines at start; see "Log Files (`records`)" below). The notification process writes its log only to its own standard error, not to these files. The copies of requests (see "Request Capture" below) are not log lines, and go only to files of their own. If `records.ship` is also present, another process (the records shipper) sends the lines in the files to PostgreSQL or MySQL (see "Records Shipper" below). For each route, you can choose whether to let requests through or refuse them when logs cannot be kept (see "How Logs Are Kept (`keep` and the `records` of a Route)" below). The short-lived commands (`config check`, `rules`, `managed`, `reputation import`, `reputation fetch`, `notify test`, `acme`, `admin bootstrap`, `admin reset`) still write plain text lines for people to read.

Every log line starts with the following two fields. A field without a value is left out (it is not written as `null`).

| Field | Content |
|---|---|
| `ts` | The time the line was recorded. UTC in RFC 3339 format with milliseconds (example: `2026-10-27T03:53:27.123Z`) |
| `type` | One of `request`, `connection`, `tunnel`, `line`, `audit`, and `dropped` |

### Request Log (`request`)

One line is written for each request whose response was written to the client. This includes header section refusals, redirects, and responses to ACME challenges. The line is written when the response has been sent (or cut off), so a streamed response is logged when it ends. Some requests have no line: those that a route whose `records` is `security` does not keep, and the 503 of a `required` route when the records shipper is behind (see "How Logs Are Kept (`keep` and the `records` of a Route)" below).

```text
{"ts":"2026-10-27T03:53:27.123Z","type":"request","id":"0186af5443bddbd9-1","conn":1,"listener":0,"proto":"h1","tls":false,"client":"192.0.2.10","method":"GET","host":"example.com","path":"/q","class":"blocked","status":403,"reason":"blocked by a rule","ms":3,"mode":"block","engine":"coraza","generation":"2f3bda9b9ca7db60","rule":949110,"rules":[941100,941110],"severity":2,"score":10,"sent":0}
```

| Field | Content |
|---|---|
| `id` | The request ID. The same as the `X-Request-ID` of the response and the `X-Request-ID` sent to the upstream. It is a 16-digit random number chosen at each start and a per-request serial number, joined with `-`. In HTTP/2 and HTTP/3, there is one for each stream |
| `conn` | The connection number |
| `listener` | The number of the listener that received the request (its position in `listeners` in the configuration, from 0) |
| `proto` | `h1`, `h2`, or `h3` |
| `tls` | Whether the listener is a TLS listener |
| `client` | The address decided in "Client Address" above. For a response given before the header section was read, the address of the connection's peer (on a listener with `proxy_protocol`, the source address in the PROXY protocol header, or the address that the connection came from if the header has no address) |
| `method`, `host`, `path` | The method of the request, `Host` (`:authority` in HTTP/2 and HTTP/3), and the request target before the `?` (as received; for an extended CONNECT that opens a WebSocket on HTTP/2 or HTTP/3, the method is `GET`, as it was inspected and sent). Not present for a request that did not pass the header section checks |
| `upgrade` | `true` when the request has an `Upgrade` header (a WebSocket connection, for example). A WebSocket that is opened with an extended CONNECT on HTTP/2 or HTTP/3 has it too. Not present for a request without the header, and for a request that did not pass the header section checks. The value of the header is not recorded. Logs written by 0.4.0 or earlier do not have it |
| `cut` | The names of the fields that were cut at their limit (example: `["path"]`) |
| `class` | See the table below |
| `status` | The status code of the response (0 if nothing was returned) |
| `reason` | A fixed English phrase (examples: `malformed request head`, `body over the limit`, `inspection queue full`, `upstream connection failed`, `denied by access`, `denied by reputation`, `too many requests`) |
| `ms` | The time taken (milliseconds) |
| `upstream`, `server` | The upstream name and the address of the last server that the proxy tried to connect to (`server` is not present if it tried none) |
| `mode`, `engine`, `generation` | The mode of the rule generation that made the decision (`block` or `detect`), its engine (`coraza` or `modsecurity`), and the first 16 digits of the generation's fingerprint. Not present for a request that was not inspected (including a request that a bypass route let through) |
| `rule` | The ID of the rule that blocked the request, or that would have blocked it in detect-only mode. For a response that was stopped, or found by a rule on a route with `inspect_response`, the ID of the rule that stopped or found it |
| `rules` | The IDs of the other rules that matched. When the response was inspected, the IDs of the rules that matched in the response follow those of the request. Up to 16 in all, in the order of evaluation. Rules that are not logged (`nolog`) and the rules added by the inspector process (4000001 to 4000013) are not included. In a ModSecurity generation, the same ID can appear more than once (when one rule matches in several arguments, for example). The IDs of `X-WAF-RuleIDs` are made from these and from `rule` (see "WAF Detection Headers" above) |
| `rules_more` | `true` when more than 16 rules matched. It does not tell whether an ID was left out of the WAF detection headers |
| `severity` | The highest severity among the matched rules (the value of a rule's `severity`; 0 is the most severe) |
| `score` | The CRS inbound anomaly score (`tx.blocking_inbound_anomaly_score`). For a response that a rule stopped or found, the outbound score (`tx.blocking_outbound_anomaly_score`). Not present when it is 0 or when the rule set has no CRS |
| `body` | The length of the body. `Content-Length` if there is one, otherwise the number of bytes read so far (for a gzip body, the gzip length). Not present for a request without a body, for a request refused by a route, and for a request whose body could not be read to the end of its first part |
| `inspected` | When only the first part of the body was inspected and the rest was streamed, the number of bytes inspected. Not present for a body streamed on a bypass route |
| `sent` | The number of response body bytes sent to the client |

`class` is one of the following.

| `class` | Case |
|---|---|
| `forwarded` | The response of the upstream was returned |
| `blocked` | A rule blocked the request, or its response (see "Response Inspection" above) |
| `rejected` | The header section or the body was refused. This also includes the 403 and 429 of the global `access`, `reputation`, and `rate_limit` and of the host policies, the 403, 404, and 421 that a route refused, the 421, 404, and 403 that the admin route refused, and the 404 of a redirect listener |
| `redirected` | The request was redirected to https |
| `answered` | The proxy responded to an ACME challenge |
| `failed` | The proxy could not respond for a reason on its own side (busy, unable to inspect, an upstream failure) |
| `closed` | Nothing was returned |

The `reason` of `forwarded` is one of the following.

- `forwarded`: allowed by the inspection
- `detected by a rule`: an operator's rule would have blocked the request in detect-only mode, and it was let through
- `response detected by a rule`: a rule found something in the response of a route with `inspect_response`, and the response was sent (the route has `detect`, or the generation only detects). `rule` is the rule, and `rules` has the rules of the request and then those of the response
- `response inspection failed`: the route has `detect`, and the response could not be inspected and was sent
- `bypassed by a route`: the request matched a bypass route
- `closed while the response was sent`: the connection was cut before the response was completely sent

In the fields that come from the request (`method`, `host`, `path`), bytes outside 0x21 to 0x7e, `"`, and `\` are turned into `%XX` (uppercase hexadecimal), and the fields are then cut at 32 bytes for `method`, 255 for `host`, and 1024 for `path`. They are not cut in the middle of a `%XX`. A `%` that was received is kept as it is, so a received `%80` and the byte 0x80 both become `%80`.

The query, the body, headers other than `Host` (`User-Agent`, `Cookie`, and so on; for `Upgrade`, only whether the request had it is recorded), the values and variable names that matched a rule, and the `msg` of a rule are not recorded. On a site that puts a secret value in the path, that value ends up in the log. To keep these for the requests that a rule blocked, use the request capture (see "Request Capture" below).

### Other Log Lines

| `type` | Fields | Case |
|---|---|---|
| `connection` | `conn`, `listener`, `client`, `class`, `status`, `reason`, `ms`, `streams` | A connection that ended without a response being written (closed before a request, the header section of the second or a later request was refused, the TLS handshake failed, the PROXY protocol header was refused, and so on), and the end of an HTTP/2 or a QUIC connection (`streams` is the number of streams received; for QUIC, see the `reason` table under `http3` above and the bullet before it) |
| `tunnel` | `id` (the ID of the request that opened the tunnel), `conn`, `client`, `upstream`, `server`, `end`, `ms`, `to_upstream`, `from_upstream` | A WebSocket tunnel ended (this is also written if it ended before it started to work). `end` is one of `closed` (both directions ended), `idle`, `total`, `error`, and `stop` (cut off when the proxy stopped; a tunnel on HTTP/2 or HTTP/3 also when its connection ended while the tunnel was running). The byte counts are the amounts read in each direction after the handshake |
| `line` | `line` | A message from the table below. Up to 512 bytes, and a longer message is cut. Control characters become spaces |
| `audit` | (see the [admin reference](admin-reference.md)) | The audit log of the admin process. Only the admin process writes it. It does not go into the proxy's log file |
| `dropped` | `count` | The number of logs that could not be written and were discarded (those discarded since the previous `dropped` log) |

The `line` messages are as follows.

| Message | Case |
|---|---|
| `start: ...` | The startup steps (`start: managed version <version>`; for each engine that starts, `start: rules generation <fingerprint>`, `start: rules engine <name>`, `start: rules mode block` (or `detect`), and `start: rules routes <count>` (the default engine first); for each upstream that points to an engine whose chosen generation is detect-only, `start: upstream <name>: engine <engine>, mode detect`; `start: rules store refused: <reason>`, `start: rules generation refused: <reason>`, `start: tls certificate not issued yet (<place>)`, `start: the kernel is ready`, `start: listening`, `start: record file refused: <reason>`, `start: control socket refused: <reason>`, `start: passed sockets refused: <reason>`, `start: passed sockets not taken: <reason>`, `start: reputation list <SHA-256>`, `start: reputation list is not chosen yet`, `start: reputation list is old`, `start: reputation store refused: <reason>`, and so on) |
| `reload: ...` | Receipt of SIGHUP, SIGUSR1, SIGUSR2, and a `reload` request on the control socket (`reload: SIGHUP`, `reload: control reload <version>`, and so on). The stages and the result of a configuration reload (`reload: configuration replaced <sha256>`, `reload: configuration replaced <sha256> managed <version>` in a configuration with `managed`, `reload: configuration refused: <reason>`, `reload: tls certificate not issued yet (<place>)`, `reload: rate limit table started anew`, `reload: rate limit table of host policy <name> started anew`, `reload: upstream <name>: failure counts started anew, servers <number>` for each upstream that has servers that were in the old configuration and count from 0 at the reload, `reload: upstream <name>: drain and weight overrides dropped, servers <number>` for each upstream that had servers with a drain or a weight override that are not in the new configuration, `reload: upstream <name>: health state started anew, servers <number>` for each upstream that the new configuration has too and that had servers found unhealthy by its health check that do not stay so at the reload, `reload: upstream <name>: engine <engine>, mode detect` for each upstream that points to an engine whose chosen generation is detect-only, and so on; see "SIGHUP (Configuration Reload)" above). A switch (SIGUSR1 and the control socket; for each engine, `reload: starting generation <fingerprint>`, `reload: rules engine <name>`, `reload: rules mode block` (or `detect`), and `reload: rules routes <count>` when it starts, `reload: generation <fingerprint> is ready, switched` when it is ready, `reload: generation <fingerprint> retired, engine <engine>, clean true` (or `false`) when the previous generation was stopped, `reload: generation <fingerprint> is already running` for a generation that is already running, `reload: generation <fingerprint> failed to start: <reason>` when it failed to start, `reload: a switch is in progress, ignored` when a switch is in progress, and `reload: rules store refused: <reason>` when it was refused), and the result of a certificate replacement |
| `reputation: ...` | The list of IP reputation while the proxy runs: `reputation: list <SHA-256>` when a new list is in use, `reputation: list is old` and `reputation: list is not old`, `reputation: <reason>` when the store or the chosen list cannot be taken up, and `reputation: the store is read again` after that (see "When the List Is Old or Broken" under "IP Reputation" above). `<SHA-256>` here is that of the list, not of the configuration file |
| `notifications: ...` | The log of the notification process, which writes to its own standard error (see "The Notification Process" under "Notifications" below): `notifications: ready`, `notifications: stopped`, `notifications: a notice was not delivered: <kind>`, `notifications: the notification state cannot be written`, and the lines for a start that is refused. It does not write to the log files of the proxy |
| `control: switch ...`, `control: reload ...`, `control: drain ...`, `control: weight ...`, `control: clear ...` | The responses to the switch, reload, drain, weight, and clear requests on the control socket (`control: reload <version>: <result> (<reason>)`, `control: drain upstream <name> server <index> <address>: on (<result>[ <reason>])` and so on; see "Control Socket" above) |
| `driver: inspector incarnation changed, engine <engine>, inc <count>, restarts <count>` | The inspector process restarted |
| `driver: stop, engine <engine>, records <count>, held <count>, waiting <count>` | One line for each running engine, written when a stop begins (see "Stopping" above) |
| `conn <number>: internal fault: <reason>` | An inconsistency inside the proxy |
| `notify: <notice> not sent ...` | A notification to systemd could not be sent |
| `stop: ...` | The reason for the stop and the result of the last stop (when the proxy cannot start, `stop: a listen address cannot be bound` for a TCP or UDP address that cannot be bound, `stop: a passed socket cannot be used` for a socket that systemd passed and the accept side cannot use, and `stop: the keys of QUIC cannot be made` when the system gives no random numbers for the keys that QUIC needs) |
| `accept: the quic endpoint at <address> ended` | The UDP socket of the listener at `<address>` has ended. The proxy goes on, and takes no QUIC connection at this address until a configuration reload binds it again |
| `quic: a task panicked` | A task of the code that handles QUIC panicked. When this line is written, the proxy goes on (see the last limitation under `http3` above) |

- `<sha256>` is the SHA-256 of the configuration file, `<version>` is a managed configuration version (both are 64 hexadecimal digits), and `<fingerprint>` is the fingerprint of a rule generation. `<place>` is `listener <number>, certificate <number>` in a configuration without `managed`, and `admin route` or `site <name>` in a configuration with `managed`.

### When Logs Cannot Be Written

- Logs are put in a queue of 1024 entries, and only one thread writes them. Request handling and stopping do not wait for writes.
- When the queue is full, the log is discarded and counted, and when writing becomes possible again, one `dropped` log is written. This happens when whatever reads standard error stops reading.
- A write failure (such as to `/dev/full`) loses that log and is counted separately.
- Both counts appear in `/metrics` (`tukuyomi_records_dropped_total`, `tukuyomi_record_write_errors_total`). While standard error is blocked, they cannot be reported in logs.
- One line is less than 4 KiB and is not cut (the field limits keep it under this size).
- When the log file (`records`) cannot be written, only that line is missing from the file; it still appears on standard error. The count appears in `tukuyomi_record_file_errors_total` (see "Log Files (`records`)" below).
- All of the above is the default handling (`best_effort`), which lets requests through even when logs cannot be kept. You can also set a route to refuse requests when logs cannot be kept (see "How Logs Are Kept (`keep` and the `records` of a Route)" below).

### Log Files (`records`)

When you write `records` in the configuration, the proxy also writes the lines that it writes to standard error to files in a directory. If it is omitted, logs go only to standard error. The first lines at start, before the log files are opened (such as the `start: configuration accepted` and `start: rules …` lines), go only to standard error. The admin process searches the logs by reading these files.

```text
{"dir", "file_bytes", "files", "keep"?, "sync_ms"?, "ship"?, "search"?}
```

`dir`, `file_bytes`, and `files` are required.

| Setting key | Range | Meaning |
|---|---|---|
| `dir` | An absolute path, up to 3840 bytes | The directory where the files are placed. The proxy does not create it, so create it first. It must be a directory, not a symbolic link, owned by the proxy's OS user, with no permissions for the group and other users |
| `file_bytes` | 1 MiB to 1 GiB | The size of one file. A line that would make the file in use exceed this is written to the next file |
| `files` | 2 to 64 | The number of files to keep (including the one in use). 3 or more when `ship` is present and `keep` or the `records` of a route has `required` |
| `keep` | `best_effort`, `required` | How logs are kept for the routes that have no `records` of their own and for the default upstream (see "How Logs Are Kept (`keep` and the `records` of a Route)" below). `best_effort` if omitted |
| `sync_ms` | 1 to 60000 | The longest time before written lines are synced to disk (`fsync`). If omitted, the proxy does not sync and leaves it to the OS (see "Lines that go into the file" below) |
| `ship` | `{"db_driver", "db_dsn_file", "batch", "interval_ms", "retention_days"}` | The records shipper settings (see "Records Shipper" below). The proxy does not run the records shipper; it only watches how far it is behind |
| `search` | `{"db_driver", "db_dsn_file", "socket"}` | The search of the logs in the DB (see "Searching the Logs in the DB" below). The proxy does not run the search process and does not open its files; the admin process only asks it over the socket |

- The disk used is at most `file_bytes × files`. One line is less than 4 KiB, so one file never exceeds `file_bytes`.
- Names and rotation:
  - The file in use is `records.log`. Older files continue as `records.1.log`, `records.2.log`, and so on, and `records.<files - 1>.log` is the oldest file.
  - When adding a line would exceed `file_bytes`, the proxy first rotates to the next file. It renames `records.log` to `records.rotating`, renames `records.N.log` to `records.N+1.log` (N from `files - 2` down to 1), makes `records.rotating` into `records.1.log`, and opens a new `records.log`. The oldest file is replaced and disappears.
  - If a rename fails partway, `records.rotating` is restored. If the process stops during a rotation and `records.rotating` is left, it is replaced at the next rotation.
  - No file is cut in the middle of a line.
  - If you restart with a smaller `files`, the older files from `records.<files>.log` on are deleted at start and at every rotation (up to `records.63.log`), if they are regular files owned by the proxy's OS user.
- How files are opened:
  - `records.log` is created with 0600 if it does not exist, and opened for appending. A symbolic link, a FIFO, a directory, and a file owned by another OS user are rejected. A file with permissions for the group or other users is changed to 0600 before writing.
  - If the last line of a file does not end with a newline (for example, after a crash during a write), a newline is written first, so that the next line does not join the partial line.
  - If the file cannot be opened at start, the proxy writes a `start: record file refused: <reason>` line and stops without starting the inspector processes (exit 1).
- Lines that go into the file:
  - Each line is written in the same form as on standard error, with one `write` per line, after it is written to standard error.
  - Lines that appeared before the file was opened (the `start:` messages from the configuration check through the rule generations) are not included.
  - Without `sync_ms`, there is no sync to disk (`fsync`). If the power goes off, lines that the OS has not yet written to disk are lost.
  - With `sync_ms`, the file is synced once the oldest unsynced line has waited `sync_ms`, even if no later line comes. Before a rotation, the file to be renamed is also synced. If the power goes off, the lines after the last sync are lost. A sync failure is handled in the same way as a write failure (see "When the file cannot be written" below).
- When something else moves the file: the path of `records.log` is checked at most once per second (also before a rotation). If there is no file at the path, or if it is a different file from the one that is open, the open file is closed. That line does not go into the file and is counted in `tukuyomi_record_file_errors_total`. The next line creates and opens a new `records.log`.
- When the file cannot be written:
  - If a write, an `open`, or a rename fails, that line does not go into the file, the file is closed, and the failure is counted in `tukuyomi_record_file_errors_total`. The line still appears on standard error. Request handling does not wait.
  - Lines that arrive while the file is closed also do not go into the file and are counted in the same way. The first line that arrives at least 1 second after the failure reopens the file. Even if the disk stays broken, the proxy retries at most once per second.
  - A line that was partly written is cut back to the size before the write.
  - When a sync (`sync_ms`) fails, the file is also closed and the failure is counted in the same counter.
  - The directory is checked before it is reopened and before a rotation, in the same way as at start.
- If there is a records shipper (`ship`), it places `ship.state` (how far it has sent) in the same directory, and `ship.state.new` only while it rewrites it. The proxy only reads `ship.state` and deletes neither.

### How Logs Are Kept (`keep` and the `records` of a Route)

For each route, you can choose what to do when logs cannot be kept and which logs to write. If a route has no `records`, the global `records.keep` applies, and if there is no `records.keep`, the value is `best_effort`.

| Value | When logs cannot be kept | Logs written |
|---|---|---|
| `best_effort` | Discards the log and counts it, and lets the request through (see "When Logs Cannot Be Written" above) | All |
| `required` | Refuses new requests on that route with 503 | All |
| `security` | The same as `best_effort` | Only requests that a rule decided (blocks, and requests that a rule would have blocked in detect-only mode), requests that could not be inspected (including a 503 for a request that could not be passed to the inspector process), requests refused by the global `access`, `reputation`, and `rate_limit` and by host policies, and requests cut after being accepted and before the response (below). Requests that were allowed as usual are not logged, even if they matched a rule that does not block and their responses have the WAF detection headers |

A route with `required` accepts a request only when all three of the following hold.

1. The last write to the log file (and the sync) succeeded, and the thread that writes logs is running.
2. If there is a records shipper (`ship`), the number of bytes that the records shipper has not sent yet is less than the size of `files − 2` files (`file_bytes × (files − 2)`). This refuses requests before unsent logs are lost to rotation. The proxy also refuses requests when it cannot tell how far the records shipper is behind (`ship.state` cannot be read, has the wrong format, was written more than 90 seconds ago, or points to a file that is none of the log files). When `files` is less than 3, it does not refuse because of the delay.
3. There is a free slot in the log queue. At most 512 of the queue's 1024 places serve as slots. If more than 512 requests on `required` routes are accepted at the same time, the requests beyond that get 503.

- A refused request gets 503 and is counted in `tukuyomi_records_refused_total`. The log of a refused request (`reason` is `records cannot be kept`) is written on a best-effort basis. When the request was refused because the records shipper is behind, however, that log is only counted, not written, so that logs of refused requests do not use up the margin left before unsent logs are lost to rotation.
- An accepted request takes a slot before its body is read and holds it until its log is put in the queue. The log of that request is not discarded even if the queue is full.
- If a write fails after a request has been accepted, the proxy counts the failure and refuses later `required` requests. It retries the write 1 second after the failure, and returns to accepting requests when the write succeeds.
- The proxy estimates how far the records shipper is behind. It reads `ship.state` once per second, and adds the bytes written since that read to the number of bytes after that position (the rest of the file it points to and the newer files). When the estimate falls below the threshold, the proxy returns to accepting requests.
- Logs are written after the response has been sent, so `required` does not guarantee that the log exists before the response reaches the client. The following two logs can be missing.
  - The log of a request that had already been accepted when writes started to fail
  - Logs after the last sync when the power goes off (without `sync_ms`, it is left to the OS)
- `required` needs `records`. When you use both `ship` and `required`, make `files` 3 or more (see "Relations Between Values" above).

The following requests are decided before the route is chosen, or responded to without reading the body. They are logged on a best-effort basis, regardless of the route's `records` and of `records.keep`. None of them sends anything to the upstream.

- The 403 and 429 of the global `access`, `reputation`, and `rate_limit` and of the host policies
- The 421 for a request on a TLS connection whose certificate does not cover the `Host`
- The 404 for a request that matches no route when there is no default upstream
- Requests refused by the header section checks, redirects to https, and responses to ACME challenges
- The 403 of the `access` of a route and the 413 of the `max_body` of a route
- Connection logs (`connection`) and tunnel logs (`tunnel`)

A request that was cut after being accepted and before the response (on HTTP/1.1 the client closed the connection, on HTTP/2 the stream was reset, on HTTP/3 the client cancelled the request or the QUIC connection was lost) and a request whose client disconnected in the middle of the body are logged on every route, because they may have reached the upstream.

### Users Who Can Read the Logs

The logs contain the client address and the path. Users who can read the journal (root, and on Ubuntu the users in the groups `adm` and `systemd-journal`) can read them. Keep the OS users in these groups to a minimum. The journald settings decide the retention period and the size limit (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)). The log file (`records`) is 0600 in a 0700 directory, so only the proxy's OS user and root can read it. The admin process reads this file as the same OS user and shows it to the users of the admin process (see the [admin reference](admin-reference.md)). When you use the records shipper, the same logs also go into a DB table. Keep the DB users who can read that table to a minimum as well.

## Request Capture

Request capture keeps a copy of a request that a rule blocked, or would have blocked in detect-only mode, in a file of its own. A copy has what the logs do not record: the query, the headers, and the beginning of the body (see "Request Log (`request`)" under "Logs" above). Use it to see what a blocked request really contained (for example, to find out why a rule blocked a request that should have passed), or to hand those requests to a program of your own.

- It is off by default. You turn it on with the setting key `capture` in the configuration file, and choose the requests to copy with `capture.requests` or with the `capture` of each route.
- The proxy writes the copies to files in a directory (`capture.dir`), one JSON object per line. The proxy does not send them anywhere. The admin process does not read them, and the admin API and the admin screens cannot show them. To send the lines to another system, use a program that follows files (see "Sending the Files" below).
- A copy does not change how the request is handled, and no log line says that a request was copied. The copy has the request ID, so you can join it with the line of the request log.
- A thread of its own writes the copies, and the request does not wait for it. A copy that cannot be kept is dropped and counted (see "When Copies Are Lost" below).

### Getting Started

1. Create a directory for the files, owned by the OS user of the service, with permissions 0700 (for example `/var/lib/tukuyomi-core/capture`). The proxy does not create it. Keep it apart from the other working directories (see "Relations Between Values" above) and, if you can, on a file system other than the one of `records.dir` (see "Files and Disk Use" below). Put it inside `ReadWritePaths` of the unit (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)).
2. Write `capture` in the configuration file. Do this only after the proxy, the admin process, and the records shipper are all replaced with the same build: an earlier build rejects `capture` as an unknown setting key.

   ```json
   "capture": {
     "dir": "/var/lib/tukuyomi-core/capture",
     "file_bytes": 16777216,
     "files": 8,
     "queue_bytes": 33554432,
     "body_bytes": 16384,
     "requests": "judged"
   }
   ```

   With `"requests": "judged"`, every route that has no `capture` of its own copies. To copy only some routes, leave `requests` out and write `"capture": "judged"` in each of those routes.
3. Run `config check`, and restart the proxy.
4. Send a request that a rule blocks, and look at `capture.log` in the directory. Only the OS user of the service and root can read it (see "Cautions" below).

### Setting Keys (`capture`)

```text
{"dir", "file_bytes", "files", "queue_bytes", "body_bytes", "sync_ms"?, "requests"?, "redact_headers"?, "redact_body_types"?}
```

`dir`, `file_bytes`, `files`, `queue_bytes`, and `body_bytes` are required.

| Setting key | Range | Meaning |
|---|---|---|
| `dir` | An absolute path, up to 3840 bytes | The directory where the files are placed. The proxy does not create it, so create it first. It must be a directory, not a symbolic link, owned by the proxy's OS user, with no permissions for the group and other users. It cannot be the same directory as another working directory, inside one, or around one (see "Relations Between Values" above) |
| `file_bytes` | The larger of 1 MiB and the longest line (below), to 1 GiB | The size of one file. A line that would make the file in use exceed this is written to the next file |
| `files` | 2 to 64 | The number of files to keep (including the one in use) |
| `queue_bytes` | `body_bytes + 28704` to 4 GiB | The most bytes that the copies waiting to be written may hold together. The lower limit is the largest copy that one request can make: the body, 24 KiB for the names and values of the header fields, 4096 bytes for the request target, and 32 bytes for the method |
| `body_bytes` | 0 to 1 MiB | The most bytes of the body that a copy keeps. A copy keeps the smaller of this and the bytes that were inspected (`proxy.inspect_body`; see "Request Body Limits and Inspected Length" above), and the two are not compared when the configuration is read. 0 keeps no body |
| `sync_ms` | 1 to 60000 | The longest time before written lines are synced to disk (`fsync`). If omitted, the proxy does not sync and leaves it to the OS (the same as `records.sync_ms`) |
| `requests` | `off`, `judged` | What a route that has no `capture` of its own, and the default upstream, do. `off` copies nothing, and `judged` copies the requests in "Which Requests Are Copied" below. `off` if omitted |
| `redact_headers` | A list of up to 64 header field names, each 1 to 256 token characters of HTTP (letters, digits, and symbols such as `-`) | The fields whose values are not kept: the line has `[REDACTED]` in place of the value. Names are compared without regard to case. If omitted, `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `X-API-Key`. A list that you write replaces these names, and an empty list keeps every value |
| `redact_body_types` | A list of up to 16 media types (`type/subtype`, with no parameters), where each of `type` and `subtype` is 1 to 127 token characters of HTTP | The bodies whose `Content-Type` is one of these are not kept. The parameters of the field (`; boundary=...`) and case are ignored. If omitted, `multipart/form-data`. A list that you write replaces it, and an empty list keeps every body |

- The longest line that `body_bytes` allows is `88289 + 4 × ceil(body_bytes / 3)` bytes (see "The Longest Line" below). `file_bytes` is at least this, so that a file always holds one whole line.
- `redact_headers` and `redact_body_types` take the place of the default list. To redact one more name, write the default names too (see "Cautions" below).

### Which Requests Are Copied

The proxy copies a request when the verdict of the inspection comes, if the route of the request is `judged` (its own `capture`, or `capture.requests` when it has none).

| The request | Copied |
|---|---|
| A rule blocked it (`verdict` is `block`) | Yes. This includes a block whose status code is outside 200 to 599 (the proxy answers 500), and a block by one of the rules that the inspector process adds, which block even in a detect-only generation (see "Settings and Rules Added by the Inspector" under "Rule Sets and Generations" above) |
| A rule would have blocked it in detect-only mode, and the proxy let it through (`verdict` is `detect`) | Yes |
| It was allowed, including a request that matched only rules that do not block | No |
| It could not be inspected (the inspection queue is full, the inspector process is not available, and so on) | No. There is no verdict |
| The route is `off`, or the route has no `capture` and `capture.requests` is `off` | No |
| A bypass route of the rules let it through without inspection | No |
| It was refused before the inspection: the header section checks, the global `access`, `reputation`, and `rate_limit` and the host policies, the `access` and `max_body` of the route, and the 404 and 421 answers | No |
| It is a request to the admin route (`admin.route`) | No, whatever `capture.requests` is: the requests of the admin screens hold sessions and passwords |

- In a configuration without `managed`, the route that you wrote for the host of the admin screens is an ordinary route. If `capture.requests` is `judged`, write `"capture": "off"` in that route.
- The `records` of a route (`required`, `security`) has no relation to the capture: the copy does not change the log line or the answer (the 503 of a `required` route included).
- A request that opens a WebSocket is copied as the rules saw it. An extended CONNECT of HTTP/2 or HTTP/3 has the method `GET` and the `Upgrade` and `Connection` fields.
- What a copy keeps of the body is what the proxy inspected: the first `inspect_body` bytes, and at most `body_bytes` bytes of them. Bytes after them are not kept. A gzip body is kept as it is after decompression. A body with a `Content-Type` in `redact_body_types` is not kept.

### The Line

The file `capture.log` has one line for each copy. The line is a JSON object. Like a log line, it starts with `ts` (the time that the verdict came, in the same form as in the logs) and `type` (always `capture`), and a field without a value is left out.

```text
{"ts":"2026-10-27T03:53:27.121Z","type":"capture","id":"0186af5443bddbd9-2","conn":1,"listener":0,"proto":"h1","tls":false,"client":"192.0.2.10","verdict":"block","rule":949110,"rules":[942100,942180],"severity":2,"score":10,"mode":"block","engine":"coraza","generation":"2f3bda9b9ca7db60","method":"POST","target":"/login?next=%252Fhome","headers":[["Host","example.com"],["User-Agent","curl/8.5.0"],["Cookie","[REDACTED]"],["Content-Type","application/x-www-form-urlencoded"],["Content-Length","31"]],"body_base64":"dXNlcj1hZG1pbiZwYXNzd29yZD0nIE9SICcxJz0nMQ=="}
```

| Field | Content |
|---|---|
| `id`, `conn`, `listener`, `proto`, `tls`, `client` | The same as in the line of the request log. Join the two lines by `id` |
| `verdict` | `block` (a rule blocked the request) or `detect` (a rule would have blocked it in detect-only mode) |
| `rule`, `rules`, `rules_more`, `severity`, `score`, `mode`, `engine`, `generation` | The same as in the line of the request log. `mode` is the mode of the generation, so a request that a rule added by the inspector process blocked in a detect-only generation has `verdict` `block` and `mode` `detect` |
| `method`, `target` | The method and the request target as the rules saw them. `target` is the whole request target, with the query |
| `headers` | The header fields as the rules saw them, as a list of `[name, value]` in the order below. The value of a field in `redact_headers` is `[REDACTED]` |
| `body_base64` | The body that was kept, in base64 (the standard alphabet, with padding). Not present when no body is kept |
| `body_truncated` | `true` when the body is longer than what is kept: it goes on after the inspected bytes, or it has more than `body_bytes` bytes, or `body_bytes` is 0 and there is a body. It is not set when `body_redacted` is `true`. Not present otherwise |
| `body_redacted` | `true` when the body is not kept because its `Content-Type` is in `redact_body_types` |
| `body_gunzipped` | `true` when the bytes of `body_base64` are what a gzip body decompresses to |

The text of the request (`method`, `target`, and the names and values in `headers`) is written as in the request log: a byte outside 0x21 to 0x7e, `"`, and `\` are written as `%XX` (uppercase hexadecimal). The difference is that `%` is written as `%25` as well. A `%` that appears in a line is always the start of a `%XX`, so a reader gets the bytes that the proxy received by replacing every `%XX` with its byte. In the example above, the target that was received is `/login?next=%2Fhome`.

`headers` is the form of the request that the rules inspected, and not the bytes that the client sent.

- `Host` is first (in HTTP/2 and HTTP/3, it is made from `:authority`), and the other fields follow in the order received. In HTTP/2 and HTTP/3, fields with the same name are listed together, and the `cookie` fields are joined into one `Cookie` field with `; `.
- Names are written in the form of `Content-Type`: the first letter and each letter after a hyphen are in upper case, and the others in lower case, whatever the client sent.
- A field whose name has `_`, and `Expect`, are not in the list (the proxy neither inspects nor forwards them).
- When the proxy holds the whole body, it changes the fields that tell how the body is framed. A chunked body loses its `Transfer-Encoding` and gets a `Content-Length` of the length that the proxy holds, at the end of the list. For a gzip body that was decompressed, `Content-Encoding` and `Content-Length` are removed, and a `Content-Length` of the decompressed length is added at the end. A `POST`, `PUT`, or `PATCH` request that has neither gets `Content-Length: 0` at the end.
- When the body goes on after the inspected bytes, the fields stay as the client sent them. In a chunked body of HTTP/1.1, `Transfer-Encoding: chunked` stays, and no `Content-Length` is added. HTTP/2 and HTTP/3 have no `Transfer-Encoding`, so it is never shown for them.

### The Longest Line

A line can be long, because each byte of the method, the request target, and the header fields can take three bytes (`%XX`). A request without a body can make a line of about 86 KiB. The longest line is

```text
88289 + 4 × ceil(body_bytes / 3)
```

bytes, including the line feed. The first number is 1024 for the fields other than those below, 3 × (32 + 4096 + 24576) for the method (up to 32 bytes), the request target (up to 4096 bytes), and the names and values of the header fields (up to 24 KiB together), 64 × 18 for the punctuation and `[REDACTED]` of up to 64 fields, and 1 for the line feed. The second term is the body in base64.

| `body_bytes` | The longest line |
|---|---|
| 0 | 88289 bytes (about 86 KiB) |
| 16384 | 110137 bytes (about 108 KiB) |
| 1 MiB | 1486393 bytes (about 1.42 MiB) |

Most lines are far shorter. Because a client can make a long line on purpose, the programs that read the file must accept the longest line (see "Sending the Files" below). `body_bytes` keeps the usual size of a line and the use of the disk small, and does not keep the line below a limit that is smaller than this.

### Files and Disk Use

- The files are written in the same way as the log files (see "Log Files (`records`)" above), with the name `capture` in place of `records`. The file in use is `capture.log`, the older files are `capture.1.log`, `capture.2.log`, and so on, and `capture.rotating` exists only during a rotation. The proxy creates them with 0600, and rotates them when a line would make the file larger than `file_bytes`. No file is cut in the middle of a line. Do not truncate the files (for example, with logrotate's `copytruncate`).
- The directory is checked in the same way as `records.dir`: at start, before the file is opened again, and before a rotation. If the file cannot be opened at start, the proxy writes a `start: capture file refused: <reason>` line and stops without starting the inspector processes (exit 1).
- If a write or a sync fails, that line is lost, the file is closed, and the failure is counted in `tukuyomi_capture_write_errors_total`. The first line that arrives at least 1 second after the failure opens the file again.
- The disk that the capture uses is at most `file_bytes × files`.
- If `capture.dir` is on the same file system as `records.dir`, and the capture fills the disk, the log files cannot be written either, and a route whose `records` is `required` answers 503 (see "How Logs Are Kept (`keep` and the `records` of a Route)" under "Logs" above). Put `capture.dir` on another file system, or choose sizes so that the total of `capture` and `records` fits in the free space.

### When Copies Are Lost

A copy is dropped, and counted, when:

- The queue already holds 1024 copies, or the copy would make the bytes that the queue holds exceed `queue_bytes`.
- The thread that writes the copies has stopped.
- The line is 2 MiB or longer, not counting its line feed. This does not happen with the sizes that the configuration accepts.

A line that the file does not take (the disk is full, for example) is lost, and counted apart. The request is not changed by any of these, and no log line is written for them. The proxy has two counters in `/metrics` (see "Metrics (`/metrics`)" under "Monitoring" below), which exist only when the configuration has `capture`. Copies that are still waiting when the proxy stops are written first, for at most 200 ms. If the queue is full at that time, the proxy does not wait for them. Copies that are not written by then, and those that wait when the proxy ends abnormally, are lost.

### Sending the Files

The file is JSON lines, so a program that follows files and reads JSON can send it to a place for analysis. Run the program as the OS user of the service, or as root, because the files are 0600 in a 0700 directory.

The proxy renames the files at a rotation, so the program must go on reading a file after it is renamed. Vector keeps a renamed file open and reads it to the end, and needs no setting for it. Filebeat reads a renamed file only if `paths` matches both the file in use and the rotated files, so its example uses `capture*.log` (which does not match `capture.rotating`). The `tail` input of Fluent Bit handles rotation, according to its documentation; its `path` must not match the rotated files (as in the example, give only the name of the file in use).

The program must also accept a line as long as the longest line (see "The Longest Line" above). A program that has a limit on the length of a line can stop reading the file, or lose the line, when a client sends a request that makes a long line. The limits of three programs are as follows (the default values are from their documentation).

| Program | Setting | Default | What happens to a longer line |
|---|---|---|---|
| Fluent Bit (`tail` input) | `buffer_max_size` | 32k (in Fluent Bit, `k` is 1000 bytes) | The file is removed from the files that it monitors, unless `skip_long_lines` is on (default off), which skips the line and goes on |
| Vector (`file` source) | `max_line_bytes` | 102400 bytes | The line is discarded |
| Filebeat (`filestream` input) | `message_max_bytes` | 10MB | The bytes over the limit are discarded, so the line is cut and is no longer JSON |

Set the limit to the longest line or more. The examples below are for `body_bytes` of 16384, whose longest line is 110137 bytes. For Fluent Bit, also turn `skip_long_lines` on.

```yaml
# Fluent Bit
pipeline:
  inputs:
    - name: tail
      path: /var/lib/tukuyomi-core/capture/capture.log
      buffer_max_size: 128k
      skip_long_lines: true
```

In Fluent Bit, `128k` is 128,000 bytes, which is larger than 110137.

```toml
# Vector
[sources.tukuyomi_capture]
type = "file"
include = ["/var/lib/tukuyomi-core/capture/capture.log"]
max_line_bytes = 131072
```

```yaml
# Filebeat
filebeat.inputs:
  - type: filestream
    id: tukuyomi-core-capture
    paths:
      - /var/lib/tukuyomi-core/capture/capture*.log
    message_max_bytes: 2097152
```

The examples show only the input. Add the output (where the lines go) to suit the place you send them to. The default of Filebeat is larger than any line that the proxy writes (under 2 MiB), so you need to set it only if you made it smaller. Read the other settings of each program (where it keeps the position it has read, and so on) in its own documentation.

### Changing the Settings

- `capture.requests` and the `capture` of a route change by a configuration reload or by applying a managed version, and are used by the connections accepted after that (see "SIGHUP (Configuration Reload)" above).
- The other setting keys of `capture`, and whether `capture` is present, cannot change while running. Change them and restart the proxy.
- The records shipper does not use `capture`. The admin process uses only whether `capture` is present: to check a managed version (a route that is `judged` needs `capture`) and to tell the admin screens (`GET /api/config`). Both read the same file and check its values.

### Cautions

- The capture files hold, in plain text, what the logs do not record: the query, the body, and the values of the header fields that are not in `redact_headers`. A password or a token in the query or in the body stays in the file even when `redact_headers` hides the fields. The body is a copy of what the client sent, in base64, and it is not encrypted.
- Only the OS user of the service and root can read the files (0600, in a 0700 directory). Do not change the permissions. Keep the users who can read them to a minimum.
- `redact_headers` replaces the default list when you write it. If you write it to redact one more name, write the default names too: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `X-API-Key`. Otherwise the values of the cookies and of the credentials are kept in the file. Do the same for `redact_body_types` and `multipart/form-data`.
- Send the lines only to a private network for analysis, and send them over TLS.
- Suricata and Zeek read packets from a network interface or a pcap file, not this form. They cannot read the capture files as they are.
- An earlier build (0.4.x and before) rejects `capture`, and the `capture` of a route, as an unknown setting key. Before you go back, remove `capture` from the configuration file and from the routes of the managed versions (see "Going Back to the Previous Version" under "Version Updates" below).

## Records Shipper

The records shipper (`tukuyomi-records-ship`) is a separate process that reads the proxy's log files and inserts the lines in order into a PostgreSQL or MySQL table. The proxy does not run the records shipper and does not connect to the DB. The DB client library and the DB password exist only in the records shipper's executable and process. For the build and the unit, see the [build and deployment guide](../build/binary-deployment.md). It has been tested with PostgreSQL 16 and 18 and MySQL 8.0.

### Starting the Records Shipper

```text
tukuyomi-records-ship <config>
```

- `<config>` is the same configuration file as the proxy's, written as an absolute path. It is read with the same checks as the proxy, and `records.ship` is required. If it is missing, the records shipper writes a `records-ship: configuration refused: there is no records.ship object` line and exits.
- It reads only the configuration file, not the versions in the managed store or the country database. It rejects a configuration file with unknown setting keys, so before you write a new setting key (`managed`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, `reputation`, `notifications`, `kernel.default_engine`, the `engine` of an upstream, `http3`, `records.search`, and so on) in the configuration, replace the records shipper with the same build as the proxy (see "Records Shipper Unit" in the [build and deployment guide](../build/binary-deployment.md)).
- Run it as the same OS user as the proxy. It does not run as root (it does not start if any of its four user IDs is 0). Because it writes `ship.state` in the log directory, it also checks that the directory belongs to this OS user, is not a symbolic link, and has no permissions for the group and other users.
- The file system of the log directory must return the creation time of files (the btime of `statx`). The records shipper identifies log files by their inode and creation time together (a file system reuses the inode number of a deleted file right away). With a file system that does not return it, the records shipper does not start, and the proxy treats the delay as "unknown" and refuses `required` requests.
- At start, it handles the configuration, the log directory, the connection string file (below), signal handling, and `READY=1` (if there is `NOTIFY_SOCKET`), in this order. It connects to the DB in its first round of work. If the DB cannot be reached, the records shipper waits and retries, just as when the DB stops while it is running.

| exit | Case |
|---|---|
| 0 | Stopped by SIGTERM, SIGINT, or SIGHUP. It finishes the round in progress, then stops, and sends `STOPPING=1` |
| 1 | The connection string cannot be read or was rejected. The DB refused the login (see "Records Shipper Errors" below). Any other failure |
| 2 | An argument error, or the configuration was rejected |

- A stop signal is handled only after the DB call in progress finishes. One call takes at most 30 seconds (the connection at most 10 seconds), and one round has several calls, so stopping can take up to 1 to 2 minutes. Even if it is stopped with SIGKILL, the next start continues from the position left in the DB, because the lines and the position go into the DB in the same transaction.

### `records.ship`

```text
{"db_driver", "db_dsn_file", "batch", "interval_ms", "retention_days"}
```

Write all five.

| Setting key | Range | Meaning |
|---|---|---|
| `db_driver` | `pgsql`, `mysql` | The kind of DB to send to |
| `db_dsn_file` | An absolute path, up to 3840 bytes | The connection string file (below). The proxy does not open this file |
| `batch` | 1 to 10000 | The maximum number of lines in one transaction |
| `interval_ms` | 100 to 60000 | The time to wait until the next round when there were no lines to send. It is also the initial wait after a failure |
| `retention_days` | 0 to 3650 | The number of days to keep lines in the DB. 0 means never delete |

```json
"records": {
  "dir": "/var/lib/tukuyomi-core/records",
  "file_bytes": 16777216,
  "files": 8,
  "sync_ms": 1000,
  "ship": {
    "db_driver": "pgsql",
    "db_dsn_file": "/etc/tukuyomi-core/records-db.dsn",
    "batch": 500,
    "interval_ms": 1000,
    "retention_days": 90
  }
}
```

### Connection String (`db_dsn_file`)

The connection string contains a password, so do not write it in the configuration file. Put it in a separate file.

- It must be a regular file, owned by the OS user of the records shipper, with no permissions for the group and other users (0600). It is at most 16 KiB of UTF-8 text. The rejection message contains neither the name nor the contents of the file.
- PostgreSQL: the form `host=db.example.com port=5432 user=tukuyomi_ship password=<password> dbname=records`, or a `postgresql://` URL (as accepted by `tokio-postgres`). The tables are created in the first schema in the connection's `search_path`.
  - For PostgreSQL on the same host, you can connect through a Unix domain socket with peer authentication (a role with the same name as the OS user), and no password is needed. Example: `host=/var/run/postgresql user=tukuyomi dbname=tukuyomi_records sslmode=disable`.
- MySQL: a URL of the form `mysql://<user>:<password>@<host>:<port>/<db-name>` (as accepted by `mysql_async` 0.37). The DB name is required, and the tables are created in that DB. Percent-encode values in the URL that contain symbols.

TLS works as follows.

| | PostgreSQL | MySQL |
|---|---|---|
| When not written | TLS. Verifies the certificate and the host name | TLS. Verifies the certificate and the host name |
| Accepted settings | `sslmode=require`, `verify-ca`, `verify-full`. All of them verify the certificate and the host name (`require` too) | `require_ssl=true`, `verify_ca=true`, `verify_identity=true` |
| Rejected settings | `sslmode=prefer`, `allow` (they fall back to plaintext if the peer refuses TLS) | `verify_ca=false`, `verify_identity=false` (they turn off verification) |
| Plaintext | Only when you write `sslmode=disable` (for loopback and Unix domain sockets) | Only when you write `require_ssl=false`. A Unix domain socket (`socket`) can be used only in this case |

- Certificates are verified against the system's certificate authorities. The records shipper reads the file that the environment variable `SSL_CERT_FILE` points to or, if that is not set, the bundle at each distribution's usual location (Debian and Ubuntu, Fedora and Red Hat, openSUSE). You cannot specify a CA file in the connection string; pass your own CA's certificate with `SSL_CERT_FILE`.
- The records shipper does not connect to a server that does not offer TLS.
- With MySQL, the records shipper does not switch to the Unix domain socket that the server reports. It connects with the address in the connection string as it is.

### Log Table

When the records shipper connects to the DB, it looks for the tables and creates only those that do not exist.

| Table | Content |
|---|---|
| `tukuyomi_records` | One row for each log line. `id` (serial number), `ts`, `type`, `request_id`, `client`, `method`, `host`, `path`, `class`, `status`, `reason`, `ms`, `upstream`, `mode`, `engine`, `generation`, `rule`, `rules` (a string), `score`, `body`, `sent`, `raw` (the line itself), `line_hash` (the SHA-256 of the line. UNIQUE) |
| `tukuyomi_records_state` | How far each log directory has been sent (`source`, the path of `records.dir`) (`inode`, `born`, `offset`, `lost_lines`, `updated`) |
| `tukuyomi_records_schema` | The schema version (currently 1) |

- The indexes are on `ts`, `(type, ts)`, `request_id`, and `rule`.
- If all the tables exist and the version table has a row, nothing is created, so the records shipper's DB user does not need the privilege to create tables. If you do not want to grant that privilege, run the records shipper once as a user that has it, let it create the tables, and then switch the records shipper to the other user. When you create the tables by hand, create them exactly as the records shipper does (the `CREATE TABLE` in `records-ship/src/store/pgsql.rs` and `records-ship/src/store/mysql.rs`), and also insert a row with 1 into the version table. Without a version row, the records shipper tries to create the tables and needs the privilege to do so.
- The DB user that the records shipper connects as can also be limited to adding rows. This has been checked with PostgreSQL 16 and 18, and not with MySQL. Create the tables first, with another user that has the privilege to create them (run the records shipper once as that user, as described above), and set `retention_days` to 0. With PostgreSQL, these privileges are enough (`tukuyomi_ship` is the user in the example connection string above). Run the `GRANT` statements as the user that created the tables (or an administrator), connected to the DB that has the tables:

```sql
GRANT INSERT, SELECT (line_hash) ON tukuyomi_records TO tukuyomi_ship;
GRANT SELECT, INSERT, UPDATE ON tukuyomi_records_state TO tukuyomi_ship;
GRANT SELECT ON tukuyomi_records_schema TO tukuyomi_ship;
```

- If the tables are in the `public` schema, that is all. If they are in a schema of their own, also grant `USAGE` on that schema, and write `options='-c search_path=<schema>'` in the connection string (write the same in the connection string of the user that creates the tables). `id` is an identity column, so `USAGE` on a sequence is not needed. The three `GRANT` statements above are the minimum: if any one of them is missing, the records shipper cannot send (`SQLSTATE 42501`).
- This user cannot rewrite a row after it was sent (`UPDATE`, `INSERT ... ON CONFLICT DO UPDATE`), cannot delete one (`DELETE`, `TRUNCATE`), and cannot `DROP` or `ALTER`. It cannot read `raw` either: only `line_hash` can be read. What these privileges prevent is the rewriting and deleting of rows after they were sent. What they do not prevent is adding rows that are not in the real logs, rewriting the position table (`tukuyomi_records_state`), rewriting the log files before they are sent, and stopping the shipping.
- If you set `retention_days` to 1 or more, the `DELETE` that removes old rows fails for lack of privilege. Once a minute, a line `records-ship: the database refused or failed a request (SQLSTATE 42501)` is written, and the records shipper connects again each time. Shipping does not stop, and old rows are not removed. To keep the DB append-only, leave the removal of old rows to another user on the DB side.
- If `tukuyomi_records_schema` has a version newer than this records shipper, the records shipper does not send logs to that DB (`the schema of the database is newer than this program`).
- Run only one records shipper per log directory. The position is kept for each `records.dir` path, so when proxies on different hosts send to the same tables, give them different `records.dir` paths, or use a different schema or DB.
- PostgreSQL: it takes an advisory lock while it creates the tables.
- MySQL: the tables are created as InnoDB, with the `utf8mb4` character set, the `utf8mb4_bin` collation, and the `DYNAMIC` row format, and times are `DATETIME(3)` in UTC. For each connection, the records shipper sets `sql_mode` to a strict setting (including `STRICT_ALL_TABLES`) and the time zone to UTC. It takes `GET_LOCK` while it creates the tables. Set the server's `max_allowed_packet` to 2 MiB or more (one `INSERT` holds up to 100 rows). Keep the `records.dir` path to at most 512 characters. If it is longer, the records shipper writes the line `a value does not fit the database` and stops.

### How Shipping Works

- In one round, the records shipper reads up to `batch` lines from the log file and, in one transaction, inserts them and advances the position table. After the commit, it writes `ship.state`. Even if the records shipper crashes, the next round continues from the position in the DB.
- After a round that filled `batch` lines, it starts the next round immediately, and after a round with no lines to send, it waits `interval_ms`. After a failure, it doubles the wait each time, starting from `interval_ms`, up to 1 minute, and resets it after a successful round.
- While it cannot connect to the DB, and while there are no lines to send, it still rewrites `ship.state` at least once per second. The proxy uses this to tell that the records shipper is running.
- It tracks the log files by inode and creation time, not by name. Even if a file is renamed by a rotation, it reads on from where it left off. If the last line of the file in use has no newline, the proxy may still be writing it, so it is left for the next round.
- It sends the lines of every `type`. For a line that is a JSON object with a `type` it knows, it puts the fields into the columns with the same names (columns whose field is missing or has a different type are left empty). Other lines are inserted with `type` set to `unknown`. The line itself is always kept in `raw`.
- The column lengths follow the limits of what the proxy writes, and long values are cut (`method` 32, `host` 255, `path` 1024, `request_id` 128 bytes). For a line that is not UTF-8, invalid bytes become U+FFFD in `raw` (`line_hash` is the hash of the original bytes).
- `line_hash` is UNIQUE, so a line that was sent twice ends up as one row. Lines with identical bytes also end up as one row.
- If `retention_days` is not 0, once per minute it deletes up to 1000 lines older than that (if it deleted 1000 lines, it keeps deleting). Age is based on the `ts` of the log (the proxy's clock).

### Logs That Cannot Be Shipped

- Lines in a log file that rotation removed before the records shipper read them are lost.
  - If it was the file that the records shipper had open, the records shipper counts the lost lines, adds them to `lost_lines` in the position table, and writes the line `records-ship: a record file was removed before it was shipped, <count> lines lost`.
  - Lines in a file that disappeared before the records shipper opened it (for example, when the proxy rotated more than `files` times while the DB was unreachable for a long time) cannot be counted. The records shipper writes only a line that contains `lines may be lost`. This line may also appear when nothing was lost.
- A `required` route of the proxy refuses requests before this happens (see "How Logs Are Kept (`keep` and the `records` of a Route)" above). A `best_effort` or `security` route does not.
- Do not truncate the log files (for example, with logrotate's `copytruncate`). The records shipper treats a truncated file as the same file and may not send its first lines. The proxy rotates the files itself.

### Records Shipper Errors

- The records shipper writes its log to standard error as JSON, one line per entry, like the proxy (`type` is `line`, and the message starts with `records-ship:`). The messages do not contain the connection string, logs, or text from the server's error messages. A DB error is reported as a fixed message with the SQLSTATE that the server returned (example: `records-ship: the database refused or failed a request (SQLSTATE 42000)`).
- When the DB refuses the login (a PostgreSQL SQLSTATE that starts with 28, or MySQL 1045), waiting will not help, so the records shipper writes the line `records-ship: stop: the login is refused, which waiting does not mend` and exits (exit 1).
- For other refusals, the records shipper retries after the wait described above and writes a line each time. These include a DB that does not exist, missing privileges on the DB, and, for MySQL, a host that is not allowed to connect (1130) and a locked account (3118).

## Searching the Logs in the DB

The search process (`tukuyomi-records-ship search`) reads the log table in the DB and answers the admin process, so that the admin screens and the admin API can search logs that are older than the log files hold. It is the same executable as the records shipper, started with another argument, and it runs as a process of its own. The admin process neither holds the connection string nor connects to the DB. It asks the search process over a Unix domain socket, and the request holds only the time range and the conditions. The search process makes the SQL statement from fixed parts, and gives the values of the request to the DB as bound values, so a value is never part of the statement. The admin process receives the logs and a few fixed words, and nothing that the DB or the search process wrote as a message. The executable of the proxy and of the admin process does not contain the DB client library, and the DB password is read only by the records shipper and the search process. The search is written for PostgreSQL and MySQL 8.0 or later (MySQL needs `max_execution_time`, so MariaDB is not covered). For the unit, see the [build and deployment guide](../build/binary-deployment.md); for the API and the screen, see "Reading Logs in the DB" in the [admin reference](admin-reference.md).

### Starting the Search Process

```text
tukuyomi-records-ship search <config>
```

- `<config>` is the same configuration file as the proxy's, written as an absolute path. It is read with the same checks as the proxy, and `records.search` is required. If it is missing, the search process writes a `records-search: configuration refused: there is no records.search object` line and exits. It rejects a configuration file with unknown setting keys, so replace the records shipper executable with the same build as the proxy before you write `records.search` (see "Records Shipper Unit" in the [build and deployment guide](../build/binary-deployment.md)).
- Run it as the same OS user as the proxy. It does not run as root (it does not start if any of its four user IDs is 0).
- At start, it checks the following in this order: the user, the configuration, the connection string file (the same checks as for the records shipper's: a regular file of this OS user, 0600, at most 16 KiB of UTF-8 text), the DB settings (the TLS rules of "Connection String (`db_dsn_file`)" above), the directory of the socket (a directory, not a symbolic link, owned by this OS user, with no permissions for the group and other users), the socket, the signal handling, and `READY=1` (if there is `NOTIFY_SOCKET`). It makes the socket with 0600. It replaces a socket that a killed process left, and it does not start while another process listens on that path.
- It does not connect to the DB at start. It connects for each search and closes the connection at the end, so it holds no connection between searches. A DB that cannot be reached, or that refuses the login, does not stop the process: that search is answered with a failure, and the next search tries again.

| exit | Case |
|---|---|
| 0 | Stopped by SIGTERM, SIGINT, or SIGHUP. It sends `STOPPING=1` and takes no new connection from then on (a client that connects is refused); a search under way has up to 10 seconds to end. The file of the socket is removed when it ends |
| 1 | The connection string cannot be read or was rejected, the socket cannot be made, or any other failure |
| 2 | An argument error, or the configuration was rejected |

- It reads the configuration file and the connection string file only once, at start. After you change them, restart it. It does not run as a part of the proxy, so `systemctl reload` of the proxy does not reach it.
- It writes its log to standard error as JSON, one line per entry, like the proxy (`type` is `line`, and the message starts with `records-search:`). The lines are `records-search: configuration accepted`, `records-search: serving`, `records-search: stop: SIGTERM`, a line for each search that was answered, and, for a DB error, a fixed message with the SQLSTATE (example: `records-search: the database refused or failed a request (SQLSTATE 42501)`). The line of a search has the names of its conditions and how many logs it gave, or the word of its failure (`records-search: search by from,to,client: 3 records`, `records-search: search by from,to: timeout`). It is a record of what was searched that does not depend on the admin process. The messages contain neither the connection string, nor logs, nor the values of a request, nor text from the server's error messages.

### `records.search`

```text
{"db_driver", "db_dsn_file", "socket"}
```

Write all three. `records.search` is a key of `records`, next to `ship`; `ship` is not needed.

| Setting key | Range | Meaning |
|---|---|---|
| `db_driver` | `pgsql`, `mysql` | The kind of DB to search. It does not depend on `ship`, so it may point at another DB (a read replica, for example) |
| `db_dsn_file` | An absolute path, up to 3840 bytes | The connection string file of the user for the search (see "The DB User for the Search" below). It cannot be the same file as `ship.db_dsn_file`. Only the search process opens it |
| `socket` | An absolute path, up to 107 bytes | The Unix domain socket that the search process listens on and the admin process asks at. Its directory must be a directory of its own: it cannot be the same as, inside, or around the rules store, the log directory, the admin store, the directory of the control socket (`admin.control`), the managed store, the directory of the challenge files of ACME, the directory of the reputation store, the notifications directory, the capture directory, or the work directory of the inspector processes (`kernel.tmp_root`) |

```json
"records": {
  "dir": "/var/lib/tukuyomi-core/records",
  "file_bytes": 16777216,
  "files": 8,
  "search": {
    "db_driver": "pgsql",
    "db_dsn_file": "/etc/tukuyomi-search/records.dsn",
    "socket": "/var/lib/tukuyomi-search/search.sock"
  }
}
```

- Without `records.search`, nothing changes: the admin API answers 404 for the search (`records search is not configured`), and the search screen says so.
- `records.search` cannot change while the proxy runs. A reload (SIGHUP) with another value, with the key added, or with the key removed is refused (the reason names `records`). Restart the proxy, the admin process, and the search process.
- An earlier build rejects `records.search` as an unknown setting key. The proxy, the admin process, the records shipper, and the certificate renewal all stop with it, so write it only after all the executables are replaced (see "Going Back to the Previous Version" under "Version Updates" below).

### The DB User for the Search

Use a DB user for the search that is not the records shipper's. It only reads, but unlike the user that is limited to adding rows (see "Log Table" above), it reads `raw`, the whole line, so everything in the logs is in its reach. Give it these privileges. For PostgreSQL, run them as the user that owns the tables (or an administrator), connected to the DB that has the tables, with the tables in the `public` schema:

```sql
CREATE ROLE tukuyomi_search LOGIN PASSWORD '<password>' CONNECTION LIMIT 2;
GRANT CONNECT ON DATABASE records TO tukuyomi_search;
GRANT SELECT ON tukuyomi_records, tukuyomi_records_schema TO tukuyomi_search;
```

For MySQL, with the tables in the DB `records` (put the host that the search process connects from in `<host>`):

```sql
CREATE USER 'tukuyomi_search'@'<host>' IDENTIFIED BY '<password>' REQUIRE SSL WITH MAX_USER_CONNECTIONS 2;
GRANT SELECT ON records.tukuyomi_records TO 'tukuyomi_search'@'<host>';
GRANT SELECT ON records.tukuyomi_records_schema TO 'tukuyomi_search'@'<host>';
```

- The search does not need `tukuyomi_records_state`, so do not grant it.
- If the tables are in a schema of their own, also grant `USAGE` on that schema in PostgreSQL, and write `options='-c search_path=<schema>'` in the connection string. Without the `USAGE`, or without the `SELECT` above, the user cannot see the tables, and the search answers that the tables are not in the database or that the user of the search cannot see them.
- The search process makes each connection read-only itself (PostgreSQL: `default_transaction_read_only` and `statement_timeout`; MySQL: `SET SESSION TRANSACTION READ ONLY` and `max_execution_time`) and its statements are only `SELECT`. This is a second wall. The privileges above are the first one: a process that is taken over can use whatever the user can, so do not give more.
- The connection string file has the same forms as the records shipper's (see "Connection String (`db_dsn_file`)" above) and the same TLS rules. Put it where only the search process can read it (see "Search Process Unit" in the [build and deployment guide](../build/binary-deployment.md)): the proxy and the admin process, which a request from outside can reach, must not be able to read it.
- The tables must be there already, with a layout that this build reads. The records shipper creates them (run it once). The search never creates or changes a table, an index, or the layout version.

### How a Search Is Carried Out

- A search needs a time range, at most 31 days, written as both its ends. The one search that needs none is the search by a request ID alone. The records are read from the newest end of the range, in slices of 6 hours, and each slice is read with one statement.
- A search ends when the answer has 500 records or 2 MiB of lines, when the whole range was searched, or when 5 seconds have passed since it began (the slice that is being read is read to its end). When it ends before the range does, the answer says where it stopped (`next`), and the next request goes on from there: send the same conditions, with `to` written out as in the first request (a request without `to` gets the time of that moment each time), and the two values of `next`. The answer can have no record at all and still have `next`: the records in that part of the range did not match, and the search stopped before it got further. A request that goes on from `next` neither repeats nor skips a record, also for records that have the same time.
- A statement has 10 seconds in the DB. A slice that takes longer fails the whole search (`timeout`), and no part of it is given. Make the range shorter, add a condition, or add an index (see "Indexes for Long Searches" below). The whole search, with the connection, has 22 seconds.
- The process answers one search at a time, in the order of the connections, and the admin process runs one search at a time as well (another one is refused with 503). A search whose client has gone away ends, and its connection to the DB is closed. A statement that is still running in the DB ends at the 10 seconds at the latest.
- The conditions mean what they mean for the log files (`type`, `class`, `status`, `rule` (the rule that decided, or one of the rules that matched), `id` (the request ID), `client`, `generation` (the first 16 digits), `engine`, and `ruled`), and the search process checks every value again by the same rules as the admin process, so a request that the admin process would refuse is refused by it too. There is no search for a part of a text (no `LIKE`), no count, and no export.
- A line that is longer than 12288 bytes, or that is empty or has a line feed in it, is not given. The shipper never stores such a line.
- The answer also has `latest`, the time of the newest record that the table has. The records of the last seconds are not in the DB yet: the shipper sends a round every `interval_ms`, and more when it is behind. The newest records are in the log files (the access log screen).
- Records that `retention_days` removed are gone. A range that lies wholly in the removed time gives an empty answer. When `retention_days` is 0, the shipper removes nothing, and the table keeps every record that was sent.
- The records of proxies on several hosts that ship into the same table are mixed in the result: the table has no column that says which proxy wrote a line (`host` is the `Host` of the request, not the proxy).
- The search changes nothing in the DB. It does not change the tables, the indexes, or the layout version.

### Indexes for Long Searches

The table has indexes on `ts`, `(type, ts)`, `request_id`, and `rule` only. A search by `client`, `status`, `class`, `generation`, `engine`, or a rule that is among the matched ones reads the rows of each slice in the order of time and checks the condition on each, so a rare value over a long range can take more than the 10 seconds that a slice has. If you often search long ranges by the address of a client, add an index on `(client, ts)`. In PostgreSQL:

```sql
CREATE INDEX CONCURRENTLY tukuyomi_records_client_ts_idx ON tukuyomi_records (client, ts);
```

In MySQL:

```sql
CREATE INDEX tukuyomi_records_client_ts_idx ON tukuyomi_records (client, ts);
```

- Run it as the user that owns the table. It takes time and space in proportion to the table, and it makes inserts slightly slower. The search needs no change: the DB chooses the index.
- The records shipper creates only the four indexes that it names, and leaves the others as they are. The index stays when you go back to the previous version.
- For a search with `ruled`, the statement for MySQL carries the hint `NO_INDEX` on the index on `rule`, so that the newest matches are read through the index on `(type, ts)`. The hint is from MySQL 8.0.20. An earlier 8.0 does not know it and reads the statement without it, so a search with `ruled` over a long range can be slow there. PostgreSQL has no such hint.

### The Search and the Shipper

The search and the shipper use the same DB, but with different users. The limit on the connections of the user (2 in the example above) and the 10 seconds for a statement keep the search from using the DB for long, but a DB that is busy with searches can slow the shipper. If the shipper falls behind by `files − 2` files or more while a route has `required`, the proxy refuses the requests of that route (see "How Logs Are Kept (`keep` and the `records` of a Route)" above), so with a small `files`, do not search long ranges often. For heavy use, point `records.search` at a read replica: `db_driver` and `db_dsn_file` are separate from `ship`, so this needs no other change. The search then sees the records that the replica has.

## Monitoring

When you write `status` in the configuration, the proxy responds to the following three requests on that loopback address. The responses are not authenticated.

| Request | Response |
|---|---|
| `GET /healthz` | 200 `ok`. It shows only that the proxy can respond |
| `GET /readyz` | 200 `ready` if the proxy is ready. Otherwise 503 and a word for the reason: `starting` (before the listeners are bound), `inspector down` (the inspection kernel of an engine that has started is not ready, for example while its inspector process restarts), `stopping` (after a stop has begun) |
| `GET /metrics` | 200 and the metrics in the table below (Prometheus text format, `text/plain; version=0.0.4`) |

- The proxy is ready when the inspection kernels of all the engines that have started are ready, all the listeners are bound, and a stop has not begun. During a generation switch, the old generation responds, so the proxy stays ready.
- `HEAD` returns the same status code without a body. Other methods get 405, other request targets (including those with a query) get 404, and a request that is not HTTP/1.1 and a header section that does not fit in 4 KiB get 400.
- It serves one request on each connection and closes the connection after responding. At most 8 connections are served at the same time, counted separately from the `max_conns` for forwarding. A connection beyond that is closed immediately after it is accepted. It waits at most 2 seconds for the header section and at most 2 seconds to write the response.
- The notification process (see "Notifications" below) reads `/readyz` and then `/metrics` of this listener every 10 seconds, each on its own connection. Both together take at most 5 seconds: if no time is left after `/readyz`, it does not connect for `/metrics`.
- Monitoring requests are neither inspected nor forwarded, and are not recorded in the logs. The global `access`, `rate_limit`, and `reputation` and the host policies do not apply to them either.
- The monitoring listener is bound before the inspector processes and is closed after step 3 of the stop. Until then, `/healthz` returns 200.

### Metrics (`/metrics`)

The metric values are kept in the proxy's memory. The counters start again from 0 after a restart, and the gauges show the state at the time. Label values are only fixed words, names from the configuration, or the place of a server in its upstream, in decimal digits (values that come from requests are not used as labels).

| Name | Type | Labels | Content |
|---|---|---|---|
| `tukuyomi_requests_total` | `counter` | `class` | The number of requests. Requests whose logs are not written are also counted (`class` has the same 7 values as in the log) |
| `tukuyomi_waf_rule_hits_total` | `counter` | `decision` (`block`, `detect`) | `block` is the requests that a rule blocked. `detect` is the requests that a rule would have blocked in detect-only mode and whose upstream response the proxy returned. Neither is the number of responses that have the WAF detection headers |
| `tukuyomi_uninspectable_total` | `counter` | `reason` | Requests that could not be inspected (`invalid`, `queue_full`, `unavailable`, `wait_deadline`, `verdict_deadline`, `inspector_lost`, `protocol`, `inspector_error`, `not_created`, `cancelled`) |
| `tukuyomi_response_inspections_total` | `counter` | `result` (`allowed`, `detected`, `blocked`, `failed`, `skipped_busy`, `skipped_bypass`, `skipped_type`, `skipped_encoding`, `skipped_status`, `skipped_empty`, `skipped_wait`) | The responses of routes with `inspect_response` other than `off`, by what became of the inspection: a verdict, or why the response was not inspected (see "Response Inspection" above). A response that a rule blocked is counted in `blocked` here, and in `tukuyomi_requests_total` and `tukuyomi_waf_rule_hits_total` as a request that was blocked |
| `tukuyomi_response_cut_total` | `counter` | | Inspected responses whose body went on past the bytes that were inspected |
| `tukuyomi_response_head_cut_total` | `counter` | | Responses whose header section was larger than the inspector takes, and was cut for the inspection (see "Response Inspection" above) |
| `tukuyomi_response_uninspectable_total` | `counter` | `reason` (the words of `tukuyomi_uninspectable_total`, and `refused`: the inspection kernel did not take the response; `no_answer`: the request to the inspection was not taken or not answered in time; `body_wait`: on a route with `block`, no byte of the body came before the time of the request was used up) | Responses that could not be inspected |
| `tukuyomi_policy_refusals_total` | `counter` | `policy` (`access`, `reputation`, `rate_limit`) | Requests refused by the access control, IP reputation, and the rate limit (the 403 of the access control, the 403 of IP reputation, and the 429 of the rate limit, for the global settings and the host policies). A 403 from the `access` of a route or from `admin.route.access` is not counted |
| `tukuyomi_proxy_protocol_refusals_total` | `counter` | `reason` (`untrusted`, `invalid`, `timeout`, `closed`) | Connections of a listener with `proxy_protocol` that were closed before they had a request: the peer is not in `trusted_cidrs`, the header is not accepted, it was not whole in time, and the connection closed before it was whole (see "PROXY Protocol (`proxy_protocol`)" above). It is not divided by listener |
| `tukuyomi_reputation_loaded` | `gauge` | | 1 if the proxy has a list of IP reputation in use, 0 if not (no list chosen yet, or no list could be taken up). It is 1 also when IP reputation is off for every host. Exposed only when the configuration has `reputation_store` |
| `tukuyomi_reputation_age_seconds` | `gauge` | | The whole seconds from the time that the list in use was last imported or fetched (the update time of `current`) to now, also right after a restart. It has no value while there is no list in use, and while the clock is before that time. Exposed only when the configuration has `reputation_store` |
| `tukuyomi_reputation_stale` | `gauge` | | 1 if the list in use is as old as `max_age_ms` or older, 0 if not. It does not stop the refusals. No value in the same cases as the age. Exposed only when the configuration has `reputation_store` |
| `tukuyomi_reputation_reload_errors_total` | `counter` | | The number of times that the proxy, while running, could not take up the list that is chosen (see "When the List Is Old or Broken" under "IP Reputation" above). Exposed only when the configuration has `reputation_store` |
| `tukuyomi_rate_limit_keys` | `gauge` | | The number of clients that the rate limit is counting now. The total over the global table and all the tables of host policies (the part of `keys` that is in use). 0 if there is no rate limit |
| `tukuyomi_rate_limit_evicted_total` | `counter` | | The number of clients that were removed from a table to make room although their count was still left. The total over all tables, and it does not decrease even when a configuration reload replaces the tables. 0 if there is no rate limit |
| `tukuyomi_connections_accepted_total` | `counter` | | Accepted connections (QUIC connections included) |
| `tukuyomi_connections_open` | `gauge` | | Open connections (QUIC connections included) |
| `tukuyomi_connection_permit_waits_total` | `counter` | | The number of times a connection waited for a connection slot when it was accepted (a guide to how often `max_conns` was reached). A QUIC connection attempt does not wait, so it is not counted here (see `tukuyomi_quic_refusals_total`) |
| `tukuyomi_tls_handshake_failures_total` | `counter` | | Failures and timeouts of the TLS handshake over TCP. The failures of QUIC handshakes are in `tukuyomi_quic_handshake_failures_total` |
| `tukuyomi_quic_retries_total` | `counter` | | QUIC connection attempts by clients whose address was not verified, answered with a Retry |
| `tukuyomi_quic_refusals_total` | `counter` | | QUIC connection attempts that were refused: no slot of `max_conns` was left, or a Retry could not be sent |
| `tukuyomi_quic_handshake_failures_total` | `counter` | | QUIC handshakes that failed or were not finished in time |
| `tukuyomi_body_buffer_bytes` | `gauge` | | The bytes of the budget in use for buffering bodies and so on (the part of `max_buffered_bytes` that is in use) |
| `tukuyomi_inspections_waiting` | `gauge` | | Requests waiting for an inspection slot (the part of the `wait_queue` of each engine that is in use, totaled over all engines) |
| `tukuyomi_responses_waiting` | `gauge` | | Responses that hold a place in the queue of the responses (`kernel.response_queue`), from before their request goes to the upstream until their inspection is over, totaled over all engines |
| `tukuyomi_inspector_up` | `gauge` | | 1 if the inspection kernels of all the engines that have started are ready, 0 otherwise |
| `tukuyomi_inspector_restarts_total` | `counter` | | Restarts of inspector processes (total over all engines) |
| `tukuyomi_inspector_engine_up` | `gauge` | `engine` (`coraza`, `modsecurity`) | 1 if the inspection kernel of the engine is ready, 0 otherwise. One for each engine that has started |
| `tukuyomi_inspector_engine_restarts_total` | `counter` | `engine` (`coraza`, `modsecurity`) | Restarts of the inspector process of the engine. One for each engine that has started |
| `tukuyomi_rules_generation_info` | `gauge` | `generation` (the first 16 digits of the fingerprint), `mode`, `engine` | The generation that is receiving requests. The value is always 1. One for each engine that has started |
| `tukuyomi_rules_switches_total` | `counter` | `result` (`switched`, `refused`, `failed`) | Generation switches by SIGUSR1 and by the control socket |
| `tukuyomi_certificate_reloads_total` | `counter` | `result` (`replaced`, `refused`) | Certificate reloads by SIGUSR2 |
| `tukuyomi_config_reloads_total` | `counter` | `result` (`replaced`, `refused`) | Configuration reloads by SIGHUP and by `reload` on the control socket. A SIGHUP that was received during a reload and ignored, and a `reload` request that did not start a reload (the responses `busy`, `unmanaged`, and `error`), are not counted |
| `tukuyomi_upstream_failures_total` | `counter` | `group` | Failures of upstream servers. Reset to 0 at a configuration reload, also when a server that was excluded stays excluded (see "SIGHUP (Configuration Reload)") |
| `tukuyomi_upstream_server_usable` | `gauge` | `group`, `server` | 1 if the server can be chosen now, 0 if it is drained, unhealthy, or excluded. `server` is the place of the server in the upstream, counted from 0 in the order after name resolution (the `index` of the `servers` request of the control socket). One for each server of each upstream of the configuration |
| `tukuyomi_upstream_server_excluded` | `gauge` | `group`, `server` | 1 if the server is excluded because of its failures, 0 otherwise. It is 0 for the only server of an upstream, which is not excluded, and for a server whose `max_fails` is 0 |
| `tukuyomi_upstream_server_draining` | `gauge` | `group`, `server` | 1 if an operator drained the server, 0 otherwise. A drained server also has `tukuyomi_upstream_server_usable` 0, and `tukuyomi_upstream_server_excluded` shows only the exclusion because of failures |
| `tukuyomi_upstream_server_unhealthy` | `gauge` | `group`, `server` | 1 if the health check of the upstream has found the server unhealthy, 0 otherwise. It is 0 for a server of an upstream without `health`, and for a server that has not been checked yet. An unhealthy server also has `tukuyomi_upstream_server_usable` 0, and `tukuyomi_upstream_server_excluded` shows only the exclusion because of failures |
| `tukuyomi_upstream_server_requests_in_progress` | `gauge` | `group`, `server` | The number of requests in progress on the server (see `least_conn` of `balance` under "`forward`") |
| `tukuyomi_records_dropped_total` | `counter` | | Logs that were discarded (see "When Logs Cannot Be Written" above) |
| `tukuyomi_record_write_errors_total` | `counter` | | Logs that failed to be written |
| `tukuyomi_record_file_errors_total` | `counter` | | Logs that could not be written to the log file, and failed syncs (see "Log Files (`records`)" above) |
| `tukuyomi_records_refused_total` | `counter` | | Requests that a `required` route refused with 503 because logs could not be kept (see "How Logs Are Kept (`keep` and the `records` of a Route)" above) |
| `tukuyomi_records_healthy` | `gauge` | | 1 if the last write to the log file succeeded and the thread that writes logs is running, 0 otherwise |
| `tukuyomi_records_admitting` | `gauge` | | 1 if requests to `required` routes are accepted now, 0 if they are refused (the three conditions in "How Logs Are Kept (`keep` and the `records` of a Route)" above). It is also exposed when there is no `required` route |
| `tukuyomi_captures_dropped_total` | `counter` | | Copies of requests that were dropped: the queue was full or had no room for their bytes, the thread that writes them was gone, or the line was too long (see "When Copies Are Lost" under "Request Capture" above). Exposed only when the configuration has `capture` |
| `tukuyomi_capture_write_errors_total` | `counter` | | Lines of the capture files that could not be written, and failed syncs. Exposed only when the configuration has `capture` |
| `tukuyomi_records_unshipped_bytes` | `gauge` | | The bytes of the log files that the records shipper has not sent yet. Exposed only when `records.ship` is present. While the proxy cannot tell how far the records shipper is behind, it has no value |
| `tukuyomi_start_time_seconds` | `gauge` | | The start time (Unix time in seconds) |

- The five `tukuyomi_upstream_server_*` metrics have a line for each server of each upstream of the configuration, so with 64 upstreams of 64 servers each there are 64 × 64 × 5 lines. The upstream that the proxy makes for the admin route is not shown.

### Notifications

Notifications send a short message to a webhook when something needs an operator's attention: the number of refused requests in a time window reaches a threshold, the inspection becomes unavailable, the proxy is starting or stopping, or its status cannot be read (and when each of these recovers). A separate process of the same executable, the notification process (`tukuyomi-proxy notify <config>`; see "`notify`" under "Commands" above), reads `/readyz` and `/metrics` of the monitoring listener (`status`) every 10 seconds, and sends the message by HTTPS to the URL that you give. A signed JSON message has the kind, the state, the state before, an event ID, and a time, and, for the refusals, the count and the two thresholds. A Slack message is one English sentence. A message has no path, client address, host name, or rule ID. These are not the notifications to systemd that follow this section.

**Delivery is not guaranteed, and the notification process is not a monitor of the proxy.** A message can be lost, can arrive more than once, and is not sent later if it happens while the notification process is not running (see "What Is Not Guaranteed" below). Do not rely on notifications alone to know that the proxy is down.

**Before you start, read "Requirements" below.** The notification process sends to a URL, so the egress rules of the host must keep it from sending to your own public address and to the way into the admin screens. The whole URL can be a secret.

#### What Is Notified

| `kind` | States | Notified when |
|---|---|---|
| `refusals` | `quiet`, `active`, `escalated` | The number of refusals in the window (`window_ms`) reaches `active` or `escalated`, or falls back. It is also repeated while it stays high |
| `status` | `normal`, `starting`, `stopping`, `unreadable` | `/readyz` returns `starting` or `stopping`, the status of the proxy cannot be read, or it can be read again. It is also repeated while the state is `starting`, `stopping`, or `unreadable` |
| `inspector` | `up`, `down` | `/readyz` returns `inspector down` (the inspection kernel of one or more of the engines that have started is not ready), or the inspection is available again. It is also repeated while it stays down |

- The refusals are the requests that a rule blocked (not those that a rule only detected in a generation in detect-only mode), the 403 of the access control (`access`, global and of the host policies), the 403 of IP reputation, and the 429 of the rate limit. The count is the sum, over the window, of the increases of `tukuyomi_waf_rule_hits_total{decision="block"}` and of the three `tukuyomi_policy_refusals_total` series (see "Metrics (`/metrics`)" above). The 403 of the `access` of a route and of `admin.route.access`, requests that could not be inspected, the other refusals (404, 413, 415, 421, and so on), the refusals of the PROXY protocol, and upstream failures are not counted.
- `unreadable` does not mean that the proxy has stopped. An observation reads `/readyz` and then `/metrics`, on separate connections (if no time is left after `/readyz`, it does not connect for `/metrics`). It fails if the notification process cannot read both within 5 seconds in all, or if the two disagree about the inspection. One failed observation says nothing: after two in a row, the status is `unreadable`. The cause can be a proxy that has stopped, a connection that cannot be made, a response that is broken or late, or a wrong `status.listen`, and the notification process cannot tell them apart. `status` is `normal` when `/readyz` returns `ready` or `inspector down` and `/metrics` agrees with it about the inspection. `starting` and `stopping` also need a `/metrics` that can be read. The notification process itself decides `unreadable`. `stopping` means that the proxy has begun to stop: a notification does not tell that the stop has finished.
- A test notification (`notify test`) has `kind` `test`.

#### What Is Not Guaranteed

- A notification that happens while the notification process is not running, or while it restarts, is not sent later. The notifications that are waiting are lost when it restarts (they are not kept in a file).
- A notification is tried at most 3 times. If all of them fail, it is given up (see "Sending and Retrying" below).
- Up to 32 notifications wait for their first try (the one that is being sent, or that waits for a retry, is not counted). When a state changes, the repeats of the same kind that are waiting are dropped first. If the queue is still full after the expired ones are removed, the oldest repeat (or, if there is none, the oldest notification) is dropped, and the new notification goes to the end. A new repeat is dropped when the queue is full. The one that is being sent, or that waits for a retry, is never pushed out. A notification that is still waiting 300 seconds after it was made, for its first try or for a retry, is dropped, and an attempt that is running ends at that time as well. If the destination is slow or down, a notification can take about 36 seconds to give up, and the ones behind it wait.
- **The same notification can arrive more than once.** If the receiver has processed a request but the response does not reach the notification process in time, the notification process counts a failure and sends it again. The retry has the same body and the same `event_id` (only the time and the signature change). With `signed_json`, the receiver can recognize a retry by `event_id`. A notification with `event` `repeat` is not a retry: it is a new notification with a new `event_id` (see "The Webhook" below). The `slack` form has no ID, so a retry cannot be recognized.
- The state is not kept over a restart of the notification process. After a restart, nothing is reported while all is well, and a problem that continues is reported again.

#### Requirements

- **Egress rules of the host.** The notification process refuses the addresses of the special-purpose ranges (see "The List" under "IP Reputation" above, and "The Destination Address" below), the IPv6 addresses outside `2000::/3` and in `2002::/16`, and a destination whose IP address and port 443 both match an entry of `proxy.listeners`, `status.listen`, or `admin.listen` in the configuration that it read at start. A listener on the same IP address at another port does not match. Restart the notification process after you change a listener address. It cannot know the public address of the host itself: if the proxy listens on all addresses (`0.0.0.0` or `::`) and the URL, or a name in it, resolves to a public address of this host, the notification process sends to the proxy itself. It does not refuse the host name of the admin screens (`admin.route`) either, so if that name is public, it can send to the admin screens. **Block, in the egress rules (the firewall) of the host, the connections to the public addresses of the host itself and to the admin screens on port 443, in a form that covers both `notify test` and the notification process.** If you write the rule for the OS user of the service, it also applies to the connections on port 443 that the proxy (the same user) makes to its upstreams that `acme renew` makes to the certificate authority, and that `reputation fetch` makes to the provider, when the destination matches the rule. The notification process connects only to `status.listen` (loopback), to the name servers (to resolve the name), to the destination on port 443, and to `NOTIFY_SOCKET`.
- **The URL is a secret.** A Slack-compatible URL lets anyone who knows it post. The URL is kept in a file (`webhook.url_file`), not in the configuration, and the notification process does not write the URL or the key to any message or log. Do not write the URL on a command line, where it stays in the shell history: prepare it in a file that only root can read (see "Getting Started" below). The path of the URL can remain in the access logs of the receiver and of any relay. Make the file owned by the OS user of the service, with permissions 0600.
- **Where the files go.** The URL file, the key file, and the CA file are not in the configuration: `notifications` has only their paths. Put them in a directory that the proxy, the admin process, and the other units cannot read (for example `/etc/tukuyomi-notifications`, with `InaccessiblePaths=-/etc/tukuyomi-notifications` in the other units; see "Notifications Unit" in the [build and deployment guide](../build/binary-deployment.md)). None of these files can be inside a working directory (the rules store, `kernel.tmp_root`, `records.dir`, `capture.dir`, the admin store, the directory of the control socket, `managed.dir`, `acme.challenge_dir`, and the reputation store), or inside `notifications.dir`. The URL file and the key file cannot be inside `admin.crs_dir` either: an import of the CRS puts the `.data` files in it into a generation, which the users of the admin screens can read. Keep the CA file out of `admin.crs_dir` too. The check of the configuration allows it, but the import of a CRS refuses a CRS directory that holds a file that is not part of the CRS (a `roots.pem`, for example). Certificates, private keys, the DSN file, the country database, the ACME account key, and the other CA files cannot be inside `notifications.dir`. The CA file can be the same file as a CA file that an upstream, ACME, or the `feed` of the reputation store uses. In that case, put it where they can read it, not in the hidden directory.
- **A directory of its own.** `notifications.dir` is only for the notification process. It keeps `lock`, `notify.state`, and `notify.state.new` only. It cannot be the same directory as a working directory, inside one, or contain one, and must not have another purpose. `config check` checks only this relation. The notification process checks the directory itself at start (a real directory, owned by its user, permissions 0700).
- **The same OS user.** Run the notification process as the same OS user as the proxy and the admin process. It does not run as root. If the admin process runs as another user, `GET /api/notifications` gives 503.
- **`status` is required.** `notifications` needs the monitoring listener (`status`). The notification process reads it, and nothing else of the proxy.
- **One process for each `dir`.** A second notification process with the same `dir` does not start.

#### Getting Started

Follow the steps in this order. If the configuration already has `status`, the proxy restarts only once in this order. The order also keeps the files out of reach of the other services from the moment they exist.

1. Check `status`. If the configuration already has `status`, use its `listen`. If it has none, add it (see "`status`" under "Configuration File" above) and restart the proxy. Then read `/metrics` at the usual times, and decide the thresholds (see "Choosing the Thresholds" below).
2. Make two empty directories, as root. The example uses the OS user `tukuyomi`. The directory of the files belongs to root, and the state directory to the service user.

   ```bash
   sudo install -d -m 0755 /etc/tukuyomi-notifications
   sudo install -d -m 0700 -o tukuyomi -g tukuyomi /var/lib/tukuyomi-notifications
   ```

   Make them before step 4. `InaccessiblePaths=-...` skips a path that does not exist when the service starts, so a directory that you make later is not hidden from a service that is already running.
3. Write `notifications` in the configuration file (see "Setting Keys" below), and run `config check` as the OS user of the service. It checks the values and the places of the paths. The files need not exist yet.
4. Save the example unit of the notification process as `/etc/systemd/system/tukuyomi-core-notifications.service` (as root), and add the lines that hide the files to each unit that you use, under `[Service]` (see "Notifications Unit" in the [build and deployment guide](../build/binary-deployment.md); for the certificate renewal, edit `tukuyomi-core-acme.service`, not the timer). Run `sudo systemctl daemon-reload`, and restart the proxy and, if you use them, the admin process and the records shipper. The restart is needed because a reload that adds `notifications` is refused as a whole (`notifications cannot change while running`). If a run of `tukuyomi-core-acme.service` or `tukuyomi-core-reputation.service` that started before you made the directories of the notifications is still running, wait for it to finish before step 5: a directory that did not exist when a service started is not hidden from it by `InaccessiblePaths=-`. Do not start the notification unit yet.
5. Put the files. Write the URL in `/root/webhook.url` with an editor, as root, so that it is not on a command line. For `signed_json`, make the key (32 random bytes written as 64 lowercase hexadecimal digits) once, with the `openssl` line below, and set the same key on the receiver in a safe way. For `slack`, skip the two key lines. Then put the URL file and the key file, and put the PEM file with the certificate authority (CA) of the destination in `/etc/tukuyomi-notifications/roots.pem`, owned by root, so that the service user cannot change it (see "The CA File" below).

   ```bash
   sudo install -m 0600 -o tukuyomi -g tukuyomi /root/webhook.url /etc/tukuyomi-notifications/webhook.url
   sudo sh -c 'umask 077; openssl rand -hex 32 > /root/webhook.key'
   sudo install -m 0600 -o tukuyomi -g tukuyomi /root/webhook.key /etc/tukuyomi-notifications/webhook.key
   sudo install -m 0644 -o root -g root roots.pem /etc/tukuyomi-notifications/roots.pem
   ```

   The files in `/root` still hold the URL and the key. Keep them in a safe place as your own copy, or delete them: the backup does not include the URL and the key (see "Backup Before an Update" below).
6. In the egress rules of the host, block the connections to the public addresses of the host itself and to the admin screens on port 443 (see "Requirements" above).
7. Send a test notification to the real destination, as the OS user of the service, and check that it arrives.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy notify test /etc/tukuyomi-core/config.json
   ```

8. Enable and start the unit of the notification process.

   ```bash
   sudo systemctl enable --now tukuyomi-core-notifications.service
   ```

   The log has `notifications: ready`. If you use the admin process, open `GET /api/notifications` (see the [admin reference](admin-reference.md)) or the "Notifications" card of the admin screen again after the first observation. `phase` is `running`. `status` is `normal` when `/readyz` and `/metrics` can be read and agree, and `inspector` shows the state of the inspection separately (it can be `down` while `status` is `normal`).

#### Setting Keys

```text
{"notifications": {"dir", "window_ms"?, "active", "escalated", "cooldown_ms"?, "webhook": {"format", "url_file", "ca_file", "secret_file"?}}}
```

| Setting key | Range | Meaning |
|---|---|---|
| `dir` | Required. An absolute path of at most 3840 bytes, written as the other directories are | The directory of the notification process (see "A directory of its own" above) |
| `window_ms` | 10000 to 3600000, a multiple of 10000. 60000 if omitted | The length of the window in which the refusals are counted |
| `active` | Required. 1 to 1000000000 | The refusals in the window at which the alert becomes `active` |
| `escalated` | Required. 1 to 1000000000, greater than `active` | The refusals in the window at which the alert becomes `escalated` |
| `cooldown_ms` | 10000 to 86400000. 900000 (15 minutes) if omitted | How long to wait before the same state is sent again (see "When a Notification Is Sent" below) |
| `webhook.format` | `"signed_json"` or `"slack"`, in lowercase | The form of the message (see "The Webhook" below) |
| `webhook.url_file` | Required. An absolute path, as for `dir` | The file that has the URL of the destination, and nothing else |
| `webhook.ca_file` | Required. An absolute path, as for `dir` | The file of the certificate authorities that the destination is checked against |
| `webhook.secret_file` | Required for `signed_json`. An absolute path, as for `dir`. Not allowed for `slack` (not even `""`) | The file that has the key of the signature |

- `notifications` is a setting key of the configuration file, with or without `managed`. A version cannot have it.
- `notifications` needs `status` (`notifications requires status`). The other checks have their own fixed sentences (for example, `notifications escalated is not greater than active`). A sentence has no value of the file.
- `config check` checks the values and the places (see "Requirements" above). It does not open `dir`, the URL file, the key file, or the CA file (a CA file that is also the `ca_file` of an upstream is opened for the check of the upstream). `notify test` and the start of the notification process check these files, and the start also checks `dir`.
- The notification process reads the configuration and the files once, at start. To change them, restart the notification process.
- Adding, changing, or removing `notifications` needs a restart of the proxy: a reload is refused as a whole (`notifications cannot change while running`), also from the admin screens. `config check` accepts the change, so it does not warn you. Restart the admin process too, if you use it. It takes the directory for `/api/notifications` at its start. If you change `status` at the same time, the refusal for `status` comes first. When you remove `notifications`, first stop and disable the notification service (`sudo systemctl disable --now tukuyomi-core-notifications.service`): without `notifications`, `notify` ends with exit 2.
- `GET /api/config` shows `notifications`. The paths are shown as `true`, or `null` if they are not written.

Example (the key is for `signed_json`; the configuration already has `status`):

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

For the Slack-compatible form, write `"format": "slack"` and leave out `secret_file`. The values 100 and 500 are only examples.

#### Choosing the Format

- `signed_json` is for a receiver that you write or run. The body is a JSON object with an ID and a time, and the request has a signature that the receiver checks (see "The Webhook" below). The receiver can recognize a retry by the ID.
- `slack` is for a Slack-compatible incoming webhook. The body is `{"text": "..."}` with one English sentence. There is no signature and no ID: anyone with the URL can post, and the receiver cannot verify the sender or recognize a retry. Treat the whole URL as a secret.

#### Choosing the Thresholds

- `active` and `escalated` are numbers of refusals in one window (`window_ms`, 60 seconds by default). First look at your site in normal times: read `/metrics` and total the increase of `tukuyomi_waf_rule_hits_total{decision="block"}` and of `tukuyomi_policy_refusals_total` (the three `policy` values) over the length of the window, including the busiest times and the days when a scan runs. Set `active` above that, and `escalated` well above `active`. A threshold that is too low causes frequent alerts, and one that is too high may cause none.
- The refusals include the 403 and 429 that your own settings make on purpose (the access control, IP reputation, the rate limit). If you change them, check the numbers again.
- `cooldown_ms` is how often a state that lasts is repeated. A shorter time sends more messages.

#### When a Notification Is Sent

- The notification process looks at `/readyz` and `/metrics` every 10 seconds, and counts the increase from the look before. The count of the refusals is the sum of the increases of the last `window_ms / 10000` looks. The first look is only a base. The state of the refusals is decided when the window is whole (60 seconds after the base by default).
- The refusals are `quiet` below `active`, `active` from `active` to below `escalated`, and `escalated` from `escalated`. A change between them queues a notification at once (`quiet` to `active`, `quiet` to `escalated`, `active` to `escalated`, `escalated` to `active`, and back to `quiet`). The same state is not sent again while it stays `quiet`.
- A state that stays wrong (`active`, `escalated`, `starting`, `stopping`, `unreadable`, and `down`) is sent again at the first look that is at least `cooldown_ms` after the last notification of that kind was queued. The check is made every 10 seconds. A repeat is not queued while a notification of the same kind and state is waiting or being sent.
- **When a state is first known, only a problem is reported.** If the first state is `normal`, `up`, and (when the window is whole) `quiet`, nothing is sent, but the state is remembered, and the next notification of that kind has it as `previous`. If it is `starting`, `stopping`, `unreadable`, or `down`, it is sent. The notification process sends nothing when it starts.
- The window is thrown away, and a new base is taken, when the proxy has started again, a counter went back, a series of IP reputation has appeared or gone, a look failed or was missed (it came 10 seconds or more late, or the time of the next look came while the look before was still under way: the result of the look before is then thrown away, even if it has arrived), or the proxy is starting or stopping. The state of the alert before is kept, and compared when the window is whole again.
- `inspector` and `refusals` are known only while `status` is `normal`.
- Only the changes that the notification process observes are reported. A short restart of the proxy can end between two looks, with no notification at all. When a restart is observed, you can get, in order, `stopping`, `unreadable` (after two failed looks, once the listener is closed), `starting`, and `normal` ("readable again"), and some of them can be skipped. If the refusals were `active` before the restart, `quiet` is sent when the window is whole again and the refusals are low. If the notification process starts before the proxy (at boot, for example) and cannot read for two looks (about 10 seconds), it sends `unreadable`. The `After=` of the example unit orders the two services when both are started, which avoids this at boot (see the [build and deployment guide](../build/binary-deployment.md)).

#### Sending and Retrying

- Notifications wait in a queue (at most 32) and are sent one at a time, in order. A notification is tried at most 3 times: at once, 1 second after the first failure, and 5 seconds after the second. One try takes at most 10 seconds: the name lookup, the connection, the TLS handshake, and a read or write that makes no progress are each limited to 3 seconds. A notification expires 300 seconds after it was made: if it is still waiting then, it is dropped, and an attempt that is running ends at that time.
- The failures that are tried again are `dns`, `connect`, `timeout`, and the HTTP statuses 408, 429, and 500 to 599. The others (`address`, `tls`, `invalid_response`, `local`, and the other HTTP statuses) end the notification at once. `Retry-After` is not read.
- The kinds are as follows. `dns`: the name could not be resolved (if the previous lookup is still running, the next try ends at once with `dns`). `address`: the address is not allowed (see "The Destination Address" below). `connect`: the connection failed. `tls`: the certificate or the protocol is not accepted (the certificate must fit the name in the URL, and the authority must be in `ca_file`). `timeout`: it took too long. `http`: the destination answered with a status from 300 to 599 (3xx too: a redirect is not followed). `invalid_response`: the response is not a valid HTTP response, its status is outside 200 to 599, or it is too large (headers over 64 KiB or 64 fields, or more than 192 KiB read in all). `local`: the sending side failed, for example the time or the ID could not be obtained, or the body could not be made or is over 4096 bytes.
- The response is judged by its status code only. A 2xx is the delivery; the body of the response is not read.
- The notification process does not use an HTTP proxy, cookies, or credentials, and makes one connection for each try (HTTP/1.1, `Connection: close`). It trusts only the authorities in `ca_file` (not those of the OS). TLS is 1.2 or 1.3, and no client certificate is sent.
- A delivery that fails for good during normal operation is logged as `notifications: a notice was not delivered: <kind>`, and `failed` is increased. This happens when the failure is not one that is retried, when all 3 tries fail, and when the next try cannot begin before the 300 seconds are over. `failed` also counts a notification whose body could not be made and one whose try was cut off while the process stopped, and these write no such line. `dropped` counts what was thrown away before its delivery ended: a notification that was still waiting 300 seconds after it was made, a repeat that a change of state made out of date, what a full queue pushed out, and the ones that waited when the process stopped. They start from 0 at each start of the notification process. For the numbers, see "The State File and the Admin API" below.

#### The Webhook

With `signed_json`, the body is one JSON object without spaces, at most 4096 bytes, with the keys in this order. It is sent with `POST`, `Content-Type: application/json`, and the two headers below.

| Key | Content |
|---|---|
| `version` | `1` |
| `event_id` | 32 lowercase hexadecimal digits. The same for the retries of a notification |
| `occurred_at` | The UNIX time (seconds) at which the body was made |
| `kind` | `refusals`, `status`, `inspector`, or `test` |
| `event` | `transition` (the state changed), `repeat` (the same state again, as a new notification), or `test` |
| `previous` | The state before. `null` if it is not known: when the first state of that kind that the notification process sees is already a problem (`status` and `inspector`), and for a test. For a `repeat`, it is the same as `state` |
| `state` | The state now (`test` for a test) |
| `window_ms`, `count`, `active`, `escalated` | Only for `refusals`: the window, the refusals in it, and the two thresholds of the configuration |

```json
{"version":1,"event_id":"0123456789abcdef0123456789abcdef","occurred_at":1800000000,"kind":"refusals","event":"transition","previous":"quiet","state":"active","window_ms":60000,"count":120,"active":100,"escalated":500}
{"version":1,"event_id":"89abcdef0123456789abcdef01234567","occurred_at":1800000600,"kind":"status","event":"transition","previous":"normal","state":"stopping"}
{"version":1,"event_id":"fedcba9876543210fedcba9876543210","occurred_at":1800000900,"kind":"inspector","event":"transition","previous":"up","state":"down"}
```

- The headers: `X-Tukuyomi-Timestamp` (the UNIX time in seconds of the try, in decimal digits) and `X-Tukuyomi-Signature` (`v1=` and 64 lowercase hexadecimal digits). The `slack` form does not have them. The request also has `Host`, `User-Agent: tukuyomi-proxy`, `Connection: close`, and `Content-Length`. Do not depend on the order of the headers.
- The signature is the HMAC-SHA256 of `v1.`, the time, `.`, and the raw bytes of the body, in this order. The key is the 32 bytes that the 64 hexadecimal digits of the key file stand for (not the 64 characters themselves). The time and the signature are made again at each try, after the name is resolved. The body and `event_id` do not change. `occurred_at` is the time of the body, not of the delivery.

**To check the signature, the receiver does the following.**

1. Keep the body as the raw bytes, before you read it as JSON.
2. Take `X-Tukuyomi-Timestamp` and `X-Tukuyomi-Signature` from the headers. Accept a request that has each of them exactly once, and reject one that has none or more than one (check this where you read the headers). The time is decimal digits, and the signature is `v1=` and 64 lowercase hexadecimal digits.
3. Turn the 64 digits of the key into 32 bytes, and compute the HMAC-SHA256 of `v1.`, the time as it is written, `.`, and the body.
4. Compare the computed value with the value that arrived, in constant time.
5. Check that the time is not too far from the clock of the receiver. We recommend 300 seconds in either direction. The notification process does not check it for you. A retry carries a new time, so apply the same check to it.
6. After the signature and the time are checked, remember `event_id`. If the same `event_id` comes again, answer with a success without processing it again. A `repeat` is a different notification with a new `event_id`.

```python
import hashlib, hmac, re

def verify(key_hex, timestamp, body: bytes, signature_header, now, allowed=300):
    if not re.fullmatch(r"[0-9]{1,20}", timestamp or ""):
        return False
    if not re.fullmatch(r"v1=[0-9a-f]{64}", signature_header or ""):
        return False
    message = b"v1." + timestamp.encode("ascii") + b"." + body
    expect = hmac.new(bytes.fromhex(key_hex), message, hashlib.sha256).hexdigest()
    return (hmac.compare_digest("v1=" + expect, signature_header)
            and abs(now - int(timestamp)) <= allowed)
```

To check your own code, use the key `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`, the time `1800000000`, and the first body above (without a line break at its end), and set `now` to `1800000000`. The signature is `X-Tukuyomi-Signature: v1=0313af002a9cee77e65ec999bf4498a0603416bb3472061fb65c8e9121a2307f`. If you use the real clock as `now`, the time check refuses the time `1800000000`, because it is more than 300 seconds away from the real clock.

With `slack`, the body is `{"text":"<one English sentence>"}` only, such as `{"text":"Tukuyomi recorded 120 refusals in 60 seconds and the alert is active."}`. The sentences are fixed (`{C}` is the refusals in the window and `{S}` is the window in seconds).

- Refusals: `Tukuyomi recorded {C} refusals in {S} seconds and the alert is active.` (or `escalated`), `The Tukuyomi alert escalated with {C} refusals in {S} seconds.`, `The Tukuyomi alert eased to active with {C} refusals in {S} seconds.`, `The Tukuyomi refusal alert cleared with {C} refusals in {S} seconds.`, and `The Tukuyomi alert remains active with {C} refusals in {S} seconds.` (or `escalated`).
- Status: `Tukuyomi proxy status is readable again.`, `The Tukuyomi proxy is starting.`, `The Tukuyomi proxy is stopping.`, `Tukuyomi proxy status cannot be read.`, and `The Tukuyomi proxy is still starting.` (or `stopping`; `Tukuyomi proxy status still cannot be read.`).
- Inspection: `Tukuyomi inspection is unavailable.`, `Tukuyomi inspection is still unavailable.`, and `Tukuyomi inspection is available again.`
- Test: `This is a Tukuyomi test notification.`

#### The Destination Address

- The URL starts with `https://` in lowercase. The port is not written, or is `:443`; the notification process always connects to port 443. A user name and password, a fragment (`#`), and `\` are refused. The URL has 1 to 2048 bytes, each from `0x21` to `0x7e`. The path and the query are used as they are (`%` must have two hexadecimal digits). `http://` and the other forms are refused with `the webhook URL is invalid`, which does not tell what is wrong.
- A host name uses letters, digits, and `-` (an internationalized name in the `xn--` form). Letters in either case are accepted, and the name is changed to lowercase when it is used. A name has at most 253 bytes, each label between the dots has 1 to 63 bytes, and a name does not end with a `.`. An IPv4 address is written as four decimal numbers (`127.1` and `0x7f.0.0.1` are refused), and an IPv6 address is written in `[` `]` without a zone. An address that is the IPv4-mapped form of IPv6 is treated as that IPv4 address.
- A name is resolved with the OS at each try (the answer is not kept), and the notification process connects to the first address of the answer. If any address in the answer is refused (see below), or there are more than 16 addresses, the try ends with `address` and is not tried again.
- **Addresses that are never sent to:** the IPv4 ranges `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, and `224.0.0.0/3`; the IPv6 ranges `::/127`, `64:ff9b:1::/48`, `100::/63`, `2001::/23`, `2001:db8::/32`, `3fff::/20`, `5f00::/16`, `fc00::/7`, `fe80::/10`, `fec0::/10`, and `ff00::/8`; all of IPv6 outside `2000::/3`, and `2002::/16`; and a destination whose IP address and port 443 both match an entry of `proxy.listeners`, `status.listen`, or `admin.listen` (as read when the notification process started). The addresses reserved for documentation (`192.0.2.0/24` and the others) are refused too, so an address from the examples of this document cannot be a destination. A URL that is an address in this list is refused at start.
- A redirect is not followed.

#### The CA File

- `ca_file` is a PEM file with 1 to 100 certificates, at most 1 MiB. The destination is trusted only through these certificates: the certificates of the OS are not used. The certificate that the destination shows must fit the name in the URL (the address, for an IP address).
- Do not give the bundle of the OS: a bundle with more than 100 certificates is refused. Give the root certificate authority (or the few) that the destination's chain needs. Which one it is depends on the destination, so check it with the destination. On Debian-based systems, `/usr/share/ca-certificates/mozilla/` has one file for each root.
- The file is followed if it is a link, and its owner and permissions are not checked. Put the file, and the directory that holds it, where the service user cannot change them: if they can be changed, the check of the destination is no longer reliable. If the file cannot be used (it cannot be read, is too large, is not PEM, has none or more than 100 certificates), the message is `the webhook ca_file cannot be used`.
- The URL file and the key file are read as follows: no link in the last component, a regular file with one name, owned by the user of the process (not root), permissions exactly 0600, at most 2048 bytes for the URL and exactly 64 lowercase hexadecimal digits for the key (a trailing line end is taken off once). Otherwise the message is `the webhook url_file cannot be used` or `the webhook secret_file cannot be used`, without the reason. Change a file by replacing it (`rename`), not by writing into it.

#### The State File and the Admin API

- The notification process writes `notify.state` in `dir` (one line of JSON, 0600) about every 10 seconds and when something changes, by writing `notify.state.new` and renaming it. Changes that come while a write is under way are combined into the next write. It does not read the file back, and does not keep the state over a restart.
- `GET /api/notifications` of the admin process reads the file and shows `configured`, `phase` (`running`, `stopping`, `stopped`, `stale`, `unconfirmed`), `updated_at_ms`, `status`, `inspector`, `refusals`, `last_at_ms`, `last_result` (`success`, or a kind of failure), `waiting`, `failed`, and `dropped` (see the [admin reference](admin-reference.md)). `updated_at_ms` is the time at which the content of the state was prepared, and `last_at_ms` is the time at which the last delivery was settled, both in UNIX milliseconds. `stale` is shown when the file has not been updated for 30 seconds while `phase` is `running` or `stopping`; then only the time of the last update is shown, and not the observations and the counts. A `stopped` state is shown as it is, however old. `unconfirmed` is shown when there is no state file yet, or when its time is later than the time of the admin process. `waiting` is the number that wait, `failed` the number that could not be shown to have reached the destination, and `dropped` the number thrown away before their delivery ended (what waited for a retry included). `failed` and `dropped` start from 0 each time the notification process starts. The admin screens show this information on the "Notifications" card of the Overview screen.
- The admin process checks the directory and `notify.state` when it reads them: the directory is real, owned by the user of the admin process, 0700; the file is a regular file (not a link) owned by that user, with permissions 0600 and one name, at most 8 KiB including the line break at its end, one line, and a form that the notification process could have written (a JSON object; a list of values is refused too). Otherwise the API gives 503, also for a file with another owner and for a file without the final line break. The notification process checks `lock` at its start.

#### The Notification Process

- At start, it checks that it does not run as root, reads the configuration, opens `dir` (a real directory, its own, permissions exactly 0700) and takes the lock, reads and checks the URL, the key, and the CA file, and writes the first state. If any of them fails, it exits with 1 (2 for the configuration). Then it sends `READY=1` and writes `notifications: ready`.
- It stops on SIGTERM, SIGINT, or SIGHUP (SIGHUP does not reload anything), with exit code 0. It throws away the notifications that wait, sends `STOPPING=1` to systemd, and writes the state with `phase` `stopping`. It waits up to 5 seconds, at the same time, for that write and for the attempt that is being sent (it is not tried again). If the write has ended, it writes the state with `phase` `stopped`, which gets up to 5 seconds more. A write that has waited for its turn and has not begun when its time is over is not started. If a write has not ended in its time, the process does not begin another write and ends, and the line `notifications: the notification state cannot be written` is written (once, while the state cannot be written). The lock of `dir` is not given back until a write that is still running has ended (or the process has ended), so a new notification process cannot take `dir` in the middle of a write. It ends in about 10 seconds at most, and the unit gives it about 15 seconds.
- It writes its log to standard error, one JSON line each, and most lines start with `notifications: `. Other lines can appear: `start: NOTIFY_SOCKET ...`, `notify: READY=1 not sent ...`, `notify: STOPPING=1 not sent ...`, and `panic: ...`. The two usage lines that follow an argument error of `notify <config>` (see "`notify`" above) do not start with `notifications: ` either. `notifications: the notification state cannot be written` is written once while the state file cannot be written.
- It does not listen on a port, does not start another process, and does not need a capability. It reads the configuration file, the URL file, the CA file, the key file (for `signed_json`), and the files that the OS needs to resolve names; it writes only in `dir`.

### Notifications to systemd

If the environment has `NOTIFY_SOCKET`, the proxy sends `READY=1` to that socket once after all the listeners are bound, and `STOPPING=1` once when a stop begins.

- `NOTIFY_SOCKET` is an absolute path or a name that starts with `@` (a name in the Linux abstract namespace). For any other value, the proxy writes one `start:` line and runs without sending notifications.
- When a notification cannot be sent, the proxy only writes one `notify:` line and otherwise behaves as usual. It sends without waiting, so the proxy does not get stuck even if the receiver does not read.
- The environment of the inspector processes is empty, so the inspector processes do not send notifications.
- If you make the unit `Type=notify`, `systemctl start` waits until the inspection kernels are ready and the listeners are bound (see "systemd" in the [build and deployment guide](../build/binary-deployment.md)).

## ACME

`acme renew` issues and renews certificates only with HTTP-01 challenges (RFC 8555).

### Requirements

- The CA fetches the challenge over plaintext HTTP from port 80 of the certificate's host, so you need a normal listener or a redirect listener on port 80.
  - The proxy does not check port numbers.
  - If that listener has `proxy_protocol`, the CA's connection must come through the load balancer (see "PROXY Protocol (`proxy_protocol`)" above).
- A normal listener and a redirect listener respond to the following requests before the admin route, the policies (the global settings and the host policies), routes, the `access` of a route, inspection, forwarding, and redirects. A TLS listener does not respond to them.
  - The method is `GET` or `HEAD`.
  - The request target is `/.well-known/acme-challenge/<token>` with nothing after it (no query and no escapes). The token is 1 to 128 characters of letters and digits, `-`, and `_`.
  - The `Host` is the host of a certificate that has `acme` (case, the port, and a trailing `.` are ignored). With `managed`, it is the host of the admin route that has `acme`, or a host of an ACME site of the running version (see "ACME Sites" above); or a host that a running `acme renew <config> <version>` has reserved for the token of the request (the file `<token>.host` of `challenge_dir` holds exactly that host, in lowercase, as a regular file of up to 253 bytes and not a link). A reservation names one host and one token, and is removed with the token. A reservation file that is left behind after a crash does no harm: tokens are new for every order.
- A request that is not in the form above is not treated as a challenge, and goes to routes and inspection like other requests.
- The response is either 200 with the file `<token>` in `challenge_dir` as its body (a regular file of up to 1 KiB), or 404. Symbolic links are not followed.
- `admin.route.access` does not apply to challenges (because the CA can connect from any address).
- In `ca_file`, put only the root certificates that issued the server certificate of the CA's API. It can hold at most 100 certificates, so you cannot use the OS root certificate bundle as it is.

### First Issue

1. In the configuration, write `acme` and a certificate that has `acme`. The certificate files need not exist yet.
   - In a configuration without `managed`, put `acme` on a certificate of a listener. In a configuration with `managed`, put it on the certificate of the admin route (`admin.route.certificate`) and on a site of a version (see "ACME Sites" above).
   - The proxy writes a `start: tls certificate not issued yet (<place>)` line and starts, leaving that certificate out of the handshake.
   - To test first, set `directory_url` to the CA's test ACME directory (staging, for Let's Encrypt).
2. Start the proxy.
3. Run `acme renew` as the OS user of the service.

   ```bash
   sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy acme renew /etc/tukuyomi-core/config.json
   ```

   Lines like `2.1 renewed` are written (with `managed`, lines like `admin route renewed` and `site www renewed`).
4. Send SIGUSR2 (`sudo systemctl kill -s SIGUSR2 --kill-whom=main tukuyomi-core.service`), and the proxy starts to use the certificate.
5. When it works with the test CA, switch to the production CA.
   - The certificate from the test CA has not expired, so `acme renew` leaves it as it is (`valid`). Delete that certificate's files: `cert_file` and `key_file` for listeners and the admin route, and `chain` and `key` in `acme/<hosts-sha256>/` in the managed store for an ACME site.
   - Change `directory_url` to that of the production CA. If the server certificate of the production CA's API comes from a different root certificate, also change `ca_file`.
   - Run `acme renew` again, and then send SIGUSR2. If you send SIGUSR2 between deleting the files and the end of `acme renew` (the same applies to a configuration reload, which also reads certificates), that certificate drops out of the handshake. If you keep to this order, the proxy keeps using the certificate it has already loaded in the meantime.
   - Most setting keys of `acme`, such as `directory_url`, `ca_file`, and `contact_email`, are read only by the command, so the proxy does not need a restart. `challenge_dir` and the hosts of a certificate that has `acme` are also read by the proxy, so when you change them, reload the proxy's configuration (SIGHUP, `systemctl reload`; the hosts of an ACME site switch when a version is applied).
6. Install the daily timer (see "Certificate Renewal Timer" in the [build and deployment guide](../build/binary-deployment.md)).

### Issuing from the Admin Screen

With `admin.acme_socket` and the unit behind it (see "Socket Units for the Admin Screen" in the [build and deployment guide](../build/binary-deployment.md)), the screen of a version has a button that issues the certificates of its ACME sites before you apply the version, and the editing screen has "Save without applying". The admin process does not reach the CA and does not hold the account key or the keys of the certificates: it asks the unit, which runs `acme serve`, and shows what the command wrote. An operator or an owner can use it (an API token too).

1. Save the version without applying it. Use "Save without applying" on the editing screen or `managed import`. A draft cannot be issued for, because it is not in the store.
2. Open the version, and press "Issue the certificates". The CA checks with HTTP-01, so the DNS of the hosts of the sites must already point to port 80 of this proxy (see "ACME Sites" above); this cannot move a host to this proxy before its DNS is switched.
3. When the run has ended, the table of the certificates of the version shows each site as issued. Apply the version. The reading of the configuration finds the certificates, and no TLS connection fails. A running proxy needs no SIGUSR2 for a version that is not in force.

- A host that the CA found wrong 3 times in the last hour is not asked of the CA again until an hour after the oldest of the three, in whatever version it is (the command refuses the site and says from when; the admin process holds nothing of its own for the issue). The CA limits the failed validations of a host for each hour (see <https://letsencrypt.org/docs/rate-limits/> for Let's Encrypt), and a wrong host name or a DNS that is not switched yet would use them up. Fix the cause first. A unit that is not there, a refused configuration, and a run that is under way are not held: correct them and ask again at once.
- One issue at a time in the admin process (a second request is 409), and one run at a time in the unit (`MaxConnections=1` and the lock of `challenge_dir`).
- The audit log has the line `managed-issue` with the version before the unit is asked, and a second line with the result `failed` when the run does not end with exit 0. No line has a host, a certificate, a key, or a word of the CA.
- Without the key, the screen shows the command `tukuyomi-proxy acme renew <config> <version>` to run on the host. A staging certificate that was issued by this is kept like any other: see step 5 of "First Issue" for how to replace it with a production one.

### Notes

- Two `acme renew` commands with the same configuration do not run at the same time when both get as far as writing a file of a challenge: the second ends that certificate with `another acme renew is running` (the lock `.lock` in `challenge_dir`; see "`acme renew`" above; the timer waits up to 60 seconds for it). The lock does not exist in 0.5.1, so during an update, do not run the old command and the new one together.
- Unless you send SIGUSR2 after the command, the new certificate is not used.
- The key and the certificate are each written to a separate file and synced, and then they replace the old files, the key first and then the certificate.
  - If the command stops between the two replacements, a key that does not match the certificate is left behind. The running proxy refuses that pair at SIGUSR2 and keeps using the current one, and the next run recreates them. If you start the proxy in the meantime, however, it refuses that pair and does not start (exit 1).
  - If the time between the two replacements overlaps with a configuration reload (SIGHUP, `reload` on the control socket), `managed activate`, `config check`, or start, the certificate check can be refused (`tls refused`). In that case, run it again. For how applying from the admin screens and the admin API handles this, see "Control Socket" in the [admin reference](admin-reference.md).
- The OS user of the service must be able to write to the directory where `cert_file`, `key_file`, and `challenge_dir` are placed, and to the managed store (see "OS User and Directories" in the [build and deployment guide](../build/binary-deployment.md)).
  - The key is written with 0600 and the certificate with 0644 (minus the umask).
- After you apply a version that changes the hosts of an ACME site, and after you go back to an earlier version, run `acme renew` immediately (see "ACME Sites" above).

## Version Updates

Until 1.0, only updates from the previous release are supported. To skip releases in between, update one release at a time, in order. To go back to the previous version, restore the backup taken before the update (see "Going Back to the Previous Version" below). For how to write the unit, see "systemd" in the [build and deployment guide](../build/binary-deployment.md). Install the new executables as before: owned by root, with permissions 0711 (see "Installing the Executables" in the same guide), and restart the services after you replace them. If the proxy takes its sockets from systemd (`proxy.socket_activation`), replace the executables and restart the service unit. Do not restart the socket unit (see "Socket Unit" in the same document).

### Backup Before an Update

Before an update, back up the following:

- The configuration file
- The rules store (`rules.store.dir`)
- The managed store (`managed.dir`, when you use the managed configuration)
- The admin store (`admin.store.dir`, when you use the admin process)
- The reputation store (`reputation_store.dir`, when you use IP reputation). It holds only the list that is chosen, so if you lose it, you can import the list again

While you take the backup, keep the admin process, the proxy, and the records shipper stopped. Keep the owners and permissions as they are (the rules store and the other stores are checked for them). The backup also holds the password hashes, the two-factor authentication secrets, and the SHA-256 of the secret of each API token in the admin store, and the private keys in the managed store, so put it in a directory that only root can read. The following commands are for the example units and directories in the [build and deployment guide](../build/binary-deployment.md). Leave out of the commands any unit and any directory that you do not use.

First, stop the units. Stop the certificate renewal timer, and, if you fetch the reputation list, its timer. If you use notifications, stop the notification process before the proxy, or the stop of the proxy may be reported.

```bash
sudo systemctl stop tukuyomi-core-notifications.service tukuyomi-core-admin.service tukuyomi-core.service tukuyomi-core-records-ship.service tukuyomi-core-acme.timer tukuyomi-core-reputation.timer
```

Next, check that nothing is writing. A run of `tukuyomi-core-acme.service` or `tukuyomi-core-reputation.service` goes on after its timer is stopped. A `reputation import` or `reputation fetch` that you started by hand may be running too. Wait for them to end: a service that is running shows `activating`, and one that is not shows `inactive` (or `failed`, if its last run failed).

```bash
systemctl is-active tukuyomi-core-acme.service tukuyomi-core-reputation.service
```

Then take the backup.

```bash
sudo install -d -m 0700 /var/backups/tukuyomi-core
sudo tar -C / -cpf /var/backups/tukuyomi-core/before-update.tar etc/tukuyomi-core/config.json var/lib/tukuyomi-core/store var/lib/tukuyomi-core/managed var/lib/tukuyomi-core/admin var/lib/tukuyomi-reputation
```

The log directory (`records.dir`), the capture directory (`capture.dir`), and the work directory (`kernel.tmp_root`) are not backed up. The certificates and private keys in the managed store are in the backup, but those outside it (the files that the listeners and the other settings name) are not: back them up separately. The files of the notifications (the URL file, the key file, the CA file, and `notifications.dir`) and the two files of the `feed` of the reputation store are not in the backup either: keep a copy of the URLs, the key, and the CA files in a safe place (the state file need not be kept).

### Updating from 0.1.0

- Take the backup described in "Backup Before an Update" above, and then replace the executables.
- Once the executables are replaced, the 0.1.0 configuration file, rules store, and managed store are read as they are (if you had chosen a ModSecurity generation in 0.1.0, `kernel.default_engine` is required, as described below). If you do not write the new setting keys (`kernel.default_engine`, the `engine` of an upstream), the proxy runs with only one engine, as in 0.1.0.
- If you had chosen a Coraza generation in 0.1.0, you do not need to write `kernel.default_engine`. The `current` written by 0.1.0 is read as Coraza's chosen generation. `config check` writes `accepted`, and at start only one `start: rules engine coraza` line appears. `current` is not rewritten and no `current.*` is added.
- If you had chosen a ModSecurity generation in 0.1.0, write `modsecurity` in `kernel.default_engine`.
  - If you do not, `config check` and start write the line `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` and reject the configuration (exit 1). The rules store does not change.
  - With `modsecurity` written, the configuration file passes `config check`, and at start only one `start: rules engine modsecurity` line appears. `current` is not rewritten and no `current.*` is added. The ModSecurity inspector process has been required in `kernel.engines` of the configuration since 0.1.0.
- Use the same build for the admin process, the proxy, and the records shipper.
  - The updated admin process does not choose generations or roll back for a proxy of an earlier version (409). For details, see "Choosing and Rolling Back" and "Admin Screens" in the [admin reference](admin-reference.md).
  - The records shipper rejects unknown setting keys in the configuration file. Before you write `kernel.default_engine` or the `engine` of an upstream, replace the records shipper with the same build. The 0.1.0 proxy also rejects a configuration file that has `kernel.default_engine`, with `configuration has an unknown key` (exit 2).
  - Replace all the executables with those of the same release, and then restart the admin process, the proxy, and the records shipper in this order (the same order as step 8 of "Moving to the Managed Configuration"). If you restart the admin process first, then while the replacement is in progress, the updated admin process only refuses generation choices and rollbacks for the earlier proxy with 409, and the rules store and the switch history do not change.

### Updating from 0.3.0

- Before you update, check the chosen Coraza generation for rules of your own that use the ID 4000004 or contain the string `reserved_xml_error` (also in `msg`). The new inspector process cannot build such a generation (exit 11), so the proxy does not start with it, and a switch to it fails. If you find one, correct the rules, import the generation again, and choose it with `rules activate` before you update.
- In the same way, check your own rules for a `setvar` without a value (`setvar:tx.name` or `setvar:!tx.name`) and for the macro `%{JSON}`. 0.3.0 also accepts these rules, but when one runs, the inspector process terminates abnormally, and the requests that are waiting for a verdict from that process get 503. The new inspector process rejects the rule when it reads the rule set (exit 11). Change `setvar:tx.name` to `setvar:tx.name=1` and `setvar:!tx.name` to `setvar:!tx.name=1`, and remove `%{JSON}`. Then take the backup described in "Backup Before an Update" above, and replace the executables.
- The configuration file, the rules store, and the managed store are read as they are, and XML needs no setting key. A route to a Coraza generation now inspects the XML bodies that it refused with 415, and forwards them if they pass (see "Inspection of XML Bodies" above). A route to a ModSecurity generation still refuses them with 415.
- To go on refusing XML, prepare a generation in block mode with a rule of your own that refuses the type, for example the following one, and choose it with `rules activate` before the new proxy starts.

  ```text
  SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*(?:text/xml|application/(?:[a-z0-9][a-z0-9.-]*\+)?xml)\s*(?:;|$)" "id:100020,phase:1,deny,status:415,msg:'XML bodies are not accepted'"
  ```

  - The rule works on inspected routes of a generation in block mode, and only if no earlier rule skips it. In a detect-only generation it only reports the match, and a bypass route does not run it.
  - It checks the `Content-Type` header, so it matches an empty body with one of these types too, and it does not tell from the body whether it is XML. Its 415 is logged with the `reason` `blocked by a rule`, and it can have the body of `block_response`.
  - With the executables of 0.3.0, the trial of the import has no XML request. With the new executables, the rule also blocks the XML request of the trial, and the import fails. Check in the output that rule 100020 blocks `POST / with an XML body`, and import again with `--accept-block` (`accept_block` in the admin API). This option accepts the blocks of all the trial requests, so check every `rules import: accepted a block:` line (for example, `rules import: accepted a block: POST / with an XML body: rule 100020 in phase 1, status 415`).
  - The same happens when you import again a generation whose `tx.allowed_request_content_type` in `crs-setup.conf` does not include `application/xml` (the XML request of the trial has this type) and the CRS blocks that request.
  - A generation that you go on using without importing it again is not tried again. The trial runs only at an import.
- Use the same build for the proxy and the inspector process (`tukuyomi-inspector`). With the new proxy and the inspector process of 0.3.0, the XML request of the trial cannot be inspected, unless a rule blocks it first. Then `rules import` of a Coraza generation fails, even for a rule set that does not use XML (`rules import: the trial failed: POST / with an XML body: could not be inspected`, followed by the reason in parentheses), and `--accept-block` does not accept a failure to inspect. If a rule blocks the request first, passing the trial does not show that the builds match, and an XML body sent to the running proxy can get 503. With the old proxy and a new inspector process, the proxy still refuses XML with 415, but what the new inspector process does not accept in a rule (the rule ID, the variable name, a `setvar` without a value, and `%{JSON}` above) still applies.
- IP reputation (`reputation_store` and `reputation`) is new and optional. If you do not use it, you need not change anything. Do not write these setting keys until the proxy, the admin process, and the records shipper are all replaced: an earlier build rejects them (`configuration has an unknown key`). To use it, see "IP Reputation" under "Access Control and Rate Limits" above. To go back to the earlier version after you have written them, see "Going Back to the Previous Version" below.
  - To fetch the list (`feed` in `reputation_store`, and `reputation fetch`), follow the order in "Fetching the List" under "IP Reputation" above.
  - If you fetch the list, run `sudo systemctl disable --now tukuyomi-core-reputation.timer` and wait for a running `tukuyomi-core-reputation.service` to end, and then remove the setting keys that the version you go back to does not accept.
  - Setting `reputation` to `false` does not stop the fetches. Stop the timer.
- Notifications (`notifications`, and the notification process) are new and optional. If you do not use them, you need not change anything. Do not write `notifications` until the proxy, the admin process, and the records shipper are all replaced: an earlier build rejects it (`configuration has an unknown key`). The notification process is the same executable as the proxy. To use notifications, see "Notifications" under "Monitoring" above, and to go back after you have written `notifications`, see "Going Back to the Previous Version" below.

### Updating from 0.5.0

0.5.1 moves the Coraza inspector process to Coraza 3.9.0. ModSecurity generations behave as before.

- Before you update, check the chosen Coraza generation for rules of your own that use the ID 4000005. The new inspector process cannot build such a generation (exit 11), so the proxy does not start with it, and a switch to it fails. If you find one, change the ID of the rule, import the generation again, and choose it with `rules activate` before you update.
- Check your own rule files also for an empty line right after a line that ends with `\`. The new inspector process reads the empty line as the end of the directive. The remaining lines become another directive, so either the rule set cannot be built (exit 11), or the rule changes its meaning. If you find one, remove the empty line.
- Check also whether your own rules rely on any of the following. The files of CRS 4.23.0 need no change.
  - `REQUEST_URI` is the value with `%XX` decoded once. The value as received is `REQUEST_URI_RAW`. Change a condition that looks for encoded text, such as `%2e`, to look at `REQUEST_URI_RAW`. A rule with `t:urlDecode` on `REQUEST_URI` now decodes twice, so remove the `t:urlDecode`.
  - `SERVER_NAME` is in lower case, without the port and without a trailing dot.
  - In `@rx`, `^` and `$` match only at the start and the end of the value. For a match at every line, add `(?m)` to the pattern.
  - In `@rx`, `(?i)` ignores the case of ASCII letters only.
  - In the pattern of `@rx`, `%{tx.name}` is expanded as a macro.
  - The name that selects a value of `FILES`, `FILES_NAMES`, `FILES_SIZES`, or `FILES_TMPNAMES`, as in `FILES:upload`, is the name of the form field.
- The configuration file, the rules store, and the managed store are read as they are. There is no new setting key. Take the backup described in "Backup Before an Update" above, and then replace the executables.
- After the update, a Coraza generation also blocks the following requests. A detect-only generation blocks them too.
  - A multipart body that applications can read in different ways (rule 4000005). "Multipart Bodies" above lists what it blocks.
  - A multipart body with more than 1000 fields (rule 4000002).
- Use the same release for the proxy and the inspector process (`tukuyomi-inspector`). The new proxy does not accept the `tukuyomi-inspector` of 0.5.0, and the proxy of 0.5.0 does not accept the new one. If they do not match, `rules import` of a Coraza generation fails, and a proxy that uses a Coraza generation does not start. A running proxy also stops when its inspector process restarts after only the file of the inspector process was replaced. Stop the proxy, and then replace the four executables together.

### Updating from 0.5.1

0.5.2 moves the ModSecurity inspector process to libmodsecurity 3.0.19, and `scripts/fetch-crs.sh` to CRS 4.25.3. Both are security updates. A Coraza generation behaves as before until you upgrade its CRS.

Updating the executables:

- The configuration file, the rules store, and the managed store are read as they are. The setting keys for the inspection of responses are new and optional: `inspect_response` of a route, `inspect_response_body` and `inspect_response_wait_ms` of `proxy`, and `response_queue` of `kernel`. Responses are not inspected until you write them (see "Response Inspection" above). Take the backup described in "Backup Before an Update" above, and then replace the executables.
- Before you update, check the chosen Coraza generation for rules of your own that use the ID 4000012 or 4000013, or that contain the string `reserved_response` (also in `msg`). The new inspector process cannot build such a generation (exit 11), so the proxy does not start with it, and a switch to it fails. If you find one, change the ID of the rule, import the generation again, and choose it with `rules activate` before you update. The new inspector process of ModSecurity refuses the IDs 4000012 and 4000013 too, with the same message as the other reserved IDs.
- Use the same release for the proxy and the ModSecurity inspector process (`tukuyomi-inspector-modsecurity`). The new proxy does not accept the `tukuyomi-inspector-modsecurity` of 0.5.1, and the proxy of 0.5.1 does not accept the new one. If they do not match, `rules import` of a ModSecurity generation fails, and a proxy that uses a ModSecurity generation does not start. The protocol between the proxy and the inspector processes is now version 2, so the new proxy does not accept the `tukuyomi-inspector` of 0.5.1 either, and the proxy of 0.5.1 does not accept the new one. Stop the proxy, and then replace the four executables together.
- After the update, the following changes with either engine.
  - The restriction of an exact-match route that has `access` (such as `/admin`) also applies to the path with a trailing `/` (`/admin/`); see "Notes on using `access`" above. To let other clients use `/admin/`, write a route for `/admin/`.
  - A request with more than 200 cookies in all gets 431 (see "Header Checks" above).
  - At the login to the admin screens, wrong passwords are counted for a user and a client together (see "Lockout and Attempt Limits" in the [admin reference](admin-reference.md)).
- After the update, a ModSecurity generation also blocks the following requests. A detect-only generation blocks them too.
  - A multipart body that applications can read in different ways (rule 4000005). "Multipart Bodies" above lists what it blocks.
  - A multipart body with more than 1000 fields (rule 4000002).
  - A JSON body whose argument names and values become too large, for example because long keys repeat at every level (rule 4000001; see "ModSecurity Generations" above).
- If a ModSecurity generation has rules of your own, check them for these changes:
  - Of the `SecDefaultAction` directives for one phase, only the ones in the file loaded last have an effect. Before, those of all the files took effect one after the other.
  - `SERVER_NAME` is in lower case and has no trailing dot.
  - The name of a target that `ctl:ruleRemoveTargetById` and the like remove is matched without regard to case. Excluding `ARGS:path` also excludes the values of `Path`.
  - `t:base64Decode`, `t:cssDecode`, `t:htmlEntityDecode`, `t:removeComments`, `t:sqlHexDecode`, and `t:utf8toUnicode` also convert forms that they used to leave as they were or to cut short.
  - An exclusion with a regular expression in `SecRuleUpdateTargetById` and the like applies only to the variable it names. `!ARGS:/re/` no longer excludes values of `ARGS_NAMES`.

Upgrading the CRS:

- Updating the executables does not change the CRS in a generation. A generation with 4.23.0 still works. 4.23.0 lacks the security fixes that the CRS has published since, so we recommend the upgrade.
- Proceed in this order:
  1. Fetch the new CRS into a new directory with `scripts/fetch-crs.sh` (see "Fetching the CRS" in the [build and deployment guide](../build/binary-deployment.md)).
  2. Make a generation with the new CRS from the chosen generation (the upgrade with `--base` and `--crs` above).
  3. From that generation, make a detect-only generation that also has rule 900510 in `crs/crs-setup.conf`. The upgrade keeps the `crs-setup.conf` of the base, and without the rule the inspection takes longer (see "Inspection of XML Bodies" above). If you never changed `crs-setup.conf`, put the one of the new CRS directory in its place. If you did, add the rule below at the end of your file.
  4. Choose the detect-only generation and check for false positives. Add the exclusions you need, and then make a generation in block mode.

```bash
sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --base <fingerprint> --crs /var/lib/tukuyomi-core/crs-4.25.3
sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --base <new fingerprint> --put crs/crs-setup.conf=/var/lib/tukuyomi-core/crs-4.25.3/crs-setup.conf --detect-only
```

```text
SecAction "id:900510,phase:1,pass,t:none,nolog,setvar:'tx.crs_xml_attr_inspect=1'"
```

- CRS 4.25.3 also blocks the following requests. Add an exclusion for those that you need.
  - A path with `[` and `]` (rule 932130). The rules to load before the CRS, above, have an example for the files of Next.js.
  - A JSON key that is the name of a command, such as `whoami`, `mysqldump`, or `python3` (rule 932260). Some names of query arguments, such as `rustup`, match too. Names that are also ordinary words, such as `date`, `set`, and `env`, are not blocked.
  - An XML attribute value that looks like an attack (in a Coraza generation, with rule 900510 on).

### Going Back to the Previous Version

Restore the backup taken before the update, and start the executables of the previous version. The steps are the same for every version.

1. If you use notifications, run `sudo systemctl disable --now tukuyomi-core-notifications.service` first: it stops the notification process, and keeps it from starting at the next boot with the executable of the previous version. If you fetch the reputation list, run `sudo systemctl disable --now tukuyomi-core-reputation.timer` too. Then stop the admin process, the proxy, the records shipper, the search process (`tukuyomi-core-search.service`, if you use it), and the certificate renewal timer (and wait for a running `tukuyomi-core-acme.service` and `tukuyomi-core-reputation.service` to end).
2. Move the current configuration file and the directories you backed up aside to other names (keep them; do not delete them).
3. Restore the backup.
4. Put back the executables of the previous version, and check that the previous version's `config check` writes `accepted`.
5. Start the admin process, the proxy, and the records shipper in this order, and start the certificate renewal timer. Only if the restored executables and the restored configuration both support notifications, run `sudo systemctl enable --now tukuyomi-core-notifications.service` after the proxy. In the same way, enable `tukuyomi-core-reputation.timer` again only if they support the `feed`.

For the backup in the example in "Backup Before an Update" above, steps 2 and 3 are as follows. Leave out the lines for the directories that you did not back up, and do not run `reputation import` or `reputation fetch` meanwhile.

```bash
sudo mv /etc/tukuyomi-core/config.json /etc/tukuyomi-core/config.json.after-update
sudo mv /var/lib/tukuyomi-core/store /var/lib/tukuyomi-core/store.after-update
sudo mv /var/lib/tukuyomi-core/managed /var/lib/tukuyomi-core/managed.after-update
sudo mv /var/lib/tukuyomi-core/admin /var/lib/tukuyomi-core/admin.after-update
sudo mv /var/lib/tukuyomi-reputation /var/lib/tukuyomi-reputation.after-update
sudo tar -C / -xpf /var/backups/tukuyomi-core/before-update.tar
```

- What you changed after the update is lost: the generations you imported or chose, the managed configuration versions and applies, the users, API tokens, and sessions you made, and the audit log lines in the admin store. The audit log lines were also written to standard error (the journal).
- The selected list of IP reputation goes back to the list at the time of the backup only if you restore the reputation store too (the `reputation` lines in steps 2 and 3). The store before the restore stays under the name that you moved it to.
- The log directory is not restored. Logs written after the update remain.
- An earlier build rejects the setting keys `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation_store`, `reputation`, `notifications`, `capture`, and `records.search`, the `capture` and the `inspect_response` of a route, `socket_activation`, `inspect_response_body`, and `inspect_response_wait_ms` of `proxy`, `response_queue` of `kernel`, and `acme_socket` and `reputation_socket` of `admin`, whatever their values (`false` and `{}` too). The backup taken before the update does not have the keys that you did not use then, so restoring it needs none of the following. To go back and keep the settings that you changed after the update, remove all these keys, and do the following instead of steps 2 and 3.
  1. With `managed`, use the executables of the new version to make a version that the earlier build can read. Delete the keys from the document, in the top level and in every host policy, and delete the `capture` and the `inspect_response` of every route. Delete a host policy that is left with only `name` and `hosts`, and check how this changes the policies that apply to its hosts. Then `managed import` the document and `managed activate` the new version (or `managed activate` an existing version that has none of these keys). A saved version does not change, and the admin screens keep a top-level `false` that the version already has (`expose_waf_debug_headers`, `reputation`), so the admin screens cannot do this.
  2. Delete these keys from the configuration file: `reputation_store`, `notifications`, `capture`, `records.search`, `socket_activation`, `inspect_response_body`, and `inspect_response_wait_ms` of `proxy`, `response_queue` of `kernel`, `acme_socket` and `reputation_socket` of `admin`, and the others if you wrote them there (without `managed`, clean the host policies and the routes in the same way).
  3. Put back the executables of the previous version, and check that the previous version's `config check` writes `accepted`.
  An earlier build does not read the reputation store, so you can leave the directory as it is. A list is not part of a version, so going back to another version does not change the list. If you restore the reputation store from the backup, the list returns to the one at the time of the backup. The earlier build does not have the notification process: the unit was disabled in step 1, and you can remove its file.
- The ACME site certificates in `acme/` in the managed store go back to those at the time of the backup. The next `acme renew` renews them depending on how much validity they have left (see "ACME" above).

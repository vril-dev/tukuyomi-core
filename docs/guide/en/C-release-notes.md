# Appendix C. Release Notes

The release notes as they were published, newest first.

## 0.5.2

### Summary

- **ModSecurity, the engine of the ModSecurity generations, is updated from 3.0.17 to 3.0.19. This is a security update.**
  - ModSecurity [3.0.18](https://github.com/owasp-modsecurity/ModSecurity/releases/tag/v3.0.18) and [3.0.19](https://github.com/owasp-modsecurity/ModSecurity/releases/tag/v3.0.19) are releases that fix 18 and 53 advisories.
  - They include requests that are small and use much CPU time or memory, and requests that hide a value from the rules because ModSecurity read a body or a value in another way than the application does.
  - Some of them are in parts that tukuyomi core does not use, such as the XML processing of ModSecurity, Lua, and the inspection of responses.
- **The Core Rule Set is updated from 4.23.0 to 4.25.3. This is a security update.**
  - What changes is the version that `scripts/fetch-crs.sh` fetches. The CRS in an existing generation stays as it is, so upgrade it as described in the upgrade notes.
  - 4.25.3 is a long-term support release. It newly detects attacks in XML attributes, paths, file names, and more.
  - In `crs-setup.conf`, the script turns on rule 900510, which also inspects the attribute values of XML. The CRS has it off by default, but with it off the inspection of one request takes about 1.9 times as long in a Coraza generation and about 2.9 times as long in a ModSecurity generation.
- **A ModSecurity generation now also blocks a multipart body that applications can read in different ways (rule 4000005).**
  - Coraza generations have had this rule since 0.5.1. "Multipart Bodies" in the operator reference has the list and the differences between the two engines.
  - The rule blocks in a detect-only generation too. A body that is longer than `inspect_body` is not blocked by this rule.
- **A ModSecurity generation now also blocks a multipart body with more than 1000 fields (rule 4000002).**
- **A response from an upstream that refuses an upload before it has read all of it now reaches the client.**
  - When an upstream returned a response such as 413 before it had read the whole body and closed the connection at once, the proxy could return 502 and count a server failure. It now returns that response and does not count a failure.
- **A request whose path has an escape written twice no longer passes through a bypass route. This is a security fix.**
  - With a bypass route such as `/static/`, a request for a path such as `/static/%2%65%2%65/admin` was forwarded without inspection. An application that decodes the path twice can read it as another path.
  - As documented, such a path no longer matches a forwarding route that has `path` or `path_regex` either.
- **The limits on login attempts to the admin screens are fixed. This is a security fix.**
  - IPv6 clients are counted by /64, not by address.
  - Attempts from many addresses no longer keep new clients from logging in.
  - At most 2 passwords are checked at the same time. When too many are waiting, the response is 503 `too many password checks`.
  - A lockout for wrong passwords now applies only to logins from the client that sent them. Someone who only knew a user name could keep that user out by failing on purpose.
- **The `access` of an exact-match route now also applies to the path with a trailing `/`. This is a security fix.**
  - With `access` on the route `/admin` and no route for `/admin/`, a request for `/admin/` was not held to that restriction.
- **A request with more than 200 cookies in all is now refused with 431.**
  - One request packed with short cookies could make the inspection use much CPU time.
- **The released executables no longer hold the paths of the host that built them.** Nothing changes in how they work.
- **Documentation.**
  - The operator reference has a new section, "Updating from 0.5.1", and an example that takes the files of Next.js out of a CRS rule.

### Upgrade notes

- **Updates are supported from 0.5.1.**
  - Until 1.0, only updates from the previous release are supported.
  - Setting keys, commands, and the paths of the admin API are the same as in 0.5.1, so the 0.5.1 configuration file, rules store, and managed store are used as they are.
- **Take a backup, and then replace the four executables together.**
  - The new proxy does not accept the `tukuyomi-inspector-modsecurity` of 0.5.1, and the proxy of 0.5.1 does not accept the new one. If they do not match, a proxy that uses a ModSecurity generation does not start.
  - Stop the proxy before you replace them. "Backup Before an Update" in the operator reference describes the backup.
- **If an exact-match route has `access`, check the path with a trailing `/`.**
  - If you let other clients use `/admin/`, write a route for `/admin/`.
- **The lockout for wrong passwords at the login to the admin screens is now per client.**
  - Someone who guesses passwords from many addresses is no longer stopped by a lockout of the user. Use long passwords and two-factor authentication, and limit the addresses with the `access` of the admin route.
  - Check that `admin.trusted_proxies` of the admin process has the address of the proxy. Without it, everyone is treated as one client.
- **If a ModSecurity generation has rules of your own, check them before you update.**
  - Of the `SecDefaultAction` directives for one phase, only the ones in the file loaded last have an effect.
  - The value of `SERVER_NAME`, the case of the names in `ctl:ruleRemoveTargetById`, and the results of some transformations change. "Updating from 0.5.1" in the operator reference has the list.
- **After the update, we recommend that you upgrade the CRS to 4.25.3.**
  - The steps are in "Updating from 0.5.1" in the operator reference. The generation keeps its own `crs-setup.conf`, so add rule 900510 to it.
  - It newly blocks a request whose path has `[` and `]`, such as one for a file of a dynamic route of Next.js, and a request with a JSON key that is the name of a command, such as `whoami`. Check with a detect-only generation before you change to block mode.
- **To update from 0.5.0 or earlier, update to 0.5.1 first.**
- **To go back to 0.5.1, restore the backup taken before the update.**
  - The steps are in "Going Back to the Previous Version" in the operator reference. Put back all four executables together.

### Validation

- The release source tree was built with `--offline --locked`, and the full test suite passed:
  - The inspection kernel
  - 1367 unit tests and 189 real-process tests of the proxy
  - 470 tests of the Go inspector process
  - 159 tests of the ModSecurity inspector process
  - The records shipper and the database tests
  - clippy and fmt
- The 253 tests of the admin screens passed as well.
- The decisions of 0.5.1 and of this release were compared on 11,317 requests.
  - In a ModSecurity generation that keeps Core Rule Set 4.23.0, the decision changed for 7 requests. 6 are newly blocked: 5 attacks, and 1 multipart body with only `filename*`. The other one, with a URI in absolute form such as `GET http://localhost`, is now allowed. The proxy does not hand a URI of this form to the inspector process.
  - With Core Rule Set 4.25.3, a Coraza generation newly blocks 191 attacks and 184 legitimate requests, and no longer blocks 63 legitimate ones. Of the 184, 160 have a JSON key that is the name of a command. 4 attacks with an empty command substitution, such as `$()`, are no longer blocked.
- With the release executables, the acceptance run for this update passed on a Coraza generation and on a ModSecurity generation with Core Rule Set 4.25.3.
  - An ordinary request, an ordinary multipart upload, and an `application/vnd.api+json` body passed, and SQL injection was blocked.
  - Rule 4000005 blocked a multipart body with `filename*` only, one with an apostrophe in its boundary, and one with a multipart body inside it, on both. Only the Coraza generation blocked one with 101 files. Rule 4000002 blocked one with 1001 fields. A detect-only generation blocked them too.
  - The proxy of this release did not start with the `tukuyomi-inspector-modsecurity` of 0.5.1, and the proxy of 0.5.1 did not start with the new one. After the executables of 0.5.1 were put back together, the proxy started with the same rules store and its generations with Core Rule Set 4.25.3.
  - A generation with Core Rule Set 4.23.0 that was upgraded to 4.25.3 with the steps in the operator reference was the same generation as a new import.
- The changes to the `access` of an exact-match route, the limit on cookies, and the lockout of the login were checked with the release executables, with the same requests on a build without them. The limit on cookies was checked with both engines.
- The acceptance runs for request capture and for the Possible false positives screen also passed on a Coraza generation and on a ModSecurity generation.
- Each of the changes for rules of your own in the upgrade notes and in the operator reference was checked with the same rules on the ModSecurity inspector of 0.5.1 and of this release.
- Not checked: a running proxy whose `tukuyomi-inspector-modsecurity` file alone was replaced.
- The four executables and the tarball were built and their checksums checked. The tarball was built twice, and both builds were byte for byte the same.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - Requirements: Linux x86_64 with Landlock (5.13 or later) and seccomp filters, glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- The EPUB and PDF books were built from the same commit as the tarball. Each EPUB was built twice, and both builds were byte for byte the same.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it.
  - The SHA-256 values of the PDFs are in `tukuyomi-core_v0.5.2_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.5.1...v0.5.2

## 0.5.1

### Summary

- **Coraza, the engine of the Coraza generations, is updated from 3.8.1 to 3.9.0. This is a security update.**
  - Coraza [3.8.2](https://github.com/corazawaf/coraza/releases/tag/v3.8.2) and [3.9.0](https://github.com/corazawaf/coraza/releases/tag/v3.9.0) are security releases that fix 99 and 18 advisories.
  - Many of them let a request hide a value from the rules, because Coraza read a body or a value in another way than the application does.
  - Some of them are in parts that tukuyomi core does not use: the HTTP middleware of Coraza, and its XML body processor, which tukuyomi core replaces with its own.
  - ModSecurity generations behave as before.
- **A Coraza generation now blocks a multipart body that applications can read in different ways (rule 4000005).**
  - Examples are a body without a closing boundary, a part with `filename*` but no `filename`, a boundary with an apostrophe that is not in quotation marks, and a body with more than 100 files. "Multipart Bodies" in the operator reference has the list.
  - The inspector process adds the rule to every Coraza generation. The rule blocks in a detect-only generation too, and the rules of the operator cannot change it.
  - A body that is longer than `inspect_body` is not blocked by this rule, because only its beginning is inspected.
- **A Coraza generation now blocks a multipart body with more than 1000 fields (rule 4000002).**
  - The limit on the number of arguments applied to the query, to forms, and to JSON bodies. It now applies to the fields of a multipart body too.
- **A Coraza generation no longer blocks a JSON body nested 62 to 64 levels deep.**
  - The limit is 64 levels, as documented. From 65 levels, both engines block.
- **The inspector process reads the rule files of a Coraza generation as Coraza 3.9.0 does.**
  - The check that refuses `Include`, `SecAuditLog`, `ctl:ruleEngine`, and other directives and actions follows the new reading.
  - An empty line right after a line that ends with `\` now ends the directive.
  - `SecRuleRemoveByMsg` now works after a `SecMarker`, so it can be used together with the Core Rule Set.
- **Dependencies and documentation.**
  - In the Coraza inspector process, libinjection-go is updated to 0.3.7, `golang.org/x/net` to 0.64.0, `golang.org/x/sync` to 0.25.0, and `golang.org/x/text` to 0.44.0. The dependencies of the other three executables are the same as in 0.5.0.
  - The operator reference has two new sections, "Multipart Bodies" and "Updating from 0.5.0". Its list of the differences between the two engines is updated.
  - Chapters 4 and 9 of the operations guide describe rule 4000005 and what to check before the update.

### Upgrade notes

- **Updates are supported from 0.5.0.**
  - Until 1.0, only updates from the previous release are supported.
  - Setting keys, commands, and the admin API are the same as in 0.5.0, so the 0.5.0 configuration file, rules store, and managed store are used as they are. There is no new setting key.
- **Before you update, check the rules of your own in the chosen Coraza generation.** The files of Core Rule Set 4.23.0 need no change.
  - No rule may use the ID 4000005. The new inspector process cannot build such a generation, so the proxy does not start with it. Change the ID, import the generation again, and choose it before you update.
  - No rule file may have an empty line right after a line that ends with `\`. The remaining lines become another directive, so the generation cannot be built, or the rule changes its meaning.
  - `REQUEST_URI` is now the value with `%XX` decoded once, as in a ModSecurity generation. The value as received is `REQUEST_URI_RAW`. Remove `t:urlDecode` from a rule on `REQUEST_URI`, because it now decodes twice.
  - `SERVER_NAME` is now in lower case, without the port and without a trailing dot.
  - In `@rx`, `^` and `$` now match only at the start and the end of the value, `(?i)` ignores the case of ASCII letters only, and `%{tx.name}` in the pattern is expanded as a macro.
  - The name that selects a value of `FILES`, `FILES_NAMES`, `FILES_SIZES`, or `FILES_TMPNAMES`, as in `FILES:upload`, is now the name of the form field.
- **Take a backup, and then replace the four executables together.**
  - The steps are in "Backup Before an Update" in the operator reference.
  - The new proxy does not accept the `tukuyomi-inspector` of 0.5.0, and the proxy of 0.5.0 does not accept the new one. If they do not match, a proxy that uses a Coraza generation does not start.
  - A running proxy also stops when its inspector process restarts after only the file of the inspector process was replaced. Stop the proxy before you replace the files.
  - Start the admin process, the proxy, and the records shipper in this order, and then start the certificate renewal timer.
- **If you run 0.4.1 or earlier, update to 0.5.0 first.**
  - Follow the upgrade notes of the 0.5.0 release.
- **To go back to 0.5.0, restore the backup taken before the update.**
  - The steps are in "Going Back to the Previous Version" in the operator reference. Changes made after the update, such as generations imported or chosen and users created, are lost.
  - Put back the four executables together. The configuration file needs no change, because no setting key was added.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 1352 unit tests and 189 process tests;
  - the Go inspector: 470 tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 253 admin UI tests also passed.
- The inspector processes of 0.5.0 and of this release were compared on 11,287 requests with Core Rule Set 4.23.0. The verdict changed for 9 requests, all from allowed to blocked.
  - 6 of them are attacks. The other 3 are multipart bodies: a broken one, one with `filename*` only, and one with 101 files.
- With the release executables, the acceptance run for this update passed on Coraza generations with Core Rule Set 4.23.0.
  - An ordinary request and an ordinary multipart upload passed, and SQL injection was blocked.
  - Rule 4000005 blocked a multipart body without a closing boundary, one with `filename*` only, one with an apostrophe in its boundary, and one with 101 files. Rule 4000002 blocked one with 1001 fields. A detect-only generation blocked them too.
  - The proxy of this release did not start with the `tukuyomi-inspector` of 0.5.0, and the proxy of 0.5.0 did not start with the new one. After the executables of 0.5.0 were put back together, the proxy started with the same rules store.
- The acceptance runs for request capture and for the Possible false positives screen also passed on a Coraza generation and on a ModSecurity generation.
- Each of the changes for rules of your own in the upgrade notes was checked with small rules on the Coraza inspector.
- Not checked: a running proxy whose `tukuyomi-inspector` file alone was replaced. The upgrade notes describe what the code does.
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - Requirements: Linux x86_64 with Landlock (5.13 or later) and seccomp filters, glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- Built the EPUB and PDF books from the same commit as the tarball. Two builds of each EPUB are byte-identical.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it.
  - The SHA-256 values of the PDFs are in `tukuyomi-core_v0.5.1_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.5.0...v0.5.1

## 0.5.0

### Summary

- **The requests that a rule blocked can be kept in files of their own, with the query, the headers, and the beginning of the body (request capture).**
  - The setting key `capture` turns it on. `capture.requests`, or the `capture` of each route, chooses the requests: `off` copies nothing, and `judged` copies the requests that a rule blocked, and the requests that a rule would have blocked in detect-only mode and that the proxy let through. `capture` is optional, and request capture is off by default.
  - A request that was allowed, one that could not be inspected, one on a bypass route of the rules, one that was refused before the inspection, and one to the admin route are not copied.
  - The proxy writes one JSON line for each copy to `capture.log` in `capture.dir`. The line has the request ID (the same as in the request log), the verdict, the rules, the method, the whole request target with the query, the header fields as the rules saw them, and the beginning of the body in base64. The body is the part that was inspected, up to `body_bytes` bytes. A gzip body is kept after decompression. A body whose `Content-Type` is `multipart/form-data` is not kept.
  - The values of `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `X-API-Key` are written as `[REDACTED]`. A list that you write in `redact_headers` or `redact_body_types` replaces the default list, so write the default names too when you add one.
  - A thread of its own writes the lines, and the request does not wait for it. The answer to the client and the log lines do not change. A copy that cannot be kept (the queue is full, the line is too long, or the write fails) is dropped and counted.
  - The files are rotated like the log files (`file_bytes` and `files`), and are created with 0600 in a directory of 0700. A rotation replaces the oldest file, so how long a copy stays depends on `file_bytes` and `files`.
  - The proxy sends the files nowhere, and the admin process, the admin API, and the admin screens do not read them. To send the lines to another system, use a program that follows files. The operator reference has examples for Fluent Bit, Vector, and Filebeat.
  - The longest line is `88289 + 4 × ceil(body_bytes / 3)` bytes, and a client can make a long line on purpose. Set the limit on the length of a line in the program that reads the files to the longest line or more. Otherwise the program can stop reading a file, or lose the line.
  - **The files hold in plain text what the logs do not record**: the query, the body, and the values of the header fields that are not in `redact_headers`. A password or a token in the query or in the body stays in the file. Keep the directory at 0700 and the files at 0600, keep the users who can read them to a minimum, and send the lines over TLS, and only to a private network for analysis.
- **A route chooses whether to copy, in the configuration file and in the managed configuration.**
  - The routes screen has a new field, "Capture", with "Not set", `off`, and `judged`. With "Not set", the route follows `capture.requests`.
  - A route that is `judged` needs `capture` in the configuration file. A version of the managed configuration that has such a route is refused when the configuration file has no `capture`.
  - `GET /api/config` returns `capture` when the configuration file has it (`dir` as `true`, and the other values as they are written).
- **`/metrics` has two new metrics when the configuration has `capture`.**
  - `tukuyomi_captures_dropped_total` counts the copies that were dropped, and `tukuyomi_capture_write_errors_total` counts the lines that could not be written.
- **A stop takes up to 200 ms longer when the configuration has `capture`.**
  - At a stop, the proxy writes the copies that are waiting, for at most 200 ms, and then flushes the logs, for at most 200 ms. If the queue is full at that time, the proxy does not wait. Make `TimeoutStopSec` of the unit longer by the 200 ms.
- **`capture.requests` and the `capture` of a route change while the proxy runs.**
  - A configuration reload, or applying a managed version, changes them. The connections accepted after that use the new values.
  - The other setting keys of `capture`, and whether `capture` is present, cannot change while running. A reload that changes them is refused as a whole, so restart the proxy.
- **Dependencies and documentation.**
  - The dependencies are the same as in 0.4.1.
  - The operator reference has a new section, "Request Capture".
  - The admin reference describes the "Capture" field of the routes screen and the `capture` that `GET /api/config` returns.
  - The build and deployment guide puts the capture directory in its table of directories and in `ReadWritePaths`, and adds the 200 ms to `TimeoutStopSec`.
  - The operations guide has a new section 7.9, "Request Capture". The chapters that list the directories, the setting keys, the metrics, stopping, and version updates now include request capture.
  - The sample of the routes screen in the admin reference is taken again with the screen of this release.

### Upgrade notes

- **Updates are supported from 0.4.1.**
  - Until 1.0, only updates from the previous release are supported.
  - The configuration file, the rules store, and the managed store of 0.4.1 are read as they are. No new setting key is required.
  - If you do not use request capture, you need not change anything.
- **Before you update from 0.4.1, take a backup.**
  - The steps are in "Backup Before an Update" in the operator reference. The capture directory is not part of the backup.
  - After taking the backup, replace all the executables with those of this release.
  - The admin process, the proxy, the records shipper, and the inspector process must be of the same release.
  - Start the admin process, the proxy, and the records shipper in this order, and then start the certificate renewal timer.
  - Write `capture` only after all of them are replaced. An earlier executable rejects a configuration file that has `capture`, and the records shipper and the certificate renewal read the same file.
- **If you run 0.4.0 or earlier, update to 0.4.1 first.**
  - Follow the upgrade notes of the 0.4.1 release.
- **Request capture is optional.**
  - To use it, follow "Getting Started" under "Request Capture" in the operator reference.
  - Make the directory first. It is owned by the OS user of the service, has permissions 0700, and is inside `ReadWritePaths` of the unit. The proxy does not create it. It cannot be the same directory as another working directory (`kernel.tmp_root` included), or inside one, or around one: the configuration is rejected. If the proxy cannot open the file at start, it writes a `start: capture file refused: <reason>` line and does not start (exit 1).
  - If you can, put `capture.dir` on another file system than `records.dir`. If the capture fills the disk that the logs use too, the log files cannot be written either, and a route whose `records` is `required` answers 503. If you cannot, choose the sizes so that `capture` and `records` together fit in the free space.
  - Adding `capture`, and changing its setting keys other than `requests`, need a restart of the proxy.
  - If the configuration does not use `managed`, the route that you wrote for the host of the admin screens is an ordinary route. If you set `capture.requests` to `judged`, write `"capture": "off"` in that route: the requests of the admin screens hold sessions and passwords.
- **To go back to 0.4.1, restore the backup taken before the update.**
  - The steps are in "Going Back to the Previous Version" in the operator reference. Changes made after the update, such as generations imported or chosen and users created, are lost.
  - Putting back only the executables is not enough once you have written `capture`. 0.4.1 rejects `capture` and the `capture` of a route with any value, with `configuration has an unknown key` (exit 2). If you do not restore the backup, remove `capture` from the configuration file and from the routes of the managed versions before you go back.
  - With `managed`, if the chosen version has a route with `capture`, the proxy of 0.4.1 does not start (exit 1), and neither the certificate renewal (`acme renew`) nor `rules deactivate` runs. A saved version cannot be changed: make a document without the `capture` of the routes, import it with `managed import`, and choose it with `managed activate` (see "Going Back to the Previous Version").
  - The admin screens write the `capture` of a route to a version only when you choose `off` or `judged`. With "Not set" they write nothing. A version in which you never chose one of them can be read by 0.4.1.
  - The capture files stay in `capture.dir`. 0.4.1 neither reads nor deletes them. They hold the query and the body in plain text, so delete them yourself when you no longer need them.
  - The rules store, the managed store, and the log files have the same form as in 0.4.1.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 1352 unit tests and 189 process tests;
  - the Go inspector: 450 tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 253 admin UI tests also passed.
- With the release executables, the acceptance run for request capture passed on a Coraza generation and on a ModSecurity generation (Core Rule Set 4.23.0). The requests were sent over HTTP/1.1.
  - A POST with an attack in the body was blocked. The line in `capture.log` had the same `id`, rules, and generation as the line of the request log, and it held the method, the request target with the query, and the headers that were sent. The body in base64 decoded to the body that was sent.
  - The values of `Cookie` and `Authorization` were `[REDACTED]`. They were not in the file, and neither they nor the body were in the log files or on standard error.
  - With detect-only generations, the same POST went through to the upstream, and the line had the verdict `detect`.
  - An allowed request, a route with `off`, a route that does not have `capture` while `capture.requests` is `off`, the default upstream, and a bypass route of the rules had no line. The upstream did not see a request that a rule blocked.
  - The file was 0600 in a directory of 0700, and the two new metrics were 0.
- The acceptance run for the Possible false positives screen also passed on both generations, from a log to an exclusion, saving, switching, and undoing.
- Not checked:
  - switching `capture.requests` and the `capture` of a route by a reload of a running proxy;
  - writing the waiting copies at a stop;
  - request capture with HTTP/2 and HTTP/3 (the acceptance run used HTTP/1.1);
  - a full disk, and `sync_ms`;
  - operating the "Capture" field of the routes screen in a real browser (the admin UI tests cover it).
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - The dependencies are the same as in 0.4.1 in all four executables.
  - Requirements: Linux x86_64 with Landlock (5.13 or later) and seccomp filters, glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- Built the EPUB and PDF books from the same commit as the tarball. Two builds of each EPUB are byte-identical.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it.
  - The SHA-256 values of the PDFs are in `tukuyomi-core_v0.5.0_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.4.1...v0.5.0

## 0.4.1

### Summary

- **The request log now says whether the request had an `Upgrade` header (`upgrade`).**
  - A line of the `request` log has `"upgrade":true` when the request has an `Upgrade` header, such as a WebSocket connection. A request without the header, and a request that the header checks refused, do not have the field. The value of the header is not recorded.
  - A WebSocket that is opened with an extended CONNECT on HTTP/2 or HTTP/3 has it too.
  - Logs written by 0.4.0 or earlier do not have it.
- **On the Possible false positives screen, requests that have an `Upgrade` header are counted in their own rows, and no exclusion can be made from them.**
  - A WebSocket connection is logged as `GET`, so it used to be counted in the row of the ordinary `GET` requests to the same path. An exclusion does not apply to a request that has an `Upgrade` header. An exclusion made from that row applied only to the ordinary `GET` requests, and the rule still applied to the connection.
  - The row of such requests shows "Upgrade" in the "Request" column, and shows the reason in place of the button for an exclusion. A row is now one combination of engine, generation, mode, host, path, method, whether the request had an `Upgrade` header, and rule ID.
  - A log written by 0.4.0 or earlier does not say whether a request had the header, so a WebSocket connection in it is still counted with the ordinary `GET` requests, and an exclusion made from that row does not apply to the connection. The screen says so.
- **Three problems of the admin screens are fixed.** All three were in 0.4.0.
  - A change that was started before a user logged out kept the next user from starting a change in the same browser tab until it ended. The next user can now start a change at once. If the earlier change still runs on the server, the server refuses the next change, as before.
  - When a change that was started in an earlier login ended after the user had logged out, the login screen was drawn again and what had been typed disappeared. It is not drawn again now.
  - On the import screen, the form could be changed while the trial of an import ran. If the trial reported a block, "Accept the block and import" could then send the content from before the change. It is no longer offered when the form changed after the import was sent, and the screen asks you to press "Import" again.
  - As before, the server checks each request against the role of the session that sent it. None of the three let a user do more than the role of the user who was logged in at that moment allows.
- **The EPUB and PDF books of the operations guide use navy and grey in place of red.**
  - In the PDF, the cover and the headings are navy, and the tables and the code are grey. The links are blue.
  - In the EPUB, the lines and frames are navy, and the table heads and the code are grey. The headings, the emphasis, and the links have no colour of their own, so the reader's colours apply.
- **Documentation.** The operator reference and the admin reference describe `upgrade`, the new rows, and the import screen after the form changes. Chapter 7 of the operations guide says that the log records whether a request had an `Upgrade` header.

### Upgrade notes

- **Updates are supported from 0.4.0.**
  - Until 1.0, only updates from the previous release are supported.
  - Setting keys, commands, and the admin API are the same as in 0.4.0, so the 0.4.0 configuration file and stores are used as they are. There is no new setting key.
  - The request log has a new field, and the Possible false positives screen makes its rows in a new way (see above). If a program of your own reads the log and rejects a field it does not know, change it before you update.
  - The text of the admin screens changed in English and Japanese (the Possible false positives screen and the rule import screen). Check any runbook or script that relies on that text.
- **Before you update from 0.4.0, take a backup.**
  - The steps are in "Backup Before an Update" in the operator reference.
  - After taking the backup, replace all the executables with those of this release.
  - The admin process, the proxy, the records shipper, and the inspector process must be of the same release.
  - Start the admin process, the proxy, and the records shipper in this order, and then start the certificate renewal timer.
- **If you run 0.3.0 or earlier, update to 0.4.0 first.**
  - Follow the upgrade notes of the 0.4.0 release.
- **To go back to 0.4.0, restore the backup taken before the update.**
  - The steps are in "Going Back to the Previous Version" in the operator reference. Changes made after the update, such as generations imported or chosen and users created, are lost.
  - No setting key was added, so the configuration file needs no change on the way back.
  - 0.4.0 does not write `upgrade`. The lines that 0.4.1 wrote keep it.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 1334 unit tests and 183 process tests;
  - the Go inspector: 450 tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 250 admin UI tests also passed.
- With the release executables, the acceptance run for the Possible false positives screen passed on a Coraza generation and on a ModSecurity generation (Core Rule Set 4.23.0), in a headless browser: from a log to an exclusion, saving, switching, and undoing.
  - It includes a WebSocket handshake and a request with an empty `Upgrade:` header. The log has `upgrade` for both.
  - The screen counts the handshake in a row of its own, with no button for an exclusion.
  - After an exclusion made from the row of the ordinary `GET`, the ordinary `GET` passed and the handshake was still blocked.
- Not checked: a WebSocket opened with an extended CONNECT on HTTP/3 (the HTTP/2 case has a unit test, and the HTTP/3 case was not run), the three fixes of the admin screens in a real browser (the admin UI tests cover them), and the records shipper sending a line that has `upgrade` to a database.
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - The dependencies are the same as in 0.4.0 in all four executables.
  - Requirements: Linux x86_64 with Landlock (5.13 or later) and seccomp filters, glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- Built the EPUB and PDF books from the same commit as the tarball. Two builds of each EPUB are byte-identical.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it.
  - The SHA-256 values of the PDFs are in `tukuyomi-core_v0.4.1_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.4.0...v0.4.1

## 0.4.0

### Summary

- **A list of IP addresses can turn requests away (IP reputation).**
  - `reputation_store` says where the list is kept, and `reputation` (globally or for each host policy) turns the check on. Both are optional, and IP reputation is disabled by default.
  - `tukuyomi-proxy reputation import <config> <file>` puts a list from a file into the store. The proxy takes up the list within about a second, with no reload and no restart.
  - A request from an address on the list is refused with 403. The list never refuses the networks in `reputation_store.exempt_cidrs` (this is not the `exempt_cidrs` of `rate_limit`) or the special-purpose ranges such as private addresses, even if the list has them. The other checks still apply to them.
  - `tukuyomi-proxy reputation fetch <config>` takes the list from the one HTTPS address that `reputation_store.feed` names. Run it from a timer. The proxy never fetches a list by itself, and it includes no list.
  - A fetched list is refused when it is cut off, redirected, or compressed, when its certificate is not trusted, or when it differs too much from the list in the store. It differs too much when any one of four numbers (the ranges and the addresses, each for IPv4 and for IPv6) is half of the number in the store or less, or twice or more. A number that goes from 0 to more than 0 counts too. `reputation import` has no such check. The proxy goes on with the list it has.
  - The Overview screen has a card for the list, and the admin API has `GET /api/reputation`.
  - When `reputation_store` is set, `/metrics` has four new metrics: `tukuyomi_reputation_loaded`, `tukuyomi_reputation_age_seconds`, `tukuyomi_reputation_stale`, and `tukuyomi_reputation_reload_errors_total`.
- **A separate process can send a webhook message when something needs attention (notifications).**
  - `tukuyomi-proxy notify <config>` reads `/readyz` and `/metrics` of the monitoring listener (`status`) every 10 seconds.
  - It sends a message when the refused requests in a time window reach a threshold, when the inspection becomes unavailable, when the proxy is starting or stopping or its status cannot be read, and when each of these recovers.
  - `notifications` sets the thresholds and the destination. It is optional, and notifications are disabled by default. Email is not supported.
  - A signed JSON message has the kind, the state, the counts, an event ID, and a time. A Slack-compatible message is one English sentence. A message has no path, client address, host name, or rule ID.
  - The destination is HTTPS on port 443 only. The process does not send to special-purpose addresses, or to an address and port 443 that a listener in the configuration uses. It cannot know the public address of the host itself (for example, when the proxy listens on all addresses), so block the connections to that address and to the admin screens in the egress rules (the firewall) of the host. The URL and the key are in files that only the OS user of the service can read.
  - Delivery is not guaranteed. A notification is tried at most 3 times, at most 32 wait, one that waits for 300 seconds is dropped, and one can arrive more than once.
  - `tukuyomi-proxy notify test <config>` sends one test message. The state is in `GET /api/notifications` and on a card of the Overview screen.
- **A route to a Coraza generation inspects XML bodies.**
  - A non-empty body of `application/xml`, `text/xml`, or `application/<name>+xml` is inspected and forwarded if it passes. In 0.3.0, the proxy refused it with 415. A route to a ModSecurity generation still refuses it with 415.
  - Rules read the character values with `XML:/*` and the attribute values with `XML://@*`. In CRS 4.23.0, only the rules for Java attacks read attribute values.
  - The inspector blocks a document type declaration, an entity other than the five predefined ones, a body that is not UTF-8, more than 64 open elements, more than 1000 character values or more than 1000 attribute values (counted separately), and a broken structure.
  - Only the first `inspect_body` bytes of a longer body are inspected. A failure in them is blocked by the new reserved rule 4000004, and the cut itself is not a failure.
  - The trial of `rules import` has a fourth request, an XML body, for a Coraza generation.
- **A response can report the IDs of the rules that matched.**
  - With `expose_waf_debug_headers`, the response of the upstream to a request that passed inspection has `X-WAF-Hit: 1` and `X-WAF-RuleIDs` (up to 16 IDs) when there is at least one rule ID to report. In a detect-only generation, the ID of the rule that would have blocked the request comes last.
  - It can be enabled globally and for each host policy, and it is disabled by default.
  - A response that the proxy makes itself, a response to a request that a rule blocked, and a response on a route that skips the inspection do not have the headers.
- **The response to a blocked request and the 502 for an upstream failure can have a body.**
  - `block_response` gives a body to the response of a request that a rule blocked, when the status code of that response is 400 to 599. The status code stays the one the rule decided. `upstream_error_response` gives a body to the 502 that the proxy returns when the upstream is the cause.
  - Each takes a `content_type` (`text/html`, `text/plain`, or `application/json`) and a `body` of 1 to 4096 bytes. `::REQUEST_ID::` in the body becomes the ID of the request.
  - They can be set globally and for each host policy, and they are disabled by default. A `{}` in a host policy turns the body off for its hosts.
  - The 403 of the access control and of IP reputation, the 429 of the rate limit, and the responses that the upstream returned do not have the body.
  - A response with a body has `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and an HTML body has a `Content-Security-Policy` that stops scripts and external loads.
  - In a configuration without `managed`, the admin screens are reached through an ordinary route, and the bodies apply to that host too. A JSON body can then replace the messages that the screens show. Set both to `{}` in a host policy for that host. The admin route (`admin.route`) is not affected.
- **A host policy can have the new settings.**
  - `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` can be written in a host policy. A host policy that has only these keys is valid.
  - A key that a host policy leaves out takes the global value, as `access` and `rate_limit` do.
- **The admin screens list possible false positives, and make a rule exclusion from one.**
  - `GET /api/records` takes `ruled=true`. It keeps the logs of the requests that a rule judged: those that a rule blocked, and those that a rule would have blocked in detect-only mode.
  - The new screen "Possible false positives" in the Logs menu counts these requests, from one response of the log (up to 500 lines), for each engine, generation, mode, host, path, method, and rule ID. A viewer can see it. It does not tell which request is a false positive: a large count is no evidence of one.
  - An operator can make an exclusion from a row. The screen builds one file, `rules/fp-<number>.conf` (a number from 4001001 to 4001999), and adds it to the draft in "Edit rules". Saving with the trial, switching, and undoing use the screens that already exist.
  - An exclusion removes one whole rule, or only the values of one argument that you name, for the requests that have exactly the same host, path, and method. It does not apply to a request that has an `Upgrade` header, such as a WebSocket connection.
  - The screen makes an exclusion only from a log of the generation that is chosen for its engine. It does not add an exclusion again when the draft already holds the same one as text (a file added in this draft, or one that you opened). It does not compare it with files of the generation that you have not opened.
  - The rules that total the score (949xxx, 959xxx, and 980xxx of the CRS) and the rules that the inspector process reserves (4000001 to 4000011) are not candidates. When the CRS blocks a request by the total score, the rules that caused it are in `rules`, so the screen counts both `rule` and `rules`.
  - Do not use 4001001 to 4001999 in a rule that you write by hand. The trial refuses a rule that has the same ID as an exclusion in another file.
- **The admin screens have fields for the new settings.**
  - The Access control and rate limits screen in the Policy menu, which edits the managed configuration, has fields for the WAF detection headers, the two response bodies, and IP reputation, globally and for each host policy. The version comparison and the confirmation before saving show them.
  - With `managed`, write the global values of these four settings (`expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation`) in the managed version. A configuration file that has `managed` rejects them, `false` and `{}` included. `reputation_store` and `notifications` stay in the configuration file.
  - The Overview screen has cards for IP reputation and for the notifications. "Refused by policy" counts the requests that IP reputation refused.
- **Fixes.**
  - When the proxy answered an HTTP/1.1 request without reading its body and then closed the connection, the end of the response could be lost for a client that was slow to receive it. This could happen to a blocked response, a 404, the answer to an ACME challenge, and a forwarded response, in 0.3.0 and earlier too. The proxy now sends the rest before it closes.
  - A rule with a `setvar` without a value (`setvar:tx.name` or `setvar:!tx.name`) or with the macro `%{JSON}` is now refused when a Coraza generation is imported and when the proxy starts. 0.3.0 accepted it, and the inspector process terminated abnormally when it ran the rule, so that the requests waiting for it got 503 (see the upgrade notes).
  - On the site edit screen, the two certificate file fields no longer overlap when a button name is long. This was so in 0.3.0 and earlier too.
  - The admin screens could carry what one sign-in was doing over to the next sign-in, or end a new sign-in by mistake. This was so in 0.3.0 too. It happened in these cases, and now it does not:
    - A save or an import was still running when the user signed out. After the next sign-in, its result appeared on the screen, and when the trial had reported a block, the screen offered to send the same request again with the block accepted. The result is now dropped.
    - Another tab of the same browser signed in a different user. This tab went on with the draft of the previous user and the CSRF token of the new user, so the draft could be saved as the new user. This tab now goes back to the sign-in screen, and its draft is discarded.
    - A late 401 reply to a request of an earlier sign-in ended the sign-in that followed. It no longer does.
    - The draft changed while the trial of a save ran. The resend that accepts the block of the old content is no longer offered, and the screen asks you to save again.
  - As before, the server checks each request against the role of the session whose cookie the request carries, and the audit log names the user of that session. In none of these cases could anyone do more than the role of the user who was signed in at that moment allows. The first two cases need several users who sign in one after another in one browser, such as a shared PC. The other two can also happen to a single user.
  - The EPUB and PDF books of the operations guide had no pictures in the appendix of the admin reference. The 0.3.0 books were the same. The books of this release have the eight screen samples.
- **Dependencies and documentation.**
  - The dependencies are the same as in 0.3.0. The notification process and the fetch of the list are commands of `tukuyomi-proxy`, so the four executables are the same.
  - The operator reference, the admin reference, and the build and deployment guide describe the new settings, commands, screens, and API paths, with example systemd units for the notification process and for the service and the timer that fetch the list.
  - The operations guide has new sections 4.10 (an application that receives XML), 6.7 (WAF detection headers), 6.8 (response bodies), 6.12 (IP reputation), and 9.10 (notifications), and a new part of 4.5, "Making an Exclusion from a Possible False Positive". The sections after 4.10, 6.7, and 6.8 have new numbers.
  - The descriptions of the detect-only mode and of the logs had errors, and they are corrected. The guide now says that, with the CRS, you look at `rules` and not at `rule` in the log to find the rule that caused a false positive, because `rule` holds the rule that decides from the total score, such as 949110.
  - With PostgreSQL, the DB user of the records shipper can be limited to adding rows. "Log Table" in the operator reference has the `GRANT` statements, and says what this prevents and what it does not. It was checked with PostgreSQL 16 and 18, and not with MySQL.
  - The documentation has other corrections:
    - The build examples now work when you run them one after another.
    - The README says how to run `scripts/fetch-crs.sh` and as which OS user.
    - A measured inspection time that does not fit the recommended values, and a plan that is already done, were removed.
    - The backup contains the SHA-256 of the secret of an API token, not the token.
    - The examples of `systemctl kill` have `sudo`.
  - The screen samples in the README and the admin reference (the seven other than the login screen) are taken again with the screens of this release.

### Upgrade notes

- **Updates are supported from 0.3.0.**
  - Until 1.0, only updates from the previous release are supported.
  - The configuration file, the rules store, and the managed store of 0.3.0 are read as they are. No new setting key is required.
  - Some behaviors changed (see "These behaviors changed" below). Check any runbook, script, or monitoring that depends on them.
- **Before you update from 0.3.0, take a backup.**
  - The steps are in "Backup Before an Update" in the operator reference. They include the reputation store when you use IP reputation.
  - After taking the backup, replace all the executables with those of this release.
  - The admin process, the proxy, the records shipper, and the inspector process must be of the same release.
  - Start the admin process, the proxy, and the records shipper in this order, and then start the certificate renewal timer.
  - Write a new setting key only after all of them are replaced. The records shipper and an earlier proxy reject a configuration file that has a setting key they do not know.
- **If you run 0.2.2 or earlier, update to 0.3.0 first.**
  - Follow the upgrade notes of the 0.3.0 release.
- **Check your own rules before you update.**
  - The new inspector process cannot build a Coraza generation that has a rule with the ID 4000004 or with the name `reserved_xml_error` (also in `msg`), a `setvar` without a value, or the macro `%{JSON}`.
  - If the chosen generation has one of them, the proxy does not start after the update (exit 11 of the inspector process), and a switch to such a generation fails.
  - `config check` does not show this: it does not start the inspector process. The proxy stops at start.
  - Correct the rules, for example `setvar:!tx.name=1` in the place of `setvar:!tx.name`, import the generation again, and choose it with `rules activate` before you update. A generation of a ModSecurity engine is not affected.
- **Decide before you update whether XML bodies should reach your upstream.**
  - A route to a Coraza generation now inspects the XML bodies that it refused with 415, and forwards them if they pass. No setting key is needed.
  - To go on refusing XML from the first start of the new proxy, import a generation in block mode with a rule that refuses the type, and choose it with `rules activate` before you start the new proxy. The rule is in "Updating from 0.3.0" in the operator reference.
  - With the new executables, such a rule also blocks the XML request of the trial, and the import fails (`rules import: the trial failed: POST / with an XML body: blocked by rule …`). Import again with `--accept-block` (`accept_block` in the admin API), check every `rules import: accepted a block:` line that it prints (the option accepts the blocks of all the trial requests), and then choose the generation. See "Accepting a Block in the Trial" in the operations guide.
- **Use the same build for the proxy and the inspector process.**
  - With the new proxy and the Go inspector process (`tukuyomi-inspector`) of 0.3.0, an XML request cannot be inspected. The trial of `rules import` for a Coraza generation then fails with `could not be inspected`, and `--accept-block` does not accept that.
  - An XML request sent to the running proxy can get 503.
- **IP reputation and notifications are optional.**
  - If you do not use them, you need not change anything.
  - To use them, follow "IP Reputation" and "Notifications" in the operator reference. The example units (for the notification process, and for the service and the timer that fetch the list) are in the build and deployment guide ("Notifications Unit" and "Reputation List Update Timer"), with a table of the lines to add to the units that you already use.
  - The example directory of the reputation store is `/var/lib/tukuyomi-reputation`, outside `/var/lib/tukuyomi-core`, so that the unit of the fetch can write only there.
  - Adding or changing `reputation_store` or `notifications` needs a restart of the proxy (and of the admin process): a reload that has such a change is refused as a whole. Putting in a new list needs no restart.
- **These behaviors changed.**
  - A route to a Coraza generation now inspects XML bodies (see above). A route to a ModSecurity generation still answers 415.
  - The proxy now always removes `X-WAF-Hit` and `X-WAF-RuleIDs` from the response of the upstream, also when `expose_waf_debug_headers` is not set. It used to pass them on. Writing them in the `response_headers` of a route has no effect.
  - The trial of `rules import` for a Coraza generation has a fourth request, `POST / with an XML body`.
  - `/metrics`: `tukuyomi_policy_refusals_total` has a third value of `policy`, `reputation` (0 when you do not use IP reputation), and the `policy_refused` of the admin API and the control socket counts these refusals too.
  - The number of metric families is as before (37, or 38 when `records.ship` is set), and `reputation_store` adds four (41, or 42). See "Metrics (`/metrics`)" in the operator reference.
  - When a host policy has none of its keys, the message of the refusal is `a host policy has none of access, rate_limit, expose_waf_debug_headers, block_response, upstream_error_response and reputation`. It was `a host policy has neither access nor rate_limit`.
  - The text of the admin screens changed in English and Japanese: the explanation of the Access control and rate limits screen and of the host policies, the first sentences of the managed configuration, and the note of "Refused by policy" on the Overview screen. In Japanese, the word for the mode that blocks is now "ブロック" in place of "遮断" (the mode of a generation, the detect-only option of the import screen, and the messages of the Edit rules screen). Check any runbook or script that relies on that text.
- **To go back to 0.3.0, restore the backup taken before the update.**
  - The steps are in "Going Back to the Previous Version" in the operator reference. Changes made after the update, such as generations imported or chosen and users created, are lost.
  - If you use notifications or fetch the reputation list, first disable the notification unit and the timer of the fetch (`sudo systemctl disable --now tukuyomi-core-notifications.service`, and `sudo systemctl disable --now tukuyomi-core-reputation.timer`), and wait for a running `tukuyomi-core-reputation.service` to end. 0.3.0 does not know their commands, and a unit that is only stopped starts again at the next boot.
  - Putting back only the executables is not enough once you have written a new setting key. 0.3.0 rejects a configuration file that has one with `configuration has an unknown key` (exit 2), and it refuses a managed configuration version that has one.
  - The new setting keys are `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, and `reputation` (these four also in a host policy), `reputation_store`, and `notifications`. 0.3.0 rejects them with any value, `false` and `{}` included. Remove them before you go back if you do not restore the backup.
  - With `managed`, if the chosen version has one of them, the proxy of 0.3.0 does not start (exit 1), and neither the certificate renewal (`acme renew`) nor `rules deactivate` runs.
  - With `managed`, a saved version cannot be changed: make a document without them, import it with `managed import`, and choose it with `managed activate` (see "Going Back to the Previous Version").
  - The admin screens write one of the four to a version only when you set it: when you turn it on, when you choose "Disabled" or "Not used" for a host policy (that writes `false` or `{}`), or when the version already has it. A version that you never set these in can be read by 0.3.0.
  - The rules store, the managed store, and the log files have the same form as in 0.3.0. After you go back, 0.3.0 refuses XML bodies with 415 again.

### Validation

- The whole test suite passed on the release tree, built with `--offline --locked`:
  - the inspection kernel;
  - the proxy: 1334 unit tests and 183 process tests;
  - the Go inspector: 450 tests;
  - the ModSecurity inspector;
  - the records shipper with its database tests;
  - clippy and fmt.
- The 246 admin UI tests also passed.
- With the release executables, the Possible false positives screen was used in a browser, with a Coraza generation and with a ModSecurity generation (Core Rule Set 4.23.0): from a log to an exclusion, saving, switching, and undoing.
- The admin screens were operated in Japanese, at 390 px wide, in the dark theme: Possible false positives (filtering, making an exclusion, and adding it to the draft), the Access control and rate limits screen, and the Overview. Nothing overflowed, and no error was shown.
- The example units were run as the documents give them, on a host with systemd 259 (Ubuntu 26.04). An update from 0.3.0 by the steps of the operator reference (the backup, then the four executables) left the configuration, the chosen generation, and the managed version as they were.
  - The unit of the notification process started and reported ready. It ran as the service user without capabilities, and could not see the paths that its lines hide.
  - The service of the list fetch ended with the exit codes and the journal lines that the documents list for a failure, and the timer ran a missed run at once (`Persistent=true`).
  - The proxy, the admin process, the records shipper, and the certificate renewal, with the lines added to their units, restarted, reloaded, and ran as before.
- Not checked: XML over HTTP/3, a real list provider, a real Slack, and, on a host, the restart and the start order of the notification unit, a notice that the notification process sends by itself, and the start order at boot.
- Built the four executables and the tarball, and verified the checksums. Two builds of the tarball are byte-identical.
  - The release ModSecurity inspector, with a Core Rule Set generation, passed an ordinary request and blocked SQL injection.
  - The dependencies are the same as in 0.3.0 in all four executables.
  - Requirements: Linux x86_64 with Landlock (5.13 or later) and seccomp filters, glibc 2.39 or later, and for the ModSecurity inspector, libstdc++ with `GLIBCXX_3.4.29` and `CXXABI_1.3.15`.
- Built the EPUB and PDF books from the same commit as the tarball. Two builds of each EPUB are byte-identical.
  - Two builds of a PDF differ, because Chrome writes the build time and identifiers into it.
  - The SHA-256 values of the PDFs are in `tukuyomi-core_v0.4.0_SHA256SUMS`.

**Full changelog:** https://github.com/vril-dev/tukuyomi-core/compare/v0.3.0...v0.4.0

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

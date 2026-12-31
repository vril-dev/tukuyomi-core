# Chapter 4. Rule Sets and Generations

tukuyomi core handles the rules that inspect requests in units called generations. This chapter explains the three separate operations: creating a generation (import), choosing it (choice), and having the running proxy use it (SIGUSR1).

It then covers making a new generation from a generation in the rules store, the flow from detect-only mode to block mode (including how to add rule exclusions), bypass routes, ModSecurity generations, choosing the inspection engine for each upstream, protecting an application that receives XML, and making rules from the OpenAPI document of an API. The list of command arguments and exit codes is in "`rules`" in Appendix A (Operator Reference).

## 4.1 How Generations Work

A generation is a rule set created by `rules import`. It is identified by its fingerprint (the SHA-256 of the manifest). Once created, a generation does not change. A new generation can also be made from a generation in the rules store, changing only a part of it (see section 4.2).

Each generation is also tied to one engine, which inspects requests with its rules. The engines in this build are `coraza` (Coraza) and `modsecurity` (ModSecurity v3). Specify the engine with `rules import --engine`. If it is omitted, the engine is the one written in `kernel.default_engine` in the configuration, or `coraza` if that is not written.

Even with the same rule files, a different engine gives a different manifest, and so a different generation (a different fingerprint). A `modsecurity` generation can be imported, chosen, and started only when `kernel.engines` in the configuration has an inspector process.

A generation goes through three operations before it is in use. Each is a separate command or signal, and only the last one changes the running proxy.

| Operation | What it does | Effect on the running proxy |
|---|---|---|
| Import (`rules import`) | Builds a rule set from the input (files, or a base generation) and puts it in the rules store. A rule set that passes the trial becomes a generation. The generation is not chosen at this point | None |
| Choice (`rules activate`) | Makes the generation the chosen generation of its engine | None. Proxies that start later, and proxies that receive SIGUSR1, use the chosen generation |
| Switch (SIGUSR1) | Switches each engine to its chosen generation | New requests that arrive after the switch are inspected with the new generation |

The `rules` commands are short-lived and run as processes separate from the running proxy, which does not notice the changes they make. The admin API, on the other hand, chooses a generation and then asks the running proxy to switch (see Chapter 5).

The fingerprint detects accidental corruption and mix-ups, and also a start in which the contents do not match the fingerprint that the running proxy holds. It does not stop a process running as the same OS user (the inspector process also runs as that user) from rewriting the rules store. For the contents of the rules store, see "Rule Sets and Generations" in Appendix A (Operator Reference).

## 4.2 Importing a Rule Set

```text
tukuyomi-proxy rules import <config> [--crs <dir>] [--crs-off <name>]... [--rules <file>]... [--data <file>]... [--rules-before <file>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]
tukuyomi-proxy rules import <config> --base <fingerprint> [--crs <dir> [--crs-off <name>]...] [--put <path>=<file>]... [--remove <path>]... [--load <path>]... [--routes <file>] [--engine <name>] [--accept-block] [--detect-only | --block]
```

The first form makes a generation from files. The second makes one from a generation in the rules store, as described in "Making a Generation from a Base Generation" below.

For the first import, we recommend creating a detect-only generation (section 4.5 explains why). Use the CRS that you downloaded in section 2.6. Run the command as the OS user of the service.

```bash
sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --crs /var/lib/tukuyomi-core/crs-4.25.3 --detect-only
```

The main options are as follows.

- `--crs <dir>`: the CRS directory. To leave some of the `.conf` files in `crs/rules/` unloaded, name each one with `--crs-off <name>`.
- `--rules <file>`: an operator rule file. It can be given any number of times, and the files are loaded after the CRS, in the order given. Data files that the operator rules read are given with `--data <file>`.
- `--rules-before <file>`: an operator rule file that is loaded before the rules of the CRS. It can be given any number of times, and the files are loaded right after `crs-setup.conf`, in the order given. Requires `--crs`. For how to use it, see section 4.5.
- `--routes <file>`: the bypass route file (see section 4.6).
- `--engine <name>`: the inspection engine of the generation, `coraza` or `modsecurity` in lowercase.
- `--detect-only`: makes a detect-only generation (see section 4.5).
- `--block`: makes a generation in block mode, which is what `rules import` makes without `--detect-only`. Use it with `--base` to make a generation in block mode from a detect-only generation. It cannot be given together with `--detect-only`.
- `--accept-block`: accepts the blocks of the trial requests. Before using it, read "Accepting a Block in the Trial" below.
- `--base <fingerprint>`: makes the generation from the generation with this fingerprint instead of from files (see "Making a Generation from a Base Generation" below).

The naming rules for the files in a rule set, and the limits on their number and size, are in "`rules`" in Appendix A (Operator Reference).

### The Trial

An import starts one inspector process and inspects fixed requests. This is the trial. A Coraza generation inspects four requests, and a ModSecurity generation inspects three. Both engines inspect `GET /`, `POST /` with the form body `a=b`, and `POST /` with the JSON body `{"a":"b"}`. Only a Coraza generation also inspects `POST /` with the XML body `<a>b</a>` (`Content-Type: application/xml`).

A generation is created only if the trial passes, and `<fingerprint> created` is written to standard output. If a generation with the same content already exists, `<fingerprint> already exists` is written.

- For a generation in block mode, the trial fails if even one trial request is blocked. For a detect-only generation, a match with a rule does not fail the trial. To accept a block that you intended, see "Accepting a Block in the Trial" below.
- Every `rules import` runs the trial, including an import from a base generation, a change from a detect-only generation to one in block mode, and an upgrade of the CRS version. Importing the same content again also runs the trial, before `already exists` is reported. Choosing, starting, switching to, or rolling back to a stored generation without importing it again does not run the trial.
- The trial shows only that the inspector process starts with the rule set and can inspect the fixed requests. It does not show that the rules are correct.
- An import starts an inspector process, so it also runs the checks before start (see Chapter 3). The inspector process started for the trial is also restricted (Landlock and seccomp) in the same way as the other inspector processes.

### Accepting a Block in the Trial

In block mode, the import fails if a trial request is blocked, even if the block is intended. For example:

- You added the rule from section 4.10 that refuses XML to a Coraza generation. The fourth trial request is blocked.
- You removed `application/xml` from `tx.allowed_request_content_type` in `crs-setup.conf` (rule 900220), and the CRS blocks the fourth trial request. Removing only `text/xml` or `application/soap+xml` does not affect the content type of this request.

To accept a block that you intended, proceed in this order.

1. Import without `--accept-block`. The trial ends at the first block, so the `rules import: the trial failed:` line on standard error shows only the first request that was blocked and the rule.
2. If the block is intended, import again with `--accept-block`.
3. Before you choose the generation, check every `rules import: accepted a block:` line on standard error.

`--accept-block` accepts the blocks of all trial requests (`GET /`, the form, JSON, and XML), not only the XML request. The import succeeds even if an unintended block is among them. It does not accept a failure to inspect a request or a failure to start the inspector process.

In the admin API, set `accept_block` to `true` in `POST /api/generations`. The accepted blocks are in `trial.accepted` of the result. On the admin screens, after checking the block that failed the trial, choose "Accept the block and import". When editing rules, choose "Accept the block and save". Both actions accept all blocks in the trial. Check the blocks in the result before you choose the generation.

### Constraints on Operator Rules

In a Coraza generation, the inspector process adds settings and rules after the operator rules given with `--rules` and `--rules-before`. Operator rules cannot change these settings and rules. For the constraints on ModSecurity generations, see section 4.7.

- Rule IDs 4000001 to 4000005 are used by the inspector process in all Coraza generations. 4000010 and 4000011 are used in detect-only generations. 4000012 and 4000013 are used in all Coraza generations, for the inspection of responses (see "Response Inspection" in Appendix A). If an operator rule uses the same ID, the rule set of that generation cannot be built.
- A rule that contains any of the following is rejected:
  - `Include` and `SecIgnoreRuleCompilationErrors`
  - A directive whose name starts with `SecAuditLog`, `SecDebugLog`, or `SecUpload`
  - `ctl:ruleEngine`, `ctl:requestBodyAccess`, and `ctl:requestBodyLimit`
  - `@inspectFile`, `@rbl`, and `setenv:`
  - The variable name `reserved_body_cut`, `reserved_xml_error`, or `reserved_response`
  - A `setvar` without a value (`setvar:tx.name` or `setvar:!tx.name`). Specify a value even when removing a variable, as in `setvar:!tx.name=1`
  - The macro `%{JSON}` (and `%{JSON.name}`)
- The first two items are judged by the first word of the directive. The rest are checked on the text with whitespace and quotation marks removed, so they are rejected even inside `msg`. Neither check is case-sensitive.
- Intentionally removing blocking rules with `ctl:ruleRemoveById`, `SecRuleRemoveById`, and so on is left to the operator's judgment and is not refused. For the file in which to put exclusions, see section 4.5.
- By default, CRS 4.25.3 allows `application/<name>+json` bodies. It blocks the `+xml` types other than `application/soap+xml`. To accept them, add their types to the accepted types in `crs-setup.conf` before the import.

For the other constraints, see "Settings and Rules Added by the Inspector" and "Operator Responsibilities" in Appendix A (Operator Reference).

### Making a Generation from a Base Generation

With `--base <fingerprint>`, you can make a new generation from a generation in the rules store, the base. Use it to change only a part of a generation without collecting every rule file again. The base itself does not change, and it can be any generation of the store, chosen or not, and of either engine. You can see its fingerprint with `rules list`.

- A file that you do not name is the file of the base as the rules store has it. The CRS is not read from the host again, so the version of the CRS does not change.
- `--base` cannot be given together with `--rules`, `--data`, or `--rules-before`.
- Without `--engine`, the generation has the engine of the base. If you give another engine, the files that you did not change are also checked by the rules of that engine, so the trial can fail (see section 4.7).
- The files of a generation can be read through the admin API (`GET /api/generations/<fingerprint>/file`, operator or above), and the Rule generations screen shows them to an operator or above. The commands cannot read them.

There are two kinds, and with both, only a rule set that passes the trial becomes a generation.

- An edit has no `--crs`. It replaces, adds, or removes files of the base.
  - `--put <path>=<file>`: puts the content of `<file>` into the rule set as `<path>`. `<path>` is a rule file `rules/<name>`, or `crs/crs-setup.conf`, which the base must have. If the base has a file with the same name, it is replaced.
  - `--remove <path>`: takes the rule file `rules/<name>` out of the rule set.
  - `--load <path>`: gives the whole loading order, one `--load` for each file that is loaded, in the order of loading.
  - `--routes`, `--detect-only`, and `--block`: change the routes and the mode. What is left out stays as the base has it.
- An upgrade of the CRS has `--crs`. It takes the files of `crs/rules/` from the new CRS directory and leaves everything else as the base has it. The operator rule files and their places in the loading order, `crs/crs-setup.conf`, the mode, and the routes do not change.
  - `--crs-off` names the `.conf` files of the new CRS that are not loaded. A file that the base did not load is loaded unless `--crs-off` names it.
  - The `crs-setup.conf` of the new CRS is not taken, and the one of the base stays. If the files differ, the command says so on standard error after the generation is made.
  - `--put`, `--remove`, `--load`, `--routes`, `--detect-only`, and `--block` cannot be given with it. Make that change in a second import.

In an edit, whether a file that is put gets loaded depends on its name. If the base has a file with the same name, replacing it does not change its place in the loading order. A file with a name that the base does not have goes into the rule set but is not loaded unless `--load` gives the whole loading order. To add such a file, put it into the loading order of the base and give the whole order with `--load`. You can see the loading order of the base in `load` in the details of the generation (`GET /api/generations/<fingerprint>` of the admin API, or the Rule generations screen; see "Generation Operations" in Appendix B (Admin Reference)). The commands do not show the loading order.

The following example upgrades the CRS of the base to the one in a new CRS directory.

```bash
sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --base <fingerprint> --crs <crs-dir>
```

For the details, such as the form of the loading order and the bases that an upgrade of the CRS refuses, see "Making a Generation from Another Generation" in Appendix A (Operator Reference). The admin API does the same with `base` and the other keys in the body of `POST /api/generations` (see "Import" in Appendix B (Admin Reference)).

### Editing Rules on the Admin Screens

The admin screens make a generation from a base generation too, for an operator or above. You start from the details of the base on the Rule generations screen, not from the Rule import screen. You can also start from "Create an exclusion" on the Possible false positives screen (see "Making an Exclusion from a Possible False Positive" in section 4.5).

- To edit, press "Create a draft from this generation". The Edit rules screen shows the files by the place where they are loaded. Change, add, and delete rule files, change where and in what order they are loaded (a file that you add goes to the place that you choose, so you do not write the loading order yourself), and turn the CRS rule files on and off. Check what the draft changes under "Changes", and press "Run the trial and save". As with the command, a generation is made only if the trial passes. The base can be any generation, chosen or not. When it is not the chosen one, the screen warns that the new generation does not have what was changed in the chosen one. The draft exists only in the memory of the page, so it is lost when you log out, when the session ends, and when you close the tab.
- To upgrade the CRS, press "Upgrade the CRS". The files of `crs/rules/` are taken from the CRS in `admin.crs_dir` on the host, and the confirmation lets you choose the CRS rule files to turn off. The `crs-setup.conf` of the base stays, as with the command.

In both cases the new generation is not chosen. For the files that cannot be edited on the screen, the confirmation, and the other rules, see "Edit rules screen" under "Admin Screens" in Appendix B (Admin Reference).

## 4.3 Listing, Choosing, Deactivating, and Removing Generations

```text
tukuyomi-proxy rules activate <config> <fingerprint>
tukuyomi-proxy rules deactivate <config> <engine>
tukuyomi-proxy rules remove <config> <fingerprint>
tukuyomi-proxy rules list <config>
```

- `list` lists the generations. Each line shows the fingerprint, the creation time, the mode (`block` or `detect`), and the engine (`coraza` or `modsecurity`). The chosen generation has the `current` marker. If generations are chosen for two engines, the marker is on two lines.
- `activate` chooses a generation. Each engine has one chosen generation. `<fingerprint> current` is written to standard output. If the generation's engine cannot be used, the command refuses and chooses nothing (exit 2).
- `deactivate` removes the choice for that engine and writes `<fingerprint> deactivated` to standard output (see section 4.9).
- `remove` deletes a generation that is not chosen for any engine and is not used by any proxy. A generation in use cannot be deleted.

## 4.4 Switching Generations with SIGUSR1

To make the running proxy use the generation chosen with `rules activate`, send SIGUSR1. Send it only to the proxy's main process, as described in section 3.7.

- The proxy switches the engines whose chosen generation differs from the running one, one at a time. The default engine goes first, and the others follow in order of name.
- To switch, the proxy first starts a new inspection kernel and inspector process with the chosen generation. When the new one is ready, the proxy sends new requests for that engine to it. The old one finishes inspecting the requests it holds and then stops.
- If the new one fails to start or does not become ready, the switch fails. The log gets a `reload: generation <fingerprint> failed to start: <reason>` line, and the old one keeps inspecting as before.
- An engine that has a chosen generation and is not running yet starts in the same switch. For an engine whose chosen generation is the same as the running generation, the proxy writes a `reload: generation <fingerprint> is already running` line and goes on to the next engine.
- A SIGUSR1 received during a switch only writes a `reload: a switch is in progress, ignored` line. During a switch, that engine has one extra inspector process.
- SIGHUP (configuration reload) does not touch the rule generations and does not read the rules store. Generations are switched by SIGUSR1.

For the detailed behavior, see "SIGUSR1 (Generation Switch)" in Appendix A (Operator Reference).

## 4.5 From Detect-Only Mode to Block Mode

We recommend running in detect-only mode first. Check for false positives and add exclusions, and then move to a generation in block mode. The flow is as follows.

1. Import a detect-only generation with `--detect-only`. The command is the first example in section 4.2.
2. Choose it with `rules activate <config> <fingerprint>`, and switch with SIGUSR1.
3. A detect-only generation also lets through the requests that a rule of the operator would have blocked. For such a request, the request log shows `class` as `forwarded` and `reason` as `detected by a rule`; `rule` holds the ID of the rule that would have blocked it, and `rules` holds the IDs of the other rules that matched (for logs, see Chapter 7). If you turn on the WAF detection headers for the host that you check, you can also check the rule IDs in `X-WAF-RuleIDs` of the response (see section 6.7).
4. Check in the log which rule caused the false positive. With the CRS, `rule` holds a rule such as 949110 that decides to block from the total score, and the rules that caused it are in `rules`. When a `deny` rule that you wrote blocks a request, that rule is in `rule` (see section 7.2 for both). The "Rule ID" column in the list of the Access log screen shows `rule`, so look at `rules` in "All fields" or "JSON" in the details. When you find a false positive, write an exclusion for that rule (see "Adding Rule Exclusions" below). The Possible false positives screen summarizes `rule` and `rules` together, with a row for each rule, and you can make an exclusion from it too (see "Making an Exclusion from a Possible False Positive" below).
5. Import a generation in block mode again, with the files that hold the exclusions and without `--detect-only`. Choose it with `rules activate` and switch with SIGUSR1. On the admin screens, import it on the Rule import screen, or make it from the detect-only generation on the Edit rules screen (see "Changing Exclusions from a Base Generation" below). You can also make an exclusion from a possible false positive and add it to the draft in Edit rules.

A detect-only generation and a generation in block mode use the same rule files and differ only in whether they block. Note the following:

- Rules 4000001 to 4000003, and rule 4000005 for a multipart body that applications can read in different ways (see "Multipart Bodies" in Appendix A), block even in detect-only mode with either engine. In a Coraza generation, rule 4000004 also blocks errors in the inspected part of a cut XML body.
- A Coraza detect-only generation adds marker rules (IDs 4000010 and 4000011) before and after the rules. If an operator rule removes or skips them, the request is treated as one that could not be inspected and gets 503. It is never silently blocked or passed through. A ModSecurity generation does not add marker rules.
- An upstream whose engine has a detect-only chosen generation does not block a request that matches a rule of the operator. The rules that the inspector process adds (4000001 to 4000003 and 4000005, and 4000004 in a Coraza generation) block even in a detect-only generation. At start, reload, and `config check`, the proxy writes an `upstream <name>: engine <engine>, mode detect` line for each such upstream (the line starts with `start:`, `reload:`, or `config check:`). This line shows which upstreams do not block.

### Making an Exclusion from a Possible False Positive

When the configuration has `records` (see Chapter 7), the Possible false positives screen in the Logs menu of the admin screens summarizes the access log. It covers the requests that a rule blocked and the requests that a rule would have blocked in detect-only mode. From a row of the summary, you can make a file that holds an exclusion and add it to the draft in Edit rules. A viewer or above can see the screen, and an operator or above can make exclusions (for roles, see section 5.5).

1. Open Possible false positives in the Logs menu. You can filter by engine, generation, and time. "Requests", "Client IPs", and "First and last" show how often it happens; they are not evidence of a false positive. Open "View latest log entry" in the row that interests you, ask the user what they did, and decide whether the request is a legitimate one.
2. Press "Create an exclusion" in the row that you want to exclude. When, for example, the generation of the log is not the chosen generation, the button is not shown, and the row says why. Under "What to exclude", choose "Entire rule" or "Argument values by name". "Entire rule" removes the inspection of that rule for that host, path, and method. To narrow it, choose "Argument values by name", which removes only the inspection of the values of one argument (in the query, the form data, or a JSON body), and enter the argument's name under "Argument name". The log does not record the name, so reproduce the request to find it. Check the content of the file that the screen shows, and press "Add to draft".
3. The Edit rules screen opens. Check that the added file is under "Rules read before the CRS" (in a generation that loads no CRS rule file, at the end of "Rules (load order)"). Check "Changes". A draft made from a detect-only generation stays detect-only. To make a generation in block mode, clear "Detect only (do not block)" under "Mode". Then press "Run the trial and save". A new generation is made, but it is not chosen. The trial does not replay the original request, so you check whether the exclusion works in step 5 (you can also look before you save: see "Trying before you save" below).
4. When the save finishes, press "Open on the Rule generations screen" in the result to open the new generation, press "Switch to this generation", and continue in the confirmation that appears. If the generation is chosen but the proxy has not switched to it, press "Apply to the proxy" too.
5. Repeat the operation that was a false positive. In the log of the new request ID, check that the ID of the excluded rule is no longer in `rule` or `rules`, and that the upstream responded normally. On a `security` route (see section 7.4), the log of a request that was let through as usual is not written (see section 7.2). On such a route, check that the operation finished normally, and that no new log shows a rule judging the same operation (such as a blocked request).

**Trying before you save.** You can look at what an exclusion does before you save it. Press "Try this edit" in the panel of step 2, or on the Edit rules screen. The admin process inspects the same requests with the chosen generation and with the generation that the edit would make, and shows how they differ. It saves nothing and makes no generation. The log keeps only the host, the path, and the method of the request, so under "Content of the blocked request (optional)" you can paste the query, the headers, and the body of the blocked request (the values of `Cookie`, `Authorization`, `Proxy-Authorization`, and `X-API-Key` have fields that do not show what you type, and they are emptied after every try). The result tells whether the request passes after the edit and which rules still stop it. It also tries nine sample attacks (SQL injection, XSS, path traversal, a shell command, PHP code, a JNDI lookup, and a request to the address of a cloud metadata service) in the query, in a cookie, and in a form body, and lists the ones that the rules no longer stop after the edit, so that you notice an exclusion that is wider than you meant.

- "Passes" means that no rule stops the request with the content that you pasted. It does not promise that the real request passes: what the log does not keep, such as cookies and the body, and the access control that the proxy applies before the inspection, may differ. Check the real result in step 5 as before.
- The rules that add up the score (such as 949110) and the rules that the inspector keeps for itself are shown apart, with the reason. No exclusion can take them away, so look at the other rules that stop the request.
- If you open the admin screens through the proxy, add `/api/try` to the bypass routes, as you did `/api/generations` (see "Bypassing Inspection for the Import Route" in Appendix B (Admin Reference)), before you paste a request that has a cookie or a token. Without it, the proxy refuses a try whose pasted request holds text that looks like an attack, and the screen says so. If the route of the admin screens also copies the requests that the rules judged (the request capture), the copy of a refused try holds what you pasted.
- What you paste is held only in the fields of the screen. It is not stored in the browser or logged. The fields for the values of `Cookie` and the like are emptied when a try ends, and the other fields stay until you leave the screen, so that you can try again ("Clear what was pasted" empties them at once). If the mode changes with the edit (for example, you clear "Detect only"), the result says that the generation now blocks or now only detects, and it does not say that the samples are stopped as before.

To undo an exclusion, what you do depends on how far you got.

- Before saving, delete the added file in Edit rules. A file that you added is gone when you delete it, and "Revert" does not bring it back.
- After saving but before switching, the new generation is not used, so there is nothing to undo (see section 4.1).
- After switching, make a draft from the chosen generation, delete the file, save, and switch. To go back to the previous generation as a whole, use "Roll back" on the Switch history screen.

Note the following:

- Do not exclude an attack as a false positive. Exclude a rule only when you can reproduce the same result with a request from a legitimate user.
- Adding an exclusion does not change the mode (see step 3).
- An exclusion applies only to requests that have exactly the same host, path, and method. The query string makes no difference, so it also applies to requests that have a query.
- A rule that totals the score, such as 949110, does not get a row. Make the exclusion from the row of the rule that caused it.
- For the conditions under which an exclusion can be made, what it covers, and what it cannot do, see "Possible false positives screen" under "Admin Screens" in Appendix B (Admin Reference).

### Adding Rule Exclusions

Write the exclusions that avoid false positives in an operator rule file, and give the file to the import. The file to use depends on how the rule is removed.

- `ctl:ruleRemoveById`, which removes a rule while a request is inspected, goes in a file read before the CRS (`--rules-before`). Such a file runs before the CRS rules of the same phase, so it can also remove first-phase rules of the CRS (911100 and so on). In a file read after the CRS (`--rules`), it is too late for the first-phase rules of the CRS, and the exclusion works only for rules of later phases.
- `SecRuleRemoveById`, which removes a rule when the rules are loaded, goes in a file read after the CRS (`--rules`). After the CRS, it works with both Coraza and ModSecurity. Before the CRS, it works with ModSecurity and does not with Coraza. `SecRuleRemoveById` removes the rule in the whole generation, so you cannot limit it by host or path; to limit it, use `ctl:ruleRemoveById`. The exclusions that you make from a possible false positive also use `ctl`.

The following example removes rule 911100 of the CRS (a request method that the policy does not allow), a first-phase rule, only for requests whose path starts with `/legacy/`. Write this rule in `before-crs.conf`.

```text
SecRule REQUEST_URI "@beginsWith /legacy/" \
    "id:1000201,phase:1,pass,nolog,ctl:ruleRemoveById=911100"
```

Give the file with `--rules-before` and import a generation in block mode.

```bash
sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --crs /var/lib/tukuyomi-core/crs-4.25.3 --rules-before before-crs.conf
```

- Give the rule an ID that no other rule uses. Do not use 4001001 to 4001999 in a rule that you write by hand: the exclusions that the Possible false positives screen makes use those IDs.
- The same goes for a `setvar` that sets a value the CRS reads in the first phase (the paranoia level for a path, for example): put it in a file read before the CRS, because it is too late in a file read after the CRS.
- Give the files read before the CRS with `--rules-before` of the command, with `rules_before` of the admin API (see "Import" in Appendix B (Admin Reference)), or in the field "Rules read before the CRS" of the Rule import screen, which needs the CRS. To put them into a generation that already exists, use the Edit rules screen (see "Changing Exclusions from a Base Generation" below).

For the constraints on the rules read before the CRS, see "Rules Read Before the CRS" in Appendix A (Operator Reference).

### Changing Exclusions from a Base Generation

To change exclusions, you can make the new generation from a generation in the rules store, such as the chosen one, without collecting every file again (see "Making a Generation from a Base Generation" in section 4.2). `--put` replaces the rule file that holds the exclusions.

```bash
sudo -u tukuyomi /opt/tukuyomi-core/bin/tukuyomi-proxy rules import /etc/tukuyomi-core/config.json --base <fingerprint> --put rules/before-crs.conf=before-crs.conf
```

- `rules/before-crs.conf` is the path inside the generation. The name is the name of the file you gave to `--rules-before` or `--rules` in the earlier import, without its directory. Replacing a file with the same name keeps its place in the loading order. To add a new file for exclusions, give the whole loading order with `--load` as well (see section 4.2).
- The mode stays that of the base. To change a detect-only generation into one in block mode, add `--block`. To change a generation in block mode into a detect-only one, add `--detect-only`.
- If the replacement does not change the content, `<fingerprint> already exists` is written and no generation is added.
- As with any other generation, the new one is not used until you choose it and switch with SIGUSR1 (see section 4.1).

On the admin screens, the Edit rules screen does the same: create a draft of the base generation, change or add the file that holds the exclusions under "Rules read before the CRS" or "Rules read after the CRS", and press "Run the trial and save" (see "Editing Rules on the Admin Screens" in section 4.2). To change a detect-only generation into one in block mode at the same time, clear "Detect only (do not block)".

If there were no false positives and no exclusions are needed, you can make a generation in block mode from the detect-only generation without changing any file (`--base <fingerprint> --block`).

## 4.6 Bypass Routes

A bypass route forwards requests for the given `host` and `path` to the upstream without inspection. Write the routes in the file passed to `rules import --routes <file>`. The file is a JSON array of the following form:

```json
[
  {"host": "app.example.com", "path": "/api/uploads", "action": "bypass"}
]
```

- `host` is optional. Other setting keys are rejected. `action` can only be `bypass`.
- A request that matches a route is forwarded to the upstream without inspection. It does not take an inspection slot, so it passes even when inspection is busy or the inspector process is stopped. The proxy still makes its own checks (the header section and the body size limit) before forwarding.
- `path` cannot be only `/`, because that would remove inspection of all requests. `host` cannot contain a wildcard.
- Routes are part of the generation's manifest, and so of its fingerprint. When you make a generation with `--base`, the routes of the base are used as they are unless you give `--routes`, which replaces them. To remove all the routes, give a file that holds `[]`. An upgrade of the CRS cannot take `--routes`. A request is subject only to the routes in the running generation of the engine that inspects it.

For how `host` and `path` match, the limit on the number of routes, and how the upstream is chosen, see "Bypass Routes" in Appendix A (Operator Reference). Section 5.4 shows how to make paths of the admin screens bypass routes.

## 4.7 ModSecurity Generations

A generation created with `rules import --engine modsecurity` inspects requests with libmodsecurity (ModSecurity v3.0.19). The inspector process of this generation is a separate executable (`tukuyomi-inspector-modsecurity`), set in `kernel.engines.modsecurity.inspector` in the configuration. Hosts that do not use ModSecurity generations can omit this setting key.

To write it, add `engines` to `kernel` as follows (the other setting keys of `kernel` are left out):

```json
"kernel": {
  "inspector": "/opt/tukuyomi-core/bin/tukuyomi-inspector",
  "engines": {"modsecurity": {"inspector": "/opt/tukuyomi-core/bin/tukuyomi-inspector-modsecurity"}}
}
```

The import procedure, `--detect-only`, bypass routes, and the CRS import are the same as for Coraza generations. The trial for a ModSecurity generation uses only the three requests common to both engines (see section 4.2). The differences are as follows.

- Rule IDs 4000001 to 4000013 are reserved for the inspector process. If an operator rule uses one of them, the rule set of that generation cannot be built, whatever the mode. A ModSecurity generation does not inspect responses.
- Operator rules are accepted only in the fixed form that can be checked. A file with CR at the end of a line, a file that contains NUL, and a file that does not end with a newline are rejected. So is anything not in the fixed form, anything that breaks the limits on directives and actions, and anything that contains an operator or variable that cannot be used. In each case the inspector process does not start (exit 11) and the import fails. The reason and the name of the rule file appear in the `rules import: the inspector said:` line on standard error. Even syntax that ModSecurity can read is rejected unless it is in the fixed form that can be checked, so a harmless rule may be rejected.
- A ModSecurity generation cannot inspect XML bodies. On an inspected route it refuses a nonempty XML body with 415 (see section 4.10).
- The same rules and requests can give different results. For example, only a Coraza generation blocks a multipart body with more than 100 files. A multipart body with an empty boundary is treated as uninspectable in a ModSecurity generation and gets 503.

For the details of the accepted form and the differences from Coraza generations, see "ModSecurity Generations" in Appendix A (Operator Reference). To build the inspector process from source, see "ModSecurity Inspector" in Build and Deployment (`docs/build/binary-deployment.md`) in the repository documentation.

## 4.8 Choosing the Inspection Engine

### The `engine` of an Upstream

You can choose the inspection engine for each upstream: set the upstream's `engine` to `coraza` or `modsecurity`. To write `modsecurity`, `kernel.engines` in the configuration needs an inspector process, as described in section 4.7. Without one, the configuration is rejected with `kernel.engines has no inspector for the engine of an upstream`.

```json
"upstreams": {
  "app": {
    "servers": [
      {"address": "127.0.0.1:8080", "weight": 1, "max_fails": 0, "fail_timeout_ms": 10000, "backup": false}
    ],
    "engine": "modsecurity"
  }
}
```

- An upstream that omits `engine` is inspected by the default engine (`kernel.default_engine`; `coraza` if it is not written). The engine used when `rules import` is run without `--engine` is also the default engine.
- A request is inspected by the engine of the upstream it goes to. Only the inspection kernel of that engine is used, and the request is never sent to another engine. If that inspection kernel is unavailable, the proxy responds with 503.
- If upstreams that have a server at the same address use different engines, the configuration is rejected (`two upstreams with a server at the same address have different engines`). If that were allowed, a client could choose the `Host` to reach that server through the upstream with the weakest engine or mode. The operator must give the same engine to upstreams that reach the same server under different names.
- For the form of the setting keys and the values that are rejected, see "`forward`" and "`kernel`" in Appendix A (Operator Reference).

### Engines to Start

The proxy starts every engine that has a chosen generation and an inspector process in the configuration. The default engine starts first, and the others follow in order of name. An engine that no upstream uses starts as well.

- The default engine and the engines that upstreams use need a chosen generation. Without one, both start and `config check` are refused with `rules store refused: no generation is chosen`.
- If the default engine has no chosen generation but another engine has one, the configuration is refused with `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` (exit 1). To start with ModSecurity only, set `kernel.default_engine` in the configuration to `modsecurity` and choose a ModSecurity generation.
- An engine that has started does not stop until the proxy stops, even when you run `rules deactivate`. If its inspection kernel fails, the whole proxy stops, even for an engine that no upstream uses and that is not the default engine (`stop: the kernel failed, engine <engine>: <reason>`, exit 1).
- For a guide to memory use, see "Choosing the Inspection Engine" in Appendix A (Operator Reference).

### Steps to Change the Default Engine

Changing the default engine also changes the inspection engine of the upstreams that omit `engine`, so for an upstream you do not want to change, first write its current engine in `engine`. `kernel` cannot change while running, so change `kernel.default_engine` by restarting the proxy.

The following example shows the steps to change the default engine from `coraza` to `modsecurity` in a configuration with `managed`. Run the commands as the same OS user as the service.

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

- Create the generation for the new default engine with the first `rules import`. Put the CRS tuning for the admin Host and the bypass route for the import route into that generation as well (see "CRS Tuning for the Admin Host" and "Bypassing Inspection for the Import Route" in Appendix B (Admin Reference)).
- Choose that generation before you write `kernel.default_engine`. As long as you do not send SIGUSR1, that engine does not start and the proxy keeps running.
- If you write `kernel.default_engine` and run `config check` before you choose the generation, the configuration is refused with `rules store refused: no generation is chosen for kernel.default_engine, but one is chosen for another engine` (exit 1). Start is refused with the same message.
- Even if `config check` says `accepted`, SIGHUP to the running proxy is refused with `reload: configuration refused: kernel cannot change while running`. Restart to make the change. The admin process also reads `kernel.default_engine` from the configuration file, so restart it together with the proxy.
- After the restart, the `start: rules engine` line of the default engine comes first. Requests to the admin route are inspected by the new default engine. Requests to an upstream that has `engine` are inspected by the engine written there. The `engine` field of the request log shows which engine inspected a request.

## 4.9 Chosen Generation per Engine

The rules store holds one chosen generation for each engine. The files are `current.coraza` and `current.modsecurity`. `rules activate` writes `current.<engine>` for the engine of the chosen generation. Even if the write stops halfway, half-written content is never read.

- A `current` written by an earlier version is read as the chosen generation of the same engine. Once you choose with this version, however, the earlier version can no longer read the chosen generation of that engine (see section 9.4 and "Version Updates" in Appendix A (Operator Reference)).
- If, for the same engine, both `current` and `current.<engine>` exist and point to different generations, they are rejected with `the current generation records of the engine disagree`. `rules list`, `config check`, start, and SIGUSR1 all behave the same way. Choosing a generation for that engine again with `rules activate` brings it back to normal.

`rules deactivate <config> <engine>` removes the choice for that engine.

- An engine whose choice was removed does not start from the next restart. The running proxy does not stop the inspection kernel of an engine that has started, so that engine keeps running until you restart the proxy. A SIGUSR1 before the restart writes a `reload: rules store refused: no generation is chosen` line.
- If that engine is the default engine or is used by any upstream, the command writes a `rules deactivate: the configuration uses the engine` line and refuses (exit 1). If that engine has no chosen generation, the command refuses with a `rules deactivate: no generation is chosen` line (exit 1).

### Adding an Upstream for an Engine That Is Not Running

An engine can have a chosen generation and still not be running, for example when no ModSecurity generation was chosen at start. A configuration reload does not start inspector processes, and it refuses an upstream whose engine is not running, so the order of the steps matters when you write such an engine in an upstream.

The following example adds a ModSecurity upstream `mod` to a proxy that has only Coraza running. The configuration has `managed`.

1. Choose the ModSecurity generation with `rules activate`. Do not send SIGUSR1 yet.
2. Use `managed activate` to select a version that has the upstream `mod`. `managed activate` refuses, and selects nothing, when an engine used by an upstream of the version has no chosen generation, so do step 1 first.
3. Send SIGUSR1 to start ModSecurity.
4. Send SIGHUP (`systemctl reload`) to reload the configuration. The log gets a `reload: configuration replaced <sha256> managed <version>` line.

If you send SIGHUP before step 3, ModSecurity is not running, so the reload is refused with `reload: configuration refused: the engine of an upstream is not ready (upstream mod)`. The proxy keeps running with the previous configuration, and the `refused` count of `tukuyomi_config_reloads_total` goes up by 1.

## 4.10 Protecting an Application That Receives XML

A Coraza generation also inspects XML bodies. A request with an XML body that passes the inspection is forwarded to the upstream. On an inspected route, only a Coraza generation can inspect a nonempty XML body; a route to a ModSecurity generation refuses such a body with 415 (see section 4.7). A bypass route forwards an XML body without inspection for either engine.

- **Accepted types**: `application/xml`, `text/xml`, and `application/<name>+xml`. `<name>` is 1 to 122 bytes that start with an ASCII letter or digit, and a name that starts with `json` or `x-www-form-urlencoded` is not treated as XML. Other types, such as `image/svg+xml`, get 415 on an inspected route. In block mode, the default CRS configuration blocks the `+xml` types except `application/soap+xml`. As for `+json` types, add the types you use to `tx.allowed_request_content_type` in `crs-setup.conf` before the import (see section 4.2).
- **What rules can see**: the text of an element is read with `XML:/*`, and the value of an attribute with `XML://@*`. Rules do not see the element and attribute names of a complete tag, or the contents of comments and processing instructions. A tag that is cut off by the limit on the inspected length is added as it is to the values of `XML:/*`, and its attributes do not appear in `XML://@*`. Text, CDATA, and character references in one element become one value, so the values are separated differently from Coraza's standard XML processor, and the result of an exact match can differ (`<a>ad<!-- x -->min</a>` matches `@streq admin`).
- **XML that is refused**: the inspector process blocks the following as errors.
  - A declaration such as `<!DOCTYPE`, and an entity other than the five predefined ones (`&lt;`, `&gt;`, `&amp;`, `&apos;`, and `&quot;`)
  - Invalid UTF-8 byte sequences, and an XML declaration or a `charset` in `Content-Type` that specifies an encoding other than UTF-8
  - More than 64 levels of nested elements, more than 1000 text values, or more than 1000 attribute values
  - XML that is not well formed, such as a tag that is not closed or two root elements

  Rule 4000001 blocks a body that was not cut, and rule 4000004 blocks a cut body, even in a detect-only generation. Rule 4000001 normally returns 403, or the `status` of the `SecDefaultAction` for phase 2 if one is set. Rule 4000004 returns 403. If another rule has already blocked the request, its decision stands.
- **Long bodies**: for an uncompressed body longer than `proxy.inspect_body`, the proxy inspects the first `proxy.inspect_body` bytes. After it allows the request, it forwards the rest without inspection, subject to the body size limit. XML that ends in the middle of the inspected part is not an error by itself. A gzip body gets 413 unless both its compressed and its decompressed length fit within the limit (see "Request Body Limits and Inspected Length" in Appendix A (Operator Reference)).

Most CRS rules read the text of the elements of an XML body (`XML:/*`). In CRS 4.25.3, rule 900510 in `crs-setup.conf` has the rules for XSS, SQL injection, command execution, and so on read the values of attributes (`XML://@*`) as well. The rule is on in the `crs-setup.conf` that `scripts/fetch-crs.sh` makes. For an application that takes XML with HTML or scripts in its attributes, this can give false positives, so check with a detect-only generation. With the rule off, the inspection of every request takes longer, not only of those with XML.

A generation made by an upgrade of the CRS uses the `crs-setup.conf` of its base, so add this rule after an upgrade from 4.23.0 (see section 9.4). To protect the values of attributes in a generation without the CRS, add an operator rule. The following example blocks `<script` in the value of an attribute. To read the text of elements too, change `XML://@*` to `XML:/*|XML://@*`.

```text
SecRule XML://@* "@rx (?i)<script" "id:100001,phase:2,deny,status:403,msg:'script in an XML attribute'"
```

In block mode, this rule matches the attribute value in `<a b="&lt;script&gt;"/>` and blocks the request with 403. In detect-only mode, a match with this rule is recorded as a detection.

If you do not want to receive XML, add a rule that refuses the `Content-Type` to a Coraza generation in block mode. The following rule blocks a request whose `Content-Type` is an XML type with 415, before the inspector process parses the XML. By then the proxy has finished reading the part of the body to inspect. The rule also matches an empty body of such a type. The log records the request as `blocked`, and the response includes the `block_response` body if configured (see section 6.8). In a detect-only generation, a match does not refuse the request.

```text
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*(?:text/xml|application/(?:[a-z0-9][a-z0-9.-]*\+)?xml)\s*(?:;|$)" "id:100020,phase:1,deny,status:415,msg:'XML bodies are not accepted'"
```

This rule also blocks the XML request of the trial, so the import needs `--accept-block`. For the procedure and the precautions, see "Accepting a Block in the Trial" in section 4.2.

When importing from files, write either rule in a file that you give with `--rules`. When making a generation from a base generation, edit or add a file in the loading order as described in section 4.2.

For the detailed rules on the types and on the values that rules can see, see "Inspection of XML Bodies" in Appendix A (Operator Reference).

## 4.11 Protecting an API with Its OpenAPI Document

If an application has an OpenAPI document (3.0 or 3.1, in JSON), `tukuyomi-proxy rules openapi` can make rules from it. They ask that a request is for a path of the document, uses a method that the path has, has parameters of their types, has a body only where the document has one, and, with Coraza, that a JSON body follows its schema. The command writes rule files and nothing else: it does not read the configuration file and it does not touch the rules store. You import the files as you import any rules, so the steps of sections 4.2 to 4.5 apply, and you can go back to an earlier generation. The proxy reads nothing of the document. The details, the limits, and every message are in "Protecting an API with an OpenAPI Document" in Appendix A (Operator Reference).

The rules only detect until you ask them to block, and they check only the requests for the hosts and the path prefix that you name. A request to another host or another path is not touched.

The example is an API that is served at `https://api.example.com/api/v1/`. The document `pets.json` has `GET` and `POST` on `/pets`, and `GET` and `DELETE` on `/pets/{id}`, where `id` is an integer from 1 and `limit` of `GET /pets` is an integer from 1 to 100.

1. **Make the files.**

   ```text
   $ tukuyomi-proxy rules openapi pets.json --host api.example.com --prefix /api/v1 --out oas
   rules openapi: 4 operations, 36 rules, 1 schema file, 0 not checked
   oas/openapi-api-coraza.conf
   oas/openapi-api-1.json
   # The first time (fill in <config> and <crs>, and add the --rules, --data and other options that you use):
   tukuyomi-proxy rules import <config> --crs <crs> --rules-before oas/openapi-api-coraza.conf --data oas/openapi-api-1.json
   # The next time, ...
   ```

   Use `--engine modsecurity` for a ModSecurity generation. It has no schema file, and the content of the bodies is not checked. If the document declares something that no rule checks, the command writes what it is and stops (see "What the Command Refuses" in the reference). Change the document, or give `--allow-unenforced`.
2. **Import, choose, and switch.** Run the line that the command wrote with your `<config>` and `<crs>`, then `rules activate` and SIGUSR1 (sections 4.2 to 4.4). Add your other rules and `--detect-only` as you do for any rule set.
3. **Watch the log.** The rules detect, so a request that fails a check is let through, and the number of the check is in `rules` of the log line:

   ```text
   {"type":"request","method":"GET","host":"api.example.com","path":"/api/v1/pets","class":"forwarded","status":200,"reason":"forwarded","rules":[60106],"mode":"block","engine":"coraza", ...}
   ```

   Look 60106 up in `oas/openapi-api.table.json`: `GET /pets`, `query limit: the value is not of its type` (the request had `limit=abc`). The same file says that 60005 is a path that is not in the document, and 60118 a value of `id` below the minimum. The table is also in the report, `oas/openapi-api-coraza.report.txt`.
4. **Fix what the log shows.** A line that you did not expect is a mistake in the document, a request that the application accepts and the document does not allow, or a client that is wrong. Change the document or the application, run the command again with the same `--out`, and import the new files from the generation that you have, as in the second line of step 1:

   ```text
   tukuyomi-proxy rules import <config> --base <fingerprint> --put rules/openapi-api-coraza.conf=oas/openapi-api-coraza.conf --put rules/openapi-api-1.json=oas/openapi-api-1.json
   ```

   The table keeps the numbers: the same check has the same number in the next run. Keep `openapi-api.table.json` with the document.
5. **Go to blocking.** When the log is quiet, run the command with `--block` and import as in step 4. A request that fails a check now gets 404 (a path that is not in the document), 405 (a method), 400 (a parameter or a body), or 415 (a media type), and the log line has `class` `blocked` and the number in `rule`.
6. **Go back.** Choose the earlier generation with `rules activate` and send SIGUSR1.

Points to watch:

- **List every `Host` of the API** with `--host`. A request with another `Host` is not checked, also when the default upstream sends it to the same application. `*.example.com` stands for one label or more, so `a.b.example.com` is named too, and `example.com` is not.
- **A path that can be read in more than one way is 404 inside the prefix**, such as `//`, `/../`, `;` and an escaped `/`. The prefix is matched in any case, and also after `//`, `/./` and `/../` are resolved, so that a request cannot enter the API by such a spelling. Pages outside the prefix are not touched.
- **The rules add the methods of the document to the methods that the CRS allows** (rule 911100), for the declared operation only. `PUT`, `PATCH`, and `DELETE` then pass the CRS where the document has them.
- **A length is counted in bytes.** For a value that has no character outside ASCII the count is exact. For other text, `maxLength` allows four bytes for a character, so a limit of 10 lets through 5 Japanese letters, and the report has a note for it.
- **An integer** is taken as far as its `format` (`int32`, `int64`) allows, or up to 40 digits without one. With `minimum` or `maximum`, a number of 19 digits or more is decided by its sign.
- **A `pattern` in which two repeats next to each other can take the same characters** (`[a-z]*[a-z]*`) is declared and not checked, because a long value would take the inspector a long time. Write one repeat, or put a character between them. A `pattern` that does not begin with `^` and has a repeat without an end is declared and not checked in the same way: write `^...$`.
- **A document that needs more than 9999 numbers** (500 operations with 8 parameters each) is split into parts that have their own host or prefix, and each part is run with its own `--name` and `--id-base`.
- **The check of a JSON body is for Coraza and for bodies that were not cut.** A body longer than `proxy.inspect_body` is let through without the check of its schema.
- **The cost**: with 500 operations, every request that the engine inspects takes 1 to 2 ms of CPU more with Coraza, also a request outside the prefix. Fewer operations cost less.
- **A document in YAML** must be made JSON with another tool first.

## 4.12 Operational Notes

To close the chapter, here are the points to watch when you manage rule sets and generations.

- **A generation needs three operations before it is in use**: import, choice, and switch (SIGUSR1). The commands alone do not change the running proxy.
- **Start with `--detect-only`**: check for false positives, then import a generation in block mode again. Rules 4000001 to 4000003 and 4000005 block even in a detect-only generation (and rule 4000004 in a Coraza generation).
- **The file for an exclusion depends on how the rule is removed**: put `ctl:ruleRemoveById`, which removes a rule while a request is inspected, in the rules read before the CRS, and `SecRuleRemoveById`, which removes a rule when the rules are loaded, in the rules read after the CRS (see section 4.5).
- **Only Coraza generations inspect XML bodies**: the CRS rules read the values of attributes only with rule 900510 in `crs-setup.conf` (see section 4.10).
- **Passing the trial does not mean that the rules are correct**: the trial shows only that the inspector process starts with the rule set and can inspect the fixed requests. With `--accept-block`, it passes even if a trial request is blocked (see section 4.2).
- **The `path` of a bypass route cannot be only `/`**: that would remove inspection of all requests. For the engine that inspects requests to the admin screens, keep the same route for the admin screens in every generation.
- **`rules deactivate` does not stop an engine of the running proxy**: restart to stop it.
- **Order for adding an upstream for an engine that is not running**: start the engine with SIGUSR1, then send SIGHUP.
- **Failure of an engine that is not used**: if its inspection kernel fails, the whole proxy stops, even when no upstream uses the engine.
- **Changing `kernel.default_engine` needs a restart**: SIGHUP is refused.

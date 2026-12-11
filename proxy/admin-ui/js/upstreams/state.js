// The screen of the state of the upstreams: for each upstream of the configuration that the proxy is running, how it
// chooses a server, how many of its servers can be chosen now and how many requests are in progress; and, for one
// upstream, each of its servers: its address, weight (and the weight that overrides it), whether it is usable, draining,
// unhealthy (it fails the health check of its upstream) or excluded, how many failures are counted against its limit,
// and its requests in progress. The proxy gives the state and this screen reads it, with `GET /api/upstreams` and
// `GET /api/upstreams/<name>`, one page at a time (`#/upstream-state?page=1`, `#/upstream-state/<name>?page=1`; a page
// is from 0, as the API counts). It reads when it is opened, when the page changes and when the user presses Reload;
// nothing is polled. Each page is shown with the configuration that it was read from, and the pages are not joined: a
// page that is read again replaces the table and the configuration together. The names and the numbers of an answer
// are shown as text, as the API gives them.
//
// An operator or an owner can also, for each server of the table, drain it and stop draining it, override its weight
// and remove the override, and clear the marks of its failures (`POST /api/upstreams/<name>/drain`, `/weight` and
// `/clear`). A request names the server as the page showed it (its number and address) and the number of reloads of the
// configuration that the page was read from, so that the proxy refuses it when either has moved. A change that takes
// servers out of use asks first, and one that leaves the upstream no server that can be chosen says that every request
// to it then fails. After a change, whatever its end was, the same page is read again and the end is told above it. A
// screen is `{ id, title, least, route, mount }`; `mount(ctx, root, route)` draws into `root` and gives back `{ stop,
// show }`. Nothing runs when the module is loaded.

import { ApiError } from '../api.js';
import { badge, button, buttonClass, el, mount, notice, result } from '../dom.js';
import { formatNumber, lazy, t, w } from '../i18n.js';
import { canChange, confirmChange, fingerprintView, hashOf, kv, nextId, pageHead, panel, panelWith, restoreFocus, row, setBusy, textInput, timeView } from '../parts.js';
import { Table } from '../table.js';

/** The form of the name of an upstream, as the API takes it. */
const NAME = /^[A-Za-z0-9_-]{1,64}$/;
/** The form of a page in the address: 0 to 63 in digits with no leading zero. The API takes that form too, and `07` as well. */
const PAGE = /^(0|[1-9][0-9]?)$/;
const LAST_PAGE = 63;
/** The weight that a person types: 1 to 3 digits. The range is checked after. */
const WEIGHT = /^[0-9]{1,3}$/;
/** An IPv4 address with its port, the one form of address that is short enough to be kept whole in a table (a long IPv6 address may break). */
const IPV4 = /^[0-9.]{7,15}:[0-9]{1,5}$/;

/** The number that a field of an answer holds, or null when it is not a count. */
function count(value) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

/** A count as a number of the language; a dash when the answer holds none. */
function numberView(value) {
  const number = count(value);
  return number === null ? '—' : lazy(() => formatNumber(number));
}

const text = (value) => (typeof value === 'string' ? value : '');

// The words of each method of choosing a server. A word that is not here is shown as the API gave it.
const BALANCE = {
  round_robin: () => t('edit.balance.round_robin'),
  least_conn: () => t('edit.balance.least_conn'),
  hash: () => t('edit.balance.hash'),
};

function balanceName(balance) {
  return Object.hasOwn(BALANCE, balance) ? BALANCE[balance]() : String(balance);
}

/**
 * What an answer of the API comes to. `rows` is the key of the list that a good answer of the proxy holds (`upstreams`
 * or `entries`). The kind is `ready` (with the answer of the proxy, `proxy`), `unreachable` (the proxy cannot be
 * reached), `older` (it does not know the query, or its answer has no such list), or `busy` (it had no room to answer,
 * and `proxy` is `null`).
 */
export function readOf(answer, rows) {
  if (answer.reachable === false) return { kind: 'unreachable' };
  if (answer.older === true) return { kind: 'older' };
  const proxy = answer.proxy;
  if (proxy === null || typeof proxy !== 'object') return { kind: 'busy' };
  return Array.isArray(proxy[rows]) ? { kind: 'ready', proxy } : { kind: 'older' };
}

/**
 * What a server says of the health check of its upstream: null when the upstream has none (`health` is null); else
 * `down` (it failed the check and is not chosen), `unchecked` (it has not been checked yet), the seconds since its last
 * check (rounded down; null when there is none, or when the answer gives none) and the status code of that check. The
 * status code is given only when the result of the last check is `status` or `ok`: any other result got no status code,
 * and a code that the answer holds with it is not the code of that check.
 */
export function healthOf(entry) {
  const { health } = entry;
  if (health === null || typeof health !== 'object') return null;
  const ms = count(health.checked_ms);
  const status = health.reason === 'status' || health.reason === 'ok' ? count(health.status) : null;
  return {
    down: health.down === true,
    unchecked: health.checked_ms === null,
    seconds: ms === null ? null : Math.floor(ms / 1000),
    status: status !== null && status >= 100 && status <= 599 ? status : null,
  };
}

/**
 * The state of a server: `draining` (looked at first: a drained server is not used whatever else is true of it),
 * `unhealthy` (it failed its health check), `usable`, or `excluded`; null when the answer says none of them. A
 * `draining`, `unhealthy` or `excluded` server has the seconds that failures keep it out (rounded up, so that a time
 * that is left is never 0; 0 when there is none, or when the answer gives none).
 */
export function stateOf(entry) {
  const ms = count(entry.excluded_ms);
  const seconds = ms === null ? 0 : Math.ceil(ms / 1000);
  if (entry.drain === true) return { kind: 'draining', seconds };
  if (healthOf(entry)?.down === true) return { kind: 'unhealthy', seconds };
  if (entry.usable === true) return { kind: 'usable', seconds: 0 };
  if (entry.usable !== false) return null;
  return { kind: 'excluded', seconds };
}

/** The weight that overrides the one of the configuration, or null when the server has none. */
function overrideOf(entry) {
  const weight = count(entry.weight_override);
  return weight !== null && weight >= 1 ? weight : null;
}

/** The weight that a text holds: a whole number from 1 to 100 in digits; null for anything else (0 is not an override: draining is how a server is made to take no requests). */
export function parseWeight(value) {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!WEIGHT.test(text)) return null;
  const weight = Number(text);
  return weight >= 1 && weight <= 100 ? weight : null;
}

/**
 * What draining `entry` does to its upstream, from the servers of the page that was read (`servers` is the number of
 * servers of the upstream, null when the answer gave none): `last` when no other server can be chosen and the page holds
 * every server, so that every request to the upstream would then fail with 502; `unseen` when no other server of the
 * page can be chosen but the upstream has servers that the page does not show; `plain` otherwise, which includes a server
 * that is draining already. A server that failures keep out, or that its health check has marked unhealthy, counts like
 * any other: it comes back when its time is over or its check succeeds, but a drain does not, so draining it can leave
 * the upstream with none for good.
 */
export function drainLeaves(entries, entry, servers) {
  if (entry.drain === true) return 'plain';
  if (entries.some((other) => other !== entry && other.usable === true)) return 'plain';
  return servers !== null && entries.length === servers ? 'last' : 'unseen';
}

/**
 * How the failures of a server are shown, in an upstream that has `servers` servers: `off` when its `max_fails` is 0,
 * `count` with the failures and the limit (`alone` is true for the only server of its upstream whose failures have
 * reached the limit: it is not excluded), or `none` when the answer gives no number.
 */
export function failsOf(entry, servers) {
  const limit = count(entry.max_fails);
  const fails = count(entry.fails);
  if (limit === 0) return { kind: 'off' };
  if (limit === null || fails === null) return { kind: 'none' };
  return { kind: 'count', fails, limit, alone: servers === 1 && fails >= limit };
}

/** The sentence of a 503 that says that nothing was done: the proxy had no room for the order. */
const NOTHING_DONE = 'the proxy is busy';
/** The sentence of a 503 that does not say it: the audit log could not be written (nothing was done), or the answer did not come in time (the change may have been made). */
const UNSURE = 'unavailable';

/**
 * What the screen tells of the end of a change of a server, from the `{ body, error }` that the call gave and the
 * words `done` for a change that the proxy said it made: that it was made; that nothing was changed, because the
 * configuration or the server moved (409), or the proxy had no room (503); that the upstream is gone (404); that the
 * result is not known (no answer, an answer that does not say `done`, or a 503 that does not say that nothing was done:
 * the order may have been taken, and a 503 `unavailable` is one of them, with words of its own); or why it was refused.
 * The change is a value, not a step, so the operation can be repeated whatever the end was.
 */
export function changeView(done, { body, error }, describe) {
  const kind = error === null ? null : error instanceof ApiError ? error.kind : 'other';
  if (kind === null && body?.result === 'done') return notice('ok', done);
  if (kind === 'conflict' || (kind === 'unavailable' && error.sentence === NOTHING_DONE)) return result('warn', w('upstream_state.not_changed'), describe(error, { change: true }), w('upstream_state.reloaded'));
  if (kind === 'unavailable' && error.sentence === UNSURE) return result('warn', w('word.lost'), w('upstream_state.unavailable'), w('upstream_state.lost_next'));
  if (kind === null || kind === 'unknown' || kind === 'unavailable') return result('warn', w('word.lost'), w('upstream_state.lost'), w('upstream_state.lost_next'));
  if (error.status === 404) return notice('warn', w('upstream_state.gone'));
  return notice(kind === 'limited' ? 'warn' : 'bad', describe(error, { change: true }));
}

// What to show when there is no state to show: the tone and the words.
const NOTICES = {
  unreachable: () => notice('bad', w('status.unreachable')),
  older: () => notice('info', w('upstream_state.older')),
  busy: () => notice('warn', w('status.busy')),
};

const backLink = () => el('a', { class: buttonClass('quiet small'), href: hashOf('upstream-state') }, w('upstream_state.back'));

/** The name of an upstream as a link that opens its servers; a name that is not of the form of one is text. */
function groupLink(name) {
  if (typeof name !== 'string' || !NAME.test(name)) return text(name);
  return el('a', { class: 'tc-link tc-mono', href: hashOf('upstream-state', { id: name }) }, name);
}

/**
 * The line below the badges of a server that fails its health check: how long ago it was last checked and the status code
 * of that check, when the answer gives them; null when it gives no time. The line is two phrases, and it breaks between
 * them and not inside one (`tc-phrase`); the `wbr` is the place where it may break when the language has no space there.
 */
function unhealthyLine(health) {
  if (health.seconds === null) return null;
  const phrase = (words) => el('span', { class: 'tc-phrase' }, words);
  const checked = phrase(lazy(() => t('upstream_state.unhealthy_checked', { n: formatNumber(health.seconds) })));
  if (health.status === null) return el('div', { class: 'tc-muted tc-small' }, checked);
  return el('div', { class: 'tc-muted tc-small' }, checked, w('upstream_state.unhealthy_join'), el('wbr'), phrase(lazy(() => t('upstream_state.unhealthy_status', { status: health.status }))));
}

/**
 * The state of a server as badges, in the order that the state is looked at: a drained server says so first, then that
 * it fails its health check, then the time that failures keep it out, when there is one. A server of an upstream with a
 * health check that has not been checked yet says so after them. A server that fails its health check also has a line
 * of text below the badges, which can wrap: a badge does not.
 */
function stateBadge(entry) {
  const state = stateOf(entry);
  if (state === null) return '—';
  const health = healthOf(entry);
  const marks = [];
  if (state.kind === 'usable') marks.push(badge('ok', w('upstream_state.usable')));
  if (state.kind === 'draining') marks.push(badge('warn', w('upstream_state.draining')));
  if (health?.down === true) marks.push(badge('warn', w('upstream_state.unhealthy')));
  if (state.kind === 'excluded' || state.seconds > 0) {
    marks.push(badge('warn', state.seconds > 0 ? lazy(() => t('upstream_state.excluded_left', { n: formatNumber(state.seconds) })) : w('upstream_state.excluded')));
  }
  const note = health?.unchecked === true ? el('span', { class: 'tc-muted tc-small' }, w('upstream_state.unchecked')) : null;
  const badges = marks.length === 1 && note === null ? marks[0] : el('span', { class: 'tc-badges' }, marks, note);
  const line = health?.down === true ? unhealthyLine(health) : null;
  return line === null ? badges : [badges, line];
}

/** The weight of a server: the one of the configuration, and the one that overrides it when there is one (`2 (override 5)`). */
function weightView(entry) {
  const override = overrideOf(entry);
  const weight = count(entry.weight);
  if (override === null || weight === null) return numberView(entry.weight);
  return el('span', { class: 'tc-nobreak' }, lazy(() => t('upstream_state.weight_override', { weight: formatNumber(weight), override: formatNumber(override) })));
}

/** The failures of a server against its limit, with a line that says so when the only server of an upstream is not excluded. */
function failsView(entry, servers) {
  const fails = failsOf(entry, servers);
  if (fails.kind === 'off') return el('span', { class: 'tc-muted' }, w('upstream_state.fails_off'));
  if (fails.kind === 'none') return '—';
  return [lazy(() => `${formatNumber(fails.fails)} / ${formatNumber(fails.limit)}`), fails.alone ? el('div', { class: 'tc-muted tc-small' }, w('upstream_state.only_one')) : null];
}

/** The configuration that a page was read from: the configuration file, the managed version and the reloads that switched the configuration. */
function configPanel(proxy) {
  return panel(
    w('upstream_state.config'),
    [],
    kv(
      row(w('overview.config_sha'), fingerprintView(proxy.config)),
      row(w('managed.running'), fingerprintView(proxy.managed)),
      row(w('upstream_state.replaced'), numberView(proxy.replaced)),
    ),
    el('p', { class: 'tc-muted tc-small' }, w('upstream_state.config_note')),
  );
}

/** The path of the API for an upstream (the list when `name` is null) and a page. */
function pathOf(name, page) {
  return `/api/upstreams${name === null ? '' : `/${encodeURIComponent(name)}`}?page=${page}`;
}

/** The rows of an answer that are objects. */
const objects = (rows) => rows.filter((item) => item !== null && typeof item === 'object');

class StateScreen {
  constructor(ctx, root, route) {
    this.ctx = ctx;
    this.root = root;
    this.alive = true;
    this.reads = 0;
    this.route = route;
    this.loading = false;
    /** Whether the body holds an answer or a failure of a read already. */
    this.drawn = false;
    /** Gives the end of the read that an address started (see `step`), or is null. */
    this.arrived = null;
    /** Whether the user may change the servers: the table has a column of operations only then. */
    this.operator = canChange(ctx.user.role);
    /** A change of a server is on its way: the buttons of the table are turned off. */
    this.acting = false;
    /**
     * What the table of servers was read from: the upstream, how it chooses a server, its number of servers (null when
     * the answer gave none), the rows of the page and the number of reloads of the configuration that the page was read
     * from. A change names these, not what the address says now, for the address may have moved on while the page was
     * being read again.
     */
    this.shown = { group: '', balance: '', servers: null, rows: [], replaced: null };
    this.reload = button('', w('screen.reload'), () => {
      mount(this.results);
      this.load();
    });
    this.intro = el('p', { class: 'tc-intro' }, w('upstream_state.intro'));
    this.stamp = el('p', { class: 'tc-muted tc-small' });
    this.results = el('div', { class: 'tc-stack', 'aria-live': 'polite' });
    this.layer = el('div');
    this.body = el('div', { class: 'tc-stack tc-stack--wide' });
    const empty = { title: w('upstream_state.past'), hint: w('upstream_state.past_hint') };
    // The rows are in the order that the proxy gives them, and the pages hold a part of the rows: neither sorting nor
    // filtering would be of the whole list.
    const plain = { sortable: false };
    this.groupTable = new Table({
      caption: w('nav.upstream_state'),
      rowKey: (item, at) => String(at),
      empty,
      filter: false,
      dense: true,
      fold: true,
      columns: [
        { ...plain, key: 'name', label: w('col.name'), value: (item) => text(item.name), mono: true, long: true, cell: (item) => groupLink(item.name) },
        { ...plain, key: 'balance', label: w('edit.group.balance'), value: (item) => text(item.balance), cell: (item) => lazy(() => balanceName(item.balance)) },
        { ...plain, key: 'servers', label: w('edit.col.servers'), value: (item) => count(item.servers), num: true, cell: (item) => numberView(item.servers) },
        { ...plain, key: 'usable', label: w('upstream_state.col.usable'), value: (item) => count(item.usable), num: true, cell: (item) => numberView(item.usable) },
        { ...plain, key: 'in_progress', label: w('upstream_state.col.in_progress'), value: (item) => count(item.in_progress), num: true, cell: (item) => numberView(item.in_progress) },
      ],
    });
    this.serverTable = new Table({
      caption: w('nav.upstream_state'),
      rowKey: (item, at) => String(at),
      empty,
      filter: false,
      dense: true,
      fold: true,
      snug: true,
      columns: [
        { ...plain, key: 'index', label: w('upstream_state.col.no'), value: (item) => count(item.index), num: true, cell: (item) => String(count(item.index) ?? '—') },
        {
          ...plain,
          key: 'address',
          label: w('edit.server.address'),
          value: (item) => text(item.address),
          mono: true,
          long: true,
          cell: (item) => [IPV4.test(text(item.address)) ? el('span', { class: 'tc-nobreak' }, text(item.address)) : text(item.address), item.backup === true ? [' ', badge('muted', w('edit.server.backup'))] : null],
        },
        { ...plain, key: 'weight', label: w('edit.server.weight'), value: (item) => count(item.weight), num: true, cell: weightView },
        { ...plain, key: 'state', label: w('col.state'), value: (item) => text(stateOf(item)?.kind), cell: stateBadge },
        { ...plain, key: 'fails', label: w('upstream_state.col.fails'), value: (item) => count(item.fails), cell: (item) => failsView(item, this.shown.servers) },
        { ...plain, key: 'in_progress', label: w('upstream_state.col.in_progress'), value: (item) => count(item.in_progress), num: true, cell: (item) => numberView(item.in_progress) },
        ...(this.operator ? [{ ...plain, key: 'actions', label: w('col.actions'), value: () => '', filter: false, cell: (item) => this.actionsView(item) }] : []),
      ],
    });
    mount(root, pageHead(w('nav.upstream_state'), this.reload), this.intro, this.stamp, this.results, this.body, this.layer);
    this.show(route, true);
  }

  stop() {
    this.alive = false;
  }

  /**
   * The address changed inside the screen: the upstream and the page that it names are read. The focus goes to the
   * heading when another upstream, or the list, is shown.
   */
  show(route, first = false) {
    const moved = !first && route.id !== this.route.id;
    this.route = route;
    this.intro.hidden = route.id !== null;
    // What a change told is about the page that it changed.
    mount(this.results);
    this.load(moved);
  }

  /** The page of the address, from 0. */
  page() {
    return this.route.query.page === undefined ? 0 : Number(this.route.query.page);
  }

  /**
   * Goes to page `n` of what is shown by the address, so that the back button comes back to the page before. Gives the
   * promise of the read that the address starts, which the buttons of the pager wait for to put the focus back.
   */
  step(n) {
    const waiting = new Promise((resolve) => {
      this.arrived = resolve;
    });
    this.ctx.navigate(hashOf('upstream-state', { id: this.route.id, query: { page: n === 0 ? null : n } }));
    return waiting;
  }

  /**
   * The buttons of the pager for the page `at` of `pages`, with the number of the whole list (`total`: the rows of this
   * page are a part of it). A page past the last one goes back to the last.
   */
  edges(at, pages, total) {
    if (pages <= 1 && at === 0) return null;
    return {
      total: count(total) ?? undefined,
      before: at > 0 ? () => this.step(at >= pages ? pages - 1 : at - 1) : null,
      after: at < pages - 1 ? () => this.step(at + 1) : null,
      note: lazy(() => t('upstream_state.page', { page: formatNumber(at + 1), pages: formatNumber(pages) })),
    };
  }

  async load(focus = false) {
    const asked = (this.reads += 1);
    const { id } = this.route;
    this.loading = true;
    this.sync();
    if (!this.drawn) mount(this.body, notice('info', w('status.loading')));
    let answer = null;
    let error = null;
    try {
      answer = await this.ctx.api.call('GET', pathOf(id, this.page()));
    } catch (failure) {
      error = failure;
    }
    if (!this.alive || asked !== this.reads) return;
    this.loading = false;
    this.drawn = true;
    this.sync();
    this.draw(answer, error);
    if (focus) this.root.querySelector('h1')?.focus();
    this.arrived?.();
    this.arrived = null;
  }

  sync() {
    const busy = this.loading || this.acting;
    setBusy(this.reload, busy);
    this.reload.setAttribute('aria-busy', String(busy));
    for (const table of [this.groupTable, this.serverTable]) table.update({ loading: busy });
  }

  /** Shows what one read came to, the table and the configuration that it was read from together, or why there is none. */
  draw(answer, error) {
    const { id } = this.route;
    mount(this.stamp);
    if (error !== null) {
      mount(this.body, this.failure(error));
      return;
    }
    const read = readOf(answer, id === null ? 'upstreams' : 'entries');
    if (read.kind !== 'ready') {
      mount(this.body, NOTICES[read.kind]());
      return;
    }
    mount(this.stamp, [w('status.read_at'), ' ', timeView(Date.now())]);
    mount(this.body, id === null ? this.listView(read.proxy) : this.groupView(read.proxy));
  }

  /** The words for a failed read; an upstream that the running configuration does not have is told as such, with the way back. */
  failure(error) {
    if (this.route.id !== null && error?.status === 404) return el('div', { class: 'tc-stack' }, notice('warn', w('upstream_state.gone')), el('div', { class: 'tc-actions' }, backLink()));
    return notice('bad', w('status.failed'), ' ', this.ctx.describe(error));
  }

  listView(proxy) {
    const at = count(proxy.page) ?? this.page();
    this.groupTable.update({ rows: objects(proxy.upstreams), landOn: 'first', edges: this.edges(at, count(proxy.pages) ?? 1, proxy.groups) });
    return [this.groupTable.node, configPanel(proxy)];
  }

  groupView(proxy) {
    const at = count(proxy.page) ?? this.page();
    const rows = objects(proxy.entries);
    this.shown = { group: this.route.id, balance: text(proxy.balance), servers: count(proxy.servers), rows, replaced: count(proxy.replaced) };
    this.serverTable.update({ rows, landOn: 'first', edges: this.edges(at, count(proxy.pages) ?? 1, proxy.servers) });
    return [
      panelWith(this.route.id, [backLink()], kv(row(w('edit.group.balance'), lazy(() => balanceName(proxy.balance))), row(w('edit.col.servers'), numberView(proxy.servers)))).node,
      this.serverTable.node,
      rows.some((item) => item.backup === true) ? el('p', { class: 'tc-muted tc-small' }, w('upstream_state.backup_note')) : null,
      rows.some((item) => healthOf(item) !== null) ? el('p', { class: 'tc-muted tc-small' }, w('upstream_state.health_note')) : null,
      this.operator || rows.some((item) => item.drain === true || overrideOf(item) !== null) ? el('p', { class: 'tc-muted tc-small' }, w('upstream_state.restart_note')) : null,
      configPanel(proxy),
    ];
  }

  // ---- the changes of a server ----

  /**
   * The operations on one server for the column of operations, or null when the answer does not name the server well
   * enough to ask for a change of it: drain it or stop draining it, override its weight (a number, 1 to 100, and a button)
   * or remove the override, and clear the marks of its failures, which has something to do only while a failure is counted
   * or the server is excluded. The buttons are turned off while a change or a reading is under way.
   */
  actionsView(entry) {
    const shown = this.shown;
    const index = count(entry.index);
    if (index === null || typeof entry.address !== 'string' || entry.address === '' || shown.replaced === null) return null;
    const target = { index, address: entry.address, replaced: shown.replaced };
    const key = String(shown.rows.indexOf(entry));
    const off = this.acting || this.loading;
    const override = overrideOf(entry);
    const marked = (count(entry.fails) ?? 0) > 0 || (count(entry.excluded_ms) ?? 0) > 0;
    const address = entry.address;
    const input = textInput({ class: 'tc-input tc-input--short', name: 'weight', inputmode: 'numeric', maxlength: '3', autocomplete: 'off', spellcheck: 'false', 'aria-label': w('upstream_state.weight_input', { address }) });
    const error = el('span', { class: 'tc-error', id: nextId('weight-error') });
    error.hidden = true;
    // The field stays while a change is sent or the table is read, and Enter in it must do what its button does:
    // nothing. `off` is the value when the row was drawn; this looks at the value now.
    const submit = () => {
      if (this.acting || this.loading) return;
      const weight = parseWeight(input.value);
      error.hidden = weight !== null;
      if (weight === null) {
        mount(error, w('upstream_state.weight_invalid'));
        input.setAttribute('aria-invalid', 'true');
        input.setAttribute('aria-describedby', error.getAttribute('id'));
        input.focus();
        return;
      }
      input.removeAttribute('aria-invalid');
      input.removeAttribute('aria-describedby');
      this.override(shown, entry, target, weight, key);
    };
    input.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter') return;
      event.preventDefault();
      submit();
    });
    const draining = entry.drain === true;
    return el(
      'div',
      { class: 'tc-actions tc-actions--rows' },
      el(
        'div',
        { class: 'tc-actions' },
        draining
          ? button('small', w('upstream_state.undrain'), () => this.send(shown.group, 'drain', { ...target, drain: false }, w('upstream_state.done.undrain', { address }), key), { disabled: off })
          : button('small', w('upstream_state.drain'), () => this.drain(shown, entry, target, key), { disabled: off }),
        button('small', w('upstream_state.clear'), () => this.send(shown.group, 'clear', target, w('upstream_state.done.clear', { address }), key), { disabled: off || !marked }),
      ),
      el(
        'div',
        { class: 'tc-actions' },
        input,
        button('small', w('upstream_state.weight_set'), submit, { disabled: off }),
        override === null ? null : button('small', w('upstream_state.weight_clear'), () => this.send(shown.group, 'weight', { ...target, weight: null }, w('upstream_state.done.unweight', { address }), key), { disabled: off }),
      ),
      error,
    );
  }

  /**
   * Asks, then drains the server. The question is stronger when no other server could be chosen after it, or when the
   * page cannot tell (it shows only a part of the upstream): then every request to the upstream would fail with 502.
   */
  async drain({ group, rows, servers }, entry, target, key) {
    const leaves = drainLeaves(rows, entry, servers);
    const yes = await confirmChange(this.layer, {
      title: w('upstream_state.drain.title'),
      lines: [
        el('p', {}, w('upstream_state.drain.what', { address: target.address })),
        leaves === 'last' ? notice('warn', w('upstream_state.drain.last', { name: group })) : null,
        leaves === 'unseen' ? notice('warn', w('upstream_state.drain.unseen', { name: group })) : null,
        el('p', { class: 'tc-muted tc-small' }, w('upstream_state.restart_note')),
      ],
      confirm: w('upstream_state.drain'),
      tone: leaves === 'plain' ? 'primary' : 'danger',
    });
    if (!yes || !this.alive) return;
    await this.send(group, 'drain', { ...target, drain: true }, w('upstream_state.done.drain', { address: target.address }), key);
  }

  /** Asks, then overrides the weight of the server with `weight` (already checked to be from 1 to 100). */
  async override({ group, balance }, entry, target, weight, key) {
    const now = overrideOf(entry) ?? count(entry.weight);
    const configured = count(entry.weight);
    const yes = await confirmChange(this.layer, {
      title: w('upstream_state.weight.title'),
      lines: [
        el('p', {}, lazy(() => t('upstream_state.weight.what', { address: target.address, now: now === null ? '—' : formatNumber(now), next: formatNumber(weight) }))),
        configured === null ? null : el('p', {}, lazy(() => t('upstream_state.weight.config', { weight: formatNumber(configured) }))),
        balance === 'hash' ? el('p', {}, w('upstream_state.weight.hash')) : null,
        el('p', { class: 'tc-muted tc-small' }, w('upstream_state.restart_note')),
      ],
      confirm: w('upstream_state.weight_set'),
    });
    if (!yes || !this.alive) return;
    await this.send(group, 'weight', { ...target, weight }, lazy(() => t('upstream_state.done.weight', { address: target.address, n: formatNumber(weight) })), key);
  }

  /**
   * Sends a change of one server of the upstream `group` (the one that the table was read for when the button was drawn,
   * not the one that the address names by the time it is pressed), tells how it ended (`done` is what to say when the
   * proxy made it), and reads the page again whatever the end was; then the focus goes back to where the user pressed.
   */
  async send(group, path, body, done, key) {
    if (this.acting) return;
    this.acting = true;
    this.sync();
    let outcome;
    try {
      outcome = { body: await this.ctx.api.call('POST', `/api/upstreams/${encodeURIComponent(group)}/${path}`, body), error: null };
    } catch (error) {
      outcome = { body: null, error };
    }
    this.acting = false;
    if (!this.alive) return;
    mount(this.results, changeView(done, outcome, this.ctx.describe));
    await this.load();
    if (this.alive) this.land(key);
  }

  /** Puts the focus back after a change: where a dialog was opened, else on the row that was changed, else on the heading. */
  land(key) {
    restoreFocus(this.root, this.root.querySelector('h1'));
    const active = globalThis.document.activeElement;
    if ((active === null || active === globalThis.document.body) && !this.serverTable.focusRow(key)) this.root.querySelector('h1')?.focus();
  }
}

function mountState(ctx, root, route) {
  const screen = new StateScreen(ctx, root, route);
  return { stop: () => screen.stop(), show: (next) => screen.show(next) };
}

export const screens = [
  {
    id: 'upstream-state',
    title: w('nav.upstream_state'),
    least: 'viewer',
    route: { id: (value) => NAME.test(value), query: { page: (value) => PAGE.test(value) && Number(value) <= LAST_PAGE } },
    mount: mountState,
  },
];

// The screen of the state of the upstreams: for each upstream of the configuration that the proxy is running, how it
// chooses a server, how many of its servers can be chosen now and how many requests are in progress; and, for one
// upstream, each of its servers: its address, weight, whether it is usable or excluded, how many failures are counted
// against its limit, and its requests in progress. The proxy gives the state and this screen only reads it, with
// `GET /api/upstreams` and `GET /api/upstreams/<name>`, one page at a time (`#/upstream-state?page=1`,
// `#/upstream-state/<name>?page=1`; a page is from 0, as the API counts). It reads when it is opened, when the page
// changes and when the user presses Reload; nothing is polled. Each page is shown with the configuration that it was
// read from, and the pages are not joined: a page that is read again replaces the table and the configuration together.
// The names and the numbers of an answer are shown as text, as the API gives them. A screen is `{ id, title, least,
// route, mount }`; `mount(ctx, root, route)` draws into `root` and gives back `{ stop, show }`. Nothing runs when the
// module is loaded.

import { badge, button, buttonClass, el, mount, notice } from '../dom.js';
import { formatNumber, lazy, t, w } from '../i18n.js';
import { fingerprintView, hashOf, kv, pageHead, panel, panelWith, row, setBusy, timeView } from '../parts.js';
import { Table } from '../table.js';

/** The form of the name of an upstream, as the API takes it. */
const NAME = /^[A-Za-z0-9_-]{1,64}$/;
/** The form of a page in the address: 0 to 63 in digits with no leading zero. The API takes that form too, and `07` as well. */
const PAGE = /^(0|[1-9][0-9]?)$/;
const LAST_PAGE = 63;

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
 * The state of a server: `usable`, or `excluded` with the seconds left (rounded up, so that a time that is left is
 * never 0; 0 when the answer gives none); null when the answer says neither.
 */
export function stateOf(entry) {
  if (entry.usable === true) return { kind: 'usable', seconds: 0 };
  if (entry.usable !== false) return null;
  const ms = count(entry.excluded_ms);
  return { kind: 'excluded', seconds: ms === null ? 0 : Math.ceil(ms / 1000) };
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

function stateBadge(entry) {
  const state = stateOf(entry);
  if (state === null) return '—';
  if (state.kind === 'usable') return badge('ok', w('upstream_state.usable'));
  return badge('warn', state.seconds > 0 ? lazy(() => t('upstream_state.excluded_left', { n: formatNumber(state.seconds) })) : w('upstream_state.excluded'));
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
    /** The number of servers of the upstream that is shown, for the line of the only server. */
    this.servers = 0;
    this.reload = button('', w('screen.reload'), () => this.load());
    this.intro = el('p', { class: 'tc-intro' }, w('upstream_state.intro'));
    this.stamp = el('p', { class: 'tc-muted tc-small' });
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
      columns: [
        { ...plain, key: 'index', label: w('upstream_state.col.no'), value: (item) => count(item.index), num: true, cell: (item) => String(count(item.index) ?? '—') },
        {
          ...plain,
          key: 'address',
          label: w('edit.server.address'),
          value: (item) => text(item.address),
          mono: true,
          long: true,
          cell: (item) => [text(item.address), item.backup === true ? [' ', badge('muted', w('edit.server.backup'))] : null],
        },
        { ...plain, key: 'weight', label: w('edit.server.weight'), value: (item) => count(item.weight), num: true, cell: (item) => numberView(item.weight) },
        { ...plain, key: 'state', label: w('col.state'), value: (item) => text(stateOf(item)?.kind), cell: stateBadge },
        { ...plain, key: 'fails', label: w('upstream_state.col.fails'), value: (item) => count(item.fails), cell: (item) => failsView(item, this.servers) },
        { ...plain, key: 'in_progress', label: w('upstream_state.col.in_progress'), value: (item) => count(item.in_progress), num: true, cell: (item) => numberView(item.in_progress) },
      ],
    });
    mount(root, pageHead(w('nav.upstream_state'), this.reload), this.intro, this.stamp, this.body);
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
    setBusy(this.reload, this.loading);
    this.reload.setAttribute('aria-busy', String(this.loading));
    for (const table of [this.groupTable, this.serverTable]) table.update({ loading: this.loading });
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
    this.servers = count(proxy.servers) ?? 0;
    this.serverTable.update({ rows, landOn: 'first', edges: this.edges(at, count(proxy.pages) ?? 1, proxy.servers) });
    return [
      panelWith(this.route.id, [backLink()], kv(row(w('edit.group.balance'), lazy(() => balanceName(proxy.balance))), row(w('edit.col.servers'), numberView(proxy.servers)))).node,
      this.serverTable.node,
      rows.some((item) => item.backup === true) ? el('p', { class: 'tc-muted tc-small' }, w('upstream_state.backup_note')) : null,
      configPanel(proxy),
    ];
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

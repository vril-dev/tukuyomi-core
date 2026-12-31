// The screen that searches the records in the database. The records of the proxy are in the files for a few hours;
// the shipper puts them into a database, where they stay for days or years, and the screen asks for them through the
// admin API (`GET /api/records/search`), which asks a process of its own that reads the database. A search needs a
// range of time of at most 31 days, which is read from its new end back. A search stops after a few seconds or when
// it has 500 records, and says how far it got: the screen shows that place and goes on from it when the user asks,
// also when the answer has no record (the range is long and the records are few). The pages are those of the screen of
// the records of the files (`Pager`), and a search has an address of its own (`#/search?from=...&client=...`) that holds
// its filters and its range, which are in UTC. Every value of a line is shown as text, as the API gives it, as the
// screen of the records does. Nothing is polled; nothing runs when the module is loaded. A screen is `{ id, title,
// least, mount }`; `mount(ctx, root, route)` draws into `root` and gives back `{ stop, show }`.

import { badge, button, el, mount, notice } from '../dom.js';
import { lazy, t, w } from '../i18n.js';
import { ENGINE_IDS, Field, checkFields, engineName, hashOf, instantOf, kv, pageHead, panelWith, restoreFocus, row, setBusy, textInput, timeCell, timeCellText, timeLabel, timeView } from '../parts.js';
import { Table } from '../table.js';
import { CHECKS as RECORD_CHECKS, Pager, summaryOf, textOf, TYPES } from '../waf/records.js';

/** The fields of a search, in the order they are shown. `from` and `to` are the range. */
export const FIELDS = ['from', 'to', 'type', 'class', 'status', 'rule', 'id', 'client', 'engine', 'generation'];
/** The longest range, in milliseconds. */
export const RANGE_MAX = 31 * 24 * 3600 * 1000;
/** The ranges that a button fills in, in hours. */
const SHORTCUTS = [
  [1, () => w('search.last_hour')],
  [24, () => w('search.last_day')],
  [168, () => w('search.last_week')],
  [744, () => w('search.last_month')],
];
/** What is wrong with a range, in words (see `rangeProblem`). */
const RANGE_WORDS = {
  missing: () => w('search.p_from'),
  backwards: () => w('search.p_backwards'),
  long: () => w('search.p_long'),
};
/** The forms of the fields, as the API takes them: those of the screen of the records. */
export const CHECKS = Object.fromEntries(FIELDS.map((field) => [field, RECORD_CHECKS[field]]));

const LABELS = {
  from: () => w('records.f.from'),
  to: () => w('records.f.to'),
  type: () => w('records.f.type'),
  class: () => w('records.f.class'),
  status: () => w('records.f.status'),
  rule: () => w('records.f.rule'),
  id: () => w('records.f.id'),
  client: () => w('records.f.client'),
  engine: () => w('col.engine'),
  generation: () => w('records.f.generation'),
};
const PROBLEMS = {
  from: () => w('records.p_time'),
  to: () => w('records.p_time'),
  type: () => w('records.p_type'),
  class: () => w('records.p_class'),
  status: () => w('records.p_status'),
  rule: () => w('records.p_rule'),
  id: () => w('records.p_id'),
  client: () => w('records.p_client'),
  engine: () => w('records.p_engine'),
  generation: () => w('records.p_generation'),
};
/** The words of each class of a request record, and the tone of its badge. A class that is not here is shown as the API gave it. */
const CLASSES = {
  forwarded: ['ok', () => w('records.class.forwarded')],
  blocked: ['bad', () => w('records.class.blocked')],
  rejected: ['warn', () => w('records.class.rejected')],
  redirected: ['muted', () => w('records.class.redirected')],
  answered: ['muted', () => w('records.class.answered')],
  failed: ['bad', () => w('records.class.failed')],
  closed: ['muted', () => w('records.class.closed')],
};

/**
 * What is wrong with the range of `values` (the filters as the user typed them): `from` is needed unless the search is
 * by the number of a request alone, `to` is not before it, and the range is at most 31 days. Gives the field and what is
 * wrong (`missing`, `backwards` or `long`), or null. The API checks all of it again.
 */
export function rangeProblem(values) {
  const from = String(values.from ?? '').trim();
  const to = String(values.to ?? '').trim();
  if (from === '' && to === '') return String(values.id ?? '').trim() === '' ? ['from', 'missing'] : null;
  if (from === '') return ['from', 'missing'];
  const start = instantOf(from);
  const end = to === '' ? Date.now() : instantOf(to);
  if (start === null || end === null) return null;
  if (end < start) return ['to', 'backwards'];
  if (end - start > RANGE_MAX) return ['to', 'long'];
  return null;
}

/**
 * The query of a search: `values` are the filters as the user typed them (blank ones are left out), `start` is the place
 * to go on from (`{ ts, id }`, as the `next` of an answer) or null. Gives `{ query, problems }`: the query string, and
 * the names of the fields whose form is wrong (then the query must not be sent).
 */
export function buildQuery(values, start = null) {
  const parts = [];
  const problems = [];
  for (const field of FIELDS) {
    const value = String(values[field] ?? '').trim();
    if (value === '') continue;
    if (CHECKS[field](value)) parts.push(`${field}=${encodeURIComponent(value)}`);
    else problems.push(field);
  }
  if (start !== null) {
    parts.push(`after_ts=${encodeURIComponent(String(start.ts))}`, `after_id=${encodeURIComponent(String(start.id))}`);
  }
  return { query: parts.join('&'), problems };
}

/** The rule of a record: the one that decided, or those that matched. */
function ruleOf(record) {
  if (record.rule !== undefined) return textOf(record.rule);
  return Array.isArray(record.rules) ? record.rules.join(', ') : '';
}

function classBadge(record) {
  if (record.class === undefined) return null;
  const known = Object.hasOwn(CLASSES, record.class);
  return badge(known ? CLASSES[record.class][0] : 'muted', known ? CLASSES[record.class][1]() : textOf(record.class));
}

function classText(record) {
  return Object.hasOwn(CLASSES, record.class) ? CLASSES[record.class][1]().text() : textOf(record.class);
}

const sameQuery = (a, b) => FIELDS.every((field) => (a[field] ?? '') === (b[field] ?? ''));

class SearchScreen {
  constructor(ctx, root, route) {
    this.ctx = ctx;
    this.root = root;
    this.alive = true;
    this.reads = 0;
    this.pager = new Pager();
    /** The filters of the search that is shown, which paging and reloading keep. */
    this.applied = {};
    this.route = { id: null, query: {} };
    this.records = [];
    this.next = null;
    this.latest = null;
    this.searched = false;
    this.loading = false;
    this.error = null;
    /** The record that is open: `{ record }`, or null. */
    this.open = null;
    /** Where the table lands when a part of the records that the user paged to arrives: `first` or `last`. */
    this.edgeFrom = null;

    const typeSelect = el('select', { class: 'tc-select', name: 'type' }, [el('option', { value: '' }, w('records.any')), ...TYPES.map((type) => el('option', { value: type }, type))]);
    const engineSelect = el('select', { class: 'tc-select', name: 'engine' }, [el('option', { value: '' }, w('records.any')), ...ENGINE_IDS.map((id) => el('option', { value: id }, lazy(() => engineName(id))))]);
    this.fields = Object.fromEntries(
      FIELDS.map((field) => {
        const control = { type: typeSelect, engine: engineSelect }[field] ?? textInput({ name: field, autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' });
        return [field, new Field(LABELS[field](), control, { hint: field === 'from' || field === 'to' ? w('records.time_hint') : null })];
      }),
    );
    this.reload = button('', w('screen.reload'), () => this.load());
    this.search = button('primary', w('records.search'), null, { type: 'submit' });
    this.shortcuts = el(
      'div',
      { class: 'tc-actions' },
      SHORTCUTS.map(([hours, words]) => button('quiet small', words(), () => this.fill(hours))),
    );
    this.terms = el('span', { class: 'tc-terms' });
    this.filters = el(
      'details',
      { class: 'tc-panel tc-details', open: true },
      el('summary', {}, w('records.filters'), ' ', this.terms),
      el(
        'form',
        {
          class: 'tc-stack',
          novalidate: true,
          on: {
            submit: (event) => {
              event.preventDefault();
              this.submit();
            },
          },
        },
        this.shortcuts,
        el('div', { class: 'tc-filters' }, FIELDS.map((field) => this.fields[field].node)),
        el('div', { class: 'tc-actions' }, this.search, button('quiet', w('records.clear'), () => this.clear())),
      ),
    );
    this.notes = el('div', { class: 'tc-stack' });
    this.detailBox = el('div');
    this.table = new Table({
      caption: w('search.title'),
      rowKey: (record, at) => String(at),
      empty: { title: w('search.start') },
      dense: true,
      columns: [
        { key: 'ts', label: timeLabel(w('col.time')), value: (record) => instantOf(record.ts), text: (record) => timeCellText(record.ts), tight: true, cell: (record) => timeCell(record.ts) },
        { key: 'type', label: LABELS.type(), value: (record) => textOf(record.type) },
        { key: 'class', label: w('col.result'), value: (record) => textOf(record.class), text: classText, cell: classBadge },
        { key: 'status', label: LABELS.status(), value: (record) => (typeof record.status === 'number' ? record.status : null), num: true, cell: (record) => textOf(record.status) },
        { key: 'rule', label: LABELS.rule(), value: (record) => ruleOf(record), mono: true },
        { key: 'client', label: LABELS.client(), value: (record) => textOf(record.client), mono: true },
        {
          key: 'summary',
          label: w('records.summary'),
          value: (record) => summaryOf(record),
          text: (record) => `${summaryOf(record)} ${textOf(record.id)}`,
          mono: true,
          long: true,
          cell: (record) => button('quiet small', summaryOf(record) === '' ? w('records.open') : summaryOf(record), () => this.showRecord(record), { class: 'tc-mono' }),
        },
      ],
    });
    mount(root, pageHead(w('search.title'), this.reload), el('p', { class: 'tc-intro' }, w('search.intro')), this.filters, this.notes, this.detailBox, this.table.node);
    this.sync();
    this.show(route, true);
  }

  stop() {
    this.alive = false;
  }

  // ---- the address ----

  /** The address changed inside the screen: a new search if the filters differ. */
  show(route, first = false) {
    const searched = first || !sameQuery(route.query, this.applied);
    this.route = route;
    if (!searched) return;
    // A read that is under way is of the search that was left: its answer is dropped, also when no new search is made.
    this.reads += 1;
    this.loading = false;
    this.edgeFrom = null;
    this.applied = route.query;
    for (const field of FIELDS) {
      this.fields[field].control.value = route.query[field] ?? '';
      this.fields[field].valid();
    }
    this.drawTerms();
    this.pager.reset();
    this.closeRecord(false);
    this.records = [];
    this.next = null;
    this.latest = null;
    this.error = null;
    this.searched = false;
    // A search is made only for an address that holds the range (or the number of a request): the page asks for nothing
    // that the user did not ask for.
    if (rangeProblem(route.query) === null && (route.query.from !== undefined || route.query.id !== undefined)) this.load();
    else this.sync();
  }

  // ---- the form ----

  /** Fills the range with the last `hours` hours, to the time now. */
  fill(hours) {
    const end = new Date();
    this.fields.to.control.value = end.toISOString();
    this.fields.from.control.value = new Date(end.getTime() - hours * 3600 * 1000).toISOString();
    this.fields.from.valid();
    this.fields.to.valid();
  }

  submit() {
    const values = Object.fromEntries(FIELDS.map((field) => [field, this.fields[field].control.value.trim()]));
    const problem = rangeProblem(values);
    const entries = FIELDS.map((field) => {
      if (problem !== null && problem[0] === field) return RANGE_WORDS[problem[1]]();
      return values[field] === '' || CHECKS[field](values[field]) ? null : PROBLEMS[field]();
    });
    if (!checkFields(FIELDS.map((field, at) => [this.fields[field], entries[at]]))) return;
    // The end of the range is fixed now, so that the pages of the search are the pages of one range.
    if (values.from !== '' && values.to === '') values.to = new Date().toISOString();
    const query = Object.fromEntries(FIELDS.filter((field) => values[field] !== '').map((field) => [field, values[field]]));
    this.go(hashOf('search', { query }));
  }

  clear() {
    this.go(hashOf('search'));
  }

  /** Goes to the address of a search; when the user is there already, the search is made again. */
  go(hash) {
    if (hash === hashOf('search', { query: this.route.query })) {
      this.pager.reset();
      this.load();
    } else {
      this.ctx.navigate(hash);
    }
  }

  drawTerms() {
    const entries = FIELDS.filter((field) => (this.applied[field] ?? '') !== '');
    mount(this.terms, entries.map((field) => el('span', { class: 'tc-badge tc-badge--plain' }, LABELS[field](), '=', this.applied[field])));
  }

  // ---- the search ----

  async load() {
    const asked = (this.reads += 1);
    const { query } = buildQuery(this.applied, this.pager.start);
    this.loading = true;
    this.sync();
    let answer = null;
    let error = null;
    try {
      answer = await this.ctx.api.call('GET', `/api/records/search?${query}`);
    } catch (failure) {
      error = failure;
    }
    if (!this.alive || asked !== this.reads) return;
    this.loading = false;
    this.searched = true;
    this.error = error;
    const ok = error === null;
    this.next = ok && answer.next !== null && typeof answer.next === 'object' ? answer.next : null;
    this.latest = ok && typeof answer.latest === 'string' ? answer.latest : null;
    this.pager.arrived(this.next);
    this.records = ok && Array.isArray(answer.records) ? answer.records : [];
    this.closeRecord(false);
    this.sync(this.edgeFrom ?? 'first');
    this.edgeFrom = null;
    restoreFocus(this.root, this.root.querySelector('h1'));
  }

  sync(landOn = null) {
    setBusy(this.reload, this.loading);
    setBusy(this.search, this.loading);
    this.reload.setAttribute('aria-busy', String(this.loading));
    const more = this.pager.hasOlder;
    this.table.empty = this.searched
      ? more
        ? { title: w('search.searched_title'), hint: lazy(() => t('search.searched', { time: this.next === null ? '' : timeCellText(this.next.ts) })) }
        : { title: w('records.empty'), hint: w('records.empty_hint') }
      : { title: w('search.start') };
    this.table.update({
      rows: this.records,
      loading: this.loading && !this.searched,
      landOn,
      edges: {
        before: this.pager.hasNewer ? () => this.page(() => this.pager.newer(), 'last') : null,
        after: more ? () => this.page(() => this.pager.older(), 'first') : null,
        note: more ? w('search.more') : null,
      },
    });
    this.drawNotes();
  }

  drawNotes() {
    const error = this.error;
    if (error !== null) {
      mount(this.notes, notice(error.status === 404 ? 'info' : 'bad', this.ctx.describe(error)), error.sentence === 'the database did not answer in time' ? el('p', { class: 'tc-muted' }, w('search.narrow')) : null);
      return;
    }
    if (!this.searched) {
      mount(this.notes);
      return;
    }
    mount(
      this.notes,
      this.next === null ? notice('info', w('search.complete')) : notice('info', w('search.reached'), ' ', timeView(this.next.ts)),
      this.latest === null ? null : el('p', { class: 'tc-muted' }, w('search.latest'), ' ', timeView(this.latest), ' ', w('search.latest_note')),
    );
  }

  /** Reads the next or the previous part of the records; the table lands on its first or last page. Gives the read, or null when none started. */
  page(move, landOn) {
    if (this.loading || !move()) return null;
    this.edgeFrom = landOn;
    return this.load();
  }

  // ---- one record ----

  showRecord(record) {
    this.open = { record };
    this.table.update({ selected: String(this.records.indexOf(record)) });
    this.drawDetail();
  }

  /** Closes the record that is open. `focus` puts the focus back on its row. */
  closeRecord(focus = true) {
    const key = this.table.selected;
    this.open = null;
    mount(this.detailBox);
    this.table.update({ selected: null });
    if (focus && (key === null || !this.table.focusRow(key))) this.root.querySelector('h1')?.focus();
  }

  drawDetail() {
    const record = this.open.record;
    const lines = [];
    lines.push(row(w('col.time'), timeView(record.ts)));
    if (record.class !== undefined || record.status !== undefined) {
      lines.push(row(w('col.result'), el('span', { class: 'tc-actions' }, classBadge(record), record.status === undefined ? null : el('span', { class: 'tc-mono' }, textOf(record.status)), record.reason === undefined ? null : el('span', { class: 'tc-muted' }, textOf(record.reason)))));
    }
    if (ruleOf(record) !== '') lines.push(row(w('records.f.rule'), el('span', { class: 'tc-mono' }, ruleOf(record))));
    if (record.client !== undefined) lines.push(row(w('records.f.client'), el('span', { class: 'tc-mono' }, textOf(record.client))));
    if (summaryOf(record) !== '') lines.push(row(w('records.summary'), el('span', { class: 'tc-mono' }, summaryOf(record))));
    if (record.id !== undefined) lines.push(row(w('records.f.id'), el('span', { class: 'tc-mono' }, textOf(record.id))));
    const { node, heading } = panelWith(
      w('records.detail'),
      [button('quiet small', w('records.back'), () => this.closeRecord())],
      kv(...lines),
      el('details', { class: 'tc-details' }, el('summary', {}, w('records.json')), el('pre', { class: 'tc-raw' }, JSON.stringify(record, null, 2))),
    );
    mount(this.detailBox, node);
    heading.focus();
  }
}

function mountSearch(ctx, root, route) {
  const screen = new SearchScreen(ctx, root, route);
  return { stop: () => screen.stop(), show: (next) => screen.show(next) };
}

export const screens = [{ id: 'search', title: w('nav.search'), least: 'operator', route: { query: CHECKS }, mount: mountSearch }];

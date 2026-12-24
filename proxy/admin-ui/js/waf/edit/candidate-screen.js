// The screen of the candidates of a false positive, `#/candidates`: the requests that a rule judged, counted by what they
// have in common (see `candidates.js`), from one part of the records that the user reads (`GET /api/records?ruled=true`,
// at most 500 records) and not from the parts before or after it, and for each row the way to the record of its latest
// request and, for an operator, the panel that makes an exclusion (see `tune.js`). The part can be narrowed by the engine,
// the generation and the time, which the address names, as on the screen of the records. The screen reads when it is
// opened and when the user asks, and nothing is polled. Nothing runs when the module is loaded.

import { badge, button, buttonClass, el, mount, notice } from '../../dom.js';
import { formatNumber, lazy, t, w } from '../../i18n.js';
import { ENGINE_IDS, Field, canChange, checkFields, engineBadge, engineName, engineStates, hashOf, modeBadge, modeName, pageHead, restoreFocus, setBusy, textInput, timeCell, timeLabel, timeView } from '../../parts.js';
import { Table } from '../../table.js';
import { CHECKS, Pager, buildQuery } from '../records.js';
import { candidatesOf } from './candidates.js';
import { TunePanel, reasonsOf, recordHash, requestText, tuneProblem } from './tune.js';

/** The filters of the part that is read, which the address names. */
const FIELDS = ['engine', 'generation', 'from', 'to'];
const LABELS = { engine: () => w('col.engine'), generation: () => w('records.f.generation'), from: () => w('records.f.from'), to: () => w('records.f.to') };
const FORMS = { engine: () => w('records.p_engine'), generation: () => w('records.p_generation'), from: () => w('records.p_time'), to: () => w('records.p_time') };
const sameQuery = (a, b) => FIELDS.every((field) => (a[field] ?? '') === (b[field] ?? ''));

/** The `/api/records` request of a part: only the requests that a rule judged, narrowed by `values`, from the continuation `start` (null for the newest part). */
export function recordsPath(values, start) {
  const { query } = buildQuery(values, start);
  return query === '' ? '/api/records?ruled=true' : `/api/records?ruled=true&${query}`;
}

class CandidatesScreen {
  constructor(ctx, root, route) {
    this.ctx = ctx;
    this.root = root;
    this.alive = true;
    this.reads = 0;
    this.pager = new Pager();
    this.applied = {};
    /** What `candidatesOf` made of the part that was read (null while a part is being read), and the status that says which generation each engine has chosen (null when it could not be read). */
    this.found = null;
    this.status = null;
    this.statusReads = 0;
    this.loading = false;
    this.error = null;
    /** The panel that is open: `{ id, panel }`, or null. */
    this.open = null;
    const engineSelect = el('select', { class: 'tc-select', name: 'engine' }, [el('option', { value: '' }, w('records.any')), ...ENGINE_IDS.map((id) => el('option', { value: id }, lazy(() => engineName(id))))]);
    this.fields = Object.fromEntries(
      FIELDS.map((field) => [field, new Field(LABELS[field](), field === 'engine' ? engineSelect : textInput({ name: field, autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false' }), { hint: field === 'from' || field === 'to' ? w('records.time_hint') : null })]),
    );
    this.reload = button('', w('screen.reload'), () => this.restart());
    this.search = button('primary', w('records.search'), null, { type: 'submit' });
    this.terms = el('span', { class: 'tc-terms' });
    this.filters = el(
      'details',
      { class: 'tc-panel tc-details' },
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
        el('div', { class: 'tc-filters' }, FIELDS.map((field) => this.fields[field].node)),
        el('div', { class: 'tc-actions' }, this.search, button('quiet', w('records.clear'), () => this.go(hashOf('candidates')))),
      ),
    );
    this.notes = el('div', { class: 'tc-stack' });
    this.panelBox = el('div');
    this.layer = el('div');
    this.table = new Table({
      caption: w('nav.candidates'),
      rowKey: (candidate) => candidate.id,
      empty: { title: w('fp.empty'), hint: w('fp.empty_hint') },
      dense: true,
      fold: true,
      columns: [
        {
          key: 'request',
          label: w('fp.col.request'),
          value: (candidate) => requestText(candidate),
          text: (candidate) => `${requestText(candidate)} ${candidate.upgrade ? 'Upgrade ' : ''}${engineName(candidate.engine)} ${candidate.generation} ${modeName(candidate.mode)}`,
          long: true,
          // The request as the record has it, with a mark when it had an `Upgrade` header, then where it was judged (the engine, the mode and the generation of the record).
          cell: (candidate) => [
            el('span', { class: 'tc-mono' }, requestText(candidate)),
            el('div', { class: 'tc-actions' }, candidate.upgrade ? badge('plain', 'Upgrade') : null, candidate.engine === '' ? null : engineBadge(candidate.engine), candidate.mode === '' ? null : modeBadge(candidate.mode), candidate.generation === '' ? null : el('span', { class: 'tc-mono tc-small' }, candidate.generation)),
          ],
        },
        { key: 'rule', label: w('fp.col.rule'), value: (candidate) => candidate.rule, num: true, mono: true },
        { key: 'count', label: w('fp.col.count'), value: (candidate) => candidate.count, num: true, cell: (candidate) => lazy(() => formatNumber(candidate.count)) },
        { key: 'clients', label: w('fp.col.clients'), value: (candidate) => candidate.clients, num: true, cell: (candidate) => lazy(() => formatNumber(candidate.clients)) },
        {
          key: 'period',
          label: timeLabel(w('fp.col.period')),
          value: (candidate) => candidate.last,
          tight: true,
          filter: false,
          cell: (candidate) => [candidate.first === null ? '—' : timeCell(candidate.first), el('div', {}, candidate.last === null ? '—' : timeCell(candidate.last))],
        },
        { key: 'actions', label: w('col.actions'), value: () => '', sortable: false, filter: false, cell: (candidate) => this.actions(candidate) },
      ],
    });
    mount(root, pageHead(w('nav.candidates'), this.reload), el('p', { class: 'tc-intro' }, w('fp.intro')), notice('info', w('fp.caution')), this.filters, this.notes, this.panelBox, this.table.node, this.layer);
    this.drawTerms();
    this.show(route, true);
  }

  stop() {
    this.alive = false;
    this.open?.panel.stop();
  }

  // ---- the address ----

  show(route, first = false) {
    if (!first && sameQuery(route.query, this.applied)) return;
    this.applied = route.query;
    for (const field of FIELDS) {
      this.fields[field].control.value = route.query[field] ?? '';
      this.fields[field].valid();
    }
    this.drawTerms();
    this.pager.reset();
    this.load();
  }

  submit() {
    const values = Object.fromEntries(FIELDS.map((field) => [field, this.fields[field].control.value.trim()]));
    const entries = FIELDS.map((field) => [this.fields[field], values[field] === '' || CHECKS[field](values[field]) ? null : FORMS[field]()]);
    if (!checkFields(entries)) return;
    this.go(hashOf('candidates', { query: Object.fromEntries(FIELDS.filter((field) => values[field] !== '').map((field) => [field, values[field]])) }));
  }

  /** Goes to the address of a search; when the user is there already, the part is read again. */
  go(hash) {
    if (hash === hashOf('candidates', { query: this.applied })) this.restart();
    else this.ctx.navigate(hash);
  }

  drawTerms() {
    const entries = FIELDS.filter((field) => (this.applied[field] ?? '') !== '');
    mount(this.terms, entries.map((field) => el('span', { class: 'tc-badge tc-badge--plain' }, LABELS[field](), '=', this.applied[field])));
  }

  // ---- reading ----

  restart() {
    this.pager.reset();
    this.load();
  }

  /** Reads the part that the pager is at, and the status. What a part showed is not kept when another is read: the panel is closed and the counts and the error are taken away, so that nothing of an earlier part is acted on while the new one is read. */
  async load() {
    const asked = (this.reads += 1);
    const statusAsked = (this.statusReads += 1);
    this.closePanel();
    this.found = null;
    this.error = null;
    this.loading = true;
    this.sync();
    let answer = null;
    let status = null;
    let error = null;
    try {
      // The status says which generation each engine has chosen; a status that cannot be read leaves that unknown, and the candidates are still shown.
      [answer, status] = await Promise.all([this.ctx.api.call('GET', recordsPath(this.applied, this.pager.start)), this.ctx.api.call('GET', '/api/status').catch(() => null)]);
    } catch (failure) {
      error = failure;
    }
    if (!this.alive || asked !== this.reads) return;
    this.loading = false;
    this.error = error;
    // A status that was asked for after this one is newer, and is not replaced.
    if (statusAsked === this.statusReads) this.status = status;
    this.pager.arrived(error === null && typeof answer.next === 'object' ? answer.next : null);
    this.found = candidatesOf(error === null && Array.isArray(answer.records) ? answer.records : []);
    this.sync();
    restoreFocus(this.root, this.root.querySelector('h1'));
  }

  /** Reads the status again, for the reasons that the rows give: the panel that is open tells its own. Only the latest read is taken. */
  async refreshStatus() {
    const asked = (this.statusReads += 1);
    let status = null;
    try {
      status = await this.ctx.api.call('GET', '/api/status');
    } catch {
      status = null;
    }
    if (!this.alive || asked !== this.statusReads) return;
    this.status = status;
    this.sync();
  }

  sync() {
    setBusy(this.reload, this.loading);
    setBusy(this.search, this.loading);
    this.reload.setAttribute('aria-busy', String(this.loading));
    // With no candidate the table says why: no request that a rule judged was read, or none of them has a rule that can be excluded.
    this.table.empty = { title: w('fp.empty'), hint: this.found !== null && this.found.seen > 0 ? w('fp.empty_none') : w('fp.empty_hint') };
    this.table.update({ rows: this.found?.candidates ?? [], loading: this.found === null && this.error === null, selected: this.open?.id ?? null });
    this.table.node.hidden = this.error !== null;
    this.drawNotes();
  }

  drawNotes() {
    if (this.error !== null) {
      mount(this.notes, notice('bad', this.ctx.describe(this.error)));
      return;
    }
    const found = this.found;
    if (found === null) {
      mount(this.notes);
      return;
    }
    // The count is followed by the range of the times, with a mark between them that each language writes (`fp.read_span`).
    const range = found.first === null ? null : [' ', timeView(found.first), ' – ', timeView(found.last)];
    const read = found.first === null ? lazy(() => t('fp.read', { n: formatNumber(found.seen) })) : lazy(() => t('fp.read_span', { n: formatNumber(found.seen) }));
    mount(
      this.notes,
      el('div', { class: 'tc-muted tc-small' }, el('p', {}, read, range), el('p', {}, w('fp.read_rows'))),
      found.unrecorded === 0 ? null : el('p', { class: 'tc-small' }, lazy(() => t('fp.unrecorded', { n: formatNumber(found.unrecorded) }))),
      found.skipped === 0 ? null : notice('warn', lazy(() => t('fp.skipped', { n: formatNumber(found.skipped) }))),
      this.pager.hasNewer || this.pager.hasOlder
        ? el(
            'div',
            { class: 'tc-actions' },
            this.pager.hasNewer ? button('', w('fp.newer'), () => this.page(() => this.pager.newer())) : null,
            this.pager.hasOlder ? button('', w('fp.older'), () => this.page(() => this.pager.older())) : null,
            this.pager.hasOlder ? el('span', { class: 'tc-muted tc-small' }, w('fp.older_note')) : null,
          )
        : null,
    );
  }

  page(move) {
    if (this.loading || !move()) return;
    this.load();
  }

  // ---- a row ----

  /** The engine's chosen generation, from the status that was read (null when it is not known). */
  current(engine) {
    return engineStates(this.status).find((state) => state.engine === engine)?.current ?? null;
  }

  /**
   * The cell of the actions of a row: the log of its latest request, and for an operator the button of the panel, or the
   * sentence that says why there is none. The notes of the row stand under them: the matching rules that the log leaves out,
   * and, for a viewer, the host, path or method that is recorded in part (an operator reads that in the reason). They are not
   * in the column of the request, which breaks a line anywhere.
   */
  actions(candidate) {
    const record = candidate.latestId === null ? null : el('a', { class: buttonClass('small'), href: recordHash(candidate.latestId) }, w('fp.open'));
    const operator = canChange(this.ctx.user.role);
    const problem = operator ? tuneProblem({ role: this.ctx.user.role, candidate, current: this.current(candidate.engine) }) : null;
    const notes = [...(problem === null ? [] : reasonsOf(problem)), candidate.more ? w('fp.more') : null, !operator && candidate.cut.length > 0 ? w('fp.cut') : null].filter((note) => note !== null);
    if (record === null && !operator && notes.length === 0) return null;
    return el('div', { class: 'tc-stack' }, el('div', { class: 'tc-actions' }, record, operator && problem === null ? button('small', w('fp.make'), () => this.openPanel(candidate)) : null), notes.map((note) => el('span', { class: 'tc-muted tc-small' }, note)));
  }

  openPanel(candidate) {
    this.open?.panel.stop();
    const panel = new TunePanel(this.ctx, { candidate, layer: this.layer, onClose: () => this.closePanel(true), onMoved: () => this.refreshStatus() });
    this.open = { id: candidate.id, panel };
    mount(this.panelBox, panel.node);
    this.table.update({ selected: candidate.id });
    panel.heading.focus();
  }

  closePanel(focus = false) {
    if (this.open === null) return;
    const id = this.open.id;
    this.open.panel.stop();
    this.open = null;
    mount(this.panelBox);
    this.table.update({ selected: null });
    if (focus && !this.table.focusRow(id)) this.root.querySelector('h1')?.focus();
  }
}

function mountScreen(ctx, root, route) {
  const screen = new CandidatesScreen(ctx, root, route);
  return { stop: () => screen.stop(), show: (next) => screen.show(next) };
}

export const screens = [{ id: 'candidates', title: w('nav.candidates'), least: 'viewer', route: { query: { engine: CHECKS.engine, generation: CHECKS.generation, from: CHECKS.from, to: CHECKS.to } }, mount: mountScreen }];

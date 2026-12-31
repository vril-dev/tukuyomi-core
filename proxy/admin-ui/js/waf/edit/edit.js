// The screen that edits a rule generation, `#/edit/<generation>`: the draft that the user made from a generation (see
// `draft.js`) shown as the files it is made of, which are put where the rules read before the CRS, the CRS and the rules
// read after it come; the content of one file in a text area; the routes that are not inspected and the mode; and what
// the draft changes (the difference of the files line by line, which is worked out when the user asks for it). The
// draft is saved as a new generation that is not chosen (see `save.js`). The text of the file that is open is kept in
// the draft, not in the page, so that a change of the language or of the way things are shown draws nothing again.
// Nothing runs when the module is loaded.

import { badge, bindAttribute, button, el, mount, notice } from '../../dom.js';
import { w } from '../../i18n.js';
import { Field, bytesText, checkbox, choice, confirmChange, engineBadge, engineName, engineStates, hashOf, isFingerprint, kv, nextId, pageHead, panelWith, row, runningNotice, setBusy, shortOf, textInput, working } from '../../parts.js';
import { Table } from '../../table.js';
import { ContentReads, contentView, failureWords } from '../files.js';
import { LIMITS, NAME, readBytes } from '../import.js';
import { RouteRows } from '../route-rows.js';
import { diffFiles, diffView } from './diff.js';
import { CRS_SETUP, EDIT_MAX, forgetRuleDraft, heldRuleDraft } from './draft.js';
import { Teller, askSave, bodySize, changeList, countLines, sendSaving } from './save.js';
import { TryPanel } from './try.js';

/** What a fault that the check of the draft finds says (the faults are those of `build`, see `draft.js`). */
const FAULTS = {
  size: () => w('import.p.size'),
  count: () => w('import.p.count'),
  total: () => w('import.p.total'),
  many: () => w('redit.fault.many'),
  body: () => w('redit.fault.body'),
  routes_many: () => w('import.r.many'),
  route: () => w('import.r.path'),
  ms_cr: () => w('redit.fault.ms_cr'),
  ms_eol: () => w('redit.fault.ms_eol'),
  unread: () => w('redit.fault.unread'),
};

/** Why a file is read and not changed, by `lock` (see `draft.js`). */
const LOCKS = {
  large: () => w('redit.readonly.large', { size: bytesText(EDIT_MAX) }),
  nul: () => w('redit.readonly.nul'),
  cr: () => w('redit.readonly.cr'),
};

const PLACES = {
  before: () => w('redit.place.before'),
  after: () => w('redit.place.after'),
  on: () => w('redit.place.on'),
  off: () => w('redit.place.off'),
};

class EditScreen {
  constructor(ctx, root, route) {
    this.ctx = ctx;
    this.root = root;
    this.alive = true;
    /** The draft that is drawn, and what is read for it: the generation's files, one at a time. */
    this.draft = null;
    this.reader = null;
    this.maxBody = null;
    /** What the check of the draft found wrong, and the file that is open: `{ path, mode: 'view' | 'edit', state, ... }`. */
    this.faults = [];
    this.open = null;
    this.running = el('div', { class: 'tc-stack', 'aria-live': 'polite' });
    this.results = el('div', { class: 'tc-stack', 'aria-live': 'polite' });
    this.offer = el('div', { class: 'tc-stack' });
    this.body = el('div', { class: 'tc-stack tc-stack--wide' });
    this.layer = el('div');
    mount(root, pageHead(w('nav.rules_edit')), el('p', { class: 'tc-intro' }, w('redit.intro')), this.running, this.results, this.offer, this.body, this.layer);
    this.teller = new Teller(ctx, { results: this.results, offer: this.offer, layer: this.layer, alive: () => this.alive, after: () => this.drawAfterEnd(), bind: (subject, words) => this.bindRefusal(subject, words) });
    this.unwatch = working.watch(() => this.onWorking());
    this.unstatus = ctx.onStatus(() => this.drawBand());
    this.show(route);
    this.onWorking();
    this.teller.tell();
  }

  stop() {
    this.alive = false;
    this.unwatch();
    this.unstatus();
    this.teller.stop();
    this.try?.stop();
    this.reader?.forget();
  }

  // ---- the address ----

  /** The address changed inside the screen. `#/edit` goes to the generation of the draft, if there is one. */
  show(route) {
    const draft = heldRuleDraft();
    let id = route.id;
    if (id === null && draft !== null) {
      id = draft.base;
      globalThis.history.replaceState(null, '', hashOf('edit', { id }));
    }
    this.id = id;
    this.view();
  }

  /** Draws what the address and the draft of the page say: no draft, a draft of another generation, or the editor. */
  view() {
    const draft = heldRuleDraft();
    if (draft === null || draft.base !== this.id) {
      this.leaveDraft();
      mount(this.body, draft === null ? this.noDraftView() : this.otherDraftView(draft));
      return;
    }
    if (this.draft !== draft) this.openDraft(draft);
  }

  noDraftView() {
    return panelWith(w('nav.rules_edit'), [], notice('info', w('redit.none')), el('div', { class: 'tc-actions' }, el('a', { class: 'tc-btn', href: isFingerprint(this.id) ? hashOf('generations', { id: this.id }) : hashOf('generations') }, w('nav.generations')))).node;
  }

  otherDraftView(draft) {
    return panelWith(
      w('nav.rules_edit'),
      [],
      notice('warn', w('redit.other')),
      el('div', { class: 'tc-actions' }, el('a', { class: 'tc-btn tc-btn--primary', href: hashOf('edit', { id: draft.base }) }, w('redit.other_draft')), isFingerprint(this.id) ? el('a', { class: 'tc-btn', href: hashOf('generations', { id: this.id }) }, w('redit.other_generation')) : null),
    ).node;
  }

  /** Lets go of the draft that was drawn and what was read for it. */
  leaveDraft() {
    this.try?.stop();
    this.try = null;
    this.draft = null;
    this.open = null;
    this.reader?.forget();
    this.reader = null;
  }

  onWorking() {
    if (!this.alive) return;
    mount(this.running, runningNotice());
    this.drawBand();
    this.drawFiles();
  }

  /** An end was told: the draft is gone when the saving was made, and then the screen says so. */
  drawAfterEnd() {
    if (heldRuleDraft() === null) this.view();
    else this.drawBand();
  }

  // ---- the editor ----

  openDraft(draft) {
    this.draft = draft;
    this.reader = new ContentReads(this.ctx.api, draft.base, draft.files);
    this.faults = [];
    this.open = null;
    this.maxBody = null;
    this.ctx.api.call('GET', '/api/config').then(
      (config) => {
        if (this.alive && this.draft === draft) this.maxBody = typeof config?.proxy?.max_body === 'number' ? config.proxy.max_body : null;
      },
      () => {},
    );
    this.bandState = el('span');
    this.bandNotes = el('div', { class: 'tc-stack' });
    this.saveButton = button('primary', w('redit.save'), () => this.save());
    this.tryButton = button('', w('try.open'), () => this.openTry());
    this.discardButton = button('', w('redit.discard'), () => this.discard());
    this.try = new TryPanel(this.ctx, { fixed: null, hint: draft.hint, edit: () => this.tryEdit() });
    this.tryDetails = el('details', { class: 'tc-panel tc-details' }, el('summary', {}, w('try.title')), this.try.node);
    this.band = panelWith(
      w('edit.bar.title'),
      [this.bandState],
      kv(row(w('redit.base'), el('a', { class: 'tc-link tc-mono', href: hashOf('generations', { id: draft.base }), title: draft.base }, `${shortOf(draft.base)}…`)), row(w('col.engine'), engineBadge(draft.engine))),
      el('p', { class: 'tc-muted tc-small' }, w('edit.bar.memory')),
      this.bandNotes,
      el('div', { class: 'tc-actions' }, this.saveButton, this.tryButton, this.discardButton),
    ).node;
    this.fileBox = el('div', { class: 'tc-stack' });
    this.lists = { before: el('div'), after: el('div'), on: el('div'), off: el('div') };
    this.routeRows = new RouteRows(el('div', { class: 'tc-rows' }), () => this.onRoutes());
    this.routeRows.fill(draft.rows);
    this.routeNote = el('div', { 'aria-live': 'polite' });
    this.modeNote = el('div');
    this.changesBox = el('div', { class: 'tc-stack' });
    const panels = [this.band, this.crsPanel()];
    if (draft.split) panels.splice(1, 0, this.listPanel(w('redit.before'), w('redit.before_hint'), this.lists.before));
    if (draft.split) panels.push(this.listPanel(w('redit.after'), null, this.lists.after));
    else panels.splice(1, 0, this.listPanel(w('redit.rules'), w('redit.rules_hint'), this.lists.on));
    panels.push(this.listPanel(w('redit.unloaded'), w('redit.unloaded_hint'), this.lists.off), this.addPanel(), this.fileBox, this.routesPanel(), this.modePanel(), this.changesPanel(), this.tryDetails);
    mount(this.body, panels.filter((panel) => panel !== null));
    this.drawBand();
    this.drawFiles();
    // The warning in the band comes from a status that may be older than the last choice of a generation: read it again, now that the band is there to be drawn again (the listener runs at once).
    this.ctx.refreshStatus();
  }

  listPanel(title, hint, box) {
    return panelWith(title, [], hint === null ? null : el('p', { class: 'tc-muted tc-small' }, hint), box).node;
  }

  /** The faults of what the check found that are about `path`, as the lines that say so. */
  faultLines(path) {
    return this.faults.filter((fault) => fault.path === path).map((fault) => el('span', { class: 'tc-error' }, fault.words ?? FAULTS[fault.code]()));
  }

  /** What is wrong with the draft as a whole (a count, a size, a limit). */
  drawBand() {
    if (!this.alive || this.draft === null) return;
    const draft = this.draft;
    const busy = working.name !== null;
    const changed = draft.changed;
    const status = this.ctx.status().data;
    const mine = status === null ? undefined : engineStates(status).find((one) => one.engine === draft.engine);
    const notChosen = mine !== undefined && mine.state !== 'unknown' && mine.current !== draft.base;
    const own = this.faults.filter((fault) => fault.path === undefined && fault.at === undefined && fault.routes !== true && fault.code !== 'routes_many');
    mount(this.bandState, changed ? badge('warn', w('edit.bar.changed')) : badge('muted', w('edit.bar.unchanged')));
    mount(this.bandNotes, notChosen ? notice('warn', w('redit.not_chosen', { engine: engineName(draft.engine) })) : null, own.map((fault) => notice('bad', FAULTS[fault.code]())));
    setBusy(this.saveButton, !changed || busy);
    setBusy(this.discardButton, busy);
  }

  /** Something in the draft changed: what was found wrong is told no more, and the band and what the changes say are worked out again. */
  edited() {
    // What was refused or found wrong is told no more, and the request that waits for the block to be accepted is of an older draft.
    this.teller.withdraw();
    if (this.faults.length > 0) {
      this.faults = [];
      this.drawFaultsAgain();
      if (this.fileFaults !== undefined) mount(this.fileFaults);
    }
    this.drawBand();
    this.markChangesStale();
    this.try?.invalidate();
  }

  drawFaultsAgain() {
    this.drawFiles();
    this.drawRouteFaults();
  }

  // ---- the files ----

  /** The place of a file of the draft in the text of the screen: the places a rule file is loaded at. */
  placeKeys() {
    return this.draft.split ? ['before', 'after', 'off'] : ['before', 'off'];
  }

  drawFiles() {
    if (!this.alive || this.draft === null) return;
    const draft = this.draft;
    const busy = working.name !== null;
    // A file that was taken out and that the user put again under its name is the one that was put again.
    const shown = draft.rules.filter((file) => !(file.removed && draft.file(file.path) !== null));
    const listFor = (key) => {
      const files = shown.filter((file) => !file.removed && (key === 'on' ? file.placement === 'before' : file.placement === key));
      const removed = key === 'off' ? shown.filter((file) => file.removed) : [];
      const others = key === 'off' ? draft.others.filter((other) => !other.path.startsWith('crs/rules/')) : [];
      if (files.length + removed.length + others.length === 0) return el('p', { class: 'tc-muted tc-small' }, w('import.none_chosen'));
      return el('ol', { class: 'tc-files' }, files.map((file) => this.ruleRow(file, busy)), removed.map((file) => this.removedRow(file, busy)), others.map((other) => this.otherRow(other)));
    };
    for (const key of ['before', 'after', 'on', 'off']) mount(this.lists[key], listFor(key));
  }

  ruleRow(file, busy) {
    const draft = this.draft;
    const path = file.path;
    const place = el(
      'select',
      { class: 'tc-select tc-select--auto', 'aria-label': w('redit.place_of', { path }), disabled: busy, on: { change: (event) => this.run(path, () => draft.place(path, event.target.value)) } },
      this.placeKeys().map((key) => el('option', { value: key, selected: key === file.placement }, key === 'before' && !draft.split ? PLACES.on() : PLACES[key]())),
    );
    const loaded = file.placement !== 'off';
    const editable = draft.canEdit(file);
    return el(
      'li',
      { 'data-row': path },
      el('span', { class: 'tc-mono' }, path),
      file.origin === 'new' ? badge('info', w('redit.new')) : el('span', { class: 'tc-muted tc-small' }, bytesText(file.size)),
      this.faultLines(path),
      el(
        'span',
        { class: 'tc-actions' },
        place,
        loaded ? button('small quiet', '↑', () => this.run(path, () => draft.move(path, -1)), { 'aria-label': w('import.up', { name: path }), disabled: busy }) : null,
        loaded ? button('small quiet', '↓', () => this.run(path, () => draft.move(path, 1)), { 'aria-label': w('import.down', { name: path }), disabled: busy }) : null,
        file.state === 'bytes' && file.origin === 'new'
          ? null
          : button('small', editable ? w('redit.edit') : w('redit.file.show'), () => this.openFile(path, editable), { 'aria-label': editable ? w('redit.edit_of', { path }) : w('redit.file.show_of', { path }) }),
        button('small quiet', w('redit.delete'), () => this.run(path, () => draft.remove(path)), { 'aria-label': w('redit.delete_of', { path }), disabled: busy }),
      ),
    );
  }

  removedRow(file, busy) {
    return el(
      'li',
      { 'data-row': file.path, class: 'tc-muted' },
      el('span', { class: 'tc-mono' }, file.path),
      badge('muted', w('redit.removed')),
      el('span', { class: 'tc-actions' }, button('small quiet', w('redit.revert'), () => this.run(file.path, () => this.draft.restore(file.path)), { 'aria-label': w('redit.revert_of', { path: file.path }), disabled: busy })),
    );
  }

  /** A file that is read and not changed (not a rule file of the operator, and not of the CRS). */
  otherRow(other) {
    return el('li', { 'data-row': other.path }, el('span', { class: 'tc-mono' }, other.path), el('span', { class: 'tc-muted tc-small' }, bytesText(other.size)), el('span', { class: 'tc-actions' }, button('small', w('redit.file.show'), () => this.openFile(other.path, false), { 'aria-label': w('redit.file.show_of', { path: other.path }) })));
  }

  /** Does `change` to the draft, and draws what it changed; the focus stays on the file, whichever row it moved to. */
  run(path, change) {
    if (change() === false) return;
    this.edited();
    this.drawFiles();
    const { open } = this;
    if (open !== null && open.file !== null && this.draft.file(open.path) !== open.file) this.closeFile();
    const line = [...this.body.querySelectorAll('[data-row]')].find((item) => item.getAttribute('data-row') === path);
    line?.querySelector('button, select')?.focus();
  }

  crsPanel() {
    const draft = this.draft;
    if (draft.setup === null && draft.confs.length === 0 && draft.others.length === 0) return null;
    const data = draft.others.filter((other) => other.path.startsWith('crs/rules/')).length;
    const table = new Table({
      caption: w('redit.crs'),
      rowKey: (conf) => conf.path,
      empty: { title: w('status.none') },
      dense: true,
      columns: [
        { key: 'path', label: w('col.path'), value: (conf) => conf.path, mono: true, long: true },
        { key: 'size', label: w('col.size'), value: (conf) => conf.size, text: (conf) => bytesText(conf.size), num: true, tight: true, cell: (conf) => bytesText(conf.size) },
        {
          key: 'enabled',
          label: w('redit.crs.enabled'),
          value: (conf) => (conf.enabled ? 1 : 0),
          text: (conf) => (conf.enabled ? w('redit.crs.on').text() : w('redit.crs.off').text()),
          cell: (conf) => {
            const box = checkbox((checked) => {
              draft.toggle(conf.path, checked);
              this.edited();
            });
            box.checked = conf.enabled;
            box.disabled = !draft.split;
            bindAttribute(box, 'aria-label', w('redit.crs.toggle', { path: conf.path }));
            return box;
          },
        },
        { key: 'show', label: w('redit.file.column'), value: () => '', sortable: false, filter: false, cell: (conf) => button('small', w('redit.file.show'), () => this.openFile(conf.path, false), { 'aria-label': w('redit.file.show_of', { path: conf.path }) }) },
      ],
    });
    table.update({ rows: draft.confs });
    return panelWith(
      w('redit.crs.panel'),
      [],
      draft.setup === null ? null : [el('h3', {}, w('redit.setup')), el('ul', { class: 'tc-files' }, this.setupRow())],
      draft.confs.length === 0 ? null : [el('h3', {}, w('redit.crs')), draft.split ? null : el('p', { class: 'tc-muted tc-small' }, w('redit.crs.none_on')), table.node],
      data === 0 ? null : el('p', { class: 'tc-muted tc-small' }, w('redit.crs.data', { n: data })),
    ).node;
  }

  setupRow() {
    const file = this.draft.setup;
    const editable = this.draft.canEdit(file);
    return el(
      'li',
      { 'data-row': CRS_SETUP },
      el('span', { class: 'tc-mono' }, CRS_SETUP),
      el('span', { class: 'tc-muted tc-small' }, bytesText(file.size)),
      this.faultLines(CRS_SETUP),
      el('span', { class: 'tc-actions' }, button('small', editable ? w('redit.edit') : w('redit.file.show'), () => this.openFile(CRS_SETUP, editable), { 'aria-label': editable ? w('redit.edit_of', { path: CRS_SETUP }) : w('redit.file.show_of', { path: CRS_SETUP }) })),
    );
  }

  // ---- one file ----

  /** What is known of the file at `path` for reading it: where in the list of the generation (`index`), and the file of the draft if it has one. */
  targetOf(path) {
    const draft = this.draft;
    const file = draft.file(path);
    const entry = file ?? draft.confs.find((conf) => conf.path === path) ?? draft.others.find((other) => other.path === path) ?? null;
    return { file, index: entry === null ? -1 : (file?.origin === 'new' ? -1 : entry.index) };
  }

  /** The content of a file for a view: read from the generation, or (for a file that the user added) what the draft holds. */
  async contentOf({ file, index }) {
    if (file !== null && file.origin === 'new') {
      const data = file.original ?? file.text;
      return { path: file.path, size: new TextEncoder().encode(data).length, sha256: '', encoding: 'utf8', data };
    }
    return this.reader.read(index);
  }

  /** Opens the file at `path`: for editing in a text area when the draft takes the file, else to read. */
  async openFile(path, edit) {
    const draft = this.draft;
    const target = this.targetOf(path);
    const mine = { path, mode: edit ? 'edit' : 'view', state: 'loading', file: target.file };
    this.open = mine;
    this.drawFile();
    try {
      const reply = await this.contentOf(target);
      if (!this.alive || this.open !== mine || this.draft !== draft) return;
      // The file was taken out, or put again as another, while it was read.
      if (target.file !== null && draft.file(path) !== target.file) {
        this.closeFile();
        return;
      }
      if (target.file !== null) draft.fill(path, reply);
      mine.reply = reply;
      mine.state = 'done';
      if (edit && target.file !== null && draft.canEdit(target.file) && target.file.state === 'text') mine.mode = 'edit';
      else mine.mode = 'view';
    } catch (error) {
      if (!this.alive || this.open !== mine) return;
      mine.state = 'failed';
      mine.error = error;
    }
    this.drawFile();
    this.drawFiles();
  }

  closeFile() {
    this.open = null;
    this.drawFile();
  }

  drawFile() {
    const open = this.open;
    if (open === null) {
      mount(this.fileBox);
      return;
    }
    const close = button('small quiet', w('redit.file.close'), () => this.closeFile());
    const title = el('span', { class: 'tc-mono' }, open.path);
    if (open.state === 'loading') mount(this.fileBox, panelWith(title, [close], notice('info', w('gen.loading'))).node);
    else if (open.state === 'failed') mount(this.fileBox, panelWith(title, [close], notice('bad', failureWords(open.error, this.ctx.describe, { read: true }))).node);
    else if (open.mode === 'edit') this.drawEditor(open, close, title);
    else this.drawViewer(open, close, title);
  }

  drawViewer(open, close, title) {
    const file = this.draft.file(open.path);
    const locked = file !== null && file.lock !== null ? notice('info', LOCKS[file.lock]()) : null;
    mount(this.fileBox, panelWith(title, [close], locked, contentView(open.reply)).node);
  }

  drawEditor(open, close, title) {
    const draft = this.draft;
    const file = draft.file(open.path);
    const area = el('textarea', { class: 'tc-input tc-input--code', rows: 18, name: 'rule-content', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'none', wrap: 'off', 'aria-label': w('redit.content_of', { path: open.path }) });
    area.value = file.text;
    // Only what the note says is read out, not the text area that stands in the same panel.
    const note = el('div', { 'aria-live': 'polite' });
    const drawNote = () => mount(note, file.edited && file.eol === 'crlf' ? notice('info', w('redit.eol.crlf')) : null, file.edited && file.eol === 'mixed' ? notice('info', w('redit.eol.mixed')) : null);
    area.addEventListener('input', () => {
      draft.write(open.path, area.value);
      drawNote();
      this.edited();
    });
    const revert = button(
      'small quiet',
      w('redit.revert'),
      () => {
        draft.revert(open.path);
        area.value = file.text;
        drawNote();
        this.edited();
        area.focus();
      },
      { 'aria-label': w('redit.revert_of', { path: open.path }) },
    );
    this.fileFaults = el('div', { class: 'tc-stack' }, this.faultLines(open.path));
    mount(this.fileBox, panelWith(title, [revert, close], this.fileFaults, area, note).node);
    drawNote();
    area.focus();
  }

  // ---- adding a file ----

  addPanel() {
    const draft = this.draft;
    const name = new Field(w('redit.add.name'), textInput({ name: 'rule-name', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', placeholder: 'local.conf' }), { hint: w('redit.add.name_hint') });
    const placeId = nextId('field');
    const contentId = nextId('field');
    const place = el(
      'select',
      { class: 'tc-select tc-select--auto', name: 'rule-place', id: placeId },
      draft.placements().map((key) => el('option', { value: key, selected: key === (draft.split ? 'after' : 'before') }, key === 'before' && !draft.split ? PLACES.on() : PLACES[key]())),
    );
    const content = el('textarea', { class: 'tc-input tc-input--code', rows: 6, name: 'rule-new-content', id: contentId, spellcheck: 'false', autocomplete: 'off', autocapitalize: 'none', wrap: 'off' });
    const picked = el('input', { type: 'file', class: 'tc-file', name: 'rule-new-file' });
    const pick = new Field(w('redit.add.pick'), picked, { hint: w('redit.add.pick_hint'), asButton: true });
    const chosen = el('p', { class: 'tc-muted tc-small' });
    picked.addEventListener('change', () => {
      pick.valid();
      mount(chosen, picked.files.length === 0 ? null : picked.files[0].name);
    });
    const submit = async () => {
      const file = picked.files.length === 0 ? null : picked.files[0];
      const typed = name.control.value.trim();
      const given = typed === '' && file !== null ? file.name : typed;
      if (!NAME.test(given)) {
        name.invalid(w('import.p.name'));
        name.control.focus();
        return;
      }
      // A file over the size that a generation holds is not read: the API would refuse it after it was all read.
      if (file !== null && file.size > LIMITS.file) {
        pick.invalid(w('import.p.size'));
        return;
      }
      // The place that the list of choices has selected, or the one it starts with.
      let added = { name: given, placement: draft.placements().includes(place.value) ? place.value : draft.split ? 'after' : 'before', text: content.value };
      if (file !== null) {
        try {
          const bytes = await readBytes(file);
          try {
            added = { ...added, text: '', original: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
          } catch {
            added = { ...added, text: '', bytes };
          }
        } catch {
          name.invalid(w('import.read_failed'));
          return;
        }
      }
      if (!this.alive || this.draft !== draft) return;
      const done = draft.add(added);
      if (!done.ok) {
        name.invalid(done.code === 'twice' ? w('import.p.twice') : w('import.p.name'));
        name.control.focus();
        return;
      }
      name.valid();
      name.control.value = '';
      content.value = '';
      picked.value = '';
      mount(chosen);
      this.edited();
      this.drawFiles();
    };
    return panelWith(w('redit.add'), [], name.node, el('div', { class: 'tc-field' }, el('label', { class: 'tc-label', for: placeId }, w('redit.add.place')), place), el('div', { class: 'tc-field' }, el('label', { class: 'tc-label', for: contentId }, w('redit.add.content')), content), pick.node, chosen, el('div', { class: 'tc-actions' }, button('', w('redit.add'), submit))).node;
  }

  // ---- the routes and the mode ----

  routesPanel() {
    const box = this.routeRows.box;
    return panelWith(w('import.routes'), [], el('p', { class: 'tc-muted tc-small' }, w('import.routes_hint')), box, this.routeNote, el('div', { class: 'tc-actions' }, button('small', w('import.route_add'), () => this.routeRows.add(true)))).node;
  }

  onRoutes() {
    this.draft.setRows(this.routeRows.values());
    this.edited();
    this.drawRouteFaults();
  }

  /** The lines of the routes that the check found wrong. */
  drawRouteFaults() {
    const at = new Set(this.faults.filter((fault) => fault.code === 'route').map((fault) => fault.at));
    this.routeRows.lines.forEach((line, index) => (at.has(index) ? line.path.invalid(w('import.r.path')) : line.path.valid()));
    mount(
      this.routeNote,
      this.faults.some((fault) => fault.code === 'routes_many') ? notice('bad', w('import.r.many')) : null,
      this.faults.filter((fault) => fault.routes === true).map((fault) => notice('bad', fault.words)),
    );
  }

  modePanel() {
    const draft = this.draft;
    const box = checkbox((checked) => {
      draft.setDetectOnly(checked);
      mount(this.modeNote, !checked && draft.wasDetectOnly ? notice('warn', w('redit.mode_block')) : null);
      this.edited();
    });
    box.checked = draft.detectOnly;
    return panelWith(w('col.mode'), [], choice(w('import.detect'), box, w('import.detect_hint')), this.modeNote).node;
  }

  // ---- what the draft changes ----

  changesPanel() {
    const details = el('details', { class: 'tc-panel tc-details' }, el('summary', {}, w('redit.changes')), this.changesBox);
    details.addEventListener('toggle', () => {
      if (details.open) this.drawChanges();
    });
    this.changesDetails = details;
    return details;
  }

  /** Works out what the draft changes and the difference of the files, once for what the draft is now. */
  drawChanges() {
    const draft = this.draft;
    const built = draft.build();
    if (built.faults !== undefined) {
      mount(this.changesBox, notice('info', w('redit.changes.faults')));
      return;
    }
    const counted = countLines(draft, built.changes);
    const files = built.changes
      .filter((change) => change.area === 'file')
      .map((change) => ({ path: change.path, ...draft.versions(change.path) }))
      .filter((version) => version.before !== null && version.after !== null);
    this.changesFor = draft.revision;
    mount(this.changesBox, built.changes.length === 0 ? el('p', { class: 'tc-muted' }, w('edit.bar.unchanged')) : [changeList(draft, counted), diffView(diffFiles(files))]);
  }

  /** The difference that is shown was worked out for an older draft: it is told, and worked out again when the user asks. */
  markChangesStale() {
    if (this.changesDetails === undefined || !this.changesDetails.open || this.changesFor === this.draft.revision) return;
    mount(this.changesBox, notice('info', w('redit.changes.stale'), ' ', button('small', w('screen.reload'), () => this.drawChanges())));
  }

  // ---- trying ----

  /** Opens the panel of the try and takes the focus to its first field (the button of the band has no other place to go). */
  openTry() {
    this.tryDetails.open = true;
    this.tryDetails.scrollIntoView?.();
    (this.try.fields.host ?? this.try.fields.query).control.focus();
  }

  /** The edit that the panel tries: the body that a saving would send, or why there is none (the faults of the draft are shown where they are). */
  tryEdit() {
    const built = this.draft.build();
    if (built.faults !== undefined) {
      this.showFaults(built.faults);
      return { words: w('try.draft_faults') };
    }
    return { body: built.body };
  }

  // ---- saving ----

  async save() {
    const draft = this.draft;
    if (!draft.changed || working.name !== null) return;
    const revision = draft.revision;
    const built = draft.build();
    if (built.faults !== undefined) {
      this.showFaults(built.faults);
      return;
    }
    const size = bodySize(built.body, this.maxBody);
    if (size.tooLarge) {
      this.showFaults([{ code: 'body' }]);
      return;
    }
    await this.ctx.refreshStatus();
    const yes = await askSave(this.layer, draft, built, { status: this.ctx.status().data, size });
    if (!yes || !this.alive || heldRuleDraft() !== draft || draft.revision !== revision) return;
    mount(this.results);
    this.teller.withdraw();
    this.faults = [];
    this.drawFaultsAgain();
    await sendSaving(this.ctx, built.body, 'edit', { draft, revision });
  }

  /** Shows what the check found wrong, at the file, the line of the routes or the band, and takes the focus to the first of them. */
  showFaults(faults) {
    this.faults = faults;
    this.drawBand();
    this.drawFiles();
    this.drawRouteFaults();
    const first = faults[0];
    const file = first.path === undefined ? null : this.draft.file(first.path);
    if (file !== null) this.openFile(first.path, this.draft.canEdit(file));
    else if (first.at !== undefined) this.routeRows.lines[first.at]?.path.control.focus();
    else if (first.routes === true) this.routeRows.lines[0]?.host.control.focus();
  }

  /** The API refused the saving for what `subject` names: a file of the draft or its routes. Puts `words` there; false when it names neither. */
  bindRefusal(subject, words) {
    const draft = this.draft;
    if (draft === null || heldRuleDraft() !== draft) return false;
    if (subject === 'routes') this.showFaults([{ code: 'api', routes: true, words }]);
    else if (draft.file(subject) !== null) this.showFaults([{ code: 'api', path: subject, words }]);
    else return false;
    return true;
  }

  async discard() {
    const draft = this.draft;
    if (draft.changed) {
      const yes = await confirmChange(this.layer, { title: w('redit.discard.title'), lines: [el('p', {}, w('redit.discard.what'))], confirm: w('redit.discard'), tone: 'danger' });
      if (!yes || !this.alive || heldRuleDraft() !== draft) return;
    }
    forgetRuleDraft();
    this.ctx.navigate(hashOf('generations', { id: draft.base }));
  }
}

function mountEdit(ctx, root, route) {
  const screen = new EditScreen(ctx, root, route);
  return { stop: () => screen.stop(), show: (next) => screen.show(next) };
}

export const screens = [{ id: 'edit', title: w('nav.rules_edit'), least: 'operator', route: { id: isFingerprint }, mount: mountEdit }];

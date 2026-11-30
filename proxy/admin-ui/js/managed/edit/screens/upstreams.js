// The screen of the upstream groups: the default group, the list of the groups, and one panel below the list that edits
// the group that is open (its servers, how a server is chosen, the engine that inspects what goes to it, TLS with the
// file of its authorities, the health check of its servers, and the sticky sessions that keep a client on one of them).
// What is typed goes to the draft, and nothing is saved here: the band above the form checks and saves it. The list is
// drawn again with every change and the panel is not, so that what is typed and the focus stay. Nothing runs when the
// module is loaded.

import { badge, button, el, mount, notice } from '../../../dom.js';
import { lazy, t, w } from '../../../i18n.js';
import { ENGINE_IDS, bytesText, checkbox, choice, defaultEngine, engineBadge, engineName, engineStates, fingerprintView, panelWith } from '../../../parts.js';
import { Table } from '../../../table.js';
import { mountScreen } from '../../screen.js';
import { EditScreen } from '../bar.js';
import { caKey } from '../draft.js';
import { Rows, fileBox, numberBox, selectBox, textBox } from '../form.js';
import { HEALTH_FIELDS, STICKY_FIELDS, keyHasName } from '../items.js';
import { pemProblem, pickPem } from '../pem.js';

/** The marks of a group in the list: the tone of the badge, its words and the same words as text. */
const MARKS = {
  default: { tone: 'info', words: () => w('edit.mark.default'), text: () => t('edit.mark.default') },
  fresh: { tone: 'info', words: () => w('edit.mark.new'), text: () => t('edit.mark.new') },
  changed: { tone: 'warn', words: () => w('edit.mark.changed'), text: () => t('edit.mark.changed') },
  fault: { tone: 'bad', words: () => w('edit.mark.fault'), text: () => t('edit.mark.fault') },
};

/** The ways that a group chooses a server and the kinds of key of a hash: the word that a version holds, its words and the same words as text. */
const BALANCES = [
  { value: 'round_robin', words: () => w('edit.balance.round_robin'), text: () => t('edit.balance.round_robin') },
  { value: 'least_conn', words: () => w('edit.balance.least_conn'), text: () => t('edit.balance.least_conn') },
  { value: 'hash', words: () => w('edit.balance.hash'), text: () => t('edit.balance.hash') },
];
const HASH_POLICIES = [
  { value: 'client_ip', words: () => w('edit.hash.client_ip'), text: () => t('edit.hash.client_ip') },
  { value: 'header', words: () => w('edit.hash.header'), text: () => t('edit.hash.header') },
  { value: 'cookie', words: () => w('edit.hash.cookie'), text: () => t('edit.hash.cookie') },
];

/** The values of `SameSite` of a cookie: the word that a version holds and its words. */
const SAME_SITES = [
  { value: 'lax', words: () => w('edit.sticky.lax') },
  { value: 'strict', words: () => w('edit.sticky.strict') },
  { value: 'none', words: () => w('edit.sticky.none') },
];

/** The options of a choice among `kinds`, after `before`; a word that a version holds and that is none of them stays, so that the choice does not read as another. */
function choices(kinds, current, before = []) {
  const options = [...before, ...kinds.map((kind) => ({ value: kind.value, label: kind.words() }))];
  if (current !== '' && !kinds.some((kind) => kind.value === current)) options.push({ value: current, label: current });
  return options;
}

/** The places that stay when the panel of a group is drawn again. */
const OUTSIDE_PANEL = new Set(['default:default', 'groups:notice']);
const SERVER_FIELDS = ['address', 'weight', 'max_fails', 'fail_timeout_ms'];

const nameOf = (group) => (group.name.trim() === '' ? w('edit.group.unnamed') : group.name.trim());

class UpstreamsScreen extends EditScreen {
  constructor(ctx, root) {
    super(ctx, root, w('nav.upstreams'), w('edit.upstreams.intro'), 'upstreams');
    /** The draft that the list was drawn from. */
    this.shown = null;
    this.defaultBox = el('div');
    /** The choice of the default group, and the groups that it was last drawn from. */
    this.defaultField = null;
    this.defaultKey = null;
    /** What the lines of the list were last drawn from. */
    this.listKey = null;
    this.groupsNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    /** The notice that the two processes have another default engine, and whether it is drawn. */
    this.defaultsNote = el('div', { class: 'tc-stack' });
    this.defaultsDiffer = null;
    this.panelBox = el('div');
    /** The group whose panel is drawn, what shows the file of its authorities, the rows of its servers, and the part with its button that takes it away. */
    this.panelOf = null;
    this.caShown = null;
    this.rows = null;
    this.removeBox = null;
    this.removeKey = null;
    /** The notices of the engine of the open group, and what they were last drawn from. */
    this.engineNote = null;
    this.engineNoteKey = null;
    this.addButton = button('small', w('edit.upstreams.add'), () => this.addGroup());
    this.table = new Table({
      caption: w('edit.upstreams.caption'),
      rowKey: (group) => String(group.cid),
      empty: { title: w('edit.upstreams.empty') },
      fold: true,
      columns: [
        { key: 'name', label: w('edit.col.name'), value: (group) => group.name.trim(), mono: true, long: true, text: (group) => this.nameText(group), cell: (group) => this.nameCell(group) },
        { key: 'servers', label: w('edit.col.servers'), value: (group) => group.servers.length, num: true, filter: false },
        { key: 'tls', label: w('edit.col.tls'), value: (group) => (group.tls ? 1 : 0), filter: false, cell: (group) => (group.tls ? w('edit.col.tls_on') : '—') },
        { key: 'engine', label: w('col.engine'), value: (group) => this.engineOf(group) ?? '', text: (group) => this.engineText(group), cell: (group) => this.engineCell(group) },
        { key: 'routes', label: w('edit.col.routes'), value: (group) => this.shown.uses(group.cid).routes, num: true, filter: false },
        { key: 'marks', label: w('col.state'), value: (group) => this.marksOf(group).map((name) => MARKS[name].text()).join(' '), cell: (group) => this.marksCell(group) },
        { key: 'actions', label: w('col.actions'), value: () => '', sortable: false, filter: false, cell: (group) => button('small', w('edit.upstreams.edit'), () => this.openGroup(group.cid)) },
      ],
    });
    mount(this.form, panelWith(w('edit.upstreams.default_title'), [], this.defaultBox).node, panelWith(w('edit.upstreams.list_title'), [this.addButton], this.groupsNote, this.defaultsNote, this.table.node).node, this.panelBox);
  }

  drawForm(draft) {
    this.places.clear();
    this.placeNote('groups', 'notice', this.groupsNote);
    this.defaultKey = null;
    this.listKey = null;
    this.drawPanel(draft);
  }

  drawList(draft) {
    this.shown = draft;
    this.drawDefault(draft);
    // Only when a line would change: a drawing writes the count, which is read out, and takes the focus from a button of the list.
    const key = JSON.stringify([defaultEngine(this.data?.status).name, draft.groups.map((group) => [group.cid, group.name, group.servers.length, group.tls, group.engine, group.balance, group.hash_policy, group.hash_key, draft.uses(group.cid).routes, this.marksOf(group)])]);
    if (key !== this.listKey) {
      this.listKey = key;
      this.table.update({ rows: draft.groups, loading: false });
    }
    this.drawRemove(draft);
    const { differs } = defaultEngine(this.data?.status);
    if (differs !== this.defaultsDiffer) {
      this.defaultsDiffer = differs;
      mount(this.defaultsNote, differs ? notice('warn', w('engine.defaults_differ')) : null);
    }
    this.drawEngineNote(draft.group(this.panelOf));
  }

  // ---- the default group ----

  /** The choice of the default group; made again only when a group has changed, and the focus moves to the new one. */
  drawDefault(draft) {
    const key = JSON.stringify(draft.groups.map((group) => [group.cid, group.name]));
    if (key === this.defaultKey) return;
    this.defaultKey = key;
    const focused = this.defaultField !== null && globalThis.document.activeElement === this.defaultField.control;
    const options = [{ value: '', label: w('edit.upstreams.no_default') }, ...draft.groups.map((group) => ({ value: group.cid, label: nameOf(group) }))];
    this.defaultField = selectBox(w('edit.upstreams.default'), options, draft.defaultRef.cid ?? '', { hint: w('edit.upstreams.default_hint'), onChange: (value) => draft.setDefault(value) });
    this.placeField('default', 'default', this.defaultField);
    mount(this.defaultBox, this.defaultField.node);
    if (focused) this.defaultField.control.focus();
  }

  // ---- the list ----

  marksOf(group) {
    const draft = this.shown;
    const names = [];
    if (draft.defaultRef.cid === group.cid) names.push('default');
    if (group.fresh) names.push('fresh');
    else if (draft.groupChanged(group)) names.push('changed');
    if (draft.faults.some((one) => one.panel === group.cid)) names.push('fault');
    return names;
  }

  /** The method of `group` for the list, as text: nothing for the weighted round robin, which a group has when it names no method. */
  balanceText(group) {
    if (group.balance === 'round_robin') return '';
    return BALANCES.find((one) => one.value === group.balance)?.text() ?? group.balance;
  }

  /** The key of the hash of `group` for the list, as text: the kind of key and, for a header or a cookie, its name; nothing for a group that does not hash or has no kind yet. */
  keyText(group) {
    if (group.balance !== 'hash') return '';
    const kind = HASH_POLICIES.find((one) => one.value === group.hash_policy)?.text() ?? group.hash_policy;
    return keyHasName(group.hash_policy) ? `${kind} ${group.hash_key.trim()}`.trim() : kind;
  }

  /** The text of the name of `group` in the list, which the filter looks in: the name and the words of its method. */
  nameText(group) {
    return [group.name.trim(), this.balanceText(group), this.keyText(group)].filter((part) => part !== '').join(' ');
  }

  /** The name of `group` in the list, with its method and the key of a hash behind it when it does not have the weighted round robin. */
  nameCell(group) {
    if (this.balanceText(group) === '') return nameOf(group);
    const key = this.keyText(group);
    const marks = [badge('muted', lazy(() => this.balanceText(group)))];
    if (key !== '') marks.push(el('span', { class: 'tc-muted tc-small' }, lazy(() => this.keyText(group))));
    return el('span', {}, nameOf(group), ' ', el('span', { class: 'tc-badges' }, marks));
  }

  /** The engine that inspects what goes to `group`: the one it names, else the default engine (null when that is not known). */
  engineOf(group) {
    return group.engine === '' ? defaultEngine(this.data?.status).name : group.engine;
  }

  /** The words of the engine of `group` in the list; for a default engine that is not known, the words that say so. */
  engineText(group) {
    const engine = this.engineOf(group);
    return engine === null ? t('engine.default_name') : engineName(engine);
  }

  engineCell(group) {
    const engine = this.engineOf(group);
    if (engine === null) return w('engine.default_name');
    return el('span', { class: 'tc-badges' }, engineBadge(engine), group.engine === '' ? el('span', { class: 'tc-muted tc-small' }, w('edit.engine.by_default')) : null);
  }

  marksCell(group) {
    const names = this.marksOf(group);
    return names.length === 0 ? null : el('span', { class: 'tc-badges' }, names.map((name) => badge(MARKS[name].tone, MARKS[name].words())));
  }

  addGroup() {
    if (this.shown === null) return;
    this.openGroup(this.shown.addGroup().cid);
  }

  /** Opens the panel of the group `cid` and puts the focus on its name. */
  openGroup(cid) {
    const draft = this.shown;
    draft.openPanels.upstreams = cid;
    this.drawPanel(draft);
    this.showFaults(draft);
    this.places.get(`${cid}:name`)?.box.control.focus();
  }

  closePanel(draft) {
    const cid = draft.openPanels.upstreams;
    draft.openPanels.upstreams = null;
    this.drawPanel(draft);
    if (!this.table.focusRow(String(cid))) this.root.querySelector('h1')?.focus();
  }

  // ---- the panel of a group ----

  drawPanel(draft) {
    for (const key of [...this.places.keys()]) {
      if (!OUTSIDE_PANEL.has(key)) this.places.delete(key);
    }
    const group = draft.group(draft.openPanels.upstreams);
    this.panelOf = group === null ? null : group.cid;
    this.caShown = null;
    this.removeKey = null;
    if (group === null) {
      this.rows = null;
      this.removeBox = null;
      this.engineNote = null;
      mount(this.panelBox);
      return;
    }
    const name = textBox(w('edit.group.name'), group.name, { required: true, hint: w('edit.group.name_hint'), onInput: (value) => draft.write(group, 'name', value) });
    this.placeField(group.cid, 'name', name);
    const serversNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.placeNote(group.cid, 'servers', serversNote);
    this.engineNote = el('div', { class: 'tc-stack' });
    this.engineNoteKey = null;
    this.rows = new Rows();
    for (const server of group.servers) this.rows.add(this.serverLine(draft, group, server));
    this.removeBox = el('div', { class: 'tc-actions' });
    mount(
      this.panelBox,
      panelWith(
        w('edit.group.title'),
        [button('small quiet', w('edit.group.close'), () => this.closePanel(draft))],
        name.node,
        this.engineBox(draft, group).node,
        this.engineNote,
        this.balancePart(draft, group),
        el('h3', {}, w('edit.group.servers')),
        serversNote,
        this.rows.node,
        el('div', { class: 'tc-actions' }, button('small', w('edit.server.add'), () => this.addServer(draft, group))),
        this.tlsPart(draft, group),
        this.healthPart(draft, group),
        this.stickyPart(draft, group),
        this.removeBox,
      ).node,
    );
    this.drawRemove(draft);
    this.drawEngineNote(group);
  }

  /** The choice of the engine of `group`: the default engine, or one of the engines. */
  engineBox(draft, group) {
    const { name } = defaultEngine(this.data?.status);
    const options = [
      { value: '', label: name === null ? w('engine.default_name') : lazy(() => t('edit.engine.default_of', { engine: engineName(name) })) },
      ...ENGINE_IDS.map((engine) => ({ value: engine, label: lazy(() => engineName(engine)) })),
    ];
    // A word that is not an engine stays in the choice, so that the choice does not read as the default engine: the check refuses it.
    if (group.engine !== '' && !ENGINE_IDS.includes(group.engine)) options.push({ value: group.engine, label: group.engine });
    const box = selectBox(w('col.engine'), options, group.engine, {
      hint: w('edit.group.engine_hint'),
      onChange: (value) => {
        draft.write(group, 'engine', value);
        this.drawEngineNote(group);
      },
    });
    this.placeField(group.cid, 'engine', box);
    return box;
  }

  /**
   * The choice of how `group` chooses a server and, for a hash, the kind of its key and the name of the header or cookie
   * that holds it. The two fields of the hash are hidden while they do not apply, and what they hold stays in the draft.
   */
  balancePart(draft, group) {
    const key = textBox(w('edit.group.hash_key'), group.hash_key, { required: true, hint: w('edit.group.hash_key_hint'), onInput: (value) => draft.write(group, 'hash_key', value) });
    key.node.hidden = !keyHasName(group.hash_policy);
    const policy = selectBox(w('edit.group.hash_policy'), choices(HASH_POLICIES, group.hash_policy, [{ value: '', label: w('edit.group.hash_policy_unset') }]), group.hash_policy, {
      hint: w('edit.group.hash_policy_hint'),
      onChange: (value) => {
        draft.setHashPolicy(group, value);
        key.node.hidden = !keyHasName(value);
      },
    });
    const hash = el('div', { class: 'tc-fields' }, policy.node, key.node);
    hash.hidden = group.balance !== 'hash';
    const balance = selectBox(w('edit.group.balance'), choices(BALANCES, group.balance), group.balance, {
      hint: w('edit.group.balance_hint'),
      onChange: (value) => {
        draft.setBalance(group, value);
        hash.hidden = value !== 'hash';
      },
    });
    this.placeField(group.cid, 'balance', balance);
    this.placeField(group.cid, 'hash_policy', policy);
    this.placeField(group.cid, 'hash_key', key);
    return el('div', { class: 'tc-stack' }, balance.node, hash);
  }

  /**
   * What the screen knows before a saving of the engine of `group`, from the status and the file that it read: no
   * generation is chosen for the engine, the proxy does not run it or is starting it, or the file has no inspector for
   * ModSecurity. What it cannot know is left to the check. Drawn again only when the notices change.
   */
  drawEngineNote(group) {
    if (group === null || this.engineNote === null) return;
    const status = this.data?.status;
    const engine = this.engineOf(group);
    const state = engine === null ? undefined : engineStates(status).find((one) => one.engine === engine);
    const words = { engine: engine === null ? '' : engineName(engine) };
    const notes = [];
    if (state !== undefined && state.running !== null) {
      // An engine counts as running when the proxy has it and its kernel is ready; one that is starting is waited for, and one that is stopping or has stopped or failed is not running.
      if (state.current === null) notes.push(['unchosen', notice('warn', w('edit.engine.unchosen', words))]);
      else if (state.phase === 'starting') notes.push(['starting', notice('warn', w('edit.engine.starting', words))]);
      else if (state.running === false || state.phase !== 'ready') notes.push(['unstarted', notice('warn', w('edit.engine.unstarted', words))]);
    }
    if (engine === 'modsecurity' && this.data?.file?.modsecurity === false) notes.push(['no_inspector', notice('warn', w('edit.engine.no_inspector'))]);
    const key = `${group.cid} ${engine} ${notes.map(([id]) => id).join(' ')}`;
    if (key === this.engineNoteKey) return;
    this.engineNoteKey = key;
    mount(this.engineNote, notes.map(([, node]) => node));
  }

  /** Opens the panel that holds the fault first: the first fault of the draft has made it the open one. */
  openFault(fault, draft) {
    if (fault.panel !== null && fault.panel !== this.panelOf) this.drawPanel(draft);
    super.openFault(fault, draft);
  }

  serverLine(draft, group, server) {
    const input = (key) => (value) => draft.write(server, key, value);
    const address = textBox(w('edit.server.address'), server.address, { required: true, hint: w('edit.server.address_hint'), placeholder: '192.0.2.10:8080', onInput: input('address') });
    const weight = numberBox(w('edit.server.weight'), server.weight, { hint: w('edit.server.weight_hint'), onInput: input('weight') });
    const maxFails = numberBox(w('edit.server.max_fails'), server.max_fails, { hint: w('edit.server.max_fails_hint'), onInput: input('max_fails') });
    const timeout = numberBox(w('edit.server.fail_timeout'), server.fail_timeout_ms, { hint: w('edit.server.fail_timeout_hint'), onInput: input('fail_timeout_ms') });
    this.placeField(server.cid, 'address', address);
    this.placeField(server.cid, 'weight', weight);
    this.placeField(server.cid, 'max_fails', maxFails);
    this.placeField(server.cid, 'fail_timeout_ms', timeout);
    const backup = checkbox((checked) => draft.write(server, 'backup', checked));
    backup.checked = server.backup;
    const line = { node: null, address };
    const remove = button('small quiet', w('edit.server.remove'), () => {
      draft.removeServer(group, server.cid);
      for (const field of SERVER_FIELDS) this.places.delete(`${server.cid}:${field}`);
      this.rows.remove(line);
    });
    line.node = el('div', { class: 'tc-rows__row tc-rows__row--server' }, address.node, weight.node, maxFails.node, timeout.node, choice(w('edit.server.backup'), backup), remove);
    return line;
  }

  addServer(draft, group) {
    const line = this.serverLine(draft, group, draft.addServer(group));
    this.rows.add(line);
    this.showFaults(draft);
    line.address.control.focus();
  }

  /** The part of a panel for TLS. Turned off, what it holds stays in the draft. */
  tlsPart(draft, group) {
    const box = el('div', { class: 'tc-stack' });
    box.hidden = !group.tls;
    const use = checkbox((checked) => {
      draft.write(group, 'tls', checked);
      box.hidden = !checked;
      if (checked) return;
      // What is hidden cannot be corrected.
      draft.clearFault(group.cid, 'ca');
      draft.clearFault(group.cid, 'server_name');
    });
    use.checked = group.tls;
    const chosen = el('div', {}, this.caView(draft, group));
    this.caShown = { cid: group.cid, node: chosen };
    const ca = fileBox(w('edit.tls.choose'), { hint: w('edit.tls.ca_hint'), onFile: (file) => this.chooseCa(draft, group, file) });
    this.placeField(group.cid, 'ca', ca);
    const serverName = textBox(w('edit.tls.server_name'), group.server_name, { hint: w('edit.tls.server_name_hint'), onInput: (value) => draft.write(group, 'server_name', value) });
    this.placeField(group.cid, 'server_name', serverName);
    mount(box, ca.node, chosen, serverName.node);
    return el('div', { class: 'tc-stack' }, choice(w('edit.tls.use'), use, w('edit.tls.use_hint')), box);
  }

  /**
   * The part of a panel for the health check of the servers of `group`: the path that is requested and the `Host` that is
   * sent, how often and how long, how many checks in a row take a server out and put it back, and the range of the status
   * codes that count as a success. Turned off, what it holds stays in the draft.
   */
  healthPart(draft, group) {
    const box = el('div', { class: 'tc-stack' });
    box.hidden = !group.health;
    const use = checkbox((checked) => {
      draft.write(group, 'health', checked);
      box.hidden = !checked;
      if (checked) return;
      // What is hidden cannot be corrected.
      for (const field of HEALTH_FIELDS) draft.clearFault(group.cid, field);
    });
    use.checked = group.health;
    const number = (field, label, hint) => numberBox(label, group[field], { required: false, hint, onInput: (value) => draft.write(group, field, value) });
    const boxes = {
      health_path: textBox(w('edit.health.path'), group.health_path, { required: true, hint: w('edit.health.path_hint'), placeholder: '/healthz', onInput: (value) => draft.write(group, 'health_path', value) }),
      health_host: textBox(w('edit.health.host'), group.health_host, { hint: w('edit.health.host_hint'), onInput: (value) => draft.write(group, 'health_host', value) }),
      health_interval_ms: number('health_interval_ms', w('edit.health.interval'), w('edit.health.interval_hint')),
      health_timeout_ms: number('health_timeout_ms', w('edit.health.timeout'), w('edit.health.timeout_hint')),
      health_fails: number('health_fails', w('edit.health.fails'), w('edit.health.fails_hint')),
      health_passes: number('health_passes', w('edit.health.passes'), w('edit.health.passes_hint')),
      health_from: number('health_from', w('edit.health.from'), w('edit.health.from_hint')),
      health_to: number('health_to', w('edit.health.to'), w('edit.health.to_hint')),
    };
    for (const [field, one] of Object.entries(boxes)) this.placeField(group.cid, field, one);
    mount(box, el('div', { class: 'tc-fields' }, Object.values(boxes).map((one) => one.node)));
    return el('div', { class: 'tc-stack' }, choice(w('edit.health.use'), use, w('edit.health.use_hint')), box);
  }

  /**
   * The part of a panel for the sticky sessions of `group`: the name, the lifetime, the path and the domain of the cookie
   * that names the server that answered, its `SameSite`, and whether a script of the page can read it. Turned off, what it
   * holds stays in the draft.
   */
  stickyPart(draft, group) {
    const box = el('div', { class: 'tc-stack' });
    box.hidden = !group.sticky;
    const use = checkbox((checked) => {
      draft.write(group, 'sticky', checked);
      box.hidden = !checked;
      if (checked) return;
      // What is hidden cannot be corrected.
      for (const field of STICKY_FIELDS) draft.clearFault(group.cid, field);
    });
    use.checked = group.sticky;
    const text = (field, label, hint) => textBox(label, group[field], { hint, onInput: (value) => draft.write(group, field, value) });
    const boxes = {
      sticky_cookie: text('sticky_cookie', w('edit.sticky.cookie'), w('edit.sticky.cookie_hint')),
      sticky_ttl_ms: numberBox(w('edit.sticky.ttl'), group.sticky_ttl_ms, { required: false, hint: w('edit.sticky.ttl_hint'), onInput: (value) => draft.write(group, 'sticky_ttl_ms', value) }),
      sticky_path: text('sticky_path', w('edit.sticky.path'), w('edit.sticky.path_hint')),
      sticky_domain: text('sticky_domain', w('edit.sticky.domain'), w('edit.sticky.domain_hint')),
      sticky_same_site: selectBox(w('edit.sticky.same_site'), choices(SAME_SITES, group.sticky_same_site, [{ value: '', label: w('edit.sticky.same_site_default') }]), group.sticky_same_site, {
        hint: w('edit.sticky.same_site_hint'),
        onChange: (value) => draft.write(group, 'sticky_same_site', value),
      }),
    };
    for (const [field, one] of Object.entries(boxes)) this.placeField(group.cid, field, one);
    const httpOnly = checkbox((checked) => draft.write(group, 'sticky_http_only', checked));
    httpOnly.checked = group.sticky_http_only;
    mount(box, el('div', { class: 'tc-fields' }, Object.values(boxes).map((one) => one.node)), choice(w('edit.sticky.http_only'), httpOnly, w('edit.sticky.http_only_hint')));
    return el('div', { class: 'tc-stack' }, choice(w('edit.sticky.use'), use, w('edit.sticky.use_hint')), box);
  }

  /** What is known of the file of the authorities of a group: the name and the size of one chosen here, and its fingerprint; never what is in it. */
  caView(draft, group) {
    if (group.ca === '') return el('span', { class: 'tc-muted tc-small' }, w('edit.tls.ca_none'));
    const file = draft.files.get(group.ca);
    return el('span', { class: 'tc-actions' }, file === undefined ? null : [el('span', { class: 'tc-mono' }, file.name), el('span', { class: 'tc-muted tc-small' }, bytesText(file.size))], fingerprintView(group.ca, { copy: false }));
  }

  /** Reads the file of the authorities of `group`. What is wrong with it is a fault of the draft, and the panel that is shown by then shows what was chosen. */
  async chooseCa(draft, group, file) {
    const outcome = await pickPem(draft, caKey(group.cid), file);
    if (outcome === null) return;
    if (outcome.problem !== undefined) {
      draft.putFault({ screen: 'upstreams', panel: group.cid, cid: group.cid, field: 'ca', words: pemProblem(outcome.problem) });
      return;
    }
    draft.useFile(group, 'ca', outcome.pem);
    if (this.caShown?.cid === group.cid) mount(this.caShown.node, this.caView(draft, group));
  }

  /** The button that takes the open group away, or why it cannot; drawn again only when that changes, so that it keeps the focus. */
  drawRemove(draft) {
    const group = draft.group(this.panelOf);
    if (group === null || this.removeBox === null) return;
    const { routes, isDefault } = draft.uses(group.cid);
    const last = draft.groups.length === 1;
    const key = `${routes} ${isDefault} ${last}`;
    if (key === this.removeKey) return;
    this.removeKey = key;
    let why = null;
    if (routes > 0) why = w('edit.group.used_by_routes', { n: routes });
    else if (isDefault) why = w('edit.group.is_default');
    else if (last) why = w('edit.group.last');
    const remove = () => {
      if (!draft.removeGroup(group.cid)) return;
      this.drawPanel(draft);
      this.root.querySelector('h1')?.focus();
    };
    mount(this.removeBox, button('small danger', w('edit.group.remove'), remove, { disabled: why !== null }), why === null ? null : el('span', { class: 'tc-muted tc-small' }, why));
  }
}

export const screens = [{ id: 'upstreams', title: w('nav.upstreams'), least: 'operator', mount: mountScreen(UpstreamsScreen) }];

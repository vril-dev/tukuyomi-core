// The policy screen edits global and per-host settings for access control, rate limits, WAF detection headers, the IP
// reputation and the bodies of two responses of the proxy (those of a block by a rule, and of a failure of an upstream).
// A host policy holds, for the requests of its hosts, each of the two parts and each of the two response bodies in one of
// three states: inherited from the global one, its own in the place of the global one, or not used; the WAF detection
// headers and the IP reputation are two more choices of three states, inherited, on or off. The list of the host policies is above one panel that edits the
// policy that is open. What is typed goes to the draft, and nothing is saved here: the band above the form checks and
// saves it. A global part can be turned off, and a part of a host policy can be put in another state, and what it holds
// stays in the draft meanwhile. A body is shown as text in a box and nowhere as markup. The list is drawn again with
// every change and the panel is not, so that what is typed and the focus stay. Nothing runs when the module is loaded.

import { badge, button, el, mount, notice } from '../../../dom.js';
import { lazy, t, w } from '../../../i18n.js';
import { checkbox, choice, nextId, panelWith } from '../../../parts.js';
import { Table } from '../../../table.js';
import { mountScreen } from '../../screen.js';
import { EditScreen, unreachedNotice } from '../bar.js';
import { linesBox, numberBox, selectBox, textBox } from '../form.js';
import { RESPONSE_MAX, RESPONSE_TYPES, linesOf, responseSize } from '../items.js';

/** The marks of a host policy in the list: the tone of the badge, its words and the same words as text. */
const MARKS = {
  fresh: { tone: 'info', words: () => w('edit.mark.new'), text: () => t('edit.mark.new') },
  changed: { tone: 'warn', words: () => w('edit.mark.changed'), text: () => t('edit.mark.changed') },
  fault: { tone: 'bad', words: () => w('edit.mark.fault'), text: () => t('edit.mark.fault') },
};

/** The states of a part of a host policy, in the order of its choice. */
const MODES = {
  inherit: () => w('edit.host.inherit'),
  own: () => w('edit.host.own'),
  off: () => w('edit.host.off'),
};

/** The states of a switch of a host policy (the WAF detection headers, the IP reputation), in the order of its choice. */
const SWITCH_MODES = {
  inherit: () => w('edit.host.inherit'),
  on: () => w('managed.waf.on'),
  off: () => w('managed.waf.off'),
};

/** What each state of a part does, for the access control (`access`), the rate limit (`rate`) and the two response bodies (`block`, `upstreamError`). */
const MODE_HINTS = {
  access: { inherit: () => w('edit.host.access_inherit'), own: () => w('edit.host.access_own'), off: () => w('edit.host.access_off') },
  rate: { inherit: () => w('edit.host.rate_inherit'), own: () => w('edit.host.rate_own'), off: () => w('edit.host.rate_off') },
  block: { inherit: () => w('edit.host.block_inherit'), own: () => w('edit.host.block_own'), off: () => w('edit.host.block_off') },
  upstreamError: { inherit: () => w('edit.host.upstream_inherit'), own: () => w('edit.host.upstream_own'), off: () => w('edit.host.upstream_off') },
};

/** What each of the two response bodies says: the words of its title, of its switch and of what it is for. */
const RESPONSES = {
  block: {
    title: () => w('edit.response.block.title'),
    use: () => w('edit.response.block.use'),
    hint: () => w('edit.response.block.hint'),
  },
  upstreamError: {
    title: () => w('edit.response.upstream.title'),
    use: () => w('edit.response.upstream.use'),
    hint: () => w('edit.response.upstream.hint'),
  },
};

/** The names of the types of a body, in the order of their choice (see `RESPONSE_TYPES`). */
const TYPE_NAMES = {
  'text/html': () => w('edit.response.type.html'),
  'text/plain': () => w('edit.response.type.text'),
  'application/json': () => w('edit.response.type.json'),
};

/** What is said of a body for the type that is chosen, besides what is said of every body. */
const TYPE_NOTES = {
  'text/html': () => w('edit.response.html_hint'),
  'application/json': () => w('edit.response.json_hint'),
};

/** The items whose places stay when the panel of a host policy is drawn again: the global parts and the list. */
const OUTSIDE_PANEL = new Set(['access', 'rate', 'expose', 'reputation', 'block', 'upstream_error', 'host_policies']);

const nameOf = (policy) => (policy.name.trim() === '' ? w('edit.group.unnamed') : policy.name.trim());

/** The hosts of a host policy as the list shows them: the first, and how many others there are. */
function hostsCell(policy) {
  const hosts = linesOf(policy.hosts).map((entry) => entry.text);
  if (hosts.length === 0) return '—';
  return hosts.length === 1 ? hosts[0] : w('edit.col.hosts_more', { first: hosts[0], n: hosts.length - 1 });
}

class PolicyScreen extends EditScreen {
  constructor(ctx, root) {
    super(ctx, root, w('nav.policy'), w('edit.policy.intro'), 'policy');
    this.accessNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.accessBox = el('div', { class: 'tc-stack' });
    this.rateNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.rateBox = el('div', { class: 'tc-stack' });
    this.exposeNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.exposeBox = el('div', { class: 'tc-stack' });
    this.reputationNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.reputationBox = el('div', { class: 'tc-stack' });
    this.blockNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.blockBox = el('div', { class: 'tc-stack' });
    this.upstreamNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.upstreamBox = el('div', { class: 'tc-stack' });
    /** What a change of each global part says of the host policies that it does not reach. */
    this.accessReach = el('div');
    this.rateReach = el('div');
    this.exposeReach = el('div');
    this.reputationReach = el('div');
    this.blockReach = el('div');
    this.upstreamReach = el('div');
    /** The draft that the list was drawn from, what the lines of the list were last drawn from, and the names that the notice of each global part was last drawn from. */
    this.shown = null;
    this.listKey = null;
    this.reachKeys = { access: null, rate_limit: null, expose_waf_debug_headers: null, reputation: null, block_response: null, upstream_error_response: null };
    /** What the file said, when the choice of the IP reputation was drawn, of a place for its lists (null: not known). */
    this.storeSeen = null;
    this.hostsNote = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.panelBox = el('div');
    /** The host policy whose panel is drawn. */
    this.panelOf = null;
    this.addButton = button('small', w('edit.hosts.add'), () => this.addHostPolicy());
    this.table = new Table({
      caption: w('edit.hosts.caption'),
      rowKey: (policy) => String(policy.cid),
      empty: { title: w('edit.hosts.empty') },
      fold: true,
      dense: true,
      snug: true,
      columns: [
        { key: 'name', label: w('edit.col.name'), value: (policy) => policy.name.trim(), mono: true, long: true, cell: (policy) => nameOf(policy) },
        { key: 'hosts', label: w('edit.col.hosts'), value: (policy) => linesOf(policy.hosts).map((entry) => entry.text).join(' '), mono: true, long: true, cell: (policy) => hostsCell(policy) },
        { key: 'access', label: w('edit.access.title'), value: (policy) => policy.access.mode, filter: false, cell: (policy) => MODES[policy.access.mode]() },
        { key: 'rate', label: w('edit.rate.title'), value: (policy) => policy.rate.mode, filter: false, cell: (policy) => MODES[policy.rate.mode]() },
        { key: 'expose', label: w('edit.waf_headers.title'), value: (policy) => policy.expose, filter: false, cell: (policy) => SWITCH_MODES[policy.expose]() },
        { key: 'reputation', label: w('edit.reputation.column'), value: (policy) => policy.reputation, filter: false, cell: (policy) => SWITCH_MODES[policy.reputation]() },
        { key: 'block', label: w('edit.response.block.column'), value: (policy) => policy.block.mode, filter: false, cell: (policy) => MODES[policy.block.mode]() },
        { key: 'upstream_error', label: w('edit.response.upstream.column'), value: (policy) => policy.upstreamError.mode, filter: false, cell: (policy) => MODES[policy.upstreamError.mode]() },
        { key: 'marks', label: w('col.state'), value: (policy) => this.marksOf(policy).map((name) => MARKS[name].text()).join(' '), cell: (policy) => this.marksCell(policy) },
        { key: 'actions', label: w('col.actions'), value: () => '', sortable: false, filter: false, cell: (policy) => button('small', w('edit.upstreams.edit'), () => this.openHostPolicy(policy.cid)) },
      ],
    });
    mount(
      this.form,
      notice('info', w('edit.policy.not_admin_route')),
      panelWith(w('edit.area.access'), [], this.accessNote, this.accessReach, this.accessBox).node,
      panelWith(w('edit.area.rate_limit'), [], this.rateNote, this.rateReach, this.rateBox).node,
      panelWith(w('edit.area.waf_headers'), [], this.exposeNote, this.exposeReach, this.exposeBox).node,
      panelWith(w('edit.reputation.title'), [], el('p', { class: 'tc-muted tc-small' }, w('edit.reputation.where')), this.reputationNote, this.reputationReach, this.reputationBox).node,
      panelWith(RESPONSES.block.title(), [], el('p', { class: 'tc-muted tc-small' }, RESPONSES.block.hint()), el('p', { class: 'tc-muted tc-small' }, w('edit.response.accept')), this.blockNote, this.blockReach, this.blockBox).node,
      panelWith(RESPONSES.upstreamError.title(), [], el('p', { class: 'tc-muted tc-small' }, RESPONSES.upstreamError.hint()), el('p', { class: 'tc-muted tc-small' }, w('edit.response.accept')), this.upstreamNote, this.upstreamReach, this.upstreamBox).node,
      panelWith(w('edit.hosts.list_title'), [this.addButton], el('p', { class: 'tc-muted tc-small' }, w('edit.hosts.hint')), el('p', { class: 'tc-muted tc-small' }, w('edit.hosts.hint_other')), this.hostsNote, this.table.node).node,
      this.panelBox,
    );
  }

  drawForm(draft) {
    this.places.clear();
    this.placeNote('access', 'notice', this.accessNote);
    this.placeNote('rate', 'notice', this.rateNote);
    this.placeNote('expose', 'notice', this.exposeNote);
    this.placeNote('reputation', 'notice', this.reputationNote);
    this.placeNote('block', 'notice', this.blockNote);
    this.placeNote('upstream_error', 'notice', this.upstreamNote);
    this.placeNote('host_policies', 'notice', this.hostsNote);
    this.drawAccess(draft);
    this.drawRate(draft);
    this.drawExpose(draft);
    this.drawReputation(draft);
    this.drawResponse(draft, draft.block, this.blockBox, 'block');
    this.drawResponse(draft, draft.upstreamError, this.upstreamBox, 'upstreamError');
    this.listKey = null;
    this.reachKeys = { access: null, rate_limit: null, expose_waf_debug_headers: null, reputation: null, block_response: null, upstream_error_response: null };
    this.drawPanel(draft);
  }

  drawList(draft) {
    this.shown = draft;
    // A reading again may find that the file has, or no longer has, a place for the lists, while the draft stays: what is said of it, and the panel that is open, are drawn again from the draft.
    if ((this.data?.file?.reputationStore ?? null) !== this.storeSeen) {
      this.drawReputation(draft);
      this.drawPanel(draft);
    }
    // Only when a line would change: a drawing writes the count, which is read out, and takes the focus from a button of the list.
    const key = JSON.stringify(draft.hostPolicies.map((policy) => [policy.cid, policy.name, policy.hosts, policy.access.mode, policy.rate.mode, policy.expose, policy.reputation, policy.block.mode, policy.upstreamError.mode, this.marksOf(policy)]));
    if (key !== this.listKey) {
      this.listKey = key;
      this.table.update({ rows: draft.hostPolicies, loading: false });
    }
    // The same for the notice of what a change of each global part does not reach, which is read out as well: each is
    // drawn again only when the names that it gives, and so their number, change.
    for (const [kind, box] of [
      ['access', this.accessReach],
      ['rate_limit', this.rateReach],
      ['expose_waf_debug_headers', this.exposeReach],
      ['reputation', this.reputationReach],
      ['block_response', this.blockReach],
      ['upstream_error_response', this.upstreamReach],
    ]) {
      const names = draft.unreached(kind);
      const reachKey = JSON.stringify(names);
      if (reachKey === this.reachKeys[kind]) continue;
      this.reachKeys[kind] = reachKey;
      mount(box, unreachedNotice(kind, names));
    }
  }

  /** The switch of a part of the policy, and what it shows and hides. */
  partSwitch(draft, item, label, box) {
    box.hidden = !item.on;
    const use = checkbox((checked) => {
      draft.write(item, 'on', checked);
      box.hidden = !checked;
      // What is hidden cannot be corrected.
      if (!checked) draft.clearFaultsOf(item.cid);
    });
    use.checked = item.on;
    return choice(label, use);
  }

  drawAccess(draft) {
    const { access } = draft;
    const lists = el('div', { class: 'tc-fields tc-fields--two' });
    const list = (key, label, hint) => {
      const box = linesBox(label, access[key], { hint, onInput: (value) => draft.write(access, key, value) });
      this.placeField('access', key, box);
      return box.node;
    };
    // Said only when the file was read and has no country database: a list of countries is refused without one.
    const countryHint = this.data?.file?.geo === false ? w('edit.access.no_geo') : null;
    mount(
      lists,
      list('deny_cidrs', w('edit.access.deny_cidrs'), w('edit.access.networks_hint')),
      list('allow_cidrs', w('edit.access.allow_cidrs'), w('edit.access.networks_hint')),
      list('deny_countries', w('edit.access.deny_countries'), countryHint),
      list('allow_countries', w('edit.access.allow_countries'), countryHint),
    );
    mount(this.accessBox, this.partSwitch(draft, access, w('edit.access.use'), lists), lists);
  }

  drawRate(draft) {
    const { rate } = draft;
    const fields = el('div', { class: 'tc-fields tc-fields--two' });
    const number = (key, label, hint) => {
      const box = numberBox(label, rate[key], { hint, onInput: (value) => draft.write(rate, key, value) });
      this.placeField('rate', key, box);
      return box.node;
    };
    const exempt = linesBox(w('edit.rate.exempt'), rate.exempt_cidrs, { hint: w('edit.access.networks_hint'), onInput: (value) => draft.write(rate, 'exempt_cidrs', value) });
    this.placeField('rate', 'exempt_cidrs', exempt);
    mount(fields, number('rate', w('edit.rate.rate'), w('edit.rate.rate_hint')), number('burst', w('edit.rate.burst'), w('edit.rate.burst_hint')), number('keys', w('edit.rate.keys'), w('edit.rate.keys_hint')), exempt.node);
    mount(this.rateBox, this.partSwitch(draft, rate, w('edit.rate.use'), fields), fields);
  }

  /** The choice of the WAF detection headers: whether the proxy adds them to the responses that the upstreams gave. */
  drawExpose(draft) {
    const { expose } = draft;
    const use = checkbox((checked) => draft.write(expose, 'on', checked));
    use.checked = expose.on;
    // The warning is read out with the choice.
    const warning = el('p', { class: 'tc-muted tc-small', id: nextId('waf-headers-warning') }, w('edit.waf_headers.warning'));
    use.setAttribute('aria-describedby', warning.getAttribute('id'));
    mount(this.exposeBox, choice(w('edit.waf_headers.use'), use, w('edit.waf_headers.hint')), warning);
  }

  /** The choice of the IP reputation: whether the proxy refuses the requests of the IP addresses that the list names. */
  drawReputation(draft) {
    const { reputation } = draft;
    this.storeSeen = this.data?.file?.reputationStore ?? null;
    const use = checkbox((checked) => draft.write(reputation, 'on', checked));
    use.checked = reputation.on;
    // Said only when the file was read and has no place for the lists: the choice cannot work before it has one, and the saving is refused. It is read out with the choice.
    const notes = [];
    if (this.data?.file?.reputationStore === false) {
      const note = el('p', { class: 'tc-muted tc-small', id: nextId('reputation-store') }, w('edit.reputation.no_store'));
      use.setAttribute('aria-describedby', note.getAttribute('id'));
      notes.push(note);
    }
    mount(this.reputationBox, choice(w('edit.reputation.use'), use, w('edit.reputation.hint')), notes);
  }

  /** The choice of a global response body: its switch, and below it, while it is on, its type and its body. */
  drawResponse(draft, item, box, part) {
    const fields = this.responseFields(draft, item);
    mount(box, this.partSwitch(draft, item, RESPONSES[part].use(), fields), fields);
  }

  /**
   * The type and the body of the response body `item`, with the places of their faults. The body is typed in a box and
   * goes to the draft as it is, and only as text: nothing here makes markup of it. Below it, on a line each, are its
   * bytes, counted as it is typed, what the mark of the ID of a request does, and what is said of the type that is chosen.
   */
  responseFields(draft, item) {
    const note = el('span');
    const sizes = el('span');
    const said = el('span', {}, sizes, el('br'), w('edit.response.hint'), note);
    const tell = () => {
      const typeNote = TYPE_NOTES[item.content_type];
      mount(note, typeNote === undefined ? null : [el('br'), typeNote()]);
      // A letter that UTF-8 cannot write would be counted as another one, so it is told in the place of the bytes.
      const size = responseSize(item.body);
      if (!item.body.isWellFormed()) mount(sizes, w('edit.response.not_utf8'));
      else mount(sizes, size.marks === 1 ? w('edit.response.size_id', { ...size, max: RESPONSE_MAX }) : w('edit.response.size', { ...size, max: RESPONSE_MAX }));
    };
    const options = RESPONSE_TYPES.map((type) => ({ value: type, label: TYPE_NAMES[type]() }));
    const type = selectBox(w('edit.response.type'), options, item.content_type, {
      onChange: (value) => {
        draft.setResponseType(item, value);
        tell();
      },
    });
    const body = linesBox(w('edit.response.body'), item.body, {
      hint: said,
      rows: 8,
      required: true,
      onInput: (value) => {
        draft.write(item, 'body', value);
        tell();
      },
    });
    this.placeField(item.cid, 'content_type', type);
    this.placeField(item.cid, 'body', body);
    tell();
    return el('div', { class: 'tc-stack' }, el('div', { class: 'tc-fields' }, type.node), body.node);
  }

  // ---- the list of the host policies ----

  marksOf(policy) {
    const draft = this.shown;
    const names = [];
    if (policy.fresh) names.push('fresh');
    else if (draft.hostPolicyChanged(policy)) names.push('changed');
    if (draft.faults.some((one) => one.panel === policy.cid)) names.push('fault');
    return names;
  }

  marksCell(policy) {
    const names = this.marksOf(policy);
    return names.length === 0 ? null : el('span', { class: 'tc-badges' }, names.map((name) => badge(MARKS[name].tone, MARKS[name].words())));
  }

  addHostPolicy() {
    if (this.shown === null) return;
    this.openHostPolicy(this.shown.addHostPolicy().cid);
  }

  /** Opens the panel of the host policy `cid` and puts the focus on its name. */
  openHostPolicy(cid) {
    const draft = this.shown;
    draft.openPanels.policy = cid;
    this.drawPanel(draft);
    this.showFaults(draft);
    this.places.get(`${cid}:name`)?.box.control.focus();
  }

  closePanel(draft) {
    const cid = draft.openPanels.policy;
    draft.openPanels.policy = null;
    this.drawPanel(draft);
    if (!this.table.focusRow(String(cid))) this.root.querySelector('h1')?.focus();
  }

  // ---- the panel of a host policy ----

  drawPanel(draft) {
    for (const [key, place] of [...this.places]) {
      if (!OUTSIDE_PANEL.has(place.cid)) this.places.delete(key);
    }
    const policy = draft.hostPolicy(draft.openPanels.policy);
    this.panelOf = policy === null ? null : policy.cid;
    if (policy === null) {
      mount(this.panelBox);
      return;
    }
    const note = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.placeNote(policy.cid, 'notice', note);
    const name = textBox(w('edit.site.name'), policy.name, { required: true, hint: w('edit.group.name_hint'), onInput: (value) => draft.write(policy, 'name', value) });
    this.placeField(policy.cid, 'name', name);
    const hosts = linesBox(w('edit.site.hosts'), policy.hosts, { required: true, hint: this.hostsHint(), onInput: (value) => draft.write(policy, 'hosts', value) });
    this.placeField(policy.cid, 'hosts', hosts);
    const remove = () => {
      draft.removeHostPolicy(policy.cid);
      this.drawPanel(draft);
      this.root.querySelector('h1')?.focus();
    };
    mount(
      this.panelBox,
      panelWith(
        w('edit.host.title'),
        [button('small quiet', w('edit.group.close'), () => this.closePanel(draft))],
        note,
        el('div', { class: 'tc-fields' }, name.node, hosts.node),
        this.accessPart(draft, policy),
        this.ratePart(draft, policy),
        this.exposePart(draft, policy),
        this.reputationPart(draft, policy),
        this.responsePart(draft, policy, 'block'),
        this.responsePart(draft, policy, 'upstreamError'),
        el('div', { class: 'tc-actions' }, button('small danger', w('edit.host.remove'), remove)),
      ).node,
    );
  }

  /** Said only when the file was read and names the host of the route to this admin screen. */
  hostsHint() {
    const adminHost = this.data?.file?.adminHost ?? null;
    if (adminHost === null) return w('edit.host.hosts_hint');
    return lazy(() => `${t('edit.host.hosts_hint')} ${t('edit.admin_host', { host: adminHost })}`);
  }

  /** Opens the panel that holds the fault first: the first fault of the draft has made it the open one. */
  openFault(fault, draft) {
    if (fault.panel !== null && fault.panel !== this.panelOf) this.drawPanel(draft);
    super.openFault(fault, draft);
  }

  /** The choice of the state of the part `part` (`access`, `rate`, `block` or `upstreamError`) of `policy`, with what the state does said below it; `fields` are shown in its own state only. */
  modeChoice(draft, policy, part, label, fields) {
    const item = policy[part];
    const said = el('span', {}, MODE_HINTS[part][item.mode]());
    fields.hidden = item.mode !== 'own';
    const options = Object.entries(MODES).map(([mode, words]) => ({ value: mode, label: words() }));
    const box = selectBox(label, options, item.mode, {
      hint: said,
      onChange: (value) => {
        draft.setHostMode(policy, part, value);
        fields.hidden = value !== 'own';
        mount(said, MODE_HINTS[part][value]());
      },
    });
    return box.node;
  }

  /** The part of a panel for the access control: the choice of its state, and the four lists of its own state. */
  accessPart(draft, policy) {
    const { access } = policy;
    const note = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.placeNote(access.cid, 'notice', note);
    const list = (key, label, hint) => {
      const box = linesBox(label, access[key], { hint, onInput: (value) => draft.write(access, key, value) });
      this.placeField(access.cid, key, box);
      return box.node;
    };
    // Said only when the file was read and has no country database: a list of countries is refused without one.
    const countryHint = this.data?.file?.geo === false ? w('edit.access.no_geo') : null;
    const lists = el(
      'div',
      { class: 'tc-fields tc-fields--two' },
      list('deny_cidrs', w('edit.access.deny_cidrs'), w('edit.access.networks_hint')),
      list('allow_cidrs', w('edit.access.allow_cidrs'), w('edit.access.networks_hint')),
      list('deny_countries', w('edit.access.deny_countries'), countryHint),
      list('allow_countries', w('edit.access.allow_countries'), countryHint),
    );
    return el('div', { class: 'tc-stack' }, el('h3', {}, w('edit.access.title')), note, el('div', { class: 'tc-fields' }, this.modeChoice(draft, policy, 'access', w('edit.access.title'), lists)), lists);
  }

  /** The part of a panel for the rate limit: the choice of its state, and the numbers and the list of its own state. */
  ratePart(draft, policy) {
    const { rate } = policy;
    const note = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.placeNote(rate.cid, 'notice', note);
    const number = (key, label, hint) => {
      const box = numberBox(label, rate[key], { hint, onInput: (value) => draft.write(rate, key, value) });
      this.placeField(rate.cid, key, box);
      return box.node;
    };
    const exempt = linesBox(w('edit.rate.exempt'), rate.exempt_cidrs, { hint: w('edit.access.networks_hint'), onInput: (value) => draft.write(rate, 'exempt_cidrs', value) });
    this.placeField(rate.cid, 'exempt_cidrs', exempt);
    const fields = el(
      'div',
      { class: 'tc-fields tc-fields--two' },
      number('rate', w('edit.rate.rate'), w('edit.rate.rate_hint')),
      number('burst', w('edit.rate.burst'), w('edit.rate.burst_hint')),
      number('keys', w('edit.rate.keys'), w('edit.host.keys_hint')),
      exempt.node,
    );
    return el('div', { class: 'tc-stack' }, el('h3', {}, w('edit.rate.title')), note, el('div', { class: 'tc-fields' }, this.modeChoice(draft, policy, 'rate', w('edit.rate.title'), fields)), fields);
  }

  /** The part of a panel for a response body (`block` or `upstreamError`): the choice of its state, and its type and body in its own state. */
  responsePart(draft, policy, part) {
    const item = policy[part];
    const note = el('div', { class: 'tc-stack', tabindex: '-1' });
    this.placeNote(item.cid, 'notice', note);
    const fields = this.responseFields(draft, item);
    // The two fields of each part have the same names, so the part is a group that its heading names, as a panel is.
    const id = nextId('response');
    return el('div', { class: 'tc-stack', role: 'group', 'aria-labelledby': id }, el('h3', { id }, RESPONSES[part].title()), note, el('div', { class: 'tc-fields' }, this.modeChoice(draft, policy, part, RESPONSES[part].title(), fields)), fields);
  }

  /** The part of a panel for the WAF detection headers: the choice of whether the global setting holds (`inherit`) or they are on or off for these hosts. */
  exposePart(draft, policy) {
    const options = Object.entries(SWITCH_MODES).map(([mode, words]) => ({ value: mode, label: words() }));
    const box = selectBox(w('edit.waf_headers.title'), options, policy.expose, {
      hint: w('edit.host.waf_headers_hint'),
      onChange: (value) => draft.write(policy, 'expose', value),
    });
    this.placeField(policy.cid, 'expose', box);
    return el('div', { class: 'tc-stack' }, el('h3', {}, w('edit.waf_headers.title')), el('div', { class: 'tc-fields' }, box.node));
  }

  /** The part of a panel for the IP reputation: the choice of whether the global setting holds (`inherit`) or it is on or off for these hosts. */
  reputationPart(draft, policy) {
    const options = Object.entries(SWITCH_MODES).map(([mode, words]) => ({ value: mode, label: words() }));
    const box = selectBox(w('edit.reputation.title'), options, policy.reputation, {
      hint: this.reputationHint(),
      onChange: (value) => draft.write(policy, 'reputation', value),
    });
    this.placeField(policy.cid, 'reputation', box);
    return el('div', { class: 'tc-stack' }, el('h3', {}, w('edit.reputation.title')), el('div', { class: 'tc-fields' }, box.node));
  }

  /** What is said below the choice of a host policy: how the choice works, and, when the file was read and has no place for the lists, that the IP reputation cannot be used yet. */
  reputationHint() {
    if (this.data?.file?.reputationStore !== false) return w('edit.host.reputation_hint');
    return lazy(() => `${t('edit.host.reputation_hint')} ${t('edit.reputation.no_store')}`);
  }
}

export const screens = [{ id: 'policy', title: w('nav.policy'), least: 'operator', mount: mountScreen(PolicyScreen) }];

// The screen of the versions of the managed configuration: the state of the store and of the proxy (the version that
// is selected, the one that runs, and whether they differ), the job of a change, the list of the versions, the content
// of one version for an operator (with an address of its own, `#/managed/<fingerprint>`) and what the managed store
// holds of the certificates of its sites, the issue of those certificates before the version is in force (by the unit that
// the configuration names, or else the command that the operator runs; see `drawIssue`), the change that applies a
// version by its name, and the removal of a version from the store. The content of a version may hold secrets, so it stays in this page's memory only while it is open.
// The small card of the overview is here too. Nothing runs when the module is loaded.

import { ApiError } from '../api.js';
import { badge, button, buttonClass, el, mount, notice, result } from '../dom.js';
import { t, w } from '../i18n.js';
import { canChange, confirmChange, diffView, fingerprintText, fingerprintView, hashOf, isFingerprint, kv, panel, panelWith, row, shortOf, timeCell, timeCellText, timeLabel, timeView, working } from '../parts.js';
import { Table } from '../table.js';
import { followRun, runKindWords, runOf, runView } from '../remote.js';
import { draftFromVersion, heldDraft, readableVersion, savingRuns, settleSaving } from './edit/draft.js';
import { screens as policyScreens } from './edit/screens/policy.js';
import { screens as routeScreens } from './edit/screens/routes.js';
import { screens as siteScreens } from './edit/screens/sites.js';
import { screens as upstreamScreens } from './edit/screens/upstreams.js';
import { screens as historyScreens } from './history.js';
import { isJob } from './job.js';
import { Screen, certificateBadge, certificateExpiry, certificateText, countsOf, defaultGroupView, diffRows, engineLines, expiryCell, mountScreen, proxyOf, responseView, servingView, switchView, unusedNotice } from './screen.js';

// The tone and the short words of what `proxyOf` says.
const PROXY = {
  ok: ['ok', () => w('managed.proxy.ok')],
  unreachable: ['bad', () => w('managed.proxy.unreachable_short')],
  silent: ['warn', () => w('managed.proxy.silent_short')],
  unmanaged: ['bad', () => w('managed.proxy.unmanaged_short')],
  reloading: ['warn', () => w('managed.proxy.reloading_short')],
};

/** The states of a version that the list shows: the tone of the badge, its words and the same words as text. */
const STATES = {
  selected: { tone: 'info', words: () => w('managed.badge.selected'), text: () => t('managed.badge.selected') },
  running: { tone: 'ok', words: () => w('managed.badge.running'), text: () => t('managed.badge.running') },
};

/** The words of the kind of a certificate, by the word of `GET /api/managed/certificates/<name>`; any other is not known. */
const CERTIFICATE_KINDS = {
  files: () => w('edit.site.kind_file'),
  acme: () => w('edit.site.kind_acme'),
};
const kindWords = (kind) => (Object.hasOwn(CERTIFICATE_KINDS, kind) ? CERTIFICATE_KINDS[kind]() : w('managed.cert.kind_unknown'));

/** Why a version cannot be removed, by the word of `versionActions`. */
const KEPT = {
  selected: () => w('managed.kept.selected'),
  running: () => w('managed.kept.running'),
  rollback: () => w('managed.kept.rollback'),
};

/**
 * What a user may do with a version of the list: see its content (`open`), apply it by its name (`apply`), which
 * needs a version that is selected (the store has one, which the request must expect) and is not this one, and remove
 * it from the store (`remove`). `kept` says why it may not be removed: it is the selected version, the one that the
 * proxy runs, or `rollbackTo`, the version that a rollback would select. When the proxy did not say which version it
 * runs, none is marked as running, and the store refuses to remove the one that a proxy uses. A version whose name is
 * not one of ours gets nothing, and a viewer nothing.
 */
export function versionActions(role, version, selected, rollbackTo) {
  if (!canChange(role) || !isFingerprint(version?.name)) return { open: false, apply: false, remove: false, kept: null };
  let kept = null;
  if (version.current === true) kept = 'selected';
  else if (version.serving === true) kept = 'running';
  else if (version.name === rollbackTo) kept = 'rollback';
  return { open: true, apply: isFingerprint(selected) && version.current !== true, remove: kept === null, kept };
}

/**
 * What the screen tells of the end of a removal of the version `name`, from the `{ body, error }` that `perform` gave:
 * that it was removed, with a warning when the store did not say that it cleaned up the files that no version names;
 * that the result is not known (no answer, an answer that does not name the version, or a 503, after which the
 * removal may still end); or why it was refused (a conflict as a warning, anything else as an error).
 */
export function removalView(name, { body, error }, describe) {
  const kind = error === null ? null : error instanceof ApiError ? error.kind : 'other';
  if (kind === 'unknown' || kind === 'unavailable' || (error === null && body?.removed !== name)) {
    return result('warn', w('managed.lost.title'), w('managed.remove.lost'), w('managed.lost.next'));
  }
  if (error !== null) return notice(kind === 'conflict' ? 'warn' : 'bad', describe(error, { change: true }));
  return [result('ok', w('managed.removed_title'), w('managed.removed', { id: shortOf(name) })), body.cleaned === true ? null : notice('warn', w('managed.remove.unclean'))];
}

/** Whether what the state says is a difference to correct: the screen is not watching a job, the proxy is not reading again, and the two versions are named and differ. */
export function differs(state, watching) {
  return !watching && state.reloading !== true && isFingerprint(state.current) && isFingerprint(state.serving) && state.current !== state.serving;
}

class VersionsScreen extends Screen {
  constructor(ctx, root, route) {
    super(ctx, root, w('nav.managed'), w('managed.intro'));
    /** The detail that is open: `{ name, data, error, certificates, certificatesFailed }`, or null. */
    this.detail = null;
    this.notes = el('div', { class: 'tc-stack' });
    this.stateBox = el('div');
    this.detailBox = el('div');
    this.detailStates = el('span');
    this.detailActions = el('div', { class: 'tc-panel__foot' });
    this.detailCertificates = el('div', { class: 'tc-stack' });
    /** Where the issue of the certificates of the open version is drawn, and the read of its run that is followed. */
    this.issueBox = el('div', { class: 'tc-stack' });
    this.following = null;
    this.table = new Table({
      caption: w('managed.caption'),
      rowKey: (item, at) => (isFingerprint(item.name) ? item.name : String(at)),
      empty: { title: w('managed.empty') },
      fold: true,
      columns: [
        { key: 'name', label: w('managed.col.version'), value: (item) => String(item.name), text: (item) => fingerprintText(item.name), mono: true, cell: (item) => this.nameCell(item) },
        { key: 'made', label: timeLabel(w('managed.col.made')), value: (item) => item.made, text: (item) => timeCellText(item.made, 's'), tight: true, cell: (item) => timeCell(item.made, 's') },
        { key: 'state', label: w('col.state'), value: (item) => this.stateNames(item).map((name) => STATES[name].text()).join(' '), cell: (item) => this.stateBadges(item) },
        { key: 'actions', label: w('col.actions'), value: () => '', sortable: false, filter: false, cell: (item) => this.actions(item) },
      ],
    });
    mount(this.body, this.notes, this.stateBox, this.detailBox, this.table.node);
    this.show(route, true);
  }

  stop() {
    super.stop();
    this.detail = null;
    this.following?.stop();
    this.clearDetail();
  }

  /**
   * Takes the panel of the detail off the screen. The two parts that follow the list and the part of the certificates
   * live from one drawing to the next, so they are taken out of the panel too: else they would still reach the content
   * of the version that it holds.
   */
  clearDetail() {
    this.detailStates.remove();
    this.detailActions.remove();
    this.detailCertificates.remove();
    mount(this.detailCertificates);
    mount(this.issueBox);
    mount(this.detailBox);
  }

  async read() {
    const state = await this.ctx.api.call('GET', '/api/managed');
    if (state.managed === false) return { state };
    if (state.managed !== true) throw new Error('not an answer of the managed state');
    const [list, around] = await Promise.all([this.ctx.api.call('GET', '/api/managed/versions'), this.readAround()]);
    return { state, list, ...around };
  }

  /** The version that the store selects, as the last read found it. */
  selected() {
    const current = this.data?.state?.current;
    return isFingerprint(current) ? current : null;
  }

  /** The version that a rollback would select, as the last read found it. */
  rollbackTo() {
    const target = this.data?.state?.rollback_to;
    return isFingerprint(target) ? target : null;
  }

  /** The versions of the list, the newest first. */
  items() {
    return Array.isArray(this.data?.list?.versions) ? this.data.list.versions : [];
  }

  // ---- the address ----

  /** The address changed inside the screen: opens the detail it names, or closes the one that is open. A viewer may not see the content of a version. */
  show(route, first = false) {
    let next = route;
    if (next.id !== null && !canChange(this.ctx.user.role)) {
      this.ctx.dropId();
      next = { ...next, id: null };
    }
    const previous = this.detail?.name ?? null;
    if (next.id === null) {
      this.detail = null;
      this.clearDetail();
      this.table.update({ selected: null });
      if (!first && previous !== null && !this.table.focusRow(previous)) this.root.querySelector('h1')?.focus();
      return;
    }
    if (next.id !== previous) this.openDetail(next.id, !first);
  }

  async openDetail(name, focus) {
    // `issue` is undefined until it is read, and null when it could not be: `{ configured, run }` after.
    const detail = { name, data: null, error: null, certificates: null, certificatesFailed: false, issue: undefined };
    this.detail = detail;
    this.table.update({ selected: name });
    this.drawDetail(false);
    this.readDetailCertificates(detail);
    this.readIssue(detail);
    try {
      detail.data = await this.ctx.api.call('GET', `/api/managed/versions/${name}`);
    } catch (error) {
      detail.error = error;
    }
    if (!this.alive || this.detail !== detail) return;
    this.drawDetail(focus);
  }

  /** Reads what the managed store holds of the certificates of the version of `detail`, and draws it when that detail is still the one that is open. */
  async readDetailCertificates(detail) {
    const answer = await this.certificatesOf(detail.name);
    if (!this.alive || this.detail !== detail) return;
    detail.certificates = answer;
    detail.certificatesFailed = answer === null;
    this.drawDetailCertificates();
  }

  detailFailure(error) {
    if (error.status === 404) return notice('bad', w('managed.detail.none'));
    if (error.status === 500) return notice('bad', w('managed.detail.unreadable'), ' ', this.ctx.describe(error));
    return notice('bad', w('managed.detail.failed'), ' ', this.ctx.describe(error));
  }

  drawDetail(focus) {
    const detail = this.detail;
    if (detail === null) return;
    this.clearDetail();
    const close = el('a', { class: buttonClass('quiet small'), href: hashOf('managed') }, w('managed.detail.back'));
    if (detail.data === null) {
      const waiting = detail.error === null ? notice('info', w('managed.loading')) : this.detailFailure(detail.error);
      mount(this.detailBox, panelWith(w('managed.detail.title'), [close], waiting).node);
      return;
    }
    const item = detail.data;
    const counts = countsOf(item.version, this.defaultName());
    const number = (value) => (value === null ? '—' : String(value));
    const present = (value) => (value ? w('managed.diff.set') : w('managed.diff.unset'));
    const { node, heading } = panelWith(
      w('managed.detail.title'),
      [this.detailStates, close],
      kv(
        row(w('managed.col.version'), fingerprintView(item.name, { whole: true })),
        row(w('managed.col.made'), timeView(item.made, 's')),
        row(w('managed.diff.sites'), number(counts.sites)),
        row(w('managed.diff.upstreams'), number(counts.upstreams)),
        engineLines(counts.coraza !== null).map(({ key, label }) => row(label, number(counts[key]))),
        row(w('managed.diff.routes'), number(counts.routes)),
        row(w('managed.diff.default'), defaultGroupView(counts.defaultUpstream)),
        row(w('managed.diff.access'), present(counts.access)),
        row(w('managed.diff.rate_limit'), present(counts.rateLimit)),
        row(w('managed.diff.waf_headers'), switchView(counts.wafHeaders)),
        row(w('managed.diff.block_response'), responseView(counts.blockResponse)),
        row(w('managed.diff.upstream_error_response'), responseView(counts.upstreamErrorResponse)),
        row(w('managed.diff.reputation'), switchView(counts.reputation)),
        row(w('managed.diff.host_policies'), number(counts.hostPolicies)),
      ),
      this.detailCertificates,
      el('details', { class: 'tc-details' }, el('summary', {}, w('managed.detail.json')), el('pre', { class: 'tc-raw tc-mono tc-raw--tall' }, JSON.stringify(item.version, null, 2))),
      this.detailActions,
    );
    mount(this.detailBox, node);
    this.drawDetailLive();
    this.drawDetailCertificates();
    if (focus) heading.focus();
  }

  /**
   * The part of the detail that tells what the managed store holds of the certificates of the version. It is a box of
   * its own, drawn again when the answer comes, so that the JSON that is open and the focus stay; a read that failed is
   * said, for this is where an expired certificate is seen before a version is applied.
   */
  drawDetailCertificates() {
    const detail = this.detail;
    if (detail === null || detail.data === null) return;
    let shown;
    if (detail.certificates !== null) shown = this.certificateTable(detail.certificates.sites);
    else shown = el('p', { class: 'tc-muted tc-small' }, detail.certificatesFailed ? w('managed.cert.failed') : w('managed.loading'));
    mount(this.detailCertificates, el('h3', {}, w('managed.cert.title')), shown, el('p', { class: 'tc-muted tc-small' }, w('managed.cert.unchecked')), this.issueBox);
    this.drawIssue();
  }

  // ---- the issue of the certificates of a version, before it is in force ----

  /** Whether the certificates that were read for the open version have a site with `acme`. */
  hasAcme() {
    const sites = this.detail?.certificates?.sites;
    return Array.isArray(sites) && sites.some((site) => site?.kind === 'acme');
  }

  /** A read of the screen also reads the issue again: a run that another session started is found and followed. */
  afterLoad() {
    super.afterLoad();
    if (this.detail !== null && this.detail.data !== null) this.readIssue(this.detail);
  }

  /** Reads what the admin process says of the issue (whether the configuration names the unit, and the last run) for `detail`, and follows a run that goes on. */
  async readIssue(detail) {
    let issue = null;
    try {
      const answer = await this.ctx.api.call('GET', '/api/managed/issue');
      const run = runOf(answer);
      if (typeof answer?.configured === 'boolean' && run !== undefined) issue = { configured: answer.configured, run };
    } catch {
      issue = null;
    }
    if (!this.alive || this.detail !== detail) return;
    detail.issue = issue;
    this.drawIssue();
    if (issue?.run?.state === 'running') this.followIssue(detail);
  }

  /** Reads the last run every 2 seconds while it runs, draws it, and reads the certificates of the version again when it has ended. */
  followIssue(detail) {
    this.following?.stop();
    this.following = followRun({
      // A detail that is closed or changed is not followed any more: the read says none, and the follow ends.
      read: async () => (this.detail === detail ? runOf(await this.ctx.api.call('GET', '/api/managed/issue')) : null),
      show: (run) => {
        if (this.detail !== detail || detail.issue === null || detail.issue === undefined) return;
        detail.issue = { ...detail.issue, run };
        this.drawIssue();
      },
      done: () => {
        if (this.detail === detail) this.readDetailCertificates(detail);
      },
      gone: () => {
        if (this.detail === detail) mount(this.results, notice('warn', w('remote.gone')));
      },
      fail: () => {
        if (this.detail === detail) mount(this.results, notice('warn', w('remote.gone')));
      },
    });
  }

  /**
   * The part of the detail about the issue: for a version that has a site with `acme`, the button that asks the unit of the
   * configuration (`admin.acme_socket`) to issue the certificates, with the last run of it, or, when the configuration
   * names no unit, the command that the operator runs.
   */
  drawIssue() {
    const detail = this.detail;
    if (detail === null || detail.data === null || !this.hasAcme()) {
      mount(this.issueBox);
      return;
    }
    const heading = el('h3', {}, w('managed.issue.title'));
    const { issue } = detail;
    if (issue === undefined) {
      mount(this.issueBox, heading, el('p', { class: 'tc-muted tc-small' }, w('managed.loading')));
      return;
    }
    if (issue === null) {
      mount(this.issueBox, heading, notice('warn', w('managed.issue.failed')));
      return;
    }
    const run = issue.run !== null && issue.run.kind === 'issue' ? issue.run : null;
    const mine = run !== null && run.target === detail.name;
    const shown =
      run === null
        ? null
        : [mine ? null : el('p', { class: 'tc-muted tc-small' }, w('managed.issue.other_version'), ' ', el('span', { class: 'tc-mono' }, `${shortOf(run.target ?? '')}…`)), runView(run, runKindWords(run.kind))];
    if (!issue.configured) {
      mount(
        this.issueBox,
        heading,
        notice('info', el('p', {}, w('managed.issue.command')), el('pre', { class: 'tc-raw tc-mono' }, `tukuyomi-proxy acme renew <config> ${detail.name}`), el('p', { class: 'tc-muted tc-small' }, w('managed.issue.command_note'))),
      );
      return;
    }
    const running = run?.state === 'running';
    mount(
      this.issueBox,
      heading,
      el('p', { class: 'tc-muted tc-small' }, w('managed.issue.what')),
      el('div', { class: 'tc-actions' }, button('', w('managed.issue.button'), () => this.issue(detail), { disabled: running || this.busy() })),
      shown,
    );
  }

  /** Asks for the issue of the certificates of the open version, after a confirmation that says what it needs and what it uses up. */
  async issue(detail) {
    if (this.asking || this.busy()) return;
    this.asking = true;
    let yes;
    try {
      yes = await confirmChange(this.layer, {
        title: w('managed.issue.confirm_title'),
        lines: [el('p', {}, w('managed.issue.confirm_what')), notice('warn', w('managed.issue.confirm_dns')), el('p', { class: 'tc-muted tc-small' }, w('managed.issue.confirm_limit'))],
        confirm: w('managed.issue.button'),
      });
    } finally {
      this.asking = false;
    }
    if (!yes || !this.alive || this.detail !== detail) return;
    const done = await this.change('managed-issue', () => this.ctx.api.call('POST', '/api/managed/issue', { version: detail.name }));
    if (done === null || !this.alive) return;
    if (done.error !== null) {
      const kind = done.error instanceof ApiError ? done.error.kind : 'other';
      mount(this.results, notice(kind === 'conflict' || kind === 'limited' ? 'warn' : 'bad', this.ctx.describe(done.error, { change: true })));
      return;
    }
    mount(this.results);
    const run = runOf(done.body);
    if (this.detail !== detail || run === undefined || run === null) return;
    detail.issue = { configured: true, run };
    this.drawIssue();
    if (run.state === 'running') this.followIssue(detail);
  }

  /** The table of the certificates of the sites `sites` of an answer, in the order of the version. */
  certificateTable(sites) {
    const table = new Table({
      caption: w('managed.cert.title'),
      // A version that was put in the store by hand may give two sites one name, so a row is named by its place.
      rowKey: (site, at) => String(at),
      filter: false,
      empty: { title: w('edit.sites.empty') },
      fold: true,
      columns: [
        { key: 'name', label: w('managed.cert.site'), value: (site) => String(site.name ?? ''), mono: true, long: true },
        { key: 'kind', label: w('edit.col.certificate'), value: (site) => kindWords(site.kind).text(), cell: (site) => kindWords(site.kind) },
        { key: 'expires', label: timeLabel(w('managed.cert.expires')), value: (site) => certificateExpiry(site).notAfter, tight: true, cell: (site) => expiryCell(certificateExpiry(site)) },
        { key: 'state', label: w('col.state'), value: (site) => certificateText(site.state), cell: (site) => certificateBadge(site.state) },
      ],
    });
    table.update({ rows: sites });
    return table.node;
  }

  /** The part of the detail that follows the list: the states of the version and its button, as the list shows them now. */
  drawDetailLive() {
    const detail = this.detail;
    if (detail === null || detail.data === null) return;
    const item = this.items().find((one) => one.name === detail.name) ?? { name: detail.name, current: detail.data.current, serving: detail.data.serving };
    mount(this.detailStates, this.stateBadges(item));
    mount(this.detailActions, this.actions(item, true));
  }

  // ---- the list ----

  nameCell(item) {
    if (!versionActions(this.ctx.user.role, item, this.selected()).open) return fingerprintView(item.name, { copy: false });
    return el('a', { class: 'tc-link tc-mono', href: hashOf('managed', { id: item.name }), title: item.name }, `${shortOf(item.name)}…`);
  }

  stateNames(item) {
    const names = [];
    if (item.current === true) names.push('selected');
    if (item.serving === true) names.push('running');
    return names;
  }

  stateBadges(item) {
    const names = this.stateNames(item);
    return names.length === 0 ? null : el('span', { class: 'tc-badges' }, names.map((name) => badge(STATES[name].tone, STATES[name].words())));
  }

  /** A read has been taken in: a saving of the draft that ended while another screen was shown ends here too. */
  follow(job) {
    super.follow(job);
    if (this.data.state.managed === true && settleSaving(this.data.state, this.ctx.user.name, working.name) === 'unseen') mount(this.results, notice('ok', w('edit.applied_found')));
  }

  /** Whether a saving of the draft by this user runs: until it ends, the draft stays what it is. */
  saving() {
    return savingRuns({ workingName: working.name, watching: this.watch.active, job: this.job, user: this.ctx.user.name });
  }

  /**
   * The buttons of a version; applying it is the main button of a detail and an ordinary one in a row, a draft is made
   * from a detail only, and removing it is a button of danger set apart, or the words that say why it is kept. Nothing
   * is offered before the state is read: until then the version that a rollback would select is not known.
   */
  actions(item, inDetail = false) {
    if (this.error !== null || this.data?.state?.managed !== true) return null;
    const can = versionActions(this.ctx.user.role, item, this.selected(), this.rollbackTo());
    const busy = this.busy();
    const buttons = [
      can.apply ? button(inDetail ? 'primary' : 'small', w('managed.apply'), () => this.activate(item.name), { disabled: busy }) : null,
      can.apply && inDetail ? button('', w('edit.from_version'), () => this.draftFrom(item.name), { disabled: this.saving() }) : null,
      can.remove ? el('span', { class: 'tc-actions--apart' }, button(inDetail ? 'danger' : 'small danger', w('managed.remove'), () => this.remove(item.name), { disabled: busy })) : null,
      can.kept === null ? null : el('span', { class: 'tc-muted tc-small' }, KEPT[can.kept]()),
    ];
    return buttons.every((one) => one === null) ? null : el('div', { class: 'tc-actions' }, buttons);
  }

  drawBody() {
    if (this.error !== null) {
      mount(this.notes, this.failure(w('managed.failed')));
      mount(this.stateBox);
      this.table.node.hidden = true;
      this.drawDetailLive();
      return;
    }
    if (this.data === null) {
      mount(this.notes, notice('info', w('managed.loading')));
      mount(this.stateBox);
      this.table.node.hidden = true;
      return;
    }
    if (this.data.state.managed !== true) {
      mount(this.notes, unusedNotice(this.ctx.user.role));
      mount(this.stateBox);
      this.table.node.hidden = true;
      this.drawDetailLive();
      return;
    }
    mount(this.notes, this.stateNotes());
    mount(this.stateBox, this.statePanel());
    this.table.node.hidden = false;
    this.table.update({ rows: this.items(), loading: false });
    this.drawDetailLive();
  }

  /** The notices of the state, each for one state of the store or of the proxy that the user should know of. */
  stateNotes() {
    const { state, file } = this.data;
    const proxy = proxyOf(state);
    return [
      this.selected() === null ? notice('warn', w('managed.none_selected_hint')) : null,
      proxy === 'unreachable' ? notice('bad', w('managed.proxy.unreachable')) : null,
      proxy === 'silent' ? notice('warn', w('managed.proxy.silent')) : null,
      proxy === 'unmanaged' ? notice('bad', w('managed.proxy.unmanaged')) : null,
      proxy === 'reloading' ? notice('info', w('managed.proxy.reloading')) : null,
      heldDraft()?.changed === true ? notice('info', w('edit.held'), ' ', el('a', { class: 'tc-link', href: hashOf('upstreams') }, w('edit.held.open'))) : null,
      differs(state, this.watch.active) ? this.differNotice() : null,
      this.fileWaits() ? notice('warn', w('managed.file_waits')) : null,
      file?.refused ? notice('bad', w('managed.file_refused'), ' ', this.ctx.describe(file.refused)) : null,
    ];
  }

  differNotice() {
    const busy = this.busy();
    const may = canChange(this.ctx.user.role);
    return notice(
      'warn',
      w('managed.differ'),
      may
        ? [
            el('span', { class: 'tc-notice__next' }, w('managed.differ_next')),
            el(
              'div',
              { class: 'tc-actions' },
              button('small', w('managed.repair.apply'), () => this.repair('apply'), { disabled: busy }),
              button('small', w('managed.repair.choose'), () => this.repair('choose'), { disabled: busy }),
            ),
          ]
        : null,
    );
  }

  statePanel() {
    const { state } = this.data;
    const [tone, words] = PROXY[proxyOf(state)];
    const target = state.rollback_to;
    return panel(
      w('managed.state'),
      [],
      kv(
        row(w('managed.selected'), this.selected() === null ? w('managed.none_selected') : fingerprintView(state.current)),
        row(w('managed.running'), servingView(state)),
        row(w('managed.proxy'), badge(tone, words())),
        row(w('managed.rollback_to'), isFingerprint(target) ? [fingerprintView(target), ' ', el('a', { class: 'tc-link', href: hashOf('managed-history') }, w('managed.rollback_open'))] : w('managed.rollback_none')),
      ),
    );
  }

  // ---- a draft from a version ----

  /** The content of the version `name`; throws when it cannot be read or is not in the form of a version. */
  async versionContent(name) {
    const answer = await this.ctx.api.call('GET', `/api/managed/versions/${name}`);
    if (!readableVersion(answer.version)) throw new Error('not a version');
    return answer.version;
  }

  /** Makes a draft that holds the version `name`, on top of the selected one; one that is not saved goes only when the user says so. */
  async draftFrom(name) {
    const selected = this.selected();
    if (this.asking || selected === null || this.saving()) return;
    this.asking = true;
    let contents;
    try {
      contents = await Promise.all([this.versionContent(selected), this.versionContent(name)]);
    } catch (error) {
      if (this.alive) mount(this.results, notice('bad', w('edit.from_version.failed'), ' ', this.ctx.describe(error)));
      return;
    } finally {
      this.asking = false;
    }
    if (!this.alive) return;
    if (heldDraft()?.changed === true) {
      const yes = await confirmChange(this.layer, { title: w('edit.from_version.replace_ask'), lines: [el('p', {}, w('edit.from_version.replace_what'))], confirm: w('edit.from_version.replace_title'), tone: 'danger' });
      if (!yes || !this.alive) return;
    }
    draftFromVersion(selected, contents[0], name, contents[1], () => this.ctx.api.call('GET', '/api/session'));
    mount(this.results, notice('ok', w('edit.from_version.done'), ' ', el('a', { class: 'tc-link', href: hashOf('upstreams') }, w('edit.from_version.open'))));
    this.drawBody();
  }

  // ---- the changes ----

  activate(name) {
    const selected = this.selected();
    this.propose({
      title: w('managed.apply.title'),
      what: w('managed.apply.what'),
      from: selected,
      to: name,
      confirm: w('managed.apply'),
      name: 'managed-activate',
      path: '/api/managed/activate',
      body: { expect: selected, version: name },
    });
  }

  /** Corrects a difference: `apply` puts the selected version in force again, `choose` selects the version that runs. */
  repair(mode) {
    const { current, serving } = this.data.state;
    const version = mode === 'apply' ? current : serving;
    this.propose({
      title: mode === 'apply' ? w('managed.repair.apply_ask') : w('managed.repair.choose_ask'),
      what: w('managed.repair.what'),
      note: mode === 'apply' ? w('managed.repair.apply_note') : w('managed.repair.choose_note'),
      from: serving,
      to: version,
      confirm: mode === 'apply' ? w('managed.repair.apply') : w('managed.repair.choose'),
      name: 'managed-activate',
      path: '/api/managed/activate',
      body: { expect: current, version },
    });
  }

  /**
   * Removes the version `name` from the store, after a confirmation that shows its numbers, read just before (a version
   * that cannot be read can still be removed: only its fingerprint is shown then). A removal starts no job: its answer
   * tells how it ended. The detail of the version that is gone closes.
   */
  async remove(name) {
    if (this.asking || !isFingerprint(name)) return;
    this.asking = true;
    let counts;
    try {
      counts = await this.versionCounts(name);
    } finally {
      this.asking = false;
    }
    if (!this.alive) return;
    const yes = await confirmChange(this.layer, {
      title: w('managed.remove.title'),
      lines: [
        el('p', {}, w('managed.remove.what')),
        counts === null ? el('p', { class: 'tc-muted tc-small' }, w('managed.confirm.unread')) : null,
        notice('warn', w('managed.remove.files')),
        el('p', { class: 'tc-muted tc-small' }, w('managed.remove.drafts')),
      ],
      diff: diffView([w('managed.confirm.now'), w('managed.confirm.after_remove')], diffRows(name, null, counts, null, { gone: true })),
      confirm: w('managed.remove'),
      tone: 'danger',
    });
    if (!yes || !this.alive) return;
    const done = await this.change('managed-remove', () => this.ctx.api.call('DELETE', `/api/managed/versions/${name}`));
    if (done === null) return;
    mount(this.results, removalView(name, done, this.ctx.describe));
    // The version is gone, and so is its address.
    if (done.error === null && done.body?.removed === name && this.detail?.name === name) this.ctx.navigate(hashOf('managed'));
    await this.load();
  }
}

// ---- the card of the overview ----

/** What the card of the overview says, from the answer of `GET /api/managed`, or `failed` when it could not be read. */
export function cardState(state) {
  if (state === null) return 'failed';
  if (isJob(state.job) && state.job.state === 'running') return 'job';
  if (!isFingerprint(state.current)) return 'none';
  const proxy = proxyOf(state);
  if (proxy === 'unmanaged') return 'unmanaged';
  if (proxy !== 'ok') return 'unknown';
  return state.current === state.serving ? 'same' : 'differ';
}

const CARD = {
  failed: ['bad', () => w('managed.card.failed')],
  job: ['info', () => w('managed.card.job')],
  none: ['warn', () => w('managed.none_selected')],
  unmanaged: ['bad', () => w('managed.card.unmanaged')],
  unknown: ['warn', () => w('managed.card.unknown')],
  same: ['ok', () => w('managed.card.same')],
  differ: ['warn', () => w('managed.card.differ')],
};

/**
 * The card of the overview: what the managed configuration is doing, read when the overview is opened and when it is
 * read again. `node` is the box that holds it, which the overview keeps when it draws itself again; the box is hidden
 * for a configuration without a managed object, and for an answer that is not understood.
 */
export function managedCard(ctx) {
  const node = el('div');
  node.hidden = true;
  let reads = 0;
  let alive = true;
  const draw = (state, failed) => {
    const shown = failed ? 'failed' : cardState(state);
    const [tone, words] = CARD[shown];
    mount(
      node,
      panel(
        w('managed.card.title'),
        [badge(tone, words())],
        failed ? null : kv(row(w('managed.selected'), isFingerprint(state.current) ? fingerprintView(state.current) : w('managed.none_selected')), row(w('managed.running'), servingView(state))),
        el('a', { class: 'tc-link', href: hashOf('managed') }, w('managed.card.open')),
      ),
    );
    node.hidden = false;
  };
  return {
    node,
    stop: () => {
      alive = false;
    },
    async read() {
      const asked = (reads += 1);
      let state = null;
      let failed = false;
      try {
        state = await ctx.api.call('GET', '/api/managed');
      } catch {
        failed = true;
      }
      if (!alive || asked !== reads) return;
      if (failed || state?.managed === true) {
        draw(state, failed);
      } else {
        mount(node);
        node.hidden = true;
      }
    },
  };
}

export const screens = [{ id: 'managed', title: w('nav.managed'), least: 'viewer', route: { id: isFingerprint }, mount: mountScreen(VersionsScreen) }, ...historyScreens, ...siteScreens, ...upstreamScreens, ...routeScreens, ...policyScreens];

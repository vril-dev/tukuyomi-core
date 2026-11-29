// The words of the screen of the state of the upstreams, in Japanese and in English. `i18n.js` puts them in the
// dictionaries. The names of the columns and the methods of choosing a server are the words that the screens of the
// upstreams already have (`edit.group.balance`, `edit.balance.*`, `edit.server.*`); they are not written again here.
// This file imports nothing.

export const ja = {
  'nav.upstream_state': 'アップストリームの状態',
  'upstream_state.intro': '稼働中のプロキシが報告する、アップストリームごとのサーバーの現在の状態です。この画面は自動では更新されません。最新の状態を見るには、再読み込みしてください。',
  'upstream_state.col.usable': '使用可能なサーバー数',
  'upstream_state.col.in_progress': '処理中のリクエスト',
  'upstream_state.col.no': '番号',
  'upstream_state.col.fails': '失敗回数 / 最大失敗回数',
  'upstream_state.usable': '使用可能',
  'upstream_state.excluded': '除外中',
  'upstream_state.excluded_left': '除外中（残り {n} 秒）',
  'upstream_state.fails_off': '数えない',
  'upstream_state.only_one': '1 台だけなので、除外しません。',
  'upstream_state.backup_note': 'バックアップのサーバーは、バックアップでないサーバーが 1 台でも使用可能な間は、使われません。',
  'upstream_state.page': '{page} ページ目（全 {pages} ページ）',
  'upstream_state.past': 'このページは、最後のページより後です。',
  'upstream_state.past_hint': '「前へ」を押すと、最後のページに移ります。',
  'upstream_state.older': 'このプロキシは、アップストリームの状態を返しません。管理プロセスとプロキシを同じビルドにそろえてください。',
  'upstream_state.gone': 'このアップストリームは、稼働中の設定にありません。',
  'upstream_state.back': '一覧に戻る',
  'upstream_state.config': '稼働中の設定',
  'upstream_state.replaced': '設定を切り替えたリロードの数',
  'upstream_state.config_note': 'この状態は、ここに表示している設定から読み取ったものです。ページを移るあいだにプロキシが設定をリロードしても、各ページには、そのページを読み取った設定を表示します。',
};

export const en = {
  'nav.upstream_state': 'Upstream status',
  'upstream_state.intro': 'The current state of each upstream\'s servers, as reported by the running proxy. This screen does not refresh by itself. To see the latest state, press Reload.',
  'upstream_state.col.usable': 'Usable servers',
  'upstream_state.col.in_progress': 'Requests in progress',
  'upstream_state.col.no': 'No.',
  'upstream_state.col.fails': 'Failures / limit',
  'upstream_state.usable': 'Usable',
  'upstream_state.excluded': 'Excluded',
  'upstream_state.excluded_left': 'Excluded ({n} s left)',
  'upstream_state.fails_off': 'Not counted',
  'upstream_state.only_one': 'It is the only server, so it is not excluded.',
  'upstream_state.backup_note': 'A backup server is not used while any server that is not a backup is usable.',
  'upstream_state.page': 'Page {page} of {pages}',
  'upstream_state.past': 'This page is past the last page.',
  'upstream_state.past_hint': 'Press "Previous" to go to the last page.',
  'upstream_state.older': 'This proxy does not report the state of its upstreams. Use the same build for the admin process and the proxy.',
  'upstream_state.gone': 'This upstream is not in the running configuration.',
  'upstream_state.back': 'Back to the list',
  'upstream_state.config': 'Running configuration',
  'upstream_state.replaced': 'Reloads that switched the configuration',
  'upstream_state.config_note': 'This state was read from the configuration shown here. If the proxy reloads its configuration while you move between pages, each page shows the configuration it was read from.',
};

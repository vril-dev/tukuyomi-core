// The words of the run of a socket unit (`remote.js`), the same for the issue of certificates and for the fetch and the
// import of a reputation list, in Japanese and in English. `i18n.js` puts them in the dictionaries. This file imports
// nothing.

export const ja = {
  'remote.state.running': '実行中',
  'remote.result.done': '完了',
  'remote.result.failed': '失敗',
  'remote.result.refused': '拒否',
  'remote.result.unreachable': 'ユニットに届きませんでした',
  'remote.reason.missing': 'ソケットがありません。ソケットのユニットが入っていないか、止まっています。起動の回数の制限に当たった場合も、ソケットはなくなります。',
  'remote.reason.denied': 'このユーザーはソケットを使えません。ソケットの持ち主と権限（SocketUser、SocketMode）を確認してください。',
  'remote.reason.busy': 'ユニットが接続を断りました。別の実行が続いているか、起動の回数の制限に当たっています。',
  'remote.reason.timeout': '決めた時間までに、ユニットから答えが来ませんでした。ユニットの実行は続いている場合があります。',
  'remote.reason.cut': 'ユニットの答えが最後まで届かなかったか、決まった形ではありません。結果は分かりません。',
  'remote.reason.panic': '管理プロセスの内部で失敗しました。管理プロセスのログを確認してください。',
  'remote.by': '{actor} が依頼しました。',
  'remote.gone': '実行の結果を確認できなくなりました。画面を読み込み直して、最後の実行を確かめてください。',
  'remote.kind.issue': '証明書の発行',
  'remote.kind.fetch': 'リストの取得',
  'remote.kind.import': 'リストのインポート',
};

export const en = {
  'remote.state.running': 'Running',
  'remote.result.done': 'Done',
  'remote.result.failed': 'Failed',
  'remote.result.refused': 'Refused',
  'remote.result.unreachable': 'The unit was not reached',
  'remote.reason.missing': 'There is no socket. The socket unit is not installed or is stopped. A socket also goes away when the unit hits its start limit.',
  'remote.reason.denied': 'This user may not use the socket. Check the owner and the mode of the socket (SocketUser, SocketMode).',
  'remote.reason.busy': 'The unit turned the connection away. Another run is still going, or the unit hit its start limit.',
  'remote.reason.timeout': 'The unit gave no answer in time. Its run may still be going.',
  'remote.reason.cut': 'The answer of the unit did not arrive whole, or is not in the form that is expected. The result is not known.',
  'remote.reason.panic': 'The admin process failed inside. Check its log.',
  'remote.by': 'Asked by {actor}.',
  'remote.gone': 'The result of the run can no longer be confirmed. Reload the screen and check the last run.',
  'remote.kind.issue': 'Issue of certificates',
  'remote.kind.fetch': 'Fetch of the list',
  'remote.kind.import': 'Import of the list',
};

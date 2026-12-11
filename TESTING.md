# noscon 0.1.0 の検証記録

2026-12-11。Debian 13 amd64 のテスト環境で、Debian 配布の Firefox ESR 140.12.0 と 153.8.0 をヘッドレス実行。実際の秘密鍵、外部の Nostr クライアント、公開リレーは使っていない。

## 再現

Node.js 24.24.0、npm 11.21.3、Info-ZIP の zip、Python 3 を使用。npm の依存取得と監査は開発時に通信する。インストール済みの拡張には npm も外部ライブラリの取得処理も不要。

```sh
npm ci --ignore-scripts --no-fund --no-audit
npm test
npm run build
sha256sum noscon.xpi
FIREFOX=/usr/bin/firefox-esr python3 test/firefox.py
npm run bench
```

XPI の SHA-256 は `c22ccadc583abb4e8488679f0721651fbc4d10f9178e28396697599fd92e79c9`。ビルドは圧縮対象、順序、日時を固定し、配布 JS・CSS・HTML 中の通信 API、外部アドレス、コンソール出力などを検査する。圧縮された依存コードのライセンスは XPI の LICENSE.txt に同梱。

- Node の試験 33 件が成功。鍵の範囲、イベント検証、改ざん、旧 PIN、権限、同時要求、ウィンドウの取り違え、保存失敗、保存中の自動ロックなどを対象にした。
- 両 ESR で実際の XPI を使った test/firefox.py が成功。新規プロファイルとループバック HTTP サーバーを使い、Marionette を実行する。試験が起動したプロセスだけに --remote-allow-system-access を指定する。
- 設定画面、document_start、iframe 除外、署名 ID の独立照合、16 並列の公開鍵取得、NIP-04/44、許可の取り消し、移行、ロック、鍵切り替えを試験。追加で通常インストール、再起動、別プロファイルへのバックアップ復元を両版で確認した。ESR 153 で 1 分のタイマーを実時間でも確認した。
- 拡張の識別子またはオリジンが HTTP チャネルの開始元または読み込み元に一致した回数は両 ESR で 0 件。試験用ページ自身のループバック要求を観測して計測動作も確認した。Firefox 本体や利用サイトの通信は対象外。
- npm audit で既知の脆弱性 0 件。Mozilla addons-linter 10.18.0 はエラー 0 件。警告 1 件は対象外の Android 版 Firefox 140 でデータ収集なしの宣言が未対応という内容。
- これは開発時の検証記録で、第三者による暗号監査や全サイトでの動作保証はない。

## 実ブラウザでの比較

単位は ms/回。ローカルのページから操作を許可済みの状態で 32 回ずつ直列実行し、最初の組を除く 7 組の平均所要時間の中央値を記録。プロセス間通信を含む。起動、初回許可、パスフレーズ入力、リレー通信は含まない。旧版は PIN 無効、noscon は保管庫のロック解除済み。固定の短文と同じ相手を使用した。

| ESR・実行 | 実装 | getPublicKey | signEvent | nip44.encrypt |
| --- | --- | ---: | ---: | ---: |
| 140.12.0 | nos2x-fox | 計測分解能未満 | 9.34 | 9.69 |
| 140.12.0 | noscon | 0.59 | 6.03 | 2.44 |
| 153.8.0 1回目 | nos2x-fox | 計測分解能未満 | 7.84 | 9.44 |
| 153.8.0 1回目 | noscon | 0.53 | 3.66 | 1.03 |
| 153.8.0 2回目 | nos2x-fox | 計測分解能未満 | 7.88 | 7.03 |
| 153.8.0 2回目 | noscon | 0.72 | 4.06 | 1.03 |

比較元は添付の nos2x-fox 1.21.0 の background.ts、content-script.ts、nostr-provider.ts とその依存コード。変更せず esbuild 0.27.7 でバンドルし、元の manifest を使用。比較用 XPI には設定画面などの JavaScript を含めず、試験用の旧設定を storage.local に直接投入した。AMO の配布物や UI 全体の速度比較ではない。信頼できる旧版を手元でビルドした場合は `python3 test/compare.py /path/to/nos2x-fox.xpi` で比較できる。npm run bench は別途、暗号演算に絞った Node 上のモデル比較を行う。

署名時には公開鍵を使い回し、イベントのハッシュを 1 回だけ計算する。NIP-44 では同じ鍵を選択中に限り最大 64 件の共有鍵を保持する。初めての相手では共有鍵の計算が必要。旧版はページに公開鍵を保持する。noscon はロック、許可の失効、プロフィール切り替えを毎回反映するため、公開鍵の再取得にはバックグラウンドへの問い合わせが発生する。

## 適用範囲

- HTTPS と開発用 HTTP の localhost・127.0.0.1 のトップページで動作。プライベートウィンドウと Firefox が拡張を制限するページは対象外。通常のデータプロパティを持つイベントを渡す。Proxy や getter に依存するオブジェクトは Firefox の分離機構で拒否される場合がある。
- 許可は鍵、オリジン、操作別。継続的な署名許可は全 kind を対象とし、復号許可は平文を要求サイトへ渡す。初期値は今回のみ。承認待ちは 2 分、全体 16 件、同じオリジン 8 件まで。従来クライアント用の getRelays は常に空オブジェクトを返す。
- 旧 Export は 1 プロフィール。配列、公開鍵マップ、profiles を含む旧ストレージ JSON も受付。名前と鍵を移行し、複数を含むデータは特定できた使用中の鍵を選択。旧 PIN は復号時のみに使用。旧許可は明示的に選んだ場合のみ HTTPS に限定し、元の期限を維持する。独自バックアップの復元ではサイト許可をリセットする。
- 最大 64 プロフィール、旧 JSON は 2,097,152 UTF-16 コード単位、移行時に引き継ぐ許可は 1 プロフィールあたり最大 256 ホスト。署名の本文とタグの合計上限は 1,048,576 UTF-16 コード単位。暗号化の平文は 131,072、復号の暗号文は 600,000 まで。
- 保管庫は AES-256-GCM と PBKDF2-HMAC-SHA256 60 万回を使用。旧暗号化データのみ旧仕様の 10 万回で復号する。解除中はメモリに復号済みの鍵がある。ロック時に保持する秘密鍵と共有鍵の配列を消去するが、JavaScript の文字列やライブラリ内部の全コピーの即時消去は保証できない。
- NIP-04 は既存クライアントとの互換用。独自の更新先、解析、障害報告、外部拡張向けの呼び出し口、リレー接続、リンク処理を含めていない。

## アイコン

内蔵画像生成で新規作成したロゴを 128 × 128 に縮小し、`src/icon.png` として収録。生成時の指示を以下に記録。

> Use case: logo-brand. One original square toolbar app icon for noscon, a minimal Nostr signer in Firefox on Linux. A single striking angular monogram N in solid ivory with its diagonal ending in a small key-bit notch, and a solid mint green circle acting as the key bow at its upper left. Monogram centered large on a deep ultramarine indigo rounded square tile. Strong thick uniform strokes, economical geometry, perfectly flat, modern, legible at 16 pixels. Tile fills nearly all the canvas with narrow transparent padding. Transparent around the tile. No words, no border, no gradients, no texture, no shadow, no 3D, no mockup, no multiple options.

# noscon

Debian 版 Firefox ESR 140 以降用の Nostr 署名拡張。サポートなし。

1. 一時利用は `about:debugging#/runtime/this-firefox` の「一時的なアドオンを読み込む」から `noscon.xpi` を選ぶ。再起動で拡張は外れる。
2. 常用する場合は専用プロファイルを推奨。未署名のため、ESR の `about:config` で `xpinstall.signatures.required` を `false` にし、`about:addons` の歯車 →「ファイルからアドオンをインストール」で XPI を選ぶ。この設定はプロファイル内の他の拡張にも影響する。
3. 拡張アイコンを開き、12 文字以上のパスフレーズを設定。秘密鍵を登録・生成するか、旧拡張の **Profile → Export → Copy** を「nos2x-fox からインポート」に貼り付ける。旧 PIN があれば入力。複数の鍵は 1 件ずつ移す。JSON は秘密鍵として扱う。
4. 公開鍵を照合し、暗号化バックアップを別途保存。旧署名拡張を無効にして Nostr サイトを再読み込み。要求元と内容を確認して許可する。
5. 再起動後や自動ロック後（初期値 10 分）はアイコンから解除して再試行。復元は初期設定の「noscon のバックアップから復元」から行う。

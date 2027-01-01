# 通常経路 A/B 回帰ゲート（`tools/ab_normal_path_gate.py`）

## 目的

`bench_cli` の通常経路ベンチマーク 3 ケースについて、base 実行ファイル（old）と head 実行ファイル（new）を同一ランナー上で交互に測定し、事前に定義した閾値と不確実性上限に基づいて回帰の有無を判定する。判定は fail-closed であり、測定や構造に問題があれば PASS にはならない。

- 実装: [`tools/ab_normal_path_gate.py`](../../tools/ab_normal_path_gate.py)
- 事前定義設定: [`tools/ab_normal_path_gate_config.json`](../../tools/ab_normal_path_gate_config.json)
- 負例・正例テスト: [`tools/test_ab_normal_path_gate.py`](../../tools/test_ab_normal_path_gate.py)

本ゲートは lead により必須の CI ジョブとして配線される。

## 事前定義された閾値と判定規則

閾値と方法論パラメータは最終測定の前に設定ファイルへコミット済みであり、結果を見た後に緩和してはならない。変更が必要な場合は、結果を確認する前の事前登録として別途コミットし、新しい設定で測定をやり直す。

| ケース | bench 引数 | 指標 | 回帰閾値 (`regression_threshold_ratio`) | 最小効果 (`min_effect_ratio`) |
| --- | --- | --- | ---: | ---: |
| `density_10k` | `density 10000 --check --json` | `create_wall_ms` | 1.25 | 1.10 |
| `full_sweep_10k` | `full-sweep 10000 restore 1000 --check --json` | `sweep_wall_ms` | 1.20 | 1.05 |
| `network_1k_10k` | `network 1000 10000 --check --json` | `wall_us` | 1.25 | 1.10 |

共通パラメータ:

| パラメータ | 値 | 意味 |
| --- | ---: | --- |
| `schema_version` | 1 | 設定スキーマ版 |
| `warmup_per_binary` | 2 | 各バイナリのウォームアップ回数 |
| `min_paired_trials` | 25 | 測定ペア数の下限（かつ本ゲートの実行ペア数） |
| `max_ci_halfwidth_log` | 0.20 | 信頼区間の片側半幅の上限（log スケール） |
| `confidence_level` | 0.95 | 信頼水準（両側 95%） |
| `bootstrap_resamples` | 20000 | 中央値ブートストラップの再標本数 |
| `bootstrap_seed` | 20240617 | ブートストラップの固定シード（決定的） |

## 測定プロトコル

1. 同一ランナー上で、同一リリースビルド設定の base（old）と head（new）の `bench_cli` 実行ファイルを比較する。
2. 同一の bench 引数（ケースごとの固定引数）を両バイナリに与える。
3. 各ケースで、各バイナリを 2 回ずつウォームアップする。ウォームアップも old-first / new-first を交互に切り替える（偶数は old 先、奇数は new 先）。
4. 測定は 25 ペア。各ペア内の実行順は偶数トライアルで old 先、奇数トライアルで new 先とし、順序の偏りを打ち消す。
5. 実行ファイルの SHA-256 とバイトサイズ、git SHA（old には base、new には head）、argv、ホスト名・CPU モデル・マシン種別などのランナー情報、実行前 loadavg、時刻、stdout の生 JSON を全実行について記録する。
6. 1 回の実行ごとに 1 行の JSONL レコードを追記する。レコードは `phase`（`warmup` / `measured`）、`trial`、`order_index`、`binary` を含む。

## 記録する生値と不確実性

各ケースの測定ペアごとに、old 値・new 値・差分（new - old）・比率（new / old）を保存する。解析では次を算出する。

- 中央値（old、new、差分、絶対差分）
- 中央値比率: `exp(median(log(new/old)))`
- 幾何平均比率: `exp(mean(log(new/old)))`（mean log ratio の指数）
- 中央値 log 比率の 95% 信頼区間: 固定シードの決定的ブートストラップ（20000 回、2.5 / 97.5 パーセンタイル）
- 平均 log 比率の 95% 信頼区間: Student-t 分布（df 1..60 の両側 95% 臨界値をハードコード、df > 60 は 1.96）
- 両区間について log スケールと比率スケールの区間、および半幅 `halfwidth_log`

判定は中央値だけに依存しない。中央値で隠れる回帰（例: ペアの 40% が大きく低速化し、残りがわずかに改善するケース）も、平均系の指標・閾値・信頼区間下限によって FAIL になる。

## Fail-closed 条件

次のいずれかに該当したら FAIL（終了コード 1）とする。PASS はすべてを満たした場合のみ。

1. **構造・条件の失敗**
   - 期待ケース集合と一致しない、またはケースごとの期待 args / metric と一致しない
   - 測定トライアル 0..N-1 の各番号に old と new がちょうど 1 回ずつ存在しない
   - `(case, trial, binary, phase)` の重複
   - 各バイナリのウォームアップ回数が `warmup_per_binary` 未満
   - 測定ペア数が `min_paired_trials` 未満
   - old の git SHA が base、new の git SHA が head と一致しない
   - 実行ファイル SHA-256 が期待値と一致しない、または old と new の SHA-256 が同一
   - 実行順と `order_index` が交互実行規則（偶数は old 先、奇数は new 先）と一致しない
   - `ok` が true でない、または指標値が bool でない正の整数（有限）でない
   - ランナーの `hostname` / `machine` / `cpu_model` が全レコードで一貫しない（測定条件の不一致）
2. **不確実な結果**: 中央値 CI または平均 CI の `halfwidth_log` が `max_ci_halfwidth_log`（0.20）を超える。
3. **閾値超過**: `median_ratio` または `mean_ratio` が `regression_threshold_ratio` を超える。
4. **統計的に有意な回帰**: 中央値 CI の下限比率または平均 CI の下限比率が `min_effect_ratio` を超える。

測定時の fail-closed として、サブプロセスの起動失敗・非ゼロ終了、JSON でない出力、JSON 行が 1 行でない、`ok` が true でない、指標が欠落・非整数・0 以下・非有限の場合も、記録を残したうえで終了コード 2 で中断する。

## 終了コード

- `0`: PASS
- `1`: ゲート FAIL（構造・条件・不確実性・閾値・有意な回帰のいずれか）
- `2`: 使用方法の誤り、設定の不備、実行ファイル読み込み失敗、測定エラー

## 負例・正例テスト

`tools/test_ab_normal_path_gate.py` は合成レコードのみで次を検証する（`assert` 文に依存せず `python3 -O` で実行可能）。

- 有効な 25 ペアの PASS、解析の決定性と入力非破壊性
- 欠落トライアル・欠落ペア・重複レコード・ウォームアップ欠落の拒否
- 不正サンプル（`ok=false`、指標 0、負値、bool、非整数、指標欠落）の拒否
- 条件不一致（git SHA、args、metric、ランナー CPU、順序・`order_index`、実行ファイル SHA、old と new の SHA 同一）の拒否
- 一貫した約 1.3 倍の有意な回帰、閾値超過の拒否
- 低分散で 1.12 倍程度の小さな回帰が CI 下限により拒否されること（`full_sweep_10k` の `min_effect_ratio` 1.05）
- 高分散で CI 半幅が上限を超える不確実な結果の拒否
- 40% のペアが大きな低速化を示す中央値マスキングケースが PASS しないこと

## 再現コマンド

```sh
python3 -O -m unittest tools/test_ab_normal_path_gate.py -v
```

```sh
python3 -O tools/ab_normal_path_gate.py \
  --old /path/to/base/bench_cli \
  --new /path/to/head/bench_cli \
  --base-sha <BASE_SHA> \
  --head-sha <HEAD_SHA> \
  --config tools/ab_normal_path_gate_config.json \
  --out-jsonl artifacts/ab-normal-path.jsonl \
  --report artifacts/ab-normal-path-report.json
```

`--out-jsonl` に全実行の生レコード、`--report` にケース別統計・CI・閾値・判定理由を含む JSON レポートを出力し、標準出力に人間可読なサマリーを表示する。

# TaxiCall G3 PIC firmware analysis

TaxiCall G3（PIC18F8722、LTEモジュール MM-M61D）のファームウェア解析・改修の記録。

## 現在の状態（2026-12-07時点）

- **確定版：v4**（SMSクリア修正、ポーリングなし）。2026-12-02に実機合格。
- v3はポーリングがN1発信を点火するため不採用。v5は連続送信失敗（真因はCMGL応答のストリーム残留）で不採用。
- v6設計は決着済み（完読ドレイン＋削除厳格化＋ゲッター検証＋ガードG1・G2'・G3）。実装はチェック項目1・5・2cの実機確認待ち。

## 主なファイル

- `TaxiCallG3-18F8722-230719-1-reboot*.hex`：各版のファームウェアHEX
- `make_patched_hex*.py`：パッチ生成スクリプト
- `*.dis`：逆アセンブル結果
- `v6-design.md`：v6設計書（確定版）
- `v5-checklist-results.md`／`v5-checklist-results-analysis.md`：実機チェック結果と解析
- `reboot-loop-incident.md`：reboot異常の機構解析
- `mm-m61d/`：MM-M61D公式資料

## 役割分担

解析・改修はハム（AI相棒）、書き込み・実機確認は相方。

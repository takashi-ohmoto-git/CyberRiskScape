# OWASP Threat Model Library の脅威モデルを取り込む — JSON を読み込み、同梱の 6 モデルを開く

[English](owasp-threat-model-library.md) | **日本語**

> OWASP は OWASP Foundation の商標です。このページは「OWASP Threat Model Library の JSON（スキーマ v1.0.2）を CyberRiskScape に取り込む方法」を説明するもので、
> OWASP が提供・認定・推奨するものではありません。記述的な使用です。
> 同梱の 6 つのテンプレートは、Threat Model Library が公開しているモデルを変換したものです。本文は元の寄稿者の著作（MIT License）で、
> 第三者の製品を寄稿者がモデル化したものです。その製品のベンダーや本プロジェクトの見解ではありません。

---

## 1. このページで分かること・前提

- OWASP Threat Model Library のスキーマ v1.0.2 の JSON を、CyberRiskScape のプロジェクトとして取り込む方法（画面・CLI の `import-tml`）
- 取り込みで**何がどこに入るか**。移行が目的なので、**どの情報も捨てません**（直せないものは説明と注釈に残ります）
- **型を推測しない**ことの意味と、取り込んだ後に人が確かめること
- 同梱の 6 つのテンプレート（実際に公開されているモデル）
- **限界**

**前提**

- 上流は <https://github.com/OWASP/www-project-threat-model-library> です。スキーマ v1.0.2（`threat-model.schema.json`）の JSON を読みます。
- 画面だけで使えます。CLI を使う場合は Node.js が動き、CLI をビルドしておきます（`npm ci && npm run build:cli`）。
- JSON は手元のブラウザ（または CLI）で読むだけです。どこにも送信しません。

**形式の位置づけ（執筆時点 2026-12-10 の公式の記載による）**

- OWASP Developer Guide が「TM-BOM」と呼んでいる今の形式は、この **Threat Model Library のスキーマ**です。
- CycloneDX 2.0 には脅威モデルを表す仕様が予定されており、そちらが本来の TM-BOM です。ただし執筆時点では**未リリース**です。
- 上流のリポジトリでは、CycloneDX 2.0 の形式を正とし、今のスキーマを旧形式として扱う方向が議論されています（下書きの Pull Request）。形式は動いています。
- このため CyberRiskScape は**取り込みだけ**に対応しています。書き出し（CyberRiskScape → この形式）はありません。

**このページの前提となる知識**：[はじめに](getting-started.ja.md)の操作と、[脅威パネルの読み方](reading-threats.ja.md)。

---

## 2. 手順

### 2.1 画面から取り込む

1. **Template** を開き、**Import（読み込み）** タブを選びます。
2. **「.json（OWASP Threat Model Library）を選択」** を押し、JSON を選びます。
3. 取り込んだ件数（ノード・線・境界・注釈・脅威・対策の状況）と、**要確認の件数**が表示されます。

   ![JSON の取り込み結果（公開モデル Husky AI の例）](../assets/guide/owasp-threat-model-library/01-import.png)

4. 適用すると、**今のプロジェクトは取り込んだ内容で置き換わります**（確認があります）。必要なら先にプロジェクトを保存してください。

### 2.2 CLI で取り込む

```bash
node dist-cli/main.js import-tml model.json --out project.json
node dist-cli/main.js analyze project.json
```

- `--out`：取り込んだプロジェクト JSON。画面の **Template** → **Import** で開けます。`analyze` など他のコマンドの入力にも使えます。
- `--locale en`：ノードの説明・注釈を英語で書きます（既定は日本語）。
- 標準エラーに件数と、要確認の要素（名前と理由）を表示します。

### 2.3 同梱のテンプレートを開く

§5 の 6 つのテンプレートは、取り込み済みのプロジェクト JSON です。画面の **Template** → **Import** で開けます。

---

## 3. 何がどこに入るか

| Threat Model Library | CyberRiskScape | 補足 |
|---|---|---|
| ゾーン（`trust_zones`） | 境界 | 種別は対応表で決めます。無ければ基本の境界（内部）で、要確認になります |
| 利用者・外部の主体（`actors`） | ノード | 型は §4 |
| 部品（`components`） | ノード | 型は §4。元のモデルに型が無いためです |
| データストア（`data_stores`） | ノード | 型は §4 |
| データフロー（`data_flows`） | 線（向きは元と同じ） | 名前・説明・元の属性も入ります |
| データフローの `encrypted` | 線の暗号（true → TLS、それ以外 → 平文） | 未入力は平文（悪い値）として扱います |
| 信頼境界（`trust_boundaries`）の認証方式 | 線の認証 | 両端のゾーンの対に当たる境界の方式から寄せます（§4） |
| 両端が同じゾーンの線か | 線の経路（同じ → VPC、違う → Internet） | tm7 の取り込みと同じ考え方です |
| 脅威（`threats`） | **手動脅威** | 対象の部品に紐づけます。重大度は、その脅威を含むリスクの level の最大（無ければ Medium） |
| 対策（`controls`） | 脅威の**対策の実装状況** | 効く対策が全部 active → 実装済み、全部 wont_do → 拒否、それ以外 → 必須 |
| 上の表に入らないもの | ノードの説明・注釈 | §3.1 |

CyberRiskScape は、取り込んだ脅威の**判定をしません**。手動脅威は、元のモデルの記録として保存されます（元の項目は読み替えずにそのまま残ります）。
CyberRiskScape の脅威エンジンが出す脅威は、`analyze` や画面の脅威パネルで別に確認します。

![取り込んだ脅威のカード（手動脅威と対策の実装状況）](../assets/guide/owasp-threat-model-library/03-card.png)

### 3.1 直せないものは説明と注釈に残る

次のものは CyberRiskScape の既存の項目に当たらないため、**ノードの説明やプロジェクト内の注釈に原文のまま残します**。

- モデル情報（`scope` の業務上の重要度・データの機微・露出・tier、版、日付、リンク）
- モデルの説明・目的・前提の全文（プロジェクト情報には文字数の上限があるため）
- 信頼境界ごとの認証・認可・トークン・ログアウトの項目
- 脅威の主体（`threat_personas`）、リスク（`risks`）、対策の一覧（`controls`）
- 置き場所を特定できないデータセット（`data_sets`）
- 図の原文（`diagrams`）、拡張（`extensions`）
- データフローの属性（`has_sensitive_data` など）

注釈と説明には `[TML]` が付きます。

---

## 4. 型は推測しない

Threat Model Library の部品（`components`）には**型がありません**（題名と説明だけです）。題名から型を推測すると、当たる脅威ルールが変わってしまうため、
CyberRiskScape は**推測しません**。

- 既定では、利用者・外部の主体は外部主体、部品はプロセス、データストアはデータストア（いずれも DFD の基本の型）に置き、**「型を確認」の印（`[TML] 要確認`）**を付けます。
- **利用者が実態に合う型へ変えると、その型の脅威ルールが当たります。** 型を変えるまでは、基本の型として扱われた脅威が出ます。
- **認証は控えめに寄せます。** 両端のゾーンの対に当たる信頼境界の認証方式から、パスワード・トークン・証明書のいずれかに寄せます。
  方式の強さが元のモデルから分からないものはパスワードにし、複数の方式があるときは弱い側を採ります。
- **境界の情報が無い線は「認証なし」として扱われます。** 未入力は悪い側の値と同じ扱いにする、という CyberRiskScape の方針です。実態を入力すると、該当の脅威は消えます。

### 4.1 同梱の 6 件は一部の型を当ててある

§5 の 6 つのテンプレートだけは、人が元のモデルを読んで、役割がはっきり一致する要素に型を当てています（例：ユーザー・ゲートウェイ・ストレージ・シークレット保管庫）。
**型を当てたのは一部の要素だけで、残りは基本の型のまま**です。製品の内部の部品や、役割の広いサービスは、型を寄せていません。
元のモデルの説明に中身がはっきり書いてあるデータストアには、その**データ資産を中に置いています**（ログの保管にログ、認証情報の保管に認証情報、利用者のアカウントと設定を持つデータベースに個人情報と設定情報）。
型を取り込み機能が推測するわけではなく、同梱テンプレートのための対応表（同梱データ）にもとづくものです。自分の JSON を取り込むときは、このような型は当たりません。

---

## 5. 同梱の 6 つのテンプレート

Threat Model Library が公開している 6 つのモデルを変換して同梱しています（上流のコミット f1f60cc、2026-12-02 時点）。
座標は変換時に自動で作ったものです。

| 元のモデル名 | 日本語 | English |
|---|---|---|
| Husky AI | [`owasp-tml-husky-ai.ja.json`](templates/owasp-tml-husky-ai.ja.json) | [`owasp-tml-husky-ai.en.json`](templates/owasp-tml-husky-ai.en.json) |
| HashiCorp Vault | [`owasp-tml-hashicorp-vault.ja.json`](templates/owasp-tml-hashicorp-vault.ja.json) | [`owasp-tml-hashicorp-vault.en.json`](templates/owasp-tml-hashicorp-vault.en.json) |
| Kata Containers — Hardware Virtualisation Isolation Layer | [`owasp-tml-kata-containers.ja.json`](templates/owasp-tml-kata-containers.ja.json) | [`owasp-tml-kata-containers.en.json`](templates/owasp-tml-kata-containers.en.json) |
| DevArmor-Forge App Integration | [`owasp-tml-devarmor-jira-integration.ja.json`](templates/owasp-tml-devarmor-jira-integration.ja.json) | [`owasp-tml-devarmor-jira-integration.en.json`](templates/owasp-tml-devarmor-jira-integration.en.json) |
| Ephemeral Browser Isolation Platform | [`owasp-tml-ephemeral-browser-isolation.ja.json`](templates/owasp-tml-ephemeral-browser-isolation.ja.json) | [`owasp-tml-ephemeral-browser-isolation.en.json`](templates/owasp-tml-ephemeral-browser-isolation.en.json) |
| Electrum Wallet + Exchange + Blockchain Integration | [`owasp-tml-cryptocurrency-wallet.ja.json`](templates/owasp-tml-cryptocurrency-wallet.ja.json) | [`owasp-tml-cryptocurrency-wallet.en.json`](templates/owasp-tml-cryptocurrency-wallet.en.json) |

- 日本語版と英語版の違いは、取り込み時に付ける説明・注釈の言語です（`--locale`）。元のモデルの本文は原文のままです。
- 本文（名前・説明・脅威・対策）は**元の寄稿者の著作**で、MIT License です。帰属は同梱の NOTICE にあります。
- 第三者の製品を寄稿者がモデル化したものです。その製品のベンダーや、本プロジェクトの見解ではありません。
- 6 件はスキーマ v1.0.2 の実物です。取り込みの動作は、これらの実物で確かめています。

---

## 6. 取り込んだ後に確かめること

1. **`[TML] 要確認` を見る。** 対象は、型を推測できなかった要素・ゾーン・つながっていないデータフローです。

   ![取り込んだ図（自動配置）と、図の下の注釈](../assets/guide/owasp-threat-model-library/02-canvas.png)

2. **型を実態に合わせて変える。** 変えると、その型の脅威ルールが当たります。
3. **「未入力のため仮定」の脅威を見る。** 認証の方式・暗号・攻撃面・運用状況など、実態を入力すると仮定の脅威は消えます。
4. **元のモデルの判断を記録し直す。** 手動脅威と対策の実装状況は、元のモデルの値から寄せたものです。CyberRiskScape の脅威の対応方針・実装状況に、改めて記録してください。

---

## 7. 限界

- **座標が無い**ため、図は自動で並べます（ゾーンを横に、ゾーンの中は格子）。線が重なることがあります。並べ直す前提です。
- 元のモデルの**参照の不備**（存在しない要素を指す線・未定義のゾーン）は、注釈に残り、要確認になります。
- 脅威に**対象の部品が書かれていない**モデルでは、その脅威はプロジェクト全体の脅威になります（特定のノードには付きません）。
- 型は推測しません（§4）。取り込んだ直後は、基本の型に対する脅威が中心です。
- 移行レポート（`migration-report`）は .tm7 専用で、この取り込みには対応していません。
- **書き出しはできません**（CyberRiskScape → Threat Model Library の JSON）。
- スキーマ v1.0.2 以外の版や、CycloneDX 2.0 の形式は読みません。
- 画面で取り込むと、今のプロジェクトは置き換わります。

---

## 8. 参考・関連

- Threat Model Library（上流）：<https://github.com/OWASP/www-project-threat-model-library>
- OWASP Developer Guide「Threat Model Library」：<https://devguide.owasp.org/en/04-design/01-threat-modeling/06-threat-model-library/>
- CycloneDX：<https://cyclonedx.org/>
- OWASP は OWASP Foundation、CycloneDX は CycloneDX プロジェクトの名称です。記述的な使用で、いずれも提供・認定・推奨を意味しません。

次に読むもの：

- [Microsoft Threat Modeling Tool の脅威モデルを移行する](threat-modeling-tool.ja.md) — 同じ移行の取り込み（.tm7）と移行レポート
- [脅威パネルの読み方](reading-threats.ja.md) — 「未入力のため仮定」の印と、対応方針・実装状況の記録
- [連携できる製品とツール](integrations.ja.md)

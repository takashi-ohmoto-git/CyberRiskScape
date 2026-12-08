/**
 * コンポーネント型 ID。コンポーネントライブラリ（YAML）で宣言された任意の文字列。
 * 妥当性は実行時に `ComponentRegistry` で動的に検証される。
 *
 * 慣例：先頭英大文字、英数字とアンダースコア（例：`LLM`, `MCP_SERVER`）。
 */
export type ComponentTypeId = string;

/**
 * ノードの視覚形状。コンポーネントライブラリ側 `ShapeKindSchema` の `infer` 結果と一致。
 * 描画プリミティブと 1:1 で対応するため Phase 1 では型の単一定義をここに置く。
 */
export type ShapeKind = 'rectangle' | 'circle' | 'data-store' | 'rounded' | 'connector';

export type BoundaryTypeId =
  | 'RECT'
  | 'RECT_DASHED'
  | 'ROUNDED'
  | 'ROUNDED_DASHED'
  | 'BLAST_RADIUS'
  /** 管理境界（クラウドのアカウント・サブスクリプション・プロジェクト・テナント等）。信頼境界ではない。 */
  | 'MANAGEMENT';

/**
 * 信頼レベルを持つ境界型（`resolveNodeTrust` / `resolveNodeBoundaries` の判定対象）。
 *
 * `BLAST_RADIUS` は侵害時の影響範囲を示す**注記**であって信頼境界ではないため含めない。
 * 含めてしまうと、数個のコンポーネントを囲む小さな枠が「最内側の境界」になって
 * 囲んだ相手の trustLevel を黙って上書きし、越境マーカーも誤って出る。
 */
export const TRUST_BEARING_BOUNDARY_TYPES: ReadonlySet<BoundaryTypeId> = new Set([
  'RECT',
  'RECT_DASHED',
  'ROUNDED',
  'ROUNDED_DASHED',
]);

export type Framework = 'STRIDE' | 'AI' | 'AgenticAI';

/**
 * CANVAS のフレームワーク切替タブの選択値。データ層の `Framework`（ルール・脅威・
 * YAML が持つ値）は不変のまま、ビュー選択専用に `'ALL'` を加えた擬似値。
 * `'ALL'` は両 framework を統合表示するビューで、ルールや脅威には決して載らない。
 */
export type FrameworkView = Framework | 'ALL';

export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';

export type TrustLevel = 'Internal' | 'Partner' | 'Internet';

/** マクロセグメンテーション境界の TRUST ATTRIBUTE。 */
export type MacroTrustAttribute = 'Public Area' | 'Office Area' | 'Security Zone';

/** マイクロセグメンテーション境界の TRUST ATTRIBUTE。 */
export type MicroTrustAttribute = 'Development' | 'Staging' | 'Production';

/**
 * マイクロセグメンテーション適用状態。
 * `部分適用` は一部のサービス（ポート）だけを強制している状態（例：Illumio の Selective Enforcement）。
 */
export type MicroSegmentationStatus = '適用済み' | '部分適用' | '未適用';

/** 機密データ区分。 */
export type SensitiveData = '無し' | '個人情報' | '機密情報';

/**
 * 端末ノード（PC / SMARTPHONE / IOT）の管理状態。
 * - Managed: 組織管理下のデバイス（MDM 登録・パッチ統制・EDR 等）
 * - Unmanaged: BYOD / 持込・未管理デバイス。攻撃面が大きい
 */
export type ManagedState = 'Managed' | 'Unmanaged';

/**
 * USER ノードの信頼区分。
 * - Guest: 来訪者・未認証ユーザー（実質 Untrusted。managedState は 'Unmanaged' を派生）
 * - Employee: 正社員
 * - Contractor: 契約社員
 * - Partner: 取引先
 *
 * Employee/Contractor/Partner は組織統制下にある前提のため managedState は 'Managed' を派生する。
 */
export type UserTrustAttribute = 'Guest' | 'Employee' | 'Contractor' | 'Partner';

/**
 * クラウドサービス / 業務アプリの認可状況。
 * - Sanctioned: 組織が認可・統制しているサービス
 * - Unsanctioned: 未認可で利用されているサービス（シャドー IT 傾向）
 *
 * 適用対象ノード型は [[SANCTION_ATTRIBUTE_APPLICABLE]] を参照。
 */
export type CloudSanctionStatus = 'Sanctioned' | 'Unsanctioned';

/**
 * クラウドサービス / 業務アプリの所有状況。
 * - Company: 自社が契約・所有
 * - ThirdParty: 他社（取引先・委託先等）が所有
 * - Personal: 個人アカウントでの利用
 *
 * 適用対象ノード型は [[SANCTION_ATTRIBUTE_APPLICABLE]] を参照。
 */
export type CloudOwnership = 'Company' | 'ThirdParty' | 'Personal';

/**
 * THREAT_ACTOR ノードの攻撃者区分（Type 属性）。
 * - CyberCriminals: サイバー犯罪者
 * - NationStateActors: 国家支援型アクター
 * - FinanciallyMotivatedActors: 金銭目的のアクター
 * - Hacktivists: ハクティビスト（思想・主張目的）
 * - ScriptKiddies: スクリプトキディ（低スキル・既製ツール利用）
 */
export type ThreatActorType =
  | 'CyberCriminals'
  | 'NationStateActors'
  | 'FinanciallyMotivatedActors'
  | 'Hacktivists'
  | 'ScriptKiddies';

/**
 * Attack Surface Attribute。Web サーバー等の外部公開ポイントに付与する
 * 攻撃面の構成情報。すべて optional boolean で、未設定は「insecure baseline」
 * （hasGlobalIp=true, hasResponseCache=true, それ以外=false）として扱う。
 *
 * 適用対象は `ATTACK_SURFACE_APPLICABLE`、型ごとの入力項目は `ATTACK_SURFACE_KEYS_BY_TYPE`。
 * 他のノード型では値があっても脅威エンジンは参照しない。
 */
export interface AttackSurfaceAttribute {
  /** Global IP の割り当て。true = 有り（インターネットから直接到達可能） */
  hasGlobalIp?: boolean;
  /** 送信元 IP アクセス制限（IP allowlist / ACL）。true = 有り */
  hasSourceIpRestriction?: boolean;
  /** リモートアクセス制限（VPN / 踏み台 / Zero Trust 等で管理面を守る）。true = 有り */
  hasRemoteAccessRestriction?: boolean;
  /** ユーザー認証。true = 有り */
  hasUserAuthentication?: boolean;
  /** アクセスログ取得。true = 有り */
  hasAccessLog?: boolean;
  /** WAF / WAP による保護。true = 有り */
  hasWafProtection?: boolean;
  /** DoS / DDoS 保護。true = 有り */
  hasDdosProtection?: boolean;
  /** 応答キャッシュ（CDN・リバースプロキシ等でレスポンスをキャッシュする）。true = 有り */
  hasResponseCache?: boolean;
  /** レート制限（アカウント単位・送信元単位の試行や呼び出しの回数制限）。true = 有り */
  hasRateLimit?: boolean;
}

export type AttackSurfaceKey = keyof AttackSurfaceAttribute;

/**
 * 攻撃面属性を入力できるコンポーネント型（入力画面・MCP・侵入口探索が共通で使う）。
 * Web/外部公開ポイント（FRONT_END_SERVER / GATEWAY / REVERSE_PROXY）と、項目を絞った型（下の表）。
 */
export const ATTACK_SURFACE_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set([
  'FRONT_END_SERVER',
  'GATEWAY',
  'REVERSE_PROXY',
  'BACKEND_API',
  'MCP_SERVER',
  'API_CONTROL_PLANE',
  'AI_GATEWAY',
  'ADMIN_CONSOLE',
]);

/** 型ごとに入力できる項目を絞る（未掲載の型は全項目）。入力できない項目は脅威・侵入口の判定にも使わない。 */
export const ATTACK_SURFACE_KEYS_BY_TYPE: Partial<Record<ComponentTypeId, readonly AttackSurfaceKey[]>> = {
  AI_GATEWAY: ['hasResponseCache'],
  // 応答キャッシュは前段（リバースプロキシ・CDN 等）の性質なので除く
  BACKEND_API: [
    'hasGlobalIp',
    'hasSourceIpRestriction',
    'hasRemoteAccessRestriction',
    'hasUserAuthentication',
    'hasAccessLog',
    'hasWafProtection',
    'hasDdosProtection',
    'hasRateLimit',
  ],
  // リモート MCP サーバーの公開条件。WAF・DDoS は HTTP の前段の性質なので除く
  MCP_SERVER: ['hasGlobalIp', 'hasSourceIpRestriction', 'hasUserAuthentication', 'hasAccessLog', 'hasRateLimit'],
  // 管理用 API・管理画面の公開条件
  API_CONTROL_PLANE: [
    'hasGlobalIp',
    'hasSourceIpRestriction',
    'hasRemoteAccessRestriction',
    'hasUserAuthentication',
    'hasAccessLog',
    'hasRateLimit',
  ],
  // 業務アプリの Web 管理画面の公開条件。DDoS は公開サイト側（前段）の性質なので除く
  ADMIN_CONSOLE: [
    'hasGlobalIp',
    'hasSourceIpRestriction',
    'hasRemoteAccessRestriction',
    'hasUserAuthentication',
    'hasAccessLog',
    'hasWafProtection',
    'hasRateLimit',
  ],
};

/**
 * 運用状況（Posture）属性の列挙値。一次ソース（保存スキーマ・MCP・ルールスキーマはここから作る）。
 * 未設定は脅威エンジンで `'Unknown'`（対策なし扱い）として評価する。
 */
export const POSTURE_FIELD_VALUES = {
  /** ログの取得（攻撃面属性を持つ型は attackSurface.hasAccessLog を使う） */
  logCollection: ['Collected', 'NotCollected'],
  /** ログの保持期間 */
  logRetention: ['Under90Days', 'Under1Year', 'OneYearOrMore'],
  /** ログを確認できる主体（自組織・提供者・両方） */
  logReviewer: ['Self', 'Provider', 'Both'],
  /** 保管時の暗号化 */
  encryptionAtRest: ['None', 'ProviderManagedKey', 'CustomerManagedKey'],
  /** 既知の脆弱性に対するパッチの適用状況 */
  patchStatus: ['UpToDate', 'Missing'],
  /** アカウント棚卸しの運用 */
  accountReview: ['Periodic', 'Irregular', 'None'],
  /** DNS レコードの参照先（外部サービス・クラウド資源）の棚卸し */
  dnsRecordReview: ['Periodic', 'Irregular', 'None'],
  /** AI 資産（エージェント・モデル・MCP サーバー）の使用状況の棚卸し＝使われていない資産の停止と権限・資格情報の回収 */
  aiUsageReview: ['Periodic', 'Irregular', 'None'],
  /** エージェントスキルの導入前の審査（指示とスクリプトの確認・スキャン） */
  skillVetting: ['Reviewed', 'ScanOnly', 'None'],
  /** エージェントスキルの版の固定（コミット・ハッシュでの固定と検証） */
  skillVersionPinning: ['Pinned', 'Unpinned'],
  /** エージェントスキルが使えるツール・書き込み先・接続先の限定の強制 */
  skillPermissionLimit: ['Enforced', 'None'],
  /** エージェントスキルが実行時に外部の指示・スクリプトを取り込むか */
  skillExternalContent: ['None', 'Pinned', 'Mutable'],
  /** 依存パッケージの整合性ハッシュ付きロックファイルによる全依存の版の固定 */
  dependencyLockfile: ['Locked', 'Unlocked'],
  /** インストール時に動くスクリプト（preinstall・postinstall 等）の扱い */
  installScripts: ['Disabled', 'Reviewed', 'Allowed'],
  /** 依存を追加する前の確認（実在・公開者・類似名） */
  dependencyVetting: ['Reviewed', 'ScanOnly', 'None'],
  /** エージェントに許可したコマンドの広さ（任意コードを実行できる許可があれば Broad） */
  commandAllowScope: ['Restricted', 'Broad'],
  /** OS・コンテナのサンドボックスによる書き込み先・実行の制限 */
  agentSandbox: ['Enforced', 'None'],
  /** エージェントの外部への通信の許可リストによる制限 */
  agentEgress: ['Restricted', 'Unrestricted'],
  /** エージェントの行動予算（実行回数・送信件数・課金額・再帰の深さの上限）の強制 */
  agentActionBudget: ['Enforced', 'None'],
  /** コンテナ基盤：特権・ホストのパス・ランタイムのソケットを使うワークロードを受け付け時に拒否するか */
  workloadPrivilegeLimit: ['Enforced', 'None'],
  /** コンテナ基盤：すべての配備経路（直接の適用・CI・オペレーター等）に受け付けのポリシーが効くか */
  admissionCoverage: ['AllPaths', 'Partial'],
  /** コンテナ基盤：ポリシーが選ぶラベル・名前空間を付けられる主体を制限しているか */
  selectorControl: ['Restricted', 'Open'],
  /** メッセージブローカー：送信者・受信者ごとにトピック・キューの権限を限定しているか */
  topicAccessScope: ['Restricted', 'Broad'],
  /** メッセージブローカー：送信者の認証・メッセージの真正性の確認を強制しているか */
  producerAuthentication: ['Enforced', 'None'],
  /** メッセージブローカー：配信不能キュー・再送・失敗時のログへ写る本文を保護しているか（伏せ字・閲覧の限定・保存期間） */
  deadLetterProtection: ['Protected', 'None'],
  /** 更新サーバー：配る更新の署名を受け取り側が検証するか */
  updateSigning: ['Verified', 'None'],
  /** 更新サーバー：版・対象・チャネル・期限の束縛と巻き戻しの防止を強制しているか */
  updateRollbackProtection: ['Enforced', 'None'],
  /**
   * 料金が発生する外部機能（SMS・メール送信・有料の外部 API・生成 AI 等）を呼ぶか。
   * 未入力では脅威を出さない（明示宣言時のみ発火。2026-11-08 ユーザー承認の例外）。
   */
  meteredCalls: ['Yes', 'No'],
  /** 料金が発生する呼び出しの上限（回数・宛先・金額）の強制。meteredCalls が Yes のときに意味を持つ */
  meteredCallLimit: ['Enforced', 'None'],
  /**
   * 機微な業務フロー（購入・予約・応募・投稿・ポイントやクーポンの付与等。大量に使われると事業に損害が出るもの）を持つか。
   * 未入力では脅威を出さない（明示宣言時のみ発火。2026-11-08 ユーザー承認の例外）。
   */
  sensitiveBusinessFlow: ['Yes', 'No'],
  /** 機微な業務フローの自動化への対策（Bot 対策・利用者ごとの上限・人の操作の確認）の強制。sensitiveBusinessFlow が Yes のときに意味を持つ */
  businessFlowProtection: ['Enforced', 'None'],
  /** データ単位の権限（利用者・グループごとの行の絞り込み）の設定と強制。分析基盤のように多くの人が直接照会するストアで意味を持つ */
  /**
   * ファイルのアップロードを受け付けるか。入口の高価値の面の判定にだけ使う（脅威ルールは読まない）。
   * 未入力は数えない（明示宣言時のみ。2026-11-28 ユーザー承認の例外）。
   */
  fileUpload: ['Yes', 'No'],
  /** 入力（リクエスト・ファイル）を逆シリアライズするか。入口の高価値の面の判定にだけ使う。未入力は数えない（明示宣言時のみ。2026-11-28 ユーザー承認の例外） */
  deserializesInput: ['Yes', 'No'],
  /** 認証前に届く組み込みのルート（管理・診断・デバッグ用の経路等）を持つか。入口の高価値の面の判定にだけ使う。未入力は数えない（明示宣言時のみ。2026-11-28 ユーザー承認の例外） */
  preAuthBuiltinRoutes: ['Yes', 'No'],
  /**
   * 誰でも自分でアカウントを作れるか（自己登録）。Yes のとき、自己登録のルールが出て、入口の高価値の面に数える。
   * 未入力は数えない（明示宣言時のみ。2026-11-28 ユーザー承認の例外）。
   */
  selfRegistration: ['Yes', 'No'],
  /**
   * IdP：利用者が自分のプロフィール属性（本人特定・認可に使う属性を含む）を自分で書き換えられるか。
   * Restricted＝本人特定・認可に使う属性は利用者が書き換えられない／Open＝書き換えられる。
   */
  userAttributeWrite: ['Restricted', 'Open'],
  dataPermission: ['Enforced', 'None'],
  /** データ資産の保有の必要性 */
  dataNecessity: ['Required', 'UnderReview', 'NotRequired'],
  /** データ資産の件数規模 */
  recordVolume: ['Under1K', 'Under100K', 'Under1M', 'Over1M'],
} as const;

export type PostureEnumKey = keyof typeof POSTURE_FIELD_VALUES;
export const POSTURE_ENUM_KEYS = Object.keys(POSTURE_FIELD_VALUES) as PostureEnumKey[];

/**
 * 型ごとの適用範囲の単位。どの型がどのグループを持つかは
 * コンポーネントライブラリ YAML の `posture:` で宣言する（コードに型のリストを持たない）。
 */
export const POSTURE_GROUPS = [
  'log',
  'logRetention',
  'encryptionAtRest',
  'patch',
  'accountReview',
  'dnsRecordReview',
  'aiUsageReview',
  'skill',
  'dependency',
  'agentPermission',
  'dataAsset',
  'container',
  'broker',
  'update',
  'meteredCalls',
  'businessFlow',
  'dataPermission',
  'inputFeatures',
  'identityAttribute',
] as const;
export type PostureGroup = (typeof POSTURE_GROUPS)[number];

/** グループ → 入力できるフィールド。`lastReviewedAt` / `reviewNote` は全型共通なのでここに含めない。 */
export const POSTURE_GROUP_FIELDS: Readonly<Record<PostureGroup, readonly PostureEnumKey[]>> = {
  log: ['logCollection', 'logRetention', 'logReviewer'],
  logRetention: ['logRetention', 'logReviewer'],
  encryptionAtRest: ['encryptionAtRest'],
  patch: ['patchStatus'],
  accountReview: ['accountReview'],
  dnsRecordReview: ['dnsRecordReview'],
  aiUsageReview: ['aiUsageReview'],
  skill: ['skillVetting', 'skillVersionPinning', 'skillPermissionLimit', 'skillExternalContent'],
  dependency: ['dependencyLockfile', 'installScripts', 'dependencyVetting'],
  agentPermission: ['commandAllowScope', 'agentSandbox', 'agentEgress', 'agentActionBudget'],
  dataAsset: ['dataNecessity', 'recordVolume'],
  container: ['workloadPrivilegeLimit', 'admissionCoverage', 'selectorControl'],
  broker: ['topicAccessScope', 'producerAuthentication', 'deadLetterProtection'],
  update: ['updateSigning', 'updateRollbackProtection'],
  meteredCalls: ['meteredCalls', 'meteredCallLimit'],
  businessFlow: ['sensitiveBusinessFlow', 'businessFlowProtection'],
  dataPermission: ['dataPermission'],
  inputFeatures: ['fileUpload', 'deserializesInput', 'preAuthBuiltinRoutes', 'selfRegistration'],
  identityAttribute: ['userAttributeWrite'],
};

/** 運用状況。すべて optional。未設定は `Unknown`＝対策なしとして脅威を評価する。 */
export interface NodePosture {
  logCollection?: (typeof POSTURE_FIELD_VALUES.logCollection)[number];
  logRetention?: (typeof POSTURE_FIELD_VALUES.logRetention)[number];
  logReviewer?: (typeof POSTURE_FIELD_VALUES.logReviewer)[number];
  encryptionAtRest?: (typeof POSTURE_FIELD_VALUES.encryptionAtRest)[number];
  patchStatus?: (typeof POSTURE_FIELD_VALUES.patchStatus)[number];
  accountReview?: (typeof POSTURE_FIELD_VALUES.accountReview)[number];
  dnsRecordReview?: (typeof POSTURE_FIELD_VALUES.dnsRecordReview)[number];
  aiUsageReview?: (typeof POSTURE_FIELD_VALUES.aiUsageReview)[number];
  skillVetting?: (typeof POSTURE_FIELD_VALUES.skillVetting)[number];
  skillVersionPinning?: (typeof POSTURE_FIELD_VALUES.skillVersionPinning)[number];
  skillPermissionLimit?: (typeof POSTURE_FIELD_VALUES.skillPermissionLimit)[number];
  skillExternalContent?: (typeof POSTURE_FIELD_VALUES.skillExternalContent)[number];
  dependencyLockfile?: (typeof POSTURE_FIELD_VALUES.dependencyLockfile)[number];
  installScripts?: (typeof POSTURE_FIELD_VALUES.installScripts)[number];
  dependencyVetting?: (typeof POSTURE_FIELD_VALUES.dependencyVetting)[number];
  commandAllowScope?: (typeof POSTURE_FIELD_VALUES.commandAllowScope)[number];
  agentSandbox?: (typeof POSTURE_FIELD_VALUES.agentSandbox)[number];
  agentEgress?: (typeof POSTURE_FIELD_VALUES.agentEgress)[number];
  agentActionBudget?: (typeof POSTURE_FIELD_VALUES.agentActionBudget)[number];
  workloadPrivilegeLimit?: (typeof POSTURE_FIELD_VALUES.workloadPrivilegeLimit)[number];
  admissionCoverage?: (typeof POSTURE_FIELD_VALUES.admissionCoverage)[number];
  selectorControl?: (typeof POSTURE_FIELD_VALUES.selectorControl)[number];
  topicAccessScope?: (typeof POSTURE_FIELD_VALUES.topicAccessScope)[number];
  producerAuthentication?: (typeof POSTURE_FIELD_VALUES.producerAuthentication)[number];
  deadLetterProtection?: (typeof POSTURE_FIELD_VALUES.deadLetterProtection)[number];
  updateSigning?: (typeof POSTURE_FIELD_VALUES.updateSigning)[number];
  updateRollbackProtection?: (typeof POSTURE_FIELD_VALUES.updateRollbackProtection)[number];
  meteredCalls?: (typeof POSTURE_FIELD_VALUES.meteredCalls)[number];
  meteredCallLimit?: (typeof POSTURE_FIELD_VALUES.meteredCallLimit)[number];
  sensitiveBusinessFlow?: (typeof POSTURE_FIELD_VALUES.sensitiveBusinessFlow)[number];
  businessFlowProtection?: (typeof POSTURE_FIELD_VALUES.businessFlowProtection)[number];
  userAttributeWrite?: (typeof POSTURE_FIELD_VALUES.userAttributeWrite)[number];
  dataPermission?: (typeof POSTURE_FIELD_VALUES.dataPermission)[number];
  fileUpload?: (typeof POSTURE_FIELD_VALUES.fileUpload)[number];
  deserializesInput?: (typeof POSTURE_FIELD_VALUES.deserializesInput)[number];
  preAuthBuiltinRoutes?: (typeof POSTURE_FIELD_VALUES.preAuthBuiltinRoutes)[number];
  selfRegistration?: (typeof POSTURE_FIELD_VALUES.selfRegistration)[number];
  dataNecessity?:(typeof POSTURE_FIELD_VALUES.dataNecessity)[number];
  recordVolume?: (typeof POSTURE_FIELD_VALUES.recordVolume)[number];
  /** 最終点検日（YYYY-MM-DD）。記録用で脅威の判定には使わない。全型で入力可。 */
  lastReviewedAt?: string;
  /** 点検メモ。記録用。全型で入力可。 */
  reviewNote?: string;
}

/**
 * エージェント自律度（OWASP "Least Agency" / Anthropic Excessive Agency 由来）。
 *
 * - None: エージェント性なし（人手のみ、ツール扱い）
 * - Advisory: 提案・要約のみ生成し、アクションは実行しない
 * - Bounded: 限定的な許可リスト内でアクション実行、機微操作は人手承認 (HITL)
 * - Autonomous: 複数ツール跨ぎで自律実行、人手介入は最小限
 *
 * 適用対象：AGENT / TOOL。他のノード型では未使用。
 * 未設定は脅威エンジン側で `Autonomous`（最悪）として評価される（1.6c で実装予定）。
 */
export type AgencyLevel = 'None' | 'Advisory' | 'Bounded' | 'Autonomous';

/**
 * 侵害時の影響範囲（Anthropic eBook の Blast Radius 概念）。
 *
 * - ReadOnly: 読取専用アクセスのみ
 * - Self: 自ノード内に閉じる
 * - Tenant: 同一テナント・同一プロジェクト内に波及
 * - CrossTenant: テナント / 顧客境界を越えて波及
 * - Admin: クラウド管理者 / インフラ全体に波及
 *
 * 全ノード型で有意味。未設定は脅威エンジン側で `Admin`（最悪）として評価される。
 */
export type BlastRadius = 'ReadOnly' | 'Self' | 'Tenant' | 'CrossTenant' | 'Admin';

/**
 * アイデンティティの根付き方（Anthropic 3 段階成熟度に対応）。
 *
 * - LabelOnly: ラベル / 文字列 ID のみ（攻撃者がなりすまし可能、Foundation 未満）
 * - Cryptographic: X.509 等の暗号学的アイデンティティ（Enterprise 水準）
 * - HardwareBound: HSM / TPM 由来の attestation 付き（Advanced 水準）
 *
 * 適用対象：AGENT / TOOL / CONNECTOR / USER。
 * 未設定は脅威エンジン側で `LabelOnly`（最弱）として評価される。
 */
export type IdentityTier = 'LabelOnly' | 'Cryptographic' | 'HardwareBound';

/**
 * エージェント特有のノード属性。
 *
 * 全フィールド optional。設計者が NodePanel から明示宣言する情報レイヤであり、
 * 自動推論はしない（説明可能性を保つ差別化要件）。
 * 1.6b 時点ではエンジン評価はせず、表示と永続化のみ。1.6c でルール条件に組み込む。
 */
export interface AgentAttributes {
  agency?: AgencyLevel;
  blastRadius?: BlastRadius;
  identityTier?: IdentityTier;
}

/** 属性ごとの適用対象ノード型（NodePanel と loader/engine で共有）。 */
export const AGENCY_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set(['AGENT', 'TOOL']);
export const IDENTITY_TIER_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set([
  'AGENT',
  'TOOL',
  'CONNECTOR',
  'USER',
  // 非人間アイデンティティ（NHI）：静的な鍵か、暗号学的・ハードウェアに束縛された ID かを宣言する。
  'SERVICE_ACCOUNT',
  'WORKLOAD_IDENTITY',
  'OAUTH_CLIENT',
  'RPA_BOT',
]);
// blastRadius は全ノード型で有意味（applicable 制限なし）。

/**
 * 認可状況・所有状況属性（cloudSanction / cloudOwnership）の適用対象ノード型。
 * Cloud カテゴリ（SAAS/IAAS/PAAS）と App カテゴリ（CHAT/MAIL/CRM/OTHER_APP）。
 * SHADOW / SHADOW_APP は定義上「未把握」なので対象外。
 */
export const SANCTION_ATTRIBUTE_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set([
  'SAAS',
  'IAAS',
  'PAAS',
  'CHAT',
  'MAIL',
  'CRM',
  'OTHER_APP',
]);

/**
 * IdP ノードの種別。**提供形態の軸**であり、製品名は `label` に書く。
 *
 * 型名を `IDaaS` / `Directory` に分けないのは、Entra ID のように 1 製品が IdP かつ IDaaS かつ
 * Directory を兼ねるため。DFD で安定しているのは「認証してトークンを出す」という**役割**
 * （= `IDENTITY_PROVIDER`）で、提供形態はその属性として表す。
 *
 * - IDaaS: クラウドでホストされた ID 基盤（Entra ID / Okta 等）
 * - Directory: オンプレの ID 格納先（Active Directory / LDAP 等）
 * - Hybrid: オンプレ Directory と IDaaS を同期し、1 つの ID 基盤として機能している状態（AD Connect 等）。
 *   **「同期」という処理ではなくノードの正体**を指す。同期経路そのものを攻撃面として扱いたい場合は、
 *   Directory ノードと IDaaS ノードを分けて描き、その間のエッジで表現する
 * - Social: 外部ソーシャル ID（Google / Apple 等）
 * - Custom: 自前実装の認証基盤
 */
export type IdentityProviderKind = 'IDaaS' | 'Directory' | 'Hybrid' | 'Social' | 'Custom';

/**
 * 「このコンポーネント自身の認証の預け先」を入力**できない**カテゴリ。
 *
 * 型の許可リストを持たないのは、この属性が意味を持つ型の方が多数派で、include リストだと
 * 新しい型を足すたびに更新漏れが起きるため。除外すべきはデータ資産と攻撃者の 2 カテゴリだけ。
 * **エンジンは型で絞らない**（宣言されたものを読むだけ）。絞るのは入力 UI の責務。
 */
export const AUTH_PROVIDER_EXCLUDED_CATEGORIES: ReadonlySet<string> = new Set(['DOCUMENTS', 'ATTACKER']);

/**
 * エッジの `authProviderId` が参照できるノード型（資格情報の発行元になり得る型）。
 * `DIRECTORY`（AD / LDAP）は Kerberos 等で自ら認証するため発行元になり得る。
 */
export const AUTH_PROVIDER_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set([
  'IDENTITY_PROVIDER',
  'DIRECTORY',
]);

/**
 * ノードの `logSinkId` が参照できるノード型（ログの送信先になり得る型）。
 */
export const LOG_SINK_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set(['SIEM']);

/**
 * `identityProviderKind` を持てるノード型。
 *
 * `AUTH_PROVIDER_APPLICABLE` と**意図的に別集合**にしている。`DIRECTORY` は型それ自体が
 * 「ディレクトリである」ことを表すため、`identityProviderKind: 'Directory'` を重ねると
 * 同じ事実を 2 か所で宣言することになる（粗い図では IdP 1 箱＋種別、詳細な図では
 * DIRECTORY / IDENTITY_PROVIDER を分けて描く、という整理）。
 */
export const IDP_KIND_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set(['IDENTITY_PROVIDER']);

/** Type 属性（threatActorType）の適用対象ノード型。 */
export const THREAT_ACTOR_TYPE_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set([
  'THREAT_ACTOR',
]);

/**
 * objective 属性（attackObjectiveId = 標的コンポーネント参照）の適用対象ノード型。
 * Attacker カテゴリの全型。
 */
export const ATTACK_OBJECTIVE_APPLICABLE: ReadonlySet<ComponentTypeId> = new Set([
  'THREAT_ACTOR',
  'INSIDER_THREAT',
  'AGENTIC_ATTACKER',
]);

/**
 * レイヤーキー。1 プロジェクトは独立した 5 枚のキャンバスを保持できる（深度 4 枚＋PQC）。
 *
 * 深度レイヤー（L0〜L3）：
 * - L0：ビジネスロジック中心（ビジネスサイドが記載）
 * - L1：詳細設計（セキュリティ担当者が記載、通常はここまで）
 * - L2：機密性が高い場合の追加詳細
 * - L3：更に厳密な内容
 *
 * レイヤー間に相関関係はなく、各々が独立したダイアグラム。
 */
export type LayerKey = 'L0' | 'L1' | 'L2' | 'L3' | 'PQC';

/**
 * 深度レイヤーだけを列挙したいときのキー（L0〜L3）。
 *
 * `PQC` は深度とは独立した 5 枚目のキャンバスで、PQC（耐量子暗号）移行の観点から
 * 暗号の終端点と経路を描く。L0〜L3 の深度の概念には含まれず、順序（粗い→詳細）も持たない。
 * 脅威分析は通常のレイヤーと同じく動かす。
 */
export type DepthLayerKey = 'L0' | 'L1' | 'L2' | 'L3';

export const DEPTH_LAYER_KEYS: readonly DepthLayerKey[] = ['L0', 'L1', 'L2', 'L3'] as const;

/** 全レイヤー（深度レイヤー＋PQC レイヤー）。 */
export const LAYER_KEYS: readonly LayerKey[] = ['L0', 'L1', 'L2', 'L3', 'PQC'] as const;

/**
 * ElementalID の対象となる Canvas 要素の種別。
 * - node：コンポーネント（表示 ID `C{n}`）
 * - edge：データフロー（表示 ID `DF{n}`）
 * - boundary：トラスト境界 / ゾーン（表示 ID `Z{n}`）
 */
export type ElementKind = 'node' | 'edge' | 'boundary';

/**
 * Canvas 上の単一要素への参照。脅威を「どの要素由来か」で
 * 集約するための正準キー。`id` は要素の内部 `id`（不変キー）を指す。
 * 表示用の ElementalID（`C3` 等）は `seq` から `formatElementalId` で整形する。
 */
export interface ElementRef {
  kind: ElementKind;
  id: string;
}

/**
 * ElementalID 採番カウンタ。種別ごとの「直近に割り当てた seq」。
 * 次に割り当てる seq は `value + 1`。削除しても巻き戻さない（番号を再利用しない）。
 */
export type SeqCounters = Record<ElementKind, number>;

/** レイヤー別の採番カウンタ。各レイヤーが独立した連番空間を持つ。 */
export type LayerSeqCounters = Record<LayerKey, SeqCounters>;

/**
 * キャンバス注釈の種類。
 * - label: 枠なしのテキストラベル
 * - callout: 枠付きの吹き出し（ノードへのリンク可）
 */
export type AnnotationKind = 'label' | 'callout';

/**
 * キャンバス注釈（テキストラベル／吹き出し）。脅威判定の対象外の描画要素で、
 * 境界と同様に `LayerData.annotations` に置く。
 * ElementalID（seq）は振らない。
 */
export interface DiagramAnnotation {
  id: string;
  kind: AnnotationKind;
  /** 左上（ワールド座標）。 */
  x: number;
  y: number;
  /** プレーンテキスト（改行可）。 */
  text: string;
  /**
   * 利用者がリサイズした幅・高さ（ワールド座標）。未設定なら従来どおりの自動サイズ
   * （callout は固定幅、label は本文なり）。幅は折り返し幅、高さは最小高さとして効き、
   * 文字サイズは変えない（PowerPoint のテキストボックスと同じ）。
   */
  width?: number;
  height?: number;
  /** callout のみ。リンク先ノード ID（同一レイヤー）。 */
  targetNodeId?: string;
}

/**
 * 暗号の終端判定（PQC 移行支援）。経路上のノードが暗号をどう扱うか。
 * - passthrough: 中身を変えない
 * - terminate: 終端して再接続する
 * - inspect: 中間者型の復号＋社内 CA による再署名
 * - tunnel: 外側に暗号を被せる
 * - passive-decrypt: 鍵を取り込んで受動的に復号する（PQC 移行の阻害要因）
 * - unknown: 判定不能
 */
export const CRYPTO_TERMINATIONS = [
  'passthrough',
  'terminate',
  'inspect',
  'tunnel',
  'passive-decrypt',
  'unknown',
] as const;
export type CryptoTermination = (typeof CRYPTO_TERMINATIONS)[number];

/** 暗号の管理主体。provider＝クラウド事業者が TLS ポリシー・証明書鍵を管理する。 */
export type CryptoManagedBy = 'self' | 'provider';
/** 秘密鍵の保管場所。 */
export type CryptoKeyStorage = 'hsm' | 'kms' | 'software' | 'unknown';
/** 暗号方式を設定で変更できるか（ハードコードの有無）。 */
export type CryptoAlgorithmUpdatable = 'yes' | 'no' | 'unknown';

/** ノードの暗号属性（PQC レイヤーで入力。すべて optional）。 */
export interface NodeCrypto {
  /** 型の既定値（data/crypto-behavior）をノード単位で上書きする＝「確定」。 */
  termination?: CryptoTermination;
  managedBy?: CryptoManagedBy;
  /** このノードが使う／検証する署名方式（例: ML-DSA-65 / ECDSA P-256 / LMS）。 */
  signature?: string;
  keyStorage?: CryptoKeyStorage;
  algorithmUpdatable?: CryptoAlgorithmUpdatable;
}

/** エッジの暗号属性（PQC レイヤーで入力。すべて optional）。 */
export interface EdgeCrypto {
  /** TLS / IPsec / SSH / QUIC など。 */
  protocol?: string;
  /** 1.3 / IKEv2 など。 */
  version?: string;
  /** 鍵交換方式（例: X25519MLKEM768 / ECDHE P-256）。 */
  kex?: string;
  /** サーバー証明書の署名方式（例: ML-DSA-65 / RSA 2048）。 */
  signature?: string;
}

/** PQC レポートの対象にする「送信元→送信先」の組。 */
export interface CryptoFlow {
  id: string;
  sourceId: string;
  targetId: string;
  label?: string;
}

/** 1 レイヤー分のダイアグラムデータ。 */
export interface LayerData {
  nodes: DiagramNode[];
  edges: DiagramEdge[];
  boundaries: DiagramBoundary[];
  annotations: DiagramAnnotation[];
  /** PQC レイヤーで使う、レポート対象の通信フロー。ノード削除時は store 側で消える。 */
  cryptoFlows?: CryptoFlow[];
}

export const EMPTY_LAYER: LayerData = { nodes: [], edges: [], boundaries: [], annotations: [] };

/**
 * プロジェクト概要メタデータ。想定利用シナリオで
 * 「対象システムの目的・ビジネスインパクトを明示してから脅威モデリングに入る」
 * という前提を反映する。すべて空文字許容（未記入の状態を素直に表現）。
 */
export interface ProjectMeta {
  /** プロジェクト名（脅威モデリング案件名）。 */
  name: string;
  /** 対象システム名称。 */
  systemName: string;
  /** システム目的（何を解決するシステムか）。 */
  purpose: string;
  /** ビジネスインパクト（停止・侵害時の事業影響）。 */
  businessImpact: string;
  /**
   * セキュリティ目標（このシステムで守るべき機密性・完全性・可用性等の到達目標）。
   * 複数行記述。脅威の優先度付けの基準として記載し、Report 冒頭に転記する。
   */
  securityObjectives: string;
  /** 脅威モデルの責任者（任意。複数なら自由記述）。 */
  owner?: string;
  /** レビュー担当（任意）。 */
  reviewer?: string;
  /** 作成に関わった人（任意）。 */
  contributors?: string;
  /** 前提条件（任意・複数行）。 */
  assumptions?: string;
  /** 外部依存（任意・複数行）。 */
  externalDependencies?: string;
  /** 所属会社の名前（任意）。会社の種別・階層は持たない。 */
  organizationName?: string;
  /** 所属会社のコード（任意）。名前の表記ゆれに頼らず会社を特定するための鍵。 */
  organizationCode?: string;
  /** 部門（任意）。 */
  department?: string;
  /** 外部の台帳（CMDB 等）でのシステムの ID（任意）。 */
  externalSystemId?: string;
  /** システム全体の重要度（任意）。ノードの `businessContext` の重要度とは別。 */
  criticality?: BusinessCriticality;
  /** 運用段階（任意）。 */
  lifecycle?: ProjectLifecycle;
  /**
   * サービスの担当範囲（任意。このサービスが使うホスト・ドメイン配下・IP 範囲・API の URL プレフィックス）。
   * 宣言（入力）であり、取り込んだ資産とは分ける。組織の範囲は Enterprise が持つ（docs/org-view.md §2.3）。
   */
  serviceScope?: ServiceScopeEntry[];
}

/**
 * プロジェクト（システム）の運用段階。
 * development＝開発中／production＝本番（稼働中で保守・更新の対象）／
 * legacy＝レガシーシステム（稼働中だが保守終了・更改予定などで更新が難しく、稼働を継続させているもの）／
 * retiring＝廃止対象（稼働中で廃止が決まっているもの）／retired＝廃止済み。
 */
export const PROJECT_LIFECYCLES = ['development', 'production', 'legacy', 'retiring', 'retired'] as const;
export type ProjectLifecycle = (typeof PROJECT_LIFECYCLES)[number];

export const EMPTY_PROJECT_META: ProjectMeta = {
  name: '',
  systemName: '',
  purpose: '',
  businessImpact: '',
  securityObjectives: '',
};

export type AuthType = 'None' | 'Password' | 'ApiKey' | 'Token' | 'MFA' | 'Passkey' | 'Certificate';

export type NetworkType = 'Internet' | 'VPN' | 'VPC';

export type EncryptionType = 'Plain' | 'TLS' | 'E2EE';

/**
 * エッジ上のデータ通信の向き。
 * - outbound: source → target（順方向）
 * - inbound:  target → source（逆方向）
 * - bidirectional: 双方向
 */
export type DataFlow = 'inbound' | 'outbound' | 'bidirectional';

/**
 * エッジの意味論ラベル。
 *
 * - data_flow: 既定。通常のデータ転送（HTTP/SQL/メッセージング等）
 * - tool_invocation: エージェントからツール（外部 API / 関数）への呼出
 * - delegation: エージェント間のタスク委譲（multi-agent 協調）
 * - memory_read: エージェントメモリストアからの読取
 * - memory_write: エージェントメモリストアへの書込
 * - rag_retrieval: RAG 用ベクター DB からの取得
 * - directory_sync: オンプレ Directory ⇄ IDaaS の ID 同期（AD Connect 等）。同期経路そのものを
 *   攻撃面として扱うためのラベル
 *
 * 設計者が EdgePanel から明示宣言する情報。未指定エッジは脅威エンジンで
 * `data_flow` として評価される（既定値）。自動推論はしない。
 */
export type EdgeSemantic =
  | 'data_flow'
  | 'tool_invocation'
  | 'delegation'
  | 'memory_read'
  | 'memory_write'
  | 'rag_retrieval'
  | 'directory_sync';

/**
 * エッジの通信方式・プロトコル（記録と表示のみ。脅威エンジンは参照しない）。
 * 暗号は `encryption` で表すため、ここは暗号化前の名前（HTTPS ではなく HTTP）。
 * 暗号化版が別プロトコルのもの（SFTP / FTP・SSH / Telnet）だけ別の値にする。
 * 画面のプルダウンは分類ごとの見出しで出すため、分類つきで定義する。
 */
export const EDGE_PROTOCOL_GROUPS = [
  { group: 'web', protocols: ['http_rest', 'http_graphql', 'grpc', 'websocket', 'soap'] },
  { group: 'ai', protocols: ['mcp', 'a2a'] },
  { group: 'storage', protocols: ['db_sql', 'smb', 'nfs', 'iscsi'] },
  { group: 'messaging', protocols: ['amqp', 'kafka', 'mqtt'] },
  { group: 'identity', protocols: ['ldap', 'kerberos', 'saml', 'oidc_oauth', 'radius', 'scim'] },
  { group: 'mail', protocols: ['smtp', 'imap_pop3'] },
  { group: 'remote', protocols: ['ssh', 'rdp', 'telnet'] },
  { group: 'fileTransfer', protocols: ['sftp', 'ftp'] },
  { group: 'netOps', protocols: ['dns', 'snmp', 'syslog', 'ipsec'] },
  { group: 'voice', protocols: ['sip', 'rtp', 'pstn'] },
  { group: 'print', protocols: ['ipp_lpd'] },
  { group: 'vehicle', protocols: ['can', 'automotive_ethernet', 'doip_uds', 'v2x', 'ocpp', 'cellular'] },
  { group: 'wireless', protocols: ['bluetooth'] },
  { group: 'other', protocols: ['proprietary', 'other'] },
] as const;

export type EdgeProtocolGroup = (typeof EDGE_PROTOCOL_GROUPS)[number]['group'];
export type EdgeProtocol = (typeof EDGE_PROTOCOL_GROUPS)[number]['protocols'][number];
export const EDGE_PROTOCOLS = EDGE_PROTOCOL_GROUPS.flatMap((g) => g.protocols) as unknown as readonly [
  EdgeProtocol,
  ...EdgeProtocol[],
];

export interface DiagramNode {
  id: string;
  /**
   * レイヤー×種別で単調増加する採番。表示 ID は `C{seq}`。
   * 採番は store 側で行う（Step 2）。旧データは optional（ロード時にマイグレ）。
   */
  seq?: number;
  type: ComponentTypeId;
  x: number;
  y: number;
  /**
   * 親ノード ID。設定されている場合、このノードは親に内包される子として扱われ、
   * キャンバス本体には直接描画されず、親のバッジ等として表現される。
   * x/y は親内包時は未使用（描画位置は親に依存）。
   */
  parentId?: string;
  /** ユーザー定義の表示名（例: "与信判定サービス"）。未指定なら型名を使用。 */
  label?: string;
  /** 自由記述の説明（責務、業務ルール等）。 */
  description?: string;
  /**
   * 端末ノード（PC / SMARTPHONE / IOT）の管理状態。
   * USER ノードでは userTrustAttribute から派生して設定される。
   * それ以外の型では未使用。未指定は「不明」扱い。
   */
  managedState?: ManagedState;
  /**
   * USER ノードの信頼区分（Guest / Employee / Contractor / Partner）。
   * USER 以外の型では未使用。
   */
  userTrustAttribute?: UserTrustAttribute;
  /**
   * 攻撃面属性（対象型は `ATTACK_SURFACE_APPLICABLE`、型ごとの項目は `ATTACK_SURFACE_KEYS_BY_TYPE`）。
   * 未設定は insecure baseline（hasGlobalIp=true, hasResponseCache=true, 他=false）として脅威エンジンが扱う。
   */
  attackSurface?: AttackSurfaceAttribute;
  /**
   * 運用状況（ログ・暗号化・パッチ・棚卸し・データ資産・点検記録）。入力できる項目は
   * コンポーネント型の `posture` 宣言で決まる。未設定は「対策なし」として脅威エンジンが扱う。
   */
  posture?: NodePosture;
  /**
   * クラウドサービス / 業務アプリの認可状況（[[SANCTION_ATTRIBUTE_APPLICABLE]] の型用）。
   * それ以外の型では未使用。未指定は「不明」扱い。
   */
  cloudSanction?: CloudSanctionStatus;
  /**
   * クラウドサービス / 業務アプリの所有状況（[[SANCTION_ATTRIBUTE_APPLICABLE]] の型用）。
   * それ以外の型では未使用。未指定は「不明」扱い。
   */
  cloudOwnership?: CloudOwnership;
  /**
   * エージェント特有属性。
   * 設計者が明示宣言する情報レイヤ。未指定属性は脅威エンジンで「最悪を仮定」評価される（1.6c 実装予定）。
   * 適用対象は [[AGENCY_APPLICABLE]] / [[IDENTITY_TIER_APPLICABLE]] を参照。
   */
  agentAttributes?: AgentAttributes;
  /**
   * 攻撃者区分（[[THREAT_ACTOR_TYPE_APPLICABLE]] の型用）。
   * それ以外の型では未使用。未指定は「不明」扱い。
   */
  threatActorType?: ThreatActorType;
  /**
   * 攻撃者の objective（標的とする同一レイヤー上のノード id）。
   * 適用対象は [[ATTACK_OBJECTIVE_APPLICABLE]]。標的ノード削除時は store 側で解除される。
   */
  attackObjectiveId?: string;
  /**
   * IdP ノードの種別（[[IDP_KIND_APPLICABLE]] の型用）。
   * 製品名は `label` に書く（"Entra ID (本番テナント)" 等）。未指定は「不明」扱い。
   */
  identityProviderKind?: IdentityProviderKind;
  /**
   * **このコンポーネント自身の認証**の預け先（発行元ノードへの参照）。
   * ドメイン参加・SSO フェデレーション・マネージド ID を表す。
   *
   * `DiagramEdge.authProviderId`（**経路ごとの資格情報**の発行元）とは**別の事実**。
   * 「AD にドメイン参加したサーバ上で、アプリはローカルのサービスアカウントを使っている」は
   * 両方が同時に成立する構図で、互いを打ち消さない。
   *
   * 入力できる型は UI 側で絞る（データ資産と攻撃者カテゴリを除く）。
   * エンジンは型で絞らず、宣言されたものを読むだけ。発行元削除時は store 側で解除される。
   */
  authProviderId?: string;
  /**
   * このノードが**ログを送る先**の SIEM ノード id。図に線を引かずにログの送信を表す。
   * 同一レイヤー上の `LOG_SINK_APPLICABLE` なノード id を指す。`authProviderId` と同じく、
   * 参照先ノード削除時は store 側で解除される。
   * 入力できる型は UI 側で絞る（データ資産と攻撃者カテゴリを除く）。エンジンは宣言を読むだけ。
   */
  logSinkId?: string;
  /** 暗号属性（PQC 移行支援。PQC レイヤーで入力）。 */
  crypto?: NodeCrypto;
  /**
   * 取り込み CLI が記録するインベントリ（依存パッケージ・環境変数名）。記録用で、脅威エンジンは読まない。
   * 環境変数の値は記録しない（変数名・値の種類・長さだけ）。
   */
  inventory?: NodeInventory;
  /**
   * 業務の文脈（このノードが担う業務プロセスと、業務上の重要度）。取り込み（プロセスマイニング等の集計表）か手入力。
   * 脅威ルールの発火には使わない。重要度 High は推奨標的に加わり、SSVC の Mission & Well-being に効く。
   */
  businessContext?: NodeBusinessContext;
}

/** 業務上の重要度。 */
export const BUSINESS_CRITICALITIES = ['High', 'Medium', 'Low'] as const;
export type BusinessCriticality = (typeof BUSINESS_CRITICALITIES)[number];

/** 重要度の決め方：declared＝表に書かれた・人が入力した／derived＝取り込んだ金額（無ければ件数）の割合から決めた。 */
export const BUSINESS_CRITICALITY_SOURCES = ['declared', 'derived'] as const;
export type BusinessCriticalitySource = (typeof BUSINESS_CRITICALITY_SOURCES)[number];

/** ノードが担う業務プロセス 1 件（集計値は記録と根拠の表示用）。 */
export interface BusinessProcessRef {
  /** プロセス名（例：Purchase-to-Pay・受注から入金）。 */
  name: string;
  /** 件数（ケース数）。 */
  cases?: number;
  /** 金額。 */
  value?: number;
  /** 通貨（ISO 4217 等の自由記述。例：JPY）。 */
  currency?: string;
  /** 集計期間（自由記述。例：2026-10）。 */
  period?: string;
}

export interface NodeBusinessContext {
  criticality: BusinessCriticality;
  criticalitySource: BusinessCriticalitySource;
  processes: BusinessProcessRef[];
  /** 出どころ（取り込み時）。手入力のみなら無し。 */
  source?: {
    /** 製品・入力の種類（例：Celonis・business-context）。 */
    product: string;
    /** 取得日時（ISO 8601）。 */
    retrievedAt: string;
    /** 元の参照（例：KM id / record id）。資格情報・URL のクエリは入れない。 */
    ref?: string;
  };
}

/** 依存パッケージ 1 件（PACKAGE_DEPENDENCIES のインベントリ）。 */
export interface PackageInventoryItem {
  name: string;
  /** ロックファイルの解決済み版、またはマニフェストの指定。 */
  version?: string;
  dev?: boolean;
  optional?: boolean;
  /** npm lockfile の hasInstallScript。 */
  hasInstallScript?: boolean;
  /** resolved URL のホスト名だけ。 */
  resolvedHost?: string;
  /** integrity / hash の有無。 */
  hasIntegrity?: boolean;
  /** 版が固定されているか（== 指定・ロック済み）。 */
  pinned?: boolean;
}

/** 環境変数の値の種類。値そのものは記録しない。 */
export type EnvValueKind =
  | 'empty'
  | 'url'
  | 'number'
  | 'boolean'
  | 'path'
  | 'jwt'
  | 'private-key'
  | 'secret-like'
  | 'text';

/** 環境変数 1 件（.env のインベントリ）。値は記録しない。 */
export interface EnvVarInventoryItem {
  name: string;
  valueKind: EnvValueKind;
  length: number;
}

/** エージェントの skill / command 1 件（AGENT のインベントリ）。名前だけを記録する。 */
export interface AgentAssetInventoryItem {
  name: string;
  kind: 'skill' | 'command';
}

/**
 * ノードのインベントリ。`source` はリポジトリ内の相対パス、`collectedAt` は ISO 8601。
 * `agent` はコーディングエージェントの設定（`.claude/`）の要約。許可ルールの中身は記録しない
 * （トークンが混じりうるため。件数・ツール名・固定一覧に一致した広い許可だけ）。
 */
export type NodeInventory =
  | { kind: 'npm' | 'pypi'; source: string; collectedAt: string; items: PackageInventoryItem[] }
  | {
      kind: 'env';
      source: string;
      collectedAt: string;
      template: boolean;
      gitIgnored?: boolean;
      items: EnvVarInventoryItem[];
    }
  | {
      kind: 'agent';
      source: string;
      collectedAt: string;
      allowCount: number;
      denyCount: number;
      tools: string[];
      broadAllows: string[];
      sandbox: boolean;
      hooks: boolean;
      items: AgentAssetInventoryItem[];
    };

export interface DiagramEdge {
  id: string;
  /**
   * レイヤー×種別で単調増加する採番。表示 ID は `DF{seq}`。
   * 採番は store 側で行う（Step 2）。旧データは optional（ロード時にマイグレ）。
   */
  seq?: number;
  source: string;
  target: string;
  auth: AuthType;
  network: NetworkType;
  encryption: EncryptionType;
  /**
   * データ通信の向き。未指定（旧データ）は 'outbound' 相当として扱う。
   */
  dataFlow?: DataFlow;
  /**
   * エッジに付与する自由記述ラベル（例: "Bearer Token", "GraphQL Query"）。
   * キャンバス上で線の中点付近に表示される。
   */
  dataFlowName?: string;
  /** 説明（データ内容・通信の性質など。記録と表示のみで、脅威エンジンは参照しない）。 */
  description?: string;
  /**
   * エッジの意味論ラベル。
   * 未指定エッジは脅威エンジンで `data_flow`（既定）として評価される。
   */
  semantic?: EdgeSemantic;
  /** 通信方式・プロトコル（記録と表示のみ。未設定＝未記入）。 */
  protocol?: EdgeProtocol;
  /**
   * 認証に用いる資格情報の発行元。
   * 同一レイヤー上の `AUTH_PROVIDER_APPLICABLE` なノード id を指す。参照先ノード削除時は
   * store 側で解除される。
   *
   * `auth !== 'None'` なのに未設定のエッジは **ローカル資格情報**（集中 IdP を経由しない認証）
   * と解釈する。フィールドを増やさずに Zero Trust の identity 脅威シグナルを表現するための規約。
   */
  authProviderId?: string;
  /** 暗号の詳細（PQC 移行支援。PQC レイヤーで入力）。`encryption` は変えずに併用する。 */
  crypto?: EdgeCrypto;
}

export interface DiagramBoundary {
  id: string;
  /**
   * レイヤー×種別で単調増加する採番。表示 ID は `Z{seq}`。
   * 採番は store 側で行う（Step 2）。旧データは optional（ロード時にマイグレ）。
   */
  seq?: number;
  type: BoundaryTypeId;
  x: number;
  y: number;
  width: number;
  height: number;
  /**
   * 脅威エンジン内部で使用する信頼レベル。
   * RECT/RECT_DASHED は UI から直接設定、ROUNDED/ROUNDED_DASHED は
   * macroTrust/microTrust からマッピングで派生する。
   */
  trustLevel: TrustLevel;

  // ── ROUNDED（マクロセグメンテーション）専用属性 ──
  /** マクロセグメンテーションの TRUST ATTRIBUTE。 */
  macroTrust?: MacroTrustAttribute;
  /** VLAN 名（自由記述）。 */
  vlanName?: string;
  /** VLAN ID（0-4094）。 */
  vlanId?: number;
  /** ネットワークアドレス（CIDR 形式、例: 10.0.0.0/24）。 */
  networkAddress?: string;

  // ── ROUNDED_DASHED（マイクロセグメンテーション）専用属性 ──
  /** マイクロセグメンテーションの TRUST ATTRIBUTE。 */
  microTrust?: MicroTrustAttribute;
  /** マイクロセグメンテーション適用状態。 */
  microSegmentationStatus?: MicroSegmentationStatus;
  /** 取り扱い機密データ区分。 */
  sensitiveData?: SensitiveData;

  /**
   * 自由記述のラベル名（RECT / RECT_DASHED / ROUNDED / ROUNDED_DASHED 共通、64 文字まで）。
   * BLAST_RADIUS は従来どおり blastRadiusLabel を使う。
   */
  label?: string;

  // ── BLAST_RADIUS（侵害時の影響範囲）専用属性 ──
  /**
   * 影響範囲の自由記述ラベル（例：「決済系の侵害範囲」）。
   * 区分の語彙を固定しない方針のため enum にしない。未入力なら型名だけを表示する。
   */
  blastRadiusLabel?: string;
}

import type { ComplianceRef, MitigationTiers, Reference } from '../../threat-library/schema/threatRule';
import type { ServiceScopeEntry } from './serviceScope';

export interface DetectedThreat {
  id: string;
  /** この脅威を生成したルールの id（`id` の接頭辞）。出荷/カスタムの判別に使う。 */
  ruleId?: string;
  /**
   * 等価グルーピングキー（ルール由来、任意）。同一 subject 上で同じ `canonicalId` を持つ
   * 検出脅威は `buildThreatViews` が 1 枚に畳み込む（クロスソース重複の解消）。
   */
  canonicalId?: string;
  /**
   * 脅威の対象要素への参照。Analytics の要素単位集約はこれを正準キーにする。
   * engine 出力は Step 4 で populate するため現状は optional。`nodeId` は既存 UI 互換のため不変。
   */
  subject?: ElementRef;
  nodeId: string;
  framework: Framework;
  category: string;
  /** 脅威名（表示用タイトル）。ルール由来。未指定時は UI が `category` をタイトルにフォールバックする。 */
  name?: string;
  severity: Severity;
  description: string;
  /** ルール定義由来の緩和策（任意）。脅威カードに表示する。 */
  mitigation?: string;
  /**
   * 緩和策の 3 段階成熟度（Foundation / Enterprise / Advanced）。
   * ローダーが `mitigation` の markup から自動 populate する。
   */
  mitigationTiers?: MitigationTiers;
  /** ルール定義由来のコンプライアンス参照（任意）。 */
  complianceRefs?: ComplianceRef[];
  /** ルール定義由来の出典・参考文献（任意）。 */
  references?: Reference[];
  isDynamic?: boolean;
  /**
   * 検出時にノード属性の「最悪仮定」（未設定フィールドの insecure baseline）を使った場合のフラグ。
   * スキーマ／YAML 非永続。UI で「属性未設定による仮定検出」を明示し、信頼性の読み違いを防ぐ。
   */
  assumptionFlags?: DetectionAssumptionFlag[];
}

/**
 * 自動検出が insecure baseline に依存した軸。
 * - attackSurface: 攻撃面フィールド未設定を baseline（開放寄り）で評価
 * - agentAttributes: agency/blastRadius/identityTier 未設定を最悪値で評価
 * - posture: 運用状況（ログ・暗号化等）の未入力を「対策なし」として評価
 * - userTrust: 利用者の信頼区分の未入力を `Unknown`（社員と確認できない）として評価
 */
export type DetectionAssumptionFlag = 'attackSurface' | 'agentAttributes' | 'posture' | 'userTrust';

/**
 * ユーザーが手動で追加する脅威シナリオ。自動検出（`DetectedThreat`）とは別系統の
 * **プロジェクト固有データ**で、脅威ライブラリ（YAML ルール）には属さない。
 * activeLayer + `framework` スコープで保持し、IndexedDB に永続化する。
 *
 * 将来の Kill Chain（複数ステップの攻撃シナリオ）対応で
 * `steps?` を非破壊追加できるよう、`DetectedThreat` とは独立した型に保つ。
 */
export interface ManualThreat {
  id: string;
  /**
   * 脅威の対象要素への参照。`nodeId` / `targetType` のスコープ表現とは別軸の
   * 正準キーで、Analytics の要素単位集約に使う。配線は Step 4 以降のため現状は optional。
   */
  subject?: ElementRef;
  /** 作成時のフレームワーク。表示はこの framework がアクティブなときのみ。 */
  framework: Framework;
  /**
   * 対象ノード ID（特定インスタンスを対象にする場合）。
   * `targetType` と排他。どちらも未指定はプロジェクト全体スコープ。
   */
  nodeId?: string;
  /**
   * 対象コンポーネント型（プロジェクトローカルなカスタム node ルールとして、
   * アクティブレイヤー上の同型ノード全てに適用する場合）。`nodeId` と排他。
   */
  targetType?: ComponentTypeId;
  /** 脅威カテゴリ／タイトル。 */
  category: string;
  severity: Severity;
  description: string;
  /** 緩和策（任意）。 */
  mitigation?: string;
  /**
   * 他ツールから移行で取り込んだ脅威の元の記録（任意）。移行の取り込みは情報を落とさない方針のため、
   * 読み替える前の値（脅威の ID・種類・状態・優先度・題名など）をそのまま残す。画面では編集しない。
   */
  importedFrom?: ImportedThreatRecord;
}

/** 移行で取り込んだ脅威の元の記録。`fields` は元ツールの項目名 → 値（読み替えない）。 */
export interface ImportedThreatRecord {
  /** 元のツール名（例: 'Microsoft Threat Modeling Tool'）。 */
  product: string;
  /** 元のツールでの脅威の ID。 */
  externalId: string;
  fields: Record<string, string>;
}

/**
 * 検出脅威のリスク対応方針（Risk Treatment）。
 * 回避 / 低減 / 移転 は「実リスクに対応中」として表示・カウントを維持し、
 * 受容 / 誤検知 のみ「抑制」（淡色化・件数/バッジ除外）扱いになる。
 * 内部の型名・フィールド名は後方互換のため `SuppressionStatus` のまま据え置く。
 */
export type SuppressionStatus = 'avoid' | 'reduce' | 'transfer' | 'accepted' | 'false-positive';

/**
 * 自動検出された脅威への対応方針注記。脅威を削除せず状態だけ付与し、
 * 監査証跡として残す。`DetectedThreat.id` をキーにグローバル Record で保持する。
 */
export interface SuppressionState {
  status: SuppressionStatus;
  /** 対応方針の理由・補足（任意）。 */
  note?: string;
  /** 設定時刻（epoch ms）。 */
  at: number;
}

/** 「抑制」（淡色化・件数/バッジ除外）扱いになる対応方針。受容・誤検知のみ。 */
export const SUPPRESSING_STATUSES: readonly SuppressionStatus[] = ['accepted', 'false-positive'];

/** その脅威が抑制対象か（受容/誤検知のみ true。回避/低減/移転は false）。 */
export function isSuppressed(t: { suppression?: SuppressionState }): boolean {
  return !!t.suppression && SUPPRESSING_STATUSES.includes(t.suppression.status);
}

/** 対策実装状況（リスク対応方針=suppression とは別レイヤー）。 */
export type ControlStatusValue = 'implemented' | 'required' | 'not-applicable' | 'rejected';

/** 検出/手動脅威への対策実装状況。`ThreatView.id` をキーにグローバル Record で保持する。 */
export interface ControlStatusState {
  status: ControlStatusValue;
  /** 補足。implemented/not-applicable/rejected では必須、required では任意。 */
  note?: string;
  at: number;
  /** 状況を変えた人（任意。移行で取り込んだ記録の変更者など）。 */
  by?: string;
}

/** 指摘の入力形式（docs/architecture.md §8.6）。 */
export const FINDING_FORMATS = ['ocsf', 'xccdf', 'arf', 'oval', 'pentest', 'cyclonedx', 'sarif', 'security-audit', 'nuclei', 'bloodhound', 'msgraph'] as const;
export type FindingFormat = (typeof FINDING_FORMATS)[number];

/**
 * 外部製品の指摘の出どころ（docs/architecture.md §8.2）。
 * `format` は入力の標準形式。形式を増やすときは union を広げる。
 */
export type FindingSource = ImportSource<FindingFormat>;

/** 共通モデルの要素（指摘・資産）に共通の出どころ（docs/architecture.md §8.2・§8.7）。 */
export interface ImportSource<F extends string> {
  /** 読んだファイルの形式（§8.6）。 */
  format: F;
  /** 製品名（例: 'Prowler'・'OpenSCAP'）。取り込み直しは product × scope の単位で置き換える。 */
  product: string;
  productVersion?: string;
  /** 置き換えの範囲（SCAP は検査対象のホスト。Prowler は無し）。 */
  scope?: string;
  /** 取り込んだ時刻（ISO 8601）。 */
  importedAt: string;
}

/** 標準の識別子 1 つ（例: { scheme: 'prowler-check', value: 's3_bucket_default_encryption' }）。 */
export interface FindingIdentifier {
  scheme: string;
  value: string;
}

/**
 * 外部製品が報告した指摘（脆弱性・設定不備）1 件。取り込んだ事実であり、人の判断は持たない。
 * プロジェクト直下の `findings` にレイヤー横断で保持する（docs/architecture.md §8.2）。
 */
export interface Finding {
  /** 安定 ID（`${source.product}:${externalId}`）。取り込み直しで同じ指摘は同じ ID になる。 */
  id: string;
  source: FindingSource;
  /** 製品側の ID（伏せ字済み）。 */
  externalId: string;
  identifiers: FindingIdentifier[];
  title?: string;
  /** 正規化した深刻度（Informational は Low）。 */
  severity: Severity;
  /** 製品の元の深刻度表記。 */
  sourceSeverity?: string;
  /** 翻訳辞書（data/finding-maps/）で引いた脅威の分類。 */
  canonicalIds: string[];
  /** 結びついたノード。無ければ未結合。 */
  subject?: { layer: LayerKey; nodeId: string };
  /** 表示用の資源情報（伏せ字済み）。 */
  resource?: { label: string; type?: string; region?: string };
  /** 製品が観測した時刻（ISO 8601）。 */
  observedAt?: string;
  /**
   * 無ければ成立を確認した指摘（実証）。
   * - 'attempted'：ペンテストで試行したが成立を確認していない
   * - 'unverified'：根拠はあるが決め手の事実が未解決（ソース監査の要確認。§8.9）。出し手は重大度を付けないので、
   *   severity は内部値 'Low'・sourceSeverity なしとし、表示は「重大度なし（要確認）」。ゲート・優先度づけ・SARIF の level から外す
   */
  outcome?: FindingOutcome;
  /** 指摘が成立する前提（出し手が構造化して示したもの）。図の事実と並べる材料（§8.9）。 */
  conditions?: FindingCondition[];
  /** 決め手として未解決の事実（出し手の自由記述）。outcome 'unverified' のとき（§8.9）。 */
  openQuestions?: string[];
  /** 配置の側で確かめる手順（出し手の自由記述。§8.9）。 */
  validationPlan?: string;
  /** CISA KEV カタログに載っている（悪用が確認された）事実。`import-kev` が付け外しする。 */
  kev?: FindingKev;
  /** FIRST EPSS：今後 30 日以内に悪用の動きが観測される確率（0〜1）。kev と同じく事実の欄で、深刻度は変えない。 */
  epss?: FindingEpss;
  /**
   * 製品が付けた CVSS のベクター文字列（v3.x・v4.0。例：`CVSS:3.1/AV:N/…/C:H/I:N/A:N`）。
   * SSVC の Technical Impact を根拠つきで決めるのに使う。深刻度は変えない。
   */
  cvss?: string;
}

/** 保存・取り込みで受け付ける CVSS ベクター（v3.0・v3.1・v4.0）。 */
export const CVSS_VECTOR_RE = /^CVSS:(3\.[01]|4\.0)(\/[A-Z]{1,3}:[A-Za-z]{1,6}){4,40}$/;

/** 指摘の確からしさ（Finding.outcome）。 */
export const FINDING_OUTCOMES = ['attempted', 'unverified'] as const;
export type FindingOutcome = (typeof FINDING_OUTCOMES)[number];

/** 成立条件の種類（CRS の語彙。図のどの事実と並べるかを決める。§8.9）。 */
export const FINDING_CONDITION_KINDS = ['reachability', 'authentication', 'authorization', 'configuration', 'user-interaction', 'other'] as const;
export type FindingConditionKind = (typeof FINDING_CONDITION_KINDS)[number];

/** 指摘が成立する前提 1 件（§8.9）。 */
export interface FindingCondition {
  kind: FindingConditionKind;
  /** 出し手の説明（200 文字まで）。 */
  text: string;
  /** 出し手の元の種類名（例: 'network_routing'）。 */
  sourceKind?: string;
}

/** 指摘の自由記述の上限（§8.9）。 */
export const MAX_FINDING_CONDITIONS = 10;
export const MAX_FINDING_OPEN_QUESTIONS = 5;

/** EPSS の 1 件分（score・percentile は 0〜1。date は score_date を文字列のまま保持する）。 */
export interface FindingEpss {
  score: number;
  percentile?: number;
  date?: string;
}

/** CISA KEV カタログの 1 件分の事実（日付は YYYY-MM-DD のまま保持する）。 */
export interface FindingKev {
  dateAdded?: string;
  dueDate?: string;
  /** ランサムウェア攻撃での悪用が確認されているか（カタログの knownRansomwareCampaignUse が Known）。 */
  ransomware?: boolean;
  catalogVersion?: string;
}

/** 保持する指摘の上限（docs/architecture.md §8.2）。 */
export const MAX_FINDINGS = 5000;

/** CVE 1 件分の付加情報。 */
export interface VulnIntelEntry {
  kev?: FindingKev;
  epss?: FindingEpss;
}

/**
 * CVE（大文字）ごとの付加情報（KEV・EPSS）。指摘を取り込み直しても消えないよう、指摘とは別に
 * プロジェクト直下に持つ。持つのはプロジェクトの指摘に当たった CVE の分だけ（カタログ全体は持たない）。
 */
export type VulnIntel = Record<string, VulnIntelEntry>;

/** 保持する付加情報の CVE の上限。 */
export const MAX_VULN_INTEL = 5000;

/** 資産の入力の形式。 */
/** `manual` は NodePanel の資産ポップアップから人が手で登録したもの（docs/node-address-asset-panel.md §3.2）。 */
export const ASSET_FORMATS = ['artex-assets', 'shodan', 'scopesentry', 'metasploit', 'cyberstrikeai-assets', 'manual', 'openapi', 'ocsf', 'ai-asm'] as const;
export type AssetFormat = (typeof ASSET_FORMATS)[number];

/** 資産の出どころ（docs/architecture.md §8.7）。 */
export interface AssetSource extends ImportSource<AssetFormat> {
  /** API 定義から来た資産か（観測ではなく宣言）。 */
  definition?: boolean;
}

/** エンドポイントのパラメータ。値は持たない。 */
export interface AssetParam {
  name: string;
  location: string;
}

/** クラウドのリソース（kind: 'resource'）の属性。ID は `externalId` に完全な形で持つ（アカウント ID を伏せない。plan §2.149）。 */
export interface AssetCloud {
  /** クラウド事業者（OCSF の `cloud.provider`。例：AWS・Azure・GCP）。 */
  provider?: string;
  /** アカウント・サブスクリプション・プロジェクトの ID。 */
  account?: string;
  region?: string;
  /** リソースの種類（製品の表記のまま）。 */
  type?: string;
  /** サービス名（OCSF の `group.name`）。 */
  service?: string;
  name?: string;
}

/** 資産が結びつく図のノード。 */
export interface AssetSubject {
  layer: LayerKey;
  nodeId: string;
}

/**
 * 共通モデルの資産 1 件（docs/architecture.md §8.7）。製品がその時点で観測した事実で、人の判断は持たない。
 * Enterprise の DB では「観測」の 1 行に当たり、資産本体は `identifiers` で名寄せする。ホストはサービスから派生する。
 */
export interface Asset {
  /** 安定 ID（`${product}:${scope}:${externalId}`）。 */
  id: string;
  source: AssetSource;
  /** 製品ごとに、同じ資産なら同じになる ID。 */
  externalId: string;
  /** 同一判定の鍵。scheme は ip・fqdn・hostname・url（将来 arn・purl・cpe）と製品の ID。 */
  identifiers: FindingIdentifier[];
  /** `resource` はクラウドのリソース（ホストを持たない。`cloud` に属性）。 */
  kind: 'service' | 'endpoint' | 'resource';
  /** service・endpoint では必ずある。resource には無い。 */
  host?: string;
  ip?: string;
  domain?: string;
  port?: number;
  serviceName?: string;
  /** 製品が報告した技術（未検証）。 */
  technologies?: string[];
  method?: string;
  url?: string;
  params?: AssetParam[];
  cloud?: AssetCloud;
  /** 結びついたノード。無ければ未対応。 */
  subject?: AssetSubject;
  /** 製品が観測した時刻（ISO 8601）。 */
  observedAt?: string;
}

/** 保持する資産の上限（docs/architecture.md §8.7）。 */
export const MAX_ASSETS = 5000;

/** 部品の出どころの形式。`inventory` は保存せず、ノードのインベントリから読み出すときだけ使う。 */
export const BOM_FORMATS = ['cyclonedx', 'spdx', 'inventory'] as const;
export type BomFormat = (typeof BOM_FORMATS)[number];

export type BomKind = 'software' | 'crypto' | 'ai-model' | 'dataset' | 'other';

/** 暗号資産の性質。鍵の値は持たない。 */
export interface BomCryptoProperties {
  assetType: 'algorithm' | 'protocol' | 'certificate' | 'material' | 'other';
  primitive?: string;
  parameterSet?: string;
  curve?: string;
  nistQuantumSecurityLevel?: number;
  protocolVersion?: string;
  cipherSuites?: string[];
  notValidAfter?: string;
}

/**
 * 共通モデルの部品 1 件（docs/architecture.md §8.8）。SBOM・CBOM・AI BOM の中身を 1 つの要素で扱う。
 * ステンシルの型（Component）と区別するため BomComponent と呼ぶ。人の判断は持たない。
 */
export interface BomComponent {
  id: string;
  source: ImportSource<BomFormat>;
  /** purl。無ければ bom-ref・SPDXID、それも無ければ 名前@版。 */
  externalId: string;
  /** 同一判定の鍵。scheme は purl・cpe・sha-256。 */
  identifiers: FindingIdentifier[];
  kind: BomKind;
  /** 元の種別（CycloneDX の type・SPDX の primaryPackagePurpose）。 */
  sourceType?: string;
  name: string;
  version?: string;
  /** ライセンス（SPDX の ID か式。重複除去・最大 10 件）。適否は判定しない。 */
  licenses?: string[];
  crypto?: BomCryptoProperties;
  /** 結びついたノード。無ければ未対応。 */
  subject?: AssetSubject;
  /** BOM の作成時刻（ISO 8601）。 */
  observedAt?: string;
}

/** OSS で保持する部品の上限（docs/architecture.md §8.8）。Enterprise は DB に依存する。 */
export const MAX_BOM_COMPONENTS = 5000;

/** リスク評価各項目の 3 段階スコア（1=低 / 2=中 / 3=高）。 */
export type RiskValue = 1 | 2 | 3;

/**
 * 脅威へのリスク評価（ユーザー入力）。
 * suppressions と同様に `ThreatView.id` をキーにグローバル Record で保持する。
 * 4 項目を Impact（damage × affectedUsers）と Likelihood（reproducibility ×
 * exploitability）の 2 軸へ畳み、`riskSeverity` で Severity へマッピングする。
 * 評価済み脅威は Analytics でルール由来 severity より優先して表示される。
 */
export interface RiskScore {
  /** Impact: 損害の大きさ（Damage） */
  damage: RiskValue;
  /** Impact: 影響ユーザー範囲（Affected Users） */
  affectedUsers: RiskValue;
  /** Likelihood: 再現性（Reproducibility） */
  reproducibility: RiskValue;
  /** Likelihood: 攻撃の容易さ（Exploitability） */
  exploitability: RiskValue;
  /** 評価時刻（epoch ms）。 */
  at: number;
}

/**
 * 一覧・カード表示用に検出脅威と手動脅威を合流させたビュー型。
 * engine 出力 `DetectedThreat` は不変に保ち、UI 層でのみこの型を使う
 * （`buildThreatViews` が生成）。
 */
export interface ThreatView extends DetectedThreat {
  origin: 'detected' | 'manual';
  /** 検出脅威がユーザーのカスタムルール由来か（"Custom" バッジ表示用）。 */
  isCustom?: boolean;
  /** origin==='manual' のとき、元 `ManualThreat` の id（編集／削除用）。 */
  manualId?: string;
  /** origin==='manual' で型ターゲティングのとき、対象コンポーネント型（表示ラベル用）。 */
  manualTargetType?: ComponentTypeId;
  /** 抑制注記（検出脅威にのみ付く）。 */
  suppression?: SuppressionState;
  /** リスク評価（評価済みの脅威にのみ付く）。 */
  risk?: RiskScore;
  /** 対策実装状況（リスク対応方針=suppression とは別レイヤー）。 */
  controlStatus?: ControlStatusState;
  /**
   * 旧形式の id（`ルール id-要素 id`）。`canonicalId` を持つ検出脅威の id は
   * `canonicalId::kind:要素 id` にそろえたため、旧形式で保存された人の判断と、
   * 過去に書き出した id の照会をこれで引く。畳み込んだ全メンバーの分を持つ。
   */
  legacyIds?: string[];
  /**
   * クロスソース畳み込みの裏付け情報（2 件以上が同じ `canonicalId` + subject で
   * マージされたときのみ付与）。複数フレームワークが同一脅威を指摘している事実を
   * カードに表示し、コンサル資産としての権威性を高める。
   */
  corroboration?: {
    /** マージ元の検出脅威 id 一覧（代表を含む）。 */
    ruleIds: string[];
    /** マージ元の framework（重複排除済み）。 */
    frameworks: Framework[];
  };
}

/**
 * 単一ノード／境界のドラッグ transient 状態。ズーム対応のため、開始時の client 座標と
 * 対象の元ワールド座標を保持し、move で `orig + (client - startClient) / scale` を計算する
 * （offset 方式では scale≠1 のとき移動量がワールドとずれるため差分方式に統一）。
 */
export interface DragState {
  id: string;
  startClientX: number;
  startClientY: number;
  origX: number;
  origY: number;
}

/**
 * キャンバスのビューポート変換。`tx`/`ty` は画面 px のパン量、`scale` は倍率。
 * ワールド点 (wx,wy) は `main` ローカル座標 (tx + wx*scale, ty + wy*scale) に描画される。
 * transient（永続化しない・Undo/Redo 対象外）。
 */
export interface Viewport {
  scale: number;
  tx: number;
  ty: number;
}

/** パン（Space+ドラッグ）の transient 状態。開始時の client 座標と tx/ty を保持。 */
export interface PanState {
  startClientX: number;
  startClientY: number;
  startTx: number;
  startTy: number;
}

/**
 * 範囲選択（マーキー）の transient 状態。座標はすべて `main`（キャンバス）要素相対。
 * `offsetLeft` / `offsetTop` は mousemove の client 座標を相対座標へ変換するための
 * `main` 要素の client 基準点。
 */
export interface MarqueeState {
  offsetLeft: number;
  offsetTop: number;
  startX: number;
  startY: number;
  curX: number;
  curY: number;
}

/**
 * 複数要素（ノード + 境界）のグループ移動の transient 状態。
 * `nodeOrigins` / `boundaryOrigins` はドラッグ開始時点の各座標で、`start` からの
 * 差分を全要素へ一括適用する。
 */
export interface GroupDragState {
  startClientX: number;
  startClientY: number;
  nodeOrigins: { id: string; x: number; y: number }[];
  boundaryOrigins: { id: string; x: number; y: number }[];
}

/**
 * 矩形の 8 方向リサイズハンドル識別子。
 * PowerPoint 等と同じ命名（北西/北/北東/東/南東/南/南西/西）。
 */
export type ResizeHandle = 'nw' | 'n' | 'ne' | 'e' | 'se' | 's' | 'sw' | 'w';

export interface ResizeState {
  id: string;
  handle: ResizeHandle;
  startX: number;
  startY: number;
  startBox: { x: number; y: number; width: number; height: number };
}

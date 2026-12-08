import { z } from 'zod';
import { POSTURE_ENUM_KEYS, POSTURE_FIELD_VALUES } from '../../core/model/types';

/**
 * 脅威ライブラリの Zod スキーマ定義。
 *
 * スキーマ確定前に大量のルールを
 * 書かないこと。
 *
 * 設計原則：
 * - ルールは「コンポーネント型に紐づく静的ルール」と「エッジ属性に紐づく動的ルール」を
 *   `appliesTo` のタグ付き union で統一表現する。エンジン側は `kind` で分岐するだけ。
 * - ルール id はライブラリ全体でユニーク（ローダーが起動時に検査）。
 * - 出典明記が必要なため `references` / `complianceRefs` を用意。
 */

/**
 * コンポーネント型 ID は open string（schema レベルでは形式のみ検証）。
 * 「実在する型か」はロード時に `ComponentRegistry` で動的に検証する。
 * カスタムライブラリ（例：`MCP_SERVER`）も同じ枠で扱える。
 */
export const ComponentTypeIdSchema = z
  .string()
  .min(1)
  .regex(/^[A-Z][A-Za-z0-9_]*$/, 'component id must start with uppercase letter');

export const FrameworkSchema = z.enum(['STRIDE', 'AI', 'AgenticAI']);
export const SeveritySchema = z.enum(['Low', 'Medium', 'High', 'Critical']);
export const AuthTypeSchema = z.enum(['None', 'Password', 'ApiKey', 'Token', 'MFA', 'Passkey', 'Certificate']);
export const NetworkTypeSchema = z.enum(['Internet', 'VPN', 'VPC']);
export const EncryptionTypeSchema = z.enum(['Plain', 'TLS', 'E2EE']);
export const DataFlowSchema = z.enum(['inbound', 'outbound', 'bidirectional']);
export const TrustLevelSchema = z.enum(['Internal', 'Partner', 'Internet']);
/**
 * エッジの資格情報発行元（`authProviderId`）の宣言状態。
 * 値の意味は `EdgeWhenSchema.authProvider` のコメントを参照。
 */
export const AuthProviderStateSchema = z.enum(['Declared', 'Undeclared']);

/**
 * ノードが図の中で**資格情報の発行元として占める位置づけ**。
 *
 * エッジ軸の `authProvider`（1 本のエッジが発行元を宣言しているか）と**別物**。
 * こちらは `authProviderId` の参照グラフから導出するノード軸で、図に保存はしない。
 * 値の定義は `authProviderRoleOf`（`src/core/threat-engine/authProviderClosure.ts`）を
 * 一次ソースとする。
 */
export const AuthProviderRoleSchema = z.enum(['Sole', 'Shared', 'Unused']);

export const IdentityProviderKindSchema = z.enum([
  'IDaaS',
  'Directory',
  'Hybrid',
  'Social',
  'Custom',
]);
export const ManagedStateSchema = z.enum(['Managed', 'Unmanaged']);
export const UserTrustAttributeSchema = z.enum(['Guest', 'Employee', 'Contractor', 'Partner']);
/** ルール側の信頼区分の条件。`Unknown` はノード側の未入力に一致する（未入力＝悪い値と同じ扱い）。 */
export const UserTrustMatchSchema = z.enum([...UserTrustAttributeSchema.options, 'Unknown']);

/**
 * エージェント特有属性の Zod スキーマ。
 * 値の意味と適用対象ノード型は `src/core/model/types.ts` を一次ソースとする。
 */
export const AgencyLevelSchema = z.enum(['None', 'Advisory', 'Bounded', 'Autonomous']);
export const BlastRadiusSchema = z.enum(['ReadOnly', 'Self', 'Tenant', 'CrossTenant', 'Admin']);
export const IdentityTierSchema = z.enum(['LabelOnly', 'Cryptographic', 'HardwareBound']);

/**
 * エッジ意味論。
 * 値の意味は `src/core/model/types.ts` の `EdgeSemantic` を一次ソースとする。
 */
export const EdgeSemanticSchema = z.enum([
  'data_flow',
  'tool_invocation',
  'delegation',
  'memory_read',
  'memory_write',
  'rag_retrieval',
  'directory_sync',
]);

/**
 * Attack Surface Attribute マッチ条件。各属性は optional boolean。
 * 指定された属性はノード側の値と完全一致が必要（true 指定 → ノード側 true）。
 * 未指定の属性は不問。
 *
 * ノード側の値が undefined の場合は insecure baseline として扱う：
 *   hasGlobalIp = true・hasResponseCache = true、他（hasRateLimit を含む）はすべて false。
 * これにより未設定の FRONT_END_SERVER でもベースラインリスクが検出される。
 *
 * 少なくとも 1 つの属性指定が必要（空オブジェクト拒否）。
 */
export const AttackSurfaceMatchSchema = z
  .object({
    hasGlobalIp: z.boolean().optional(),
    hasSourceIpRestriction: z.boolean().optional(),
    hasRemoteAccessRestriction: z.boolean().optional(),
    hasUserAuthentication: z.boolean().optional(),
    hasAccessLog: z.boolean().optional(),
    hasWafProtection: z.boolean().optional(),
    hasDdosProtection: z.boolean().optional(),
    hasResponseCache: z.boolean().optional(),
    hasRateLimit: z.boolean().optional(),
  })
  .refine(
    (a) =>
      a.hasGlobalIp !== undefined ||
      a.hasSourceIpRestriction !== undefined ||
      a.hasRemoteAccessRestriction !== undefined ||
      a.hasUserAuthentication !== undefined ||
      a.hasAccessLog !== undefined ||
      a.hasWafProtection !== undefined ||
      a.hasDdosProtection !== undefined ||
      a.hasResponseCache !== undefined ||
      a.hasRateLimit !== undefined,
    { message: 'attackSurface must include at least one condition' },
  );

/** `YYYY-MM-DD` で、実在する日付であること。 */
export const PostureDateSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, 'must be YYYY-MM-DD')
  .refine(
    (v) => {
      const d = new Date(`${v}T00:00:00Z`);
      return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v;
    },
    {
      message: 'must be a valid calendar date',
    },
  );

/** ノードの運用状況（保存・MCP 共通の形）。全フィールド optional。値の一次ソースは `POSTURE_FIELD_VALUES`。 */
export const NodePostureSchema = z.object({
  logCollection: z.enum(POSTURE_FIELD_VALUES.logCollection).optional(),
  logRetention: z.enum(POSTURE_FIELD_VALUES.logRetention).optional(),
  logReviewer: z.enum(POSTURE_FIELD_VALUES.logReviewer).optional(),
  encryptionAtRest: z.enum(POSTURE_FIELD_VALUES.encryptionAtRest).optional(),
  patchStatus: z.enum(POSTURE_FIELD_VALUES.patchStatus).optional(),
  accountReview: z.enum(POSTURE_FIELD_VALUES.accountReview).optional(),
  dnsRecordReview: z.enum(POSTURE_FIELD_VALUES.dnsRecordReview).optional(),
  aiUsageReview: z.enum(POSTURE_FIELD_VALUES.aiUsageReview).optional(),
  skillVetting: z.enum(POSTURE_FIELD_VALUES.skillVetting).optional(),
  skillVersionPinning: z.enum(POSTURE_FIELD_VALUES.skillVersionPinning).optional(),
  skillPermissionLimit: z.enum(POSTURE_FIELD_VALUES.skillPermissionLimit).optional(),
  skillExternalContent: z.enum(POSTURE_FIELD_VALUES.skillExternalContent).optional(),
  dependencyLockfile: z.enum(POSTURE_FIELD_VALUES.dependencyLockfile).optional(),
  installScripts: z.enum(POSTURE_FIELD_VALUES.installScripts).optional(),
  dependencyVetting: z.enum(POSTURE_FIELD_VALUES.dependencyVetting).optional(),
  commandAllowScope: z.enum(POSTURE_FIELD_VALUES.commandAllowScope).optional(),
  agentSandbox: z.enum(POSTURE_FIELD_VALUES.agentSandbox).optional(),
  agentEgress: z.enum(POSTURE_FIELD_VALUES.agentEgress).optional(),
  agentActionBudget: z.enum(POSTURE_FIELD_VALUES.agentActionBudget).optional(),
  workloadPrivilegeLimit: z.enum(POSTURE_FIELD_VALUES.workloadPrivilegeLimit).optional(),
  admissionCoverage: z.enum(POSTURE_FIELD_VALUES.admissionCoverage).optional(),
  selectorControl: z.enum(POSTURE_FIELD_VALUES.selectorControl).optional(),
  topicAccessScope: z.enum(POSTURE_FIELD_VALUES.topicAccessScope).optional(),
  producerAuthentication: z.enum(POSTURE_FIELD_VALUES.producerAuthentication).optional(),
  deadLetterProtection: z.enum(POSTURE_FIELD_VALUES.deadLetterProtection).optional(),
  updateSigning: z.enum(POSTURE_FIELD_VALUES.updateSigning).optional(),
  updateRollbackProtection: z.enum(POSTURE_FIELD_VALUES.updateRollbackProtection).optional(),
  meteredCalls: z.enum(POSTURE_FIELD_VALUES.meteredCalls).optional(),
  meteredCallLimit: z.enum(POSTURE_FIELD_VALUES.meteredCallLimit).optional(),
  sensitiveBusinessFlow: z.enum(POSTURE_FIELD_VALUES.sensitiveBusinessFlow).optional(),
  businessFlowProtection: z.enum(POSTURE_FIELD_VALUES.businessFlowProtection).optional(),
  userAttributeWrite: z.enum(POSTURE_FIELD_VALUES.userAttributeWrite).optional(),
  dataPermission: z.enum(POSTURE_FIELD_VALUES.dataPermission).optional(),
  fileUpload: z.enum(POSTURE_FIELD_VALUES.fileUpload).optional(),
  deserializesInput: z.enum(POSTURE_FIELD_VALUES.deserializesInput).optional(),
  preAuthBuiltinRoutes: z.enum(POSTURE_FIELD_VALUES.preAuthBuiltinRoutes).optional(),
  selfRegistration: z.enum(POSTURE_FIELD_VALUES.selfRegistration).optional(),
  dataNecessity: z.enum(POSTURE_FIELD_VALUES.dataNecessity).optional(),
  recordVolume: z.enum(POSTURE_FIELD_VALUES.recordVolume).optional(),
  lastReviewedAt: PostureDateSchema.optional(),
  reviewNote: z.string().max(2000).optional(),
});

/** 列挙値に `'Unknown'`（未入力）を足した、OR 指定用の非空配列。 */
const postureValues = <const T extends readonly [string, ...string[]]>(values: T) =>
  z.array(z.enum([...values, 'Unknown'])).nonempty().optional();

/**
 * 運用状況によるノード絞り込み条件。各フィールドは配列（**OR**）、フィールド間は **AND**。
 * 値には列挙値に加えて `'Unknown'`（未入力）を指定できる。
 *
 * - ノードの型がそのフィールドのグループ（コンポーネントライブラリの `posture:`）を
 *   宣言していなければ不成立（入力できない属性で発火させない）。
 * - ノード側の未設定は `'Unknown'` として評価する（＝対策なし扱い。結果に `posture` フラグが付く）。
 * - `lastReviewedAt` / `reviewNote` は記録用で、条件にしない。
 */
export const PostureMatchSchema = z
  .object({
    logCollection: postureValues(POSTURE_FIELD_VALUES.logCollection),
    logRetention: postureValues(POSTURE_FIELD_VALUES.logRetention),
    logReviewer: postureValues(POSTURE_FIELD_VALUES.logReviewer),
    encryptionAtRest: postureValues(POSTURE_FIELD_VALUES.encryptionAtRest),
    patchStatus: postureValues(POSTURE_FIELD_VALUES.patchStatus),
    accountReview: postureValues(POSTURE_FIELD_VALUES.accountReview),
    dnsRecordReview: postureValues(POSTURE_FIELD_VALUES.dnsRecordReview),
    aiUsageReview: postureValues(POSTURE_FIELD_VALUES.aiUsageReview),
    skillVetting: postureValues(POSTURE_FIELD_VALUES.skillVetting),
    skillVersionPinning: postureValues(POSTURE_FIELD_VALUES.skillVersionPinning),
    skillPermissionLimit: postureValues(POSTURE_FIELD_VALUES.skillPermissionLimit),
    skillExternalContent: postureValues(POSTURE_FIELD_VALUES.skillExternalContent),
    dependencyLockfile: postureValues(POSTURE_FIELD_VALUES.dependencyLockfile),
    installScripts: postureValues(POSTURE_FIELD_VALUES.installScripts),
    dependencyVetting: postureValues(POSTURE_FIELD_VALUES.dependencyVetting),
    commandAllowScope: postureValues(POSTURE_FIELD_VALUES.commandAllowScope),
    agentSandbox: postureValues(POSTURE_FIELD_VALUES.agentSandbox),
    agentEgress: postureValues(POSTURE_FIELD_VALUES.agentEgress),
    agentActionBudget: postureValues(POSTURE_FIELD_VALUES.agentActionBudget),
    workloadPrivilegeLimit: postureValues(POSTURE_FIELD_VALUES.workloadPrivilegeLimit),
    admissionCoverage: postureValues(POSTURE_FIELD_VALUES.admissionCoverage),
    selectorControl: postureValues(POSTURE_FIELD_VALUES.selectorControl),
    topicAccessScope: postureValues(POSTURE_FIELD_VALUES.topicAccessScope),
    producerAuthentication: postureValues(POSTURE_FIELD_VALUES.producerAuthentication),
    deadLetterProtection: postureValues(POSTURE_FIELD_VALUES.deadLetterProtection),
    updateSigning: postureValues(POSTURE_FIELD_VALUES.updateSigning),
    updateRollbackProtection: postureValues(POSTURE_FIELD_VALUES.updateRollbackProtection),
    meteredCalls: postureValues(POSTURE_FIELD_VALUES.meteredCalls),
    meteredCallLimit: postureValues(POSTURE_FIELD_VALUES.meteredCallLimit),
    sensitiveBusinessFlow: postureValues(POSTURE_FIELD_VALUES.sensitiveBusinessFlow),
    businessFlowProtection: postureValues(POSTURE_FIELD_VALUES.businessFlowProtection),
    userAttributeWrite: postureValues(POSTURE_FIELD_VALUES.userAttributeWrite),
    dataPermission: postureValues(POSTURE_FIELD_VALUES.dataPermission),
    fileUpload: postureValues(POSTURE_FIELD_VALUES.fileUpload),
    deserializesInput: postureValues(POSTURE_FIELD_VALUES.deserializesInput),
    preAuthBuiltinRoutes: postureValues(POSTURE_FIELD_VALUES.preAuthBuiltinRoutes),
    selfRegistration: postureValues(POSTURE_FIELD_VALUES.selfRegistration),
    dataNecessity:postureValues(POSTURE_FIELD_VALUES.dataNecessity),
    recordVolume: postureValues(POSTURE_FIELD_VALUES.recordVolume),
  })
  .refine((p) => POSTURE_ENUM_KEYS.some((k) => p[k] !== undefined), {
    message: 'posture match must include at least one field',
  });

/**
 * Node ルール用の単一リーフ（葉）。`anyOf` の中身として再利用する。
 */
const NodeLeafSchema = z.object({
  nodeType: ComponentTypeIdSchema,
});

/**
 * エージェント特有属性によるノード絞り込み条件。
 *
 * - 各フィールドは配列（**OR**）。複数フィールド指定時は **AND**。
 * - ノード側で未指定の属性は脅威エンジン側で **「最悪を仮定」評価** する：
 *   - `agency` 未指定 → `Autonomous`（最大自律度）として扱う
 *   - `blastRadius` 未指定 → `Admin`（最大影響範囲）として扱う
 *   - `identityTier` 未指定 → `LabelOnly`（最弱アイデンティティ）として扱う
 *
 *   これにより既存ルール（属性条件なし）の挙動を保ちつつ、明示宣言したノードは
 *   ルール対象から外せる（設計者に明示宣言を促す圧力）。
 * - 少なくとも 1 フィールド指定が必要（空オブジェクト拒否）。
 */
export const AgentAttributesMatchSchema = z
  .object({
    agency: z.array(AgencyLevelSchema).nonempty().optional(),
    blastRadius: z.array(BlastRadiusSchema).nonempty().optional(),
    identityTier: z.array(IdentityTierSchema).nonempty().optional(),
  })
  .refine(
    (a) => a.agency !== undefined || a.blastRadius !== undefined || a.identityTier !== undefined,
    { message: 'agentAttributes match must include at least one of agency / blastRadius / identityTier' },
  );

/**
 * ノードの**所属区画**（最内側のマイクロセグメンテーション境界 ROUNDED_DASHED）から導出する値。
 * 図に保存はしない派生軸。導出規則は `resolveNodeSegment`（`src/core/threat-engine/resolveNodeSegment.ts`）を
 * 一次ソースとする。
 *
 * - `status`：区画の適用状態。どの区画にも属さないノードは `Unsegmented`
 * - `environment` / `sensitiveData`：区画の属性。区画外のノードは値を持たず、条件を書くと不成立
 *
 * ルール側は英語の列挙で書き、保存データの日本語値（適用済み等）とはエンジンが写像する。
 */
export const SegmentStatusSchema = z.enum([
  'Enforced',
  'PartiallyEnforced',
  'NotEnforced',
  'Unsegmented',
]);
export const SegmentEnvironmentSchema = z.enum(['Development', 'Staging', 'Production']);
export const SegmentSensitiveDataSchema = z.enum(['None', 'PersonalData', 'Confidential']);
/**
 * エッジ両端の所属区画の関係。
 * - `Same`：同じ区画 / `Cross`：別の区画（片側だけ区画外を含む） / `None`：両端とも区画外
 */
export const SegmentRelationSchema = z.enum(['Same', 'Cross', 'None']);

/**
 * 所属区画による絞り込み条件。各フィールドは配列（OR）、フィールド間は AND。
 *
 * **既存ルールをこの軸で絞ってはいけない**（区画を描かない図で現在の検出が消える）。
 * ライブラリのルールは `Unsegmented` を発火条件にしない（区画を描かない図の全ノードに出るため）。
 * 精密化は「新しいルールを足す」か「`conditions` で severity を上げる」で行う。
 */
export const SegmentMatchSchema = z
  .object({
    status: z.array(SegmentStatusSchema).nonempty().optional(),
    environment: z.array(SegmentEnvironmentSchema).nonempty().optional(),
    sensitiveData: z.array(SegmentSensitiveDataSchema).nonempty().optional(),
  })
  .refine(
    (s) => s.status !== undefined || s.environment !== undefined || s.sensitiveData !== undefined,
    { message: 'segment match must include at least one of status / environment / sensitiveData' },
  );

/** 管理境界の条件での自ノードの環境。`Unknown` は区画外（環境が未入力）＝本番とみなす側で書く。 */
export const ManagementSelfEnvironmentSchema = z.enum([...SegmentEnvironmentSchema.options, 'Unknown']);

/**
 * 管理境界（`MANAGEMENT` の境界。クラウドのアカウント・サブスクリプション等）での同居の条件。
 * ノードの中心を含む最内側の `MANAGEMENT` を所属とし、**管理境界の外のノードでは不成立**
 * （管理境界を描かない図の全ノードに出ないように。区画の `Unsegmented` と同じ考え方）。
 *
 * - `selfEnvironment`：自ノードの所属区画の環境（OR）。区画外は `Unknown`
 * - `cohabitantType` / `cohabitantEnvironment`：同じ管理境界にいる他のノードの型・所属区画の環境。
 *   **どちらか一方にでも当たるノードが 1 つあれば成立**（2 つの間は OR）
 */
export const ManagementBoundaryMatchSchema = z
  .object({
    selfEnvironment: z.array(ManagementSelfEnvironmentSchema).nonempty().optional(),
    cohabitantType: z.array(ComponentTypeIdSchema).nonempty().optional(),
    cohabitantEnvironment: z.array(SegmentEnvironmentSchema).nonempty().optional(),
  })
  .refine((m) => m.cohabitantType !== undefined || m.cohabitantEnvironment !== undefined, {
    message: 'managementBoundary match must include cohabitantType or cohabitantEnvironment',
  });

export const ConnectionDirectionSchema = z.enum(['any', 'inbound', 'outbound']);

/**
 * Node ルールの接続要件。省略時のデフォルトは `{ required: true, direction: 'any' }`
 * （= 「対象ノードに 1 本以上の任意方向のエッジが繋がっている場合のみ発火」）。
 *
 * - `required: false` を指定すると内在的脅威として扱い、接続有無に関係なく発火する。
 *   この場合は `direction` / `peerType` を併記できない（意味的に矛盾）。
 * - `direction: 'inbound'` は対象ノードがデータを受け取るエッジ、`'outbound'` は送り出すエッジが対象。
 *   向きは `edge.dataFlow` で決まる（既定 outbound＝source→target、inbound＝target→source、
 *   bidirectional＝両端が送受信の両方を満たす）。
 * - `peerType` は反対側（自分でない側）のノード型が列挙のいずれかと一致するエッジが
 *   少なくとも 1 本ある場合に成立。
 * - `peerAttackSurface` は接続先（ピア）ノードの攻撃面属性を条件にする。`peerType` と
 *   併用すれば「特定型のピアで、かつその攻撃面が条件を満たす」を表現できる
 *   （例：接続先 GATEWAY の `hasGlobalIp:true`）。direction/peerType/peerAttackSurface は
 *   同一エッジで AND 評価され、すべて満たすエッジが 1 本以上あるとき成立。
 */
const ConnectionRequirementSchema = z
  .object({
    required: z.boolean().optional(),
    direction: ConnectionDirectionSchema.optional(),
    peerType: z.array(ComponentTypeIdSchema).nonempty().optional(),
    /** 接続先（ピア）ノードの攻撃面条件。攻撃面は ATTACK_SURFACE_APPLICABLE の型（項目は型ごとに異なる）で意味を持つ。 */
    peerAttackSurface: AttackSurfaceMatchSchema.optional(),
  })
  .superRefine((c, ctx) => {
    if (
      c.required === false &&
      (c.direction !== undefined ||
        c.peerType !== undefined ||
        c.peerAttackSurface !== undefined)
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          'connection.required:false cannot be combined with direction / peerType / peerAttackSurface (intrinsic threat does not depend on edges)',
      });
    }
  });

/**
 * ノード属性に対する条件式。`conditions[].when` で使う。
 *
 * `appliesTo` のノード側絞り込み軸のミラー。各フィールドは OR（配列内のいずれか）、
 * フィールド間は AND。評価の意味論（未宣言の扱い等）は `appliesTo` 側と完全に同じで、
 * エンジンは同じ判定関数を共有する。
 *
 * **`connection` は入れない。** 接続要件は「発火するか」の問いであって
 * 「どれくらい深刻か」の問いではないため、段階分けの軸に混ぜない。
 *
 * 少なくとも 1 軸の指定が必要（空オブジェクトは無意味なので拒否）。
 */
const NodeWhenSchema = z
  .object({
    /** ノード型（OR）。`appliesTo.anyOf` で複数型を対象にしたルールで効く。 */
    nodeType: z.array(ComponentTypeIdSchema).nonempty().optional(),
    attackSurface: AttackSurfaceMatchSchema.optional(),
    agentAttributes: AgentAttributesMatchSchema.optional(),
    identityProviderKind: z.array(IdentityProviderKindSchema).nonempty().optional(),
    authProviderRole: z.array(AuthProviderRoleSchema).nonempty().optional(),
    segment: SegmentMatchSchema.optional(),
    posture: PostureMatchSchema.optional(),
    /** 子ノード（`parentId` がこのノード）の型が列挙のいずれかであること。 */
    containsType: z.array(ComponentTypeIdSchema).nonempty().optional(),
  })
  .refine(
    (w) =>
      w.nodeType !== undefined ||
      w.attackSurface !== undefined ||
      w.agentAttributes !== undefined ||
      w.identityProviderKind !== undefined ||
      w.authProviderRole !== undefined ||
      w.segment !== undefined ||
      w.posture !== undefined ||
      w.containsType !== undefined,
    { message: 'node when must include at least one condition' },
  );

/**
 * ノードルールの conditions の 1 ケース。
 * `appliesTo` を通過したノードに追加の `when` でマッチ判定し、最初に一致したケースの
 * severity / description でルールのデフォルトを上書きする（first-match-wins）。
 *
 * エッジルールの `EdgeConditionCaseSchema` と同じ形。
 */
const NodeConditionCaseSchema = z
  .object({
    when: NodeWhenSchema,
    severity: SeveritySchema.optional(),
    description: z.string().min(1).optional(),
  })
  .refine((c) => c.severity !== undefined || c.description !== undefined, {
    message: 'condition must override at least one of severity / description',
  });

/**
 * 静的ルール: 特定のノード型が存在するだけで成立する。
 *
 * 表現の選択肢（互いに排他、ちょうど 1 つを指定）：
 * - `nodeType`: 単一型を直接指定（後方互換）。
 * - `anyOf`: 複数リーフの OR。例 `anyOf: [{ nodeType: AGENT }, { nodeType: LLM }]`。
 *
 * `allOf` はノード単一型と矛盾する（1 ノードは 1 型）ため導入しない。
 * 組合せ条件はネスト 1 段までに制限する設計方針に従う。
 *
 * `connection`（任意）で接続要件を追加できる。省略時はデフォルト = 接続必須（任意方向）。
 * 内在的脅威（接続不問）には `connection: { required: false }` を明示する。
 */
const NodeAppliesToSchema = z.object({
  kind: z.literal('node'),
  nodeType: ComponentTypeIdSchema.optional(),
  anyOf: z.array(NodeLeafSchema).min(2).optional(),
  connection: ConnectionRequirementSchema.optional(),
  /**
   * Attack Surface Attribute による絞り込み（任意）。
   * ATTACK_SURFACE_APPLICABLE の型向け（項目は ATTACK_SURFACE_KEYS_BY_TYPE で型ごとに異なる）。指定された属性の値が一致するノードのみ発火。
   */
  attackSurface: AttackSurfaceMatchSchema.optional(),
  /**
   * エージェント特有属性による絞り込み。
   * 未指定属性は「最悪を仮定」評価。詳細は AgentAttributesMatchSchema。
   */
  agentAttributes: AgentAttributesMatchSchema.optional(),
  /**
   * IdP 種別による絞り込み。IDENTITY_PROVIDER 系ノードで意味を持つ。
   * `managedState` / `userTrust` と同じ**明示宣言時のみ発火**方式で、種別未宣言のノードは不成立。
   * （「最悪を仮定」にしないのは、未宣言の IdP を Hybrid と決めつけると誤検知になるため）
   */
  identityProviderKind: z.array(IdentityProviderKindSchema).nonempty().optional(),
  /**
   * 発行元としての位置づけによる絞り込み。
   *
   * **ノード型では絞られない。** 発行元になり得ない型も誰からも参照されていないため
   * `Unused` に該当する。「IdP のうち単独依存のもの」を指すには `nodeType` と併用すること。
   *
   * **既存ルールをこの軸で絞ってはいけない**。`authProviderId` が
   * 1 つも宣言されていない図では全ノードが `Unused` になり、現在出ている検出が消える。
   * 精密化は「新しいルールを足す」か「`conditions` で severity を上げる」で行う。
   */
  authProviderRole: z.array(AuthProviderRoleSchema).nonempty().optional(),
  /** 所属区画（マイクロセグメンテーション境界）による絞り込み。詳細は `SegmentMatchSchema`。 */
  segment: SegmentMatchSchema.optional(),
  /** 管理境界での同居による絞り込み。詳細は `ManagementBoundaryMatchSchema`。 */
  managementBoundary: ManagementBoundaryMatchSchema.optional(),
  /** 運用状況による絞り込み。詳細は `PostureMatchSchema`。未入力は対策なしとして扱う。 */
  posture: PostureMatchSchema.optional(),
  /** 子ノード（`parentId` がこのノード）の型による絞り込み。例：個人情報を格納した DB。 */
  containsType: z.array(ComponentTypeIdSchema).nonempty().optional(),
  /**
   * 同一ルール内で severity / description を分岐させる場合に使用。
   * エッジルールの `conditions` と同じ first-match-wins。
   * **発火の可否は変えない**（`appliesTo` を通過した後の上書きのみ）。
   */
  conditions: z.array(NodeConditionCaseSchema).nonempty().optional(),
});

/**
 * エッジ属性に対する条件式。`appliesTo.when`（適用判定）と `conditions[].when`
 * （severity/description の段階分け）の両方で共有する。
 *
 * 各フィールドは OR（配列内のいずれかに一致）。複数フィールド指定時は AND。
 * 少なくとも 1 つの軸を指定すること（空オブジェクトは無意味なので拒否）。
 */
const EdgeWhenSchema = z
  .object({
    auth: z.array(AuthTypeSchema).nonempty().optional(),
    network: z.array(NetworkTypeSchema).nonempty().optional(),
    encryption: z.array(EncryptionTypeSchema).nonempty().optional(),
    sourceType: z.array(ComponentTypeIdSchema).nonempty().optional(),
    targetType: z.array(ComponentTypeIdSchema).nonempty().optional(),
    /** source ノードが所属する境界の trustLevel（境界跨ぎ判定用） */
    sourceTrust: z.array(TrustLevelSchema).nonempty().optional(),
    /** target ノードが所属する境界の trustLevel（境界跨ぎ判定用） */
    targetTrust: z.array(TrustLevelSchema).nonempty().optional(),
    /** source ノードの端末管理状態（PC/SMARTPHONE/IOT のみ意味を持つ） */
    sourceManagedState: z.array(ManagedStateSchema).nonempty().optional(),
    /** target ノードの端末管理状態（PC/SMARTPHONE/IOT のみ意味を持つ） */
    targetManagedState: z.array(ManagedStateSchema).nonempty().optional(),
    /**
     * source ノードのユーザー信頼区分（USER のみ意味を持つ）。
     * ノード側で未宣言なら `Unknown` として評価する（`Unknown` を含まない条件は不成立）。
     */
    sourceUserTrust: z.array(UserTrustMatchSchema).nonempty().optional(),
    /** target ノードのユーザー信頼区分（USER のみ意味を持つ）。未宣言は `Unknown`。 */
    targetUserTrust: z.array(UserTrustMatchSchema).nonempty().optional(),
    /**
     * エッジ意味論ラベルによる絞り込み。
     * 未指定エッジは `data_flow`（既定）として評価される。
     */
    semantic: z.array(EdgeSemanticSchema).nonempty().optional(),
    /**
     * データの流れの向き（edge.dataFlow）。未指定エッジは `outbound`（既定）として評価する。
     * source/target は描いた向きなので、「送り元 → 受け口」を問うルールは
     * `anyOf` で「描いた向き × outbound/bidirectional」と「逆向き × inbound/bidirectional」を並べる。
     */
    dataFlow: z.array(DataFlowSchema).nonempty().optional(),
    /**
     * source ノードの IdP 種別（IDENTITY_PROVIDER 系のみ意味を持つ）。未宣言は不成立。
     * 例：Directory → IDaaS の ID 同期を捕まえる。
     */
    sourceIdentityProviderKind: z.array(IdentityProviderKindSchema).nonempty().optional(),
    /** target ノードの IdP 種別（IDENTITY_PROVIDER 系のみ意味を持つ）。未宣言は不成立。 */
    targetIdentityProviderKind: z.array(IdentityProviderKindSchema).nonempty().optional(),
    /**
     * 資格情報の発行元（`authProviderId`）の宣言状態。
     *
     * - `Declared`: 発行元ノードへの参照がある＝集中 IdP 経由の認証
     * - `Undeclared`: 参照が無い。`auth: [Password, MFA]` と組み合わせると
     *   **ローカル資格情報**（集中 IdP を経由しない認証）を捕まえられる
     *
     * 他の軸と違い id そのものではなく**宣言状態**を見る。特定の IdP を名指しするルールは
     * 環境固有になりライブラリに載らないため。boolean ではなく enum 配列にしているのは、
     * 他の全エッジ軸と同じ形にしてルールエディタの汎用機構に乗せるため。
     */
    authProvider: z.array(AuthProviderStateSchema).nonempty().optional(),
    /** source ノードの所属区画。詳細は `SegmentMatchSchema`。 */
    sourceSegment: SegmentMatchSchema.optional(),
    /** target ノードの所属区画。 */
    targetSegment: SegmentMatchSchema.optional(),
    /** 両端の所属区画の関係（同一区画・別区画・両端とも区画外）。 */
    segmentRelation: z.array(SegmentRelationSchema).nonempty().optional(),
  })
  .refine(
    (w) =>
      w.auth !== undefined ||
      w.network !== undefined ||
      w.encryption !== undefined ||
      w.sourceType !== undefined ||
      w.targetType !== undefined ||
      w.sourceTrust !== undefined ||
      w.targetTrust !== undefined ||
      w.sourceManagedState !== undefined ||
      w.targetManagedState !== undefined ||
      w.sourceUserTrust !== undefined ||
      w.targetUserTrust !== undefined ||
      w.semantic !== undefined ||
      w.dataFlow !== undefined ||
      w.sourceIdentityProviderKind !== undefined ||
      w.targetIdentityProviderKind !== undefined ||
      w.authProvider !== undefined ||
      w.sourceSegment !== undefined ||
      w.targetSegment !== undefined ||
      w.segmentRelation !== undefined,
    { message: 'edge when must include at least one condition' },
  );

/**
 * conditions の 1 ケース。appliesTo.when を通過した edge に対し、追加の when で
 * マッチ判定し、最初に一致したケースの severity / description でルールの
 * デフォルトを上書きする（first-match-wins）。
 *
 * severity と description の少なくとも一方を必ず上書きする（両方未指定は無意味）。
 */
const EdgeConditionCaseSchema = z
  .object({
    when: EdgeWhenSchema,
    severity: SeveritySchema.optional(),
    description: z.string().min(1).optional(),
  })
  .refine((c) => c.severity !== undefined || c.description !== undefined, {
    message: 'condition must override at least one of severity / description',
  });

/**
 * 動的ルール: エッジ属性の組合せで成立する。
 *
 * 表現の選択肢（`when` / `allOf` / `anyOf` から **ちょうど 1 つ**を指定）：
 * - `when`: 単一リーフ。5 軸 AND（後方互換）。
 * - `allOf`: 複数リーフの AND。組織化・可読性目的で利用（5 軸 AND の集合を分割表現）。
 * - `anyOf`: 複数リーフの OR。`when` では表現できない「ブロック単位の OR」を追加する。
 *
 * 組合せ条件はネスト 1 段まで（`allOf` の中に `anyOf` を入れる等は不可）。
 */
const EdgeAppliesToSchema = z.object({
  kind: z.literal('edge'),
  when: EdgeWhenSchema.optional(),
  allOf: z.array(EdgeWhenSchema).min(2).optional(),
  anyOf: z.array(EdgeWhenSchema).min(2).optional(),
  /**
   * 同一ルール内で severity / description を分岐させる場合に使用。
   * 例: ツール接続ルールは常に発火させたいが、MFA 時は Low / 説明文も穏当にしたい等。
   */
  conditions: z.array(EdgeConditionCaseSchema).nonempty().optional(),
});

export const AppliesToSchema = z
  .discriminatedUnion('kind', [NodeAppliesToSchema, EdgeAppliesToSchema])
  .superRefine((a, ctx) => {
    // 組合せ条件の排他制御は discriminatedUnion の制約上、ここで一元的に行う。
    // node: nodeType | anyOf のちょうど 1 つ
    // edge: when | allOf | anyOf のちょうど 1 つ
    if (a.kind === 'node') {
      const count = (a.nodeType !== undefined ? 1 : 0) + (a.anyOf !== undefined ? 1 : 0);
      if (count !== 1) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'node appliesTo must specify exactly one of: nodeType, anyOf',
        });
      }
    } else {
      const count =
        (a.when !== undefined ? 1 : 0) +
        (a.allOf !== undefined ? 1 : 0) +
        (a.anyOf !== undefined ? 1 : 0);
      if (count !== 1) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'edge appliesTo must specify exactly one of: when, allOf, anyOf',
        });
      }
    }
  });

/**
 * 緩和策の 3 段階成熟度（Anthropic "Zero Trust for AI Agents" 2026 に準拠）。
 *
 * - Foundation：最小実用セキュリティ。AI 加速攻撃の現状を踏まえ「単なる friction による
 *   対策」は Foundation 要件を満たさない。
 * - Enterprise：標準的エンタープライズ実装。多くの組織が目指すべき水準。
 * - Advanced：高リスク・規制対応・最先端。3〜5 年後に Enterprise 標準へ降りてくる見込み。
 *
 * YAML 上は `mitigation` 文字列内の `[Foundation] ... [Enterprise] ... [Advanced] ...`
 * インライン markup として記述し、ローダーで自動分解される（書き手は markup のみ意識）。
 * 直接 `mitigationTiers` を YAML に書くことも可能だが、現運用は markup 経由を推奨。
 *
 * 少なくとも 1 段階の指定が必要（空オブジェクト拒否）。
 */
export const MitigationTiersSchema = z
  .object({
    foundation: z.string().min(1).optional(),
    enterprise: z.string().min(1).optional(),
    advanced: z.string().min(1).optional(),
  })
  .refine((m) => m.foundation !== undefined || m.enterprise !== undefined || m.advanced !== undefined, {
    message: 'mitigationTiers must include at least one of foundation / enterprise / advanced',
  });

export const ComplianceRefSchema = z.object({
  /** NIST AI RMF / ISO/IEC 42001 / AI 事業者ガイドライン 等 */
  standard: z.string().min(1),
  /** 当該標準内の節・ID（例: "GOVERN 1.1", "8.2"） */
  ref: z.string().min(1),
});

export const ReferenceSchema = z.object({
  title: z.string().min(1),
  url: z.string().url().optional(),
});

/**
 * 個別の脅威ルール。`id` は kebab-case 英数字でライブラリ全体で一意。
 */
export const ThreatRuleSchema = z.object({
  id: z
    .string()
    .min(1)
    .regex(/^[a-z0-9][a-z0-9-]*$/, 'id must be kebab-case (lowercase alphanumeric + hyphen)'),
  /**
   * 等価グルーピングキー（任意）。複数ソース（MITRE ATLAS / OWASP 等）が同じ実世界脅威を
   * 別 id で収録している場合、同じ `canonicalId` を振ることで提示層（`buildThreatViews`）が
   * 同一 subject 上の重複を 1 枚に畳み込み、出典を束ねて表示する。
   * `id` と異なり一意である必要はない（むしろ複数ルールで共有するためのキー）。
   * 未指定のルールは従来どおり独立した脅威として扱われる（後方互換）。
   */
  canonicalId: z
    .string()
    .min(1)
    .regex(/^[a-z0-9][a-z0-9-]*$/, 'canonicalId must be kebab-case (lowercase alphanumeric + hyphen)')
    .optional(),
  framework: FrameworkSchema,
  category: z.string().min(1),
  /**
   * 脅威名（表示用タイトル）。任意。未指定時は UI が `category` をタイトルにフォールバックする。
   * `category` は分類ラベル（STRIDE の Tampering 等／フレームワーク固有の分類）に純化し、
   * 具体的な脅威名はこちらに置く。
   */
  name: z.string().min(1).optional(),
  severity: SeveritySchema,
  description: z.string().min(1),
  mitigation: z.string().min(1).optional(),
  /**
   * 緩和策の 3 段階成熟度（Foundation / Enterprise / Advanced）。
   * 通常は `mitigation` 文字列の markup からローダーが自動 populate するが、
   * YAML から直接指定することもできる（その場合 markup より優先）。
   */
  mitigationTiers: MitigationTiersSchema.optional(),
  appliesTo: AppliesToSchema,
  complianceRefs: z.array(ComplianceRefSchema).nonempty().optional(),
  references: z.array(ReferenceSchema).nonempty().optional(),
});

/** YAML ファイル 1 本のスキーマ。`schemaVersion` で破壊的変更を管理する。 */
export const ThreatLibraryFileSchema = z.object({
  schemaVersion: z.literal(1),
  rules: z.array(ThreatRuleSchema),
});

export type ComponentTypeId = z.infer<typeof ComponentTypeIdSchema>;
export type Framework = z.infer<typeof FrameworkSchema>;
export type Severity = z.infer<typeof SeveritySchema>;
export type AppliesTo = z.infer<typeof AppliesToSchema>;
export type ConnectionDirection = z.infer<typeof ConnectionDirectionSchema>;
export type ConnectionRequirement = z.infer<typeof ConnectionRequirementSchema>;
export type AttackSurfaceMatch = z.infer<typeof AttackSurfaceMatchSchema>;
export type PostureMatch = z.infer<typeof PostureMatchSchema>;
export type AgentAttributesMatch = z.infer<typeof AgentAttributesMatchSchema>;
export type SegmentMatch = z.infer<typeof SegmentMatchSchema>;
export type MitigationTiers = z.infer<typeof MitigationTiersSchema>;
export type ComplianceRef = z.infer<typeof ComplianceRefSchema>;
export type Reference = z.infer<typeof ReferenceSchema>;
export type ThreatRule = z.infer<typeof ThreatRuleSchema>;
export type ThreatLibraryFile = z.infer<typeof ThreatLibraryFileSchema>;

/** 現行のスキーマバージョン。データファイル側と一致させる。 */
export const CURRENT_SCHEMA_VERSION = 1 as const;

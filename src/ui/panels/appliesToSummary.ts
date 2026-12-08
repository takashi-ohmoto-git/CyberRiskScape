import { translate, type Locale, type TranslationKey } from '../../i18n';
import { getComponentRegistry } from '../../component-library/defaultRegistry';
import type { AppliesTo, AttackSurfaceMatch } from '../../threat-library/schema/threatRule';

/**
 * `appliesTo`（ルールの発火条件）を人間可読な日本語（またはロケール別）の説明文に
 * 変換する純関数。React 非依存。ThreatCard の「検出根拠」セクションで使う。
 *
 * 型名・属性名・列挙値そのものは翻訳せず `{...}` プレースホルダで補間する
 * （ノード型のみ `componentRegistry` の表示名解決を行う。ThreatCard.tsx と同じパターン）。
 */

type EdgeWhenLike = Record<string, unknown>;

/** ノード型 ID を表示名へ解決する（ThreatCard.tsx と同じパターン）。 */
function resolveTypeLabel(type: string, locale: Locale): string {
  return getComponentRegistry(locale).get(type)?.label ?? type;
}

function formatTypeList(types: readonly string[], locale: Locale): string {
  return types
    .map((t) => resolveTypeLabel(t, locale))
    .join(translate('appliesToSummary.join.or', locale));
}

/**
 * `appliesTo` の条件フィールド名（`hasGlobalIp` / `auth` 等）を日本語ラベルへ解決する
 * 辞書。値（true/false/None/Internet 等の列挙値）は翻訳対象外——フィールド名のみを
 * 日本語化する。未収録キーはフォールバックとして元のキー名をそのまま使う
 * （将来のスキーマ拡張への耐性）。library-inspector のミニ図でも再利用する。
 */
const FIELD_LABEL_KEYS: Record<string, TranslationKey> = {
  hasGlobalIp: 'appliesToSummary.field.hasGlobalIp',
  hasSourceIpRestriction: 'appliesToSummary.field.hasSourceIpRestriction',
  hasRemoteAccessRestriction: 'appliesToSummary.field.hasRemoteAccessRestriction',
  hasUserAuthentication: 'appliesToSummary.field.hasUserAuthentication',
  hasAccessLog: 'appliesToSummary.field.hasAccessLog',
  hasWafProtection: 'appliesToSummary.field.hasWafProtection',
  hasDdosProtection: 'appliesToSummary.field.hasDdosProtection',
  hasResponseCache: 'appliesToSummary.field.hasResponseCache',
  hasRateLimit: 'appliesToSummary.field.hasRateLimit',
  auth: 'appliesToSummary.field.auth',
  network: 'appliesToSummary.field.network',
  encryption: 'appliesToSummary.field.encryption',
  sourceType: 'appliesToSummary.field.sourceType',
  targetType: 'appliesToSummary.field.targetType',
  sourceTrust: 'appliesToSummary.field.sourceTrust',
  targetTrust: 'appliesToSummary.field.targetTrust',
  sourceManagedState: 'appliesToSummary.field.sourceManagedState',
  targetManagedState: 'appliesToSummary.field.targetManagedState',
  sourceUserTrust: 'appliesToSummary.field.sourceUserTrust',
  targetUserTrust: 'appliesToSummary.field.targetUserTrust',
  semantic: 'appliesToSummary.field.semantic',
  dataFlow: 'appliesToSummary.field.dataFlow',
  sourceIdentityProviderKind: 'appliesToSummary.field.sourceIdentityProviderKind',
  targetIdentityProviderKind: 'appliesToSummary.field.targetIdentityProviderKind',
  authProvider: 'appliesToSummary.field.authProvider',
  identityProviderKind: 'appliesToSummary.field.identityProviderKind',
  authProviderRole: 'appliesToSummary.field.authProviderRole',
  agency: 'appliesToSummary.field.agency',
  blastRadius: 'appliesToSummary.field.blastRadius',
  identityTier: 'appliesToSummary.field.identityTier',
  sourceSegment: 'appliesToSummary.field.sourceSegment',
  targetSegment: 'appliesToSummary.field.targetSegment',
  segmentRelation: 'appliesToSummary.field.segmentRelation',
  selfEnvironment: 'appliesToSummary.field.selfEnvironment',
  cohabitantType: 'appliesToSummary.field.cohabitantType',
  cohabitantEnvironment: 'appliesToSummary.field.cohabitantEnvironment',
  status: 'appliesToSummary.field.status',
  environment: 'appliesToSummary.field.environment',
  sensitiveData: 'appliesToSummary.field.sensitiveData',
  logCollection: 'panels.posture.field.logCollection',
  logRetention: 'panels.posture.field.logRetention',
  logReviewer: 'panels.posture.field.logReviewer',
  encryptionAtRest: 'panels.posture.field.encryptionAtRest',
  patchStatus: 'panels.posture.field.patchStatus',
  accountReview: 'panels.posture.field.accountReview',
  dnsRecordReview: 'panels.posture.field.dnsRecordReview',
  aiUsageReview: 'panels.posture.field.aiUsageReview',
  skillVetting: 'panels.posture.field.skillVetting',
  skillVersionPinning: 'panels.posture.field.skillVersionPinning',
  skillPermissionLimit: 'panels.posture.field.skillPermissionLimit',
  skillExternalContent: 'panels.posture.field.skillExternalContent',
  dependencyLockfile: 'panels.posture.field.dependencyLockfile',
  installScripts: 'panels.posture.field.installScripts',
  dependencyVetting: 'panels.posture.field.dependencyVetting',
  commandAllowScope: 'panels.posture.field.commandAllowScope',
  agentSandbox: 'panels.posture.field.agentSandbox',
  agentEgress: 'panels.posture.field.agentEgress',
  agentActionBudget: 'panels.posture.field.agentActionBudget',
  workloadPrivilegeLimit: 'panels.posture.field.workloadPrivilegeLimit',
  admissionCoverage: 'panels.posture.field.admissionCoverage',
  selectorControl: 'panels.posture.field.selectorControl',
  topicAccessScope: 'panels.posture.field.topicAccessScope',
  producerAuthentication: 'panels.posture.field.producerAuthentication',
  deadLetterProtection: 'panels.posture.field.deadLetterProtection',
  updateSigning: 'panels.posture.field.updateSigning',
  updateRollbackProtection: 'panels.posture.field.updateRollbackProtection',
  meteredCalls: 'panels.posture.field.meteredCalls',
  meteredCallLimit: 'panels.posture.field.meteredCallLimit',
  sensitiveBusinessFlow: 'panels.posture.field.sensitiveBusinessFlow',
  businessFlowProtection: 'panels.posture.field.businessFlowProtection',
  userAttributeWrite: 'panels.posture.field.userAttributeWrite',
  dataPermission: 'panels.posture.field.dataPermission',
  fileUpload: 'panels.posture.field.fileUpload',
  deserializesInput: 'panels.posture.field.deserializesInput',
  preAuthBuiltinRoutes: 'panels.posture.field.preAuthBuiltinRoutes',
  selfRegistration: 'panels.posture.field.selfRegistration',
  dataNecessity: 'panels.posture.field.dataNecessity',
  recordVolume: 'panels.posture.field.recordVolume',
};

/** フィールド名を日本語ラベルへ解決する。未収録キーは元のキー名をそのまま返す。 */
export function resolveFieldLabel(field: string, locale: Locale): string {
  const key = FIELD_LABEL_KEYS[field];
  return key ? translate(key, locale) : field;
}

/** boolean マップ（AttackSurfaceMatch）を `ラベル=value` の列挙文字列にする。 */
function formatBooleanMap(match: AttackSurfaceMatch, locale: Locale): string {
  return Object.entries(match)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => `${resolveFieldLabel(k, locale)}=${String(v)}`)
    .join('、');
}

/**
 * 配列値マップ（AgentAttributesMatch / EdgeWhen）を `ラベル=v1/v2` の列挙文字列にする。
 * 値がオブジェクト（エッジの `sourceSegment` 等）のときは `ラベル(中身)` と入れ子で書く。
 */
function formatArrayMap(match: EdgeWhenLike, locale: Locale, typeKeys: readonly string[] = []): string {
  return Object.entries(match)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => {
      if (!Array.isArray(v)) {
        return `${resolveFieldLabel(k, locale)}(${formatArrayMap(v as EdgeWhenLike, locale)})`;
      }
      const values = v as string[];
      const rendered = typeKeys.includes(k)
        ? values.map((t) => resolveTypeLabel(t, locale))
        : values;
      return `${resolveFieldLabel(k, locale)}=${rendered.join('/')}`;
    })
    .join('、');
}

const EDGE_WHEN_TYPE_KEYS = ['sourceType', 'targetType'];

function formatEdgeWhen(leaf: EdgeWhenLike, locale: Locale): string {
  return formatArrayMap(leaf, locale, EDGE_WHEN_TYPE_KEYS);
}

function summarizeConnection(
  appliesTo: Extract<AppliesTo, { kind: 'node' }>,
  locale: Locale,
): string {
  const conn = appliesTo.connection;
  const parts: string[] = [];

  if (!conn) {
    parts.push(translate('appliesToSummary.node.connection.default', locale));
  } else if (conn.required === false) {
    parts.push(translate('appliesToSummary.node.connection.intrinsic', locale));
  } else {
    const direction = conn.direction ?? 'any';
    if (direction === 'inbound') {
      parts.push(translate('appliesToSummary.node.connection.inbound', locale));
    } else if (direction === 'outbound') {
      parts.push(translate('appliesToSummary.node.connection.outbound', locale));
    } else {
      parts.push(translate('appliesToSummary.node.connection.default', locale));
    }
    if (conn.peerType) {
      parts.push(
        translate('appliesToSummary.node.connection.peerType', locale, {
          types: formatTypeList(conn.peerType, locale),
        }),
      );
    }
    if (conn.peerAttackSurface) {
      parts.push(
        translate('appliesToSummary.node.connection.peerAttackSurface', locale, {
          conditions: formatBooleanMap(conn.peerAttackSurface, locale),
        }),
      );
    }
  }

  return parts.join(translate('appliesToSummary.join.sentence', locale));
}

function summarizeNode(appliesTo: Extract<AppliesTo, { kind: 'node' }>, locale: Locale): string {
  const parts: string[] = [];

  if (appliesTo.nodeType) {
    parts.push(
      translate('appliesToSummary.node.target.single', locale, {
        type: resolveTypeLabel(appliesTo.nodeType, locale),
      }),
    );
  } else if (appliesTo.anyOf) {
    parts.push(
      translate('appliesToSummary.node.target.anyOf', locale, {
        types: formatTypeList(
          appliesTo.anyOf.map((leaf) => leaf.nodeType),
          locale,
        ),
      }),
    );
  }

  parts.push(summarizeConnection(appliesTo, locale));

  if (appliesTo.attackSurface) {
    parts.push(
      translate('appliesToSummary.node.attackSurface', locale, {
        conditions: formatBooleanMap(appliesTo.attackSurface, locale),
      }),
    );
  }

  if (appliesTo.agentAttributes) {
    parts.push(
      translate('appliesToSummary.node.agentAttributes', locale, {
        conditions: formatArrayMap(appliesTo.agentAttributes as unknown as EdgeWhenLike, locale),
      }),
    );
  }

  // アイデンティティ軸。どちらも発火を絞る条件なので 1 文にまとめる。
  // `conditions`（severity / description の段階分け）は発火可否を変えないため、
  // エッジ側と同じく発火条件の説明文には出さない。
  const identityAxes: EdgeWhenLike = {};
  if (appliesTo.identityProviderKind) {
    identityAxes.identityProviderKind = appliesTo.identityProviderKind;
  }
  if (appliesTo.authProviderRole) identityAxes.authProviderRole = appliesTo.authProviderRole;
  if (Object.keys(identityAxes).length > 0) {
    parts.push(
      translate('appliesToSummary.node.identityAxes', locale, {
        conditions: formatArrayMap(identityAxes, locale),
      }),
    );
  }

  if (appliesTo.segment) {
    parts.push(
      translate('appliesToSummary.node.segment', locale, {
        conditions: formatArrayMap(appliesTo.segment as unknown as EdgeWhenLike, locale),
      }),
    );
  }

  if (appliesTo.managementBoundary) {
    parts.push(
      translate('appliesToSummary.node.managementBoundary', locale, {
        conditions: formatArrayMap(appliesTo.managementBoundary as unknown as EdgeWhenLike, locale, ['cohabitantType']),
      }),
    );
  }

  if (appliesTo.posture) {
    parts.push(
      translate('appliesToSummary.node.posture', locale, {
        conditions: formatArrayMap(appliesTo.posture as unknown as EdgeWhenLike, locale),
      }),
    );
  }

  if (appliesTo.containsType) {
    parts.push(
      translate('appliesToSummary.node.containsType', locale, {
        types: formatTypeList(appliesTo.containsType, locale),
      }),
    );
  }

  return parts.join(translate('appliesToSummary.join.sentence', locale));
}

function summarizeEdge(appliesTo: Extract<AppliesTo, { kind: 'edge' }>, locale: Locale): string {
  if (appliesTo.when) {
    return translate('appliesToSummary.edge.when', locale, {
      conditions: formatEdgeWhen(appliesTo.when, locale),
    });
  }
  if (appliesTo.allOf) {
    return translate('appliesToSummary.edge.allOf', locale, {
      groups: appliesTo.allOf
        .map((leaf) => formatEdgeWhen(leaf, locale))
        .join(translate('appliesToSummary.join.allOf', locale)),
    });
  }
  if (appliesTo.anyOf) {
    return translate('appliesToSummary.edge.anyOf', locale, {
      groups: appliesTo.anyOf
        .map((leaf) => formatEdgeWhen(leaf, locale))
        .join(translate('appliesToSummary.join.anyOf', locale)),
    });
  }
  return '';
}

/** `appliesTo` を発火条件の説明文へ変換する。 */
export function summarizeAppliesTo(appliesTo: AppliesTo, locale: Locale): string {
  return appliesTo.kind === 'node' ? summarizeNode(appliesTo, locale) : summarizeEdge(appliesTo, locale);
}

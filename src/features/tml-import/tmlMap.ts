import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

/**
 * Threat Model Library の要素 → CyberRiskScape の型の対応表（`data/import-maps/tml.yaml`）を読む。
 * 型の知識はコードに置かず YAML に置く。
 */

const NodeTarget = z.string().regex(/^[A-Z][A-Za-z0-9_]*$/);
const BoundaryTarget = z.object({
  type: z.enum(['RECT', 'RECT_DASHED', 'ROUNDED', 'ROUNDED_DASHED']),
  trustLevel: z.enum(['Internal', 'Partner', 'Internet']).optional(),
  macroTrust: z.enum(['Public Area', 'Office Area', 'Security Zone']).optional(),
});

/** スキーマ v1.0.2 の authentication-method の列挙値。 */
export const TML_AUTH_METHODS = [
  'none',
  'password',
  'otp',
  'challenge_response',
  'public_key',
  'token',
  'biometrics',
  'sso',
  'social',
] as const;

const AuthMapping = z.object({
  method: z.enum(TML_AUTH_METHODS),
  auth: z.enum(['None', 'Password', 'ApiKey', 'Token', 'MFA', 'Passkey', 'Certificate']),
});

const ModelOverride = z.object({
  scopeTitle: z.string().min(1),
  elements: z
    .object({
      actors: z.record(z.string(), NodeTarget).default({}),
      components: z.record(z.string(), NodeTarget).default({}),
      data_stores: z.record(z.string(), NodeTarget).default({}),
    })
    .default({ actors: {}, components: {}, data_stores: {} }),
  zones: z.record(z.string(), BoundaryTarget).default({}),
  /** 要素の中に置くデータ資産（DOCUMENTS の型）。要素は `elements` と同じ種類・symbolic_name で引く。 */
  contains: z
    .object({
      actors: z.record(z.string(), z.array(NodeTarget)).default({}),
      components: z.record(z.string(), z.array(NodeTarget)).default({}),
      data_stores: z.record(z.string(), z.array(NodeTarget)).default({}),
    })
    .default({ actors: {}, components: {}, data_stores: {} }),
});

const TmlMapSchema = z.object({
  schemaVersion: z.literal(1),
  generic: z.object({
    actor: z.object({ node: NodeTarget }),
    component: z.object({ node: NodeTarget }),
    data_store: z.object({ node: NodeTarget }),
    zone: z.object({ boundary: BoundaryTarget }),
  }),
  authMethods: z.array(AuthMapping),
  models: z.array(ModelOverride).default([]),
});

export type TmlMap = z.infer<typeof TmlMapSchema>;
export type TmlBoundaryTarget = z.infer<typeof BoundaryTarget>;
export type TmlElementKind = 'actors' | 'components' | 'data_stores';

export function loadTmlMap(text: string): TmlMap {
  const parsed = TmlMapSchema.parse(parseYaml(text));
  const seen = new Set<string>();
  for (const m of parsed.models) {
    if (seen.has(m.scopeTitle)) throw new Error(`[tml-map] scopeTitle ${m.scopeTitle} が重複しています`);
    seen.add(m.scopeTitle);
  }
  return parsed;
}

/** 要素の型を引く。`exact` はモデル別の対応表に載っていたか（載っていなければ基本の型＋要確認）。 */
export function resolveTmlNode(
  map: TmlMap,
  scopeTitle: string,
  kind: TmlElementKind,
  symbolicName: string,
): { node: string; exact: boolean } {
  const override = map.models.find((m) => m.scopeTitle === scopeTitle)?.elements[kind][symbolicName];
  if (override) return { node: override, exact: true };
  const generic = { actors: map.generic.actor, components: map.generic.component, data_stores: map.generic.data_store }[kind];
  return { node: generic.node, exact: false };
}

/** 要素の中に置くデータ資産の型を引く（モデル別の対応表に書いたものだけ。無ければ空）。 */
export function resolveTmlContains(map: TmlMap, scopeTitle: string, kind: TmlElementKind, symbolicName: string): string[] {
  return map.models.find((m) => m.scopeTitle === scopeTitle)?.contains[kind][symbolicName] ?? [];
}

/** ゾーンの境界を引く。 */
export function resolveTmlZone(
  map: TmlMap,
  scopeTitle: string,
  symbolicName: string,
): { boundary: TmlBoundaryTarget; exact: boolean } {
  const override = map.models.find((m) => m.scopeTitle === scopeTitle)?.zones[symbolicName];
  if (override) return { boundary: override, exact: true };
  return { boundary: map.generic.zone.boundary, exact: false };
}

// ── 同梱データ（Vite の import.meta.glob で raw 文字列として取り込む。CLI ビルド・Vitest でも動く）──

const sources = import.meta.glob<string>('../../../data/import-maps/tml.yaml', {
  query: '?raw',
  import: 'default',
  eager: true,
});

export const BUNDLED_TML_MAP: TmlMap = loadTmlMap(
  Object.values(sources)[0] ??
    'schemaVersion: 1\ngeneric:\n  actor: { node: EXTERNAL_ENTITY }\n  component: { node: PROCESS }\n  data_store: { node: DATA_STORE }\n  zone: { boundary: { type: RECT, trustLevel: Internal } }\nauthMethods: []\nmodels: []\n',
);

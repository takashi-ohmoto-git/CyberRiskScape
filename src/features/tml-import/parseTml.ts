import { z } from 'zod';

/**
 * OWASP Threat Model Library（スキーマ v1.0.2）の JSON を読み、型を付ける。
 * 外部入力なので Zod で検証するが、取り込みの用途では緩く読む（未知のキーは無視・必須でない項目は optional・配列は無ければ空）。
 */

/** 入力の上限（外部入力の防御）。 */
export const TML_MAX_BYTES = 5 * 1024 * 1024;

const Name = z.string().min(1);
const Str = z.string().optional();
const Strs = z.array(z.string()).default([]);
const Typed = z.object({ type: z.string(), object: z.string() });
const Pair = z.object({ trust_zone_a: z.string(), trust_zone_b: z.string() });

const TmlZone = z.object({ symbolic_name: Name, title: Str, description: Str });
const TmlActor = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  type: Str,
  permissions: Str,
  trust_zone: Str,
});
const TmlComponent = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  parent_component: Str,
  trust_zone: Str,
  repo_link: Str,
});
const TmlDataStore = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  type: Str,
  vendor: Str,
  product: Str,
  trust_zone: Str,
});
const TmlDataSet = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  placements: z.array(z.object({ data_store: Str, encrypted: z.boolean().optional() })).default([]),
  data_sensitivity: Strs,
  access_control_methods: Strs,
  record_count: z.number().optional(),
});
const TmlDataFlow = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  source: Typed.optional(),
  destination: Typed.optional(),
  has_sensitive_data: z.boolean().optional(),
  encrypted: z.boolean().optional(),
});
const TmlTrustBoundary = z.object({
  trust_zone_a: z.string(),
  trust_zone_b: z.string(),
  access_control_methods: Strs,
  authentication_methods: Strs,
  access_token_expires: z.boolean().optional(),
  access_token_ttl: z.number().optional(),
  has_refresh_token: z.boolean().optional(),
  refresh_token_expires: z.boolean().optional(),
  refresh_token_ttl: z.number().optional(),
  can_user_logout: z.boolean().optional(),
  can_system_logout: z.boolean().optional(),
});
const TmlAssumption = z.object({ description: Str, topics: Strs, validity: Str });
const TmlPersona = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  is_person: z.boolean().optional(),
  skill_level: Str,
  access_level: Str,
  malicious_intent: z.boolean().optional(),
  applicability_to_org: Str,
});
const TmlThreat = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  components_affected: Strs,
  threat_persona: Str,
  event: Str,
  sources: Strs,
  attack_mechanisms: z.array(z.object({ capec_id: z.number(), capec_title: Str })).default([]),
  weaknesses: z.array(z.object({ cwe_id: z.number(), cwe_title: Str })).default([]),
});
const TmlControl = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  threats: Strs,
  trust_boundary: Pair.optional(),
  status: Str,
  priority: Str,
});
const TmlRisk = z.object({
  symbolic_name: Name,
  title: Str,
  description: Str,
  threats: Strs,
  likelihood: Str,
  impact: Str,
  impact_description: Str,
  score: z.number().optional(),
  level: Str,
});
const TmlDiagram = z.object({ title: Str, description: Str, link: Str, type: Str, source: Str });

const TmlModelSchema = z.object({
  version: Str,
  scope: z
    .object({
      title: Str,
      description: Str,
      business_criticality: Str,
      data_sensitivity: Strs,
      exposure: Str,
      tier: Str,
    })
    .default({ data_sensitivity: [] }),
  description: Str,
  frozen: z.boolean().optional(),
  released_at: Str,
  product_release_date: Str,
  release_docs_link: Str,
  reviewed_at: Str,
  repo_link: Str,
  diagrams: z.array(TmlDiagram).default([]),
  trust_zones: z.array(TmlZone).default([]),
  trust_boundaries: z.array(TmlTrustBoundary).default([]),
  actors: z.array(TmlActor).default([]),
  components: z.array(TmlComponent).default([]),
  data_stores: z.array(TmlDataStore).default([]),
  data_sets: z.array(TmlDataSet).default([]),
  data_flows: z.array(TmlDataFlow).default([]),
  assumptions: z.array(TmlAssumption).default([]),
  threat_personas: z.array(TmlPersona).default([]),
  threats: z.array(TmlThreat).default([]),
  controls: z.array(TmlControl).default([]),
  risks: z.array(TmlRisk).default([]),
  extensions: z.record(z.string(), z.unknown()).optional(),
});

export type TmlModel = z.infer<typeof TmlModelSchema>;
export type TmlDataFlowRecord = z.infer<typeof TmlDataFlow>;
export type TmlTrustBoundaryRecord = z.infer<typeof TmlTrustBoundary>;

export type ParseTmlResult = { ok: true; model: TmlModel } | { ok: false; error: 'parse' | 'notTml' };

export function parseTml(text: string): ParseTmlResult {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return { ok: false, error: 'parse' };
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { ok: false, error: 'notTml' };
  const o = raw as Record<string, unknown>;
  if (!Array.isArray(o.trust_zones) || !Array.isArray(o.components) || !Array.isArray(o.data_flows)) {
    return { ok: false, error: 'notTml' };
  }
  const parsed = TmlModelSchema.safeParse(raw);
  return parsed.success ? { ok: true, model: parsed.data } : { ok: false, error: 'notTml' };
}

import type {
  AuthType,
  ControlStatusState,
  ControlStatusValue,
  DiagramAnnotation,
  DiagramBoundary,
  DiagramEdge,
  DiagramNode,
  EncryptionType,
  LayerData,
  LayerKey,
  ManualThreat,
  ProjectMeta,
  Severity,
} from '../../core/model/types';
import { EMPTY_LAYER, EMPTY_PROJECT_META } from '../../core/model/types';
import { MACRO_TRUST_TO_TRUST_LEVEL } from '../../core/constants/boundaryTypes';
import { getNodeDimensions } from '../../core/canvas/nodeGeometry';
import { getComponentRegistry } from '../../component-library/defaultRegistry';
import { getLocale, translate, type TranslationKey } from '../../i18n';
import { serializeProject } from '../persistence/serialize';
import type { PersistedProject } from '../persistence/schema';
import { bottomOf, estimateHeight } from '../tm7-import/tm7ToProject';
import { parseTml, TML_MAX_BYTES, type TmlModel } from './parseTml';
import { BUNDLED_TML_MAP, resolveTmlContains, resolveTmlNode, resolveTmlZone, type TmlElementKind, type TmlMap } from './tmlMap';

/**
 * OWASP Threat Model Library（スキーマ v1.0.2）の JSON → CyberRiskScape のプロジェクト。
 * 移行が目的なので情報を落とさない（docs/decisions.md §4、tm7 の取り込みと同じ方針）。
 *
 * - 全部 L1 に入れる。座標が無いので、ゾーンを左から右へ・ゾーンの中は格子で決定的に並べる
 * - ID は symbolic_name から決める（処理順に依存しない）
 * - 型は対応表（data/import-maps/tml.yaml）で寄せ、無ければ基本の型＋要確認。題名や説明から推測しない
 * - 脅威：手動脅威（元の項目は `importedFrom.fields`）＋対策の実装状況。脅威の判定はしない
 */

export const TML_PRODUCT = 'OWASP Threat Model Library';

export interface TmlReviewItem {
  layer: LayerKey;
  /** 画面に出す要素の名前。 */
  label: string;
  reason: 'unmappedType' | 'unmappedZone' | 'danglingFlow';
}

export interface TmlImportSummary {
  nodes: number;
  edges: number;
  boundaries: number;
  annotations: number;
  threats: number;
  controlStatuses: number;
  review: TmlReviewItem[];
}

export type TmlImportResult =
  | { ok: true; project: PersistedProject; summary: TmlImportSummary }
  | { ok: false; error: string };

export interface TmlImportOptions {
  /** 日時の無い記録に使う取り込み時刻（epoch ms）。テストで固定する。 */
  now?: number;
  map?: TmlMap;
}

type T = (key: TranslationKey, params?: Record<string, string | number>) => string;

const LAYER: LayerKey = 'L1';
const WIDE_NOTE_WIDTH = 520;

/** 配置（px）。ノードは最大 128x112。格子のセルはノードが重ならない余白を取る。 */
const CELL_W = 200;
const CELL_H = 160;
const ZONE_PAD = 40;
const ZONE_TOP = 48;
const ZONE_GAP = 80;
const COLS = 3;

const KIND_ORDER: TmlElementKind[] = ['actors', 'components', 'data_stores'];

const LEVEL_TO_SEVERITY: Record<string, Severity> = {
  very_low: 'Low',
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  very_high: 'Critical',
  critical: 'Critical',
};
const SEVERITY_RANK: Record<Severity, number> = { Low: 0, Medium: 1, High: 2, Critical: 3 };

/** `key = value / key = value`。値が無いものは省く。配列は ',' で連結。 */
function kv(pairs: [string, unknown][]): string {
  return pairs
    .flatMap(([k, v]) => {
      const s = Array.isArray(v) ? v.join(',') : v === undefined || v === null ? '' : String(v);
      return s === '' ? [] : [`${k} = ${s}`];
    })
    .join(' / ');
}

/** data_flows の source / destination の type の揺れ（'data-store'・'#/$defs/actor' 等）を末尾の語で判定する。 */
function endpointKind(type: string): TmlElementKind | undefined {
  const tail = (type.split('/').pop() ?? '').toLowerCase().replace(/[-\s]/g, '_');
  if (tail.endsWith('actor')) return 'actors';
  if (tail.endsWith('store')) return 'data_stores';
  if (tail.endsWith('component')) return 'components';
  return undefined;
}

function parseTime(s: string | undefined, fallback: number): number {
  if (!s) return fallback;
  const t = Date.parse(s);
  return Number.isFinite(t) && t > 0 ? t : fallback;
}

export function tmlToProject(text: string, options: TmlImportOptions = {}): TmlImportResult {
  const locale = getLocale();
  const t: T = (key, params) => translate(key, locale, params);
  if (text.length > TML_MAX_BYTES) return { ok: false, error: t('tml.error.tooLarge') };
  const parsed = parseTml(text);
  if (!parsed.ok) return { ok: false, error: t(parsed.error === 'parse' ? 'tml.error.parse' : 'tml.error.notTml') };
  return convert(parsed.model, options.map ?? BUNDLED_TML_MAP, options.now ?? Date.now(), t);
}

interface PlacedNode {
  node: DiagramNode;
  zone?: string;
}

function convert(model: TmlModel, map: TmlMap, now: number, t: T): TmlImportResult {
  const scopeTitle = model.scope.title ?? '';
  const review: TmlReviewItem[] = [];
  const zoneNames = new Set(model.trust_zones.map((z) => z.symbolic_name));
  const usedIds = new Set<string>();
  const uniqueId = (prefix: string, name: string): string => {
    let id = `${prefix}${name}`;
    for (let i = 2; usedIds.has(id); i += 1) id = `${prefix}${name}-${i}`;
    usedIds.add(id);
    return id;
  };

  // ── データセットをデータストアの説明へ ──
  const storeNames = new Set(model.data_stores.map((s) => s.symbolic_name));
  const storeDatasets = new Map<string, string[]>();
  const unplacedDatasets: string[] = [];
  for (const ds of model.data_sets) {
    const attrs = kv([
      ['data_sensitivity', ds.data_sensitivity],
      ['access_control_methods', ds.access_control_methods],
      ['record_count', ds.record_count],
    ]);
    let placed = false;
    for (const p of ds.placements) {
      if (!p.data_store || !storeNames.has(p.data_store)) continue;
      placed = true;
      const line = t('tml.desc.dataset', {
        title: ds.title ?? ds.symbolic_name,
        list: [attrs, kv([['encrypted', p.encrypted]])].filter((s) => s !== '').join(' / '),
      });
      storeDatasets.set(p.data_store, [...(storeDatasets.get(p.data_store) ?? []), line]);
    }
    if (!placed) {
      unplacedDatasets.push(
        [`${ds.title ?? ds.symbolic_name} (${ds.symbolic_name}) ${attrs}`.trim(), ds.description ?? '']
          .filter((s) => s !== '')
          .join('\n  '),
      );
    }
  }

  // ── ノード ──
  const reviewNote = (label: string, nodeType: string, exact: boolean, lines: string[]) => {
    if (exact) return;
    lines.push(t('tml.desc.review', { type: nodeType }));
    review.push({ layer: LAYER, label, reason: 'unmappedType' });
  };
  const placed: PlacedNode[] = [];
  const idByKind: Record<TmlElementKind, Map<string, { id: string; zone?: string }>> = {
    actors: new Map(),
    components: new Map(),
    data_stores: new Map(),
  };
  const prefix: Record<TmlElementKind, string> = { actors: 'tml-actor-', components: 'tml-component-', data_stores: 'tml-store-' };
  const kindLabel: Record<TmlElementKind, string> = { actors: 'actor', components: 'component', data_stores: 'data store' };

  const addNode = (
    kind: TmlElementKind,
    e: { symbolic_name: string; title?: string; description?: string; trust_zone?: string },
    extra: string[],
  ) => {
    const name = e.symbolic_name;
    const label = e.title || name;
    const { node: nodeType, exact } = resolveTmlNode(map, scopeTitle, kind, name);
    const id = uniqueId(prefix[kind], name);
    const lines = [...(e.description ? [e.description] : []), t('tml.desc.kind', { kind: kindLabel[kind], name }), ...extra];
    reviewNote(label, nodeType, exact, lines);
    const node: DiagramNode = { id, type: nodeType, x: 0, y: 0, label, description: lines.join('\n') };
    const zone = e.trust_zone && zoneNames.has(e.trust_zone) ? e.trust_zone : undefined;
    idByKind[kind].set(name, { id, zone });
    placed.push({ node, zone });
  };
  for (const a of model.actors) {
    const attrs = kv([['type', a.type], ['permissions', a.permissions]]);
    addNode('actors', a, attrs ? [t('tml.desc.attributes', { list: attrs })] : []);
  }
  for (const c of model.components) {
    const attrs = kv([['parent_component', c.parent_component], ['repo_link', c.repo_link]]);
    addNode('components', c, attrs ? [t('tml.desc.attributes', { list: attrs })] : []);
  }
  for (const s of model.data_stores) {
    const attrs = kv([['type', s.type], ['vendor', s.vendor], ['product', s.product]]);
    addNode('data_stores', s, [...(attrs ? [t('tml.desc.attributes', { list: attrs })] : []), ...(storeDatasets.get(s.symbolic_name) ?? [])]);
  }

  // ── 配置：ゾーンを左から右へ。ゾーンの中は actor → component → data_store の順に 3 列の格子 ──
  const kindRank = (n: DiagramNode): number => KIND_ORDER.findIndex((k) => n.id.startsWith(prefix[k]));
  const boundaries: DiagramBoundary[] = [];
  const nodes: DiagramNode[] = [];
  const centered = (n: DiagramNode, cellX: number, cellY: number): DiagramNode => {
    const d = getNodeDimensions(n);
    return { ...n, x: Math.round(cellX + (CELL_W - d.w) / 2), y: Math.round(cellY + (CELL_H - d.h) / 2) };
  };
  const annotationsStack: { id: string; text: string }[] = [];
  let zoneX = 0;
  for (const z of model.trust_zones) {
    const members = placed.filter((p) => p.zone === z.symbolic_name).sort((a, b) => kindRank(a.node) - kindRank(b.node));
    const cols = Math.max(1, Math.min(COLS, members.length));
    const rows = Math.max(1, Math.ceil(members.length / COLS));
    members.forEach((m, i) => {
      nodes.push(centered(m.node, zoneX + ZONE_PAD + (i % COLS) * CELL_W, ZONE_TOP + Math.floor(i / COLS) * CELL_H));
    });
    const { boundary: b, exact } = resolveTmlZone(map, scopeTitle, z.symbolic_name);
    const label = z.title || z.symbolic_name;
    boundaries.push({
      id: uniqueId('tml-zone-', z.symbolic_name),
      type: b.type,
      x: zoneX,
      y: 0,
      width: cols * CELL_W + ZONE_PAD * 2,
      height: ZONE_TOP + rows * CELL_H + ZONE_PAD,
      trustLevel: b.macroTrust ? MACRO_TRUST_TO_TRUST_LEVEL[b.macroTrust] : (b.trustLevel ?? 'Internal'),
      ...(b.macroTrust ? { macroTrust: b.macroTrust } : {}),
      label: label.slice(0, 64),
    });
    // 境界は説明の欄を持たないため、ゾーンの説明と型の確認の印は注釈に残す。
    const lines = [t('tml.annotation.zone', { title: label, name: z.symbolic_name }), ...(z.description ? [z.description] : [])];
    if (!exact) {
      lines.push(t('tml.desc.reviewZone', { type: b.type }));
      review.push({ layer: LAYER, label, reason: 'unmappedZone' });
    }
    if (z.description || !exact) annotationsStack.push({ id: `tml-zone-${z.symbolic_name}-note`, text: lines.join('\n') });
    zoneX += cols * CELL_W + ZONE_PAD * 2 + ZONE_GAP;
  }
  // ゾーンが無い・未知の要素は図の左の外に縦に並べる。
  placed
    .filter((p) => p.zone === undefined)
    .sort((a, b) => kindRank(a.node) - kindRank(b.node))
    .forEach((p, i) => nodes.push(centered(p.node, -(CELL_W + ZONE_GAP), i * CELL_H)));

  // 対応表に書いたデータ資産を、要素の中に置く（内包。位置は親と同じ）。
  const registry = getComponentRegistry(getLocale());
  for (const kind of KIND_ORDER) {
    for (const [name, { id }] of idByKind[kind]) {
      const parent = nodes.find((n) => n.id === id);
      if (!parent) continue;
      for (const docType of resolveTmlContains(map, scopeTitle, kind, name)) {
        nodes.push({
          id: `${id}-in-${docType.toLowerCase().replace(/_/g, '-')}`,
          type: docType,
          x: parent.x,
          y: parent.y,
          parentId: id,
          label: registry.get(docType)?.label ?? docType,
          description: t('tml.desc.contained'),
        });
      }
    }
  }

  // ── 線 ──
  const edges: DiagramEdge[] = [];
  const zoneOf = (n: { zone?: string } | undefined) => n?.zone;
  const pairMatches = (b: { trust_zone_a: string; trust_zone_b: string }, x?: string, y?: string) =>
    x !== undefined && y !== undefined && ((b.trust_zone_a === x && b.trust_zone_b === y) || (b.trust_zone_a === y && b.trust_zone_b === x));
  const authOrder = map.authMethods.map((m) => m.method as string);
  for (const f of model.data_flows) {
    const label = f.title || f.symbolic_name;
    const find = (ep: { type: string; object: string } | undefined) => {
      const kind = ep ? endpointKind(ep.type) : undefined;
      return ep && kind ? idByKind[kind].get(ep.object) : undefined;
    };
    const src = find(f.source);
    const dst = find(f.destination);
    if (!src || !dst) {
      annotationsStack.push({
        id: `tml-flow-${f.symbolic_name}-note`,
        text: [
          t('tml.annotation.danglingFlow', { name: label, symbolic: f.symbolic_name }),
          kv([
            ['source', f.source ? `${f.source.type}:${f.source.object}` : ''],
            ['destination', f.destination ? `${f.destination.type}:${f.destination.object}` : ''],
          ]),
          ...(f.description ? [f.description] : []),
        ]
          .filter((s) => s !== '')
          .join('\n'),
      });
      review.push({ layer: LAYER, label, reason: 'danglingFlow' });
      continue;
    }
    const zs = zoneOf(src);
    const zd = zoneOf(dst);
    const matching = model.trust_boundaries.filter((b) => pairMatches(b, zs, zd));
    const methods = matching.flatMap((b) => b.authentication_methods);
    const first = authOrder.find((m) => methods.includes(m));
    const auth: AuthType = map.authMethods.find((m) => m.method === first)?.auth ?? 'None';
    const encryption: EncryptionType = f.encrypted === true ? 'TLS' : 'Plain';
    const desc = [
      ...(f.description ? [f.description] : []),
      t('tml.desc.attributes', { list: kv([['has_sensitive_data', f.has_sensitive_data], ['encrypted', f.encrypted]]) }),
    ];
    if (matching.length > 0) {
      desc.push(
        t('tml.desc.flowAuth', {
          authn: matching.flatMap((b) => b.authentication_methods).join(',') || '-',
          authz: matching.flatMap((b) => b.access_control_methods).join(',') || '-',
        }),
      );
    }
    if (label.length > 80) desc.unshift(t('tml.desc.fullName', { name: label }));
    edges.push({
      id: uniqueId('tml-flow-', f.symbolic_name),
      source: src.id,
      target: dst.id,
      auth,
      network: zs !== undefined && zs === zd ? 'VPC' : 'Internet',
      encryption,
      dataFlow: 'outbound',
      ...(label ? { dataFlowName: label.slice(0, 80) } : {}),
      description: desc.join('\n'),
    });
  }

  // ── 脅威 → 手動脅威＋対策の実装状況 ──
  const manualThreats: ManualThreat[] = [];
  const controlStatuses: Record<string, ControlStatusState> = {};
  const baseTime = parseTime(model.reviewed_at ?? model.released_at, now);
  const lookupNode = (name: string) =>
    idByKind.components.get(name)?.id ?? idByKind.data_stores.get(name)?.id ?? idByKind.actors.get(name)?.id;
  for (const th of model.threats) {
    const id = `tml-threat-${th.symbolic_name}`;
    const risks = model.risks.filter((r) => r.threats.includes(th.symbolic_name));
    const controls = model.controls.filter((c) => c.threats.includes(th.symbolic_name));
    const sevs = risks.flatMap((r) => (LEVEL_TO_SEVERITY[r.level ?? ''] ? [LEVEL_TO_SEVERITY[r.level ?? '']] : []));
    const severity: Severity = sevs.length > 0 ? sevs.reduce((a, b) => (SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a)) : 'Medium';
    const nodeId = th.components_affected.map(lookupNode).find((x) => x !== undefined);
    const title = th.title || th.symbolic_name;
    const fields: Record<string, string> = {};
    const put = (k: string, v: string) => {
      if (v !== '') fields[k] = v.slice(0, 8000);
    };
    put('threat_persona', th.threat_persona ?? '');
    put('event', th.event ?? '');
    put('sources', th.sources.join(', '));
    put('components_affected', th.components_affected.join(', '));
    put('attack_mechanisms', th.attack_mechanisms.map((a) => `CAPEC-${a.capec_id}${a.capec_title ? ` ${a.capec_title}` : ''}`).join('; '));
    put('weaknesses', th.weaknesses.map((w) => `CWE-${w.cwe_id}${w.cwe_title ? ` ${w.cwe_title}` : ''}`).join('; '));
    put(
      'risks',
      risks.map((r) => `${r.symbolic_name} (${kv([['likelihood', r.likelihood], ['impact', r.impact], ['score', r.score], ['level', r.level]]).replace(/ = /g, '=').replace(/ \/ /g, ', ')})`).join('; '),
    );
    put('controls', controls.map((c) => `${c.symbolic_name}=${c.status ?? ''}/${c.priority ?? ''}`).join('; '));
    manualThreats.push({
      id,
      framework: 'STRIDE',
      ...(nodeId ? { nodeId } : {}),
      category: title.slice(0, 200),
      severity,
      description: (th.description || th.event || title).slice(0, 4000),
      importedFrom: { product: TML_PRODUCT, externalId: th.symbolic_name, fields },
    });
    if (controls.length > 0) {
      const status: ControlStatusValue = controls.every((c) => c.status === 'active')
        ? 'implemented'
        : controls.every((c) => c.status === 'wont_do')
          ? 'rejected'
          : 'required';
      controlStatuses[id] = {
        status,
        note: controls.map((c) => `${c.title || c.symbolic_name}（${c.status ?? ''} / ${c.priority ?? ''}）`).join(', ').slice(0, 2000),
        at: baseTime,
      };
    }
  }

  // ── projectMeta ──
  const purposeFull = model.scope.description ?? '';
  const assumptionsFull = model.assumptions
    .map((a) => `[${a.validity ?? ''}] ${a.description ?? ''}${a.topics.length > 0 ? `（${a.topics.join(', ')}）` : ''}`)
    .join('\n');
  const projectMeta: ProjectMeta = {
    ...EMPTY_PROJECT_META,
    name: scopeTitle.slice(0, 200),
    purpose: purposeFull.slice(0, 2000),
    assumptions: assumptionsFull.slice(0, 4000),
  };

  // ── 図の下に残す注釈（情報を落とさない） ──
  const add = (id: string, header: TranslationKey, lines: string[]) => {
    const body = lines.filter((s) => s !== '');
    if (body.length > 0) annotationsStack.push({ id, text: [t(header), ...body].join('\n') });
  };
  add('tml-scope', 'tml.annotation.scope', [
    kv([
      ['title', scopeTitle],
      ['version', model.version],
      ['business_criticality', model.scope.business_criticality],
      ['data_sensitivity', model.scope.data_sensitivity],
      ['exposure', model.scope.exposure],
      ['tier', model.scope.tier],
      ['frozen', model.frozen],
      ['released_at', model.released_at],
      ['product_release_date', model.product_release_date],
      ['reviewed_at', model.reviewed_at],
      ['repo_link', model.repo_link],
      ['release_docs_link', model.release_docs_link],
    ]),
  ]);
  add('tml-description', 'tml.annotation.description', [model.description ?? '']);
  if (purposeFull.length > 2000) add('tml-purpose', 'tml.annotation.purpose', [purposeFull]);
  if (assumptionsFull.length > 4000) add('tml-assumptions', 'tml.annotation.assumptions', [assumptionsFull]);
  add(
    'tml-boundaries',
    'tml.annotation.boundaries',
    model.trust_boundaries.map((b) =>
      kv([
        ['trust_zone_a', b.trust_zone_a],
        ['trust_zone_b', b.trust_zone_b],
        ['authentication_methods', b.authentication_methods],
        ['access_control_methods', b.access_control_methods],
        ['access_token_expires', b.access_token_expires],
        ['access_token_ttl', b.access_token_ttl],
        ['has_refresh_token', b.has_refresh_token],
        ['refresh_token_expires', b.refresh_token_expires],
        ['refresh_token_ttl', b.refresh_token_ttl],
        ['can_user_logout', b.can_user_logout],
        ['can_system_logout', b.can_system_logout],
      ]),
    ),
  );
  add(
    'tml-personas',
    'tml.annotation.personas',
    model.threat_personas.flatMap((p) => [
      `${p.title ?? p.symbolic_name} (${p.symbolic_name}) ${kv([
        ['is_person', p.is_person],
        ['skill_level', p.skill_level],
        ['access_level', p.access_level],
        ['malicious_intent', p.malicious_intent],
        ['applicability_to_org', p.applicability_to_org],
      ])}`.trim(),
      ...(p.description ? [`  ${p.description}`] : []),
    ]),
  );
  add(
    'tml-risks',
    'tml.annotation.risks',
    model.risks.flatMap((r) => [
      `${r.title ?? r.symbolic_name} (${r.symbolic_name}) ${kv([
        ['threats', r.threats],
        ['likelihood', r.likelihood],
        ['impact', r.impact],
        ['score', r.score],
        ['level', r.level],
      ])}`.trim(),
      ...(r.description ? [`  ${r.description}`] : []),
      ...(r.impact_description ? [`  impact_description: ${r.impact_description}`] : []),
    ]),
  );
  add(
    'tml-controls',
    'tml.annotation.controls',
    model.controls.flatMap((c) => [
      `${c.title ?? c.symbolic_name} (${c.symbolic_name}) ${kv([
        ['threats', c.threats],
        ['status', c.status],
        ['priority', c.priority],
        ['trust_boundary', c.trust_boundary ? `${c.trust_boundary.trust_zone_a}<->${c.trust_boundary.trust_zone_b}` : ''],
      ])}`.trim(),
      ...(c.description ? [`  ${c.description}`] : []),
    ]),
  );
  add('tml-datasets', 'tml.annotation.unplacedDatasets', unplacedDatasets);
  model.diagrams.forEach((d, i) =>
    add(`tml-diagram-${i + 1}`, 'tml.annotation.diagram', [
      kv([['title', d.title], ['type', d.type], ['link', d.link]]),
      d.description ?? '',
      d.source ?? '',
    ]),
  );
  if (model.extensions && Object.keys(model.extensions).length > 0) {
    add('tml-extensions', 'tml.annotation.extensions', [JSON.stringify(model.extensions, null, 2)]);
  }

  // 図に重ならないよう、図の下に縦に並べる。
  const annotations: DiagramAnnotation[] = [];
  const left = Math.min(0, ...nodes.map((n) => n.x), ...boundaries.map((b) => b.x));
  let y = bottomOf(nodes, boundaries, annotations) + 40;
  for (const a of annotationsStack) {
    annotations.push({ id: a.id, kind: 'label', x: left, y, width: WIDE_NOTE_WIDTH, text: a.text });
    y += estimateHeight(a.text, WIDE_NOTE_WIDTH) + 24;
  }

  const layer: LayerData = {
    nodes: nodes.map((n, i) => ({ ...n, seq: i + 1 })),
    edges: edges.map((e, i) => ({ ...e, seq: i + 1 })),
    boundaries: boundaries.map((b, i) => ({ ...b, seq: i + 1 })),
    annotations,
  };
  const keys: LayerKey[] = ['L0', 'L1', 'L2', 'L3', 'PQC'];
  const finalLayers = Object.fromEntries(keys.map((k) => [k, k === LAYER ? layer : EMPTY_LAYER])) as Record<LayerKey, LayerData>;
  const idCounters = Object.fromEntries(
    keys.map((k) => [k, { node: finalLayers[k].nodes.length, edge: finalLayers[k].edges.length, boundary: finalLayers[k].boundaries.length }]),
  ) as Record<LayerKey, { node: number; edge: number; boundary: number }>;
  const manual: Record<LayerKey, ManualThreat[]> = { L0: [], L1: manualThreats, L2: [], L3: [], PQC: [] };

  const project = serializeProject({
    layers: finalLayers,
    activeLayer: LAYER,
    activeFramework: 'ALL',
    idCounters,
    projectMeta,
    manualThreats: manual,
    controlStatuses,
  });

  return {
    ok: true,
    project,
    summary: {
      nodes: nodes.length,
      edges: edges.length,
      boundaries: boundaries.length,
      annotations: annotations.length,
      threats: manualThreats.length,
      controlStatuses: Object.keys(controlStatuses).length,
      review,
    },
  };
}

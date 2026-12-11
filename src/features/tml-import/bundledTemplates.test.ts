import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { PersistedProjectSchema } from '../persistence/schema';
import { BUNDLED_TML_MAP } from './tmlMap';
import { TML_PRODUCT } from './tmlToProject';

/**
 * 同梱のテンプレート（OWASP Threat Model Library の公開モデルを `import-tml` で変換したもの。`guide/templates/owasp-tml-*.json`）と
 * 対応表（`data/import-maps/tml.yaml` の `models`）の整合。
 */

const TEMPLATES = [
  'husky-ai',
  'hashicorp-vault',
  'kata-containers',
  'devarmor-jira-integration',
  'ephemeral-browser-isolation',
  'cryptocurrency-wallet',
] as const;

const read = (name: string, lng: string) =>
  PersistedProjectSchema.parse(
    JSON.parse(readFileSync(new URL(`../../../guide/templates/owasp-tml-${name}.${lng}.json`, import.meta.url), 'utf-8')),
  );

describe.each(TEMPLATES)('同梱テンプレート owasp-tml-%s', (name) => {
  it.each(['ja', 'en'])('%s: 保存形式に適合し、取り込んだ脅威を持つ', (lng) => {
    const p = read(name, lng);
    const threats = p.manualThreats?.L1 ?? [];
    expect(p.layers!.L1.nodes.length).toBeGreaterThan(0);
    expect(threats.length).toBeGreaterThan(0);
    for (const t of threats) expect(t.importedFrom?.product).toBe(TML_PRODUCT);
  });

  it('対応表に書いた要素とゾーンが図にあり、指定の型になっている', () => {
    const p = read(name, 'ja');
    const model = BUNDLED_TML_MAP.models.find((m) => m.scopeTitle === p.projectMeta?.name);
    expect(model).toBeDefined();
    if (!model) return;
    const typeOf = new Map(p.layers!.L1.nodes.map((n) => [n.id, n.type]));
    const expected = [
      ...Object.entries(model.elements.actors).map(([s, t]) => [`tml-actor-${s}`, t]),
      ...Object.entries(model.elements.components).map(([s, t]) => [`tml-component-${s}`, t]),
      ...Object.entries(model.elements.data_stores).map(([s, t]) => [`tml-store-${s}`, t]),
    ];
    expect(expected.filter(([id, type]) => typeOf.get(id) !== type)).toEqual([]);
    const prefix = { actors: 'tml-actor-', components: 'tml-component-', data_stores: 'tml-store-' } as const;
    const missing: string[] = [];
    for (const kind of ['actors', 'components', 'data_stores'] as const) {
      for (const [s, docs] of Object.entries(model.contains[kind])) {
        for (const d of docs) {
          if (!p.layers!.L1.nodes.some((n) => n.parentId === `${prefix[kind]}${s}` && n.type === d)) missing.push(`${s}/${d}`);
        }
      }
    }
    expect(missing).toEqual([]);
    const boundaryIds = new Set(p.layers!.L1.boundaries.map((b) => b.id));
    expect(Object.keys(model.zones).filter((z) => !boundaryIds.has(`tml-zone-${z}`))).toEqual([]);
  });
});

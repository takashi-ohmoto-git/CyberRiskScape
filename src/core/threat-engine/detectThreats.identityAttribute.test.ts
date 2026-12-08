import { describe, expect, it } from 'vitest';
import { detectThreats } from './detectThreats';
import type { DiagramNode } from '../model/types';
import { componentRegistry } from '../../component-library/defaultRegistry';
import { BUNDLED_THREAT_LIBRARY } from '../../threat-library/loader/bundledLibrary';

/**
 * IdP の運用状況 identityAttribute（userAttributeWrite：利用者による属性の書き換え）の宣言と、
 * 利用者が書き換えられる属性を本人特定・認可の鍵に使うルールの発火確認（2026-12-08）。
 */

const fire = (id: string, nodes: DiagramNode[]) => {
  const rule = BUNDLED_THREAT_LIBRARY.rules.find((r) => r.id === id);
  expect(rule).toBeDefined();
  return detectThreats({ nodes, edges: [], framework: 'ALL', rules: [rule!] });
};

const node = (id: string, type: DiagramNode['type'], extra: Partial<DiagramNode> = {}): DiagramNode => ({
  id,
  type,
  x: 0,
  y: 0,
  ...extra,
});

describe('component registry の宣言', () => {
  it('IDENTITY_PROVIDER は userAttributeWrite を持ち、DIRECTORY は持たない', () => {
    expect(componentRegistry.acceptsPostureField('IDENTITY_PROVIDER', 'userAttributeWrite')).toBe(true);
    expect(componentRegistry.acceptsPostureField('DIRECTORY', 'userAttributeWrite')).toBe(false);
  });
});

describe('identity-idp-user-writable-identity-attribute-001', () => {
  const id = 'identity-idp-user-writable-identity-attribute-001';

  it('userAttributeWrite 未入力（線なし） → 発火し、仮定の印（posture）が付く', () => {
    const r = fire(id, [node('idp', 'IDENTITY_PROVIDER')]);
    expect(r).toHaveLength(1);
    expect(r[0].canonicalId).toBe('user-writable-identity-attribute');
    expect(r[0].assumptionFlags).toEqual(['posture']);
  });

  it("userAttributeWrite が 'Open' → 発火し、仮定の印は付かない", () => {
    const r = fire(id, [node('idp', 'IDENTITY_PROVIDER', { posture: { userAttributeWrite: 'Open' } })]);
    expect(r).toHaveLength(1);
    expect(r[0].assumptionFlags ?? []).toEqual([]);
  });

  it("userAttributeWrite が 'Restricted' → 発火しない", () => {
    const n = node('idp', 'IDENTITY_PROVIDER', { posture: { userAttributeWrite: 'Restricted' } });
    expect(fire(id, [n])).toHaveLength(0);
  });

  it('DIRECTORY → 発火しない', () => {
    expect(fire(id, [node('d', 'DIRECTORY')])).toHaveLength(0);
  });
});

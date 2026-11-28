import { describe, expect, it } from 'vitest';
import { detectThreats } from './detectThreats';
import type { DiagramBoundary, DiagramEdge, DiagramNode } from '../model/types';
import { BUNDLED_THREAT_LIBRARY } from '../../threat-library/loader/bundledLibrary';

/**
 * 攻撃経路の入口の高価値の面（docs の攻撃経路分析の設計メモ §14）の穴埋め 6 ルールの発火確認。
 * 競合状態・型の混同・符号化と正規化の境界のずれ・認証前の組み込みルート・
 * 機械が読める説明書の露出・応答の違いによる存在の確認。
 * いずれも属性が未入力でも発火する（大方針「未入力＝悪い値」）。
 * 自己登録のルールだけは明示宣言（selfRegistration: Yes）時のみ発火する（2026-11-28 ユーザー承認の例外）。
 * 外から届く検証環境のルールは、区画の環境を Development／Staging と入力したときだけ発火する（同日承認の例外）。
 */

const fire = (id: string, nodes: DiagramNode[], edges: DiagramEdge[]) => {
  const rule = BUNDLED_THREAT_LIBRARY.rules.find((r) => r.id === id);
  expect(rule).toBeDefined();
  return detectThreats({ nodes, edges, framework: 'ALL', rules: [rule!] });
};

const node = (id: string, type: DiagramNode['type'], extra: Partial<DiagramNode> = {}): DiagramNode => ({
  id,
  type,
  x: 0,
  y: 0,
  ...extra,
});
const edge = (source: string, target: string): DiagramEdge => ({
  id: `${source}-${target}`,
  source,
  target,
  network: 'Internet',
  encryption: 'TLS',
  auth: 'Token',
});

const appRules = [
  ['api-race-condition-toctou-001', 'request-race-condition'],
  ['api-parameter-type-confusion-001', 'parameter-type-confusion'],
  ['api-input-canonicalization-mismatch-001', 'input-canonicalization-mismatch'],
] as const;

describe.each(appRules)('%s', (id, canonicalId) => {
  it.each(['BACKEND_API', 'FRONT_END_SERVER'] as const)('属性が未入力の %s が要求を受ける → 発火する', (type) => {
    const r = fire(id, [node('u', 'PC'), node('a', type)], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].canonicalId).toBe(canonicalId);
  });

  it('要求を送るだけ（受ける線が無い）→ 発火しない', () => {
    expect(fire(id, [node('a', 'BACKEND_API'), node('d', 'DATABASE')], [edge('a', 'd')])).toHaveLength(0);
  });

  it('対象外の型（DATABASE・REVERSE_PROXY）が要求を受けても発火しない', () => {
    const nodes = [node('u', 'PC'), node('p', 'REVERSE_PROXY'), node('d', 'DATABASE')];
    expect(fire(id, nodes, [edge('u', 'p'), edge('u', 'd')])).toHaveLength(0);
  });
});

describe('api-pre-auth-builtin-route-001', () => {
  const id = 'api-pre-auth-builtin-route-001';

  it.each(['FRONT_END_SERVER', 'BACKEND_API', 'ADMIN_CONSOLE', 'API_CONTROL_PLANE', 'GATEWAY'] as const)(
    '属性が未入力の %s が要求を受ける → High で発火する',
    (type) => {
      const r = fire(id, [node('u', 'PC'), node('a', type)], [edge('u', 'a')]);
      expect(r).toHaveLength(1);
      expect(r[0].canonicalId).toBe('pre-auth-builtin-route');
      expect(r[0].severity).toBe('High');
    },
  );

  it('Global IP 無しと明示 → 発火は続き、Medium に下がる', () => {
    const r = fire(id, [node('u', 'PC'), node('a', 'BACKEND_API', { attackSurface: { hasGlobalIp: false } })], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].severity).toBe('Medium');
  });

  it('対象外の型（VPN_GATEWAY・DATABASE）では発火しない', () => {
    const nodes = [node('u', 'PC'), node('v', 'VPN_GATEWAY'), node('d', 'DATABASE')];
    expect(fire(id, nodes, [edge('u', 'v'), edge('u', 'd')])).toHaveLength(0);
  });
});

describe('api-machine-readable-description-exposure-001', () => {
  const id = 'api-machine-readable-description-exposure-001';

  it.each(['FRONT_END_SERVER', 'BACKEND_API', 'GATEWAY'] as const)('属性が未入力の %s が要求を受ける → Medium で発火する', (type) => {
    const r = fire(id, [node('u', 'PC'), node('a', type)], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].canonicalId).toBe('machine-readable-api-description-exposure');
    expect(r[0].severity).toBe('Medium');
  });

  it('Global IP 無しと明示 → 発火は続き、Low に下がる', () => {
    const r = fire(id, [node('u', 'PC'), node('a', 'BACKEND_API', { attackSurface: { hasGlobalIp: false } })], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].severity).toBe('Low');
  });

  it('要求を送るだけ（受ける線が無い）→ 発火しない', () => {
    expect(fire(id, [node('a', 'BACKEND_API'), node('d', 'DATABASE')], [edge('a', 'd')])).toHaveLength(0);
  });

  it('対象外の型（API_SPEC・DATABASE）では発火しない', () => {
    const nodes = [node('u', 'PC'), node('s', 'API_SPEC'), node('d', 'DATABASE')];
    expect(fire(id, nodes, [edge('u', 's'), edge('u', 'd')])).toHaveLength(0);
  });
});

describe('api-response-discrepancy-enumeration-001', () => {
  const id = 'api-response-discrepancy-enumeration-001';

  it.each(['FRONT_END_SERVER', 'BACKEND_API'] as const)('属性が未入力の %s が要求を受ける → Medium で発火する', (type) => {
    const r = fire(id, [node('u', 'PC'), node('a', type)], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].canonicalId).toBe('response-discrepancy-enumeration');
    expect(r[0].severity).toBe('Medium');
  });

  it('回数の制限ありと明示しても発火する（総当たりのルールとの違い）', () => {
    const r = fire(id, [node('u', 'PC'), node('a', 'BACKEND_API', { attackSurface: { hasRateLimit: true } })], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
  });

  it('Global IP 無しと明示 → 発火は続き、Low に下がる', () => {
    const r = fire(id, [node('u', 'PC'), node('a', 'FRONT_END_SERVER', { attackSurface: { hasGlobalIp: false } })], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].severity).toBe('Low');
  });

  it('要求を送るだけ・対象外の型（GATEWAY・DATABASE）では発火しない', () => {
    expect(fire(id, [node('a', 'BACKEND_API'), node('d', 'DATABASE')], [edge('a', 'd')])).toHaveLength(0);
    const nodes = [node('u', 'PC'), node('g', 'GATEWAY'), node('d', 'DATABASE')];
    expect(fire(id, nodes, [edge('u', 'g'), edge('u', 'd')])).toHaveLength(0);
  });
});

// 自己登録は明示宣言時のみ発火する（大方針の例外。2026-11-28 ユーザー承認）。
describe('api-self-registration-authenticated-surface-001', () => {
  const id = 'api-self-registration-authenticated-surface-001';
  const yes = { posture: { selfRegistration: 'Yes' as const } };

  it.each(['FRONT_END_SERVER', 'BACKEND_API', 'GATEWAY', 'ADMIN_CONSOLE', 'API_CONTROL_PLANE'] as const)(
    '自己登録 Yes の %s が要求を受ける → Medium で発火する',
    (type) => {
      const r = fire(id, [node('u', 'PC'), node('a', type, yes)], [edge('u', 'a')]);
      expect(r).toHaveLength(1);
      expect(r[0].canonicalId).toBe('self-registration-authenticated-access');
      expect(r[0].severity).toBe('Medium');
    },
  );

  it.each([
    ['未入力', {}],
    ['No', { posture: { selfRegistration: 'No' as const } }],
  ])('自己登録が %s → 発火しない', (_label, extra) => {
    expect(fire(id, [node('u', 'PC'), node('a', 'BACKEND_API', extra)], [edge('u', 'a')])).toHaveLength(0);
  });

  it('Global IP 無しと明示 → 発火は続き、Low に下がる', () => {
    const a = node('a', 'FRONT_END_SERVER', { ...yes, attackSurface: { hasGlobalIp: false } });
    const r = fire(id, [node('u', 'PC'), a], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].severity).toBe('Low');
  });

  it('要求を送るだけ（受ける線が無い）・対象外の型（DATABASE）では発火しない', () => {
    expect(fire(id, [node('a', 'BACKEND_API', yes), node('d', 'DATABASE')], [edge('a', 'd')])).toHaveLength(0);
    expect(fire(id, [node('u', 'PC'), node('d', 'DATABASE', yes)], [edge('u', 'd')])).toHaveLength(0);
  });
});

// 外から届く検証環境は、区画の環境を Development／Staging と入力したときだけ発火する（大方針の例外。2026-11-28 ユーザー承認）。
describe('api-exposed-nonproduction-environment-001', () => {
  const id = 'api-exposed-nonproduction-environment-001';
  const segment = (microTrust?: DiagramBoundary['microTrust']): DiagramBoundary => ({
    id: 'seg',
    type: 'ROUNDED_DASHED',
    x: 0,
    y: 0,
    width: 400,
    height: 400,
    trustLevel: 'Internal',
    ...(microTrust ? { microTrust } : {}),
  });
  const fireIn = (boundaries: DiagramBoundary[], nodes: DiagramNode[], edges: DiagramEdge[]) => {
    const rule = BUNDLED_THREAT_LIBRARY.rules.find((r) => r.id === id);
    expect(rule).toBeDefined();
    return detectThreats({ nodes, edges, boundaries, framework: 'ALL', rules: [rule!] });
  };
  const user = node('u', 'PC', { x: 2000, y: 2000 });
  const inSeg = (type: DiagramNode['type'], extra: Partial<DiagramNode> = {}) => node('a', type, { x: 100, y: 100, ...extra });

  it.each([
    ['Development', 'FRONT_END_SERVER'],
    ['Staging', 'BACKEND_API'],
    ['Staging', 'GATEWAY'],
  ] as const)('環境 %s の区画の中で、属性が未入力の %s が要求を受ける → High で発火する', (env, type) => {
    const r = fireIn([segment(env)], [user, inSeg(type)], [edge('u', 'a')]);
    expect(r).toHaveLength(1);
    expect(r[0].canonicalId).toBe('exposed-nonproduction-environment');
    expect(r[0].severity).toBe('High');
  });

  it.each([
    ['環境が Production の区画', [segment('Production')]],
    ['環境が未入力の区画', [segment()]],
    ['区画なし', []],
  ])('%s → 発火しない', (_label, boundaries) => {
    expect(fireIn(boundaries, [user, inSeg('BACKEND_API')], [edge('u', 'a')])).toHaveLength(0);
  });

  it('要求を送るだけ（受ける線が無い）→ 発火しない', () => {
    const d = node('d', 'DATABASE', { x: 2000, y: 2000 });
    expect(fireIn([segment('Staging')], [inSeg('BACKEND_API'), d], [edge('a', 'd')])).toHaveLength(0);
  });

  it('Global IP 無しと明示 → 発火しない（外から届くことがこの脅威の前提）', () => {
    const a = inSeg('BACKEND_API', { attackSurface: { hasGlobalIp: false } });
    expect(fireIn([segment('Staging')], [user, a], [edge('u', 'a')])).toHaveLength(0);
  });

  it('対象外の型（DATABASE）では発火しない', () => {
    expect(fireIn([segment('Development')], [user, inSeg('DATABASE')], [edge('u', 'a')])).toHaveLength(0);
  });
});

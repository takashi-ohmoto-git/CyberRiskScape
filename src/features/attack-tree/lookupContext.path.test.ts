import { describe, expect, it } from 'vitest';
import { lookupContext, type ContextInput } from './lookupContext';
import type { Asset, DiagramEdge, DiagramNode, LayerKey, ThreatView } from '../../core/model/types';

const node = (id: string, seq: number, type: string, extra: Partial<DiagramNode> = {}): DiagramNode =>
  ({ id, seq, type, x: 0, y: 0, label: id.toUpperCase(), ...extra }) as DiagramNode;

const edge = (source: string, target: string, extra: Partial<DiagramEdge> = {}): DiagramEdge =>
  ({ id: `${source}-${target}`, source, target, ...extra }) as DiagramEdge;

const asset = (id: string, nodeId: string, extra: Partial<Asset>): Asset => ({
  id,
  source: { format: 'shodan', product: 'example-asm', importedAt: '2026-11-01T00:00:00Z' },
  externalId: id,
  identifiers: [],
  kind: 'service',
  host: `${id}.example.test`,
  subject: { layer: 'L1', nodeId },
  ...extra,
});

function build(
  nodes: DiagramNode[],
  edges: DiagramEdge[],
  assets: Asset[] = [],
  threats: ThreatView[] = [],
): ContextInput {
  return {
    layers: [{ layer: 'L1' as LayerKey, nodes, edges, boundaries: [], threats }],
    assets,
    bomComponents: [],
    findings: [],
  };
}

const lineNodes = () => [
  node('atk', 1, 'AGENTIC_ATTACKER'),
  node('cdn', 2, 'CDN'),
  node('waf', 3, 'WAF'),
  node('lb', 4, 'LOAD_BALANCER'),
  node('api', 5, 'BACKEND_API'),
  node('db', 6, 'DATABASE'),
];
const lineEdges = () => [edge('atk', 'cdn'), edge('cdn', 'waf'), edge('waf', 'lb'), edge('lb', 'api'), edge('api', 'db')];
const lineAssets = () => [asset('a-api', 'api', { host: 'api.example.test', ip: '10.0.0.5' })];
const matchOf = (i: ContextInput, ip = '10.0.0.5') => lookupContext(i, { ip }).matches[0];

describe('lookupContext path', () => {
  it('一直線の図で API を引く → upstream が LB・WAF・CDN・攻撃者、downstream が DB', () => {
    const p = matchOf(build(lineNodes(), lineEdges(), lineAssets())).path!;
    expect(p.upstream.map((h) => [h.nodeId, h.hops])).toEqual([['lb', 1], ['waf', 2], ['cdn', 3], ['atk', 4]]);
    expect(p.downstream.map((h) => [h.nodeId, h.hops])).toEqual([['db', 1]]);
    expect(p.truncated).toBe(false);
  });

  it('入口（CDN）を引く → upstream は攻撃者だけ、downstream は WAF', () => {
    const i = build(lineNodes(), lineEdges(), [asset('a-cdn', 'cdn', { ip: '198.51.100.7' })]);
    const p = matchOf(i, '198.51.100.7').path!;
    expect(p.upstream.map((h) => h.nodeId)).toEqual(['atk']);
    expect(p.downstream.map((h) => h.nodeId)).toEqual(['waf']);
  });

  it('循環（A ⇄ B の bidirectional）→ 無限に回らず各ノードは 1 回だけ', () => {
    const nodes = [node('a', 1, 'BACKEND_API'), node('b', 2, 'BACKEND_API')];
    const edges = [edge('a', 'b', { dataFlow: 'bidirectional' }), edge('b', 'a', { dataFlow: 'bidirectional' })];
    const p = matchOf(build(nodes, edges, [asset('a-a', 'a', { ip: '10.0.0.1' })]), '10.0.0.1').path!;
    expect(p.upstream.map((h) => h.nodeId)).toEqual(['b']);
    expect(p.downstream.map((h) => h.nodeId)).toEqual(['b']);
  });

  it('dataFlow が inbound の線は向きが逆になる', () => {
    const nodes = [node('a', 1, 'BACKEND_API'), node('b', 2, 'DATABASE')];
    // inbound：target から source へデータが流れる。b から a へ送るので b が上流
    const i = build(nodes, [edge('a', 'b', { dataFlow: 'inbound' })], [asset('a-a', 'a', { ip: '10.0.0.1' })]);
    const p = matchOf(i, '10.0.0.1').path!;
    expect(p.upstream.map((h) => h.nodeId)).toEqual(['b']);
    expect(p.downstream).toEqual([]);
  });

  it('自己ループは無視する', () => {
    const nodes = [node('a', 1, 'BACKEND_API')];
    const p = matchOf(build(nodes, [edge('a', 'a')], [asset('a-a', 'a', { ip: '10.0.0.1' })]), '10.0.0.1').path!;
    expect(p.upstream).toEqual([]);
    expect(p.downstream).toEqual([]);
  });

  it('深さ 8 を超える鎖 → 8 段で止まり truncated: true', () => {
    const nodes = Array.from({ length: 11 }, (_, k) => node(`n${k}`, k + 1, 'BACKEND_API'));
    const edges = nodes.slice(0, -1).map((n, k) => edge(n.id, nodes[k + 1].id));
    const p = matchOf(build(nodes, edges, [asset('a-last', 'n10', { ip: '10.0.0.9' })]), '10.0.0.9').path!;
    expect(p.upstream).toHaveLength(8);
    expect(p.upstream[7].hops).toBe(8);
    expect(p.truncated).toBe(true);
  });

  it('ちょうど 8 段の鎖は打ち切らない', () => {
    const nodes = Array.from({ length: 9 }, (_, k) => node(`n${k}`, k + 1, 'BACKEND_API'));
    const edges = nodes.slice(0, -1).map((n, k) => edge(n.id, nodes[k + 1].id));
    const p = matchOf(build(nodes, edges, [asset('a-last', 'n8', { ip: '10.0.0.9' })]), '10.0.0.9').path!;
    expect(p.upstream).toHaveLength(8);
    expect(p.truncated).toBe(false);
  });

  it('logSinkId を持つノード → node.logSink と hop.logSink に送り先が入る。未設定は null', () => {
    const nodes = [
      node('siem', 1, 'SIEM'),
      node('lb', 2, 'LOAD_BALANCER', { logSinkId: 'siem' }),
      node('api', 3, 'BACKEND_API', { logSinkId: 'siem' }),
    ];
    const m = matchOf(build(nodes, [edge('lb', 'api')], [asset('a-api', 'api', { ip: '10.0.0.5' })]));
    expect(m.node!.logSink).toMatchObject({ nodeId: 'siem', elementalId: 'C1', type: 'SIEM' });
    expect(m.path!.upstream[0].logSink?.nodeId).toBe('siem');
    const bare = matchOf(build(lineNodes(), lineEdges(), lineAssets()));
    expect(bare.node!.logSink).toBeNull();
    expect(bare.path!.upstream[0].logSink).toBeNull();
  });

  it('addresses：ip・host・domain・identifiers から重複なしで集め、別ノードの資産は入らない', () => {
    const assets = [
      asset('a1', 'api', {
        ip: '10.0.0.5',
        host: 'api.example.test',
        domain: 'API.example.test',
        identifiers: [
          { scheme: 'ip', value: '10.0.0.5' },
          { scheme: 'hostname', value: 'api01' },
        ],
      }),
      asset('a2', 'lb', { ip: '10.0.0.4', host: 'lb.example.test' }),
    ];
    const m = matchOf(build(lineNodes(), lineEdges(), assets));
    expect(m.node!.addresses).toEqual(['10.0.0.5', 'api.example.test', 'api01']);
    const lb = m.path!.upstream.find((h) => h.nodeId === 'lb')!;
    expect(lb.addresses).toEqual(['10.0.0.4', 'lb.example.test']);
  });

  it('脅威の assumed：assumptionFlags がある脅威だけ true', () => {
    const t = (id: string, flags?: string[]) =>
      ({
        id,
        nodeId: 'api',
        category: 'Spoofing',
        name: id,
        severity: 'Medium',
        origin: 'detected',
        ...(flags ? { assumptionFlags: flags } : {}),
      }) as unknown as ThreatView;
    const m = matchOf(build(lineNodes(), lineEdges(), lineAssets(), [t('t-plain'), t('t-assumed', ['auth'])]));
    const byId = Object.fromEntries(m.threats!.map((x) => [x.id, x.assumed]));
    expect(byId).toEqual({ 't-plain': false, 't-assumed': true });
  });
});

describe('lookupContext searched / notes', () => {
  it('攻撃者なし → notes に攻撃者の文', () => {
    const nodes = lineNodes().filter((n) => n.id !== 'atk');
    const r = lookupContext(build(nodes, lineEdges().slice(1), lineAssets()), { ip: '10.0.0.5' });
    expect(r.noAttacker).toBe(true);
    expect(r.notes.some((n) => n.includes('AGENTIC_ATTACKER'))).toBe(true);
    expect(r.searched).toEqual({ assets: 1, bomComponents: 0 });
  });

  it('攻撃者あり・一致あり → notes は空', () => {
    expect(lookupContext(build(lineNodes(), lineEdges(), lineAssets()), { ip: '10.0.0.5' }).notes).toEqual([]);
  });

  it('資産 0 件で一致なし → notes に資産なしの文（purl は部品表の文）', () => {
    const r = lookupContext(build(lineNodes(), lineEdges(), []), { ip: '198.51.100.1' });
    expect(r.searched.assets).toBe(0);
    expect(r.notes.some((n) => n.includes('資産の記録がありません'))).toBe(true);
    const p = lookupContext(build(lineNodes(), lineEdges(), lineAssets()), { purl: 'pkg:npm/none' });
    expect(p.notes.some((n) => n.includes('部品表の記録がありません'))).toBe(true);
  });

  it('資産はあるが一致なし → 資産なしの文は出ない', () => {
    const r = lookupContext(build(lineNodes(), lineEdges(), lineAssets()), { ip: '198.51.100.1' });
    expect(r.matches).toEqual([]);
    expect(r.notes.some((n) => n.includes('記録がありません'))).toBe(false);
  });
});

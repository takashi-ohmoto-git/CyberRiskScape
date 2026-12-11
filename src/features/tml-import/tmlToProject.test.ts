import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyzeProject } from '../../cli/analyze';
import { getNodeDimensions } from '../../core/canvas/nodeGeometry';
import { PersistedProjectSchema } from '../persistence/schema';
import { TML_MAX_BYTES, type TmlModel } from './parseTml';
import { BUNDLED_TML_MAP, loadTmlMap } from './tmlMap';
import { tmlToProject, type TmlImportResult } from './tmlToProject';

const TEXT = readFileSync(new URL('./__fixtures__/example-threat-model.json', import.meta.url), 'utf8');
const NOW = 1_700_000_000_000;

const raw = (): TmlModel => JSON.parse(TEXT) as TmlModel;

const ok = (r: TmlImportResult) => {
  if (!r.ok) throw new Error(r.error);
  return r;
};
const convert = (model: unknown = raw(), map = BUNDLED_TML_MAP) => ok(tmlToProject(JSON.stringify(model), { now: NOW, map }));
const L1 = (r = convert()) => r.project.layers!.L1;
const node = (r: ReturnType<typeof convert>, label: string) => L1(r).nodes.find((n) => n.label === label)!;
const edge = (r: ReturnType<typeof convert>, name: string) => L1(r).edges.find((e) => e.dataFlowName === name)!;
const threat = (r: ReturnType<typeof convert>, name: string) => r.project.manualThreats!.L1.find((t) => t.id === `tml-threat-${name}`)!;

describe('tmlToProject', () => {
  it('生成したプロジェクトが PersistedProjectSchema に適合する', () => {
    expect(PersistedProjectSchema.safeParse(convert().project).success).toBe(true);
  });

  it('ID は symbolic_name から決まり、入力の配列の順を入れ替えても同じ', () => {
    const a = convert();
    const m = raw();
    m.actors.reverse();
    m.components.reverse();
    m.data_stores.reverse();
    m.data_flows.reverse();
    m.trust_zones.reverse();
    m.threats.reverse();
    const b = convert(m);
    const ids = (r: typeof a) => ({
      nodes: L1(r).nodes.map((n) => n.id).sort(),
      edges: L1(r).edges.map((e) => e.id).sort(),
      boundaries: L1(r).boundaries.map((x) => x.id).sort(),
      threats: r.project.manualThreats!.L1.map((t) => t.id).sort(),
    });
    expect(ids(b)).toEqual(ids(a));
    expect(ids(a).nodes).toEqual(['tml-actor-customer', 'tml-component-api', 'tml-component-web', 'tml-store-db']);
    expect(ids(a).edges).toEqual(['tml-flow-flow-api', 'tml-flow-flow-db', 'tml-flow-flow-request']);
    expect(ids(a).boundaries).toEqual(['tml-zone-app', 'tml-zone-internet']);
    expect(ids(a).threats).toEqual(['tml-threat-session-theft', 'tml-threat-sql-injection', 'tml-threat-storage-failure']);
  });

  it('対応表に無い要素は基本の型＋要確認になる', () => {
    const r = convert();
    expect(node(r, 'Customer').type).toBe('EXTERNAL_ENTITY');
    expect(node(r, 'Order API').type).toBe('PROCESS');
    expect(node(r, 'Orders DB').type).toBe('DATA_STORE');
    expect(node(r, 'Order API').description).toContain('[TML] 要確認');
    expect(r.summary.review).toContainEqual({ layer: 'L1', label: 'Order API', reason: 'unmappedType' });
    expect(r.summary.review).toContainEqual({ layer: 'L1', label: 'Application', reason: 'unmappedZone' });
  });

  it('models に書いた要素・ゾーンは指定の型になり review に載らない', () => {
    const map = loadTmlMap(
      [
        'schemaVersion: 1',
        'generic:',
        '  actor: { node: EXTERNAL_ENTITY }',
        '  component: { node: PROCESS }',
        '  data_store: { node: DATA_STORE }',
        '  zone: { boundary: { type: RECT, trustLevel: Internal } }',
        'authMethods: []',
        'models:',
        '  - scopeTitle: Example Shop',
        '    elements:',
        '      actors: { customer: USER }',
        '      components: { web: FRONT_END_SERVER }',
        '      data_stores: { db: DATABASE }',
        '    zones:',
        '      app: { type: ROUNDED, macroTrust: Security Zone }',
        '',
      ].join('\n'),
    );
    const r = convert(raw(), map);
    expect(node(r, 'Customer').type).toBe('USER');
    expect(node(r, 'Web Frontend').type).toBe('FRONT_END_SERVER');
    expect(node(r, 'Orders DB').type).toBe('DATABASE');
    expect(node(r, 'Order API').type).toBe('PROCESS');
    expect(L1(r).boundaries.find((b) => b.label === 'Application')).toMatchObject({ type: 'ROUNDED', macroTrust: 'Security Zone' });
    const labels = r.summary.review.map((x) => x.label);
    expect(labels).not.toContain('Customer');
    expect(labels).not.toContain('Web Frontend');
    expect(labels).not.toContain('Application');
    expect(labels).toContain('Order API');
    expect(labels).toContain('Internet');
  });

  it('ノードの説明に元の情報（種類・属性・データセット）を残す', () => {
    const r = convert();
    expect(node(r, 'Customer').description).toContain('permissions = own orders');
    expect(node(r, 'Order API').description).toContain('parent_component = web');
    const db = node(r, 'Orders DB').description!;
    expect(db).toContain('vendor = Example Vendor');
    expect(db).toContain('データセット: Orders');
    expect(db).toContain('record_count = 1000');
  });

  it('contains に書いたデータ資産は、要素の中（parentId）に同じ位置で置く。書かなければ置かない', () => {
    expect(L1(convert()).nodes.some((n) => n.parentId)).toBe(false);
    const map = loadTmlMap(
      [
        'schemaVersion: 1',
        'generic:',
        '  actor: { node: EXTERNAL_ENTITY }',
        '  component: { node: PROCESS }',
        '  data_store: { node: DATA_STORE }',
        '  zone: { boundary: { type: RECT, trustLevel: Internal } }',
        'authMethods: []',
        'models:',
        '  - scopeTitle: Example Shop',
        '    elements:',
        '      data_stores: { db: DATABASE }',
        '    contains:',
        '      data_stores: { db: [PERSONAL_INFO, CONFIG_INFO] }',
        '',
      ].join('\n'),
    );
    const r = convert(raw(), map);
    const db = node(r, 'Orders DB');
    const inside = L1(r).nodes.filter((n) => n.parentId === db.id);
    expect(inside.map((n) => [n.id, n.type, n.x, n.y])).toEqual([
      ['tml-store-db-in-personal-info', 'PERSONAL_INFO', db.x, db.y],
      ['tml-store-db-in-config-info', 'CONFIG_INFO', db.x, db.y],
    ]);
    expect(PersistedProjectSchema.safeParse(r.project).success).toBe(true);
  });

  it('全ノードの中心が属するゾーンの境界の内側にあり、ノードどうしが重ならない', () => {
    const r = convert();
    const l = L1(r);
    const zoneOf: Record<string, string> = { 'tml-actor-customer': 'tml-zone-internet', 'tml-component-web': 'tml-zone-app', 'tml-component-api': 'tml-zone-app', 'tml-store-db': 'tml-zone-app' };
    for (const n of l.nodes) {
      const d = getNodeDimensions(n as never);
      const b = l.boundaries.find((x) => x.id === zoneOf[n.id])!;
      const cx = n.x + d.w / 2;
      const cy = n.y + d.h / 2;
      expect(cx).toBeGreaterThan(b.x);
      expect(cx).toBeLessThan(b.x + b.width);
      expect(cy).toBeGreaterThan(b.y);
      expect(cy).toBeLessThan(b.y + b.height);
    }
    const rects = l.nodes.map((n) => ({ n, d: getNodeDimensions(n as never) }));
    for (let i = 0; i < rects.length; i += 1) {
      for (let j = i + 1; j < rects.length; j += 1) {
        const a = rects[i];
        const b = rects[j];
        const overlap = a.n.x < b.n.x + b.d.w && b.n.x < a.n.x + a.d.w && a.n.y < b.n.y + b.d.h && b.n.y < a.n.y + a.d.h;
        expect(overlap).toBe(false);
      }
    }
  });

  it('ゾーンが無い・未知の要素は図の左の外に並び、どの境界にも入らない', () => {
    const m = raw();
    m.actors[0].trust_zone = 'unknown-zone';
    const r = convert(m);
    const n = node(r, 'Customer');
    expect(n.x + 128).toBeLessThanOrEqual(Math.min(...L1(r).boundaries.map((b) => b.x)));
  });

  it('線: encrypted → TLS / Plain、dataFlow は outbound、名前を写す', () => {
    const r = convert();
    expect(edge(r, 'Place order')).toMatchObject({ encryption: 'TLS', dataFlow: 'outbound', source: 'tml-actor-customer', target: 'tml-component-web' });
    expect(edge(r, 'Write order').encryption).toBe('Plain');
    expect(edge(r, 'Write order').target).toBe('tml-store-db');
  });

  it('線: network は同じゾーンなら VPC、違えば Internet', () => {
    const r = convert();
    expect(edge(r, 'Call API').network).toBe('VPC');
    expect(edge(r, 'Place order').network).toBe('Internet');
  });

  it('線: auth は境界の方式が複数なら弱い側（password）、境界が無ければ None', () => {
    const r = convert();
    expect(edge(r, 'Place order').auth).toBe('Password');
    expect(edge(r, 'Place order').description).toContain('token,password');
    expect(edge(r, 'Call API').auth).toBe('None');
    const m = raw();
    m.trust_boundaries = [];
    expect(edge(convert(m), 'Place order').auth).toBe('None');
  });

  it('線: 境界の方式が token だけなら Token、対の順は問わない', () => {
    const m = raw();
    m.trust_boundaries[0].authentication_methods = ['token'];
    m.trust_boundaries[0].trust_zone_a = 'app';
    m.trust_boundaries[0].trust_zone_b = 'internet';
    expect(edge(convert(m), 'Place order').auth).toBe('Token');
  });

  it('線: source / destination の type の書き方の揺れを受ける', () => {
    const m = raw();
    m.data_flows[0].source!.type = '#/$defs/actor';
    m.data_flows[2].destination!.type = 'data_store';
    const r = convert(m);
    expect(L1(r).edges).toHaveLength(3);
  });

  it('両端が見つからない線は注釈に残して要確認にする', () => {
    const m = raw();
    m.data_flows[1].destination!.object = 'nowhere';
    const r = convert(m);
    expect(L1(r).edges.map((e) => e.dataFlowName)).not.toContain('Call API');
    expect(L1(r).annotations!.some((a) => a.text.includes('つながっていないデータフロー「Call API」'))).toBe(true);
    expect(r.summary.review).toContainEqual({ layer: 'L1', label: 'Call API', reason: 'danglingFlow' });
  });

  it('脅威: severity は risk の最大、risk 無しは Medium。components_affected の最初のノードに付く', () => {
    const r = convert();
    expect(threat(r, 'sql-injection')).toMatchObject({ severity: 'High', nodeId: 'tml-component-api', framework: 'STRIDE' });
    expect(threat(r, 'session-theft')).toMatchObject({ severity: 'Medium', nodeId: 'tml-component-web' });
    expect(threat(r, 'storage-failure').nodeId).toBeUndefined();
    const m = raw();
    m.risks.push({ ...m.risks[0], symbolic_name: 'risk-2', level: 'critical' });
    expect(threat(convert(m), 'sql-injection').severity).toBe('Critical');
  });

  it('脅威: importedFrom.fields に元の項目を文字列で残す', () => {
    const t = threat(convert(), 'sql-injection');
    expect(t.importedFrom).toMatchObject({ product: 'OWASP Threat Model Library', externalId: 'sql-injection' });
    const f = t.importedFrom!.fields;
    expect(f.threat_persona).toBe('outsider');
    expect(f.sources).toBe('adversary');
    expect(f.attack_mechanisms).toBe('CAPEC-66 SQL Injection');
    expect(f.weaknesses).toBe('CWE-89 SQL Injection');
    expect(f.risks).toContain('risk-injection');
    expect(f.risks).toContain('level=high');
    expect(f.controls).toBe('param-queries=active/high; waf=approved/medium');
  });

  it('対策の実装状況: 全部 active → implemented / 全部 wont_do → rejected / それ以外 → required / 対策無しは付けない', () => {
    const r = convert();
    const cs = r.project.controlStatuses!;
    expect(cs['tml-threat-sql-injection'].status).toBe('required');
    expect(cs['tml-threat-session-theft'].status).toBe('rejected');
    expect(cs['tml-threat-storage-failure']).toBeUndefined();
    expect(cs['tml-threat-sql-injection'].note).toContain('Parameterized queries（active / high）');
    expect(cs['tml-threat-sql-injection'].at).toBe(Date.parse('2026-01-15'));
    const m = raw();
    m.controls[1].status = 'active';
    const cs2 = convert(m).project.controlStatuses!;
    expect(cs2['tml-threat-sql-injection'].status).toBe('implemented');
    expect(r.summary.controlStatuses).toBe(2);
  });

  it('対策の実装状況: 日付が無ければ now を使う', () => {
    const m = raw();
    delete m.reviewed_at;
    expect(convert(m).project.controlStatuses!['tml-threat-sql-injection'].at).toBe(NOW);
  });

  it('projectMeta: 名前・目的・前提', () => {
    const meta = convert().project.projectMeta!;
    expect(meta.name).toBe('Example Shop');
    expect(meta.purpose).toContain('架空の小さな注文受付システム');
    expect(meta.assumptions).toBe('[unconfirmed] 内部の通信は信頼できるネットワークで行う。（network）');
  });

  it('注釈: scope・信頼境界・personas・risks・controls・diagrams・extensions を残し、互いに重ならない', () => {
    const l = L1();
    const text = l.annotations!.map((a) => a.text).join('\n----\n');
    for (const s of ['business_criticality = moderate', 'access_token_ttl = 900', 'External attacker', 'risk-injection', 'short-sessions', 'graph LR', 'example.com/shop', 'モデルの説明']) {
      expect(text).toContain(s);
    }
    const ys = l.annotations!.map((a) => a.y);
    expect([...ys].sort((a, b) => a - b)).toEqual(ys);
    expect(new Set(ys).size).toBe(ys.length);
    const bottom = Math.max(...l.boundaries.map((b) => b.y + b.height));
    expect(Math.min(...ys)).toBeGreaterThan(bottom);
  });

  it('summary の件数', () => {
    const s = convert().summary;
    expect(s).toMatchObject({ nodes: 4, edges: 3, boundaries: 2, threats: 3, controlStatuses: 2 });
    expect(s.annotations).toBeGreaterThan(0);
  });
});

describe('tmlToProject: エラー', () => {
  it('JSON でない入力はエラー', () => {
    expect(tmlToProject('<xml/>').ok).toBe(false);
  });

  it('別の形の JSON はエラー', () => {
    const r = tmlToProject(JSON.stringify({ hello: 'world' }));
    expect(r.ok).toBe(false);
    const r2 = tmlToProject(JSON.stringify([1, 2]));
    expect(r2.ok).toBe(false);
  });

  it('大きすぎる入力はエラー', () => {
    expect(tmlToProject(' '.repeat(TML_MAX_BYTES + 1)).ok).toBe(false);
  });
});

describe('tmlToProject: 脅威エンジン', () => {
  it('生成した図で analyzeProject が例外なく動く', () => {
    const r = convert();
    const results = analyzeProject(JSON.parse(JSON.stringify(r.project)));
    expect(results.length).toBeGreaterThan(0);
  });
});

import { describe, expect, it } from 'vitest';
import { BUNDLED_COMPONENT_LIBRARY } from '../../component-library/loader/bundledComponentLibrary';
import { BUNDLED_TML_MAP, loadTmlMap, resolveTmlNode, resolveTmlZone } from './tmlMap';

describe('BUNDLED_TML_MAP', () => {
  const ids = new Set(BUNDLED_COMPONENT_LIBRARY.components.map((c) => c.id));

  it('対応表の寄せ先のノード型はコンポーネントライブラリに実在する', () => {
    const g = BUNDLED_TML_MAP.generic;
    const targets = [g.actor.node, g.component.node, g.data_store.node];
    for (const m of BUNDLED_TML_MAP.models) {
      targets.push(...Object.values(m.elements.actors), ...Object.values(m.elements.components), ...Object.values(m.elements.data_stores));
    }
    expect(targets.filter((t) => !ids.has(t))).toEqual([]);
  });

  it('contains のデータ資産は DOCUMENTS の型で、対応表に型を書いた要素の型がそれを内包できる', () => {
    const byId = new Map(BUNDLED_COMPONENT_LIBRARY.components.map((c) => [c.id, c]));
    const bad: string[] = [];
    for (const m of BUNDLED_TML_MAP.models) {
      for (const kind of ['actors', 'components', 'data_stores'] as const) {
        for (const [name, docs] of Object.entries(m.contains[kind])) {
          const parent = byId.get(m.elements[kind][name] ?? '');
          for (const d of docs) {
            if (byId.get(d)?.category !== 'DOCUMENTS' || !parent?.canContain?.includes(d)) bad.push(`${m.scopeTitle}/${name}/${d}`);
          }
        }
      }
    }
    expect(bad).toEqual([]);
  });

  it('authMethods の auth は AuthType の値で、方式の重複が無い', () => {
    const valid = ['None', 'Password', 'ApiKey', 'Token', 'MFA', 'Passkey', 'Certificate'];
    expect(BUNDLED_TML_MAP.authMethods.length).toBeGreaterThan(0);
    for (const a of BUNDLED_TML_MAP.authMethods) expect(valid).toContain(a.auth);
    const methods = BUNDLED_TML_MAP.authMethods.map((a) => a.method);
    expect(new Set(methods).size).toBe(methods.length);
  });
});

describe('loadTmlMap', () => {
  const BASE =
    'schemaVersion: 1\ngeneric:\n  actor: { node: EXTERNAL_ENTITY }\n  component: { node: PROCESS }\n  data_store: { node: DATA_STORE }\n  zone: { boundary: { type: RECT } }\nauthMethods: []\n';

  it('scopeTitle の重複はエラーにする', () => {
    const text = `${BASE}models:\n  - { scopeTitle: A }\n  - { scopeTitle: A }\n`;
    expect(() => loadTmlMap(text)).toThrow();
  });

  it('未知の認証方式はエラーにする', () => {
    expect(() => loadTmlMap(BASE.replace('authMethods: []', 'authMethods:\n  - { method: magic, auth: None }'))).toThrow();
  });
});

describe('resolveTmlNode / resolveTmlZone', () => {
  const map = loadTmlMap(
    'schemaVersion: 1\ngeneric:\n  actor: { node: EXTERNAL_ENTITY }\n  component: { node: PROCESS }\n  data_store: { node: DATA_STORE }\n  zone: { boundary: { type: RECT } }\nauthMethods: []\nmodels:\n  - scopeTitle: M\n    elements:\n      components: { web: FRONT_END_SERVER }\n    zones:\n      prod: { type: ROUNDED, macroTrust: Security Zone }\n',
  );

  it('モデル別の対応があればその型（exact）、無ければ基本の型', () => {
    expect(resolveTmlNode(map, 'M', 'components', 'web')).toEqual({ node: 'FRONT_END_SERVER', exact: true });
    expect(resolveTmlNode(map, 'M', 'components', 'other')).toEqual({ node: 'PROCESS', exact: false });
    expect(resolveTmlNode(map, 'N', 'components', 'web')).toEqual({ node: 'PROCESS', exact: false });
    expect(resolveTmlNode(map, 'M', 'actors', 'x').node).toBe('EXTERNAL_ENTITY');
  });

  it('ゾーンも同じ', () => {
    expect(resolveTmlZone(map, 'M', 'prod')).toMatchObject({ exact: true, boundary: { type: 'ROUNDED' } });
    expect(resolveTmlZone(map, 'M', 'x')).toMatchObject({ exact: false, boundary: { type: 'RECT' } });
  });
});

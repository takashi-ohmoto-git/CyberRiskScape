import { useEffect, useRef, useState } from 'react';
import { Download, Upload, X } from 'lucide-react';
import {
  selectActiveBoundaries,
  selectActiveEdges,
  selectActiveNodes,
  useDiagramStore,
} from '../../core/state/diagramStore';
import { formatLocalDate } from '../../core/model/localDate';
import { getLocale, translate, useLocale, useT } from '../../i18n';
import { hydrateFromPersisted } from '../../features/persistence/hydrate';
import { triggerDownload } from '../../features/export/download';
import {
  parseTemplateFromJson,
  serializeTemplateToJson,
  type ParseTemplateResult,
} from '../../features/templates/io';
import { kongToLayer, type KongImportSummary } from '../../features/kong-import/kongToLayer';
import { kongctlToLayer, type KongctlImportSummary } from '../../features/kongctl-import/kongctlToLayer';
import { conjurToLayer, type ConjurImportSummary } from '../../features/conjur-import/conjurToLayer';
import { shodanToLayer, type ShodanImportSummary } from '../../features/shodan-import/shodanToLayer';
import { tm7ToProject, type Tm7ImportSummary } from '../../features/tm7-import/tm7ToProject';
import { tmlToProject, type TmlImportSummary } from '../../features/tml-import/tmlToProject';
import { EMPTY_LAYER, type LayerData } from '../../core/model/types';
import { scopesentryToLayer, type ScopesentryImportSummary } from '../../features/scopesentry-import/scopesentryToLayer';

type Tab = 'export' | 'import';

/** テンプレートのファイル名（拡張子なし）。例: `template_注文系_L1_2026-06-03`。 */
function templateFilename(name: string, layer: string): string {
  // 英数 . - と、ひらがな / カタカナ（長音符含む）/ 漢字 を残し、他は _ に潰す。
  const slug = name.trim().replace(/[^\w.\-぀-ゟ゠-ヿ一-鿿]+/gu, '_').slice(0, 60);
  const date = formatLocalDate(new Date());
  return ['template', slug, layer, date].filter(Boolean).join('_');
}

/**
 * Template（Import / Export）モーダル。`ProjectEditModal` と同じパターン
 * （Esc / 背景クリックで閉じる）。
 *
 * - Export：現在のアクティブレイヤーの図に任意の名称を付けて JSON ダウンロード。
 * - Import：JSON を検証し、アクティブレイヤーを**置換適用**（既存要素ありなら確認）。
 */
export function TemplateModal() {
  const t = useT();
  const [locale] = useLocale();
  const isOpen = useDiagramStore((s) => s.isTemplateModalOpen);
  const close = useDiagramStore((s) => s.closeTemplate);
  const activeLayer = useDiagramStore((s) => s.activeLayer);
  const projectName = useDiagramStore((s) => s.projectMeta.name);
  const nodes = useDiagramStore(selectActiveNodes);
  const edges = useDiagramStore(selectActiveEdges);
  const boundaries = useDiagramStore(selectActiveBoundaries);
  const importTemplate = useDiagramStore((s) => s.importTemplateToActiveLayer);

  const [tab, setTab] = useState<Tab>('export');
  const [name, setName] = useState('');
  const [parsed, setParsed] = useState<ParseTemplateResult | null>(null);
  const [importedFileName, setImportedFileName] = useState<string | null>(null);
  /** Kong 設定から作った場合のみ、元設定の件数を表示する。 */
  const [kongSummary, setKongSummary] = useState<KongImportSummary | null>(null);
  const [kongctlSummary, setKongctlSummary] = useState<KongctlImportSummary | null>(null);
  const [conjurSummary, setConjurSummary] = useState<ConjurImportSummary | null>(null);
  const [shodanSummary, setShodanSummary] = useState<ShodanImportSummary | null>(null);
  const [scopesentrySummary, setScopesentrySummary] = useState<ScopesentryImportSummary | null>(null);
  const [tm7Summary, setTm7Summary] = useState<Tm7ImportSummary | null>(null);
  const [tmlSummary, setTmlSummary] = useState<TmlImportSummary | null>(null);
  /** 既存要素ありの置換に対するインライン確認待ち（ブラウザダイアログを使わない方針）。 */
  const [confirming, setConfirming] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const kongInputRef = useRef<HTMLInputElement>(null);
  const kongctlInputRef = useRef<HTMLInputElement>(null);
  const conjurInputRef = useRef<HTMLInputElement>(null);
  const shodanInputRef = useRef<HTMLInputElement>(null);
  const scopesentryInputRef = useRef<HTMLInputElement>(null);
  const tm7InputRef = useRef<HTMLInputElement>(null);
  const tmlInputRef = useRef<HTMLInputElement>(null);

  const activeCount = nodes.length + edges.length + boundaries.length;

  // 開くたびに初期化。名称の既定はプロジェクト名 or レイヤー名。
  useEffect(() => {
    if (!isOpen) return;
    setTab('export');
    setName(
      projectName.trim() !== ''
        ? projectName.trim()
        : translate('project.templateModal.defaultName', getLocale(), { layer: activeLayer }),
    );
    setParsed(null);
    setImportedFileName(null);
    setKongSummary(null);
    setKongctlSummary(null);
    setConjurSummary(null);
    setShodanSummary(null);
    setScopesentrySummary(null);
    setTm7Summary(null);
    setTmlSummary(null);
    setConfirming(false);
  }, [isOpen, projectName, activeLayer]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [isOpen, close]);

  if (!isOpen) return null;

  const handleExport = () => {
    const trimmed = name.trim();
    if (trimmed === '') return;
    const s = useDiagramStore.getState();
    const layer = s.layers[s.activeLayer];
    const json = serializeTemplateToJson(trimmed, layer);
    triggerDownload(`${templateFilename(trimmed, s.activeLayer)}.json`, json, 'application/json');
  };

  const handleFile = async (file: File) => {
    const text = await file.text();
    setParsed(parseTemplateFromJson(text, file.name.replace(/\.json$/i, '')));
    setImportedFileName(file.name);
    setKongSummary(null);
    setKongctlSummary(null);
    setConjurSummary(null);
    setShodanSummary(null);
    setScopesentrySummary(null);
    setTm7Summary(null);
    setTmlSummary(null);
    setConfirming(false);
  };

  const handleKongFile = async (file: File) => {
    const result = kongToLayer(await file.text());
    setParsed(result);
    setKongSummary(result.ok ? result.summary : null);
    setKongctlSummary(null);
    setConjurSummary(null);
    setShodanSummary(null);
    setScopesentrySummary(null);
    setTm7Summary(null);
    setTmlSummary(null);
    setImportedFileName(file.name);
    setConfirming(false);
  };

  const handleKongctlFile = async (file: File) => {
    const result = kongctlToLayer(await file.text());
    setParsed(result);
    setKongctlSummary(result.ok ? result.summary : null);
    setKongSummary(null);
    setConjurSummary(null);
    setShodanSummary(null);
    setScopesentrySummary(null);
    setTm7Summary(null);
    setTmlSummary(null);
    setImportedFileName(file.name);
    setConfirming(false);
  };

  const handleConjurFile = async (file: File) => {
    const result = conjurToLayer(await file.text());
    setParsed(result);
    setConjurSummary(result.ok ? result.summary : null);
    setKongSummary(null);
    setKongctlSummary(null);
    setShodanSummary(null);
    setScopesentrySummary(null);
    setTm7Summary(null);
    setTmlSummary(null);
    setImportedFileName(file.name);
    setConfirming(false);
  };

  const handleShodanFile = async (file: File) => {
    // shodan download / host --save の出力は gzip 圧縮の JSON Lines。先頭 2 バイトで判定して展開する。
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    const text =
      bytes[0] === 0x1f && bytes[1] === 0x8b
        ? await new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).text()
        : new TextDecoder().decode(buf);
    const result = shodanToLayer(text);
    setParsed(result);
    setShodanSummary(result.ok ? result.summary : null);
    setScopesentrySummary(null);
    setTm7Summary(null);
    setTmlSummary(null);
    setKongSummary(null);
    setKongctlSummary(null);
    setConjurSummary(null);
    setImportedFileName(file.name);
    setConfirming(false);
  };

  const handleScopesentryFile = async (file: File) => {
    const result = scopesentryToLayer(await file.text());
    setParsed(result);
    setScopesentrySummary(result.ok ? result.summary : null);
    setTm7Summary(null);
    setTmlSummary(null);
    setShodanSummary(null);
    setKongSummary(null);
    setKongctlSummary(null);
    setConjurSummary(null);
    setImportedFileName(file.name);
    setConfirming(false);
  };

  const handleTm7File = async (file: File) => {
    const result = tm7ToProject(await file.text());
    if (result.ok) {
      const project = result.project;
      // 表示用の件数だけに使う（適用は project 全体を hydrate する）
      const layer = (project.layers?.[project.activeLayer ?? 'L1'] as unknown as LayerData | undefined) ?? EMPTY_LAYER;
      setParsed({ ok: true, name: project.projectMeta?.name || file.name.replace(/\.tm7$/i, ''), layer, project });
    } else {
      setParsed(result);
    }
    setTm7Summary(result.ok ? result.summary : null);
    setTmlSummary(null);
    setKongSummary(null);
    setKongctlSummary(null);
    setConjurSummary(null);
    setShodanSummary(null);
    setScopesentrySummary(null);
    setImportedFileName(file.name);
    setConfirming(false);
  };

  const handleTmlFile = async (file: File) => {
    const result = tmlToProject(await file.text());
    if (result.ok) {
      const project = result.project;
      // 表示用の件数だけに使う（適用は project 全体を hydrate する）
      const layer = (project.layers?.[project.activeLayer ?? 'L1'] as unknown as LayerData | undefined) ?? EMPTY_LAYER;
      setParsed({ ok: true, name: project.projectMeta?.name || file.name.replace(/\.json$/i, ''), layer, project });
    } else {
      setParsed(result);
    }
    setTmlSummary(result.ok ? result.summary : null);
    setTm7Summary(null);
    setKongSummary(null);
    setKongctlSummary(null);
    setConjurSummary(null);
    setShodanSummary(null);
    setScopesentrySummary(null);
    setImportedFileName(file.name);
    setConfirming(false);
  };

  const handleSample = async () => {
    const text =
      locale === 'en'
        ? (await import('../../../guide/templates/artex-verified-attacks.en.json?raw')).default
        : (await import('../../../guide/templates/artex-verified-attacks.ja.json?raw')).default;
    setParsed(parseTemplateFromJson(text));
    setImportedFileName(t('project.templateModal.sampleVerifiedAttacks'));
    setConfirming(false);
  };

  const handleApplyImport = () => {
    if (!parsed || !parsed.ok) return;
    // 指摘を持つプロジェクトは全体を置き換えるので、要素の数によらず確認する
    if (parsed.project) {
      if (!confirming) {
        setConfirming(true);
        return;
      }
      hydrateFromPersisted(parsed.project);
      close();
      return;
    }
    // 既存要素がある初回クリックはインライン確認に切り替える（実行は次クリック）。
    if (activeCount > 0 && !confirming) {
      setConfirming(true);
      return;
    }
    importTemplate(parsed.layer);
    close();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm animate-in fade-in duration-150"
      onMouseDown={close}
    >
      <div
        className="w-[560px] max-w-[92vw] max-h-[90vh] overflow-y-auto bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl p-6 flex flex-col gap-4"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold uppercase tracking-widest text-slate-300">Template</h2>
          <button
            onClick={close}
            className="text-slate-500 hover:text-slate-200 transition-colors"
            aria-label={t('project.common.close')}
          >
            <X size={16} />
          </button>
        </div>

        {/* タブ切替 */}
        <div className="grid grid-cols-2 gap-2">
          {(['export', 'import'] as const).map((tabKey) => (
            <button
              key={tabKey}
              onClick={() => setTab(tabKey)}
              className={`px-2 py-2 rounded-lg text-xs font-black border transition-all ${
                tab === tabKey
                  ? 'bg-blue-600 border-blue-400 text-white'
                  : 'bg-slate-800 border-slate-700 text-slate-400 hover:border-slate-500'
              }`}
            >
              {tabKey === 'export'
                ? t('project.templateModal.tabExport')
                : t('project.templateModal.tabImport')}
            </button>
          ))}
        </div>

        {tab === 'export' ? (
          <div className="flex flex-col gap-4">
            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.exportIntroBefore')}
              <span className="font-bold text-slate-200">{activeLayer}</span>
              {t('project.templateModal.exportIntroAfter', { count: activeCount })}
            </p>
            <label className="flex flex-col gap-1.5">
              <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
                {t('project.templateModal.nameLabel')} <span className="text-rose-400">*</span>
              </span>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t('project.templateModal.namePlaceholder')}
                className="bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-blue-500 transition-colors"
              />
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={close}
                className="px-4 py-2 text-xs font-bold uppercase tracking-wider text-slate-300 hover:text-white transition-colors"
              >
                {t('project.common.cancel')}
              </button>
              <button
                onClick={handleExport}
                disabled={name.trim() === ''}
                className="flex items-center gap-2 px-4 py-2 text-xs font-bold uppercase tracking-wider bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Download size={14} />
                {t('project.templateModal.download')}
              </button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-4">
            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.importIntro1')}
              <span className="font-bold text-slate-200">{activeLayer}</span>
              {t('project.templateModal.importIntro2')}
              <span className="font-bold text-amber-300">
                {t('project.templateModal.replaceWord')}
              </span>
              {t('project.templateModal.importIntro3')}
            </p>

            <button
              onClick={() => void handleSample()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold tracking-wider text-slate-200 border border-slate-600 hover:border-slate-400 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.sampleVerifiedAttacks')}
            </button>
            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.sampleVerifiedAttacksHint')}
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept="application/json,.json"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleFile(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => fileInputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectFile')}
            </button>

            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.kongIntro')}
            </p>
            <input
              ref={kongInputRef}
              type="file"
              accept=".yaml,.yml,.json,application/json,application/yaml"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleKongFile(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => kongInputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectKong')}
            </button>

            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.kongctlIntro')}
            </p>
            <input
              ref={kongctlInputRef}
              type="file"
              accept=".yaml,.yml,application/yaml"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleKongctlFile(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => kongctlInputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectKongctl')}
            </button>

            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.conjurIntro')}
            </p>
            <input
              ref={conjurInputRef}
              type="file"
              accept=".yaml,.yml,application/yaml"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleConjurFile(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => conjurInputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectConjur')}
            </button>

            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.shodanIntro')}
            </p>
            <input
              ref={shodanInputRef}
              type="file"
              accept=".json,.gz,.jsonl,.ndjson,application/json,application/gzip"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleShodanFile(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => shodanInputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectShodan')}
            </button>

            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.scopesentryIntro')}
            </p>
            <input
              ref={scopesentryInputRef}
              type="file"
              accept=".json,.jsonl,.ndjson,application/json"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleScopesentryFile(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => scopesentryInputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectScopesentry')}
            </button>

            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.tm7Intro')}
            </p>
            <input
              ref={tm7InputRef}
              type="file"
              accept=".tm7"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleTm7File(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => tm7InputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectTm7')}
            </button>

            <p className="text-xs text-slate-400 leading-relaxed">
              {t('project.templateModal.tmlIntro')}
            </p>
            <input
              ref={tmlInputRef}
              type="file"
              accept=".json"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleTmlFile(file);
                e.target.value = '';
              }}
            />
            <button
              onClick={() => tmlInputRef.current?.click()}
              className="flex items-center justify-center gap-2 px-4 py-3 text-xs font-bold uppercase tracking-wider bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded-lg transition-colors"
            >
              <Upload size={14} />
              {t('project.templateModal.selectTml')}
            </button>

            {importedFileName && parsed && (
              <div className="rounded-lg border border-slate-700 bg-slate-800/60 p-3 text-xs">
                <p className="text-slate-500 mb-1 truncate">{importedFileName}</p>
                {parsed.ok ? (
                  <p className="text-slate-200">
                    {t('project.templateModal.importedOpenQuote')}
                    <span className="font-bold">{parsed.name}</span>
                    {t('project.templateModal.importedStats', {
                      nodes: parsed.layer.nodes.length,
                      edges: parsed.layer.edges.length,
                      boundaries: parsed.layer.boundaries.length,
                    })}
                    {kongSummary && (
                      <span className="block text-slate-400 mt-1">
                        {t('project.templateModal.kongStats', { ...kongSummary })}
                      </span>
                    )}
                    {kongctlSummary && (
                      <span className="block text-slate-400 mt-1">
                        {t('project.templateModal.kongctlStats', { ...kongctlSummary })}
                      </span>
                    )}
                    {conjurSummary && (
                      <span className="block text-slate-400 mt-1">
                        {t('project.templateModal.conjurStats', { ...conjurSummary })}
                      </span>
                    )}
                    {shodanSummary && (
                      <span className="block text-slate-400 mt-1">
                        {t('project.templateModal.shodanStats', { ...shodanSummary })}
                      </span>
                    )}
                    {scopesentrySummary && (
                      <span className="block text-slate-400 mt-1">
                        {t('project.templateModal.scopesentryStats', { ...scopesentrySummary })}
                      </span>
                    )}
                    {tmlSummary && (
                      <>
                        <span className="block text-slate-400 mt-1">
                          {t('project.templateModal.tmlStats', {
                            nodes: tmlSummary.nodes,
                            edges: tmlSummary.edges,
                            boundaries: tmlSummary.boundaries,
                            annotations: tmlSummary.annotations,
                            threats: tmlSummary.threats,
                            controlStatuses: tmlSummary.controlStatuses,
                          })}
                        </span>
                        {tmlSummary.review.length > 0 && (
                          <span className="block text-amber-300 mt-1">
                            {t('project.templateModal.tmlReview', { count: tmlSummary.review.length })}
                          </span>
                        )}
                      </>
                    )}
                    {tm7Summary && (
                      <>
                        <span className="block text-slate-400 mt-1">
                          {t('project.templateModal.tm7Stats', {
                            nodes: tm7Summary.nodes,
                            edges: tm7Summary.edges,
                            boundaries: tm7Summary.boundaries,
                            annotations: tm7Summary.annotations,
                            threats: tm7Summary.threats,
                            controlStatuses: tm7Summary.controlStatuses,
                          })}
                        </span>
                        {tm7Summary.review.length > 0 && (
                          <span className="block text-amber-300 mt-1">
                            {t('project.templateModal.tm7Review', { count: tm7Summary.review.length })}
                          </span>
                        )}
                        {tm7Summary.skippedSurfaces.length > 0 && (
                          <span className="block text-amber-300 mt-1">
                            {t('project.templateModal.tm7Skipped', { names: tm7Summary.skippedSurfaces.join(', ') })}
                          </span>
                        )}
                      </>
                    )}
                  </p>
                ) : (
                  <p className="text-rose-400 break-words">{parsed.error}</p>
                )}
              </div>
            )}

            {confirming && (
              <div className="rounded-lg border border-amber-600/60 bg-amber-900/20 p-3 text-xs text-amber-200 leading-relaxed">
                {parsed?.ok && parsed.project
                  ? t('project.templateModal.confirmReplaceProject')
                  : t('project.templateModal.confirmReplace', {
                      layer: activeLayer,
                      count: activeCount,
                    })}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={close}
                className="px-4 py-2 text-xs font-bold uppercase tracking-wider text-slate-300 hover:text-white transition-colors"
              >
                {t('project.common.cancel')}
              </button>
              <button
                onClick={handleApplyImport}
                disabled={!parsed || !parsed.ok}
                className={`px-4 py-2 text-xs font-bold uppercase tracking-wider text-white rounded-lg transition-colors disabled:opacity-40 disabled:cursor-not-allowed ${
                  confirming ? 'bg-amber-600 hover:bg-amber-500' : 'bg-blue-600 hover:bg-blue-500'
                }`}
              >
                {confirming
                  ? t('project.templateModal.replaceButton')
                  : activeCount > 0
                    ? t('project.templateModal.replaceAndApply')
                    : t('project.templateModal.apply')}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

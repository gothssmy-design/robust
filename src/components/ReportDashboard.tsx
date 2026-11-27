import { useState } from 'react';
import {
  ArrowLeft,
  Bell,
  Check,
  Code2,
  ExternalLink,
  Loader2,
  Share2,
  Sparkles,
} from 'lucide-react';
import type { ScanReport, ScannedScriptReport } from '../types/scanner';
import { CodeViewer } from './CodeViewer';
import { HierarchyTree } from './HierarchyTree';
import { StatusBadge } from './StatusBadge';
import { TrustScoreGauge } from './TrustScoreGauge';

interface ReportDashboardProps {
  report: ScanReport;
  onBack: () => void;
  onTrackAsset: () => void;
  onInspectAssetId: (assetId: string) => Promise<void>;
  onRetryAiAnalysis: () => Promise<void>;
  isRetryingAi: boolean;
}

export function ReportDashboard({
  report,
  onBack,
  onTrackAsset,
  onInspectAssetId,
  onRetryAiAnalysis,
  isRetryingAi,
}: ReportDashboardProps) {
  const [scriptFilter, setScriptFilter] = useState<'flagged' | 'all'>(
    report.flaggedCount > 0 ? 'flagged' : 'all'
  );
  const [selectedScriptId, setSelectedScriptId] = useState<string | null>(
    report.scripts.find((s) => s.findings.length > 0)?.scriptId ??
      report.scripts[0]?.scriptId ??
      null
  );
  const [openCodeIds, setOpenCodeIds] = useState<Set<string>>(() => {
    const initial = new Set<string>();
    const firstFlagged = report.scripts.find((s) => s.findings.length > 0);
    if (firstFlagged) initial.add(firstFlagged.scriptId);
    return initial;
  });
  const [copiedShare, setCopiedShare] = useState(false);

  const toggleCodeViewer = (scriptId: string) => {
    setOpenCodeIds((prev) => {
      const next = new Set(prev);
      if (next.has(scriptId)) next.delete(scriptId);
      else next.add(scriptId);
      return next;
    });
  };

  const handleShare = async () => {
    const url = `${window.location.origin}/?report=${encodeURIComponent(report.id)}`;
    try {
      window.history.replaceState(null, '', `/?report=${encodeURIComponent(report.id)}`);
      await navigator.clipboard.writeText(url);
      setCopiedShare(true);
      setTimeout(() => setCopiedShare(false), 2000);
    } catch {
      setCopiedShare(true);
      setTimeout(() => setCopiedShare(false), 2000);
    }
  };

  const handleSelectTreeScript = (scriptId: string) => {
    setSelectedScriptId(scriptId);
    setScriptFilter('all');
    setOpenCodeIds((prev) => new Set(prev).add(scriptId));
    const el = document.getElementById(`script-card-${scriptId}`);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  };

  const displayedScripts: ScannedScriptReport[] =
    scriptFilter === 'flagged'
      ? report.scripts.filter((s) => s.findings.length > 0)
      : report.scripts;

  return (
    <main className="max-w-7xl mx-auto px-4 sm:px-6 pt-6 pb-20 space-y-6">
      {/* Top Summary Bar */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 sm:p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-3 min-w-0">
            <button
              type="button"
              onClick={onBack}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-100 transition-colors cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Back to Scanner</span>
            </button>

            <div className="flex flex-wrap items-center gap-3">
              <StatusBadge riskLevel={report.riskLevel} size="lg" />
              <h1 className="font-display text-2xl font-bold text-slate-100 truncate">
                {report.assetName}
              </h1>
            </div>

            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400 font-mono tabular-nums">
              <span>{report.assetId ? `Asset ID: ${report.assetId}` : 'Uploaded File'}</span>
              <span aria-hidden="true">·</span>
              <span>{report.totalScripts} scripts scanned</span>
              <span aria-hidden="true">·</span>
              <span className={report.flaggedCount > 0 ? 'text-red-300' : 'text-emerald-300'}>
                {report.flaggedCount} flagged
              </span>
              <span aria-hidden="true">·</span>
              <span>{report.totalInstances} instances</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 shrink-0">
            <TrustScoreGauge score={report.trustScore} riskLevel={report.riskLevel} />

            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={() => void handleShare()}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-700 bg-[#090D16] hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
              >
                {copiedShare ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                    <span>Link Copied</span>
                  </>
                ) : (
                  <>
                    <Share2 className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Share Report</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={onTrackAsset}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white transition-colors whitespace-nowrap cursor-pointer"
              >
                <Bell className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Track This Asset</span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Plain-English AI Executive Summary */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Sparkles className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
            <span>Plain-English Risk Assessment</span>
          </div>
          {!report.aiAnalyzed && (
            <button
              type="button"
              disabled={isRetryingAi}
              onClick={() => void onRetryAiAnalysis()}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:text-emerald-300 cursor-pointer disabled:opacity-50"
            >
              {isRetryingAi ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                  <span>Analyzing...</span>
                </>
              ) : (
                <span>Generate AI Explanation</span>
              )}
            </button>
          )}
        </div>
        <p className="text-sm text-slate-300 leading-relaxed">{report.summary}</p>
        {report.aiError && !report.aiAnalyzed && (
          <p className="text-xs text-amber-400/90 mt-2">
            AI analysis note: {report.aiError} — Static heuristic findings below remain complete.
          </p>
        )}
      </section>

      {/* Workspace Grid: Collapsible Hierarchy Tree + Threat Breakdown Cards */}
      <section className="grid lg:grid-cols-12 gap-6 items-start">
        {/* Hierarchy Explorer */}
        <aside className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">
              Explorer Hierarchy
            </h2>
            <span className="text-xs font-mono text-slate-400 tabular-nums">
              {report.totalScripts} scripts
            </span>
          </div>
          <div className="max-h-[540px] overflow-auto px-2">
            <HierarchyTree
              nodes={report.hierarchy}
              selectedScriptId={selectedScriptId}
              onSelectScript={handleSelectTreeScript}
            />
          </div>
        </aside>

        {/* Threat Breakdown Cards */}
        <div className="lg:col-span-8 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Script Security Breakdown
            </h2>
            <div className="flex items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-lg">
              <button
                type="button"
                onClick={() => setScriptFilter('flagged')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  scriptFilter === 'flagged'
                    ? 'bg-[#1E293B] text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Flagged Only ({report.flaggedCount})
              </button>
              <button
                type="button"
                onClick={() => setScriptFilter('all')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  scriptFilter === 'all'
                    ? 'bg-[#1E293B] text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                All Scripts ({report.totalScripts})
              </button>
            </div>
          </div>

          {displayedScripts.length === 0 ? (
            <div className="bg-[#111827] border border-slate-800 rounded-xl p-8 text-center space-y-2">
              <p className="text-sm font-medium text-slate-200">
                {report.totalScripts === 0
                  ? 'No scripts exist in this model.'
                  : 'Zero flagged threats in this asset.'}
              </p>
              <p className="text-xs text-slate-400">
                {report.totalScripts > 0
                  ? 'Switch to "All Scripts" above to inspect the clean Luau source code.'
                  : 'Static inspection confirmed this file contains only non-script instances.'}
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {displayedScripts.map((script) => {
                const isCodeOpen = openCodeIds.has(script.scriptId);
                const isHighlighted = selectedScriptId === script.scriptId;

                return (
                  <article
                    key={script.scriptId}
                    id={`script-card-${script.scriptId}`}
                    className={`bg-[#111827] border rounded-xl p-5 space-y-4 transition-colors ${
                      isHighlighted ? 'border-slate-600' : 'border-slate-800'
                    }`}
                  >
                    <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <StatusBadge riskLevel={script.riskLevel} size="sm" />
                          <h3 className="font-mono text-sm font-semibold text-slate-100 break-all">
                            {script.path}
                          </h3>
                        </div>
                        <div className="text-xs text-slate-400 font-mono tabular-nums">
                          {script.className} · Parent: {script.parentClass} · {script.lineCount} lines ·{' '}
                          {script.findings.length}{' '}
                          {script.findings.length === 1 ? 'finding' : 'findings'}
                        </div>
                      </div>

                      <button
                        type="button"
                        aria-expanded={isCodeOpen}
                        onClick={() => toggleCodeViewer(script.scriptId)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-[#090D16] hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <Code2 className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{isCodeOpen ? 'Hide Source' : 'Inspect Code'}</span>
                      </button>
                    </div>

                    {script.aiExplanation && (
                      <div className="p-3.5 rounded-lg bg-[#090D16] border border-slate-800 space-y-1.5">
                        <div className="text-xs font-semibold text-slate-200">
                          Why it was flagged
                        </div>
                        <p className="text-sm text-slate-300 leading-relaxed">
                          {script.aiExplanation}
                        </p>
                        {script.aiRecommendedAction && (
                          <p className="text-xs text-emerald-400 pt-1">
                            Recommended action: {script.aiRecommendedAction}
                          </p>
                        )}
                      </div>
                    )}

                    {script.findings.length > 0 && (
                      <ul className="divide-y divide-slate-800/70 border border-slate-800 rounded-lg bg-[#090D16]/60">
                        {script.findings.map((finding) => (
                          <li key={finding.id} className="p-3 text-xs space-y-1">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-slate-100">
                                {finding.ruleName}
                              </span>
                              <span
                                className={`font-mono tabular-nums ${
                                  finding.severity === 'Critical'
                                    ? 'text-red-400'
                                    : finding.severity === 'High'
                                    ? 'text-amber-400'
                                    : 'text-slate-300'
                                }`}
                              >
                                {finding.severity} · Line {finding.line}
                              </span>
                            </div>
                            <p className="text-slate-400">{finding.description}</p>
                          </li>
                        ))}
                      </ul>
                    )}

                    {isCodeOpen && (
                      <CodeViewer source={script.source} findings={script.findings} />
                    )}
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* External Dependencies Table */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              External Dependencies &amp; Network Endpoints
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Third-party require(AssetID) modules and external HTTP endpoints referenced across scripts.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {report.externalDependencies.length} found
          </span>
        </div>

        {report.externalDependencies.length === 0 ? (
          <div className="p-6 text-sm text-slate-400">
            No external Asset ID require() calls or external HTTP URLs were detected.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Target Asset ID / URL</th>
                  <th className="py-3 px-4">Script Path</th>
                  <th className="py-3 px-4 text-right">Line</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {report.externalDependencies.map((dep) => (
                  <tr key={dep.id} className="hover:bg-slate-800/35">
                    <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap">
                      {dep.kind === 'require' ? 'require(ID)' : 'HTTP URL'}
                    </td>
                    <td className="py-3 px-4 font-mono text-amber-300 max-w-xs truncate">
                      {dep.target}
                      <div className="font-sans text-[11px] text-slate-400 mt-0.5 whitespace-normal">
                        {dep.riskNote}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300 max-w-xs truncate">
                      {dep.scriptPath}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">
                      {dep.line}
                    </td>
                    <td className="py-3 px-4 text-right">
                      {dep.kind === 'require' ? (
                        <button
                          type="button"
                          onClick={() => void onInspectAssetId(dep.target)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-700 hover:bg-slate-800 text-slate-200 font-medium whitespace-nowrap cursor-pointer"
                        >
                          <span>Scan Module</span>
                          <ExternalLink className="w-3 h-3" aria-hidden="true" />
                        </button>
                      ) : (
                        <span className="text-slate-500">External Host</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </main>
  );
}

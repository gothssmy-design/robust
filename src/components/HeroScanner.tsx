import { useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  FileUp,
  Globe,
  Loader2,
  Search,
  Shield,
} from 'lucide-react';
import type { PublicFeedItem } from '../types/scanner';
import { StatusBadge } from './StatusBadge';

interface HeroScannerProps {
  onScanFile: (file: File) => Promise<void>;
  onScanAssetId: (assetInput: string) => Promise<void>;
  onScanSample: (key: 'malicious-tree' | 'suspicious-admin' | 'safe-obby') => Promise<void>;
  onOpenFeedReport: (id: string) => Promise<void>;
  publicFeed: PublicFeedItem[];
  isScanning: boolean;
  scanStatusText: string;
  errorMessage: string | null;
  onClearError: () => void;
}

const DETECTION_RULES = [
  {
    title: 'External Module Loading',
    detail: 'Flags remote require(AssetID) calls and dynamic loaders that pull closed-source Luau at runtime.',
  },
  {
    title: 'Obfuscation & Env Hijacking',
    detail: 'Detects getfenv, setfenv, loadstring, string.char chains, hex/byte escapes, and 2,000+ char single-line payloads.',
  },
  {
    title: 'Hidden Asset Injection',
    detail: 'Catches InsertService:LoadAsset, game:GetObjects, and unauthorized MarketplaceService purchase prompts.',
  },
  {
    title: 'Data Exfiltration',
    detail: 'Identifies HttpService:PostAsync and RequestAsync calls targeting external webhooks, including Discord.',
  },
  {
    title: 'Suspicious Naming & Hiding',
    detail: 'Surfaces scripts buried inside Weld, Snap, or Part instances or disguised with blank Unicode whitespace names.',
  },
];

function formatRelativeTime(iso: string): string {
  const diffMs = Math.max(0, Date.now() - new Date(iso).getTime());
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function HeroScanner({
  onScanFile,
  onScanAssetId,
  onScanSample,
  onOpenFeedReport,
  publicFeed,
  isScanning,
  scanStatusText,
  errorMessage,
  onClearError,
}: HeroScannerProps) {
  const [activeTab, setActiveTab] = useState<'file' | 'asset'>('file');
  const [assetInput, setAssetInput] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleFileChange = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    onClearError();
    void onScanFile(files[0]);
  };

  const handleAssetSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onClearError();
    void onScanAssetId(assetInput);
  };

  return (
    <main className="max-w-7xl mx-auto px-4 sm:px-6 pt-10 pb-20 space-y-16">
      {/* Hero & Scanner Console */}
      <section id="scanner-console" className="grid lg:grid-cols-12 gap-10 items-start">
        <div className="lg:col-span-5 space-y-5 pt-2">
          <div className="text-xs font-medium text-emerald-400 tracking-wide">
            Pre-Import Roblox Studio Security
          </div>
          <h1 className="font-display text-4xl sm:text-5xl font-bold tracking-tight text-slate-100 leading-[1.1] text-balance max-w-xl">
            Inspect Roblox Models Before You Open Studio
          </h1>
          <p className="text-base text-slate-400 leading-relaxed max-w-lg">
            Safely parse binary and XML Roblox files or Creator Store Asset IDs without executing a single line of Luau. Detect hidden Weld backdoors, obfuscated payloads, and Discord webhooks in seconds.
          </p>

          <div className="pt-2 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-slate-400">
            <span>Supports .rbxm, .rbxmx, .rbxl</span>
            <span className="hidden sm:inline" aria-hidden="true">·</span>
            <span>Up to 50 MB</span>
            <span className="hidden sm:inline" aria-hidden="true">·</span>
            <span>Plain-English AI Explanations</span>
          </div>
        </div>

        {/* Two-Tab Scanner Card */}
        <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-5 sm:p-6">
          <div
            role="tablist"
            aria-label="Scan input mode"
            className="grid grid-cols-2 gap-1 p-1 bg-[#090D16] border border-slate-800 rounded-lg mb-5"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'file'}
              onClick={() => {
                setActiveTab('file');
                onClearError();
              }}
              className={`flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'file'
                  ? 'bg-[#1E293B] text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileUp className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Upload File</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'asset'}
              onClick={() => {
                setActiveTab('asset');
                onClearError();
              }}
              className={`flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                activeTab === 'asset'
                  ? 'bg-[#1E293B] text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Check Asset ID</span>
            </button>
          </div>

          {errorMessage && (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2.5 p-3.5 rounded-lg border border-red-500/40 bg-red-500/10 text-sm text-red-200"
            >
              <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          )}

          {activeTab === 'file' ? (
            <div className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  handleFileChange(e.dataTransfer.files);
                }}
                className={`border-2 border-dashed rounded-xl p-8 text-center transition-colors ${
                  isDragging
                    ? 'border-emerald-500 bg-emerald-500/10'
                    : 'border-slate-700/80 bg-[#090D16]/70 hover:border-slate-600'
                }`}
              >
                <input
                  ref={fileInputRef}
                  id="rbx-file-upload"
                  type="file"
                  accept=".rbxm,.rbxmx,.rbxl,.rbxlx"
                  onChange={(e) => handleFileChange(e.target.files)}
                  className="hidden"
                  tabIndex={-1}
                  aria-hidden="true"
                  disabled={isScanning}
                />
                <div className="mx-auto w-12 h-12 rounded-lg bg-slate-800/80 border border-slate-700 flex items-center justify-center mb-3">
                  {isScanning ? (
                    <Loader2 className="w-5 h-5 text-emerald-400 animate-spin" aria-hidden="true" />
                  ) : (
                    <FileUp className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                  )}
                </div>
                <p className="text-sm font-medium text-slate-100">
                  {isScanning
                    ? scanStatusText
                    : 'Drag and drop your .rbxm, .rbxmx, or .rbxl file'}
                </p>
                <p className="text-xs text-slate-400 mt-1">
                  Parsed statically on the server up to 50 MB without running any code
                </p>
                <div className="mt-4">
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => fileInputRef.current?.click()}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium bg-emerald-600 hover:bg-emerald-500 text-white transition-colors cursor-pointer disabled:opacity-60"
                  >
                    <span>Select Roblox File</span>
                  </button>
                </div>
              </div>

              {/* Sample Test Fixtures */}
              <div className="pt-1 flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-t border-slate-800/80">
                <span className="text-xs text-slate-400 pt-2 sm:pt-0">
                  Test with a sample model:
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => void onScanSample('malicious-tree')}
                    className="px-3 py-1.5 text-xs font-medium rounded-md border border-red-500/35 bg-red-500/10 hover:bg-red-500/20 text-red-300 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50"
                  >
                    Infected Tree (.rbxmx)
                  </button>
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => void onScanSample('suspicious-admin')}
                    className="px-3 py-1.5 text-xs font-medium rounded-md border border-amber-500/35 bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50"
                  >
                    Admin Loader (.rbxmx)
                  </button>
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => void onScanSample('safe-obby')}
                    className="px-3 py-1.5 text-xs font-medium rounded-md border border-emerald-500/35 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50"
                  >
                    Obby Checkpoints (.rbxmx)
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <form onSubmit={handleAssetSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="roblox-asset-input"
                  className="block text-sm font-medium text-slate-200 mb-2"
                >
                  Roblox Creator Store URL or Numeric Asset ID
                </label>
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <div className="relative flex-1">
                    <Search
                      className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                      aria-hidden="true"
                    />
                    <input
                      id="roblox-asset-input"
                      type="text"
                      value={assetInput}
                      onChange={(e) => setAssetInput(e.target.value)}
                      placeholder="https://create.roblox.com/store/asset/4928174821 or 4928174821"
                      disabled={isScanning}
                      className="w-full pl-10 pr-3.5 py-2.5 rounded-lg bg-[#090D16] border border-slate-700 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500 font-mono"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={isScanning}
                    className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
                  >
                    {isScanning ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                        <span>Scanning...</span>
                      </>
                    ) : (
                      <>
                        <span>Check Asset</span>
                        <ArrowRight className="w-4 h-4" aria-hidden="true" />
                      </>
                    )}
                  </button>
                </div>
              </div>

              <div className="pt-2 flex flex-wrap items-center gap-2 border-t border-slate-800/80">
                <span className="text-xs text-slate-400">Sample Asset IDs:</span>
                {[
                  { id: '4928174821', label: '4928174821 (Pine Tree)' },
                  { id: '3239236979', label: '3239236979 (Admin Loader)' },
                  { id: '7710482910', label: '7710482910 (Obby Kit)' },
                ].map((ex) => (
                  <button
                    key={ex.id}
                    type="button"
                    disabled={isScanning}
                    onClick={() => {
                      setAssetInput(ex.id);
                      onClearError();
                      void onScanAssetId(ex.id);
                    }}
                    className="px-2.5 py-1 text-xs font-mono rounded-md border border-slate-700 bg-[#090D16] hover:bg-slate-800 text-slate-300 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    {ex.label}
                  </button>
                ))}
              </div>
            </form>
          )}
        </div>
      </section>

      {/* Static Scanner Engine Rules */}
      <section id="detection-rules" className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2 border-b border-slate-800/80 pb-4">
          <div>
            <h2 className="font-display text-2xl font-semibold text-slate-100">
              Five-Layer Static Luau Inspection
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Every Script, LocalScript, and ModuleScript is indexed by full Studio hierarchy path and scored before AI translation.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-400 tabular-nums shrink-0">
            5 Active Rulesets
          </span>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-4">
          {DETECTION_RULES.map((rule, idx) => (
            <div
              key={rule.title}
              className="bg-[#111827] border border-slate-800 rounded-xl p-4 space-y-2"
            >
              <div className="text-xs font-mono text-emerald-400 tabular-nums">
                0{idx + 1}.
              </div>
              <h3 className="text-sm font-semibold text-slate-100">
                {rule.title}
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                {rule.detail}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Public Threat Feed */}
      <section id="threat-feed" className="space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
          <div>
            <h2 className="font-display text-2xl font-semibold text-slate-100">
              Recent Public Threat Feed
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              The 5 most recently scanned public Asset IDs and models across the community.
            </p>
          </div>
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Shield className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
            <span>Click any asset to view full report</span>
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-xl overflow-hidden">
          {publicFeed.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              No public scans recorded yet. Upload a model or check an Asset ID above to run the first scan.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                    <th className="py-3 px-4">Asset / Model</th>
                    <th className="py-3 px-4">Verdict</th>
                    <th className="py-3 px-4 text-right">Trust Score</th>
                    <th className="py-3 px-4 text-right">Flagged</th>
                    <th className="py-3 px-4 text-right">Scanned</th>
                    <th className="py-3 px-4 text-right">Report</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-sm">
                  {publicFeed.slice(0, 5).map((item) => (
                    <tr
                      key={item.id}
                      className="hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3.5 px-4 max-w-xs">
                        <div className="font-medium text-slate-100 truncate">
                          {item.assetName}
                        </div>
                        <div className="text-xs text-slate-400 mt-0.5 font-mono truncate">
                          {item.assetId ? `Asset #${item.assetId}` : 'Local File'}
                          {' · '}
                          {item.totalScripts} {item.totalScripts === 1 ? 'script' : 'scripts'}
                        </div>
                      </td>
                      <td className="py-3.5 px-4">
                        <StatusBadge riskLevel={item.riskLevel} size="sm" />
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-200">
                        {item.trustScore}/100
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-300">
                        {item.flaggedCount}/{item.totalScripts}
                      </td>
                      <td className="py-3.5 px-4 text-right text-xs text-slate-400 tabular-nums whitespace-nowrap">
                        {formatRelativeTime(item.lastScannedAt)}
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => void onOpenFeedReport(item.id)}
                          className="px-3 py-1.5 text-xs font-medium rounded-md border border-slate-700 hover:bg-slate-800 text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    </main>
  );
}

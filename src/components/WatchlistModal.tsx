import type { User } from 'firebase/auth';
import { Bell, LogIn, X } from 'lucide-react';
import type { AssetWatcherRecord } from '../types/scanner';

interface WatchlistModalProps {
  isOpen: boolean;
  user: User | null;
  watchers: AssetWatcherRecord[];
  onClose: () => void;
  onSignIn: () => Promise<void>;
  onInspectAssetId: (assetId: string) => Promise<void>;
}

export function WatchlistModal({
  isOpen,
  user,
  watchers,
  onClose,
  onSignIn,
  onInspectAssetId,
}: WatchlistModalProps) {
  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="watchlist-modal-title"
    >
      <div className="w-full max-w-lg bg-[#111827] border border-slate-700 rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Bell className="w-5 h-5 text-emerald-400 shrink-0" aria-hidden="true" />
            <h2 id="watchlist-modal-title" className="font-display text-lg font-semibold text-slate-100">
              Tracked Assets Watchlist
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Watchlist modal"
            className="p-1 text-slate-400 hover:text-slate-100 cursor-pointer"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        {!user && (
          <div className="p-3.5 rounded-lg bg-[#090D16] border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <p className="text-xs text-slate-400">
              Sign in with Google to sync your tracked assets and webhook alerts permanently across devices.
            </p>
            <button
              type="button"
              onClick={() => void onSignIn()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white whitespace-nowrap shrink-0 cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Sign in with Google</span>
            </button>
          </div>
        )}

        {watchers.length === 0 ? (
          <div className="py-8 text-center text-sm text-slate-400">
            No Asset IDs tracked yet. Open any security report and click &ldquo;Track This Asset&rdquo; to set up Discord or email alerts.
          </div>
        ) : (
          <ul className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-[#090D16] max-h-72 overflow-auto">
            {watchers.map((w) => (
              <li key={w.id} className="p-3.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-100 truncate">
                    {w.assetName}
                  </div>
                  <div className="text-xs font-mono text-slate-400 mt-0.5">
                    Asset #{w.assetId} · {w.channel === 'discord' ? 'Discord Webhook' : w.alertEmail}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    void onInspectAssetId(w.assetId);
                  }}
                  className="px-3 py-1.5 rounded-md border border-slate-700 hover:bg-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap cursor-pointer"
                >
                  Re-Scan
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

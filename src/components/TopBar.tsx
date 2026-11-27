import type { User } from 'firebase/auth';

interface TopBarProps {
  onNavigateHome: () => void;
  onOpenWatchlist: () => void;
  user: User | null;
  onAuthAction: () => void;
  hasActiveReport: boolean;
}

export function TopBar({
  onNavigateHome,
  onOpenWatchlist,
  user,
  onAuthAction,
  hasActiveReport,
}: TopBarProps) {
  return (
    <header className="border-b border-slate-800/80 bg-[#090D16]/95 backdrop-blur-sm sticky top-0 z-30">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
        {/* Zone 1: Single text element wordmark */}
        <button
          type="button"
          onClick={onNavigateHome}
          className="font-display text-xl font-bold tracking-tight text-slate-100 hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          RoGuard
        </button>

        {/* Zone 2: 4 concise single-line navigation links */}
        <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-400">
          <a
            href="#scanner-console"
            onClick={(e) => {
              if (hasActiveReport) {
                e.preventDefault();
                onNavigateHome();
              }
            }}
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Scanner
          </a>
          <a
            href="#detection-rules"
            onClick={(e) => {
              if (hasActiveReport) {
                e.preventDefault();
                onNavigateHome();
              }
            }}
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Detection Rules
          </a>
          <a
            href="#threat-feed"
            onClick={(e) => {
              if (hasActiveReport) {
                e.preventDefault();
                onNavigateHome();
              }
            }}
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Threat Feed
          </a>
          <button
            type="button"
            onClick={onOpenWatchlist}
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Watchlist
          </button>
        </nav>

        {/* Zone 3: 1 primary action */}
        <div className="flex items-center shrink-0">
          {hasActiveReport ? (
            <button
              type="button"
              onClick={onNavigateHome}
              className="px-4 py-2 text-sm font-medium rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              New Scan
            </button>
          ) : (
            <button
              type="button"
              onClick={onAuthAction}
              className="px-4 py-2 text-sm font-medium rounded-lg border border-slate-700 bg-[#111827] hover:bg-slate-800 text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {user ? 'Sign Out' : 'Sign In'}
            </button>
          )}
        </div>
      </div>
    </header>
  );
}

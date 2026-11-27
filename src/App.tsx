import { useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { ErrorBoundary } from './components/ErrorBoundary';
import { HeroScanner } from './components/HeroScanner';
import { ReportDashboard } from './components/ReportDashboard';
import { TopBar } from './components/TopBar';
import { TrackAssetModal } from './components/TrackAssetModal';
import { WatchlistModal } from './components/WatchlistModal';
import {
  auth,
  persistScanToFirestore,
  persistWatcherToFirestore,
  signInWithGoogle,
  signOutUser,
  subscribeToPublicScans,
  subscribeToUserWatchers,
  syncUserProfile,
  testFirestoreConnection,
} from './lib/firebase';
import type {
  AssetWatcherRecord,
  PublicFeedItem,
  ScanReport,
} from './types/scanner';

function RoGuardApp() {
  const [user, setUser] = useState<User | null>(null);
  const [activeReport, setActiveReport] = useState<ScanReport | null>(null);
  const [publicFeed, setPublicFeed] = useState<PublicFeedItem[]>([]);
  const [watchers, setWatchers] = useState<AssetWatcherRecord[]>([]);

  const [isScanning, setIsScanning] = useState(false);
  const [scanStatusText, setScanStatusText] = useState('Parsing Roblox hierarchy...');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isRetryingAi, setIsRetryingAi] = useState(false);

  const [isTrackModalOpen, setIsTrackModalOpen] = useState(false);
  const [isWatchlistOpen, setIsWatchlistOpen] = useState(false);

  const refreshServerFeed = async () => {
    try {
      const res = await fetch('/api/public-feed');
      if (res.ok) {
        const data = (await res.json()) as { items: PublicFeedItem[] };
        if (Array.isArray(data.items) && data.items.length > 0) {
          setPublicFeed((prev) => {
            const merged = new Map<string, PublicFeedItem>();
            for (const item of data.items) merged.set(item.id, item);
            for (const item of prev) {
              if (!merged.has(item.id)) merged.set(item.id, item);
            }
            return Array.from(merged.values())
              .sort((a, b) => new Date(b.lastScannedAt).getTime() - new Date(a.lastScannedAt).getTime())
              .slice(0, 5);
          });
        }
      }
    } catch {
      // Ignore transient network failures
    }
  };

  useEffect(() => {
    void testFirestoreConnection();
    void refreshServerFeed();

    // Load shared report if ?report=<id> is in URL
    const params = new URLSearchParams(window.location.search);
    const sharedReportId = params.get('report');
    if (sharedReportId) {
      void fetch(`/api/reports/${encodeURIComponent(sharedReportId)}`)
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          if (data?.report) {
            setActiveReport(data.report as ScanReport);
          }
        })
        .catch(() => {});
    }

    const unsubAuth = onAuthStateChanged(auth, (nextUser) => {
      setUser(nextUser);
      if (nextUser) {
        void syncUserProfile(nextUser).catch(() => {});
      }
    });

    const unsubPublic = subscribeToPublicScans(
      (fsItems) => {
        if (fsItems.length > 0) {
          setPublicFeed((prev) => {
            const merged = new Map<string, PublicFeedItem>();
            for (const item of fsItems) merged.set(item.id, item);
            for (const item of prev) {
              if (!merged.has(item.id)) merged.set(item.id, item);
            }
            return Array.from(merged.values())
              .sort((a, b) => new Date(b.lastScannedAt).getTime() - new Date(a.lastScannedAt).getTime())
              .slice(0, 5);
          });
        }
      },
      () => {
        // Fallback smoothly to server feed if unauthenticated or rules deny
      }
    );

    return () => {
      unsubAuth();
      unsubPublic();
    };
  }, []);

  useEffect(() => {
    if (!user) return;
    const unsubWatchers = subscribeToUserWatchers(
      user.uid,
      (fsWatchers) => {
        setWatchers((prev) => {
          const merged = new Map<string, AssetWatcherRecord>();
          for (const w of fsWatchers) merged.set(w.id, w);
          for (const w of prev) {
            if (!merged.has(w.id)) merged.set(w.id, w);
          }
          return Array.from(merged.values());
        });
      },
      () => {}
    );
    return () => unsubWatchers();
  }, [user]);

  const handleReportReceived = async (report: ScanReport) => {
    setActiveReport(report);
    window.history.replaceState(null, '', `/?report=${encodeURIComponent(report.id)}`);
    void refreshServerFeed();
    if (user?.emailVerified) {
      try {
        await persistScanToFirestore(report, user.uid, true);
      } catch {
        // Keep report active even if Firestore quota or sync fails
      }
    }
  };

  const handleScanFile = async (file: File) => {
    if (file.size > 50 * 1024 * 1024) {
      setErrorMessage('File exceeds the 50 MB limit.');
      return;
    }

    setIsScanning(true);
    setScanStatusText('Parsing binary/XML instances & scanning Luau scripts...');
    setErrorMessage(null);

    try {
      const formData = new FormData();
      formData.append('file', file);
      const res = await fetch('/api/scan-file', {
        method: 'POST',
        body: formData,
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || 'Failed to scan uploaded file.');
      }
      await handleReportReceived(data.report as ScanReport);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to scan file.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleScanSample = async (key: 'malicious-tree' | 'suspicious-admin' | 'safe-obby') => {
    setIsScanning(true);
    setScanStatusText('Parsing sample Roblox model & analyzing flagged Luau...');
    setErrorMessage(null);

    try {
      const res = await fetch('/api/scan-sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || 'Sample scan failed.');
      }
      await handleReportReceived(data.report as ScanReport);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : 'Sample scan failed.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleScanAssetId = async (assetInput: string) => {
    if (!assetInput.trim()) {
      setErrorMessage('Enter a Roblox Asset ID or Creator Store URL.');
      return;
    }

    setIsScanning(true);
    setScanStatusText('Fetching Roblox asset package & inspecting scripts...');
    setErrorMessage(null);

    try {
      const res = await fetch('/api/scan-asset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ assetInput }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || 'Failed to scan Roblox Asset ID.');
      }
      await handleReportReceived(data.report as ScanReport);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to scan Roblox Asset ID.');
    } finally {
      setIsScanning(false);
    }
  };

  const handleOpenFeedReport = async (id: string) => {
    setErrorMessage(null);
    try {
      const res = await fetch(`/api/reports/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok || !data?.report) {
        throw new Error(data?.error || 'Report not found.');
      }
      setActiveReport(data.report as ScanReport);
      window.history.replaceState(null, '', `/?report=${encodeURIComponent(id)}`);
    } catch (err: unknown) {
      setErrorMessage(err instanceof Error ? err.message : 'Could not open report.');
    }
  };

  const handleRetryAi = async () => {
    if (!activeReport) return;
    setIsRetryingAi(true);
    try {
      const flagged = activeReport.scripts.filter((s) => s.findings.length > 0);
      const res = await fetch('/api/analyze-code', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          assetName: activeReport.assetName,
          riskLevel: activeReport.riskLevel,
          trustScore: activeReport.trustScore,
          flaggedScripts: flagged,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || 'AI analysis failed.');
      }
      const byPath = new Map<string, { verdict: ScanReport['riskLevel']; plainEnglishExplanation: string; recommendedAction: string }>(
        (data.scriptAnalyses ?? []).map((a: { scriptPath: string; verdict: ScanReport['riskLevel']; plainEnglishExplanation: string; recommendedAction: string }) => [a.scriptPath, a])
      );
      setActiveReport((prev) =>
        prev
          ? {
              ...prev,
              riskLevel: data.overallVerdict || prev.riskLevel,
              summary: data.executiveSummary || prev.summary,
              aiAnalyzed: true,
              aiError: undefined,
              scripts: prev.scripts.map((s) => {
                const match = byPath.get(s.path);
                if (!match) return s;
                return {
                  ...s,
                  aiVerdict: match.verdict,
                  aiExplanation: match.plainEnglishExplanation,
                  aiRecommendedAction: match.recommendedAction,
                };
              }),
            }
          : prev
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'AI analysis failed.';
      setActiveReport((prev) => (prev ? { ...prev, aiError: msg } : prev));
    } finally {
      setIsRetryingAi(false);
    }
  };

  const handleCreateWatcher = async (params: {
    assetId: string;
    assetName: string;
    channel: 'discord' | 'email';
    discordWebhookUrl?: string;
    alertEmail?: string;
    sendTestPing: boolean;
  }) => {
    const res = await fetch('/api/watch-asset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.error || 'Failed to save asset watcher.');
    }

    const newWatcher: AssetWatcherRecord = {
      id: data.watcher.id,
      assetId: params.assetId,
      assetName: params.assetName,
      channel: params.channel,
      discordWebhookUrl: params.discordWebhookUrl,
      alertEmail: params.alertEmail,
      createdAt: data.watcher.createdAt,
    };

    setWatchers((prev) => [newWatcher, ...prev]);

    if (user?.emailVerified) {
      try {
        await persistWatcherToFirestore({
          id: newWatcher.id,
          assetId: params.assetId,
          assetName: params.assetName,
          channel: params.channel,
          discordWebhookUrl: params.discordWebhookUrl,
          alertEmail: params.alertEmail,
          ownerUid: user.uid,
        });
      } catch {
        // Already saved on server session
      }
    }

    return { webhookPinged: Boolean(data.webhookPinged) };
  };

  const handleAuthAction = async () => {
    if (user) {
      await signOutUser();
    } else {
      await signInWithGoogle();
    }
  };

  const navigateHome = () => {
    setActiveReport(null);
    setErrorMessage(null);
    window.history.replaceState(null, '', '/');
  };

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100 flex flex-col">
      <TopBar
        onNavigateHome={navigateHome}
        onOpenWatchlist={() => setIsWatchlistOpen(true)}
        user={user}
        onAuthAction={() => void handleAuthAction()}
        hasActiveReport={Boolean(activeReport)}
      />

      <div className="flex-1">
        {activeReport ? (
          <ReportDashboard
            report={activeReport}
            onBack={navigateHome}
            onTrackAsset={() => setIsTrackModalOpen(true)}
            onInspectAssetId={handleScanAssetId}
            onRetryAiAnalysis={handleRetryAi}
            isRetryingAi={isRetryingAi}
          />
        ) : (
          <HeroScanner
            onScanFile={handleScanFile}
            onScanAssetId={handleScanAssetId}
            onScanSample={handleScanSample}
            onOpenFeedReport={handleOpenFeedReport}
            publicFeed={publicFeed}
            isScanning={isScanning}
            scanStatusText={scanStatusText}
            errorMessage={errorMessage}
            onClearError={() => setErrorMessage(null)}
          />
        )}
      </div>

      <footer className="border-t border-slate-800/80 py-6 px-4 sm:px-6 text-xs text-slate-500">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>RoGuard · Static Luau &amp; Roblox Model Security Inspector</span>
          <span>Parses .rbxm, .rbxmx, .rbxl, and Creator Store assets safely without execution</span>
        </div>
      </footer>

      {activeReport && (
        <TrackAssetModal
          isOpen={isTrackModalOpen}
          defaultAssetId={activeReport.assetId}
          defaultAssetName={activeReport.assetName}
          onClose={() => setIsTrackModalOpen(false)}
          onSubmitWatch={handleCreateWatcher}
        />
      )}

      <WatchlistModal
        isOpen={isWatchlistOpen}
        user={user}
        watchers={watchers}
        onClose={() => setIsWatchlistOpen(false)}
        onSignIn={async () => {
          await signInWithGoogle();
        }}
        onInspectAssetId={handleScanAssetId}
      />
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <RoGuardApp />
    </ErrorBoundary>
  );
}

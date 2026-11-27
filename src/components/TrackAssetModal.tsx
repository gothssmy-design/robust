import { useState } from 'react';
import { Bell, CheckCircle2, Loader2, X } from 'lucide-react';

interface TrackAssetModalProps {
  isOpen: boolean;
  defaultAssetId?: string;
  defaultAssetName: string;
  onClose: () => void;
  onSubmitWatch: (params: {
    assetId: string;
    assetName: string;
    channel: 'discord' | 'email';
    discordWebhookUrl?: string;
    alertEmail?: string;
    sendTestPing: boolean;
  }) => Promise<{ webhookPinged?: boolean }>;
}

export function TrackAssetModal({
  isOpen,
  defaultAssetId,
  defaultAssetName,
  onClose,
  onSubmitWatch,
}: TrackAssetModalProps) {
  const [assetId, setAssetId] = useState(defaultAssetId ?? '');
  const [channel, setChannel] = useState<'discord' | 'email'>('discord');
  const [discordWebhookUrl, setDiscordWebhookUrl] = useState('');
  const [alertEmail, setAlertEmail] = useState('');
  const [sendTestPing, setSendTestPing] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);

    const cleanId = assetId.trim();
    if (!/^\d{1,15}$/.test(cleanId)) {
      setError('Enter a valid numeric Roblox Asset ID to track.');
      return;
    }

    if (channel === 'discord') {
      const ok = /^https:\/\/(discord\.com|discordapp\.com)\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+$/.test(
        discordWebhookUrl.trim()
      );
      if (!ok) {
        setError('Enter a valid HTTPS Discord Webhook URL (https://discord.com/api/webhooks/...).');
        return;
      }
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(alertEmail.trim())) {
      setError('Enter a valid email address.');
      return;
    }

    setIsSubmitting(true);
    try {
      const res = await onSubmitWatch({
        assetId: cleanId,
        assetName: defaultAssetName,
        channel,
        discordWebhookUrl: channel === 'discord' ? discordWebhookUrl.trim() : undefined,
        alertEmail: channel === 'email' ? alertEmail.trim() : undefined,
        sendTestPing,
      });
      setSuccessMsg(
        channel === 'discord'
          ? res.webhookPinged
            ? `Tracking Asset #${cleanId}. Confirmation alert sent to Discord.`
            : `Tracking Asset #${cleanId}. Alerts will fire if this asset is updated or flagged.`
          : `Tracking Asset #${cleanId} for ${alertEmail.trim()}.`
      );
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to save asset watcher.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="track-modal-title"
    >
      <div className="w-full max-w-md bg-[#111827] border border-slate-700 rounded-xl p-6 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Bell className="w-5 h-5 text-emerald-400 shrink-0" aria-hidden="true" />
            <h2 id="track-modal-title" className="font-display text-lg font-semibold text-slate-100">
              Track This Asset
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Track This Asset modal"
            className="p-1 text-slate-400 hover:text-slate-100 cursor-pointer"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          Receive an instant notification if <strong className="text-slate-200">{defaultAssetName}</strong> is updated by its creator or flagged for new malicious behavior.
        </p>

        {error && (
          <div role="alert" className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-200">
            {error}
          </div>
        )}

        {successMsg && (
          <div className="p-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-xs text-emerald-200 flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{successMsg}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="watch-asset-id" className="block text-xs font-medium text-slate-300 mb-1.5">
              Roblox Asset ID
            </label>
            <input
              id="watch-asset-id"
              type="text"
              value={assetId}
              onChange={(e) => setAssetId(e.target.value)}
              placeholder="e.g. 4928174821"
              className="w-full px-3 py-2 rounded-lg bg-[#090D16] border border-slate-700 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="grid grid-cols-2 gap-1 p-1 bg-[#090D16] border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setChannel('discord')}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                channel === 'discord' ? 'bg-[#1E293B] text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Discord Webhook
            </button>
            <button
              type="button"
              onClick={() => setChannel('email')}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                channel === 'email' ? 'bg-[#1E293B] text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Email Alert
            </button>
          </div>

          {channel === 'discord' ? (
            <div className="space-y-3">
              <div>
                <label htmlFor="watch-webhook" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Discord Webhook URL
                </label>
                <input
                  id="watch-webhook"
                  type="url"
                  value={discordWebhookUrl}
                  onChange={(e) => setDiscordWebhookUrl(e.target.value)}
                  placeholder="https://discord.com/api/webhooks/..."
                  className="w-full px-3 py-2 rounded-lg bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sendTestPing}
                  onChange={(e) => setSendTestPing(e.target.checked)}
                  className="rounded border-slate-700 bg-[#090D16]"
                />
                <span>Send confirmation ping to webhook now</span>
              </label>
            </div>
          ) : (
            <div>
              <label htmlFor="watch-email" className="block text-xs font-medium text-slate-300 mb-1.5">
                Alert Email Address
              </label>
              <input
                id="watch-email"
                type="email"
                value={alertEmail}
                onChange={(e) => setAlertEmail(e.target.value)}
                placeholder="security@yourstudio.com"
                className="w-full px-3 py-2 rounded-lg bg-[#090D16] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          )}

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg border border-slate-700 text-xs font-medium text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Close
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white cursor-pointer disabled:opacity-50"
            >
              {isSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />}
              <span>Save Watcher</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import multer from 'multer';
import { createServer as createViteServer } from 'vite';
import { analyzeFlaggedScriptsWithGemini } from './lib/ai-analyzer.ts';
import { parseRobloxFile } from './lib/rbx-parser.ts';
import { buildSeedReports, SAMPLE_FIXTURES } from './lib/sample-fixtures.ts';
import { runStaticScan } from './lib/scanner.ts';
import type {
  AssetWatcherRecord,
  PublicFeedItem,
  ScanReport,
} from './src/types/scanner.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.use(express.json({ limit: '5mb' }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 50 * 1024 * 1024, // 50MB limit per user spec
  },
});

// In-memory store seeded with realistic Roblox Asset reports for fast caching & threat feed
const reportStore = new Map<string, ScanReport>();
const hashToReportId = new Map<string, string>();
const assetIdToReportId = new Map<string, string>();
const publicFeed: PublicFeedItem[] = [];
const serverWatchers: AssetWatcherRecord[] = [];

const seeded = buildSeedReports();
for (const r of seeded.reports) {
  reportStore.set(r.id, r);
  if (r.assetId) assetIdToReportId.set(r.assetId, r.id);
}
publicFeed.push(...seeded.feed);

function upsertFeedItem(report: ScanReport) {
  const item: PublicFeedItem = {
    id: report.id,
    assetId: report.assetId,
    fileHash: report.fileHash,
    assetName: report.assetName,
    sourceType: report.sourceType,
    riskLevel: report.riskLevel,
    trustScore: report.trustScore,
    totalScripts: report.totalScripts,
    flaggedCount: report.flaggedCount,
    summary: report.summary,
    lastScannedAt: report.scannedAt,
  };
  const existingIdx = publicFeed.findIndex((x) => x.id === report.id);
  if (existingIdx !== -1) {
    publicFeed.splice(existingIdx, 1);
  }
  publicFeed.unshift(item);
  if (publicFeed.length > 30) {
    publicFeed.length = 30;
  }
}

function isValidDiscordWebhookUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.hostname !== 'discord.com' && parsed.hostname !== 'discordapp.com') {
      return false;
    }
    return /^\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+$/.test(parsed.pathname);
  } catch {
    return false;
  }
}

async function notifyDiscordWatchers(report: ScanReport) {
  if (!report.assetId) return;
  const matching = serverWatchers.filter(
    (w) => w.assetId === report.assetId && w.channel === 'discord' && w.discordWebhookUrl
  );
  if (matching.length === 0 || report.riskLevel === 'Safe') return;

  for (const watcher of matching) {
    if (!watcher.discordWebhookUrl || !isValidDiscordWebhookUrl(watcher.discordWebhookUrl)) {
      continue;
    }
    try {
      await fetch(watcher.discordWebhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'RoGuard Security Alert',
          embeds: [
            {
              title: `${report.riskLevel} Threat Detected: ${report.assetName}`,
              description: report.summary,
              color: report.riskLevel === 'Malicious' ? 0xef4444 : 0xf59e0b,
              fields: [
                { name: 'Asset ID', value: report.assetId, inline: true },
                { name: 'Trust Score', value: `${report.trustScore}/100`, inline: true },
                { name: 'Flagged Scripts', value: `${report.flaggedCount}/${report.totalScripts}`, inline: true },
              ],
              timestamp: report.scannedAt,
            },
          ],
        }),
      });
    } catch (err) {
      console.error('Failed to deliver Discord watcher alert:', err);
    }
  }
}

async function enrichReportWithAi(report: ScanReport): Promise<ScanReport> {
  const flagged = report.scripts.filter((s) => s.findings.length > 0);
  if (flagged.length === 0) {
    return {
      ...report,
      aiAnalyzed: true,
      summary:
        report.totalScripts === 0
          ? 'No Script, LocalScript, or ModuleScript instances were found in this asset.'
          : `All ${report.totalScripts} script${report.totalScripts === 1 ? '' : 's'} passed static heuristic inspection with zero suspicious patterns or external loaders.`,
    };
  }

  try {
    const aiResult = await analyzeFlaggedScriptsWithGemini({
      assetName: report.assetName,
      riskLevel: report.riskLevel,
      trustScore: report.trustScore,
      flaggedScripts: flagged,
    });

    const byPath = new Map(aiResult.scriptAnalyses.map((a) => [a.scriptPath, a]));
    const updatedScripts = report.scripts.map((s) => {
      const match = byPath.get(s.path);
      if (!match) return s;
      return {
        ...s,
        aiVerdict: match.verdict,
        aiExplanation: match.plainEnglishExplanation,
        aiRecommendedAction: match.recommendedAction,
      };
    });

    return {
      ...report,
      riskLevel: aiResult.overallVerdict,
      summary: aiResult.executiveSummary,
      scripts: updatedScripts,
      aiAnalyzed: true,
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'AI explanation unavailable';
    console.warn('Gemini AI analysis fallback triggered:', message);
    return {
      ...report,
      aiAnalyzed: false,
      aiError: message,
    };
  }
}

function buildReportFromBuffer(params: {
  buffer: Buffer;
  assetName: string;
  sourceType: 'file' | 'asset';
  assetId?: string;
  fileHash: string;
}): ScanReport {
  const parsed = parseRobloxFile(params.buffer);
  const scan = runStaticScan(parsed.scripts, parsed.hierarchy);
  const id = params.assetId
    ? `asset_${params.assetId}`
    : `file_${params.fileHash.slice(0, 16)}`;

  return {
    id,
    fileHash: params.fileHash,
    assetId: params.assetId,
    assetName: params.assetName,
    sourceType: params.sourceType,
    riskLevel: scan.riskLevel,
    trustScore: scan.trustScore,
    totalScripts: parsed.scripts.length,
    totalInstances: parsed.totalInstances,
    flaggedCount: scan.flaggedCount,
    summary: scan.summary,
    aiAnalyzed: false,
    scripts: scan.scripts,
    hierarchy: scan.hierarchy,
    externalDependencies: scan.externalDependencies,
    scannedAt: new Date().toISOString(),
  };
}

export function extractRobloxAssetId(input: string): string | null {
  const trimmed = input.trim();
  if (/^\d{4,15}$/.test(trimmed)) {
    return trimmed;
  }
  const urlMatch = trimmed.match(
    /(?:create\.roblox\.com\/store\/asset|roblox\.com\/library|roblox\.com\/catalog|roblox\.com\/games|assetdelivery\.roblox\.com\/v1\/asset\/?\?id=|rbxassetid:\/\/)(\d{4,15})/i
  );
  if (urlMatch) {
    return urlMatch[1];
  }
  const queryMatch = trimmed.match(/[?&]id=(\d{4,15})/i);
  if (queryMatch) {
    return queryMatch[1];
  }
  return null;
}

// Health check
app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

// Public Threat Feed (5 most recently scanned public items)
app.get('/api/public-feed', (_req, res) => {
  res.json({ items: publicFeed.slice(0, 5) });
});

// Sample fixtures catalog
app.get('/api/samples', (_req, res) => {
  res.json({
    samples: SAMPLE_FIXTURES.map((f) => ({
      key: f.key,
      fileName: f.fileName,
      label: f.label,
      description: f.description,
      expectedVerdict: f.expectedVerdict,
    })),
  });
});

// Scan a sample fixture through the real parser + static scanner + AI analyzer pipeline
app.post('/api/scan-sample', async (req, res) => {
  try {
    const key = String(req.body?.key ?? '');
    const fixture = SAMPLE_FIXTURES.find((f) => f.key === key);
    if (!fixture) {
      return res.status(400).json({ error: 'Unknown sample fixture key.' });
    }

    const buffer = Buffer.from(fixture.xmlContent, 'utf8');
    const fileHash = crypto.createHash('sha256').update(buffer).digest('hex');

    const baseReport = buildReportFromBuffer({
      buffer,
      assetName: fixture.fileName,
      sourceType: 'file',
      fileHash,
    });

    const finalReport = await enrichReportWithAi(baseReport);
    reportStore.set(finalReport.id, finalReport);
    hashToReportId.set(fileHash, finalReport.id);
    upsertFeedItem(finalReport);

    return res.json({ report: finalReport, cached: false });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to scan sample file.';
    return res.status(500).json({ error: message });
  }
});

// Scan uploaded .rbxm, .rbxmx, .rbxl, .rbxlx file
app.post('/api/scan-file', (req, res) => {
  upload.single('file')(req, res, async (uploadErr: unknown) => {
    if (uploadErr) {
      const msg = uploadErr instanceof Error ? uploadErr.message : 'File upload failed.';
      return res.status(400).json({ error: msg });
    }

    const file = req.file;
    if (!file) {
      return res.status(400).json({ error: 'Please select a .rbxm, .rbxmx, .rbxl, or .rbxlx file to scan.' });
    }

    const ext = path.extname(file.originalname).toLowerCase();
    if (!['.rbxm', '.rbxmx', '.rbxl', '.rbxlx'].includes(ext)) {
      return res.status(400).json({
        error: 'Unsupported file extension. Allowed formats: .rbxm, .rbxmx, .rbxl, .rbxlx',
      });
    }

    try {
      const fileHash = crypto.createHash('sha256').update(file.buffer).digest('hex');
      const skipCache = req.query.fresh === '1';

      if (!skipCache) {
        const existingId = hashToReportId.get(fileHash);
        const cached = existingId ? reportStore.get(existingId) : undefined;
        if (cached) {
          return res.json({ report: cached, cached: true });
        }
      }

      const baseReport = buildReportFromBuffer({
        buffer: file.buffer,
        assetName: file.originalname,
        sourceType: 'file',
        fileHash,
      });

      const finalReport = await enrichReportWithAi(baseReport);
      reportStore.set(finalReport.id, finalReport);
      hashToReportId.set(fileHash, finalReport.id);

      const isPublic = req.body?.isPublic !== 'false';
      if (isPublic) {
        upsertFeedItem(finalReport);
      }

      return res.json({ report: finalReport, cached: false });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Failed to parse Roblox file.';
      return res.status(422).json({ error: message });
    }
  });
});

// Scan Roblox Creator Store URL or Asset ID
app.post('/api/scan-asset', async (req, res) => {
  try {
    const rawInput = String(req.body?.assetInput ?? '');
    const forceRefresh = Boolean(req.body?.forceRefresh);
    const assetId = extractRobloxAssetId(rawInput);

    if (!assetId) {
      return res.status(400).json({
        error: 'Enter a valid numeric Roblox Asset ID or Creator Store URL (e.g., 4928174821 or https://create.roblox.com/store/asset/4928174821).',
      });
    }

    if (!forceRefresh) {
      const existingId = assetIdToReportId.get(assetId);
      const cached = existingId ? reportStore.get(existingId) : undefined;
      if (cached) {
        return res.json({ report: cached, cached: true });
      }
    }

    // Fetch public Roblox Asset Metadata
    let assetName = `Roblox Asset #${assetId}`;
    try {
      const metaRes = await fetch(`https://economy.roblox.com/v2/assets/${assetId}/details`, {
        headers: { 'User-Agent': 'RoGuard-Security-Scanner/1.0' },
        signal: AbortSignal.timeout(7000),
      });
      if (metaRes.ok) {
        const metaJson = (await metaRes.json()) as { Name?: string };
        if (metaJson?.Name) {
          assetName = metaJson.Name;
        }
      }
    } catch {
      // Non-fatal: continue to assetdelivery download
    }

    // Fetch raw model binary/XML from Roblox Asset Delivery
    const assetRes = await fetch(`https://assetdelivery.roblox.com/v1/asset/?id=${assetId}`, {
      headers: { 'User-Agent': 'Roblox/WinInet' },
      signal: AbortSignal.timeout(12000),
    });

    if (!assetRes.ok) {
      return res.status(422).json({
        error: `Roblox Asset Delivery returned HTTP ${assetRes.status} for Asset ID ${assetId}. The asset may be private, off-sale, moderated, or require creator authorization—download it as .rbxm/.rbxmx from Roblox Studio and use Upload File instead.`,
      });
    }

    const arrayBuf = await assetRes.arrayBuffer();
    const buffer = Buffer.from(arrayBuf);
    const fileHash = crypto.createHash('sha256').update(buffer).digest('hex');

    const baseReport = buildReportFromBuffer({
      buffer,
      assetName,
      sourceType: 'asset',
      assetId,
      fileHash,
    });

    const finalReport = await enrichReportWithAi(baseReport);
    reportStore.set(finalReport.id, finalReport);
    assetIdToReportId.set(assetId, finalReport.id);
    hashToReportId.set(fileHash, finalReport.id);
    upsertFeedItem(finalReport);
    await notifyDiscordWatchers(finalReport);

    return res.json({ report: finalReport, cached: false });
  } catch (err: unknown) {
    const message =
      err instanceof Error
        ? err.message
        : 'Unable to fetch or parse Roblox Asset ID.';
    return res.status(502).json({ error: message });
  }
});

// Standalone AI analysis endpoint
app.post('/api/analyze-code', async (req, res) => {
  try {
    const { assetName, riskLevel, trustScore, flaggedScripts } = req.body ?? {};
    if (!assetName || !Array.isArray(flaggedScripts)) {
      return res.status(400).json({ error: 'Invalid payload: assetName and flaggedScripts are required.' });
    }

    const result = await analyzeFlaggedScriptsWithGemini({
      assetName: String(assetName),
      riskLevel: riskLevel || 'Suspicious',
      trustScore: Number(trustScore ?? 50),
      flaggedScripts,
    });

    return res.json(result);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'AI analysis failed.';
    return res.status(500).json({ error: message });
  }
});

// Retrieve report by ID, assetId, or fileHash
app.get('/api/reports/:id', (req, res) => {
  const key = req.params.id;
  const direct = reportStore.get(key);
  if (direct) {
    return res.json({ report: direct });
  }

  const byAsset = assetIdToReportId.get(key);
  if (byAsset && reportStore.has(byAsset)) {
    return res.json({ report: reportStore.get(byAsset) });
  }

  const byHash = hashToReportId.get(key);
  if (byHash && reportStore.has(byHash)) {
    return res.json({ report: reportStore.get(byHash) });
  }

  return res.status(404).json({ error: 'Report not found or expired from cache.' });
});

// Register Asset Watcher (Discord Webhook or Email)
app.post('/api/watch-asset', async (req, res) => {
  try {
    const assetId = String(req.body?.assetId ?? '').trim();
    const assetName = String(req.body?.assetName ?? `Asset #${assetId}`).trim();
    const channel = req.body?.channel === 'email' ? 'email' : 'discord';
    const discordWebhookUrl = String(req.body?.discordWebhookUrl ?? '').trim();
    const alertEmail = String(req.body?.alertEmail ?? '').trim();
    const sendTestPing = Boolean(req.body?.sendTestPing);

    if (!/^\d{1,15}$/.test(assetId)) {
      return res.status(400).json({ error: 'Tracking alerts require a numeric Roblox Asset ID.' });
    }

    if (channel === 'discord') {
      if (!isValidDiscordWebhookUrl(discordWebhookUrl)) {
        return res.status(400).json({
          error: 'Enter a valid HTTPS Discord Webhook URL (https://discord.com/api/webhooks/...).',
        });
      }
    } else {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(alertEmail)) {
        return res.status(400).json({ error: 'Enter a valid alert email address.' });
      }
    }

    const record: AssetWatcherRecord = {
      id: `watch_${crypto.randomBytes(6).toString('hex')}`,
      assetId,
      assetName: assetName.slice(0, 180),
      channel,
      ...(channel === 'discord' ? { discordWebhookUrl } : { alertEmail }),
      createdAt: new Date().toISOString(),
    };

    serverWatchers.unshift(record);

    let webhookPinged = false;
    if (channel === 'discord' && sendTestPing && isValidDiscordWebhookUrl(discordWebhookUrl)) {
      try {
        const pingRes = await fetch(discordWebhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: 'RoGuard Monitor',
            embeds: [
              {
                title: `Now Tracking Asset #${assetId}`,
                description: `RoGuard will alert this channel if **${assetName}** is flagged or updated.`,
                color: 0x10b981,
                timestamp: record.createdAt,
              },
            ],
          }),
          signal: AbortSignal.timeout(5000),
        });
        webhookPinged = pingRes.ok;
      } catch {
        webhookPinged = false;
      }
    }

    return res.status(201).json({
      watcher: {
        id: record.id,
        assetId: record.assetId,
        assetName: record.assetName,
        channel: record.channel,
        createdAt: record.createdAt,
      },
      webhookPinged,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to create asset watcher.';
    return res.status(500).json({ error: message });
  }
});

app.get('/api/watchers', (_req, res) => {
  // Mask webhook secrets before returning
  const sanitized = serverWatchers.map((w) => ({
    id: w.id,
    assetId: w.assetId,
    assetName: w.assetName,
    channel: w.channel,
    targetPreview:
      w.channel === 'discord' && w.discordWebhookUrl
        ? `Discord Webhook (…${w.discordWebhookUrl.slice(-8)})`
        : w.alertEmail,
    createdAt: w.createdAt,
  }));
  res.json({ watchers: sanitized });
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`RoGuard server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();

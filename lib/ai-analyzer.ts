import { GoogleGenAI, Type } from '@google/genai';
import type { RiskLevel, ScannedScriptReport } from '../src/types/scanner';

export interface AiAnalysisResult {
  overallVerdict: RiskLevel;
  executiveSummary: string;
  scriptAnalyses: Array<{
    scriptPath: string;
    verdict: RiskLevel;
    plainEnglishExplanation: string;
    recommendedAction: string;
  }>;
}

function formatGeminiError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes('503') || raw.includes('UNAVAILABLE')) {
    return 'AI explanation service is temporarily busy. Please click Retry in a moment.';
  }
  if (raw.includes('429') || raw.includes('RESOURCE_EXHAUSTED')) {
    return 'AI explanation quota temporarily reached. Static findings remain complete.';
  }
  if (raw.includes('API_KEY_INVALID') || raw.includes('403') || raw.includes('GEMINI_API_KEY')) {
    return 'Gemini API key is unavailable in this environment.';
  }
  return raw.length > 160 ? `${raw.slice(0, 160)}...` : raw;
}

function getAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('GEMINI_API_KEY is not configured on the server.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function extractContextSnippet(source: string, flaggedLines: number[]): string {
  const lines = source.split(/\r?\n/);
  const wanted = new Set<number>();
  for (const lineNum of flaggedLines) {
    for (let d = -3; d <= 3; d++) {
      const target = lineNum + d;
      if (target >= 1 && target <= lines.length) {
        wanted.add(target);
      }
    }
  }
  const sorted = Array.from(wanted).sort((a, b) => a - b).slice(0, 45);
  return sorted
    .map((ln) => {
      const text = lines[ln - 1] ?? '';
      const clipped = text.length > 320 ? `${text.slice(0, 320)}... [truncated, ${text.length} chars]` : text;
      return `${ln}: ${clipped}`;
    })
    .join('\n');
}

export async function analyzeFlaggedScriptsWithGemini(input: {
  assetName: string;
  riskLevel: RiskLevel;
  trustScore: number;
  flaggedScripts: ScannedScriptReport[];
}): Promise<AiAnalysisResult> {
  if (input.flaggedScripts.length === 0) {
    return {
      overallVerdict: 'Safe',
      executiveSummary:
        'No suspicious patterns, obfuscated payloads, or external code loaders were flagged during static analysis. This asset appears safe to inspect in Roblox Studio.',
      scriptAnalyses: [],
    };
  }

  const ai = getAiClient();

  const compactPayload = input.flaggedScripts.slice(0, 12).map((s) => ({
    scriptPath: s.path,
    className: s.className,
    parentClass: s.parentClass,
    staticRiskLevel: s.riskLevel,
    findings: s.findings.map((f) => ({
      rule: f.ruleName,
      severity: f.severity,
      line: f.line,
      description: f.description,
      extractedValue: f.extractedValue,
    })),
    codeContext: extractContextSnippet(
      s.source,
      s.findings.map((f) => f.line)
    ),
  }));

  const prompt = [
    `Analyze the following flagged Luau scripts from Roblox asset "${input.assetName}".`,
    `Static scanner trust score: ${input.trustScore}/100 (preliminary verdict: ${input.riskLevel}).`,
    'Translate the technical findings and code context into plain, clear English for a Roblox developer or studio owner who may not read Luau code.',
    'Flagged scripts data:',
    JSON.stringify(compactPayload, null, 2),
  ].join('\n\n');

  let rawText = '';
  let lastError: unknown;

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const response = await ai.models.generateContent({
        model: attempt === 0 ? 'gemini-4-hydrogen' : 'gemini-3.1-flash-lite',
        contents: prompt,
        config: {
          systemInstruction:
            'You are RoGuard, a Roblox Studio Luau cybersecurity analyst. Explain detected threats in clear, jargon-free plain English so non-coders understand what a script actually does (e.g., whether it secretly loads external modules, steals data to Discord, prompts unauthorized Robux purchases, or hides inside a Weld/Part). Be accurate and concise.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              overallVerdict: {
                type: Type.STRING,
                description: 'Must be exactly one of: Safe, Suspicious, Malicious',
              },
              executiveSummary: {
                type: Type.STRING,
                description: '2-3 plain-English sentences summarizing the overall risk and whether to open this asset in Roblox Studio.',
              },
              scriptAnalyses: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    scriptPath: {
                      type: Type.STRING,
                      description: 'Exact scriptPath from the input.',
                    },
                    verdict: {
                      type: Type.STRING,
                      description: 'Safe, Suspicious, or Malicious',
                    },
                    plainEnglishExplanation: {
                      type: Type.STRING,
                      description: 'Clear 1-3 sentence explanation of what this script does and why it was flagged.',
                    },
                    recommendedAction: {
                      type: Type.STRING,
                      description: 'Concrete action for the developer (e.g., Delete script immediately, Inspect Asset ID, or Safe to keep).',
                    },
                  },
                  required: ['scriptPath', 'verdict', 'plainEnglishExplanation', 'recommendedAction'],
                },
              },
            },
            required: ['overallVerdict', 'executiveSummary', 'scriptAnalyses'],
          },
        },
      });
      rawText = (response.text ?? '').trim();
      if (rawText) break;
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : String(err);
      if (attempt === 0 && (msg.includes('503') || msg.includes('UNAVAILABLE') || msg.includes('429'))) {
        await new Promise((r) => setTimeout(r, 400));
        continue;
      }
      throw new Error(formatGeminiError(err));
    }
  }

  if (!rawText) {
    if (lastError) {
      throw new Error(formatGeminiError(lastError));
    }
    throw new Error('Gemini returned an empty response.');
  }

  const parsed = JSON.parse(rawText) as AiAnalysisResult;
  const validVerdict = (v: string): RiskLevel =>
    v === 'Malicious' || v === 'Suspicious' || v === 'Safe' ? v : input.riskLevel;

  return {
    overallVerdict: validVerdict(parsed.overallVerdict),
    executiveSummary: parsed.executiveSummary || 'AI analysis completed.',
    scriptAnalyses: Array.isArray(parsed.scriptAnalyses)
      ? parsed.scriptAnalyses.map((item) => ({
          scriptPath: item.scriptPath,
          verdict: validVerdict(item.verdict),
          plainEnglishExplanation: item.plainEnglishExplanation,
          recommendedAction: item.recommendedAction,
        }))
      : [],
  };
}

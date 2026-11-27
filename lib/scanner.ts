import type {
  ExternalDependency,
  ExtractedScript,
  HierarchyNode,
  RiskLevel,
  ScannedScriptReport,
  ThreatFinding,
} from '../src/types/scanner';

const HIDDEN_CONTAINER_CLASSES = new Set([
  'Weld',
  'Snap',
  'Rotate',
  'RotateP',
  'RotateV',
  'Part',
  'MeshPart',
  'UnionOperation',
  'Motor6D',
  'JointInstance',
  'Glue',
  'ManualWeld',
]);

const INVISIBLE_NAME_REGEX = /[\u200B-\u200D\uFEFF\u00A0\u2060]/;

const SAFE_REQUIRE_TARGET_REGEX = /^(script|game\s*:?\s*GetService|game\.|workspace\.|shared\b)/i;

function computeColumn(line: string, index: number): number {
  return Math.max(1, index + 1);
}

/**
 * Replaces Luau block and single-line comments with spaces while preserving line numbers and character offsets.
 */
export function stripLuauCommentsPreserveLines(source: string): string {
  let result = '';
  let i = 0;
  const n = source.length;
  let inSingle = false;
  let inDouble = false;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    if (!inSingle && !inDouble && ch === '-' && next === '-') {
      // Check block comment --[[ ... ]] or --[=[ ... ]=]
      const eqMatch = source.slice(i + 2).match(/^\[(=*)\[/);
      if (eqMatch) {
        const eqs = eqMatch[1];
        const closeMarker = `]${eqs}]`;
        const closeIdx = source.indexOf(closeMarker, i + 2 + eqMatch[0].length);
        const endIdx = closeIdx === -1 ? n : closeIdx + closeMarker.length;
        for (let k = i; k < endIdx; k++) {
          result += source[k] === '\n' ? '\n' : ' ';
        }
        i = endIdx;
        continue;
      }

      // Single-line comment
      const nlIdx = source.indexOf('\n', i);
      const endIdx = nlIdx === -1 ? n : nlIdx;
      for (let k = i; k < endIdx; k++) {
        result += ' ';
      }
      i = endIdx;
      continue;
    }

    if (!inDouble && ch === "'" && source[i - 1] !== '\\') {
      inSingle = !inSingle;
    } else if (!inSingle && ch === '"' && source[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '\n') {
      inSingle = false;
      inDouble = false;
    }

    result += ch;
    i++;
  }

  return result;
}

export function scanScript(script: ExtractedScript): {
  report: ScannedScriptReport;
  dependencies: ExternalDependency[];
} {
  const findings: ThreatFinding[] = [];
  const dependencies: ExternalDependency[] = [];

  const rawLines = script.source.split(/\r?\n/);
  const codeWithoutComments = stripLuauCommentsPreserveLines(script.source);
  const codeLines = codeWithoutComments.split(/\r?\n/);

  let findingCounter = 0;
  const addFinding = (f: Omit<ThreatFinding, 'id'>) => {
    findings.push({
      id: `${script.id}_f_${++findingCounter}`,
      ...f,
    });
  };

  // Rule 5: Suspicious Naming & Hiding
  if (HIDDEN_CONTAINER_CLASSES.has(script.parentClass)) {
    addFinding({
      ruleId: 'SUSPICIOUS_HIDING',
      ruleName: 'Hidden Inside Geometric / Weld Instance',
      severity: 'Medium',
      riskPoints: 20,
      line: 1,
      column: 1,
      snippet: script.path,
      description: `Script is parented directly inside a "${script.parentClass}" (${script.parentName}), a common hiding spot for free-model backdoors.`,
    });
  }

  const isBlankName = script.name.trim().length === 0;
  const hasInvisibleChars = INVISIBLE_NAME_REGEX.test(script.name);
  if (isBlankName || hasInvisibleChars) {
    addFinding({
      ruleId: 'SUSPICIOUS_HIDING',
      ruleName: 'Obfuscated or Invisible Script Name',
      severity: 'High',
      riskPoints: 25,
      line: 1,
      column: 1,
      snippet: `Name="${JSON.stringify(script.name)}"`,
      description: 'Script uses blank, whitespace-only, or invisible Unicode characters to avoid detection in the Roblox Studio Explorer.',
    });
  }

  // Scan line by line
  for (let idx = 0; idx < rawLines.length; idx++) {
    const lineNum = idx + 1;
    const rawLine = rawLines[idx];
    const codeLine = codeLines[idx] ?? '';
    const trimmedRaw = rawLine.trim();
    const truncatedSnippet =
      trimmedRaw.length > 240 ? `${trimmedRaw.slice(0, 240)}... (${trimmedRaw.length} chars)` : trimmedRaw;

    // Rule 2d: Single-line script / line over 2,000 characters
    if (rawLine.length > 2000) {
      addFinding({
        ruleId: 'OBFUSCATION_ENV',
        ruleName: 'Massive Single-Line Payload (>2,000 chars)',
        severity: 'High',
        riskPoints: 30,
        line: lineNum,
        column: 1,
        snippet: truncatedSnippet,
        description: `Line ${lineNum} contains ${rawLine.length.toLocaleString()} characters, characteristic of Luraph, MoonSec, or IronBrew obfuscated payloads.`,
      });
    }

    // Rule 2c: Excessive decimal/hex byte escapes (\104\116\116\112 or \x68\x74...)
    const decEscapeMatch = rawLine.match(/(\\\d{2,3}){4,}/);
    const hexEscapeMatch = rawLine.match(/(\\x[0-9a-fA-F]{2}){4,}/);
    const escapeMatch = decEscapeMatch || hexEscapeMatch;
    if (escapeMatch) {
      addFinding({
        ruleId: 'OBFUSCATION_ENV',
        ruleName: 'Encoded Byte/Hex Escape Sequence',
        severity: 'Critical',
        riskPoints: 35,
        line: lineNum,
        column: computeColumn(rawLine, escapeMatch.index ?? 0),
        snippet: truncatedSnippet,
        description: 'Detected consecutive byte or hex escape sequences used to hide URLs, require IDs, or executable payloads.',
      });
    }

    // Rule 1: External Module Loading - require(...)
    const requireRegex = /\brequire\s*\(([^)]+)\)/g;
    let reqMatch: RegExpExecArray | null;
    while ((reqMatch = requireRegex.exec(codeLine)) !== null) {
      const arg = reqMatch[1].trim();
      const col = computeColumn(codeLine, reqMatch.index);

      if (/^\d+$/.test(arg) || /^0x[0-9a-fA-F]+$/i.test(arg)) {
        const numericId = arg.startsWith('0x') ? String(parseInt(arg, 16)) : arg;
        addFinding({
          ruleId: 'EXTERNAL_REQUIRE',
          ruleName: 'External Asset require(ID)',
          severity: 'High',
          riskPoints: 30,
          line: lineNum,
          column: col,
          snippet: truncatedSnippet,
          description: `Loads remote closed-source Luau code from Roblox Asset ID ${numericId} at runtime.`,
          extractedValue: numericId,
        });
        dependencies.push({
          id: `${script.id}_dep_${dependencies.length + 1}`,
          kind: 'require',
          target: numericId,
          scriptPath: script.path,
          line: lineNum,
          riskNote: 'Remote ModuleScript Asset ID loaded at runtime',
        });
      } else if (!SAFE_REQUIRE_TARGET_REGEX.test(arg)) {
        addFinding({
          ruleId: 'EXTERNAL_REQUIRE',
          ruleName: 'Dynamic require() Call',
          severity: 'Medium',
          riskPoints: 20,
          line: lineNum,
          column: col,
          snippet: truncatedSnippet,
          description: `Dynamic require(${arg}) obscures which module is loaded and can mask remote backdoor Asset IDs.`,
        });
      }
    }

    // Rule 2a & 2b: Environment manipulation & loadstring / string.char chains
    const envMatch = codeLine.match(/\b(getfenv|setfenv)\s*\(/);
    if (envMatch) {
      addFinding({
        ruleId: 'OBFUSCATION_ENV',
        ruleName: `Environment Manipulation (${envMatch[1]})`,
        severity: 'High',
        riskPoints: 25,
        line: lineNum,
        column: computeColumn(codeLine, envMatch.index ?? 0),
        snippet: truncatedSnippet,
        description: `Uses ${envMatch[1]}() to inspect or hijack Luau function environments, often used to bypass static analysis or conceal require() calls.`,
      });
    }

    const loadstringMatch = codeLine.match(/\bloadstring\s*\(/);
    if (loadstringMatch) {
      addFinding({
        ruleId: 'OBFUSCATION_ENV',
        ruleName: 'Dynamic Code Execution (loadstring)',
        severity: 'Critical',
        riskPoints: 40,
        line: lineNum,
        column: computeColumn(codeLine, loadstringMatch.index ?? 0),
        snippet: truncatedSnippet,
        description: 'Calls loadstring() to compile and execute arbitrary dynamic Luau strings at runtime.',
      });
    }

    const stringCharMatch = codeLine.match(/\bstring\.char\s*\(([^)]*)\)/);
    if (stringCharMatch) {
      const argsCount = stringCharMatch[1].split(',').filter((x) => x.trim().length > 0).length;
      const multiChain = (codeLine.match(/string\.char\s*\(/g) ?? []).length >= 2;
      if (argsCount >= 4 || multiChain) {
        addFinding({
          ruleId: 'OBFUSCATION_ENV',
          ruleName: 'string.char() Payload Decoding',
          severity: 'High',
          riskPoints: 25,
          line: lineNum,
          column: computeColumn(codeLine, stringCharMatch.index ?? 0),
          snippet: truncatedSnippet,
          description: 'Constructs hidden strings or URLs dynamically using chained string.char() numeric codes.',
        });
      }
    }

    // Rule 3: Hidden Asset Injection
    const loadAssetMatch = codeLine.match(/(?:InsertService\s*:\s*LoadAsset|\:\s*LoadAsset)\s*\(/);
    if (loadAssetMatch) {
      addFinding({
        ruleId: 'HIDDEN_INJECTION',
        ruleName: 'Runtime Model Injection (LoadAsset)',
        severity: 'Critical',
        riskPoints: 35,
        line: lineNum,
        column: computeColumn(codeLine, loadAssetMatch.index ?? 0),
        snippet: truncatedSnippet,
        description: 'Calls InsertService:LoadAsset() to dynamically insert external Roblox models into the live game.',
      });
    }

    const getObjectsMatch = codeLine.match(/(?:game\s*:\s*GetObjects|\:\s*GetObjects)\s*\(/);
    if (getObjectsMatch) {
      addFinding({
        ruleId: 'HIDDEN_INJECTION',
        ruleName: 'Dynamic Object Injection (GetObjects)',
        severity: 'Critical',
        riskPoints: 35,
        line: lineNum,
        column: computeColumn(codeLine, getObjectsMatch.index ?? 0),
        snippet: truncatedSnippet,
        description: 'Calls GetObjects() to load external Roblox asset instances directly from rbxassetid URLs.',
      });
    }

    const promptPurchaseMatch = codeLine.match(
      /(?:MarketplaceService\s*:\s*|:\s*)(PromptPurchase|PromptGamePassPurchase|PromptProductPurchase|PromptBundlePurchase)\s*\(/
    );
    if (promptPurchaseMatch) {
      addFinding({
        ruleId: 'HIDDEN_INJECTION',
        ruleName: `Purchase Prompt (${promptPurchaseMatch[1]})`,
        severity: HIDDEN_CONTAINER_CLASSES.has(script.parentClass) ? 'High' : 'Medium',
        riskPoints: HIDDEN_CONTAINER_CLASSES.has(script.parentClass) ? 30 : 18,
        line: lineNum,
        column: computeColumn(codeLine, promptPurchaseMatch.index ?? 0),
        snippet: truncatedSnippet,
        description: `Triggers ${promptPurchaseMatch[1]}(), which can trick players into unauthorized Robux purchases if hidden in third-party models.`,
      });
    }

    // Rule 4: Data Exfiltration & External HTTP Endpoints
    const httpCallMatch = codeLine.match(
      /(?:HttpService\s*:\s*|:\s*)(PostAsync|RequestAsync|GetAsync)\s*\(/
    );
    const urlRegex = /https?:\/\/[^\s"'`)\\]+/gi;
    const urlsOnLine = rawLine.match(urlRegex) ?? [];

    let hasDiscordWebhook = false;
    for (const rawUrl of urlsOnLine) {
      let domain = rawUrl;
      try {
        domain = new URL(rawUrl).hostname;
      } catch {
        domain = rawUrl.slice(0, 80);
      }

      const isDiscordWebhook = /discord(?:app)?\.com\/api\/webhooks/i.test(rawUrl);
      if (isDiscordWebhook) {
        hasDiscordWebhook = true;
      }

      dependencies.push({
        id: `${script.id}_http_${dependencies.length + 1}`,
        kind: 'http',
        target: rawUrl,
        scriptPath: script.path,
        line: lineNum,
        riskNote: isDiscordWebhook
          ? 'Discord Webhook endpoint (high risk of data/place theft exfiltration)'
          : `External HTTP host (${domain})`,
      });
    }

    if (httpCallMatch || hasDiscordWebhook) {
      const method = httpCallMatch?.[1] ?? 'WebhookURL';
      const isExfilCritical =
        hasDiscordWebhook || method === 'PostAsync' || method === 'RequestAsync';
      addFinding({
        ruleId: 'DATA_EXFILTRATION',
        ruleName: hasDiscordWebhook
          ? 'Discord Webhook Exfiltration'
          : `External HTTP Request (${method})`,
        severity: hasDiscordWebhook ? 'Critical' : isExfilCritical ? 'High' : 'Medium',
        riskPoints: hasDiscordWebhook ? 45 : isExfilCritical ? 25 : 12,
        line: lineNum,
        column: computeColumn(codeLine, httpCallMatch?.index ?? 0),
        snippet: truncatedSnippet,
        description: hasDiscordWebhook
          ? 'Sends game, player, or server metadata to an external Discord webhook URL.'
          : `Transmits or fetches external network data via HttpService:${method}().`,
        extractedValue: urlsOnLine[0],
      });
    }
  }

  // Compute script risk score & verdict
  let riskPoints = 0;
  const seenCategories = new Map<string, number>();
  for (const f of findings) {
    const prev = seenCategories.get(f.ruleName) ?? 0;
    // Cap duplicate repeats of the exact same rule on one script so score remains meaningful
    if (prev < 2) {
      riskPoints += f.riskPoints;
    } else {
      riskPoints += Math.ceil(f.riskPoints * 0.25);
    }
    seenCategories.set(f.ruleName, prev + 1);
  }

  const hasCritical = findings.some((f) => f.severity === 'Critical');
  const hasHigh = findings.some((f) => f.severity === 'High');

  let riskLevel: RiskLevel = 'Safe';
  if (hasCritical || riskPoints >= 50) {
    riskLevel = 'Malicious';
  } else if (hasHigh || riskPoints >= 15 || findings.length > 0) {
    riskLevel = 'Suspicious';
  }

  return {
    report: {
      scriptId: script.id,
      name: script.name,
      className: script.className,
      path: script.path,
      parentClass: script.parentClass,
      lineCount: script.lineCount,
      charCount: script.charCount,
      source: script.source,
      riskLevel,
      riskPoints,
      findings,
    },
    dependencies,
  };
}

function annotateHierarchy(
  nodes: HierarchyNode[],
  scriptById: Map<string, ScannedScriptReport>
): number {
  let subtreeFlags = 0;
  for (const node of nodes) {
    let nodeFlags = 0;
    if (node.isScript && node.scriptId) {
      const sr = scriptById.get(node.scriptId);
      if (sr) {
        node.riskLevel = sr.riskLevel;
        nodeFlags = sr.findings.length;
      }
    }
    const childFlags = annotateHierarchy(node.children, scriptById);
    node.flaggedCount = nodeFlags + childFlags;
    subtreeFlags += node.flaggedCount;
  }
  return subtreeFlags;
}

export function runStaticScan(
  scripts: ExtractedScript[],
  hierarchy: HierarchyNode[]
): {
  riskLevel: RiskLevel;
  trustScore: number;
  flaggedCount: number;
  scripts: ScannedScriptReport[];
  hierarchy: HierarchyNode[];
  externalDependencies: ExternalDependency[];
  summary: string;
} {
  const scriptReports: ScannedScriptReport[] = [];
  const allDependencies: ExternalDependency[] = [];
  const scriptById = new Map<string, ScannedScriptReport>();

  for (const script of scripts) {
    const { report, dependencies } = scanScript(script);
    scriptReports.push(report);
    scriptById.set(script.id, report);
    allDependencies.push(...dependencies);
  }

  const clonedHierarchy: HierarchyNode[] = JSON.parse(JSON.stringify(hierarchy));
  annotateHierarchy(clonedHierarchy, scriptById);

  const flaggedScripts = scriptReports.filter((s) => s.findings.length > 0);
  const totalRiskPoints = scriptReports.reduce((sum, s) => sum + s.riskPoints, 0);

  const trustScore = Math.max(0, Math.min(100, 100 - Math.min(100, totalRiskPoints)));

  const hasMaliciousScript = scriptReports.some((s) => s.riskLevel === 'Malicious');
  const hasSuspiciousScript = scriptReports.some((s) => s.riskLevel === 'Suspicious');

  let riskLevel: RiskLevel = 'Safe';
  if (hasMaliciousScript || trustScore < 50) {
    riskLevel = 'Malicious';
  } else if (hasSuspiciousScript || trustScore < 85) {
    riskLevel = 'Suspicious';
  }

  let summary = '';
  if (scripts.length === 0) {
    summary = 'No Script, LocalScript, or ModuleScript instances were found in this asset.';
  } else if (flaggedScripts.length === 0) {
    summary = `Scanned ${scripts.length} script${scripts.length === 1 ? '' : 's'} with zero suspicious patterns or external backdoors detected.`;
  } else {
    const totalFindings = flaggedScripts.reduce((acc, s) => acc + s.findings.length, 0);
    summary = `Detected ${totalFindings} security signal${totalFindings === 1 ? '' : 's'} across ${flaggedScripts.length} of ${scripts.length} scripts.`;
  }

  return {
    riskLevel,
    trustScore,
    flaggedCount: flaggedScripts.length,
    scripts: scriptReports,
    hierarchy: clonedHierarchy,
    externalDependencies: allDependencies,
    summary,
  };
}

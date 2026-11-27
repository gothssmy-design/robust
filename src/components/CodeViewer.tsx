import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { ThreatFinding } from '../types/scanner';

interface CodeViewerProps {
  source: string;
  findings: ThreatFinding[];
}

const LUAU_KEYWORDS = new Set([
  'local',
  'function',
  'end',
  'if',
  'then',
  'else',
  'elseif',
  'for',
  'while',
  'do',
  'repeat',
  'until',
  'return',
  'in',
  'and',
  'or',
  'not',
  'true',
  'false',
  'nil',
  'break',
  'continue',
]);

const RISKY_IDENTIFIERS = new Set([
  'require',
  'getfenv',
  'setfenv',
  'loadstring',
  'LoadAsset',
  'GetObjects',
  'PostAsync',
  'RequestAsync',
  'GetAsync',
  'PromptPurchase',
  'PromptProductPurchase',
  'PromptGamePassPurchase',
]);

function renderHighlightedLine(line: string) {
  // Truncate extraordinarily long obfuscated lines cleanly for browser responsiveness
  const clipped =
    line.length > 500
      ? `${line.slice(0, 500)} ... [${(line.length - 500).toLocaleString()} more chars]`
      : line;

  const commentIdx = clipped.indexOf('--');
  const codePart = commentIdx >= 0 ? clipped.slice(0, commentIdx) : clipped;
  const commentPart = commentIdx >= 0 ? clipped.slice(commentIdx) : '';

  const tokens = codePart.split(/(\b[A-Za-z_][A-Za-z0-9_]*\b|"[^"]*"|'[^']*')/g);

  return (
    <>
      {tokens.map((tok, i) => {
        if (!tok) return null;
        if (
          (tok.startsWith('"') && tok.endsWith('"')) ||
          (tok.startsWith("'") && tok.endsWith("'"))
        ) {
          return (
            <span key={i} className="text-amber-300">
              {tok}
            </span>
          );
        }
        if (RISKY_IDENTIFIERS.has(tok)) {
          return (
            <span key={i} className="text-red-300 font-semibold underline decoration-red-500/60">
              {tok}
            </span>
          );
        }
        if (LUAU_KEYWORDS.has(tok)) {
          return (
            <span key={i} className="text-sky-400">
              {tok}
            </span>
          );
        }
        return <span key={i}>{tok}</span>;
      })}
      {commentPart && <span className="text-slate-500 italic">{commentPart}</span>}
    </>
  );
}

export function CodeViewer({ source, findings }: CodeViewerProps) {
  const [copied, setCopied] = useState(false);

  const lines = source.length === 0 ? ['-- (Empty script)'] : source.split(/\r?\n/);
  const findingByLine = new Map<number, ThreatFinding[]>();
  for (const f of findings) {
    const arr = findingByLine.get(f.line) ?? [];
    arr.push(f);
    findingByLine.set(f.line, arr);
  }

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(source);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard might be restricted in headless contexts
    }
  };

  return (
    <div className="border border-slate-800 rounded-lg bg-[#070A12] overflow-hidden">
      <div className="flex items-center justify-between px-3.5 py-2 border-b border-slate-800/80 bg-[#0B111E] text-xs text-slate-400">
        <span className="font-mono tabular-nums">
          {lines.length} {lines.length === 1 ? 'line' : 'lines'}
          {findings.length > 0 ? ` · ${findings.length} flagged` : ''}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 text-xs text-slate-300 hover:text-white transition-colors cursor-pointer whitespace-nowrap"
        >
          {copied ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Copy Source</span>
            </>
          )}
        </button>
      </div>
      <div className="max-h-96 overflow-auto font-mono text-xs leading-6">
        <table className="w-full border-collapse">
          <tbody>
            {lines.slice(0, 400).map((line, idx) => {
              const lineNum = idx + 1;
              const lineFindings = findingByLine.get(lineNum);
              const hasCritical = lineFindings?.some((f) => f.severity === 'Critical');
              const rowBg = lineFindings
                ? hasCritical
                  ? 'bg-red-500/15'
                  : 'bg-amber-500/12'
                : 'hover:bg-slate-800/35';

              return (
                <tr key={lineNum} className={rowBg}>
                  <td
                    className={`select-none text-right px-3 py-0.5 w-12 align-top tabular-nums border-r border-slate-800/70 ${
                      lineFindings ? 'text-red-300 font-semibold' : 'text-slate-600'
                    }`}
                  >
                    {lineNum}
                  </td>
                  <td className="px-3.5 py-0.5 text-slate-200 whitespace-pre">
                    {renderHighlightedLine(line)}
                    {lineFindings && (
                      <div className="mt-1 mb-1 text-[11px] font-sans text-amber-200/90 whitespace-normal">
                        {lineFindings.map((lf) => (
                          <div key={lf.id} className="flex items-start gap-1.5">
                            <span className="font-semibold text-red-300 shrink-0">
                              [{lf.severity}]
                            </span>
                            <span>{lf.ruleName}: {lf.description}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

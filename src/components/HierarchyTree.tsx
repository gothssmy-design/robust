import { useState } from 'react';
import {
  Box,
  ChevronDown,
  ChevronRight,
  FileCode2,
  Folder,
  Link2,
} from 'lucide-react';
import type { HierarchyNode } from '../types/scanner';

interface HierarchyTreeProps {
  nodes: HierarchyNode[];
  selectedScriptId: string | null;
  onSelectScript: (scriptId: string) => void;
}

function TreeBranch({
  node,
  depth,
  selectedScriptId,
  onSelectScript,
}: {
  node: HierarchyNode;
  depth: number;
  selectedScriptId: string | null;
  onSelectScript: (scriptId: string) => void;
}) {
  const [expanded, setExpanded] = useState(depth < 3 || node.flaggedCount > 0);
  const hasChildren = node.children.length > 0;
  const isSelected = node.isScript && node.scriptId === selectedScriptId;

  const displayName =
    node.name.trim().length === 0 ? '(Hidden Whitespace Name)' : node.name;

  const statusTextColor =
    node.riskLevel === 'Malicious'
      ? 'text-red-400'
      : node.riskLevel === 'Suspicious'
      ? 'text-amber-400'
      : node.isScript
      ? 'text-emerald-400'
      : 'text-slate-300';

  const Icon = node.isScript
    ? FileCode2
    : node.className === 'Weld' || node.className === 'Snap'
    ? Link2
    : node.className === 'Folder' || node.className === 'Model'
    ? Folder
    : Box;

  return (
    <li>
      <div
        className={`flex items-center gap-1.5 py-1.5 px-2 rounded-md text-xs transition-colors ${
          isSelected
            ? 'bg-slate-800 text-white'
            : 'hover:bg-slate-800/50 text-slate-300'
        }`}
        style={{ paddingLeft: `${depth * 14 + 8}px` }}
      >
        {hasChildren ? (
          <button
            type="button"
            aria-expanded={expanded}
            aria-label={`${expanded ? 'Collapse' : 'Expand'} ${displayName}`}
            onClick={() => setExpanded((v) => !v)}
            className="p-0.5 text-slate-400 hover:text-slate-100 shrink-0 cursor-pointer"
          >
            {expanded ? (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>
        ) : (
          <span className="w-4 shrink-0" aria-hidden="true" />
        )}

        {node.isScript && node.scriptId ? (
          <button
            type="button"
            onClick={() => onSelectScript(node.scriptId!)}
            className="flex items-center gap-2 min-w-0 flex-1 text-left cursor-pointer"
          >
            <Icon className={`w-3.5 h-3.5 shrink-0 ${statusTextColor}`} aria-hidden="true" />
            <span className={`truncate font-medium ${statusTextColor}`}>
              {displayName}
            </span>
            <span className="text-[11px] text-slate-500 shrink-0">
              {node.className}
            </span>
          </button>
        ) : (
          <div className="flex items-center gap-2 min-w-0 flex-1">
            <Icon className="w-3.5 h-3.5 shrink-0 text-slate-500" aria-hidden="true" />
            <span className="truncate text-slate-300">{displayName}</span>
            <span className="text-[11px] text-slate-500 shrink-0">
              {node.className}
            </span>
          </div>
        )}

        {node.flaggedCount > 0 && (
          <span className="ml-auto font-mono text-[11px] text-red-400 tabular-nums shrink-0">
            {node.flaggedCount}
          </span>
        )}
      </div>

      {hasChildren && expanded && (
        <ul>
          {node.children.map((child) => (
            <TreeBranch
              key={child.id}
              node={child}
              depth={depth + 1}
              selectedScriptId={selectedScriptId}
              onSelectScript={onSelectScript}
            />
          ))}
        </ul>
      )}
    </li>
  );
}

export function HierarchyTree({
  nodes,
  selectedScriptId,
  onSelectScript,
}: HierarchyTreeProps) {
  if (nodes.length === 0) {
    return (
      <div className="p-4 text-xs text-slate-400">
        No Explorer hierarchy nodes available for this scan.
      </div>
    );
  }

  return (
    <ul className="space-y-0.5 py-2" aria-label="Roblox Studio Explorer Hierarchy">
      {nodes.map((node) => (
        <TreeBranch
          key={node.id}
          node={node}
          depth={0}
          selectedScriptId={selectedScriptId}
          onSelectScript={onSelectScript}
        />
      ))}
    </ul>
  );
}

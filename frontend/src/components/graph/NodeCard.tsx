"use client";

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { AlertTriangle, Box, Coins, Cpu, Database, Key, KeyRound, Shield, Zap } from "lucide-react";
import type { GraphNode, NodeType, Severity } from "@/lib/types";
import { NODE_COLOR, SEVERITY_COLOR } from "@/lib/types";

const ICON: Record<NodeType, typeof Box> = {
  Program: Cpu, Instruction: Zap, Function: Box, Account: Database, PDA: KeyRound,
  Authority: Key, CPI: Shield, TokenAccount: Coins, State: Database, Asset: Coins,
  SecurityFinding: AlertTriangle, Threat: AlertTriangle,
};

export interface CardData extends Record<string, unknown> {
  node: GraphNode;
  dimmed: boolean;
  selected: boolean;
}

export function NodeCard({ data }: NodeProps) {
  const { node, dimmed, selected } = data as unknown as CardData;
  const color = NODE_COLOR[node.type];
  const risk = node.risk ? SEVERITY_COLOR[node.risk as Severity] : null;
  const Icon = ICON[node.type] ?? Box;

  return (
    <div
      className="rounded-lg border px-3 py-2 min-w-[168px] max-w-[232px] transition-opacity duration-150"
      style={{
        background: "#0f1115",
        borderColor: selected ? color : risk ?? "#27272a",
        borderStyle: node.origin === "ai" ? "dashed" : "solid",
        borderWidth: selected ? 2 : 1,
        opacity: dimmed ? 0.18 : 1,
        boxShadow: risk ? `0 0 0 1px ${risk}33, 0 0 14px ${risk}22` : undefined,
      }}
    >
      <Handle type="target" position={Position.Left} className="!bg-zinc-600 !w-1.5 !h-1.5 !border-0" />
      <div className="flex items-center gap-1.5">
        <Icon size={13} style={{ color }} className="shrink-0" />
        <span className="text-[9px] font-semibold uppercase tracking-wider" style={{ color }}>
          {node.type}
        </span>
        {node.origin === "ai" && (
          <span className="text-[9px] px-1 rounded bg-fuchsia-500/15 text-fuchsia-300">AI</span>
        )}
        {node.finding_ids.length > 0 && (
          <span
            className="ml-auto text-[9px] font-bold px-1.5 rounded-full"
            style={{ background: `${risk ?? "#f43f5e"}22`, color: risk ?? "#f43f5e" }}
          >
            {node.finding_ids.length}
          </span>
        )}
      </div>
      <div className="text-[12.5px] text-zinc-100 font-medium truncate mt-0.5" title={node.label}>
        {node.label}
      </div>
      {typeof node.meta.kind === "string" && (
        <div className="text-[10px] text-zinc-500 truncate">{node.meta.kind as string}</div>
      )}
      <Handle type="source" position={Position.Right} className="!bg-zinc-600 !w-1.5 !h-1.5 !border-0" />
    </div>
  );
}

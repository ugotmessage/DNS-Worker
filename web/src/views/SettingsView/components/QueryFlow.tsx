import React from "react";
import { Intent, Tag } from "@blueprintjs/core";
import { ArrowDown, ArrowRight } from "lucide-react";
import { clsx } from "clsx";

export type FlowNodeId =
  | "query"
  | "cache"
  | "rules"
  | "teacher"
  | "block"
  | "allow"
  | "response"
  | "other";

export interface FlowNode {
  id: FlowNodeId;
  title: string;
  summary: string;
  status?: { text: string; intent: Intent };
}

/**
 * Clickable query-pipeline diagram. Nodes mirror the real pipeline order
 * (cache -> local/external rules -> learned verdicts -> DNS filtering (teacher) ->
 * block locally / allow via resolver -> response shaping). Selecting a
 * node opens only that stage's settings below the diagram.
 */
export const QueryFlow: React.FC<{
  nodes: FlowNode[];
  branches: FlowNode[];
  selected: FlowNodeId;
  onSelect: (id: FlowNodeId) => void;
}> = ({ nodes, branches, selected, onSelect }) => {
  const renderNode = (node: FlowNode, branch = false) => {
    const isSelected = selected === node.id;
    return (
      <button
        key={node.id}
        type="button"
        aria-pressed={isSelected}
        onClick={() => onSelect(node.id)}
        className={clsx(
          "min-w-0 flex-1 rounded-lg border p-3 text-left transition-shadow",
          "border-gray-300 bg-white hover:shadow dark:border-gray-700 dark:bg-gray-900",
          isSelected && "ring-2 ring-blue-500 dark:ring-blue-400",
          branch && "border-dashed"
        )}
      >
        <div className="flex flex-wrap items-center gap-2">
          <strong className="text-sm">{node.title}</strong>
          {node.status && (
            <Tag minimal round intent={node.status.intent}>{node.status.text}</Tag>
          )}
        </div>
        <div className="bp6-text-muted mt-1 break-words text-xs leading-relaxed">
          {node.summary}
        </div>
      </button>
    );
  };

  return (
    <div>
      <div className="flex flex-col items-stretch gap-1 lg:flex-row lg:items-center">
        {nodes.map((node, index) => (
          <React.Fragment key={node.id}>
            {index > 0 && (
              <span aria-hidden className="flex shrink-0 items-center justify-center text-gray-400">
                <ArrowDown size={16} className="lg:hidden" />
                <ArrowRight size={16} className="hidden lg:block" />
              </span>
            )}
            {renderNode(node)}
          </React.Fragment>
        ))}
      </div>
      <div className="mt-2 flex flex-col gap-2 sm:flex-row">
        {branches.map((node) => renderNode(node, true))}
      </div>
    </div>
  );
};

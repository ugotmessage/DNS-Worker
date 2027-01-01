export type DomainDecisionUiPhase = "empty" | "ready" | "testing" | "result" | "error";

export interface DomainDecisionUiState {
  phase: DomainDecisionUiPhase;
  input: string;
  testedInput: string | null;
  error: string | null;
}

export function createDomainDecisionUiState(): DomainDecisionUiState {
  return { phase: "empty", input: "", testedInput: null, error: null };
}

export function setDomainDecisionInput(state: DomainDecisionUiState, input: string): DomainDecisionUiState {
  const trimmed = input;
  return {
    ...state,
    input: trimmed,
    phase: trimmed.trim() ? (state.phase === "result" && state.testedInput === trimmed ? "result" : "ready") : "empty",
    error: null,
  };
}

export function beginDomainDecisionTest(state: DomainDecisionUiState): DomainDecisionUiState {
  if (!state.input.trim()) {
    return { ...state, phase: "empty", error: null };
  }
  return { ...state, phase: "testing", error: null };
}

export function completeDomainDecisionTest(
  state: DomainDecisionUiState,
  testedInput: string
): DomainDecisionUiState {
  return { ...state, phase: "result", testedInput, error: null };
}

export function failDomainDecisionTest(state: DomainDecisionUiState, error: string): DomainDecisionUiState {
  return { ...state, phase: "error", error };
}

export function canSaveDomainDecision(state: DomainDecisionUiState): boolean {
  return state.phase === "result" && Boolean(state.testedInput);
}

/** The card only ever lists the most recently learned domains. */
export const RECENT_LEARNED_LIMIT = 20;

export interface LearnedRow {
  domain: string;
  verdict: "BLOCK" | "ALLOW";
  learned_at: number;
}

/**
 * Filter the recent-learned list by the search box text. This only narrows
 * the recent list shown on the card; pressing search still checks any domain.
 */
export function filterRecentLearned(rows: LearnedRow[], query: string): LearnedRow[] {
  const q = query.trim().toLowerCase();
  const filtered = q ? rows.filter((row) => row.domain.toLowerCase().includes(q)) : rows;
  return filtered.slice(0, RECENT_LEARNED_LIMIT);
}

export interface DecisionActionVisibility {
  forceBlock: boolean;
  forceAllow: boolean;
  restoreAutomatic: boolean;
}

/**
 * Only show actions that change something: already manually blocked needs no
 * "force block", no manual override needs no "restore automatic", and when a
 * custom rule wins, override buttons would have no visible effect.
 */
export function decisionActions(preview: {
  manual_override: "BLOCK" | "ALLOW" | null;
  custom_rule: unknown;
}): DecisionActionVisibility {
  if (preview.custom_rule) {
    return { forceBlock: false, forceAllow: false, restoreAutomatic: Boolean(preview.manual_override) };
  }
  return {
    forceBlock: preview.manual_override !== "BLOCK",
    forceAllow: preview.manual_override !== "ALLOW",
    restoreAutomatic: Boolean(preview.manual_override),
  };
}

/** One plain-language reason per resolution path. */
export function decisionReasonKey(resolutionPath: string): string {
  switch (resolutionPath) {
    case "custom_rule":
      return "rules.decision.reasonCustomRule";
    case "manual_override":
      return "rules.decision.reasonManualOverride";
    case "learned_block":
    case "learned_allow":
      return "rules.decision.reasonLearned";
    case "classifier_block":
    case "classifier_allow":
      return "rules.decision.reasonJustAsked";
    case "feature_disabled":
      return "rules.decision.reasonFeatureOff";
    default:
      return "rules.decision.reasonNoAnswer";
  }
}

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

import assert from "node:assert/strict";
import {
  beginDomainDecisionTest,
  canSaveDomainDecision,
  completeDomainDecisionTest,
  createDomainDecisionUiState,
  failDomainDecisionTest,
  setDomainDecisionInput,
} from "../src/views/RulesView/utils/domainDecisionUi";

function run() {
  let state = createDomainDecisionUiState();
  assert.equal(state.phase, "empty");
  assert.equal(canSaveDomainDecision(state), false);

  state = setDomainDecisionInput(state, "https://ads.example/path");
  assert.equal(state.phase, "ready");

  state = beginDomainDecisionTest(state);
  assert.equal(state.phase, "testing");
  assert.equal(canSaveDomainDecision(state), false);

  state = completeDomainDecisionTest(state, state.input);
  assert.equal(state.phase, "result");
  assert.equal(canSaveDomainDecision(state), true);

  state = failDomainDecisionTest(state, "network");
  assert.equal(state.phase, "error");
  assert.equal(canSaveDomainDecision(state), false);

  state = setDomainDecisionInput(createDomainDecisionUiState(), "");
  state = beginDomainDecisionTest(state);
  assert.equal(state.phase, "empty");

  console.log("PASS domain decision UI test-first state machine");
}

run();

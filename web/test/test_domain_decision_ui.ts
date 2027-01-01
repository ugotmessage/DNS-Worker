import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import {
  beginDomainDecisionTest,
  canSaveDomainDecision,
  completeDomainDecisionTest,
  createDomainDecisionUiState,
  decisionActions,
  decisionReasonKey,
  failDomainDecisionTest,
  filterRecentLearned,
  RECENT_LEARNED_LIMIT,
  setDomainDecisionInput,
  type LearnedRow,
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

  // Recently learned: capped at 20, search box filters the list.
  const rows: LearnedRow[] = Array.from({ length: 500 }, (_, i) => ({
    domain: i === 3 ? "ads.tracker.test" : `site-${i}.test`,
    verdict: i % 2 ? "ALLOW" : "BLOCK",
    learned_at: 1_700_000_000 - i,
  }));
  assert.equal(RECENT_LEARNED_LIMIT, 20);
  assert.equal(filterRecentLearned(rows, "").length, 20, "never list hundreds of learned domains");
  assert.deepEqual(
    filterRecentLearned(rows, "TRACKER").map((row) => row.domain),
    ["ads.tracker.test"],
    "search input filters recent list case-insensitively"
  );
  assert.equal(filterRecentLearned(rows, "no-such-domain").length, 0);

  // Actions only when they change something.
  assert.deepEqual(decisionActions({ manual_override: null, custom_rule: null }), {
    forceBlock: true,
    forceAllow: true,
    restoreAutomatic: false,
  });
  assert.deepEqual(decisionActions({ manual_override: "BLOCK", custom_rule: null }), {
    forceBlock: false,
    forceAllow: true,
    restoreAutomatic: true,
  });
  assert.deepEqual(decisionActions({ manual_override: "ALLOW", custom_rule: null }), {
    forceBlock: true,
    forceAllow: false,
    restoreAutomatic: true,
  });
  assert.deepEqual(
    decisionActions({ manual_override: null, custom_rule: { type: "ALLOW", pattern: "x.test" } }),
    { forceBlock: false, forceAllow: false, restoreAutomatic: false },
    "custom rule wins: no override buttons"
  );

  // One plain reason per path.
  assert.equal(decisionReasonKey("custom_rule"), "rules.decision.reasonCustomRule");
  assert.equal(decisionReasonKey("manual_override"), "rules.decision.reasonManualOverride");
  assert.equal(decisionReasonKey("learned_block"), "rules.decision.reasonLearned");
  assert.equal(decisionReasonKey("classifier_allow"), "rules.decision.reasonJustAsked");
  assert.equal(decisionReasonKey("unavailable"), "rules.decision.reasonNoAnswer");

  // Card copy: lookup-first, no test-first wording, in all three locales.
  const locales = ["zh-TW", "zh-CN", "en-US"] as const;
  const expectedTitle = { "zh-TW": "網域判定查詢", "zh-CN": "域名判定查询", "en-US": "Domain decision lookup" };
  for (const locale of locales) {
    const json = JSON.parse(
      readFileSync(path.join(process.cwd(), "src/i18n/locales", `${locale}.json`), "utf8")
    );
    const decision = json.rules.decision;
    assert.equal(decision.title, expectedTitle[locale]);
    assert.ok(decision.search, `${locale} has search button copy`);
    assert.ok(decision.recentLearnedTitle, `${locale} has recently learned heading`);
    assert.ok(decision.learnedTotal.includes("{{count}}"), `${locale} shows learned total`);
    assert.ok(decision.overridesTitle, `${locale} has manual overrides heading`);
    for (const key of ["reasonCustomRule", "reasonManualOverride", "reasonLearned", "reasonJustAsked", "reasonNoAnswer"]) {
      assert.ok(decision[key], `${locale} has ${key}`);
    }
    const all = JSON.stringify(decision);
    assert.ok(!all.includes("老師") && !all.includes("老师"), `${locale} has no teacher metaphor`);
  }

  // Component structure: recent list + separate overrides, details collapsed.
  const card = readFileSync(
    path.join(process.cwd(), "src/views/RulesView/components/DomainDecisionCard.tsx"),
    "utf8"
  );
  assert.ok(card.includes("recentLearnedTitle"), "card shows recently learned section");
  assert.ok(card.includes("learned_total"), "card shows real learned total");
  assert.ok(card.includes("overridesTitle"), "manual overrides are their own section");
  assert.ok(card.includes("<details"), "engineering fields are collapsed under details");
  assert.ok(!card.includes("savedTitle"), "old saved-decisions dump is gone");

  console.log("PASS domain decision UI lookup card");
}

run();

export const title = "wiretest/explore scenario panic, Goexit, and LIFO Cleanup unwinding";

export const colors = {
  Scenario: "blue",
  Cleanup: "purple",
  Defer: "orange",
  Done: "tan",
};

export const state = (v) => {
  if (v.pc === "done") {
    if (v.scenarioOutcome === "user_panic" && v.resultSkipped) {
      return "Scenario panic masked as skipped (no failure)";
    }
    if (v.scenarioOutcome === "user_panic" && !v.recordedPanic && !v.resultRepanic) {
      return "Scenario panic dropped by cleanup";
    }
    if (v.resultRepanic) {
      return "Re-panicked on API contract violation";
    }
    if (v.resultFailures) {
      return "Recorded iteration failure";
    }
    if (v.resultSkipped) {
      return "Recorded skipped iteration";
    }
    return "Passed iteration";
  }
  switch (v.pc) {
    case "scenario":
      return v.cleanupsLeft > 0 ? "Scenario running with cleanups registered" : "Scenario running without cleanups";
    case "after_scenario":
      if (v.activePanic === "user_panic") return "Unwinding scenario panic before cleanups";
      if (v.activePanic === "contract_panic") return "Unwinding contract panic before cleanups";
      if (v.goexiting) return "Unwinding Goexit before cleanups";
      return "Scenario returned normally";
    case "running_cleanup":
      if (v.activePanic === "user_panic") return "Running cleanup during active panic";
      if (v.activePanic === "contract_panic") return "Running cleanup during contract panic";
      return "Running registered cleanup";
    case "outer_defer":
      if (v.activePanic !== "none") return "Outer defer recovering active panic";
      return "Outer defer checking Goexit without panic";
    case "collect":
      return "Collecting iteration result";
    default:
      return v.pc;
  }
};

export const group = (v) => {
  if (v.pc === "done") return "Done";
  if (v.pc === "running_cleanup") return "Cleanup";
  if (v.pc === "outer_defer" || v.pc === "collect") return "Defer";
  return "Scenario";
};

export const step = (action, from, to) => {
  switch (action) {
    case "ScenarioExit":
      switch (to.scenarioOutcome) {
        case "user_panic":
          return "scenario panics";
        case "contract_panic":
          return "scenario triggers API contract panic";
        case "contract_panic_swallowed":
          return "scenario swallows API contract panic";
        case "fail_now":
          return "scenario calls FailNow";
        case "skip_now":
          return "scenario calls SkipNow";
        case "bare_goexit":
          return "scenario calls bare runtime.Goexit";
        default:
          return "scenario returns normally";
      }
    case "AfterScenario":
      return to.pc === "running_cleanup" ? "unwind into registered cleanups" : "unwind directly to outer defer";
    case "RunOneCleanup":
      if (from.activePanic !== "none" && to.activePanic === "none" && to.skippedFlag && !from.skippedFlag) {
        return "cleanup calls SkipNow (cancels active panic)";
      }
      if (from.activePanic !== "none" && to.activePanic === "none" && to.failedFlag && !from.failedFlag) {
        return "cleanup calls FailNow (cancels active panic)";
      }
      if (from.activePanic !== "none" && to.activePanic === "none" && to.goexiting) {
        return "cleanup calls bare Goexit (cancels active panic)";
      }
      if (to.activePanic === "user_panic" && from.activePanic === "none") {
        return "cleanup panics";
      }
      if (to.activePanic === "contract_panic" && from.activePanic !== "contract_panic") {
        return "cleanup triggers API contract panic";
      }
      return "cleanup finishes";
    case "OuterDefer":
      return to.recordedPanic
        ? "outer defer records FailurePanic"
        : to.recordedAssert && !from.recordedAssert
          ? "outer defer records bare-Goexit failure"
          : "outer defer records nothing";
    case "CollectResult":
      return to.resultSkipped
        ? "collect result as skipped"
        : to.resultFailures
          ? "collect result as failed"
          : to.resultRepanic
            ? "re-panic contract violation"
            : "collect result as passed";
    case "Done":
      return "quiescent";
    default:
      return action;
  }
};

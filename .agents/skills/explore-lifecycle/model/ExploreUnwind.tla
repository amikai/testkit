---------------------------- MODULE ExploreUnwind ----------------------------
EXTENDS Naturals

(*
 * Formal model of wiretest/explore's scenario goroutine unwinding in runBody,
 * runCleanups, and collectIterResult (wiretest/explore/iter.go, t.go).
 *
 * Models Go's exact defer LIFO semantics, including runtime.Goexit() canceling
 * an active panic while outer defers still execute with recover() == nil.
 *)

CONSTANTS
    MaxCleanups,
    AllowNestedCleanup

INSTANCE CodeFacts

Outcomes == {
    "normal", "user_panic", "contract_panic", "contract_panic_swallowed",
    "fail_now", "skip_now", "bare_goexit"
}

VARIABLES
    pc,
    scenarioOutcome,
    activePanic,
    goexiting,
    bodyFinished,
    cleanupsLeft,
    nestedUsed,
    failedFlag,
    skippedFlag,
    contractPanicSet,
    recordedPanic,
    recordedAssert,
    resultSkipped,
    resultFailures,
    resultRepanic

vars == <<
    pc, scenarioOutcome, activePanic, goexiting, bodyFinished,
    cleanupsLeft, nestedUsed, failedFlag, skippedFlag, contractPanicSet,
    recordedPanic, recordedAssert, resultSkipped, resultFailures, resultRepanic
>>

Init ==
    /\ pc = "scenario"
    /\ scenarioOutcome = "none"
    /\ activePanic = "none"
    /\ goexiting = FALSE
    /\ bodyFinished = FALSE
    /\ cleanupsLeft \in 0..MaxCleanups
    /\ nestedUsed = FALSE
    /\ failedFlag = FALSE
    /\ skippedFlag = FALSE
    /\ contractPanicSet = FALSE
    /\ recordedPanic = FALSE
    /\ recordedAssert = FALSE
    /\ resultSkipped = FALSE
    /\ resultFailures = FALSE
    /\ resultRepanic = FALSE

\* runScenario(fn, x) exits with one of the possible Go termination outcomes.
ScenarioExit(out) ==
    /\ pc = "scenario"
    /\ scenarioOutcome' = out
    /\ activePanic' =
           IF out \in {"user_panic", "contract_panic"} THEN out ELSE "none"
    /\ goexiting' = (out \in {"fail_now", "skip_now", "bare_goexit"})
    /\ failedFlag' = (failedFlag \/ out = "fail_now")
    /\ recordedAssert' = (recordedAssert \/ out = "fail_now")
    /\ skippedFlag' = (skippedFlag \/ out = "skip_now")
    /\ contractPanicSet' =
           (contractPanicSet \/ (out \in {"contract_panic", "contract_panic_swallowed"} /\ ContractPanicStoredBeforePanic))
    /\ pc' = "after_scenario"
    /\ UNCHANGED <<bodyFinished, cleanupsLeft, nestedUsed, recordedPanic,
                   resultSkipped, resultFailures, resultRepanic>>

\* Inner scope between runScenario(fn, x) and defer iter.runCleanups().
\* When ScenarioPanicCapturedBeforeCleanups is TRUE, a panic from runScenario
\* is recovered and recorded before cleanups unwind.
AfterScenario ==
    /\ pc = "after_scenario"
    /\ LET capturedUser == (ScenarioPanicCapturedBeforeCleanups /\ activePanic = "user_panic")
           capturedContract == (ScenarioPanicCapturedBeforeCleanups /\ activePanic = "contract_panic")
           nextPanic == IF capturedUser \/ capturedContract THEN "none" ELSE activePanic
       IN
       /\ activePanic' = nextPanic
       /\ failedFlag' = (failedFlag \/ capturedUser)
       /\ recordedPanic' = (recordedPanic \/ capturedUser)
       /\ contractPanicSet' = (contractPanicSet \/ capturedContract)
       /\ IF cleanupsLeft > 0 THEN
              /\ pc' = "running_cleanup"
              /\ UNCHANGED bodyFinished
          ELSE
              /\ bodyFinished' = (nextPanic = "none" /\ ~goexiting)
              /\ pc' = "outer_defer"
       /\ UNCHANGED <<scenarioOutcome, goexiting, cleanupsLeft, nestedUsed,
                      skippedFlag, recordedAssert, resultSkipped,
                      resultFailures, resultRepanic>>

\* Execute the next LIFO cleanup in iter.runCleanups().
\* Go runtime rule: calling runtime.Goexit() (via FailNow, SkipNow, or bare Goexit)
\* while a panic is unwinding aborts the active panic (recover() == nil in outer defers).
RunOneCleanup(cOut, addNested) ==
    /\ pc = "running_cleanup"
    /\ cleanupsLeft > 0
    /\ (~addNested \/ (AllowNestedCleanup /\ ~nestedUsed))
    /\ LET popped == cleanupsLeft - 1
           nextLeft == IF addNested THEN popped + 1 ELSE popped
           nextPanic ==
               CASE cOut = "user_panic" -> "user_panic"
                 [] cOut = "contract_panic" -> "contract_panic"
                 [] cOut \in {"fail_now", "skip_now", "bare_goexit"} -> "none"
                 [] OTHER -> activePanic
           nextGoexit == (goexiting \/ cOut \in {"fail_now", "skip_now", "bare_goexit"})
           abortedRemaining == (cOut # "normal" /\ ~RunCleanupsResumesOnPanicOrGoexit)
       IN
       /\ cleanupsLeft' = nextLeft
       /\ nestedUsed' = (nestedUsed \/ addNested)
       /\ activePanic' = nextPanic
       /\ goexiting' = nextGoexit
       /\ failedFlag' = (failedFlag \/ cOut = "fail_now")
       /\ recordedAssert' = (recordedAssert \/ cOut = "fail_now")
       /\ skippedFlag' = (skippedFlag \/ cOut = "skip_now")
       /\ contractPanicSet' =
              (contractPanicSet \/ (cOut \in {"contract_panic", "contract_panic_swallowed"} /\ ContractPanicStoredBeforePanic))
       /\ IF nextLeft > 0 /\ ~abortedRemaining THEN
              /\ pc' = "running_cleanup"
              /\ UNCHANGED bodyFinished
          ELSE
              /\ bodyFinished' = (nextPanic = "none" /\ ~nextGoexit)
              /\ pc' = "outer_defer"
       /\ UNCHANGED <<scenarioOutcome, recordedPanic, resultSkipped,
                      resultFailures, resultRepanic>>

\* Outer defer in runBody (iter.go:337-365).
OuterDefer ==
    /\ pc = "outer_defer"
    /\ IF activePanic = "contract_panic" THEN
           /\ contractPanicSet' = TRUE
           /\ activePanic' = "none"
           /\ UNCHANGED <<failedFlag, recordedPanic, recordedAssert>>
       ELSE IF activePanic = "user_panic" THEN
           /\ failedFlag' = TRUE
           /\ recordedPanic' = TRUE
           /\ activePanic' = "none"
           /\ UNCHANGED <<contractPanicSet, recordedAssert>>
       ELSE IF BareGoexitCheckedWhenNotFailedOrSkipped /\ ~bodyFinished /\ ~failedFlag /\ ~skippedFlag THEN
           /\ failedFlag' = TRUE
           /\ recordedAssert' = TRUE
           /\ UNCHANGED <<activePanic, contractPanicSet, recordedPanic>>
       ELSE
           UNCHANGED <<activePanic, failedFlag, contractPanicSet, recordedPanic, recordedAssert>>
    /\ pc' = "collect"
    /\ UNCHANGED <<scenarioOutcome, goexiting, bodyFinished, cleanupsLeft,
                   nestedUsed, skippedFlag, resultSkipped, resultFailures,
                   resultRepanic>>

\* executeIteration contractPanic check + collectIterResult (iter.go:507-649).
CollectResult ==
    /\ pc = "collect"
    /\ resultRepanic' = contractPanicSet
    /\ resultFailures' = (recordedPanic \/ recordedAssert)
    /\ resultSkipped' =
           IF CollectIterResultFailureBeatsSkip
           THEN (skippedFlag /\ ~failedFlag)
           ELSE skippedFlag
    /\ pc' = "done"
    /\ UNCHANGED <<scenarioOutcome, activePanic, goexiting, bodyFinished,
                   cleanupsLeft, nestedUsed, failedFlag, skippedFlag,
                   contractPanicSet, recordedPanic, recordedAssert>>

Done ==
    /\ pc = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E out \in Outcomes : ScenarioExit(out)
    \/ AfterScenario
    \/ \E cOut \in Outcomes, addNested \in BOOLEAN : RunOneCleanup(cOut, addNested)
    \/ OuterDefer
    \/ CollectResult
    \/ Done

UnwindSpec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ pc \in {"scenario", "after_scenario", "running_cleanup", "outer_defer", "collect", "done"}
    /\ scenarioOutcome \in ({"none"} \cup Outcomes)
    /\ activePanic \in {"none", "user_panic", "contract_panic"}
    /\ goexiting \in BOOLEAN
    /\ bodyFinished \in BOOLEAN
    /\ cleanupsLeft \in 0..(MaxCleanups + 1)
    /\ nestedUsed \in BOOLEAN
    /\ failedFlag \in BOOLEAN
    /\ skippedFlag \in BOOLEAN
    /\ contractPanicSet \in BOOLEAN
    /\ recordedPanic \in BOOLEAN
    /\ recordedAssert \in BOOLEAN
    /\ resultSkipped \in BOOLEAN
    /\ resultFailures \in BOOLEAN
    /\ resultRepanic \in BOOLEAN

\* 1. A bare runtime.Goexit() without Fail/Skip never passes silently.
BareGoexitAlwaysFails ==
    (pc = "done" /\ scenarioOutcome = "bare_goexit" /\ ~contractPanicSet /\ ~skippedFlag)
        => resultFailures

\* 2. An apiContractPanic always propagates out of executeIteration, even if user code recovers it.
ContractPanicAlwaysPropagates ==
    (pc = "done" /\ scenarioOutcome \in {"contract_panic", "contract_panic_swallowed"})
        => resultRepanic

\* 3. All registered cleanups (including nested ones) drain before outer defer runs.
CleanupsAlwaysDrain ==
    (pc \in {"outer_defer", "collect", "done"})
        => cleanupsLeft = 0

\* 4. Recorded failures always beat SkipNow in collectIterResult.
FailureBeatsSkip ==
    (pc = "done" /\ (recordedPanic \/ recordedAssert))
        => ~resultSkipped

\* 5. A scenario panic is never masked into a passing skipped run (e.g. Cleanup calling SkipNow).
PanicNeverMaskedAsSkipped ==
    (pc = "done" /\ scenarioOutcome = "user_panic")
        => (~resultSkipped /\ (resultFailures \/ resultRepanic))

\* 6. A scenario panic never loses its FailurePanic record when a Cleanup calls FailNow or Goexit.
PanicNeverDroppedByCleanup ==
    (pc = "done" /\ scenarioOutcome = "user_panic")
        => (recordedPanic \/ resultRepanic)

=============================================================================

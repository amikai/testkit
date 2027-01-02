export const title = "wiretest/explore iteration watchdog, stall grace, and teardown lifecycle";

export const colors = {
  Running: "blue",
  Stalled: "orange",
  Grace: "purple",
  Stopping: "teal",
  Done: "tan",
};

export const state = (v) => {
  if (v.leakedOnStallWitness) {
    return "Returned non-unrecovered while OnStall still running";
  }
  if (v.iterStallDropped) {
    return "Stall dropped after doneCh closed";
  }
  if (v.iterStaleStall) {
    return "Stale watchdog fired on newer iteration";
  }
  if (v.iterHostMutatedAfterRetire) {
    return "Host state mutated after retirement";
  }
  if (v.lockCycleWitness) {
    return "Watchdog lock order violated";
  }
  switch (v.coordPC) {
    case "start_iter":
      return v.curIter === 0 ? "Before first iteration" : "Ready for next iteration";
    case "wait_select":
      if (v.iterStallCb && v.iterStallCb[v.curIter]) {
        return "Stall recorded while waiting on select";
      }
      return "Iteration running under watchdog";
    case "after_select":
      return v.doneClosed ? "Runner finished, checking stall state" : "Stall signal received";
    case "wait_grace_cb":
      return v.doneClosed
        ? "Runner done, waiting for OnStall grace"
        : "Waiting for OnStall callback in grace window";
    case "wait_grace_done":
      return v.graceExpired
        ? "OnStall grace expired, checking runner exit"
        : "OnStall finished, waiting for runner exit";
    case "finish_iter":
      if (v.sawStall && v.doneClosed && v.graceExpired) {
        return "Finishing with runner done and OnStall still running";
      }
      return v.sawStall ? "Finishing stalled iteration" : "Finishing clean iteration";
    case "wd_stopping":
      return "Stopping watchdog";
    case "wd_waiting_idle":
      return "Waiting for in-flight watchdog callback";
    case "done":
      return v.unrecovered ? "Stopped on unrecovered stall" : "Watchdog stopped cleanly";
    default:
      return v.coordPC;
  }
};

export const group = (v) => {
  if (v.coordPC === "done") return "Done";
  if (v.coordPC === "wd_stopping" || v.coordPC === "wd_waiting_idle") return "Stopping";
  if (v.coordPC === "wait_grace_cb" || v.coordPC === "wait_grace_done") return "Grace";
  if (v.sawStall || (v.iterStallCb && v.iterStallCb[v.curIter])) return "Stalled";
  return "Running";
};

export const step = (action, from, to) => {
  switch (action) {
    case "CoordStartIter":
      return "arm watchdog and start iteration";
    case "TimerFire":
      return "watchdog poll timer fires";
    case "BrokenStopReleasesRunningTimer":
      return "stop releases in-flight timer prematurely";
    case "CheckEvalStaleExit":
      return "stale watchdog callback exits";
    case "CheckReschedule":
      return "watchdog reschedules next poll";
    case "CheckTriggerFire":
      return "watchdog detects wall-clock stall";
    case "CheckCompleteFire":
      return "record stall and spawn OnStall callback";
    case "OnStallComplete":
      return "OnStall callback finishes";
    case "RunnerPanic":
      return "runner panics";
    case "RunnerCloseDone":
      return "runner exits and closes doneCh";
    case "LeakedHostOpCheck":
      return "leaked goroutine checks hostRetired";
    case "LeakedHostOpMutate":
      return "leaked goroutine mutates host state";
    case "CoordSelectDone":
      return "coordinator observes doneCh";
    case "CoordSelectStall":
      return "coordinator receives stall notification";
    case "CoordAfterSelect":
      return to.sawStall ? "enter OnStall grace window" : "no stall recorded";
    case "CoordWaitGraceCbDone":
      return "OnStall completes within grace";
    case "CoordWaitGraceCbTimeout":
      return "grace timer expires while OnStall still running";
    case "CoordWaitGraceDoneClosed":
      return "runner exits during grace window";
    case "CoordWaitGraceDoneTimeout":
      return "grace timer expires with runner still stalled";
    case "CoordFinishIter":
      return to.unrecovered ? "mark unrecovered stall and disarm" : "retire host state and disarm";
    case "CoordWatchdogStop":
      return to.coordPC === "done" ? "watchdog stops immediately" : "watchdog waits for in-flight callback";
    case "CoordWatchdogStopWake":
      return "in-flight callback finishes and wakes stop";
    case "Done":
      return "quiescent";
    default:
      return action;
  }
};

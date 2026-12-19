export const title = "NETCONF session RPC, notification write-lock, and teardown lifecycle";

export const colors = {
  Handshake: "blue",
  Active: "teal",
  Writing: "purple",
  Closed: "tan",
};

export const state = (v) => {
  const phase = v.sessPhase.s1;
  if (v.srvClosed || phase === "ended" || v.ctxDone.s1) {
    if (v.wmu.s1 !== "free") {
      return "Flushing final frame before close";
    }
    return "Session ended and locks released";
  }
  if (phase === "unopened") {
    return "Waiting for SSH hello";
  }
  if (v.wmu.s1 === "rpc") {
    return "Writing RPC reply under write lock";
  }
  if (v.wmu.s1 === "notif") {
    return "Streaming notification under write lock";
  }
  if (v.rpcPC.s1 === "in_delay" || v.rpcPC.s1 === "wait_wmu") {
    return "RPC in handler or waiting for write lock";
  }
  if (v.subscribed.s1) {
    return "Subscribed session ready";
  }
  return "Session open and ready";
};

export const group = (v) => {
  const s = state(v);
  if (s === "Waiting for SSH hello") return "Handshake";
  if (s === "Session ended and locks released") return "Closed";
  if (
    s === "Writing RPC reply under write lock" ||
    s === "Streaming notification under write lock" ||
    s === "Flushing final frame before close"
  ) {
    return "Writing";
  }
  return "Active";
};

export const step = (action, from, to) => {
  if (action === "ServerClose" || action === "ClientDisconnect") {
    return null;
  }
  switch (action) {
    case "OpenSession":
      return "client completes hello";
    case "BeginRPC":
      return "client sends RPC";
    case "FinishDelay":
      return "handler delay finishes";
    case "RespondCommitCriticalSection":
      if (to.pendingClose.s1) return "close-session tears down session under write lock";
      if (to.rpcPC.s1 === "write_only_wait_wmu") return "server applies RPC before taking write lock";
      return "server applies RPC under write lock";
    case "RespondFinishWrite":
      if (from.pendingClose.s1 || to.sessPhase.s1 === "ended") {
        return "final frame flushed and channel closes";
      }
      if (to.subscribed.s1) return "reply sent [subscription active]";
      return "reply sent";
    case "ServerNotify":
      return "server queues notification";
    case "NotifAcquireWmu":
      return "notification writer takes write lock";
    case "NotifInspectUnderSrvMu":
      if (to.notifPC.s1 === "writing") {
        return "notification popped under server lock";
      }
      if (to.sessPhase.s1 === "ended" || to.ctxDone.s1 || to.srvClosed) {
        return "final frame flushed and channel closes";
      }
      return "empty queue releases write lock";
    case "NotifFinishWrite":
      if (to.sessPhase.s1 === "ended" || to.ctxDone.s1 || to.srvClosed) {
        return "final frame flushed and channel closes";
      }
      return "notification frame written";
    case "ReapKilledIdleSession":
      return "terminated session exits";
    default:
      return action;
  }
};

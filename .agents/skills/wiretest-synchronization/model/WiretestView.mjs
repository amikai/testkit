export const title = "Wiretest virtual TCP stream, blackhole partition, and half-close teardown lifecycle";

export const colors = {
  Dialing: "blue",
  Connected: "teal",
  Partitioned: "orange",
  Closing: "purple",
  TornDown: "tan",
};

const bufLen = (seqObj) => (seqObj ? Object.keys(seqObj).length : 0);

export const state = (v) => {
  const allClosed =
    v.readClosed[0] && v.writeClosed[0] && v.readClosed[1] && v.writeClosed[1];
  const anyClosed =
    v.readClosed[0] || v.writeClosed[0] || v.readClosed[1] || v.writeClosed[1];
  const partitioned =
    v.netPartition[0] || v.netPartition[1] || v.halfBlocked[0] || v.halfBlocked[1];

  if (v.dialPC === "aborted") {
    return "Dial canceled and client port released";
  }
  if (v.dialPC === "unstarted") {
    if (partitioned) {
      return "Link partitioned before dial";
    }
    return "Switch idle";
  }
  if (v.dialPC === "wait_part") {
    return "TCP dial blocked on partition";
  }
  if (v.dialPC === "wait_accept") {
    return partitioned
      ? "TCP dial blocked on partition"
      : "TCP dial waiting for Accept";
  }
  if (allClosed && !v.pendingTrackerFire && !v.netStreamRegistered) {
    return "Stream closed and unregistered from Net";
  }
  if (allClosed) {
    return "All four halves closed, unregister pending";
  }
  if (partitioned) {
    return "Blackhole partition isolating peer";
  }
  if (anyClosed) {
    return "Half-closed stream draining before EOF";
  }
  if (bufLen(v.buf[0]) > 0) {
    return "Connected stream with buffered bytes";
  }
  return "Connected stream ready";
};

export const group = (v) => {
  const s = state(v);
  if (
    s === "Switch idle" ||
    s === "Link partitioned before dial" ||
    s === "TCP dial blocked on partition" ||
    s === "TCP dial waiting for Accept"
  ) {
    return "Dialing";
  }
  if (s === "Blackhole partition isolating peer") {
    return "Partitioned";
  }
  if (
    s === "Half-closed stream draining before EOF" ||
    s === "All four halves closed, unregister pending"
  ) {
    return "Closing";
  }
  if (
    s === "Stream closed and unregistered from Net" ||
    s === "Dial canceled and client port released"
  ) {
    return "TornDown";
  }
  return "Connected";
};

export const step = (action, from, to) => {
  switch (action) {
    case "DialBegin":
      if (to.dialPC === "wait_part") {
        return "client dials across partition";
      }
      return "client queues dial for Accept";
    case "DialRetryAfterWake":
    case "DialWaitStep":
      return to.dialPC === "aborted"
        ? "queued dial fails"
        : "woken dial reads the path again";
    case "DialShareEnds":
      return "dial share of the deadline ends";
    case "DialCtxEnds":
      return "dial context ends";
    case "ListenerClose":
      return "listener closes";
    case "AcceptStep":
      return to.dialPC === "connected"
        ? "Accept claims the dial"
        : "Accept waits for a dial";
    case "DialCancel":
      return "dial context cancels";
    case "NetPartitionBegin":
      return "switch partitions link";
    case "NetPartitionSyncHalf0":
    case "NetPartitionSyncHalf1AndUnlock":
      if (to.halfBlocked[0] || to.halfBlocked[1]) {
        return "switch blocks stream half";
      }
      return "switch heals partition and wakes waiters";
    case "NetHealBegin":
      return "switch heals partition and wakes waiters";
    case "Writer1Start":
    case "Writer1Step":
      return "peer writes FIFO byte";
    case "ReaderStep":
      if (bufLen(from.buf[0]) > bufLen(to.buf[0])) {
        return "reader drains FIFO byte";
      }
      return "reader observes EOF or close";
    case "CloseReadHalf":
      return "endpoint closes read half";
    case "CloseWriteHalf":
      return "endpoint closes write half";
    case "CloseNonDataHalf":
      return "remaining halves close";
    case "TrackerRemoveStream":
      return "close tracker unregisters stream and port";
    case "Done":
      return "quiescent";
    default:
      return action;
  }
};

export const title = "Wiretest lazy UDP packet scheduler, timer preemption, and switch shutdown lifecycle";

export const colors = {
  Idle: "blue",
  Scheduling: "orange",
  Buffered: "teal",
  Closing: "purple",
  Stopped: "tan",
};

const seqLen = (seqObj) => (seqObj ? Object.keys(seqObj).length : 0);

export const state = (v) => {
  if (v.netClosed && v.closePC === "done") {
    return "Switch closed and scheduler stopped";
  }
  if (v.netClosed || v.closePC === "wait_wg") {
    return "Switch closing, waiting for scheduler exit";
  }
  if (v.epClosed) {
    return "UDP endpoint closed";
  }
  if (seqLen(v.inflight) > 0) {
    if (v.schedPC === "wait_timer" && v.schedWoken && v.now < v.schedTimerDue) {
      return "Earlier datagram preempting flight timer";
    }
    return "Delayed datagrams in flight";
  }
  if (seqLen(v.epQueue) > 0) {
    return "Delivered datagram buffered for reader";
  }
  if (seqLen(v.held) > 0) {
    return "Datagram held on stalled link";
  }
  if (v.schedStarted) {
    return "Scheduler idle with empty flight queue";
  }
  return "Switch idle, scheduler not started";
};

export const group = (v) => {
  const s = state(v);
  if (
    s === "Switch idle, scheduler not started" ||
    s === "Scheduler idle with empty flight queue"
  ) {
    return "Idle";
  }
  if (
    s === "Delayed datagrams in flight" ||
    s === "Earlier datagram preempting flight timer"
  ) {
    return "Scheduling";
  }
  if (s === "Delivered datagram buffered for reader" || s === "Datagram held on stalled link") {
    return "Buffered";
  }
  if (
    s === "Switch closing, waiting for scheduler exit" ||
    s === "UDP endpoint closed"
  ) {
    return "Closing";
  }
  return "Stopped";
};

export const step = (action, from, to) => {
  switch (action) {
    case "PacketWriteTo":
    case "StepPacketWriteTo":
      if (
        to.schedPC === "wait_timer" &&
        to.schedWoken &&
        to.now < to.schedTimerDue &&
        !from.schedWoken
      ) {
        return "sender enqueues earlier datagram";
      }
      if (seqLen(to.inflight) > 0) {
        return "sender schedules delayed datagram";
      }
      if (seqLen(from.inflight) > 0) {
        return "due flight datagram flushes to buffer";
      }
      return "sender delivers zero-delay datagram";
    case "SchedulerLockAndStep":
      if (to.netClosed) {
        return "scheduler exits on switch shutdown";
      }
      if (seqLen(to.epQueue) > seqLen(from.epQueue)) {
        return "due flight datagram flushes to buffer";
      }
      if (to.schedPC === "wait_timer") {
        return "scheduler arms flight timer";
      }
      return "scheduler parks on empty flight queue";
    case "SchedulerWakeFromSelect":
      return "scheduler wakes on timer or preemption";
    case "SchedulerCloseFromSelect":
      return "scheduler exits on switch shutdown";
    case "PacketReadFromStep":
      if (to.readPC === "waiting") {
        return "reader parks for inbound datagram";
      }
      if (
        seqLen(from.inflight) > 0 &&
        seqLen(to.inflight) === 0 &&
        seqLen(to.epQueue) > 0
      ) {
        return "due flight datagram flushes to buffer";
      }
      if (to.deliveredCount > from.deliveredCount) {
        return "reader consumes delivered datagram";
      }
      return "reader unblocks on shutdown or deadline";
    case "PacketSetReadDeadline":
    case "StepPacketSetReadDeadline":
      return "caller updates read deadline";
    case "NetSetPartition":
      return "switch partitions UDP link";
    case "NetHold":
      return "switch holds UDP link";
    case "NetRelease":
      return "switch releases held UDP burst";
    case "NetHealAll":
      return "switch heals UDP link";
    case "PacketEndpointClose":
      return "caller closes UDP endpoint";
    case "NetCloseBegin":
      return "caller initiates switch shutdown";
    case "NetCloseFinishWgWait":
      return "switch shutdown finishes";
    case "AdvanceClock":
      return "virtual clock advances to timer";
    case "Done":
      return "quiescent";
    default:
      return action;
  }
};

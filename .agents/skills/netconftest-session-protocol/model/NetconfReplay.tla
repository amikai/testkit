---- MODULE NetconfReplay ----
EXTENDS NetconfSessionProtocol

\* Retain session identity and every RPC prefix (no symmetry reduction).
\* Both sessions open before the first request. Only one RPC may be active.
\* The production model supplies the transitions, including error replies.
Idle == \A s \in Sessions : rpcPC[s] = "idle"

ReplayNext ==
    IF rpcCount = 0 /\ live # Sessions THEN StepOpenSession
    ELSE IF ~Idle THEN StepFinishDelay \/ StepRespondCommit \/ StepRespondFinishWrite
    ELSE IF rpcCount = MaxRPCs THEN UNCHANGED vars
    ELSE StepBeginRPC

Request(i) == rpcs[i].sess \o ":" \o rpcs[i].op
Trace == Request(1)
         \o (IF Len(rpcs) >= 2 THEN "," \o Request(2) ELSE "")
         \o (IF Len(rpcs) >= 3 THEN "," \o Request(3) ELSE "")

\* Emit only completed calls. A prefix is a key into the expected states
\* even when two sequences have identical final datastore contents.
EmitReplay ==
    IF ~Idle \/ rpcCount = 0 THEN TRUE
    ELSE /\ Len(rpcs) = rpcCount
         /\ LET s == rpcs[rpcCount].sess IN
            PrintT("REPLAY " \o Trace
                \o " running=" \o running \o " candidate=" \o candVal
                \o " dirty=" \o ToString(candDirty)
                \o " lockRun=" \o locks["running"] \o " lockCand=" \o locks["candidate"]
                \o " confirmed=" \o ccMode \o " owner=" \o ccOwner \o " rollback=" \o ccRollback
                \o " live1=" \o ToString("s1" \in live) \o " live2=" \o ToString("s2" \in live)
                \o " reply=" \o wire[s][Len(wire[s])])
====

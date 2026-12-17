\* SPDX-License-Identifier: Apache-2.0
\* Kernel Hardening Atlas: TLA+ Concurrent Specification of Linux KSPP Boundaries
\* Models monotonic cred/seccomp/Landlock filter stacking, unprivileged userns
\* capability scoping, type-isolated SLUB buckets (CONFIG_SLAB_BUCKETS), and
\* concurrent RCU grace-period reclamation.

---- MODULE Linux_KSPP_Boundaries ----
EXTENDS FiniteSets, Naturals

CONSTANTS Tasks, Slots

VARIABLES
    activeRights,    \* [Tasks -> SUBSET Rights] (Remaining syscalls/Landlock rights)
    droppedRights,   \* [Tasks -> SUBSET Rights] (Monotonic log of dropped rights)
    inUserNS,        \* [Tasks -> BOOLEAN] (Whether task entered CLONE_NEWUSER)
    nsCapNetAdmin,   \* [Tasks -> BOOLEAN] (Namespace-local CAP_NET_ADMIN inside userns)
    hostCapSysAdmin, \* [Tasks -> BOOLEAN] (Host init_user_ns CAP_SYS_ADMIN)
    rcuReaders,      \* [Tasks -> BOOLEAN] (Active rcu_read_lock critical section)
    slotBucket,      \* [Slots -> {"Unbound", "bCred", "bMsg"}] (Sequestered SLUB bucket)
    slotState,       \* [Slots -> {"Empty", "Live", "RCUFreeing"}]
    slotType         \* [Slots -> {"None", "tCred", "tMsg"}]

vars == <<activeRights, droppedRights, inUserNS, nsCapNetAdmin, hostCapSysAdmin,
          rcuReaders, slotBucket, slotState, slotType>>

Rights      == {"read", "net", "exec"}
Buckets     == {"Unbound", "bCred", "bMsg"}
SlotStates  == {"Empty", "Live", "RCUFreeing"}
ObjectTypes == {"None", "tCred", "tMsg"}

Init ==
    /\ activeRights    = [t \in Tasks |-> Rights]
    /\ droppedRights   = [t \in Tasks |-> {}]
    /\ inUserNS        = [t \in Tasks |-> FALSE]
    /\ nsCapNetAdmin   = [t \in Tasks |-> FALSE]
    /\ hostCapSysAdmin = [t \in Tasks |-> FALSE]
    /\ rcuReaders      = [t \in Tasks |-> FALSE]
    /\ slotBucket      = [s \in Slots |-> "Unbound"]
    /\ slotState       = [s \in Slots |-> "Empty"]
    /\ slotType        = [s \in Slots |-> "None"]

\* Action 1: Monotonic seccomp-bpf / Landlock / pledge restriction dropping right r
NarrowConfinement(t, r) ==
    /\ t \in Tasks
    /\ r \in activeRights[t]
    /\ activeRights' = [activeRights EXCEPT ![t] = @ \ {r}]
    /\ droppedRights' = [droppedRights EXCEPT ![t] = @ \cup {r}]
    /\ UNCHANGED <<inUserNS, nsCapNetAdmin, hostCapSysAdmin, rcuReaders, slotBucket, slotState, slotType>>

\* Action 2: Unprivileged task invokes CLONE_NEWUSER — gains ns-scoped CAP_NET_ADMIN
\* strictly confined to the child userns, NEVER escalating host init_user_ns privileges.
EnterUserNS(t) ==
    /\ t \in Tasks
    /\ ~inUserNS[t]
    /\ inUserNS' = [inUserNS EXCEPT ![t] = TRUE]
    /\ nsCapNetAdmin' = [nsCapNetAdmin EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<activeRights, droppedRights, hostCapSysAdmin, rcuReaders, slotBucket, slotState, slotType>>

\* Action 3: Bind an unassigned SLUB page slot permanently to a typed bucket (CONFIG_SLAB_BUCKETS)
BindSlabBucket(s, b) ==
    /\ s \in Slots
    /\ b \in {"bCred", "bMsg"}
    /\ slotBucket[s] = "Unbound"
    /\ slotState[s] = "Empty"
    /\ slotBucket' = [slotBucket EXCEPT ![s] = b]
    /\ UNCHANGED <<activeRights, droppedRights, inUserNS, nsCapNetAdmin, hostCapSysAdmin,
                   rcuReaders, slotState, slotType>>

\* Action 4: Allocate a kernel object strictly inside its matching type-isolated bucket
AllocTypedObject(s, ty) ==
    /\ s \in Slots
    /\ ty \in {"tCred", "tMsg"}
    /\ slotState[s] = "Empty"
    /\ (ty = "tCred" => slotBucket[s] = "bCred")
    /\ (ty = "tMsg"  => slotBucket[s] = "bMsg")
    /\ slotState' = [slotState EXCEPT ![s] = "Live"]
    /\ slotType'  = [slotType  EXCEPT ![s] = ty]
    /\ UNCHANGED <<activeRights, droppedRights, inUserNS, nsCapNetAdmin, hostCapSysAdmin,
                   rcuReaders, slotBucket>>

\* Action 5: Task enters or exits an rcu_read_lock() critical section
RCUReadEnter(t) ==
    /\ t \in Tasks
    /\ ~rcuReaders[t]
    /\ rcuReaders' = [rcuReaders EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<activeRights, droppedRights, inUserNS, nsCapNetAdmin, hostCapSysAdmin,
                   slotBucket, slotState, slotType>>

RCUReadExit(t) ==
    /\ t \in Tasks
    /\ rcuReaders[t]
    /\ rcuReaders' = [rcuReaders EXCEPT ![t] = FALSE]
    /\ UNCHANGED <<activeRights, droppedRights, inUserNS, nsCapNetAdmin, hostCapSysAdmin,
                   slotBucket, slotState, slotType>>

\* Action 6: Queue a live SLUB object for deferred RCU reclamation (call_rcu)
QueueRCUFree(s) ==
    /\ s \in Slots
    /\ slotState[s] = "Live"
    /\ slotState' = [slotState EXCEPT ![s] = "RCUFreeing"]
    /\ UNCHANGED <<activeRights, droppedRights, inUserNS, nsCapNetAdmin, hostCapSysAdmin,
                   rcuReaders, slotBucket, slotType>>

\* Action 7: Complete RCU grace period once all RCU readers have exited; recycle slot
\* ONLY within its sequestered slotBucket (never changing slotBucket[s]!).
CompleteRCUGracePeriod(s) ==
    /\ s \in Slots
    /\ slotState[s] = "RCUFreeing"
    /\ \A t \in Tasks : ~rcuReaders[t]
    /\ slotState' = [slotState EXCEPT ![s] = "Empty"]
    /\ slotType'  = [slotType  EXCEPT ![s] = "None"]
    /\ UNCHANGED <<activeRights, droppedRights, inUserNS, nsCapNetAdmin, hostCapSysAdmin,
                   rcuReaders, slotBucket>>

Next ==
    \/ \E t \in Tasks, r \in Rights : NarrowConfinement(t, r)
    \/ \E t \in Tasks : EnterUserNS(t)
    \/ \E s \in Slots, b \in {"bCred", "bMsg"} : BindSlabBucket(s, b)
    \/ \E s \in Slots, ty \in {"tCred", "tMsg"} : AllocTypedObject(s, ty)
    \/ \E t \in Tasks : RCUReadEnter(t)
    \/ \E t \in Tasks : RCUReadExit(t)
    \/ \E s \in Slots : QueueRCUFree(s)
    \/ \E s \in Slots : CompleteRCUGracePeriod(s)

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

TypeOK ==
    /\ activeRights    \in [Tasks -> SUBSET Rights]
    /\ droppedRights   \in [Tasks -> SUBSET Rights]
    /\ inUserNS        \in [Tasks -> BOOLEAN]
    /\ nsCapNetAdmin   \in [Tasks -> BOOLEAN]
    /\ hostCapSysAdmin \in [Tasks -> BOOLEAN]
    /\ rcuReaders      \in [Tasks -> BOOLEAN]
    /\ slotBucket      \in [Slots -> Buckets]
    /\ slotState       \in [Slots -> SlotStates]
    /\ slotType        \in [Slots -> ObjectTypes]

\* Monotonic Confinement: Dropped rights never reappear in activeRights; union stays bounded
MonotonicConfinement ==
    \A t \in Tasks :
        /\ activeRights[t] \cap droppedRights[t] = {}
        /\ activeRights[t] \cup droppedRights[t] = Rights

\* UserNS Capability Scoping: Unprivileged CLONE_NEWUSER never escalates host init_user_ns privilege
NoPrivilegeEscalationOnHostNS ==
    \A t \in Tasks :
        /\ hostCapSysAdmin[t] = FALSE
        /\ (nsCapNetAdmin[t] => inUserNS[t])

\* SLUB Bucket Type Separation: No object type can ever reside in a foreign type bucket
BucketTypeSeparation ==
    \A s \in Slots :
        /\ (slotType[s] = "tCred" => slotBucket[s] = "bCred")
        /\ (slotType[s] = "tMsg"  => slotBucket[s] = "bMsg")
        /\ (slotState[s] = "Empty" => slotType[s] = "None")

====

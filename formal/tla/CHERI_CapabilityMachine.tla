\* SPDX-License-Identifier: Apache-2.0
\* Kernel Hardening Atlas: TLA+ Concurrent Specification of CHERI 128+1 + Cornucopia Revocation
\* Models capability derivation (CSetBounds / CAndPerm), sealing/unsealing, compartment
\* invocation, adversarial forging/corruption, and Cornucopia quarantine revocation sweep.

---- MODULE CHERI_CapabilityMachine ----
EXTENDS FiniteSets, Naturals

CONSTANTS Slots, HeapAddrs

VARIABLES
    cap,         \* [Slots -> CapabilityRecord]
    heapState,   \* [HeapAddrs -> {"Free", "Allocated", "Quarantined"}]
    activeComp,  \* {"CompA", "CompB"}
    sweepActive, \* BOOLEAN (Cornucopia background/barrier revocation sweep running)
    sweptSlots   \* SUBSET Slots (Capability slots scanned in current sweep epoch)

vars == <<cap, heapState, activeComp, sweepActive, sweptSlots>>

PermsSet == SUBSET {"R", "W"}
Owners   == {"CompA", "CompB", "Heap"}
AllAddrs == 0..4

\* Root bounds per ownership domain:
\*   CompA static compartment: [0, 1)
\*   CompB static compartment: [1, 2)
\*   Dynamic Heap arena:       [2, 4) (HeapAddrs = {2, 3})
RootBase(o) ==
    CASE o = "CompA" -> 0
      [] o = "CompB" -> 1
      [] o = "Heap"  -> 2

RootLimit(o) ==
    CASE o = "CompA" -> 1
      [] o = "CompB" -> 2
      [] o = "Heap"  -> 4

OverlapsAddr(c, a) == c.base <= a /\ a < c.limit

CapRecord ==
    [tag : BOOLEAN, base : AllAddrs, limit : AllAddrs,
     perms : PermsSet, sealed : BOOLEAN, owner : Owners]

Init ==
    /\ cap = [s \in Slots |->
                IF s = "rA" THEN
                    [tag |-> TRUE, base |-> 0, limit |-> 1, perms |-> {"R", "W"}, sealed |-> FALSE, owner |-> "CompA"]
                ELSE IF s = "rB" THEN
                    [tag |-> TRUE, base |-> 1, limit |-> 2, perms |-> {"R", "W"}, sealed |-> FALSE, owner |-> "CompB"]
                ELSE
                    [tag |-> FALSE, base |-> 2, limit |-> 2, perms |-> {}, sealed |-> FALSE, owner |-> "Heap"]]
    /\ heapState = [a \in HeapAddrs |-> "Free"]
    /\ activeComp = "CompA"
    /\ sweepActive = FALSE
    /\ sweptSlots = {}

\* Action 1: Architectural CSetBounds — narrows [base, limit) strictly inside parent bounds
\* (canonicalizes zero-length empty intervals to [base, base) to avoid redundant state symmetry)
CSetBounds(s, nb, nl) ==
    /\ s \in Slots
    /\ cap[s].tag = TRUE
    /\ cap[s].sealed = FALSE
    /\ nb \in AllAddrs /\ nl \in AllAddrs
    /\ cap[s].base <= nb /\ nb <= nl /\ nl <= cap[s].limit
    /\ (nb = nl => nb = cap[s].base)
    /\ (nb # cap[s].base \/ nl # cap[s].limit)
    /\ cap' = [cap EXCEPT ![s].base = nb, ![s].limit = nl]
    /\ UNCHANGED <<heapState, activeComp, sweepActive, sweptSlots>>

\* Action 2: Architectural CAndPerm — monotonically strips permission bits
CAndPerm(s, mask) ==
    /\ s \in Slots
    /\ cap[s].tag = TRUE
    /\ cap[s].sealed = FALSE
    /\ mask \in PermsSet
    /\ (cap[s].perms \cap mask) # cap[s].perms
    /\ cap' = [cap EXCEPT ![s].perms = @ \cap mask]
    /\ UNCHANGED <<heapState, activeComp, sweepActive, sweptSlots>>

\* Action 3: Architectural CSeal / CUnseal for compartment boundary crossing
CSealCap(s) ==
    /\ s \in Slots
    /\ cap[s].tag = TRUE
    /\ cap[s].sealed = FALSE
    /\ cap' = [cap EXCEPT ![s].sealed = TRUE]
    /\ UNCHANGED <<heapState, activeComp, sweepActive, sweptSlots>>

CInvokeCompartment(target) ==
    /\ target \in {"CompA", "CompB"}
    /\ target # activeComp
    /\ activeComp' = target
    /\ UNCHANGED <<cap, heapState, sweepActive, sweptSlots>>

\* Action 4: Adversarial integer forgery or byte corruption attempt ALWAYS clears tag bit
\* Attempts to forge full-memory bounds [0, 4) with RW perms; hardware forces tag = FALSE.
AdversarialForgeOrCorrupt(s) ==
    /\ s \in Slots
    /\ cap[s].tag = TRUE
    /\ cap' = [cap EXCEPT ![s].tag = FALSE, ![s].base = 0, ![s].limit = 4,
                          ![s].perms = {"R", "W"}, ![s].sealed = FALSE]
    /\ UNCHANGED <<heapState, activeComp, sweepActive, sweptSlots>>

\* Action 5: Allocate a Free heap granule into heap capability slot "mHeap"
HeapAlloc(a) ==
    /\ a \in HeapAddrs
    /\ heapState[a] = "Free"
    /\ ~sweepActive
    /\ heapState' = [heapState EXCEPT ![a] = "Allocated"]
    /\ cap' = [cap EXCEPT !["mHeap"] =
                  [tag |-> TRUE, base |-> a, limit |-> a + 1,
                   perms |-> {"R", "W"}, sealed |-> FALSE, owner |-> "Heap"]]
    /\ UNCHANGED <<activeComp, sweepActive, sweptSlots>>

\* Action 6: Free an Allocated heap granule into Quarantine (NOT immediately reusable!)
HeapFreeToQuarantine(a) ==
    /\ a \in HeapAddrs
    /\ heapState[a] = "Allocated"
    /\ ~sweepActive
    /\ heapState' = [heapState EXCEPT ![a] = "Quarantined"]
    /\ UNCHANGED <<cap, activeComp, sweepActive, sweptSlots>>

\* Action 7: Cornucopia begins revocation sweep over all registers & memory capability slots
CornucopiaStartSweep ==
    /\ ~sweepActive
    /\ \E a \in HeapAddrs : heapState[a] = "Quarantined"
    /\ sweepActive' = TRUE
    /\ sweptSlots' = {}
    /\ UNCHANGED <<cap, heapState, activeComp>>

\* Action 8: Cornucopia inspects slot s and atomically clears tag if it overlaps any Quarantined address
CornucopiaSweepSlot(s) ==
    /\ sweepActive
    /\ s \in Slots \ sweptSlots
    /\ LET overlapsQ == \E a \in HeapAddrs : heapState[a] = "Quarantined" /\ OverlapsAddr(cap[s], a) IN
       cap' = IF overlapsQ THEN [cap EXCEPT ![s].tag = FALSE] ELSE cap
    /\ sweptSlots' = sweptSlots \cup {s}
    /\ UNCHANGED <<heapState, activeComp, sweepActive>>

\* Action 9: Once ALL capability slots have been swept, release Quarantined addresses back to Free
CornucopiaFinishSweep ==
    /\ sweepActive
    /\ sweptSlots = Slots
    /\ heapState' = [a \in HeapAddrs |-> IF heapState[a] = "Quarantined" THEN "Free" ELSE heapState[a]]
    /\ sweepActive' = FALSE
    /\ sweptSlots' = {}
    /\ UNCHANGED <<cap, activeComp>>

Next ==
    \/ \E s \in Slots, nb \in AllAddrs, nl \in AllAddrs : CSetBounds(s, nb, nl)
    \/ \E s \in Slots, m \in PermsSet : CAndPerm(s, m)
    \/ \E s \in Slots : CSealCap(s)
    \/ \E t \in {"CompA", "CompB"} : CInvokeCompartment(t)
    \/ \E s \in Slots : AdversarialForgeOrCorrupt(s)
    \/ \E a \in HeapAddrs : HeapAlloc(a)
    \/ \E a \in HeapAddrs : HeapFreeToQuarantine(a)
    \/ CornucopiaStartSweep
    \/ \E s \in Slots : CornucopiaSweepSlot(s)
    \/ CornucopiaFinishSweep

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

TypeOK ==
    /\ cap \in [Slots -> CapRecord]
    /\ heapState \in [HeapAddrs -> {"Free", "Allocated", "Quarantined"}]
    /\ activeComp \in {"CompA", "CompB"}
    /\ sweepActive \in BOOLEAN
    /\ sweptSlots \subseteq Slots

\* Bounds Monotonicity: Every valid tagged capability stays within its domain's root [base, limit)
MonotonicBounds ==
    \A s \in Slots :
        cap[s].tag =>
            /\ RootBase(cap[s].owner) <= cap[s].base
            /\ cap[s].base <= cap[s].limit
            /\ cap[s].limit <= RootLimit(cap[s].owner)

\* Tag Provenance & Compartment Isolation: No valid CompA cap reaches CompB and vice versa
ValidTagProvenance ==
    \A s \in Slots :
        cap[s].tag =>
            /\ (cap[s].owner = "CompA" => ~OverlapsAddr(cap[s], 1))
            /\ (cap[s].owner = "CompB" => ~OverlapsAddr(cap[s], 0))
            /\ cap[s].perms \subseteq {"R", "W"}

\* Temporal Safety (Cornucopia): Once a heap address completes revocation back to Free,
\* ZERO valid tagged capabilities in any register or memory slot overlap that address!
NoUseAfterRevocation ==
    \A a \in HeapAddrs :
        heapState[a] = "Free" =>
            \A s \in Slots :
                cap[s].tag => ~OverlapsAddr(cap[s], a)

====

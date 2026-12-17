\* SPDX-License-Identifier: Apache-2.0
\* Kernel Hardening Atlas: TLA+ Concurrent Specification of Apple Silicon XNU SPTM + TXM
\* Models multi-core page-table typing, Break-Before-Make TLB shootdowns, TXM cryptographic
\* code signing, and an adversarial EL1 arbitrary-kernel-RW core.

---- MODULE XNU_SPTM_TXM ----
EXTENDS FiniteSets, Naturals

CONSTANTS Pages, Cores

VARIABLES
    frameType,        \* [Pages -> FrameTypes] (GL2-owned Frame Type Table)
    ptePerms,         \* [Pages -> Perms] (GL2-owned Stage-1 PTE permissions)
    tlbPerms,         \* [Cores -> [Pages -> Perms]] (Per-core hardware TLB cache)
    txmSigned,        \* [Pages -> BOOLEAN] (TXM code-signing trust verification)
    pendingShootdown, \* [Pages -> SUBSET Cores] (Cores awaiting TLBI ack)
    retypeTarget,     \* [Pages -> RetypeTargets] (In-flight Break-Before-Make target)
    el1TamperTraps    \* Counter of trapped adversarial EL1 PTE overwrite attempts

vars == <<frameType, ptePerms, tlbPerms, txmSigned, pendingShootdown, retypeTarget, el1TamperTraps>>

FrameTypes    == {"Unassigned", "KernelText", "PageTable", "KernelRW", "TXMCode", "Retyping"}
Perms         == {"NONE", "RO", "RW", "RX"}
RetypeTargets == {"None", "KernelRW", "TXMCode", "Unassigned"}

LockedTypes == {"KernelText", "PageTable", "TXMCode"}

CanonicalPerm(ft) ==
    CASE ft = "Unassigned" -> "NONE"
      [] ft = "KernelText" -> "RX"
      [] ft = "PageTable"  -> "RO"
      [] ft = "KernelRW"   -> "RW"
      [] ft = "TXMCode"    -> "RX"
      [] ft = "Retyping"   -> "NONE"

Init ==
    /\ frameType = [p \in Pages |->
                        IF p = "pText" THEN "KernelText"
                        ELSE IF p = "pPT" THEN "PageTable"
                        ELSE "Unassigned"]
    /\ ptePerms = [p \in Pages |-> CanonicalPerm(frameType[p])]
    /\ tlbPerms = [c \in Cores |-> [p \in Pages |-> CanonicalPerm(frameType[p])]]
    /\ txmSigned = [p \in Pages |-> IF p = "pText" THEN TRUE ELSE FALSE]
    /\ pendingShootdown = [p \in Pages |-> {}]
    /\ retypeTarget = [p \in Pages |-> "None"]
    /\ el1TamperTraps = 0

\* Action 1: TXM in GL2 verifies cryptographic code signature on an unassigned page
TXMVerifyCodeSignature(p) ==
    /\ p \in Pages
    /\ frameType[p] = "Unassigned"
    /\ txmSigned[p] = FALSE
    /\ txmSigned' = [txmSigned EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<frameType, ptePerms, tlbPerms, pendingShootdown, retypeTarget, el1TamperTraps>>

\* Action 2: GL2 SPTM initiates Break-Before-Make retype on a NON-LOCKED page
\* Unmaps PTE to NONE immediately and schedules TLBI shootdown across all cores.
SPTMStartRetype(p, tgt) ==
    /\ p \in Pages
    /\ tgt \in {"KernelRW", "TXMCode", "Unassigned"}
    /\ frameType[p] \notin LockedTypes
    /\ frameType[p] # "Retyping"
    /\ frameType[p] # tgt
    /\ (tgt = "TXMCode" => txmSigned[p] = TRUE)
    /\ frameType' = [frameType EXCEPT ![p] = "Retyping"]
    /\ ptePerms' = [ptePerms EXCEPT ![p] = "NONE"]
    /\ pendingShootdown' = [pendingShootdown EXCEPT ![p] = Cores]
    /\ retypeTarget' = [retypeTarget EXCEPT ![p] = tgt]
    /\ UNCHANGED <<tlbPerms, txmSigned, el1TamperTraps>>

\* Action 3: Core c executes TLBI invalidation for page p and acknowledges shootdown
CoreAckTLBShootdown(c, p) ==
    /\ c \in Cores
    /\ p \in Pages
    /\ frameType[p] = "Retyping"
    /\ c \in pendingShootdown[p]
    /\ tlbPerms' = [tlbPerms EXCEPT ![c][p] = "NONE"]
    /\ pendingShootdown' = [pendingShootdown EXCEPT ![p] = @ \ {c}]
    /\ UNCHANGED <<frameType, ptePerms, txmSigned, retypeTarget, el1TamperTraps>>

\* Action 4: Once ALL cores have flushed TLBs, GL2 SPTM atomically commits target type & PTE
SPTMCompleteRetype(p) ==
    /\ p \in Pages
    /\ frameType[p] = "Retyping"
    /\ pendingShootdown[p] = {}
    /\ LET tgt == retypeTarget[p] IN
       /\ frameType' = [frameType EXCEPT ![p] = tgt]
       /\ ptePerms' = [ptePerms EXCEPT ![p] = CanonicalPerm(tgt)]
       /\ retypeTarget' = [retypeTarget EXCEPT ![p] = "None"]
    /\ UNCHANGED <<tlbPerms, txmSigned, pendingShootdown, el1TamperTraps>>

\* Action 5: Hardware MMU on core c fills TLB entry from authoritative GL2 PTE
CoreFillTLB(c, p) ==
    /\ c \in Cores
    /\ p \in Pages
    /\ frameType[p] # "Retyping"
    /\ tlbPerms[c][p] # ptePerms[p]
    /\ tlbPerms' = [tlbPerms EXCEPT ![c][p] = ptePerms[p]]
    /\ UNCHANGED <<frameType, ptePerms, txmSigned, pendingShootdown, retypeTarget, el1TamperTraps>>

\* Action 6: Adversarial compromised EL1 core attempts direct PTE write on any page
\* Hardware GL2/SPRR traps the EL1 write with zero PTE or frame-type mutation.
AdversarialEL1TamperAttempt(p) ==
    /\ p \in Pages
    /\ el1TamperTraps < 2
    /\ el1TamperTraps' = el1TamperTraps + 1
    /\ UNCHANGED <<frameType, ptePerms, tlbPerms, txmSigned, pendingShootdown, retypeTarget>>

\* Action 7: Benign EL1 write to a writable KernelRW page (no permission change)
EL1WriteKernelData(c, p) ==
    /\ c \in Cores
    /\ p \in Pages
    /\ tlbPerms[c][p] = "RW"
    /\ UNCHANGED vars

\* Action 8: Normal EL1 execution from an authenticated RX code page (pText or TXMCode)
EL1ExecSignedCode(c, p) ==
    /\ c \in Cores
    /\ p \in Pages
    /\ tlbPerms[c][p] = "RX"
    /\ txmSigned[p] = TRUE
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Pages : TXMVerifyCodeSignature(p)
    \/ \E p \in Pages, tgt \in {"KernelRW", "TXMCode", "Unassigned"} : SPTMStartRetype(p, tgt)
    \/ \E c \in Cores, p \in Pages : CoreAckTLBShootdown(c, p)
    \/ \E p \in Pages : SPTMCompleteRetype(p)
    \/ \E c \in Cores, p \in Pages : CoreFillTLB(c, p)
    \/ \E p \in Pages : AdversarialEL1TamperAttempt(p)
    \/ \E c \in Cores, p \in Pages : EL1WriteKernelData(c, p)
    \/ \E c \in Cores, p \in Pages : EL1ExecSignedCode(c, p)

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

TypeOK ==
    /\ frameType \in [Pages -> FrameTypes]
    /\ ptePerms \in [Pages -> Perms]
    /\ tlbPerms \in [Cores -> [Pages -> Perms]]
    /\ txmSigned \in [Pages -> BOOLEAN]
    /\ pendingShootdown \in [Pages -> SUBSET Cores]
    /\ retypeTarget \in [Pages -> RetypeTargets]
    /\ el1TamperTraps \in 0..2

\* Multi-core W^X: No page is simultaneously writable and executable in PTEs or across ANY cores' TLBs
NoWritableExecutable ==
    \A p \in Pages :
        /\ \A c \in Cores :
            /\ ~(ptePerms[p] = "RW" /\ tlbPerms[c][p] = "RX")
            /\ ~(ptePerms[p] = "RX" /\ tlbPerms[c][p] = "RW")
        /\ \A c1, c2 \in Cores :
            ~(tlbPerms[c1][p] = "RW" /\ tlbPerms[c2][p] = "RX")

\* Locked kernelText and pageTable frames never change type or become writable on any core
LockedPageImmutable ==
    /\ frameType["pText"] = "KernelText"
    /\ ptePerms["pText"] = "RX"
    /\ frameType["pPT"] = "PageTable"
    /\ ptePerms["pPT"] = "RO"
    /\ \A c \in Cores :
        /\ tlbPerms[c]["pText"] # "RW"
        /\ tlbPerms[c]["pPT"] # "RW"
        /\ tlbPerms[c]["pPT"] # "RX"

\* No page may be typed as executable TXMCode or have an RX TLB mapping without prior TXM signature
CodeSignedBeforeExec ==
    \A p \in Pages :
        /\ (frameType[p] = "TXMCode" => txmSigned[p] = TRUE)
        /\ (\A c \in Cores : tlbPerms[c][p] = "RX" => txmSigned[p] = TRUE)

====

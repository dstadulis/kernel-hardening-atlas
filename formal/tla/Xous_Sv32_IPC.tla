\* SPDX-License-Identifier: Apache-2.0
\* Kernel Hardening Atlas: TLA+ Concurrent Specification of Xous Sv32 Ownership-Lending IPC
\* Models betrusted-io/xous-core (`kernel/src/arch/riscv/mem.rs` + `services/xous-names/src/main.rs`):
\*  - Sv32 page-table lending (`Borrow` / `MutableBorrow` / `ReturnMemory` / `Move`)
\*  - Mandatory `sfence.vma` TLB invalidation across lender & borrower before mapping transfer
\*  - Monotonic write permission clamping & non-executable borrowed mappings
\*  - Adversarial double-lend attempts (`Error::ShareViolation`)
\*  - `xous-names` per-server `max_conns` quota & irreversible `TrustedInitDone` sealing

---- MODULE Xous_Sv32_IPC ----
EXTENDS FiniteSets, Naturals

CONSTANTS Pages, MaxConns

VARIABLES
    lenderValid,      \* [Pages -> BOOLEAN]  Sv32 PTE VALID (0x001) in lender satp
    lenderWritable,   \* [Pages -> BOOLEAN]  Sv32 PTE W (0x004) in lender satp
    lenderSharedS,    \* [Pages -> BOOLEAN]  Sv32 PTE RSW[0] S (0x100) Lent bit
    borrowerValid,    \* [Pages -> BOOLEAN]  Sv32 PTE VALID (0x001) in borrower satp
    borrowerWritable, \* [Pages -> BOOLEAN]  Sv32 PTE W (0x004) in borrower satp
    borrowerExec,     \* [Pages -> BOOLEAN]  Sv32 PTE X (0x008) in borrower satp
    lenderTLBValid,   \* [Pages -> BOOLEAN]  Cached TLB translation for lender ASID
    borrowerTLBValid, \* [Pages -> BOOLEAN]  Cached TLB translation for borrower ASID
    lendPhase,        \* [Pages -> Phases]   Ownership-lending protocol phase
    pendingMutable,   \* [Pages -> BOOLEAN]  Requested mutability for in-flight lend
    namesConns,       \* 0..MaxConns         Active connections tracked by xous-names
    trustedInitDone,  \* BOOLEAN             Irreversible Opcode::TrustedInitDone latch
    shareTraps        \* 0..2                Counter of rejected ShareViolation / quota attempts

vars == <<lenderValid, lenderWritable, lenderSharedS,
          borrowerValid, borrowerWritable, borrowerExec,
          lenderTLBValid, borrowerTLBValid, lendPhase, pendingMutable,
          namesConns, trustedInitDone, shareTraps>>

Phases == {"Idle", "LendFlushing", "Lent", "ReturnFlushing", "Moved"}

Init ==
    /\ lenderValid = [p \in Pages |-> TRUE]
    /\ lenderWritable = [p \in Pages |-> IF p = "pDataRW" THEN TRUE ELSE FALSE]
    /\ lenderSharedS = [p \in Pages |-> FALSE]
    /\ borrowerValid = [p \in Pages |-> FALSE]
    /\ borrowerWritable = [p \in Pages |-> FALSE]
    /\ borrowerExec = [p \in Pages |-> FALSE]
    /\ lenderTLBValid = [p \in Pages |-> TRUE]
    /\ borrowerTLBValid = [p \in Pages |-> FALSE]
    /\ lendPhase = [p \in Pages |-> "Idle"]
    /\ pendingMutable = [p \in Pages |-> FALSE]
    /\ namesConns = 0
    /\ trustedInitDone = FALSE
    /\ shareTraps = 0

\* Action 1: Kernel begins lend_page_inner (Borrow or MutableBorrow)
\* Atomically clears lender VALID and sets Sv32 S bit before TLB flush.
StartLend(p, reqMut) ==
    /\ p \in Pages
    /\ reqMut \in BOOLEAN
    /\ lendPhase[p] = "Idle"
    /\ lenderValid[p] = TRUE
    /\ lenderSharedS[p] = FALSE
    /\ borrowerValid[p] = FALSE
    /\ lenderValid' = [lenderValid EXCEPT ![p] = FALSE]
    /\ lenderSharedS' = [lenderSharedS EXCEPT ![p] = TRUE]
    /\ lendPhase' = [lendPhase EXCEPT ![p] = "LendFlushing"]
    /\ pendingMutable' = [pendingMutable EXCEPT ![p] = reqMut]
    /\ UNCHANGED <<lenderWritable, borrowerValid, borrowerWritable, borrowerExec,
                   lenderTLBValid, borrowerTLBValid, namesConns, trustedInitDone, shareTraps>>

\* Action 2: Kernel executes sfence.vma on lender ASID and installs borrower PTE
\* Monotonic write clamping: borrower gets W iff (pendingMutable /\ lenderWritable); X always FALSE.
CompleteLendAfterFlush(p) ==
    /\ p \in Pages
    /\ lendPhase[p] = "LendFlushing"
    /\ lenderTLBValid' = [lenderTLBValid EXCEPT ![p] = FALSE]
    /\ borrowerValid' = [borrowerValid EXCEPT ![p] = TRUE]
    /\ borrowerWritable' = [borrowerWritable EXCEPT ![p] = pendingMutable[p] /\ lenderWritable[p]]
    /\ borrowerExec' = [borrowerExec EXCEPT ![p] = FALSE]
    /\ lendPhase' = [lendPhase EXCEPT ![p] = "Lent"]
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, borrowerTLBValid,
                   pendingMutable, namesConns, trustedInitDone, shareTraps>>

\* Action 3: Kernel begins return_page_inner (ReturnMemory)
\* Zeroes borrower PTE before TLB flush.
StartReturn(p) ==
    /\ p \in Pages
    /\ lendPhase[p] = "Lent"
    /\ borrowerValid[p] = TRUE
    /\ lenderSharedS[p] = TRUE
    /\ borrowerValid' = [borrowerValid EXCEPT ![p] = FALSE]
    /\ borrowerWritable' = [borrowerWritable EXCEPT ![p] = FALSE]
    /\ borrowerExec' = [borrowerExec EXCEPT ![p] = FALSE]
    /\ lendPhase' = [lendPhase EXCEPT ![p] = "ReturnFlushing"]
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, lenderTLBValid,
                   borrowerTLBValid, pendingMutable, namesConns, trustedInitDone, shareTraps>>

\* Action 4: Kernel executes sfence.vma on borrower ASID and restores lender PTE
CompleteReturnAfterFlush(p) ==
    /\ p \in Pages
    /\ lendPhase[p] = "ReturnFlushing"
    /\ borrowerTLBValid' = [borrowerTLBValid EXCEPT ![p] = FALSE]
    /\ lenderSharedS' = [lenderSharedS EXCEPT ![p] = FALSE]
    /\ lenderValid' = [lenderValid EXCEPT ![p] = TRUE]
    /\ lendPhase' = [lendPhase EXCEPT ![p] = "Idle"]
    /\ pendingMutable' = [pendingMutable EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<lenderWritable, borrowerValid, borrowerWritable, borrowerExec,
                   lenderTLBValid, namesConns, trustedInitDone, shareTraps>>

\* Action 5: Kernel performs move_page_inner (permanent exclusive transfer)
MovePage(p) ==
    /\ p \in Pages
    /\ lendPhase[p] = "Idle"
    /\ lenderValid[p] = TRUE
    /\ lenderSharedS[p] = FALSE
    /\ borrowerValid[p] = FALSE
    /\ lenderValid' = [lenderValid EXCEPT ![p] = FALSE]
    /\ lenderTLBValid' = [lenderTLBValid EXCEPT ![p] = FALSE]
    /\ borrowerValid' = [borrowerValid EXCEPT ![p] = TRUE]
    /\ borrowerWritable' = [borrowerWritable EXCEPT ![p] = lenderWritable[p]]
    /\ borrowerExec' = [borrowerExec EXCEPT ![p] = FALSE]
    /\ lendPhase' = [lendPhase EXCEPT ![p] = "Moved"]
    /\ UNCHANGED <<lenderWritable, lenderSharedS, borrowerTLBValid, pendingMutable,
                   namesConns, trustedInitDone, shareTraps>>

\* Action 6: Hardware MMU populates lender TLB when PTE is valid and not flushing
FillLenderTLB(p) ==
    /\ p \in Pages
    /\ lendPhase[p] = "Idle"
    /\ lenderValid[p] = TRUE
    /\ lenderTLBValid[p] = FALSE
    /\ lenderTLBValid' = [lenderTLBValid EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, borrowerValid,
                   borrowerWritable, borrowerExec, borrowerTLBValid, lendPhase,
                   pendingMutable, namesConns, trustedInitDone, shareTraps>>

\* Action 7: Hardware MMU populates borrower TLB when PTE is valid and not flushing
FillBorrowerTLB(p) ==
    /\ p \in Pages
    /\ lendPhase[p] \in {"Lent", "Moved"}
    /\ borrowerValid[p] = TRUE
    /\ borrowerTLBValid[p] = FALSE
    /\ borrowerTLBValid' = [borrowerTLBValid EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, borrowerValid,
                   borrowerWritable, borrowerExec, lenderTLBValid, lendPhase,
                   pendingMutable, namesConns, trustedInitDone, shareTraps>>

\* Action 8: Adversarial double-lend attempt while S=TRUE -> trapped (Error::ShareViolation)
AdversarialDoubleLendAttempt(p) ==
    /\ p \in Pages
    /\ lenderSharedS[p] = TRUE
    /\ shareTraps < 2
    /\ shareTraps' = shareTraps + 1
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, borrowerValid,
                   borrowerWritable, borrowerExec, lenderTLBValid, borrowerTLBValid,
                   lendPhase, pendingMutable, namesConns, trustedInitDone>>

\* Action 9: xous-names grants a connection while below max_conns
NamesGrantConnect ==
    /\ namesConns < MaxConns
    /\ namesConns' = namesConns + 1
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, borrowerValid,
                   borrowerWritable, borrowerExec, lenderTLBValid, borrowerTLBValid,
                   lendPhase, pendingMutable, trustedInitDone, shareTraps>>

\* Action 10: xous-names latches Opcode::TrustedInitDone irreversibly
NamesSealTrustedInit ==
    /\ trustedInitDone = FALSE
    /\ trustedInitDone' = TRUE
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, borrowerValid,
                   borrowerWritable, borrowerExec, lenderTLBValid, borrowerTLBValid,
                   lendPhase, pendingMutable, namesConns, shareTraps>>

\* Action 11: Post-seal untrusted connection attempt against saturated max_conns -> rejected
NamesRejectPostSealConnect ==
    /\ trustedInitDone = TRUE
    /\ namesConns = MaxConns
    /\ shareTraps < 2
    /\ shareTraps' = shareTraps + 1
    /\ UNCHANGED <<lenderValid, lenderWritable, lenderSharedS, borrowerValid,
                   borrowerWritable, borrowerExec, lenderTLBValid, borrowerTLBValid,
                   lendPhase, pendingMutable, namesConns, trustedInitDone>>

\* Action 12: Steady-state benign access by current exclusive owner with valid TLB entry
LenderAccessValidPage(p) ==
    /\ p \in Pages
    /\ lenderTLBValid[p] = TRUE
    /\ lenderValid[p] = TRUE
    /\ UNCHANGED vars

BorrowerAccessValidPage(p) ==
    /\ p \in Pages
    /\ borrowerTLBValid[p] = TRUE
    /\ borrowerValid[p] = TRUE
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Pages, m \in BOOLEAN : StartLend(p, m)
    \/ \E p \in Pages : CompleteLendAfterFlush(p)
    \/ \E p \in Pages : StartReturn(p)
    \/ \E p \in Pages : CompleteReturnAfterFlush(p)
    \/ \E p \in Pages : MovePage(p)
    \/ \E p \in Pages : FillLenderTLB(p)
    \/ \E p \in Pages : FillBorrowerTLB(p)
    \/ \E p \in Pages : AdversarialDoubleLendAttempt(p)
    \/ NamesGrantConnect
    \/ NamesSealTrustedInit
    \/ NamesRejectPostSealConnect
    \/ \E p \in Pages : LenderAccessValidPage(p)
    \/ \E p \in Pages : BorrowerAccessValidPage(p)

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

TypeOK ==
    /\ lenderValid \in [Pages -> BOOLEAN]
    /\ lenderWritable \in [Pages -> BOOLEAN]
    /\ lenderSharedS \in [Pages -> BOOLEAN]
    /\ borrowerValid \in [Pages -> BOOLEAN]
    /\ borrowerWritable \in [Pages -> BOOLEAN]
    /\ borrowerExec \in [Pages -> BOOLEAN]
    /\ lenderTLBValid \in [Pages -> BOOLEAN]
    /\ borrowerTLBValid \in [Pages -> BOOLEAN]
    /\ lendPhase \in [Pages -> Phases]
    /\ pendingMutable \in [Pages -> BOOLEAN]
    /\ namesConns \in 0..MaxConns
    /\ trustedInitDone \in BOOLEAN
    /\ shareTraps \in 0..2

\* Invariant 1: Neither Sv32 PTEs nor hardware TLBs EVER allow simultaneous lender + borrower access
ExclusiveMutableOwnership ==
    \A p \in Pages :
        /\ ~(lenderValid[p] /\ borrowerValid[p])
        /\ ~(lenderTLBValid[p] /\ borrowerTLBValid[p])

\* Invariant 2: Borrower write permission never exceeds lender write permission; borrowed pages never X
MonotonicWritePermission ==
    \A p \in Pages :
        borrowerValid[p] => ((borrowerWritable[p] => lenderWritable[p]) /\ ~borrowerExec[p])

\* Invariant 3: Lent phases always maintain S=TRUE and lender VALID=FALSE (no double-lend)
NoDoubleLend ==
    \A p \in Pages :
        (lendPhase[p] \in {"LendFlushing", "Lent", "ReturnFlushing"}) =>
            (lenderSharedS[p] /\ ~lenderValid[p])

\* Invariant 4: xous-names never exceeds max_conns
QuotaSealedAfterInit ==
    namesConns <= MaxConns

====

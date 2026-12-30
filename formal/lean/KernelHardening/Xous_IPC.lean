-- SPDX-License-Identifier: Apache-2.0
-- Kernel Hardening Atlas: Xous Pure-Rust Microkernel Sv32 Ownership-Lending IPC
-- & xous-names Boot-Quota Confinement Proofs.
-- Models `betrusted-io/xous-core` (`kernel/src/arch/riscv/mem.rs` and
-- `services/xous-names/src/main.rs`) with zero `sorry` and zero custom axioms.

namespace KernelHardening

/-! ### Part 1: RISC-V Sv32 Page-Table Entry & Ownership-Lending State Machine -/

/-- RISC-V Sv32 leaf Page-Table Entry matching `MMUFlags` in `kernel/src/arch/riscv/mem.rs`:
    - `valid`      (`VALID = 0x001`)
    - `readable`   (`R     = 0x002`)
    - `writable`   (`W     = 0x004`)
    - `executable` (`X     = 0x008`)
    - `sharedLent` (`S     = 0x100`, RISC-V RSW[0] bit tracking an actively lent page)
    - `ppn`        (22-bit physical page frame number) -/
structure Sv32PTE where
  valid      : Bool
  readable   : Bool
  writable   : Bool
  executable : Bool
  sharedLent : Bool
  ppn        : Nat
  deriving DecidableEq, Repr

/-- Unmapped zeroed Sv32 PTE (`0`). -/
def Sv32PTE.empty : Sv32PTE :=
  { valid := false, readable := false, writable := false,
    executable := false, sharedLent := false, ppn := 0 }

/-- Per-frame cross-address-space state tracking lender and borrower PTEs for one
    4 KiB physical page frame across `Borrow`, `MutableBorrow`, `ReturnMemory`, and `Move`. -/
structure FrameLendState where
  lender   : Sv32PTE
  borrower : Sv32PTE
  deriving DecidableEq, Repr

/-- Core Xous cross-process aliasing-XOR-mutability invariant:
    lender and borrower NEVER simultaneously hold valid MMU translations to the frame,
    eliminating cross-process TOCTOU double-fetch races. -/
def ExclusiveMapping (s : FrameLendState) : Prop :=
  ¬ (s.lender.valid = true ∧ s.borrower.valid = true)

/-- Structural invariant preserved across all Xous Sv32 IPC transitions. -/
def WellFormedFrame (s : FrameLendState) : Prop :=
  ExclusiveMapping s ∧
  (s.borrower.valid = true →
    s.borrower.executable = false ∧
    (s.lender.sharedLent = true →
      s.lender.valid = false ∧
      s.borrower.ppn = s.lender.ppn ∧
      (s.borrower.writable = true → s.lender.writable = true)))

/-- Models `lend_page_inner` (`kernel/src/arch/riscv/mem.rs`):
    - Rejects (`none`, i.e., `Error::ShareViolation`) if lender PTE is invalid, already lent (`S = true`),
      or borrower slot is occupied.
    - Atomically clears lender `VALID` and sets `S` (`(entry & !VALID) | S`), flushes TLB (`sfence.vma`),
      and maps physical frame into borrower with monotonic write permission (`mutable && lender.writable`)
      and non-executable (`X = false`). -/
def xousLendPage (s : FrameLendState) (mutable : Bool) : Option FrameLendState :=
  if s.lender.valid && !s.lender.sharedLent && !s.borrower.valid then
    some
      { lender   := { s.lender with valid := false, sharedLent := true }
        borrower :=
          { valid      := true
            readable   := true
            writable   := mutable && s.lender.writable
            executable := false
            sharedLent := false
            ppn        := s.lender.ppn } }
  else
    none

/-- Models `return_page_inner` (`kernel/src/arch/riscv/mem.rs`):
    - Requires borrower `VALID` and lender `S` set (else `Error::ShareViolation`).
    - Zeroes borrower PTE, flushes TLB (`sfence.vma`), clears lender `S`, and restores lender `VALID`. -/
def xousReturnPage (s : FrameLendState) : Option FrameLendState :=
  if s.borrower.valid && s.lender.sharedLent && !s.lender.valid then
    some
      { lender   := { s.lender with valid := true, sharedLent := false }
        borrower := Sv32PTE.empty }
  else
    none

/-- Models `move_page_inner` (`kernel/src/arch/riscv/mem.rs`):
    - Transfers exclusive ownership permanently from sender to receiver, zeroing sender PTE
      and clearing executable permission (`X = false`). -/
def xousMovePage (s : FrameLendState) : Option FrameLendState :=
  if s.lender.valid && !s.lender.sharedLent && !s.borrower.valid then
    some
      { lender   := Sv32PTE.empty
        borrower :=
          { valid      := true
            readable   := s.lender.readable
            writable   := s.lender.writable
            executable := false
            sharedLent := false
            ppn        := s.lender.ppn } }
  else
    none

/-- Theorem 1 (`xous_lend_exclusive_no_alias`): Any successful `lend_page_inner`
    unmaps the lender (`VALID = false`), sets `S = true`, maps the borrower (`VALID = true`),
    and strictly enforces `ExclusiveMapping` (no concurrent lender/borrower alias). -/
theorem xous_lend_exclusive_no_alias (s : FrameLendState) (mutable : Bool)
    (s' : FrameLendState)
    (hlend : xousLendPage s mutable = some s') :
    ExclusiveMapping s' ∧
    s'.lender.valid = false ∧
    s'.lender.sharedLent = true ∧
    s'.borrower.valid = true ∧
    s'.borrower.ppn = s.lender.ppn := by
  unfold xousLendPage at hlend
  split at hlend
  · injection hlend with hs'
    subst hs'
    refine ⟨?_, rfl, rfl, rfl, rfl⟩
    intro ⟨hl, _⟩
    cases hl
  · cases hlend

/-- Theorem 2 (`xous_lend_write_monotonic`): Lending a page via `Borrow` or
    `MutableBorrow` NEVER amplifies write permission beyond the lender's original
    PTE `W` bit and NEVER grants execute permission (`X = false`) to the borrower. -/
theorem xous_lend_write_monotonic (s : FrameLendState) (mutable : Bool)
    (s' : FrameLendState)
    (hlend : xousLendPage s mutable = some s') :
    (s'.borrower.writable = true → s.lender.writable = true) ∧
    s'.borrower.executable = false := by
  unfold xousLendPage at hlend
  split at hlend
  · injection hlend with hs'
    subst hs'
    refine ⟨?_, rfl⟩
    intro hw
    exact (Bool.and_eq_true mutable s.lender.writable |>.mp hw).2
  · cases hlend

/-- Theorem 3 (`xous_double_lend_rejected`): Attempting to lend an already-lent
    page (`S = true`) unconditionally fails (`none` / `Error::ShareViolation`),
    and a second `lend_page` immediately following a successful `lend_page` is
    always rejected. -/
theorem xous_double_lend_rejected (s : FrameLendState) (mutable : Bool)
    (hshared : s.lender.sharedLent = true) :
    xousLendPage s mutable = none := by
  unfold xousLendPage
  simp [hshared]

theorem xous_consecutive_lend_rejected (s s1 : FrameLendState) (m1 m2 : Bool)
    (hlend : xousLendPage s m1 = some s1) :
    xousLendPage s1 m2 = none := by
  have h := xous_lend_exclusive_no_alias s m1 s1 hlend
  exact xous_double_lend_rejected s1 m2 h.2.2.1

/-- Theorem 4 (`xous_return_restores_exclusive_owner`): `return_page_inner`
    zeroes the borrower mapping and restores exclusive valid access to the lender
    with `S = false`. -/
theorem xous_return_restores_exclusive_owner (s s' : FrameLendState)
    (hret : xousReturnPage s = some s') :
    ExclusiveMapping s' ∧
    s'.lender.valid = true ∧
    s'.lender.sharedLent = false ∧
    s'.borrower.valid = false := by
  unfold xousReturnPage at hret
  split at hret
  · injection hret with hs'
    subst hs'
    refine ⟨?_, rfl, rfl, rfl⟩
    intro ⟨_, hb⟩
    cases hb
  · cases hret

/-- Theorem 5 (`xous_lend_return_roundtrip`): Lending and returning a valid,
    non-lent page restores the exact lender PTE and leaves the borrower unmapped. -/
theorem xous_lend_return_roundtrip (s s1 s2 : FrameLendState) (mutable : Bool)
    (hlend : xousLendPage s mutable = some s1)
    (hret : xousReturnPage s1 = some s2) :
    s2.lender = s.lender ∧ s2.borrower = Sv32PTE.empty := by
  unfold xousLendPage at hlend
  split at hlend
  · rename_i hcond
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hcond
    rcases hcond with ⟨⟨hval, hnotS⟩, _⟩
    injection hlend with hs1
    subst hs1
    unfold xousReturnPage at hret
    simp at hret
    subst hret
    cases s with
    | mk l b =>
      cases l with
      | mk lv lr lw lx ls lppn =>
        simp at hval hnotS
        subst hval
        subst hnotS
        exact ⟨rfl, rfl⟩
  · cases hlend

/-- Theorem 6 (`xous_move_transfers_exclusive_owner`): `move_page_inner`
    permanently unmaps the sender, maps the receiver exclusively to the identical
    physical page frame, and strips execute permission. -/
theorem xous_move_transfers_exclusive_owner (s s' : FrameLendState)
    (hmove : xousMovePage s = some s') :
    ExclusiveMapping s' ∧
    s'.lender.valid = false ∧
    s'.borrower.valid = true ∧
    s'.borrower.ppn = s.lender.ppn ∧
    s'.borrower.executable = false := by
  unfold xousMovePage at hmove
  split at hmove
  · injection hmove with hs'
    subst hs'
    refine ⟨?_, rfl, rfl, rfl, rfl⟩
    intro ⟨hl, _⟩
    cases hl
  · cases hmove

/-- Multi-step transition relation over Xous Sv32 IPC operations. -/
inductive XousIPCStep : FrameLendState → FrameLendState → Prop where
  | lend (s s' : FrameLendState) (mutable : Bool) (h : xousLendPage s mutable = some s') :
      XousIPCStep s s'
  | ret (s s' : FrameLendState) (h : xousReturnPage s = some s') :
      XousIPCStep s s'
  | move (s s' : FrameLendState) (h : xousMovePage s = some s') :
      XousIPCStep s s'

inductive XousIPCReachable : FrameLendState → FrameLendState → Prop where
  | refl (s : FrameLendState) : XousIPCReachable s s
  | step {s1 s2 s3 : FrameLendState} :
      XousIPCReachable s1 s2 → XousIPCStep s2 s3 → XousIPCReachable s1 s3

/-- Theorem 7 (`xous_ipc_multi_step_well_formed`): Every finite trace of Xous
    `Borrow`, `MutableBorrow`, `ReturnMemory`, and `Move` syscalls preserves
    `WellFormedFrame` (exclusive mapping, non-executable borrowed frames, and
    monotonic write permission). -/
theorem xous_ipc_multi_step_well_formed {s0 s : FrameLendState}
    (hinit : WellFormedFrame s0)
    (hreach : XousIPCReachable s0 s) :
    WellFormedFrame s := by
  induction hreach with
  | refl => exact hinit
  | @step s1 s2 _ hstep _ =>
    cases hstep with
    | lend mutable hlend =>
      have hex := xous_lend_exclusive_no_alias s1 mutable s2 hlend
      have hmono := xous_lend_write_monotonic s1 mutable s2 hlend
      refine ⟨hex.1, ?_⟩
      intro _
      refine ⟨hmono.2, ?_⟩
      intro _
      have hw : s2.borrower.writable = true → s2.lender.writable = true := by
        unfold xousLendPage at hlend
        split at hlend
        · injection hlend with hs2
          subst hs2
          intro hbw
          exact (Bool.and_eq_true mutable s1.lender.writable |>.mp hbw).2
        · cases hlend
      have hppn : s2.borrower.ppn = s2.lender.ppn := by
        unfold xousLendPage at hlend
        split at hlend
        · injection hlend with hs2
          subst hs2
          rfl
        · cases hlend
      exact ⟨hex.2.1, hppn, hw⟩
    | ret hret =>
      have hr := xous_return_restores_exclusive_owner s1 s2 hret
      refine ⟨hr.1, ?_⟩
      intro hbv
      rw [hr.2.2.2] at hbv
      cases hbv
    | move hmove =>
      have hm := xous_move_transfers_exclusive_owner s1 s2 hmove
      refine ⟨hm.1, ?_⟩
      intro _
      refine ⟨hm.2.2.2.2, ?_⟩
      intro hshared
      unfold xousMovePage at hmove
      split at hmove
      · injection hmove with hs2
        subst hs2
        cases hshared
      · cases hmove

/-! ### Part 2: `xous-names` Connection Quota & `TrustedInitDone` Sealing -/

/-- Models a registered server entry in `services/xous-names/src/main.rs`
    (`CheckedHashMap` entry with `max_conns`, `current_conns`, and broker
    `trustedInitDone` seal). -/
structure NamesServerState where
  maxConns        : Option Nat
  currentConns    : Nat
  trustedInitDone : Bool
  deriving DecidableEq, Repr

/-- Connection quota invariant: bounded servers never exceed `maxConns`. -/
def NamesQuotaSafe (ns : NamesServerState) : Prop :=
  ∀ lim, ns.maxConns = some lim → ns.currentConns ≤ lim

/-- Models a client lookup/connect request mediated by `xous-names`. -/
def namesConnect (ns : NamesServerState) : Option NamesServerState :=
  match ns.maxConns with
  | some lim =>
    if ns.currentConns < lim then
      some { ns with currentConns := ns.currentConns + 1 }
    else
      none
  | none =>
    some { ns with currentConns := ns.currentConns + 1 }

/-- Models `Opcode::TrustedInitDone` sealing privileged registration state. -/
def namesSealTrustedInit (ns : NamesServerState) : NamesServerState :=
  { ns with trustedInitDone := true }

inductive NamesStep : NamesServerState → NamesServerState → Prop where
  | connect {ns ns' : NamesServerState} (h : namesConnect ns = some ns') :
      NamesStep ns ns'
  | sealInit {ns : NamesServerState} :
      NamesStep ns (namesSealTrustedInit ns)

inductive NamesReachable : NamesServerState → NamesServerState → Prop where
  | refl (ns : NamesServerState) : NamesReachable ns ns
  | step {s1 s2 s3 : NamesServerState} :
      NamesReachable s1 s2 → NamesStep s2 s3 → NamesReachable s1 s3

/-- Theorem 8 (`xous_names_quota_enforced`): Across ANY finite sequence of
    `xous-names` connections and `TrustedInitDone` transitions:
    (a) `currentConns` never exceeds `maxConns`,
    (b) `trustedInitDone` is strictly monotonic (once sealed, never unsealed), and
    (c) once `currentConns = lim` for a bounded server (`maxConns = some lim`),
        every subsequent connection attempt is unconditionally rejected (`none`). -/
theorem xous_names_quota_enforced {ns0 ns : NamesServerState}
    (hinit : NamesQuotaSafe ns0)
    (hreach : NamesReachable ns0 ns) :
    NamesQuotaSafe ns ∧
    (ns0.trustedInitDone = true → ns.trustedInitDone = true) ∧
    (∀ lim, ns.maxConns = some lim → ns.currentConns = lim → namesConnect ns = none) := by
  have hpres : NamesQuotaSafe ns ∧ (ns0.trustedInitDone = true → ns.trustedInitDone = true) := by
    induction hreach with
    | refl => exact ⟨hinit, id⟩
    | @step s1 s2 _ hstep ih =>
      rcases ih with ⟨hq, hseal⟩
      cases hstep with
      | connect hc =>
        unfold namesConnect at hc
        cases hmax : s1.maxConns with
        | none =>
          simp [hmax] at hc
          subst hc
          refine ⟨?_, hseal⟩
          intro lim hlim
          simp at hlim
        | some lim =>
          simp [hmax] at hc
          rcases hc with ⟨hlt, rfl⟩
          refine ⟨?_, hseal⟩
          intro lim' hlim'
          simp at hlim'
          subst hlim'
          exact Nat.succ_le_of_lt hlt
      | sealInit =>
        refine ⟨?_, fun _ => rfl⟩
        intro lim hlim
        exact hq lim hlim
  refine ⟨hpres.1, hpres.2, ?_⟩
  intro lim hmax hfull
  unfold namesConnect
  simp [hmax, hfull]

end KernelHardening

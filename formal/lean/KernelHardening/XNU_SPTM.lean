-- SPDX-License-Identifier: Apache-2.0
-- Kernel Hardening Atlas: XNU / Apple Silicon SPTM, TXM, kalloc_type, PAC
-- and the Below-Kernel vs. In-Kernel TCB Divergence Separation Theorem.

import KernelHardening.HardwareModel

namespace KernelHardening

/-! ### Part 1: Below-Kernel GL2 SPTM & TXM Security Model -/

/-- Architectural state of an Apple Silicon system running XNU (EL1) beneath the
    Secure Page Table Monitor (SPTM) and Trusted Execution Monitor (TXM) in GL2. -/
structure SPTMState where
  pageType  : Nat → PageType
  pagePerms : Nat → PagePerms
  txmSigned : Nat → Bool
  memData   : Nat → Nat

/-- Global SPTM/TXM security invariant maintained across all EL1 & GL2 transitions. -/
def SPTMInvariant (s : SPTMState) : Prop :=
  (∀ p, (s.pagePerms p).wxSafe) ∧
  (∀ p, s.pagePerms p = (s.pageType p).allowedPerms) ∧
  (∀ p, s.pageType p = .txmCode → s.txmSigned p = true) ∧
  (∀ p, (s.pageType p).isLocked = true → (s.pagePerms p).writable = false)

/-- Single-step operational semantics of XNU + SPTM/TXM under an adversarial EL1
    kernel carrying an arbitrary kernel read/write primitive. -/
inductive SPTMStep : SPTMState → SPTMState → Prop where
  /-- Compromised EL1 kernel writes arbitrary value `v` to any writable page `p`. -/
  | el1ArbitraryWrite (s : SPTMState) (p v : Nat)
      (hw : (s.pagePerms p).writable = true) :
      SPTMStep s { s with memData := fun q => if q = p then v else s.memData q }

  /-- Compromised EL1 kernel attempts to directly tamper with hardware page-table
      permissions without entering GL2: hardware SPRR/GXF blocks EL1 writes to
      `pageTable` frames (traps with no state mutation). -/
  | el1DirectPTETamperTrapped (s : SPTMState) (p : Nat)
      (hdom : Dominates .gl2_monitor .el1_kernel) :
      SPTMStep s s

  /-- Authorized GL2 SPTM frame retype dispatch (`sptm_retype`): permitted ONLY if
      the target frame is NOT locked and (if retyping to executable TXM code) has
      a valid TXM code signature. PTE permissions are updated atomically by GL2. -/
  | gl2SptmRetype (s : SPTMState) (p : Nat) (newT : PageType)
      (hnotLocked : (s.pageType p).isLocked = false)
      (hsig : newT = .txmCode → s.txmSigned p = true) :
      SPTMStep s
        { s with
          pageType  := fun q => if q = p then newT else s.pageType q
          pagePerms := fun q => if q = p then newT.allowedPerms else s.pagePerms q }

  /-- TXM verifies a cryptographic code signature for an unassigned frame before
      it may later be retyped into `txmCode`. -/
  | gl2TxmVerifySignature (s : SPTMState) (p : Nat)
      (hunassigned : s.pageType p = .unassigned) :
      SPTMStep s
        { s with txmSigned := fun q => if q = p then true else s.txmSigned q }

/-- Multi-step reachability relation for XNU + SPTM/TXM. -/
inductive SPTMReachable : SPTMState → SPTMState → Prop where
  | refl (s : SPTMState) : SPTMReachable s s
  | step {s1 s2 s3 : SPTMState} :
      SPTMReachable s1 s2 → SPTMStep s2 s3 → SPTMReachable s1 s3

/-- Single-step preservation of `SPTMInvariant`. -/
theorem sptm_step_preserves_invariant {s s' : SPTMState}
    (hinv : SPTMInvariant s) (hstep : SPTMStep s s') : SPTMInvariant s' := by
  rcases hinv with ⟨hwx, hcanon, htxm, hlock⟩
  cases hstep with
  | el1ArbitraryWrite p v _ =>
    exact ⟨hwx, hcanon, htxm, hlock⟩
  | el1DirectPTETamperTrapped _ _ =>
    exact ⟨hwx, hcanon, htxm, hlock⟩
  | gl2SptmRetype p newT _ hsig =>
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro q
      by_cases hq : q = p
      · subst hq; simp [canonical_page_types_wx_safe]
      · simp [hq, hwx q]
    · intro q
      by_cases hq : q = p
      · subst hq; simp
      · simp [hq, hcanon q]
    · intro q hqtxm
      by_cases hq : q = p
      · subst hq
        simp at hqtxm
        exact hsig hqtxm
      · simp [hq] at hqtxm
        exact htxm q hqtxm
    · intro q hqlock
      by_cases hq : q = p
      · subst hq
        simp at hqlock ⊢
        exact locked_page_types_not_writable newT hqlock
      · simp [hq] at hqlock ⊢
        exact hlock q hqlock
  | gl2TxmVerifySignature p _ =>
    refine ⟨hwx, hcanon, ?_, hlock⟩
    intro q hqtxm
    by_cases hq : q = p
    · subst hq; simp
    · simp [hq, htxm q hqtxm]

/-- Theorem 1 (SPTM W^X Multi-Step Invariant): Every reachable state under an
    arbitrary EL1 kernel-RW attacker strictly preserves W^X on every page. -/
theorem sptm_wx_invariant {s0 s : SPTMState}
    (hinv0 : SPTMInvariant s0) (hreach : SPTMReachable s0 s) :
    SPTMInvariant s ∧ ∀ p, (s.pagePerms p).wxSafe := by
  induction hreach with
  | refl =>
    exact ⟨hinv0, hinv0.1⟩
  | step _ hstep ih =>
    have hinv' := sptm_step_preserves_invariant ih.1 hstep
    exact ⟨hinv', hinv'.1⟩

/-- Theorem 2 (Locked Page Immutability): Under an arbitrary EL1 kernel-RW
    attacker, NO finite sequence of steps can retype a locked page (`kernelText`,
    `kernelROData`, `pageTable`, `txmCode`) or make it writable. -/
theorem sptm_kernel_compromise_cannot_retype_locked_page {s0 s : SPTMState} (p : Nat)
    (hinv0 : SPTMInvariant s0)
    (hreach : SPTMReachable s0 s)
    (hlocked : (s0.pageType p).isLocked = true) :
    s.pageType p = s0.pageType p ∧ (s.pagePerms p).writable = false := by
  induction hreach with
  | refl =>
    exact ⟨rfl, hinv0.2.2.2 p hlocked⟩
  | @step s1 s2 hreach1 hstep ih =>
    rcases ih with ⟨htype_eq, hwr_eq⟩
    cases hstep with
    | el1ArbitraryWrite q v _ =>
      exact ⟨htype_eq, hwr_eq⟩
    | el1DirectPTETamperTrapped _ _ =>
      exact ⟨htype_eq, hwr_eq⟩
    | gl2SptmRetype q newT hnotLocked _ =>
      by_cases hqp : p = q
      · subst hqp
        rw [htype_eq] at hnotLocked
        rw [hlocked] at hnotLocked
        contradiction
      · simp [hqp, htype_eq, hwr_eq]
    | gl2TxmVerifySignature q _ =>
      exact ⟨htype_eq, hwr_eq⟩

/-! ### Part 2: XNU `kalloc_type` + Zone Sequestering Cross-Type UAF Prevention -/

/-- Compile-time type signature hash assigned by Clang `-fkalloc-type` / XNU
    `KALLOC_TYPE_DEFINE` to partition kernel heap types into disjoint buckets. -/
abbrev TypeSignature := Nat
abbrev BucketId := Nat

/-- Sequestered virtual-address zone allocator state (`kalloc_type` + Zone
    Sequestering): once a virtual page `va` is bound to a bucket, VA reuse is
    strictly confined to that bucket (no cross-bucket VA page recycling). -/
structure KallocTypeState where
  bucketOfType : TypeSignature → BucketId
  pageBucket   : Nat → Option BucketId
  slotOwner    : Nat → Option TypeSignature

/-- Invariant: every allocated object slot lies on a virtual page sequestered to
    the exact bucket of its compile-time type signature. -/
def KallocTypeInvariant (st : KallocTypeState) : Prop :=
  ∀ addr ty, st.slotOwner addr = some ty →
    st.pageBucket addr = some (st.bucketOfType ty)

inductive KallocTypeStep : KallocTypeState → KallocTypeState → Prop where
  /-- Claim an unassigned virtual page for bucket `b`. -/
  | bindFreshPage (st : KallocTypeState) (addr : Nat) (b : BucketId)
      (hfresh : st.pageBucket addr = none) :
      KallocTypeStep st
        { st with pageBucket := fun a => if a = addr then some b else st.pageBucket a }

  /-- Allocate object of type `ty` ONLY inside a page already sequestered to
      `bucketOfType ty`. -/
  | allocTyped (st : KallocTypeState) (addr : Nat) (ty : TypeSignature)
      (hbucket : st.pageBucket addr = some (st.bucketOfType ty))
      (hfree : st.slotOwner addr = none) :
      KallocTypeStep st
        { st with slotOwner := fun a => if a = addr then some ty else st.slotOwner a }

  /-- Free an object slot; note `pageBucket addr` remains permanently sequestered! -/
  | freeTyped (st : KallocTypeState) (addr : Nat) :
      KallocTypeStep st
        { st with slotOwner := fun a => if a = addr then none else st.slotOwner a }

inductive KallocTypeReachable : KallocTypeState → KallocTypeState → Prop where
  | refl (st : KallocTypeState) : KallocTypeReachable st st
  | step {s1 s2 s3 : KallocTypeState} :
      KallocTypeReachable s1 s2 → KallocTypeStep s2 s3 → KallocTypeReachable s1 s3

theorem kalloc_page_bucket_permanent {s0 s : KallocTypeState} {addr : Nat} {b : BucketId}
    (hreach : KallocTypeReachable s0 s)
    (hbound : s0.pageBucket addr = some b) :
    s.pageBucket addr = some b := by
  induction hreach with
  | refl => exact hbound
  | @step s1 s2 _ hstep ih =>
    cases hstep with
    | bindFreshPage a b' hfresh =>
      by_cases ha : addr = a
      · subst ha; rw [ih] at hfresh; contradiction
      · simp [ha, ih]
    | allocTyped _ _ _ _ => exact ih
    | freeTyped _ => exact ih

theorem kalloc_bucket_map_constant {s0 s : KallocTypeState}
    (hreach : KallocTypeReachable s0 s) :
    s.bucketOfType = s0.bucketOfType := by
  induction hreach with
  | refl => rfl
  | step _ hstep ih =>
    cases hstep <;> exact ih

theorem kalloc_invariant_preserved {s0 s : KallocTypeState}
    (hinv : KallocTypeInvariant s0) (hreach : KallocTypeReachable s0 s) :
    KallocTypeInvariant s := by
  induction hreach with
  | refl => exact hinv
  | @step s1 s2 _ hstep ih =>
    cases hstep with
    | bindFreshPage a b' hfresh =>
      intro addr ty hown
      have hprev := ih addr ty hown
      by_cases ha : addr = a
      · subst ha; rw [hprev] at hfresh; contradiction
      · simp [ha, hprev]
    | allocTyped a ty' hbucket _ =>
      intro addr ty hown
      by_cases ha : addr = a
      · subst ha
        simp at hown
        subst hown
        exact hbucket
      · simp [ha] at hown
        exact ih addr ty hown
    | freeTyped a =>
      intro addr ty hown
      by_cases ha : addr = a
      · subst ha; simp at hown
      · simp [ha] at hown
        exact ih addr ty hown

/-- Theorem 3 (`kalloc_type` Cross-Type UAF Prevention): If address `addr` held an
    object of type `tyA` in state `s0`, then in ANY later reachable state `s` (even
    after arbitrary frees and heap-spray allocations), `addr` CANNOT hold an object
    of type `tyB` whose `kalloc_type` bucket differs from `tyA`'s bucket. -/
theorem kalloc_type_prevents_cross_type_uaf {s0 s : KallocTypeState}
    {addr : Nat} {tyA tyB : TypeSignature}
    (hinv0 : KallocTypeInvariant s0)
    (hreach : KallocTypeReachable s0 s)
    (hwasA : s0.slotOwner addr = some tyA)
    (hdisjoint : s0.bucketOfType tyA ≠ s0.bucketOfType tyB) :
    s.slotOwner addr ≠ some tyB := by
  intro hisB
  have hmap_eq : s.bucketOfType = s0.bucketOfType := kalloc_bucket_map_constant hreach
  have hbA : s0.pageBucket addr = some (s0.bucketOfType tyA) := hinv0 addr tyA hwasA
  have hbA_now : s.pageBucket addr = some (s0.bucketOfType tyA) :=
    kalloc_page_bucket_permanent hreach hbA
  have hinvS : KallocTypeInvariant s := kalloc_invariant_preserved hinv0 hreach
  have hbB_now : s.pageBucket addr = some (s.bucketOfType tyB) := hinvS addr tyB hisB
  rw [hbA_now, hmap_eq] at hbB_now
  injection hbB_now with heq
  exact hdisjoint heq

/-! ### Part 3: ARMv8.3-A / Apple Silicon PAC Authenticated Control Transfer -/

/-- Theorem 4 (PAC Unauthenticated Branch Prevention): Under a collision-resistant
    PAC scheme, if a signed code pointer `legit` was signed for `(k, ctx, target)`
    and an attacker tampers with the raw address (`tampered.rawAddr ≠ target`) or
    replays it in a different signing context (`tampered.ctx ≠ ctx`) while keeping
    the stolen signature `legit.sig`, hardware `AUTIA`/`BLRAA` authentication
    provably rejects the branch (`authenticate = false`). -/
theorem pac_prevents_unauthenticated_branch (sch : PACScheme)
    (k : PACKey) (ctx target : Nat) (tampered : SignedPtr)
    (hlegit : tampered.sig = (sch.makeSigned k ctx target).sig)
    (hmod : tampered.rawAddr ≠ target ∨ tampered.ctx ≠ ctx ∨ tampered.key ≠ k) :
    sch.authenticate tampered.key tampered.ctx tampered = false := by
  unfold PACScheme.authenticate PACScheme.makeSigned at *
  simp only [decide_eq_false_iff_not, not_and]
  intro _ _ hsigEq
  rw [hlegit] at hsigEq
  have hbind := sch.injective_binding target k ctx tampered.rawAddr tampered.key tampered.ctx hsigEq
  rcases hbind with ⟨haddr, hkey, hctx⟩
  rcases hmod with h1 | h2 | h3
  · exact h1 haddr.symm
  · exact h2 hctx.symm
  · exact h3 hkey.symm

/-! ### Part 4: The TCB Divergence Separation Theorem (XNU GL2 vs. In-Kernel Self-Protection) -/

/-- Minimal model of an in-kernel self-protected OS (e.g., Linux `STRICT_KERNEL_RWX`
    without a below-kernel GL2/hypervisor TCB): page-table entries reside in memory
    modifiable by Ring-0 / EL1 privilege once an arbitrary kernel write is achieved. -/
structure InKernelState where
  pagePerms : Nat → PagePerms
  memData   : Nat → Nat

/-- Same EL1 arbitrary-kernel-write adversary operating when page tables share the
    EL1 privilege domain (no `Dominates .gl2_monitor .el1_kernel` boundary). -/
inductive InKernelStep : InKernelState → InKernelState → Prop where
  | el1DataWrite (s : InKernelState) (p v : Nat)
      (hw : (s.pagePerms p).writable = true) :
      InKernelStep s { s with memData := fun q => if q = p then v else s.memData q }

  /-- Because PTEs live inside EL1's own TCB domain, an arbitrary EL1 kernel-write
      primitive can overwrite the PTE for page `p` (e.g., flipping RWX bits via
      physmap/direct-map PTE corruption or clearing CR0.WP / PXN). -/
  | el1ArbitraryPTEWrite (s : InKernelState) (p : Nat) (newPerms : PagePerms) :
      InKernelStep s
        { s with pagePerms := fun q => if q = p then newPerms else s.pagePerms q }

inductive InKernelReachable : InKernelState → InKernelState → Prop where
  | refl (s : InKernelState) : InKernelReachable s s
  | step {s1 s2 s3 : InKernelState} :
      InKernelReachable s1 s2 → InKernelStep s2 s3 → InKernelReachable s1 s3

/-- Constructive attack witness: starting from a completely W^X-safe in-kernel
    state, an EL1 arbitrary-kernel-write attacker achieves a W+X page in one step. -/
theorem in_kernel_wx_bypass_exists :
    ∃ (s0 s1 : InKernelState),
      (∀ p, (s0.pagePerms p).wxSafe) ∧
      InKernelReachable s0 s1 ∧
      ∃ p, (s1.pagePerms p).writable = true ∧ (s1.pagePerms p).executable = true := by
  let s0 : InKernelState :=
    { pagePerms := fun _ => PageType.kernelText.allowedPerms
      memData   := fun _ => 0 }
  let rwx : PagePerms := { readable := true, writable := true, executable := true }
  let s1 : InKernelState :=
    { s0 with pagePerms := fun q => if q = 0 then rwx else s0.pagePerms q }
  refine ⟨s0, s1, ?_, ?_, 0, ?_, ?_⟩
  · intro p
    exact canonical_page_types_wx_safe .kernelText
  · exact InKernelReachable.step (InKernelReachable.refl s0)
      (InKernelStep.el1ArbitraryPTEWrite s0 0 rwx)
  · simp [s1, rwx]
  · simp [s1, rwx]

/-- **Centerpiece Divergence Separation Theorem**:
    Under an identical EL1/Ring-0 arbitrary-kernel-write threat model:
    (1) A below-kernel TCB (Apple Silicon GL2 SPTM) strictly preserves W^X and locked
        frame immutability across ALL finite execution traces; AND
    (2) An in-kernel self-protection architecture (where PTEs share EL1's TCB)
        admits a constructive reachability trace violating W^X. -/
theorem below_kernel_tcb_strictly_dominates_in_kernel_self_protection :
    (∀ s0 s : SPTMState,
      SPTMInvariant s0 → SPTMReachable s0 s →
        (∀ p, (s.pagePerms p).wxSafe) ∧
        (∀ p, (s0.pageType p).isLocked = true →
          s.pageType p = s0.pageType p ∧ (s.pagePerms p).writable = false)) ∧
    (∃ s0 s1 : InKernelState,
      (∀ p, (s0.pagePerms p).wxSafe) ∧
      InKernelReachable s0 s1 ∧
      ∃ p, (s1.pagePerms p).writable = true ∧ (s1.pagePerms p).executable = true) := by
  refine ⟨?_, in_kernel_wx_bypass_exists⟩
  intro s0 s hinv0 hreach
  refine ⟨(sptm_wx_invariant hinv0 hreach).2, ?_⟩
  intro p hlock
  exact sptm_kernel_compromise_cannot_retype_locked_page p hinv0 hreach hlock

end KernelHardening

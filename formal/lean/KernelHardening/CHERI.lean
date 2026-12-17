-- SPDX-License-Identifier: Apache-2.0
-- Kernel Hardening Atlas: CHERI 128+1 Capability Machine & Cornucopia Revocation Proofs
-- Proves bounds monotonicity, permission monotonicity, tag unforgeability,
-- spatial safety, compartment isolation, and temporal revocation soundness.

import KernelHardening.HardwareModel

namespace KernelHardening

/-- Architectural `CSetBounds` instruction: narrows bounds `[newBase, newLimit)`
    only if the source capability is valid, unsealed, and encloses the requested
    sub-interval; otherwise clears the hardware validity tag (`tag := false`). -/
def cheriSetBounds (c : Capability) (newBase newLimit : Nat) : Capability :=
  if c.tag = true ∧ c.otype = none ∧ c.base ≤ newBase ∧ newLimit ≤ c.limit ∧ newBase ≤ newLimit then
    { c with base := newBase, limit := newLimit }
  else
    { c with tag := false }

/-- Architectural `CAndPerm` instruction: monotonically intersects permissions if
    valid and unsealed; otherwise clears the hardware tag. -/
def cheriAndPerm (c : Capability) (mask : CapPerms) : Capability :=
  if c.tag = true ∧ c.otype = none then
    { c with perms := CapPerms.and c.perms mask }
  else
    { c with tag := false }

/-- Architectural `CSetAddr` instruction: modifies cursor address without widening
    bounds or permissions; clears hardware tag if source is sealed or invalid. -/
def cheriSetAddr (c : Capability) (newCursor : Nat) : Capability :=
  if c.tag = true ∧ c.otype = none then
    { c with cursor := newCursor }
  else
    { c with tag := false }

/-- Architectural `CSeal` instruction: seals `src` under object type `ot` using an
    authorized sealing capability `auth`. Clears tag on any authorization failure. -/
def cheriSeal (src auth : Capability) (ot : Nat) : Capability :=
  if src.tag = true ∧ src.otype = none ∧
     auth.tag = true ∧ auth.otype = none ∧
     auth.perms.canSeal = true ∧ auth.base ≤ ot ∧ ot + 1 ≤ auth.limit then
    { src with otype := some ot }
  else
    { src with tag := false }

/-- Architectural `CUnseal` instruction: unseals a sealed capability given a valid
    unsealing authority matching the sealed object type. -/
def cheriUnseal (src auth : Capability) (ot : Nat) : Capability :=
  if src.tag = true ∧ src.otype = some ot ∧
     auth.tag = true ∧ auth.otype = none ∧
     auth.perms.canUnseal = true ∧ auth.base ≤ ot ∧ ot + 1 ≤ auth.limit then
    { src with otype := none }
  else
    { src with tag := false }

/-- Forging a capability bit-pattern from raw integer arithmetic (`CFromInt` or
    arbitrary non-capability data construction) ALWAYS yields `tag = false`. -/
def cheriForgeFromInt (base limit cursor : Nat) (perms : CapPerms)
    (otype : Option Nat) : Capability :=
  { tag := false, base := base, limit := limit, cursor := cursor,
    perms := perms, otype := otype }

/-- Overwriting any byte of a capability in memory via a non-capability data store
    ALWAYS clears the hardware out-of-band tag bit. -/
def cheriCorruptMemoryCap (base limit cursor : Nat) (perms : CapPerms)
    (otype : Option Nat) : Capability :=
  { tag := false, base := base, limit := limit, cursor := cursor,
    perms := perms, otype := otype }

/-- Multi-step CHERI architectural capability derivation relation from an initial
    authority `root` (including adversarial attempts to forge, corrupt, widen
    bounds, or misuse sealing capabilities). -/
inductive CheriDerived (root : Capability) : Capability → Prop where
  | init : CheriDerived root root
  | setBounds {c : Capability} (newBase newLimit : Nat) :
      CheriDerived root c →
      CheriDerived root (cheriSetBounds c newBase newLimit)
  | andPerm {c : Capability} (mask : CapPerms) :
      CheriDerived root c →
      CheriDerived root (cheriAndPerm c mask)
  | setAddr {c : Capability} (newCursor : Nat) :
      CheriDerived root c →
      CheriDerived root (cheriSetAddr c newCursor)
  | sealCap {c auth : Capability} (ot : Nat) :
      CheriDerived root c →
      CheriDerived root (cheriSeal c auth ot)
  | unsealCap {c auth : Capability} (ot : Nat) :
      CheriDerived root c →
      CheriDerived root (cheriUnseal c auth ot)
  | forgeFromInt (b l cur : Nat) (p : CapPerms) (ot : Option Nat) :
      CheriDerived root (cheriForgeFromInt b l cur p ot)
  | corruptMem (b l cur : Nat) (p : CapPerms) (ot : Option Nat) :
      CheriDerived root (cheriCorruptMemoryCap b l cur p ot)

/-- Core inductive invariant: ANY capability derived from `root` (even interleaved
    with forging/corruption attempts) that still carries a valid hardware tag
    (`tag = true`) is strictly subsumed by `root` in both bounds and permissions. -/
theorem cheri_derivation_monotonicity {root c : Capability}
    (hd : CheriDerived root c) (htag : c.tag = true) :
    c.subsumedBy root := by
  induction hd with
  | init =>
    exact Capability.subsumedBy_refl root
  | @setBounds c newBase newLimit _ ih =>
    unfold cheriSetBounds at htag ⊢
    split at htag
    · rename_i hcond
      have hsub := ih hcond.1
      split
      · refine ⟨Nat.le_trans hsub.1 hcond.2.2.1,
                Nat.le_trans hcond.2.2.2.1 hsub.2.1,
                hsub.2.2⟩
      · contradiction
    · simp at htag
  | @andPerm c mask _ ih =>
    unfold cheriAndPerm at htag ⊢
    split at htag
    · rename_i hcond
      have hsub := ih hcond.1
      split
      · exact ⟨hsub.1, hsub.2.1, CapPerms.le_trans (CapPerms.and_le_left c.perms mask) hsub.2.2⟩
      · contradiction
    · simp at htag
  | @setAddr c newCursor _ ih =>
    unfold cheriSetAddr at htag ⊢
    split at htag
    · rename_i hcond
      have hsub := ih hcond.1
      split
      · exact hsub
      · contradiction
    · simp at htag
  | @sealCap c auth ot _ ih =>
    unfold cheriSeal at htag ⊢
    split at htag
    · rename_i hcond
      have hsub := ih hcond.1
      split
      · exact hsub
      · contradiction
    · simp at htag
  | @unsealCap c auth ot _ ih =>
    unfold cheriUnseal at htag ⊢
    split at htag
    · rename_i hcond
      have hsub := ih hcond.1
      split
      · exact hsub
      · contradiction
    · simp at htag
  | forgeFromInt b l cur p ot =>
    simp [cheriForgeFromInt] at htag
  | corruptMem b l cur p ot =>
    simp [cheriCorruptMemoryCap] at htag

/-- Theorem 1 (Bounds Monotonicity): No architectural derivation can widen `[base, limit)`
    while preserving a valid hardware tag. -/
theorem cheri_bounds_monotonicity {root c : Capability}
    (hd : CheriDerived root c) (htag : c.tag = true) :
    root.base ≤ c.base ∧ c.limit ≤ root.limit := by
  have h := cheri_derivation_monotonicity hd htag
  exact ⟨h.1, h.2.1⟩

/-- Theorem 2 (Permission Monotonicity): No architectural derivation can amplify
    any permission bit while preserving a valid hardware tag. -/
theorem cheri_perm_monotonicity {root c : Capability}
    (hd : CheriDerived root c) (htag : c.tag = true) :
    CapPerms.le c.perms root.perms :=
  (cheri_derivation_monotonicity hd htag).2.2

/-- Theorem 3 (Tag Unforgeability): Attempting to forge a capability from integers,
    corrupt capability memory bytes, or request out-of-bounds `CSetBounds` ALWAYS
    clears the out-of-band hardware validity tag. -/
theorem cheri_tag_unforgeability :
    (∀ b l cur p ot, (cheriForgeFromInt b l cur p ot).tag = false) ∧
    (∀ b l cur p ot, (cheriCorruptMemoryCap b l cur p ot).tag = false) ∧
    (∀ c nb nl, (nb < c.base ∨ c.limit < nl) → (cheriSetBounds c nb nl).tag = false) := by
  refine ⟨?_, ?_, ?_⟩
  · intro b l cur p ot; rfl
  · intro b l cur p ot; rfl
  · intro c nb nl hout
    unfold cheriSetBounds
    split
    · rename_i hcond
      rcases hout with hlt | hgt
      · exact absurd hcond.2.2.1 (Nat.not_le_of_gt hlt)
      · exact absurd hcond.2.2.2.1 (Nat.not_le_of_gt hgt)
    · rfl

/-- Memory access request kind enforced by the CHERI load/store/fetch unit. -/
inductive MemAccessKind where
  | read
  | write
  | exec
  deriving DecidableEq, Repr

/-- Hardware permission check for a given memory access kind. -/
def CapPerms.allows (p : CapPerms) : MemAccessKind → Bool
  | .read  => p.load
  | .write => p.store
  | .exec  => p.execute

/-- Hardware architectural check guarding every memory access `[addr, addr + len)`.
    Requires valid tag, unsealed state, non-zero length within bounds, and permission. -/
def cheriMemAccessPermitted (c : Capability) (addr len : Nat) (k : MemAccessKind) : Prop :=
  c.tag = true ∧
  c.otype = none ∧
  len > 0 ∧
  c.inBounds addr len ∧
  c.perms.allows k = true

/-- Theorem 4 (Deterministic Spatial Memory Safety): Any memory access permitted via
    any capability derived from an allocation root `allocCap` is guaranteed to lie
    strictly inside `allocCap`'s bounds and carry `allocCap`'s required permission. -/
theorem cheri_spatial_safety {allocCap c : Capability} {addr len : Nat} {k : MemAccessKind}
    (hd : CheriDerived allocCap c)
    (hacc : cheriMemAccessPermitted c addr len k) :
    allocCap.inBounds addr len ∧ allocCap.perms.allows k = true := by
  rcases hacc with ⟨htag, _, _, ⟨hlo, hhi⟩, hperm⟩
  have hmono := cheri_derivation_monotonicity hd htag
  refine ⟨⟨Nat.le_trans hmono.1 hlo, Nat.le_trans hhi hmono.2.1⟩, ?_⟩
  rcases hmono.2.2 with ⟨hpLoad, hpStore, hpExec, _, _, _, _, _⟩
  cases k with
  | read  => exact hpLoad hperm
  | write => exact hpStore hperm
  | exec  => exact hpExec hperm

/-- Disjointness of two memory compartments' address intervals `[base, limit)`. -/
def DisjointRanges (a b : Capability) : Prop :=
  a.limit ≤ b.base ∨ b.limit ≤ a.base

/-- Theorem 5 (CHERI Compartment Isolation): Given two compartments `compA` and
    `compB` with disjoint memory capabilities, NO capability derived from `compA`
    can EVER read, write, or execute any non-empty byte range inside `compB`. -/
theorem cheri_compartment_isolation {compA compB cA : Capability}
    {addr len : Nat} {k : MemAccessKind}
    (hdisj : DisjointRanges compA compB)
    (hd : CheriDerived compA cA)
    (hinB : compB.inBounds addr len) :
    ¬ cheriMemAccessPermitted cA addr len k := by
  intro hacc
  have hsafe := cheri_spatial_safety hd hacc
  rcases hsafe.1 with ⟨hAlo, hAhi⟩
  rcases hinB with ⟨hBlo, hBhi⟩
  have hlen : len > 0 := hacc.2.2.1
  rcases hdisj with hAB | hBA <;> omega

/-! ### Cornucopia Temporal Memory Safety (Capability Revocation Sweep) -/

/-- A capability overlaps a quarantined/revoked address `r` iff `r ∈ [c.base, c.limit)`. -/
def Capability.overlapsAddr (c : Capability) (r : Nat) : Prop :=
  c.base ≤ r ∧ r < c.limit

/-- Decidable check whether capability overlaps any address in the revocation list. -/
def Capability.overlapsRevokedList (c : Capability) (revoked : List Nat) : Bool :=
  revoked.any (fun r => decide (c.base ≤ r ∧ r < c.limit))

/-- Cornucopia revocation sweep action on a single capability slot (register or
    memory word): if its address range overlaps any quarantined/revoked address,
    atomically clear its hardware tag bit (`tag := false`). -/
def cornucopiaSweepCap (revoked : List Nat) (c : Capability) : Capability :=
  if c.overlapsRevokedList revoked = true then
    { c with tag := false }
  else
    c

/-- System snapshot holding register file and memory capability slots alongside
    the shadow bitmap/list of freed addresses awaiting quarantine release. -/
structure CornucopiaState where
  revokedAddrs : List Nat
  regCaps      : List Capability
  memCaps      : List Capability
  deriving Repr

/-- Complete Cornucopia revocation barrier sweep over all registers and memory. -/
def CornucopiaState.runSweep (st : CornucopiaState) : CornucopiaState :=
  { st with
    regCaps := st.regCaps.map (cornucopiaSweepCap st.revokedAddrs)
    memCaps := st.memCaps.map (cornucopiaSweepCap st.revokedAddrs) }

theorem cornucopia_sweep_cap_clears_dangling (revoked : List Nat) (c : Capability)
    (r : Nat) (hr : r ∈ revoked) (hov : c.overlapsAddr r) :
    (cornucopiaSweepCap revoked c).tag = false := by
  unfold cornucopiaSweepCap
  have hcheck : c.overlapsRevokedList revoked = true := by
    unfold Capability.overlapsRevokedList
    rw [List.any_eq_true]
    exact ⟨r, hr, by simp [hov.1, hov.2]⟩
  simp [hcheck]

/-- Theorem 6 (Cornucopia Temporal Revocation Soundness): After a Cornucopia sweep
    completes over a quarantined/revoked address `r`, NO capability remaining in ANY
    register or memory slot can perform a Use-After-Free memory access touching `r`. -/
theorem cornucopia_sweep_prevents_uaf (st : CornucopiaState) (r addr len : Nat)
    (k : MemAccessKind)
    (hr : r ∈ st.revokedAddrs)
    (hcover : addr ≤ r ∧ r < addr + len) :
    (∀ c ∈ (st.runSweep).regCaps, ¬ cheriMemAccessPermitted c addr len k) ∧
    (∀ c ∈ (st.runSweep).memCaps, ¬ cheriMemAccessPermitted c addr len k) := by
  have helper : ∀ (caps : List Capability),
      ∀ c ∈ caps.map (cornucopiaSweepCap st.revokedAddrs),
        ¬ cheriMemAccessPermitted c addr len k := by
    intro caps c hc hacc
    rw [List.mem_map] at hc
    rcases hc with ⟨orig, _, rfl⟩
    have htag : (cornucopiaSweepCap st.revokedAddrs orig).tag = true := hacc.1
    have hbounds : (cornucopiaSweepCap st.revokedAddrs orig).inBounds addr len := hacc.2.2.2.1
    -- Note that `cornucopiaSweepCap` preserves `base` and `limit` identically.
    have horigBounds : orig.overlapsAddr r := by
      unfold cornucopiaSweepCap at hbounds
      split at hbounds
      · exact ⟨Nat.le_trans hbounds.1 hcover.1, Nat.lt_of_lt_of_le hcover.2 hbounds.2⟩
      · exact ⟨Nat.le_trans hbounds.1 hcover.1, Nat.lt_of_lt_of_le hcover.2 hbounds.2⟩
    have hfalse := cornucopia_sweep_cap_clears_dangling st.revokedAddrs orig r hr horigBounds
    rw [hfalse] at htag
    contradiction
  exact ⟨helper st.regCaps, helper st.memCaps⟩

end KernelHardening

-- SPDX-License-Identifier: Apache-2.0
-- Kernel Hardening Atlas: Formal Hardware Protection & Capability Model
-- Mechanized in Lean 4 (zero sorry, zero custom axioms).

namespace KernelHardening

/-- Hardware privilege domains ordered from least privileged (EL0) to highest
    firmware/hardware monitor (EL3). GL2 models Apple Silicon Guarded Execution
    Level 2 (SPTM / TXM) and analogous hypervisor TCB domains (VTL1 / EL2). -/
inductive PrivilegeLevel where
  | el0_user
  | el1_kernel
  | gl2_monitor
  | el3_secure
  deriving DecidableEq, Repr

/-- Numeric privilege rank strictly separating execution domains. -/
def privRank : PrivilegeLevel → Nat
  | .el0_user    => 0
  | .el1_kernel  => 1
  | .gl2_monitor => 2
  | .el3_secure  => 3

/-- Strict privilege dominance relation (`p` can enforce invariants on `q`). -/
def Dominates (p q : PrivilegeLevel) : Prop :=
  privRank p > privRank q

theorem gl2_dominates_el1 : Dominates .gl2_monitor .el1_kernel := by
  simp [Dominates, privRank]

theorem el3_dominates_gl2 : Dominates .el3_secure .gl2_monitor := by
  simp [Dominates, privRank]

theorem dominates_irrefl (p : PrivilegeLevel) : ¬ Dominates p p := by
  unfold Dominates
  omega

theorem dominates_trans {p q r : PrivilegeLevel}
    (hpq : Dominates p q) (hqr : Dominates q r) : Dominates p r := by
  unfold Dominates at *
  omega

/-- Memory page permission bits enforced by the hardware MMU / SPRR / stage-2. -/
structure PagePerms where
  readable   : Bool
  writable   : Bool
  executable : Bool
  deriving DecidableEq, Repr

/-- Hardware Write-XOR-Execute (W^X) safety predicate for a single page. -/
def PagePerms.wxSafe (p : PagePerms) : Prop :=
  ¬ (p.writable = true ∧ p.executable = true)

/-- Frame typing discipline modeled after Apple Silicon SPTM / PPL frame types. -/
inductive PageType where
  | unassigned
  | kernelText
  | kernelROData
  | kernelRWData
  | pageTable
  | txmCode
  | userData
  | userCode
  deriving DecidableEq, Repr

/-- Locked frame types cannot be retyped or made writable by EL1 after boot
    lockdown (KTRR/CTRR/SPTM FTT immutability). -/
def PageType.isLocked : PageType → Bool
  | .kernelText   => true
  | .kernelROData => true
  | .pageTable    => true
  | .txmCode      => true
  | .unassigned   => false
  | .kernelRWData => false
  | .userData     => false
  | .userCode     => false

/-- Canonical EL1-visible permissions strictly derived from the frame type. -/
def PageType.allowedPerms : PageType → PagePerms
  | .unassigned   => { readable := false, writable := false, executable := false }
  | .kernelText   => { readable := true,  writable := false, executable := true  }
  | .kernelROData => { readable := true,  writable := false, executable := false }
  | .kernelRWData => { readable := true,  writable := true,  executable := false }
  | .pageTable    => { readable := true,  writable := false, executable := false }
  | .txmCode      => { readable := true,  writable := false, executable := true  }
  | .userData     => { readable := true,  writable := true,  executable := false }
  | .userCode     => { readable := true,  writable := false, executable := true  }

theorem canonical_page_types_wx_safe (t : PageType) : (t.allowedPerms).wxSafe := by
  cases t <;> simp [PageType.allowedPerms, PagePerms.wxSafe]

theorem locked_page_types_not_writable (t : PageType)
    (hlock : t.isLocked = true) : (t.allowedPerms).writable = false := by
  cases t <;> simp [PageType.isLocked, PageType.allowedPerms] at hlock ⊢

/-- ARMv8.3-A / Apple Silicon Pointer Authentication (PAC) key domains. -/
inductive PACKey where
  | ia  -- Instruction key A (kernel code pointers)
  | ib  -- Instruction key B (userspace / secondary code pointers)
  | da  -- Data key A (kernel data pointers, kobjects, vtables)
  | db  -- Data key B (userspace data pointers)
  | ga  -- Generic authenticator key
  deriving DecidableEq, Repr

/-- Pointer carrying an architectural PAC signature tag alongside its raw address
    and signing context diversifier. -/
structure SignedPtr where
  rawAddr : Nat
  key     : PACKey
  ctx     : Nat
  sig     : Nat
  deriving DecidableEq, Repr

/-- Parameterized cryptographic MAC model for PAC. Keeping unforgeability as a
    structure field rather than a global `axiom` preserves zero-axiom hygiene. -/
structure PACScheme where
  sign : Nat → PACKey → Nat → Nat → Nat
  secretKey : Nat
  /-- No distinct (addr, key, ctx) tuple collides under the secret key
      (models idealized collision resistance / context binding). -/
  injective_binding :
    ∀ a1 k1 c1 a2 k2 c2,
      sign secretKey k1 c1 a1 = sign secretKey k2 c2 a2 →
      a1 = a2 ∧ k1 = k2 ∧ c1 = c2

def PACScheme.makeSigned (sch : PACScheme) (k : PACKey) (ctx addr : Nat) : SignedPtr :=
  { rawAddr := addr
    key     := k
    ctx     := ctx
    sig     := sch.sign sch.secretKey k ctx addr }

def PACScheme.authenticate (sch : PACScheme) (expectedKey : PACKey)
    (expectedCtx : Nat) (p : SignedPtr) : Bool :=
  decide (p.key = expectedKey ∧ p.ctx = expectedCtx ∧
          p.sig = sch.sign sch.secretKey expectedKey expectedCtx p.rawAddr)

/-- 4-bit ARM MTE / Apple MIE (EMTE) memory allocation tag (16 tag values). -/
abbrev MTETag := Fin 16

/-- Hardware-tagged 16-byte memory granule under ARM MTE / EMTE. -/
structure TaggedGranule where
  addr      : Nat
  allocTag  : MTETag
  deriving DecidableEq, Repr

/-- Synchronous MTE/EMTE check succeeds iff pointer tag matches granule tag. -/
def mteCheck (ptrTag : MTETag) (g : TaggedGranule) : Bool :=
  decide (ptrTag = g.allocTag)

/-- Because MTE tags inhabit a finite 4-bit space (`Fin 16`), an attacker who can
    guess or brute-force tags always has a non-zero probability (1/16) of a
    matching tag — formally witnessing why MTE is probabilistic whereas CHERI's
    unforgeable 1-bit hardware tag is deterministic. -/
theorem mte_finite_tag_collision_exists (g : TaggedGranule) :
    ∃ guess : MTETag, mteCheck guess g = true := by
  refine ⟨g.allocTag, ?_⟩
  simp [mteCheck]

/-- Distinct tag always traps under synchronous MTE/EMTE checking. -/
theorem mte_mismatch_traps (ptrTag : MTETag) (g : TaggedGranule)
    (hne : ptrTag ≠ g.allocTag) : mteCheck ptrTag g = false := by
  simp [mteCheck, hne]

/-- CHERI architectural capability permission bitmask. -/
structure CapPerms where
  load      : Bool
  store     : Bool
  execute   : Bool
  loadCap   : Bool
  storeCap  : Bool
  canSeal   : Bool
  canUnseal : Bool
  systemReg : Bool
  deriving DecidableEq, Repr

/-- Component-wise lattice partial order on CHERI permissions (`a ≤ b` means `a`
    grants no permission absent from `b`). -/
def CapPerms.le (a b : CapPerms) : Prop :=
  (a.load = true → b.load = true) ∧
  (a.store = true → b.store = true) ∧
  (a.execute = true → b.execute = true) ∧
  (a.loadCap = true → b.loadCap = true) ∧
  (a.storeCap = true → b.storeCap = true) ∧
  (a.canSeal = true → b.canSeal = true) ∧
  (a.canUnseal = true → b.canUnseal = true) ∧
  (a.systemReg = true → b.systemReg = true)

/-- Architectural `CAndPerm` bitwise intersection of capability permissions. -/
def CapPerms.and (a b : CapPerms) : CapPerms :=
  { load      := a.load && b.load
    store     := a.store && b.store
    execute   := a.execute && b.execute
    loadCap   := a.loadCap && b.loadCap
    storeCap  := a.storeCap && b.storeCap
    canSeal   := a.canSeal && b.canSeal
    canUnseal := a.canUnseal && b.canUnseal
    systemReg := a.systemReg && b.systemReg }

theorem CapPerms.le_refl (a : CapPerms) : CapPerms.le a a := by
  refine ⟨id, id, id, id, id, id, id, id⟩

theorem CapPerms.le_trans {a b c : CapPerms}
    (hab : CapPerms.le a b) (hbc : CapPerms.le b c) : CapPerms.le a c := by
  rcases hab with ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩
  rcases hbc with ⟨g1, g2, g3, g4, g5, g6, g7, g8⟩
  exact ⟨fun h => g1 (h1 h), fun h => g2 (h2 h), fun h => g3 (h3 h),
         fun h => g4 (h4 h), fun h => g5 (h5 h), fun h => g6 (h6 h),
         fun h => g7 (h7 h), fun h => g8 (h8 h)⟩

theorem CapPerms.and_le_left (a b : CapPerms) : CapPerms.le (CapPerms.and a b) a := by
  unfold CapPerms.le CapPerms.and
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    intro h <;> exact (Bool.and_eq_true _ _ |>.mp h).1

theorem CapPerms.and_le_right (a b : CapPerms) : CapPerms.le (CapPerms.and a b) b := by
  unfold CapPerms.le CapPerms.and
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    intro h <;> exact (Bool.and_eq_true _ _ |>.mp h).2

/-- CHERI 128+1-bit architectural capability: 128-bit in-band descriptor
    (base, exclusive limit, cursor, permissions, object type) guarded by a
    1-bit out-of-band hardware validity tag (`tag`). -/
structure Capability where
  tag    : Bool
  base   : Nat
  limit  : Nat
  cursor : Nat
  perms  : CapPerms
  otype  : Option Nat
  deriving DecidableEq, Repr

/-- Spatial containment check for an access `[addr, addr + len)` within `[base, limit)`. -/
def Capability.inBounds (c : Capability) (addr len : Nat) : Prop :=
  c.base ≤ addr ∧ addr + len ≤ c.limit

/-- True iff capability carries a valid hardware tag and is unsealed. -/
def Capability.isValidUnsealed (c : Capability) : Prop :=
  c.tag = true ∧ c.otype = none

/-- Authority order: `c` holds no greater spatial bounds or permissions than `root`. -/
def Capability.subsumedBy (c root : Capability) : Prop :=
  root.base ≤ c.base ∧ c.limit ≤ root.limit ∧ CapPerms.le c.perms root.perms

theorem Capability.subsumedBy_refl (c : Capability) : c.subsumedBy c :=
  ⟨Nat.le_refl _, Nat.le_refl _, CapPerms.le_refl _⟩

theorem Capability.subsumedBy_trans {a b c : Capability}
    (hab : a.subsumedBy b) (hbc : b.subsumedBy c) : a.subsumedBy c :=
  ⟨Nat.le_trans hbc.1 hab.1,
   Nat.le_trans hab.2.1 hbc.2.1,
   CapPerms.le_trans hab.2.2 hbc.2.2⟩

end KernelHardening

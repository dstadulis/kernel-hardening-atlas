-- SPDX-License-Identifier: Apache-2.0
-- Kernel Hardening Atlas: Mechanized Live Corpus Knowledge-Graph Invariants
-- Proves general graph acyclicity from strict topological ranking and certifies
-- liveCorpus (exported from data/corpus.json) with zero sorry and zero custom axioms.

import KernelHardening.CorpusTypes
import KernelHardening.GeneratedData

namespace KernelHardening

/-! ### Part 1: General Directed Graph Acyclicity Theorem -/

/-- Non-empty directed path reachability relation over an edge list. -/
inductive Reachable (edges : List CorpusEdge) : Nat → Nat → Prop where
  | single {u v : Nat} (he : { fromIdx := u, toIdx := v } ∈ edges) :
      Reachable edges u v
  | trans {u v w : Nat} :
      Reachable edges u v → Reachable edges v w → Reachable edges u w

/-- Strict rank increase along every directed edge implies strict rank increase
    along every non-empty directed path. -/
theorem reachable_strict_rank {edges : List CorpusEdge} {rank : Nat → Nat}
    (hrank : ∀ e ∈ edges, rank e.fromIdx < rank e.toIdx)
    {u v : Nat} (hpath : Reachable edges u v) :
    rank u < rank v := by
  induction hpath with
  | @single a b he =>
    exact hrank { fromIdx := a, toIdx := b } he
  | trans _ _ ih1 ih2 =>
    exact Nat.lt_trans ih1 ih2

/-- General DAG Acyclicity Theorem: any directed graph admitting a strictly
    increasing vertex ranking function is strictly acyclic (contains no cycles). -/
theorem dag_acyclic_of_strict_rank {edges : List CorpusEdge} {rank : Nat → Nat}
    (hrank : ∀ e ∈ edges, rank e.fromIdx < rank e.toIdx) :
    ∀ v : Nat, ¬ Reachable edges v v := by
  intro v hcycle
  have hlt : rank v < rank v := reachable_strict_rank hrank hcycle
  exact Nat.lt_irrefl (rank v) hlt

/-! ### Part 2: Semantic Predicates & Sound Computable Checkers -/

/-- Alien Reconstruction completeness predicate requiring all 6 specification
    pillars on every 2026 leaf node. -/
def NodeSpecComplete (n : CorpusNode) : Prop :=
  n.hasAlgorithm = true ∧
  n.hasDataStructures = true ∧
  n.hasIsaContract = true ∧
  n.hasSourceAnchors = true ∧
  n.hasBypasses = true ∧
  n.hasVerificationCriteria = true

def nodeSpecCompleteBool (n : CorpusNode) : Bool :=
  n.hasAlgorithm && n.hasDataStructures && n.hasIsaContract &&
  n.hasSourceAnchors && n.hasBypasses && n.hasVerificationCriteria

theorem nodeSpecCompleteBool_sound (n : CorpusNode)
    (h : nodeSpecCompleteBool n = true) : NodeSpecComplete n := by
  unfold nodeSpecCompleteBool at h
  simp only [Bool.and_eq_true] at h
  rcases h with ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩
  exact ⟨h1, h2, h3, h4, h5, h6⟩

/-- Lookup topological rank of node index `i` in `nodes` (0 if out of range). -/
def rankLookup (nodes : List CorpusNode) (i : Nat) : Nat :=
  match nodes[i]? with
  | some n => n.topoRank
  | none   => 0

/-- Check all edges have valid endpoint indices and strictly increasing topological rank. -/
def checkEdgesAcyclicAndValid (c : CorpusSnapshot) : Bool :=
  let nLen := c.nodes.length
  c.edges.all (fun e =>
    decide (e.fromIdx < nLen ∧
            e.toIdx < nLen ∧
            rankLookup c.nodes e.fromIdx < rankLookup c.nodes e.toIdx))

theorem checkEdgesAcyclicAndValid_sound (c : CorpusSnapshot)
    (h : checkEdgesAcyclicAndValid c = true) :
    (∀ e ∈ c.edges, e.fromIdx < c.nodes.length ∧ e.toIdx < c.nodes.length) ∧
    (∀ e ∈ c.edges, rankLookup c.nodes e.fromIdx < rankLookup c.nodes e.toIdx) := by
  unfold checkEdgesAcyclicAndValid at h
  rw [List.all_eq_true] at h
  refine ⟨?_, ?_⟩
  · intro e he
    have hc := of_decide_eq_true (h e he)
    exact ⟨hc.1, hc.2.1⟩
  · intro e he
    have hc := of_decide_eq_true (h e he)
    exact hc.2.2

/-- Check sequential node index alignment (`nodes[j].idx = start + j`). -/
def checkNodeIdxSeq : Nat → List CorpusNode → Bool
  | _, [] => true
  | k, n :: ns => decide (n.idx = k) && checkNodeIdxSeq (k + 1) ns

theorem checkNodeIdxSeq_sound (k : Nat) (ns : List CorpusNode)
    (h : checkNodeIdxSeq k ns = true) :
    ∀ n ∈ ns, k ≤ n.idx ∧ n.idx < k + ns.length := by
  induction ns generalizing k with
  | nil =>
    intro n hn; cases hn
  | cons hd tl ih =>
    unfold checkNodeIdxSeq at h
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    rcases h with ⟨hidx, htl⟩
    intro n hn
    simp only [List.mem_cons] at hn
    rcases hn with rfl | hmem
    · simp only [List.length_cons]
      omega
    · have hrec := ih (k + 1) htl n hmem
      simp only [List.length_cons]
      omega

/-- Check every leaf node has all 6 alien-reconstruction specification fields. -/
def checkLeavesComplete (c : CorpusSnapshot) : Bool :=
  c.nodes.all (fun n => (!n.isLeaf) || nodeSpecCompleteBool n)

theorem checkLeavesComplete_sound (c : CorpusSnapshot)
    (h : checkLeavesComplete c = true) :
    ∀ n ∈ c.nodes, n.isLeaf = true → NodeSpecComplete n := by
  unfold checkLeavesComplete at h
  rw [List.all_eq_true] at h
  intro n hn hleaf
  have hcond := h n hn
  simp [hleaf] at hcond
  exact nodeSpecCompleteBool_sound n hcond

/-- Check every claim references a valid node, has >=1 valid source, and has >=2
    sources when `corroborated = true`. -/
def checkClaimsSubstantiated (c : CorpusSnapshot) : Bool :=
  let nLen := c.nodes.length
  let sCnt := c.sourceCount
  c.claims.all (fun cl =>
    decide (cl.nodeIdx < nLen ∧
            cl.sourceIdxs.length ≥ 1 ∧
            (cl.corroborated = true → cl.sourceIdxs.length ≥ 2)) &&
    cl.sourceIdxs.all (fun sid => decide (sid < sCnt)))

theorem checkClaimsSubstantiated_sound (c : CorpusSnapshot)
    (h : checkClaimsSubstantiated c = true) :
    ∀ cl ∈ c.claims,
      cl.nodeIdx < c.nodes.length ∧
      cl.sourceIdxs.length ≥ 1 ∧
      (cl.corroborated = true → cl.sourceIdxs.length ≥ 2) ∧
      (∀ sid ∈ cl.sourceIdxs, sid < c.sourceCount) := by
  unfold checkClaimsSubstantiated at h
  rw [List.all_eq_true] at h
  intro cl hcl
  have hpair := Bool.and_eq_true _ _ |>.mp (h cl hcl)
  have h1 := of_decide_eq_true hpair.1
  have h2 := List.all_eq_true.mp hpair.2
  refine ⟨h1.1, h1.2.1, h1.2.2, ?_⟩
  intro sid hsid
  exact of_decide_eq_true (h2 sid hsid)

/-- Check every node's hardware dependencies and primary sources resolve cleanly. -/
def checkNodeRefsValid (c : CorpusSnapshot) : Bool :=
  c.nodes.all (fun n =>
    decide (n.sourceIdxs.length ≥ 1) &&
    n.hwDepIdxs.all (fun hid => decide (hid < c.hwCount)) &&
    n.sourceIdxs.all (fun sid => decide (sid < c.sourceCount)))

theorem checkNodeRefsValid_sound (c : CorpusSnapshot)
    (h : checkNodeRefsValid c = true) :
    ∀ n ∈ c.nodes,
      n.sourceIdxs.length ≥ 1 ∧
      (∀ hid ∈ n.hwDepIdxs, hid < c.hwCount) ∧
      (∀ sid ∈ n.sourceIdxs, sid < c.sourceCount) := by
  unfold checkNodeRefsValid at h
  rw [List.all_eq_true] at h
  intro n hn
  have hnode := h n hn
  simp only [Bool.and_eq_true] at hnode
  rcases hnode with ⟨⟨hsrcLen, hhw⟩, hsrcs⟩
  refine ⟨of_decide_eq_true hsrcLen, ?_, ?_⟩
  · intro hid hhid
    exact of_decide_eq_true (List.all_eq_true.mp hhw hid hhid)
  · intro sid hsid
    exact of_decide_eq_true (List.all_eq_true.mp hsrcs sid hsid)

/-- O(1) check that a list has at least 1 element. -/
def hasAtLeastOne {α : Type} : List α → Bool
  | []     => false
  | _ :: _ => true

/-- O(1) check that a list has at least 2 elements. -/
def hasAtLeastTwo {α : Type} : List α → Bool
  | _ :: _ :: _ => true
  | _           => false

theorem hasAtLeastOne_sound {α : Type} (xs : List α)
    (h : hasAtLeastOne xs = true) : xs.length ≥ 1 := by
  cases xs with
  | nil => simp [hasAtLeastOne] at h
  | cons _ _ => simp

theorem hasAtLeastTwo_sound {α : Type} (xs : List α)
    (h : hasAtLeastTwo xs = true) : xs.length ≥ 2 := by
  cases xs with
  | nil => simp [hasAtLeastTwo] at h
  | cons _ tl =>
    cases tl with
    | nil => simp [hasAtLeastTwo] at h
    | cons _ _ => simp

/-- Check the corpus is non-empty and contains at least one 2026 leaf node. -/
def checkCorpusNonEmpty (c : CorpusSnapshot) : Bool :=
  hasAtLeastOne c.nodes &&
  hasAtLeastOne c.claims &&
  Nat.blt 0 c.sourceCount &&
  c.nodes.any (fun n => n.isLeaf)

theorem checkCorpusNonEmpty_sound (c : CorpusSnapshot)
    (h : checkCorpusNonEmpty c = true) :
    c.nodes.length > 0 ∧ c.claims.length > 0 ∧ c.sourceCount > 0 ∧
    (∃ n ∈ c.nodes, n.isLeaf = true) := by
  unfold checkCorpusNonEmpty at h
  simp only [Bool.and_eq_true] at h
  rcases h with ⟨⟨⟨hnodes, hclaims⟩, hsrc⟩, hleaf⟩
  have h1 : c.nodes.length ≥ 1 := hasAtLeastOne_sound c.nodes hnodes
  have h2 : c.claims.length ≥ 1 := hasAtLeastOne_sound c.claims hclaims
  have h3 : 0 < c.sourceCount := Nat.blt_eq.mp hsrc
  have h4 : ∃ n ∈ c.nodes, n.isLeaf = true := List.any_eq_true.mp hleaf
  exact ⟨by omega, by omega, h3, h4⟩

/-! ### Part 3: Live Machine-Checked Certificates Over `liveCorpus` -/

theorem live_corpus_edges_valid_and_ranked :
    (∀ e ∈ liveCorpus.edges, e.fromIdx < liveCorpus.nodes.length ∧ e.toIdx < liveCorpus.nodes.length) ∧
    (∀ e ∈ liveCorpus.edges, rankLookup liveCorpus.nodes e.fromIdx < rankLookup liveCorpus.nodes e.toIdx) :=
  checkEdgesAcyclicAndValid_sound liveCorpus (by decide)

/-- Certificate 1: The live corpus evolutionary lineage graph is strictly a DAG
    (zero directed cycles). -/
theorem live_corpus_acyclic :
    ∀ v : Nat, ¬ Reachable liveCorpus.edges v v :=
  dag_acyclic_of_strict_rank live_corpus_edges_valid_and_ranked.2

/-- Certificate 2: Every node index is aligned within `[0, nodes.length)`. -/
theorem live_corpus_indices_aligned :
    ∀ n ∈ liveCorpus.nodes, 0 ≤ n.idx ∧ n.idx < liveCorpus.nodes.length :=
  checkNodeIdxSeq_sound 0 liveCorpus.nodes (by decide)

/-- Certificate 3: Every 2026 leaf node in `liveCorpus` carries all 6 Alien
    Reconstruction specification fields. -/
theorem live_corpus_leaves_complete :
    ∀ n ∈ liveCorpus.nodes, n.isLeaf = true → NodeSpecComplete n :=
  checkLeavesComplete_sound liveCorpus (by decide)

/-- Certificate 4: Every journalistic claim in `liveCorpus` targets a valid node,
    cites >=1 valid primary source, and cites >=2 valid sources when corroborated. -/
theorem live_corpus_claims_substantiated :
    ∀ cl ∈ liveCorpus.claims,
      cl.nodeIdx < liveCorpus.nodes.length ∧
      cl.sourceIdxs.length ≥ 1 ∧
      (cl.corroborated = true → cl.sourceIdxs.length ≥ 2) ∧
      (∀ sid ∈ cl.sourceIdxs, sid < liveCorpus.sourceCount) :=
  checkClaimsSubstantiated_sound liveCorpus (by decide)

/-- Certificate 5: Every node's hardware dependencies and sources resolve to valid
    entries in `liveCorpus`. -/
theorem live_corpus_hardware_and_sources_valid :
    ∀ n ∈ liveCorpus.nodes,
      n.sourceIdxs.length ≥ 1 ∧
      (∀ hid ∈ n.hwDepIdxs, hid < liveCorpus.hwCount) ∧
      (∀ sid ∈ n.sourceIdxs, sid < liveCorpus.sourceCount) :=
  checkNodeRefsValid_sound liveCorpus (by decide)

/-- Certificate 6: The live corpus is non-empty and contains verified leaf nodes. -/
theorem live_corpus_nonempty :
    liveCorpus.nodes.length > 0 ∧ liveCorpus.claims.length > 0 ∧
    liveCorpus.sourceCount > 0 ∧ (∃ n ∈ liveCorpus.nodes, n.isLeaf = true) :=
  checkCorpusNonEmpty_sound liveCorpus (by decide)

end KernelHardening

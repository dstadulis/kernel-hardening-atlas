-- SPDX-License-Identifier: Apache-2.0
-- Kernel Hardening Atlas: Shared Schema-Aligned Types for Live Corpus Verification
-- Matches schemas/knowledge_graph.schema.json (v1.0.0) and pipeline/export_formal.py.

namespace KernelHardening

/-- Hardware coupling tier enum matching `schemas/knowledge_graph.schema.json`. -/
inductive HardwareTier where
  | software_only
  | commodity_isa
  | custom_silicon_tcb
  | hardware_capability
  | formal_proof
  deriving DecidableEq, Repr

/-- OS lineage enum matching `schemas/knowledge_graph.schema.json`. -/
inductive OsLineage where
  | xnu_darwin
  | linux
  | openbsd
  | freebsd
  | netbsd
  | cheri
  | microkernel_formal
  | xous
  | windows_nt
  | ancestral_unix_hw
  deriving DecidableEq, Repr

/-- Verified metadata record exported for each knowledge graph node. -/
structure CorpusNode where
  idx                     : Nat
  id                      : String
  year                    : Nat
  lineage                 : OsLineage
  tier                    : HardwareTier
  isLeaf                  : Bool
  hasAlgorithm            : Bool
  hasDataStructures       : Bool
  hasIsaContract          : Bool
  hasSourceAnchors        : Bool
  hasBypasses             : Bool
  hasVerificationCriteria : Bool
  hwDepIdxs               : List Nat
  sourceIdxs              : List Nat
  topoRank                : Nat
  deriving DecidableEq, Repr

/-- Verified lineage edge using integer node indices. -/
structure CorpusEdge where
  fromIdx : Nat
  toIdx   : Nat
  deriving DecidableEq, Repr

/-- Verified journalistic claim record using integer node & source indices. -/
structure CorpusClaim where
  idx          : Nat
  nodeIdx      : Nat
  corroborated : Bool
  sourceIdxs   : List Nat
  deriving DecidableEq, Repr

/-- Complete live corpus snapshot exported by `pipeline/export_formal.py`. -/
structure CorpusSnapshot where
  schemaVersion : String
  hwCount       : Nat
  sourceCount   : Nat
  nodes         : List CorpusNode
  edges         : List CorpusEdge
  claims        : List CorpusClaim
  deriving DecidableEq, Repr

end KernelHardening

(* SPDX-License-Identifier: Apache-2.0 *)
(* Kernel Hardening Atlas: Executable LCF HOL Kernel & Live Corpus Verifier
   Verifies all core HOL security theorems and produces machine-checked LCF `thm`
   certificates for every node, edge, and claim in Generated_corpus. *)

open Hol_kernel
open Security_theorems
open Security_theorems.Hol_logic
open Generated_corpus

let valid_lineages =
  [ "xnu_darwin"; "linux"; "openbsd"; "freebsd"; "netbsd";
    "cheri"; "microkernel_formal"; "xous"; "windows_nt"; "ancestral_unix_hw" ]

let valid_tiers =
  [ "software_only"; "commodity_isa"; "custom_silicon_tcb";
    "hardware_capability"; "formal_proof" ]

let verify_core_theorems () =
  let core =
    [ ("wx_mutual_exclusion", wx_mutual_exclusion);
      ("wx_safe_of_disjoint_bits", wx_safe_of_disjoint_bits);
      ("inter_subset_left", inter_subset_left);
      ("subset_trans", subset_trans);
      ("capability_lattice_monotonicity", capability_lattice_monotonicity);
      ("cheri_provenance_preservation", cheri_provenance_preservation);
      ("cheri_cleared_tag_safe", cheri_cleared_tag_safe);
      ("cheri_hol_compartment_isolation", cheri_hol_compartment_isolation);
      ("sptm_gl2_isolation", sptm_gl2_isolation);
      ("xous_exclusive_lending_safety", xous_exclusive_lending_safety);
      ("greenfield_lineage_disjointness", greenfield_lineage_disjointness);
      ("journalistic_substantiation_soundness", journalistic_substantiation_soundness);
      ("corroborated_claim_requires_two_sources", corroborated_claim_requires_two_sources);
      ("audited_leaf_reconstruction_soundness", audited_leaf_reconstruction_soundness) ]
  in
  List.iter
    (fun (name, th) ->
      ignore (assert_closed_theorem name th);
      Printf.printf "[HOL-LCF] PROVED %-42s %s\n" name (string_of_thm th))
    core;
  List.length core

let verify_live_corpus () =
  let node_arr = Array.of_list nodes in
  let n_nodes = Array.length node_arr in
  if n_nodes = 0 then failwith "Corpus must contain at least one node";
  if List.length claims = 0 then failwith "Corpus must contain at least one claim";
  if source_count <= 0 then failwith "Corpus must contain at least one source";
  if schema_version <> "1.0.0" then failwith ("Unexpected schema version: " ^ schema_version);

  (* Verify sequential index alignment, enum membership, and prove HOL certificate per node *)
  let leaf_count = ref 0 in
  let xous_count = ref 0 in
  let node_certs =
    Array.mapi
      (fun i (n : corpus_node) ->
        if n.idx <> i then
          failwith (Printf.sprintf "Node %s idx=%d misaligned with array position %d" n.id n.idx i);
        if not (List.mem n.lineage valid_lineages) then
          failwith ("Invalid lineage enum on node " ^ n.id ^ ": " ^ n.lineage);
        if not (List.mem n.tier valid_tiers) then
          failwith ("Invalid hardware tier enum on node " ^ n.id ^ ": " ^ n.tier);
        if n.lineage = "xous" then (
          incr xous_count;
          if n.tier = "formal_proof" then
            failwith ("Ontological violation: greenfield Xous node " ^ n.id ^ " must not claim formal_proof tier")
        );
        if n.is_leaf then incr leaf_count;
        let has_valid_sources =
          List.length n.sources >= 1 &&
          List.for_all (fun s -> s >= 0 && s < source_count) n.sources
        in
        let has_valid_hw =
          List.for_all (fun h -> h >= 0 && h < hw_count) n.hw_deps
        in
        let cert =
          prove_node_audit_cert
            ~is_leaf:n.is_leaf
            ~has_complete_spec:n.has_complete_spec
            ~has_valid_sources
            ~has_valid_hw
        in
        (* Instantiate audited_leaf_reconstruction_soundness against cert to verify leaf spec! *)
        let spec_check =
          mp
            (specl
               [ bool_to_hol n.is_leaf; bool_to_hol n.has_complete_spec; t_tm; t_tm ]
               audited_leaf_reconstruction_soundness)
            cert
        in
        if n.is_leaf then ignore (mp (conjunct1 spec_check) truth);
        cert)
      node_arr
  in
  if !leaf_count = 0 then failwith "Corpus must contain at least one leaf node";
  if !xous_count = 0 then failwith "Corpus must contain greenfield xous lineage nodes";

  (* Verify every edge is strictly topologically ordered (DAG acyclicity) in HOL *)
  let edge_certs =
    List.map
      (fun (e : corpus_edge) ->
        let endpoints_valid =
          e.from_idx >= 0 && e.from_idx < n_nodes &&
          e.to_idx >= 0 && e.to_idx < n_nodes
        in
        let rank_strict =
          endpoints_valid &&
          node_arr.(e.from_idx).topo_rank < node_arr.(e.to_idx).topo_rank
        in
        prove_dag_edge_cert ~endpoints_valid ~rank_strict)
      edges
  in

  (* Verify greenfield source-lineage disjointness for Xous across EVERY directed edge *)
  let greenfield_edge_certs =
    List.map
      (fun (e : corpus_edge) ->
        let src_in_lineage = node_arr.(e.from_idx).lineage = "xous" in
        let dst_in_lineage = node_arr.(e.to_idx).lineage = "xous" in
        let cert = prove_greenfield_edge_cert ~src_in_lineage ~dst_in_lineage in
        let _inst =
          mp
            (specl [ bool_to_hol src_in_lineage; bool_to_hol dst_in_lineage ]
               greenfield_lineage_disjointness)
            cert
        in
        cert)
      edges
  in

  (* Verify every claim in HOL and instantiate journalistic_substantiation_soundness *)
  let claim_certs =
    List.map
      (fun (c : corpus_claim) ->
        if c.node_idx < 0 || c.node_idx >= n_nodes then
          failwith (Printf.sprintf "Claim %d references invalid node_idx=%d" c.claim_idx c.node_idx);
        let all_src_valid =
          List.for_all (fun s -> s >= 0 && s < source_count) c.claim_sources
        in
        let has_src1 = all_src_valid && List.length c.claim_sources >= 1 in
        let has_src2 = all_src_valid && List.length c.claim_sources >= 2 in
        let cert =
          prove_claim_substantiation_cert
            ~has_src1
            ~corroborated:c.corroborated
            ~has_src2
        in
        if c.corroborated then
          ignore (mp (specl [ t_tm; t_tm ] corroborated_claim_requires_two_sources) cert);
        cert)
      claims
  in

  (* Combine all certificates into a single closed top-level HOL conjunction *)
  let all_certs = Array.to_list node_certs @ edge_certs @ greenfield_edge_certs @ claim_certs in
  let combined = List.fold_left conj truth all_certs in
  ignore (assert_closed_theorem "live_corpus_master_certificate" combined);
  Printf.printf
    "[HOL-LCF] LIVE CORPUS VERIFIED: %d nodes (%d leaves, %d xous), %d acyclic edges, %d greenfield certs, %d claims -> %d HOL certificates (%d primitive inferences)\n"
    n_nodes !leaf_count !xous_count (List.length edges) (List.length greenfield_edge_certs)
    (List.length claims) (List.length all_certs) (inference_count ())

let () =
  let n_core = verify_core_theorems () in
  verify_live_corpus ();
  Printf.printf "[HOL-LCF] SUCCESS: %d core security theorems + live corpus certificates checked with ZERO axioms.\n"
    n_core

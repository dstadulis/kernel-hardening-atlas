(* SPDX-License-Identifier: Apache-2.0 *)
(* Kernel Hardening Atlas: Derived HOL Logic & Machine-Checked Security Theorems
   Strictly external to Hol_kernel: constructs ALL logical connectives, derived
   rules, and security theorems solely through Hol_kernel's opaque `thm` interface
   (10 primitive HOL rules + conservative `new_basic_definition`). Zero axioms. *)

open Hol_kernel

module Hol_logic = struct
  let aty = Tyvar "A"

  (* --- Basic equational derived rules --- *)

  let sym th =
    let lhs_eq, _ = dest_comb (concl th) in
    let _, s = dest_comb lhs_eq in
    let r = refl s in
    let eq_c = mk_const ("=", [ (type_of s, aty) ]) in
    let th1 = mk_comb_rule (refl eq_c) th in
    let th2 = mk_comb_rule th1 r in
    eq_mp th2 r

  let ap_term f th = mk_comb_rule (refl f) th
  let ap_thm th x = mk_comb_rule th (refl x)

  let beta_conv tm =
    let abs_tm, arg = dest_comb tm in
    let v, body = dest_abs abs_tm in
    let id_redex = mk_comb (mk_abs (v, body), v) in
    let th_id = beta id_redex in
    inst [ (arg, v) ] th_id

  let beta_2 f a b =
    let th1 = ap_thm (beta_conv (mk_comb (f, a))) b in
    let rhs1 = snd (dest_comb (concl th1)) in
    trans th1 (beta_conv rhs1)

  let mk_fresh_var base ty avoid_terms =
    let rec loop n =
      let name = if n = 0 then base else base ^ string_of_int n in
      let v = mk_var (name, ty) in
      if List.exists (vfree_in v) avoid_terms then loop (n + 1) else v
    in
    loop 0

  (* --- Conservative definitions of HOL connectives (HOL Light formulation) --- *)

  let p_b = mk_var ("p", bool_ty)
  let q_b = mk_var ("q", bool_ty)
  let r_b = mk_var ("r", bool_ty)
  let id_bool = mk_abs (p_b, p_b)

  let t_def =
    new_basic_definition (mk_eq (mk_var ("T", bool_ty), mk_eq (id_bool, id_bool)))

  let t_tm = mk_const ("T", [])
  let truth = eq_mp (sym t_def) (refl id_bool)

  let eqt_intro th = deduct_antisym_rule th truth
  let eqt_elim th = eq_mp (sym th) truth

  let and_ty = mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty)
  let f_bin = mk_var ("f", and_ty)

  let and_def =
    let lhs = mk_var ("/\\", and_ty) in
    let body =
      mk_eq
        ( mk_abs (f_bin, mk_comb (mk_comb (f_bin, p_b), q_b)),
          mk_abs (f_bin, mk_comb (mk_comb (f_bin, t_tm), t_tm)) )
    in
    new_basic_definition (mk_eq (lhs, mk_abs (p_b, mk_abs (q_b, body))))

  let and_c = mk_const ("/\\", [])
  let mk_and p q = mk_comb (mk_comb (and_c, p), q)

  let dest_and tm =
    let l, q = dest_comb tm in
    let c, p = dest_comb l in
    let name, _ = dest_const c in
    if name = "/\\" then (p, q) else raise (Hol_error "dest_and: not a conjunction")

  let unfold_and p q =
    let th1 = ap_thm (ap_thm and_def p) q in
    let rhs1 = snd (dest_comb (concl th1)) in
    let f_abs = fst (dest_comb (fst (dest_comb rhs1))) in
    trans th1 (beta_2 f_abs p q)

  let conj th1 th2 =
    let p = concl th1 and q = concl th2 in
    let all_hyps = hyp th1 @ hyp th2 in
    let f = mk_fresh_var "f" and_ty all_hyps in
    let p_eq = eqt_intro th1 in
    let q_eq = eqt_intro th2 in
    let f_eq = mk_comb_rule (ap_term f p_eq) q_eq in
    let abs_eq = abs_rule f f_eq in
    let unf = unfold_and p q in
    eq_mp (sym unf) abs_eq

  let conjunct_proj idx th =
    let p, q = dest_and (concl th) in
    let th_eq = eq_mp (unfold_and p q) th in
    let x = mk_var ("x", bool_ty) and y = mk_var ("y", bool_ty) in
    let proj = mk_abs (x, mk_abs (y, if idx = 1 then x else y)) in
    let applied = ap_thm th_eq proj in
    let lhs, rhs =
      let eq_l, r = dest_comb (concl applied) in
      (snd (dest_comb eq_l), r)
    in
    let red_lhs = trans (beta_conv lhs) (beta_2 proj p q) in
    let red_rhs = trans (beta_conv rhs) (beta_2 proj t_tm t_tm) in
    let final_eq = trans (sym red_lhs) (trans applied red_rhs) in
    eqt_elim final_eq

  let conjunct1 th = conjunct_proj 1 th
  let conjunct2 th = conjunct_proj 2 th

  let imp_def =
    let lhs = mk_var ("==>", and_ty) in
    let body = mk_eq (mk_and p_b q_b, p_b) in
    new_basic_definition (mk_eq (lhs, mk_abs (p_b, mk_abs (q_b, body))))

  let imp_c = mk_const ("==>", [])
  let mk_imp p q = mk_comb (mk_comb (imp_c, p), q)

  let dest_imp tm =
    let l, q = dest_comb tm in
    let c, p = dest_comb l in
    let name, _ = dest_const c in
    if name = "==>" then (p, q) else raise (Hol_error "dest_imp: not an implication")

  let unfold_imp p q =
    let th1 = ap_thm (ap_thm imp_def p) q in
    let rhs1 = snd (dest_comb (concl th1)) in
    let f_abs = fst (dest_comb (fst (dest_comb rhs1))) in
    trans th1 (beta_2 f_abs p q)

  let mp th_imp th_p =
    let p, q = dest_imp (concl th_imp) in
    let th_eq = eq_mp (unfold_imp p q) th_imp in
    let th_and = eq_mp (sym th_eq) th_p in
    conjunct2 th_and

  let disch p th_q =
    let q = concl th_q in
    let th_and_hyp = assume (mk_and p q) in
    let th_p_from_and = conjunct1 th_and_hyp in
    let th_and_from_p = conj (assume p) th_q in
    let eq_th = deduct_antisym_rule th_and_from_p th_p_from_and in
    eq_mp (sym (unfold_imp p q)) eq_th

  let imp_trans th1 th2 =
    let p, _ = dest_imp (concl th1) in
    disch p (mp th2 (mp th1 (assume p)))

  let pred_ty = mk_fun_ty aty bool_ty
  let p_pred = mk_var ("P", pred_ty)
  let x_a = mk_var ("x", aty)

  let forall_def =
    let lhs = mk_var ("!", mk_fun_ty pred_ty bool_ty) in
    let rhs = mk_abs (p_pred, mk_eq (p_pred, mk_abs (x_a, t_tm))) in
    new_basic_definition (mk_eq (lhs, rhs))

  let mk_forall v body =
    let vty = type_of v in
    let c = mk_const ("!", [ (vty, aty) ]) in
    mk_comb (c, mk_abs (v, body))

  let dest_forall tm =
    let c, abs_tm = dest_comb tm in
    let name, _ = dest_const c in
    if name = "!" then dest_abs abs_tm
    else raise (Hol_error "dest_forall: not a universal quantification")

  let unfold_forall abs_tm =
    let v, _ = dest_abs abs_tm in
    let vty = type_of v in
    let def_inst = inst_type [ (vty, aty) ] forall_def in
    let th1 = ap_thm def_inst abs_tm in
    let rhs1 = snd (dest_comb (concl th1)) in
    trans th1 (beta_conv rhs1)

  let gen v th =
    let th_eq = eqt_intro th in
    let th_abs = abs_rule v th_eq in
    let abs_tm = mk_abs (v, concl th) in
    eq_mp (sym (unfold_forall abs_tm)) th_abs

  let spec u th =
    let v, body = dest_forall (concl th) in
    let abs_tm = mk_abs (v, body) in
    let th_eq = eq_mp (unfold_forall abs_tm) th in
    let applied = ap_thm th_eq u in
    let lhs, rhs =
      let eq_l, r = dest_comb (concl applied) in
      (snd (dest_comb eq_l), r)
    in
    let final_eq = trans (sym (beta_conv lhs)) (trans applied (beta_conv rhs)) in
    eqt_elim final_eq

  let rec genl vs th =
    match vs with
    | [] -> th
    | v :: rest -> gen v (genl rest th)

  let rec specl us th =
    match us with
    | [] -> th
    | u :: rest -> specl rest (spec u th)

  let f_def = new_basic_definition (mk_eq (mk_var ("F", bool_ty), mk_forall p_b p_b))
  let f_tm = mk_const ("F", [])

  let contr tm th_f =
    let th_all = eq_mp f_def th_f in
    spec tm th_all

  let not_def =
    let lhs = mk_var ("~", mk_fun_ty bool_ty bool_ty) in
    let rhs = mk_abs (p_b, mk_imp p_b f_tm) in
    new_basic_definition (mk_eq (lhs, rhs))

  let not_c = mk_const ("~", [])
  let mk_not p = mk_comb (not_c, p)

  let unfold_not p =
    let th1 = ap_thm not_def p in
    let rhs1 = snd (dest_comb (concl th1)) in
    trans th1 (beta_conv rhs1)

  let not_intro th_imp_f =
    let p, _ = dest_imp (concl th_imp_f) in
    eq_mp (sym (unfold_not p)) th_imp_f

  let not_elim th_not =
    let _, p = dest_comb (concl th_not) in
    eq_mp (unfold_not p) th_not

  let or_def =
    let lhs = mk_var ("\\/", and_ty) in
    let body = mk_forall r_b (mk_imp (mk_imp p_b r_b) (mk_imp (mk_imp q_b r_b) r_b)) in
    new_basic_definition (mk_eq (lhs, mk_abs (p_b, mk_abs (q_b, body))))

  let or_c = mk_const ("\\/", [])
  let mk_or p q = mk_comb (mk_comb (or_c, p), q)

  let dest_or tm =
    let l, q = dest_comb tm in
    let c, p = dest_comb l in
    let name, _ = dest_const c in
    if name = "\\/" then (p, q) else raise (Hol_error "dest_or: not a disjunction")

  let unfold_or p q =
    let th1 = ap_thm (ap_thm or_def p) q in
    let rhs1 = snd (dest_comb (concl th1)) in
    let f_abs = fst (dest_comb (fst (dest_comb rhs1))) in
    trans th1 (beta_2 f_abs p q)

  let disj1 th_p q =
    let p = concl th_p in
    let r = mk_fresh_var "r" bool_ty (p :: q :: hyp th_p) in
    let h_pr = assume (mk_imp p r) in
    let th_r = mp h_pr th_p in
    let th_body = gen r (disch (mk_imp p r) (disch (mk_imp q r) th_r)) in
    eq_mp (sym (unfold_or p q)) th_body

  let disj_cases th_disj th1 th2 =
    let p, q = dest_or (concl th_disj) in
    let r = concl th1 in
    let th_all = eq_mp (unfold_or p q) th_disj in
    let th_inst = spec r th_all in
    mp (mp th_inst (disch p th1)) (disch q th2)

  let unfold_def1 def_th a =
    let th1 = ap_thm def_th a in
    let rhs1 = snd (dest_comb (concl th1)) in
    trans th1 (beta_conv rhs1)

  let unfold_def2 def_th a b =
    let th1 = ap_thm (unfold_def1 def_th a) b in
    let rhs1 = snd (dest_comb (concl th1)) in
    trans th1 (beta_conv rhs1)

  let unfold_def3 def_th a b c =
    let th1 = ap_thm (unfold_def2 def_th a b) c in
    let rhs1 = snd (dest_comb (concl th1)) in
    trans th1 (beta_conv rhs1)

  let unfold_def4 def_th a b c d =
    let th1 = ap_thm (unfold_def3 def_th a b c) d in
    let rhs1 = snd (dest_comb (concl th1)) in
    trans th1 (beta_conv rhs1)

  let assert_closed_theorem name th =
    if hyp th <> [] then
      raise (Hol_error ("Theorem " ^ name ^ " has undischarged hypotheses!"))
    else th
end

open Hol_logic

let set_ty = mk_fun_ty aty bool_ty

(* ========================================================================== *)
(* 1. W^X Mutual Exclusion (`wx_mutual_exclusion`)                            *)
(* ========================================================================== *)

let w_v = mk_var ("w", bool_ty)
let x_v = mk_var ("x", bool_ty)

let wx_safe_def =
  let lhs = mk_var ("WX_SAFE", mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty)) in
  let rhs = mk_abs (w_v, mk_abs (x_v, mk_not (mk_and w_v x_v))) in
  new_basic_definition (mk_eq (lhs, rhs))

let wx_safe_c = mk_const ("WX_SAFE", [])
let mk_wx_safe w x = mk_comb (mk_comb (wx_safe_c, w), x)

(** Theorem 1a: |- !w x. WX_SAFE w x ==> (w ==> ~x) /\ (x ==> ~w) *)
let wx_mutual_exclusion =
  let h_wx = assume (mk_wx_safe w_v x_v) in
  let h_not_and = eq_mp (unfold_def2 wx_safe_def w_v x_v) h_wx in
  let h_imp_f = not_elim h_not_and in
  let w_imp_not_x =
    let hw = assume w_v in
    let hx = assume x_v in
    disch w_v (not_intro (disch x_v (mp h_imp_f (conj hw hx))))
  in
  let x_imp_not_w =
    let hx = assume x_v in
    let hw = assume w_v in
    disch x_v (not_intro (disch w_v (mp h_imp_f (conj hw hx))))
  in
  let body = disch (mk_wx_safe w_v x_v) (conj w_imp_not_x x_imp_not_w) in
  assert_closed_theorem "wx_mutual_exclusion" (genl [ w_v; x_v ] body)

(** Theorem 1b: |- !w x. (~w \/ ~x) ==> WX_SAFE w x *)
let wx_safe_of_disjoint_bits =
  let h_or = assume (mk_or (mk_not w_v) (mk_not x_v)) in
  let h_and = assume (mk_and w_v x_v) in
  let case_nw = mp (not_elim (assume (mk_not w_v))) (conjunct1 h_and) in
  let case_nx = mp (not_elim (assume (mk_not x_v))) (conjunct2 h_and) in
  let th_f = disj_cases h_or case_nw case_nx in
  let th_not_and = not_intro (disch (mk_and w_v x_v) th_f) in
  let th_wx = eq_mp (sym (unfold_def2 wx_safe_def w_v x_v)) th_not_and in
  assert_closed_theorem "wx_safe_of_disjoint_bits"
    (genl [ w_v; x_v ] (disch (mk_or (mk_not w_v) (mk_not x_v)) th_wx))

(* ========================================================================== *)
(* 2. Capability & Confinement Lattice Monotonicity                           *)
(* ========================================================================== *)

let a_set = mk_var ("A", set_ty)
let b_set = mk_var ("B", set_ty)
let c_set = mk_var ("C", set_ty)
let m1_set = mk_var ("M1", set_ty)
let m2_set = mk_var ("M2", set_ty)
let elem_x = mk_var ("x", aty)

let subset_def =
  let lhs = mk_var ("SUBSET", mk_fun_ty set_ty (mk_fun_ty set_ty bool_ty)) in
  let rhs =
    mk_abs
      ( a_set,
        mk_abs
          ( b_set,
            mk_forall elem_x (mk_imp (mk_comb (a_set, elem_x)) (mk_comb (b_set, elem_x))) ) )
  in
  new_basic_definition (mk_eq (lhs, rhs))

let inter_def =
  let lhs = mk_var ("INTER", mk_fun_ty set_ty (mk_fun_ty set_ty set_ty)) in
  let rhs =
    mk_abs
      ( a_set,
        mk_abs
          ( b_set,
            mk_abs (elem_x, mk_and (mk_comb (a_set, elem_x)) (mk_comb (b_set, elem_x))) ) )
  in
  new_basic_definition (mk_eq (lhs, rhs))

let mk_subset a b =
  let ty =
    match type_of a with
    | Tyapp ("fun", [ dom; _ ]) -> dom
    | _ -> raise (Hol_error "mk_subset: expected predicate")
  in
  mk_comb (mk_comb (mk_const ("SUBSET", [ (ty, aty) ]), a), b)

let mk_inter a b =
  let ty =
    match type_of a with
    | Tyapp ("fun", [ dom; _ ]) -> dom
    | _ -> raise (Hol_error "mk_inter: expected predicate")
  in
  mk_comb (mk_comb (mk_const ("INTER", [ (ty, aty) ]), a), b)

(** Theorem 2a: |- !A B. SUBSET (INTER A B) A *)
let inter_subset_left =
  let h_mem = assume (mk_comb (mk_inter a_set b_set, elem_x)) in
  let h_a = conjunct1 (eq_mp (unfold_def3 inter_def a_set b_set elem_x) h_mem) in
  let th_all = gen elem_x (disch (mk_comb (mk_inter a_set b_set, elem_x)) h_a) in
  let th_sub = eq_mp (sym (unfold_def2 subset_def (mk_inter a_set b_set) a_set)) th_all in
  assert_closed_theorem "inter_subset_left" (genl [ a_set; b_set ] th_sub)

(** Theorem 2b: |- !A B C. SUBSET A B ==> SUBSET B C ==> SUBSET A C *)
let subset_trans =
  let h_ab = assume (mk_subset a_set b_set) in
  let h_bc = assume (mk_subset b_set c_set) in
  let h_ab_x = spec elem_x (eq_mp (unfold_def2 subset_def a_set b_set) h_ab) in
  let h_bc_x = spec elem_x (eq_mp (unfold_def2 subset_def b_set c_set) h_bc) in
  let h_ac_x = imp_trans h_ab_x h_bc_x in
  let th_ac = eq_mp (sym (unfold_def2 subset_def a_set c_set)) (gen elem_x h_ac_x) in
  let body = disch (mk_subset a_set b_set) (disch (mk_subset b_set c_set) th_ac) in
  assert_closed_theorem "subset_trans" (genl [ a_set; b_set; c_set ] body)

(** Theorem 2c: |- !A M1 M2. SUBSET (INTER (INTER A M1) M2) A *)
let capability_lattice_monotonicity =
  let step1 = specl [ mk_inter a_set m1_set; m2_set ] inter_subset_left in
  let step2 = specl [ a_set; m1_set ] inter_subset_left in
  let chained =
    mp
      (mp (specl [ mk_inter (mk_inter a_set m1_set) m2_set; mk_inter a_set m1_set; a_set ] subset_trans) step1)
      step2
  in
  assert_closed_theorem "capability_lattice_monotonicity"
    (genl [ a_set; m1_set; m2_set ] chained)

(* ========================================================================== *)
(* 3. CHERI Provenance Preservation & Compartment Isolation                   *)
(* ========================================================================== *)

let tag_v = mk_var ("tag", bool_ty)

let tag_prov_def =
  let lhs =
    mk_var ("TAG_PROVENANCE", mk_fun_ty set_ty (mk_fun_ty set_ty (mk_fun_ty bool_ty bool_ty)))
  in
  let rhs =
    mk_abs (a_set, mk_abs (b_set, mk_abs (tag_v, mk_imp tag_v (mk_subset b_set a_set))))
  in
  new_basic_definition (mk_eq (lhs, rhs))

let mk_tag_prov root cap tag =
  let ty =
    match type_of root with
    | Tyapp ("fun", [ dom; _ ]) -> dom
    | _ -> raise (Hol_error "mk_tag_prov: expected predicate")
  in
  mk_comb (mk_comb (mk_comb (mk_const ("TAG_PROVENANCE", [ (ty, aty) ]), root), cap), tag)

(** Theorem 3a: |- !root cap mask tag. TAG_PROVENANCE root cap tag ==> TAG_PROVENANCE root (INTER cap mask) tag *)
let cheri_provenance_preservation =
  let root = mk_var ("root", set_ty) in
  let cap = mk_var ("cap", set_ty) in
  let mask = mk_var ("mask", set_ty) in
  let h_prov = assume (mk_tag_prov root cap tag_v) in
  let h_imp = eq_mp (unfold_def3 tag_prov_def root cap tag_v) h_prov in
  let h_sub_root = mp h_imp (assume tag_v) in
  let h_narrow = specl [ cap; mask ] inter_subset_left in
  let h_sub_new =
    mp (mp (specl [ mk_inter cap mask; cap; root ] subset_trans) h_narrow) h_sub_root
  in
  let h_prov_new =
    eq_mp (sym (unfold_def3 tag_prov_def root (mk_inter cap mask) tag_v)) (disch tag_v h_sub_new)
  in
  assert_closed_theorem "cheri_provenance_preservation"
    (genl [ root; cap; mask; tag_v ] (disch (mk_tag_prov root cap tag_v) h_prov_new))

(** Theorem 3b: |- !root cap. TAG_PROVENANCE root cap F *)
let cheri_cleared_tag_safe =
  let root = mk_var ("root", set_ty) in
  let cap = mk_var ("cap", set_ty) in
  let th_imp = disch f_tm (contr (mk_subset cap root) (assume f_tm)) in
  let th_prov = eq_mp (sym (unfold_def3 tag_prov_def root cap f_tm)) th_imp in
  assert_closed_theorem "cheri_cleared_tag_safe" (genl [ root; cap ] th_prov)

(** Theorem 3c (CHERI Disjoint Compartment Isolation) *)
let cheri_hol_compartment_isolation =
  let compA = mk_var ("compA", set_ty) in
  let compB = mk_var ("compB", set_ty) in
  let capA = mk_var ("capA", set_ty) in
  let y_v = mk_var ("y", aty) in
  let disj_tm = mk_forall y_v (mk_not (mk_and (mk_comb (compA, y_v)) (mk_comb (compB, y_v)))) in
  let h_disj = assume disj_tm in
  let h_prov = assume (mk_tag_prov compA capA t_tm) in
  let h_in_capA = assume (mk_comb (capA, elem_x)) in
  let h_sub = mp (eq_mp (unfold_def3 tag_prov_def compA capA t_tm) h_prov) truth in
  let h_sub_x = spec elem_x (eq_mp (unfold_def2 subset_def capA compA) h_sub) in
  let h_in_compA = mp h_sub_x h_in_capA in
  let h_in_compB = assume (mk_comb (compB, elem_x)) in
  let h_f = mp (not_elim (spec elem_x h_disj)) (conj h_in_compA h_in_compB) in
  let h_not_compB = not_intro (disch (mk_comb (compB, elem_x)) h_f) in
  let body =
    disch disj_tm
      (disch (mk_tag_prov compA capA t_tm) (disch (mk_comb (capA, elem_x)) h_not_compB))
  in
  assert_closed_theorem "cheri_hol_compartment_isolation"
    (genl [ compA; compB; capA; elem_x ] body)

(* ========================================================================== *)
(* 4. Apple Silicon GL2 SPTM Isolation (`sptm_gl2_isolation`)                 *)
(* ========================================================================== *)

let locked_v = mk_var ("locked", bool_ty)
let retyped_v = mk_var ("retyped", bool_ty)

let sptm_guard_def =
  let lhs =
    mk_var ("SPTM_GUARD", mk_fun_ty bool_ty (mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty)))
  in
  let rhs =
    mk_abs
      ( locked_v,
        mk_abs
          ( w_v,
            mk_abs
              ( retyped_v,
                mk_and (mk_imp locked_v (mk_not w_v)) (mk_imp retyped_v (mk_not locked_v)) ) ) )
  in
  new_basic_definition (mk_eq (lhs, rhs))

let sptm_guard_c = mk_const ("SPTM_GUARD", [])
let mk_sptm_guard l w r = mk_comb (mk_comb (mk_comb (sptm_guard_c, l), w), r)

(** Theorem 4 (GL2 SPTM Isolation):
    |- !locked w x retyped. SPTM_GUARD locked w retyped ==> locked ==> (~retyped /\ WX_SAFE w x) *)
let sptm_gl2_isolation =
  let h_guard = assume (mk_sptm_guard locked_v w_v retyped_v) in
  let h_and = eq_mp (unfold_def3 sptm_guard_def locked_v w_v retyped_v) h_guard in
  let h_lock = assume locked_v in
  let h_ret = assume retyped_v in
  let h_not_ret =
    not_intro (disch retyped_v (mp (not_elim (mp (conjunct2 h_and) h_ret)) h_lock))
  in
  let h_nw = mp (conjunct1 h_and) h_lock in
  let h_wx = mp (specl [ w_v; x_v ] wx_safe_of_disjoint_bits) (disj1 h_nw (mk_not x_v)) in
  let body =
    disch (mk_sptm_guard locked_v w_v retyped_v) (disch locked_v (conj h_not_ret h_wx))
  in
  assert_closed_theorem "sptm_gl2_isolation"
    (genl [ locked_v; w_v; x_v; retyped_v ] body)

(* ========================================================================== *)
(* 4b. Xous Sv32 Exclusive Page-Lending Safety (`xous_exclusive_lending_safety`) *)
(* ========================================================================== *)

let lender_v = mk_var ("lender_valid", bool_ty)
let borrower_v = mk_var ("borrower_valid", bool_ty)
let shared_s = mk_var ("shared_lent", bool_ty)

let xous_lend_guard_def =
  let lhs =
    mk_var
      ("XOUS_LEND_GUARD", mk_fun_ty bool_ty (mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty)))
  in
  let rhs =
    mk_abs
      ( lender_v,
        mk_abs
          ( borrower_v,
            mk_abs
              ( shared_s,
                mk_and (mk_imp shared_s (mk_not lender_v)) (mk_imp borrower_v shared_s) ) ) )
  in
  new_basic_definition (mk_eq (lhs, rhs))

let xous_lend_guard_c = mk_const ("XOUS_LEND_GUARD", [])
let mk_xous_lend_guard lv bv ss =
  mk_comb (mk_comb (mk_comb (xous_lend_guard_c, lv), bv), ss)

(** Theorem 4b (Xous Sv32 Exclusive Page-Lending Safety):
    |- !lender_valid borrower_valid shared_lent.
         XOUS_LEND_GUARD lender_valid borrower_valid shared_lent ==>
         ~(lender_valid /\ borrower_valid) *)
let xous_exclusive_lending_safety =
  let guard_tm = mk_xous_lend_guard lender_v borrower_v shared_s in
  let h_guard = assume guard_tm in
  let h_and = eq_mp (unfold_def3 xous_lend_guard_def lender_v borrower_v shared_s) h_guard in
  let both_tm = mk_and lender_v borrower_v in
  let h_both = assume both_tm in
  let h_lv = conjunct1 h_both in
  let h_bv = conjunct2 h_both in
  let h_ss = mp (conjunct2 h_and) h_bv in
  let h_not_lv = mp (conjunct1 h_and) h_ss in
  let h_f = mp (not_elim h_not_lv) h_lv in
  let h_not_both = not_intro (disch both_tm h_f) in
  let body = disch guard_tm h_not_both in
  assert_closed_theorem "xous_exclusive_lending_safety"
    (genl [ lender_v; borrower_v; shared_s ] body)

(* ========================================================================== *)
(* 4c. Greenfield Lineage Disjointness (`greenfield_lineage_disjointness`)    *)
(* ========================================================================== *)

let src_in_v = mk_var ("src_in_lineage", bool_ty)
let dst_in_v = mk_var ("dst_in_lineage", bool_ty)

let greenfield_edge_closed_def =
  let lhs = mk_var ("GREENFIELD_EDGE_CLOSED", mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty)) in
  let rhs = mk_abs (src_in_v, mk_abs (dst_in_v, mk_imp dst_in_v src_in_v)) in
  new_basic_definition (mk_eq (lhs, rhs))

let greenfield_edge_closed_c = mk_const ("GREENFIELD_EDGE_CLOSED", [])
let mk_greenfield_edge_closed s_in d_in =
  mk_comb (mk_comb (greenfield_edge_closed_c, s_in), d_in)

(** Theorem 4c (Greenfield Source-Lineage Disjointness):
    |- !src_in_lineage dst_in_lineage.
         GREENFIELD_EDGE_CLOSED src_in_lineage dst_in_lineage ==>
         (~src_in_lineage ==> ~dst_in_lineage) *)
let greenfield_lineage_disjointness =
  let closed_tm = mk_greenfield_edge_closed src_in_v dst_in_v in
  let h_closed = assume closed_tm in
  let h_imp = eq_mp (unfold_def2 greenfield_edge_closed_def src_in_v dst_in_v) h_closed in
  let h_not_src = assume (mk_not src_in_v) in
  let h_dst = assume dst_in_v in
  let h_src = mp h_imp h_dst in
  let h_f = mp (not_elim h_not_src) h_src in
  let h_not_dst = not_intro (disch dst_in_v h_f) in
  let body = disch closed_tm (disch (mk_not src_in_v) h_not_dst) in
  assert_closed_theorem "greenfield_lineage_disjointness"
    (genl [ src_in_v; dst_in_v ] body)

(* ========================================================================== *)
(* 5. Journalistic Substantiation & Corpus Audit Soundness                    *)
(* ========================================================================== *)

let s1_v = mk_var ("has_src1", bool_ty)
let corr_v = mk_var ("corroborated", bool_ty)
let s2_v = mk_var ("has_src2", bool_ty)
let leaf_v = mk_var ("is_leaf", bool_ty)
let spec_v = mk_var ("spec_ok", bool_ty)
let src_v = mk_var ("src_ok", bool_ty)
let hw_v = mk_var ("hw_ok", bool_ty)

let substantiated_def =
  let lhs =
    mk_var ("SUBSTANTIATED", mk_fun_ty bool_ty (mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty)))
  in
  let rhs =
    mk_abs (s1_v, mk_abs (corr_v, mk_abs (s2_v, mk_and s1_v (mk_imp corr_v s2_v))))
  in
  new_basic_definition (mk_eq (lhs, rhs))

let substantiated_c = mk_const ("SUBSTANTIATED", [])
let mk_substantiated s1 corr s2 = mk_comb (mk_comb (mk_comb (substantiated_c, s1), corr), s2)

let node_audit_def =
  let lhs =
    mk_var
      ( "NODE_AUDIT_PASS",
        mk_fun_ty bool_ty (mk_fun_ty bool_ty (mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty))) )
  in
  let rhs =
    mk_abs
      ( leaf_v,
        mk_abs
          ( spec_v,
            mk_abs (src_v, mk_abs (hw_v, mk_and (mk_imp leaf_v spec_v) (mk_and src_v hw_v))) ) )
  in
  new_basic_definition (mk_eq (lhs, rhs))

let node_audit_c = mk_const ("NODE_AUDIT_PASS", [])
let mk_node_audit leaf spec src hw =
  mk_comb (mk_comb (mk_comb (mk_comb (node_audit_c, leaf), spec), src), hw)

let dag_edge_def =
  let valid_v = mk_var ("endpoints_valid", bool_ty) in
  let ranked_v = mk_var ("rank_strict", bool_ty) in
  let lhs = mk_var ("STRICT_DAG_EDGE", mk_fun_ty bool_ty (mk_fun_ty bool_ty bool_ty)) in
  let rhs = mk_abs (valid_v, mk_abs (ranked_v, mk_and valid_v ranked_v)) in
  new_basic_definition (mk_eq (lhs, rhs))

let dag_edge_c = mk_const ("STRICT_DAG_EDGE", [])
let mk_dag_edge ev rs = mk_comb (mk_comb (dag_edge_c, ev), rs)

(** Theorem 5a: Journalistic Substantiation Soundness *)
let journalistic_substantiation_soundness =
  let h = assume (mk_substantiated s1_v corr_v s2_v) in
  let unf = eq_mp (unfold_def3 substantiated_def s1_v corr_v s2_v) h in
  assert_closed_theorem "journalistic_substantiation_soundness"
    (genl [ s1_v; corr_v; s2_v ] (disch (mk_substantiated s1_v corr_v s2_v) unf))

(** Theorem 5b: Corroborated Multi-Source Requirement *)
let corroborated_claim_requires_two_sources =
  let h = assume (mk_substantiated s1_v t_tm s2_v) in
  let unf = mp (specl [ s1_v; t_tm; s2_v ] journalistic_substantiation_soundness) h in
  let body =
    disch (mk_substantiated s1_v t_tm s2_v) (conj (conjunct1 unf) (mp (conjunct2 unf) truth))
  in
  assert_closed_theorem "corroborated_claim_requires_two_sources" (genl [ s1_v; s2_v ] body)

(** Theorem 5c: Audited Leaf Reconstruction Completeness *)
let audited_leaf_reconstruction_soundness =
  let h = assume (mk_node_audit leaf_v spec_v src_v hw_v) in
  let unf = eq_mp (unfold_def4 node_audit_def leaf_v spec_v src_v hw_v) h in
  assert_closed_theorem "audited_leaf_reconstruction_soundness"
    (genl [ leaf_v; spec_v; src_v; hw_v ] (disch (mk_node_audit leaf_v spec_v src_v hw_v) unf))

(* Ground-truth boolean proof combinators for live corpus verification *)
let prove_bool_imp b1 b2 =
  match (b1, b2) with
  | true, true -> disch t_tm truth
  | false, true -> disch f_tm truth
  | false, false -> disch f_tm (assume f_tm)
  | true, false -> raise (Hol_error "Cannot prove T ==> F (corpus invariant violated!)")

let bool_to_hol b = if b then t_tm else f_tm

let prove_node_audit_cert ~is_leaf ~has_complete_spec ~has_valid_sources ~has_valid_hw =
  if not has_valid_sources then raise (Hol_error "Node failed primary-source validity check")
  else if not has_valid_hw then raise (Hol_error "Node failed hardware-dependency validity check")
  else
    let th_leaf_spec = prove_bool_imp is_leaf has_complete_spec in
    let th_body = conj th_leaf_spec (conj truth truth) in
    let th =
      eq_mp
        (sym
           (unfold_def4 node_audit_def (bool_to_hol is_leaf)
              (bool_to_hol has_complete_spec) t_tm t_tm))
        th_body
    in
    assert_closed_theorem "node_audit_cert" th

let prove_claim_substantiation_cert ~has_src1 ~corroborated ~has_src2 =
  if not has_src1 then raise (Hol_error "Claim lacks >=1 valid primary source")
  else
    let th_corr_s2 = prove_bool_imp corroborated has_src2 in
    let th_body = conj truth th_corr_s2 in
    let th =
      eq_mp
        (sym
           (unfold_def3 substantiated_def t_tm (bool_to_hol corroborated)
              (bool_to_hol has_src2)))
        th_body
    in
    assert_closed_theorem "claim_substantiation_cert" th

let prove_dag_edge_cert ~endpoints_valid ~rank_strict =
  if not endpoints_valid then raise (Hol_error "Edge endpoints out of corpus node range")
  else if not rank_strict then
    raise (Hol_error "Edge violates strict topological ranking (possible cycle!)")
  else
    let th_body = conj truth truth in
    let th = eq_mp (sym (unfold_def2 dag_edge_def t_tm t_tm)) th_body in
    assert_closed_theorem "dag_edge_cert" th

let prove_greenfield_edge_cert ~src_in_lineage ~dst_in_lineage =
  let th_imp = prove_bool_imp dst_in_lineage src_in_lineage in
  let th =
    eq_mp
      (sym
         (unfold_def2 greenfield_edge_closed_def (bool_to_hol src_in_lineage)
            (bool_to_hol dst_in_lineage)))
      th_imp
  in
  assert_closed_theorem "greenfield_edge_cert" th

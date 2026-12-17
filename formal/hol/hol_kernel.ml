(* SPDX-License-Identifier: Apache-2.0 *)
(* Kernel Hardening Atlas: LCF-Style Higher-Order Logic (HOL) Trusted Kernel
   Sound implementation of John Harrison's HOL Light 10-rule primitive kernel.
   Zero Obj.magic, zero arbitrary axioms, strict capture-avoiding substitution. *)

type hol_type =
  | Tyvar of string
  | Tyapp of string * hol_type list

type term =
  | Var of string * hol_type
  | Const of string * hol_type
  | Comb of term * term
  | Abs of term * term

type thm = Sequent of term list * term

exception Hol_error of string

let fail msg = raise (Hol_error msg)

let inferences = ref 0
let bump () = incr inferences
let inference_count () = !inferences

(* --- Type signature & utilities --- *)

let the_type_constants : (string * int) list ref =
  ref [ ("bool", 0); ("fun", 2) ]

let bool_ty = Tyapp ("bool", [])
let mk_fun_ty a b = Tyapp ("fun", [ a; b ])

let get_type_arity name =
  try List.assoc name !the_type_constants
  with Not_found -> fail ("Unknown type constructor: " ^ name)

let new_type (name, arity) =
  if arity < 0 then fail ("Negative type arity for: " ^ name)
  else if List.mem_assoc name !the_type_constants then
    fail ("Type constructor already declared: " ^ name)
  else
    the_type_constants := (name, arity) :: !the_type_constants

let mk_type (op, args) =
  let arity = get_type_arity op in
  if List.length args <> arity then
    fail ("Type arity mismatch for " ^ op)
  else
    Tyapp (op, args)

let dest_type = function
  | Tyapp (s, args) -> (s, args)
  | Tyvar _ -> fail "dest_type: type variable"

let rec tyvars = function
  | Tyvar _ as tv -> [ tv ]
  | Tyapp (_, args) ->
      List.fold_left
        (fun acc ty ->
          List.fold_left
            (fun a v -> if List.mem v a then a else v :: a)
            acc (tyvars ty))
        [] args

let rec type_subst i ty =
  match ty with
  | Tyvar _ -> (
      match List.find_opt (fun (_, v) -> v = ty) i with
      | Some (t, _) -> t
      | None -> ty)
  | Tyapp (op, args) ->
      let args' = List.map (type_subst i) args in
      Tyapp (op, args')

(* --- Constant signature --- *)

let aty = Tyvar "A"

let the_term_constants : (string * hol_type) list ref =
  ref [ ("=", mk_fun_ty aty (mk_fun_ty aty bool_ty)) ]

let constants () = !the_term_constants

let get_const_type name =
  try List.assoc name !the_term_constants
  with Not_found -> fail ("Unknown constant: " ^ name)

let new_constant (name, ty) =
  if List.mem_assoc name !the_term_constants then
    fail ("Constant already declared: " ^ name)
  else
    the_term_constants := (name, ty) :: !the_term_constants

(* --- Well-typed term operations --- *)

let rec type_of = function
  | Var (_, ty) -> ty
  | Const (_, ty) -> ty
  | Comb (s, _) -> (
      match type_of s with
      | Tyapp ("fun", [ _; rty ]) -> rty
      | _ -> fail "type_of: ill-typed application")
  | Abs (Var (_, vty), body) -> mk_fun_ty vty (type_of body)
  | Abs _ -> fail "type_of: non-variable binder"

let mk_var (name, ty) = Var (name, ty)

let mk_const (name, theta) =
  let uty = get_const_type name in
  Const (name, type_subst theta uty)

let mk_comb (f, x) =
  match type_of f with
  | Tyapp ("fun", [ dom; _ ]) when dom = type_of x -> Comb (f, x)
  | _ -> fail "mk_comb: argument type does not match function domain"

let mk_abs (v, body) =
  match v with
  | Var _ -> Abs (v, body)
  | _ -> fail "mk_abs: binder must be a variable"

let mk_eq (l, r) =
  let lty = type_of l in
  if lty <> type_of r then fail "mk_eq: mismatched operand types"
  else
    let eqc = Const ("=", mk_fun_ty lty (mk_fun_ty lty bool_ty)) in
    Comb (Comb (eqc, l), r)

let dest_var = function
  | Var (n, ty) -> (n, ty)
  | _ -> fail "dest_var: not a variable"

let dest_const = function
  | Const (n, ty) -> (n, ty)
  | _ -> fail "dest_const: not a constant"

let dest_comb = function
  | Comb (f, x) -> (f, x)
  | _ -> fail "dest_comb: not a combination"

let dest_abs = function
  | Abs (v, b) -> (v, b)
  | _ -> fail "dest_abs: not an abstraction"

let is_var = function Var _ -> true | _ -> false
let is_const = function Const _ -> true | _ -> false
let is_comb = function Comb _ -> true | _ -> false
let is_abs = function Abs _ -> true | _ -> false

(* --- Free variables, alpha-equivalence, and capture-avoiding substitution --- *)

let rec frees = function
  | Var _ as v -> [ v ]
  | Const _ -> []
  | Comb (f, x) ->
      let ff = frees f in
      List.fold_left (fun acc v -> if List.mem v acc then acc else v :: acc) ff (frees x)
  | Abs (v, b) -> List.filter (fun u -> u <> v) (frees b)

let rec vfree_in v = function
  | Var _ as u -> u = v
  | Const _ -> false
  | Comb (f, x) -> vfree_in v f || vfree_in v x
  | Abs (u, b) -> if u = v then false else vfree_in v b

let rec ordav env x1 x2 =
  match env with
  | [] -> x1 = x2
  | (t1, t2) :: rest ->
      if x1 = t1 then x2 = t2
      else if x2 = t2 then false
      else ordav rest x1 x2

let rec alpha_eq env tm1 tm2 =
  if tm1 == tm2 && env = [] then true
  else
    match (tm1, tm2) with
    | Var _, Var _ -> ordav env tm1 tm2
    | Const (n1, ty1), Const (n2, ty2) -> n1 = n2 && ty1 = ty2
    | Comb (f1, x1), Comb (f2, x2) ->
        alpha_eq env f1 f2 && alpha_eq env x1 x2
    | Abs (Var (_, ty1) as v1, b1), Abs (Var (_, ty2) as v2, b2) ->
        ty1 = ty2 && alpha_eq ((v1, v2) :: env) b1 b2
    | _ -> false

let aconv tm1 tm2 = alpha_eq [] tm1 tm2

let rec variant avoid = function
  | Var (name, ty) as v ->
      if List.exists (vfree_in v) avoid then variant avoid (Var (name ^ "'", ty))
      else v
  | _ -> fail "variant: expected variable"

let rec vsubst_raw ilist tm =
  if ilist = [] then tm
  else
    match tm with
    | Var _ -> (
        match List.find_opt (fun (_, x) -> x = tm) ilist with
        | Some (t, _) -> t
        | None -> tm)
    | Const _ -> tm
    | Comb (f, x) -> Comb (vsubst_raw ilist f, vsubst_raw ilist x)
    | Abs (v, b) ->
        let ilist' = List.filter (fun (_, x) -> x <> v) ilist in
        if ilist' = [] then tm
        else
          let will_capture =
            List.exists (fun (t, x) -> vfree_in v t && vfree_in x b) ilist'
          in
          if will_capture then
            let avoid =
              b :: List.map fst ilist'
            in
            let v' = variant avoid v in
            Abs (v', vsubst_raw ((v', v) :: ilist') b)
          else
            Abs (v, vsubst_raw ilist' b)

let vsubst ilist tm =
  List.iter
    (fun (t, x) ->
      match x with
      | Var (_, xty) ->
          if type_of t <> xty then
            fail "vsubst: replacement term type does not match variable type"
      | _ -> fail "vsubst: substitution target must be a variable")
    ilist;
  vsubst_raw ilist tm

let rec inst_term_env env tyin tm =
  match tm with
  | Var (n, ty) ->
      let ty' = type_subst tyin ty in
      let tm' = Var (n, ty') in
      (match List.find_opt (fun (_, v) -> v = tm) env with
      | Some (v_img, _) ->
          if v_img = tm' then tm'
          else fail "inst_term: internal variable clash"
      | None -> tm')
  | Const (n, ty) -> Const (n, type_subst tyin ty)
  | Comb (f, x) ->
      Comb (inst_term_env env tyin f, inst_term_env env tyin x)
  | Abs (Var (n, ty) as v, b) ->
      let v' = Var (n, type_subst tyin ty) in
      let clash =
        List.exists
          (fun fv ->
            fv <> v &&
            match fv with
            | Var (fn, fty) -> Var (fn, type_subst tyin fty) = v'
            | _ -> false)
          (frees b)
      in
      if clash then
        let bv = variant (b :: frees b) v in
        let b_renamed = vsubst_raw [ (bv, v) ] b in
        inst_term_env env tyin (Abs (bv, b_renamed))
      else
        Abs (v', inst_term_env ((v', v) :: env) tyin b)
  | Abs _ -> fail "inst_term: malformed abstraction"

let inst_term tyin tm =
  if tyin = [] then tm else inst_term_env [] tyin tm

let rec type_vars_in_term = function
  | Var (_, ty) | Const (_, ty) -> tyvars ty
  | Comb (f, x) ->
      let tf = type_vars_in_term f in
      List.fold_left (fun a v -> if List.mem v a then a else v :: a) tf (type_vars_in_term x)
  | Abs (v, b) ->
      let tv = type_vars_in_term v in
      List.fold_left (fun a u -> if List.mem u a then a else u :: a) tv (type_vars_in_term b)

(* --- Pretty printing --- *)

let rec string_of_type = function
  | Tyvar s -> "'" ^ s
  | Tyapp ("fun", [ a; b ]) ->
      "(" ^ string_of_type a ^ " -> " ^ string_of_type b ^ ")"
  | Tyapp (s, []) -> s
  | Tyapp (s, args) ->
      "(" ^ String.concat ", " (List.map string_of_type args) ^ ") " ^ s

let rec string_of_term = function
  | Var (n, _) -> n
  | Const (n, _) -> n
  | Comb (Comb (Const ("=", _), l), r) ->
      "(" ^ string_of_term l ^ " = " ^ string_of_term r ^ ")"
  | Comb (f, x) -> "(" ^ string_of_term f ^ " " ^ string_of_term x ^ ")"
  | Abs (Var (n, ty), b) ->
      "(\\" ^ n ^ ":" ^ string_of_type ty ^ ". " ^ string_of_term b ^ ")"
  | Abs _ -> "<malformed-abs>"

(* --- Hypothesis set helpers (modulo alpha-equivalence) --- *)

let mem_aconv t ts = List.exists (aconv t) ts

let union_hyps h1 h2 =
  List.fold_left (fun acc t -> if mem_aconv t acc then acc else acc @ [ t ]) h1 h2

let remove_hyp t hs = List.filter (fun h -> not (aconv h t)) hs

(* --- Theorem destructors --- *)

let dest_thm (Sequent (asl, c)) = (asl, c)
let hyp (Sequent (asl, _)) = asl
let concl (Sequent (_, c)) = c

let string_of_thm (Sequent (asl, c)) =
  let hs = String.concat ", " (List.map string_of_term asl) in
  hs ^ " |- " ^ string_of_term c

(* --- The 10 Primitive HOL Inference Rules --- *)

let refl tm =
  bump ();
  Sequent ([], mk_eq (tm, tm))

let trans (Sequent (asl1, c1)) (Sequent (asl2, c2)) =
  match (c1, c2) with
  | Comb (Comb (Const ("=", _), s), t1), Comb (Comb (Const ("=", _), t2), u) ->
      if aconv t1 t2 then (
        bump ();
        Sequent (union_hyps asl1 asl2, mk_eq (s, u)))
      else fail "TRANS: middle terms are not alpha-equivalent"
  | _ -> fail "TRANS: both theorems must be equations"

let mk_comb_rule (Sequent (asl1, c1)) (Sequent (asl2, c2)) =
  match (c1, c2) with
  | Comb (Comb (Const ("=", _), f), g), Comb (Comb (Const ("=", _), x), y) ->
      let lhs = mk_comb (f, x) in
      let rhs = mk_comb (g, y) in
      bump ();
      Sequent (union_hyps asl1 asl2, mk_eq (lhs, rhs))
  | _ -> fail "MK_COMB: both theorems must be equations"

let abs_rule v (Sequent (asl, c)) =
  match (v, c) with
  | Var _, Comb (Comb (Const ("=", _), l), r) ->
      if List.exists (vfree_in v) asl then
        fail "ABS: bound variable occurs free in assumptions"
      else (
        bump ();
        Sequent (asl, mk_eq (Abs (v, l), Abs (v, r))))
  | _ -> fail "ABS: requires variable binder and equation theorem"

let beta tm =
  match tm with
  | Comb (Abs (v, body), arg) when v = arg ->
      bump ();
      Sequent ([], mk_eq (tm, body))
  | _ -> fail "BETA: expected redex of the form (\\x. t) x"

let assume tm =
  if type_of tm <> bool_ty then fail "ASSUME: term must have type bool"
  else (
    bump ();
    Sequent ([ tm ], tm))

let eq_mp (Sequent (asl1, c1)) (Sequent (asl2, c2)) =
  match c1 with
  | Comb (Comb (Const ("=", _), p), q) ->
      if aconv p c2 then (
        bump ();
        Sequent (union_hyps asl1 asl2, q))
      else fail "EQ_MP: LHS of equality does not match theorem conclusion"
  | _ -> fail "EQ_MP: first theorem must be an equation"

let deduct_antisym_rule (Sequent (asl1, p)) (Sequent (asl2, q)) =
  bump ();
  let asl = union_hyps (remove_hyp q asl1) (remove_hyp p asl2) in
  Sequent (asl, mk_eq (p, q))

let inst_type theta (Sequent (asl, c)) =
  bump ();
  let asl' =
    List.fold_left
      (fun acc h ->
        let h' = inst_term theta h in
        if mem_aconv h' acc then acc else acc @ [ h' ])
      [] asl
  in
  Sequent (asl', inst_term theta c)

let inst theta (Sequent (asl, c)) =
  bump ();
  let asl' =
    List.fold_left
      (fun acc h ->
        let h' = vsubst theta h in
        if mem_aconv h' acc then acc else acc @ [ h' ])
      [] asl
  in
  Sequent (asl', vsubst theta c)

(* --- Conservative Definitional Extension --- *)

let the_definitions : (string * thm) list ref = ref []

let new_basic_definition tm =
  match tm with
  | Comb (Comb (Const ("=", _), Var (cname, cty)), rhs) ->
      if List.mem_assoc cname !the_term_constants then
        fail ("new_basic_definition: constant already exists: " ^ cname)
      else if frees rhs <> [] then
        fail ("new_basic_definition: RHS contains free variables in " ^ cname)
      else
        let c_tvs = tyvars cty in
        let r_tvs = type_vars_in_term rhs in
        if not (List.for_all (fun tv -> List.mem tv c_tvs) r_tvs) then
          fail ("new_basic_definition: RHS has type variable absent from LHS in " ^ cname)
        else (
          new_constant (cname, cty);
          let c = Const (cname, cty) in
          bump ();
          let th = Sequent ([], mk_eq (c, rhs)) in
          the_definitions := (cname, th) :: !the_definitions;
          th)
  | _ -> fail "new_basic_definition: expected equation `var = closed_rhs`"

(* Build separately with the same OCaml compiler that produced the trusted
   implementation files. Cmt_format unmarshals binary data, so never use this
   helper on artifacts from an untrusted source. *)
open Asttypes
open Typedtree
open Printf

let require ok = if not ok then invalid_arg "unsupported capture"
let lower = function 'a' .. 'z' -> true | _ -> false
let upper = function 'A' .. 'Z' -> true | _ -> false
let valid is_module name =
  let allowed = function
    | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' -> true
    | '\'' -> not is_module
    | _ -> false
  in
  String.length name > 0 && String.length name <= 128 &&
  (if is_module then upper else lower) name.[0] && String.for_all allowed name

let unique table key =
  require (not (Hashtbl.mem table key));
  Hashtbl.add table key ()

(* The exported line must belong to the same source as the unit digest.
   Do not attribute synthetic or redirected locations to that source. *)
let source_lines source =
  let last = ref 1 in
  fun loc ->
    let start = loc.Location.loc_start in
    require (not loc.loc_ghost && start.pos_fname = source &&
             start.pos_lnum >= !last && start.pos_lnum <= 10_000_000);
    last := start.pos_lnum;
    !last

let primitive path typ =
  match Types.get_desc typ with
  | Tconstr (p, [], _) -> Path.same p path
  | _ -> false

let unit_type = primitive Predef.path_unit
let scalar t = unit_type t || primitive Predef.path_int t
let arrow t = match Types.get_desc t with Tarrow _ -> true | _ -> false

let unit_pattern p =
  match p.pat_desc with
  | Tpat_construct (_, ctor, [], None) -> ctor.cstr_name = "()" && unit_type p.pat_type
  | _ -> false

let parameter p =
  p.fp_arg_label = Nolabel &&
  match p.fp_kind with
  | Tparam_pat pat when scalar pat.pat_type ->
      (match pat.pat_desc with
       | Tpat_var (id, _, _)
       (* The compiler represents (x : int) as a constrained wildcard alias. *)
       | Tpat_alias ({pat_desc = Tpat_any; _}, id, _, _, _) -> Ident.same id p.fp_param
       | Tpat_any -> true
       | _ -> unit_pattern pat)
  | _ -> false

let atom params e =
  match e.exp_desc with
  | Texp_constant (Const_int _) -> true
  | Texp_construct (_, ctor, []) -> ctor.cstr_name = "()" && unit_type e.exp_type
  | Texp_ident (Path.Pident id, _, _) ->
      List.exists (fun p -> Ident.same p.fp_param id) params
  | _ -> false

(* Only admit compiler identities. An unqualified path from an open may
   resolve to a persistent unit, while a parameter can hide a local function. *)
let resolve cmt locals callee =
  match callee.exp_desc with
  | Texp_ident (Path.Pident id, _, _) when not (Ident.persistent id) ->
      (match Ident.find_same id locals with
       | name -> Some (cmt.Cmt_format.cmt_modname, name)
       | exception Not_found -> None)
  | Texp_ident (Path.Pdot (Path.Pident id, name), _, {val_kind = Val_reg; _})
      when Ident.persistent id && valid true (Ident.name id) && valid false name ->
      Some (Ident.name id, name)
  | _ -> None

let gap reason = sprintf {|{"kind":"gap","reason":"%s"}|} reason

let argument_gap params = function
  | _, Omitted () -> Some "partial_application"
  | Nolabel, Arg a when atom params a -> None
  | _, Arg {exp_desc = Texp_function _ | Texp_lazy _; _} -> Some "deferred_argument"
  | _, Arg ({exp_desc = Texp_apply _; _} as a) when arrow a.exp_type ->
      Some "partial_application"
  | _, Arg a when arrow a.exp_type -> Some "higher_order"
  | Nolabel, Arg _ -> Some "deferred_argument"
  | _ -> Some "unsupported_body"

let call line cmt locals loc callee args =
  match resolve cmt locals callee with
  | None -> gap "unresolved_call"
  | Some (owner, name) ->
      match List.assoc_opt owner cmt.cmt_imports with
      | Some (Some digest) ->
          sprintf
            {|{"kind":"call","module":"%s","name":"%s","arguments":%d,"interface_digest":"%s","line":%d}|}
            owner name (List.length args) (Digest.to_hex digest) (line loc)
      | _ -> gap "unresolved_call"

let body line cmt locals params e =
  match e.exp_desc with
  | _ when atom params e -> {|{"kind":"pure"}|}
  | Texp_ifthenelse _ | Texp_match _ | Texp_try _ | Texp_for _ | Texp_while _ ->
      gap "control_flow"
  | Texp_ident _ when arrow e.exp_type -> gap "higher_order"
  | Texp_apply _ when arrow e.exp_type -> gap "partial_application"
  | Texp_apply (callee, args) when args <> [] && List.length args <= 64 ->
      (match List.find_map (argument_gap params) args with
       | Some reason -> gap reason
       | None -> call line cmt locals e.exp_loc callee args)
  | _ -> gap "unsupported_body"

(* Every printed string is either a fixed constant, a hex digest or a
   validated ASCII identifier. No source text or paths enter the JSON. *)
let binding name arity definition result =
  sprintf {|{"name":"%s","arity":%d,"line":%d,"body":%s}|}
    name arity definition result

let functions cmt entry remaining items =
  let line = source_lines (Option.get cmt.Cmt_format.cmt_sourcefile) in
  let names = Hashtbl.create 32 and locals = ref Ident.empty in
  let results = ref [] and initialized = ref false in
  let add result =
    decr remaining;
    require (!remaining >= 0);
    results := result :: !results
  in
  let init loc expr =
    require (entry && unit_type expr.exp_type);
    let definition = line loc in
    initialized := true;
    add (binding "@init" 0 definition (body line cmt !locals [] expr))
  in
  let register b =
    match b.vb_pat.pat_desc, b.vb_expr.exp_desc with
    | Tpat_var (id, name, _), Texp_function (params, impl) ->
        require (valid false name.txt);
        unique names name.txt;
        locals := Ident.add id name.txt !locals;
        name.txt, b.vb_loc, params, impl
    | _ -> invalid_arg "unsupported declaration"
  in
  let emit (name, loc, params, impl) =
    let definition = line loc in
    let arity = List.length params + (match impl with Tfunction_cases _ -> 1 | _ -> 0) in
    require (arity >= 1 && arity <= 64);
    let result =
      match impl with
      | Tfunction_body e when List.for_all parameter params && scalar e.exp_type ->
          body line cmt !locals params e
      | _ -> gap "unsupported_binding"
    in
    add (binding name arity definition result)
  in
  List.iter (fun item ->
    require (not !initialized);
    match item.str_desc with
    | Tstr_value (Nonrecursive, [b]) when unit_pattern b.vb_pat -> init b.vb_loc b.vb_expr
    | Tstr_eval (expr, _) -> init item.str_loc expr
    | Tstr_value (_, group) -> List.iter emit (List.map register group)
    | Tstr_open {open_expr = {mod_desc = Tmod_ident (Path.Pident id, _); _};
                 open_bound_items = []; _} when Ident.persistent id -> ()
    | _ -> invalid_arg "unsupported top-level item"
  ) items;
  require (entry = !initialized && !results <> []);
  String.concat "," (List.rev !results)

(* A unit can depend on an interface without calling any of its functions.
   Check every recorded CRC, including the unit's own and unused opens.
   A weak import without a CRC cannot establish a call edge. *)
let check_import interfaces = function
  | _, None -> ()
  | name, Some digest ->
      match Hashtbl.find_opt interfaces name with
      | None -> Hashtbl.add interfaces name digest
      | Some expected -> require (Digest.equal expected digest)

let capture modules interfaces remaining index file =
  match Cmt_format.read file with
  | Some head, Some ({cmt_annots = Implementation s;
                      cmt_source_digest = Some source;
                      cmt_interface_digest = Some digest; _} as cmt) ->
      let name = cmt.cmt_modname and entry = index = 0 in
      require (valid true name && head.cmi_name = name && (entry = (name = "Main")));
      require (List.assoc name cmt.cmt_imports = Some digest &&
               List.assoc name head.cmi_crcs = Some digest);
      unique modules name;
      List.iter (check_import interfaces) cmt.cmt_imports;
      sprintf
        {|{"module":"%s","source_digest":"%s","interface_digest":"%s","entry":%b,"functions":[%s]}|}
        name (Digest.to_hex source) (Digest.to_hex digest) entry
        (functions cmt entry remaining s.str_items)
  | _ -> invalid_arg "full implementation with embedded interface required"

let () =
  try
    require (Sys.ocaml_version = "5.4.0" || Sys.ocaml_version = "5.4.1");
    let files = List.tl (Array.to_list Sys.argv) in
    require (List.length files >= 2 && List.length files <= 256);
    let total = ref 0 in
    List.iter (fun file ->
      require (Filename.check_suffix file ".cmt");
      let size = In_channel.with_open_bin file In_channel.length in
      require (size > 0L && size <= 33_554_432L);
      total := !total + Int64.to_int size;
      require (!total <= 134_217_728)
    ) files;
    let names = Hashtbl.create 32 and interfaces = Hashtbl.create 64 in
    let modules = List.mapi (capture names interfaces (ref 20_000)) files in
    printf {|{"format":"depreach.ocaml.calls","schema_version":1,"ocaml_version":"%s","modules":[%s]}|}
      Sys.ocaml_version (String.concat "," modules);
    print_newline ()
  with _ ->
    prerr_endline "OCaml capture requires supported trusted implementation files, starting with Main.";
    exit 1

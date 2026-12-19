//! Odoo models and the search domain their `_search` override receives.
//!
//! A class is an Odoo model when one of its bases is the ORM's `Model` or `AbstractModel` as its module imports it:
//! `models.Model` / `models.AbstractModel` after `from odoo import models`, `odoo.models.Model` after `import odoo`, or
//! `Model` / `AbstractModel` imported from `odoo.models`.  A class of the same name from anywhere else is not one.
//!
//! The `domain` parameter of a model's `_search` override is the domain a caller searches with: the model's public
//! search methods (`search`, `search_count`, `search_read`, ...) hand it theirs, and so does a search on another
//! model whose domain follows a relational field to this one.  Over JSON-RPC (`/web/dataset/call_kw/<model>/<method>`)
//! any signed-in internal user chooses it, so the parameter is attacker input, labelled `odoo-rpc`.
//!
//! The entry also names the model (its `_name`, else the model it extends through `_inherit`) and, when the override
//! rewrites the domain with a local callback passed to `map_conditions` that compares the condition's `field_expr`
//! with a literal (`if cond.field_expr != 'current_terms_id': return cond`), that field.
//!
//! A controller method decorated with Odoo's `route` (`@http.route(...)` after `from odoo import http`, `@route(...)`
//! after `from odoo.http import route`) is an HTTP entry: Odoo calls it with the request's parameters as its
//! arguments, the query and form parameters of an `http` route (the default `type`) or the `params` of a JSON-RPC
//! call to a `jsonrpc` route, and its `**kw` collects those the handler does not name.  The entry keeps what the
//! decorator declares (paths, `type`, `auth`, `methods`, `csrf`).

use std::collections::HashMap;

use super::astutil::{child, children, const_str, dotted_name, fstr, function_params, keyword, param_default, str_list, walk};
use super::frameworks::{path_params, AuthInfo, EntryInfo, InputInfo, OdooInfo, OdooRoute, ParamInfo, RouteInfo};
use super::sources::location_of_kind;
use super::index::{ClassInfo, FuncInfo, SemIndex};
use crate::ast_parser::AstNode;

/// The ORM classes an Odoo model derives from.
const MODEL_CLASSES: [&str; 2] = ["Model", "AbstractModel"];
/// The method whose domain parameter is a source, and that parameter.
pub const SEARCH_METHOD: &str = "_search";
pub const DOMAIN_PARAM: &str = "domain";
/// The `Domain` method that rewrites each condition of a domain with a callback.
pub const MAP_CONDITIONS: &str = "map_conditions";

/// Is `base` (a base class as written in a module whose imports are `imports`) the ORM's `Model` or `AbstractModel`?
pub fn is_model_base(imports: &HashMap<String, String>, base: &str) -> bool {
    let (head, tail) = match base.split_once('.') {
        Some((h, t)) => (h, Some(t)),
        None => (base, None),
    };
    let imported = match imports.get(head) {
        Some(m) => m,
        None => return false,
    };
    let full = match tail {
        Some(t) => format!("{}.{}", imported, t),
        None => imported.clone(),
    };
    match full.rsplit_once('.') {
        Some((module, class)) => module == "odoo.models" && MODEL_CLASSES.contains(&class),
        None => false,
    }
}

/// Is `class` an Odoo model (see the module documentation)?
pub fn is_model_class(imports: &HashMap<String, String>, class: &ClassInfo) -> bool {
    class.bases.iter().any(|b| is_model_base(imports, b))
}

/// The model a class defines: its `_name`, else the model it extends (`_inherit`, a string or the first of a list).
pub fn model_name(class: &AstNode) -> Option<String> {
    let mut name: Option<String> = None;
    let mut inherit: Option<String> = None;
    for stmt in children(class, "body") {
        if stmt.node_type != "Assign" {
            continue;
        }
        let value = match child(stmt, "value") {
            Some(v) => v,
            None => continue,
        };
        for target in children(stmt, "targets") {
            match fstr(target, "id") {
                Some("_name") => name = const_str(value).map(|s| s.to_string()).or(name.take()),
                Some("_inherit") => {
                    let first = match value.node_type.as_str() {
                        "List" | "Tuple" => children(value, "elts").first().and_then(const_str),
                        _ => const_str(value),
                    };
                    inherit = first.map(|s| s.to_string()).or(inherit.take());
                }
                _ => {}
            }
        }
    }
    name.or(inherit)
}

/// The function defined with `name` in `func`'s own body (a nested `def`, also inside its `if`/`try` blocks, never one
/// of a nested definition).
pub fn local_def<'a>(func: &'a AstNode, name: &str) -> Option<&'a AstNode> {
    let mut found: Option<&'a AstNode> = None;
    walk(func, &mut |n| {
        if std::ptr::eq(n, func) {
            return true;
        }
        if matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef") {
            if found.is_none() && fstr(n, "name") == Some(name) {
                found = Some(n);
            }
            return false;
        }
        !matches!(n.node_type.as_str(), "ClassDef" | "Lambda")
    });
    found
}

/// `(callback name, receiver)` of a call `<receiver>.map_conditions(<callback>)` whose one argument names a function.
pub fn map_conditions_callback(call: &AstNode) -> Option<(&str, &AstNode)> {
    let func = child(call, "func").filter(|f| f.node_type == "Attribute")?;
    if fstr(func, "attr") != Some(MAP_CONDITIONS) {
        return None;
    }
    let args = children(call, "args");
    if args.len() != 1 || !children(call, "keywords").is_empty() || args[0].node_type != "Name" {
        return None;
    }
    Some((fstr(&args[0], "id")?, child(func, "value")?))
}

/// The field a `map_conditions` callback compares: the string literal its first parameter's `field_expr` is compared
/// with (`if cond.field_expr != 'current_terms_id':`).
pub fn compared_field(callback: &AstNode) -> Option<String> {
    let param = function_params(callback).first().map(|(n, _)| n.to_string())?;
    let mut found: Option<(isize, isize, String)> = None;
    walk(callback, &mut |n| {
        if n.node_type == "Compare" {
            let ops = children(n, "ops");
            let comparators = children(n, "comparators");
            let is_field_expr = child(n, "left").map_or(false, |l| {
                l.node_type == "Attribute"
                    && fstr(l, "attr") == Some("field_expr")
                    && child(l, "value").map_or(false, |v| v.node_type == "Name" && fstr(v, "id") == Some(param.as_str()))
            });
            if is_field_expr && ops.len() == 1 && matches!(ops[0].node_type.as_str(), "NotEq" | "Eq") && comparators.len() == 1 {
                if let Some(text) = const_str(&comparators[0]) {
                    let key = (n.lineno, n.col_offset);
                    if found.as_ref().map_or(true, |(l, c, _)| key < (*l, *c)) {
                        found = Some((key.0, key.1, text.to_string()));
                    }
                }
            }
        }
        true
    });
    found.map(|(_, _, f)| f)
}

/// The field compared by the first `map_conditions` callback `func` defines and passes (see [`compared_field`]).
fn callback_field(func: &AstNode) -> Option<String> {
    let mut calls: Vec<&AstNode> = Vec::new();
    walk(func, &mut |n| {
        if n.node_type == "Call" {
            calls.push(n);
        }
        std::ptr::eq(n, func) || !matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef" | "Lambda")
    });
    super::astutil::sort_by_position(&mut calls);
    calls
        .into_iter()
        .filter_map(map_conditions_callback)
        .find_map(|(name, _)| local_def(func, name).and_then(compared_field))
}

/// The entry of an Odoo model's `_search` override: its `domain` parameter is what the caller of a search chose.
pub fn search_entry(sem: &SemIndex, file_idx: usize, func: &FuncInfo) -> Option<EntryInfo> {
    if func.name != SEARCH_METHOD || func.parent.is_some() {
        return None;
    }
    let file = sem.index(file_idx);
    let class = &file.classes[func.class?];
    // a method of the class itself (not of a class nested in a function)
    if func.qualname != format!("{}.{}", class.qualname, func.name) {
        return None;
    }
    let facts = file.facts();
    if !is_model_class(&facts.imports, class) {
        return None;
    }
    if !function_params(func.node).iter().any(|(n, _)| *n == DOMAIN_PARAM) {
        return None;
    }
    let model = model_name(class.node);
    let mut info = EntryInfo::default();
    info.framework = Some("odoo");
    info.evidence.push(format!("Odoo model `{}` ({})", model.as_deref().unwrap_or(class.name), class.bases.join(", ")));
    info.evidence.push(format!("`{}` override: the domain of every search of the model", SEARCH_METHOD));
    info.is_entry = true;
    info.strong = true;
    // the web client's JSON-RPC (`/web/dataset/call_kw/<model>/<method>`) serves only signed-in users
    info.auth = AuthInfo {
        required: Some(true),
        mechanisms: vec!["odoo-session".to_string()],
        evidence: vec!["model methods are called over JSON-RPC by signed-in users".to_string()],
    };
    info.params.insert(DOMAIN_PARAM.to_string(), ParamInfo { kind: "odoo-rpc", required: Some(true), default: None, wire_name: None });
    info.inputs.push(InputInfo { name: DOMAIN_PARAM.to_string(), location: "json", required: Some(true), default: None });
    info.seed_params.push(DOMAIN_PARAM.to_string());
    info.odoo = Some(OdooInfo { model, field: callback_field(func.node), method: SEARCH_METHOD });
    Some(info)
}

/// Odoo's route decorator, as a module's imports name it.
pub const ROUTE_DECORATOR: &str = "odoo.http.route";

/// Is `dec` a call of Odoo's route decorator (`http.route(...)` with `http` imported from `odoo`, `route(...)` imported
/// from `odoo.http`, `odoo.http.route(...)` after `import odoo`)?
pub fn is_route_call(imports: &HashMap<String, String>, dec: &AstNode) -> bool {
    if dec.node_type != "Call" {
        return false;
    }
    let name = match child(dec, "func").and_then(dotted_name) {
        Some(n) => n,
        None => return false,
    };
    let (head, tail) = match name.split_once('.') {
        Some((h, t)) => (h, Some(t)),
        None => (name.as_str(), None),
    };
    match (imports.get(head), tail) {
        (Some(module), Some(t)) => format!("{}.{}", module, t) == ROUTE_DECORATOR,
        (Some(module), None) => module == ROUTE_DECORATOR,
        _ => false,
    }
}

/// The paths a route decorator lists: its first argument, a string or a list of strings.
fn route_paths(call: &AstNode) -> Vec<String> {
    match children(call, "args").first() {
        Some(a) if matches!(a.node_type.as_str(), "List" | "Tuple") => {
            children(a, "elts").iter().filter_map(const_str).map(|s| s.to_string()).collect()
        }
        Some(a) => const_str(a).map(|s| vec![s.to_string()]).unwrap_or_default(),
        None => Vec::new(),
    }
}

fn const_bool(node: &AstNode) -> Option<bool> {
    if node.node_type != "Constant" {
        return None;
    }
    node.fields.get("value").and_then(|v| v.as_ref()).and_then(|v| v.as_bool())
}

/// The keys a handler reads off its `**kw` parameter: `kw.get('x')` / `kw.pop('x')` (optional) and `kw['x']`
/// (required), first read first.
fn kwarg_reads(func: &AstNode, kwarg: &str) -> Vec<(String, bool)> {
    let mut reads: Vec<(isize, isize, String, bool)> = Vec::new();
    walk(func, &mut |n| {
        let is_kwarg = |v: Option<&AstNode>| v.map_or(false, |v| v.node_type == "Name" && fstr(v, "id") == Some(kwarg));
        match n.node_type.as_str() {
            "Call" => {
                if let Some(f) = child(n, "func").filter(|f| f.node_type == "Attribute") {
                    if matches!(fstr(f, "attr"), Some("get") | Some("pop")) && is_kwarg(child(f, "value")) {
                        if let Some(key) = children(n, "args").first().and_then(const_str) {
                            reads.push((n.lineno, n.col_offset, key.to_string(), false));
                        }
                    }
                }
            }
            "Subscript" => {
                if is_kwarg(child(n, "value")) {
                    if let Some(key) = child(n, "slice").and_then(const_str) {
                        reads.push((n.lineno, n.col_offset, key.to_string(), true));
                    }
                }
            }
            _ => {}
        }
        // nested definitions have their own parameters
        std::ptr::eq(n, func) || !matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef" | "Lambda")
    });
    reads.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let mut out: Vec<(String, bool)> = Vec::new();
    for (_, _, key, required) in reads {
        match out.iter_mut().find(|(k, _)| *k == key) {
            Some(existing) => existing.1 |= required,
            None => out.push((key, required)),
        }
    }
    out
}

/// The entry of an Odoo controller route: a method of a class decorated with Odoo's route decorator (see the module
/// documentation).  Every parameter but `self` is the request's: a URL variable of the path (`<int:order_id>`), else
/// a query or form parameter of an `http` route (a query one when the route takes GET, the default, else a form one)
/// or a parameter of a `jsonrpc` call.
pub fn route_entry(sem: &SemIndex, file_idx: usize, func: &FuncInfo) -> Option<EntryInfo> {
    if func.class.is_none() || func.parent.is_some() {
        return None;
    }
    let file = sem.index(file_idx);
    let facts = file.facts();
    let dec = children(func.node, "decorator_list").iter().find(|d| is_route_call(&facts.imports, d))?;
    let paths = route_paths(dec);
    let kind = keyword(dec, "type").and_then(const_str).unwrap_or("http").to_string();
    let auth = keyword(dec, "auth").and_then(const_str).unwrap_or("user").to_string();
    let methods: Vec<String> = keyword(dec, "methods").map(str_list).unwrap_or_default()
        .into_iter().map(|m| m.to_uppercase()).collect();
    let csrf = keyword(dec, "csrf").and_then(const_bool);
    let mut url_vars: Vec<String> = Vec::new();
    for p in &paths {
        for v in path_params(p) {
            if !url_vars.contains(&v) {
                url_vars.push(v);
            }
        }
    }
    let takes_get = methods.is_empty() || methods.iter().any(|m| m == "GET");
    // `json` is the spelling of a JSON-RPC route before Odoo 19 named it `jsonrpc`
    let input_kind: &'static str = if kind == "jsonrpc" || kind == "json" {
        "http-json"
    } else if takes_get {
        "http-query"
    } else {
        "http-form"
    };
    let args = child(func.node, "args");
    let vararg = args.and_then(|a| child(a, "vararg")).and_then(|v| fstr(v, "arg"));
    let kwarg = args.and_then(|a| child(a, "kwarg")).and_then(|v| fstr(v, "arg"));

    let mut info = EntryInfo::default();
    info.framework = Some("odoo");
    let text = super::spans::bounded(file.text(dec));
    info.evidence.push(format!("decorator @{}", text));
    info.evidence.push(format!("Odoo controller route (type={:?}, auth={:?})", kind, auth));
    info.is_entry = true;
    info.strong = true;
    let signed_in = matches!(auth.as_str(), "user" | "bearer");
    info.auth = AuthInfo {
        required: Some(signed_in),
        mechanisms: if signed_in { vec!["odoo-session".to_string()] } else { Vec::new() },
        evidence: vec![format!("auth={:?}", auth)],
    };
    for (i, (name, _arg)) in function_params(func.node).into_iter().enumerate() {
        if (i == 0 && matches!(name, "self" | "cls")) || Some(name) == vararg {
            continue;
        }
        let param_kind = if url_vars.iter().any(|v| v == name) { "http-path" } else { input_kind };
        if Some(name) == kwarg {
            info.params.insert(name.to_string(), ParamInfo { kind: param_kind, required: Some(false), default: None, wire_name: None });
            for (key, required) in kwarg_reads(func.node, name) {
                info.inputs.push(InputInfo { name: key, location: location_of_kind(input_kind), required: Some(required), default: None });
            }
        } else {
            let default = param_default(func.node, name).map(|d| super::spans::bounded(file.text(d).trim()));
            let required = Some(default.is_none());
            info.params.insert(name.to_string(), ParamInfo { kind: param_kind, required, default: default.clone(), wire_name: None });
            info.inputs.push(InputInfo { name: name.to_string(), location: location_of_kind(param_kind), required, default });
        }
        info.seed_params.push(name.to_string());
    }
    info.route = Some(RouteInfo { path: paths.first().cloned(), methods, decorator: Some(text), handler: func.qualname.clone() });
    info.route_paths = paths.clone();
    info.odoo_route = Some(OdooRoute { kind, auth, csrf, paths, kwarg: kwarg.map(|k| k.to_string()) });
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> AstNode {
        serde_json::from_str(json).expect("test AST")
    }

    fn imports(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(a, f)| (a.to_string(), f.to_string())).collect()
    }

    #[test]
    fn the_orm_bases_are_recognised_through_the_module_imports() {
        let from_odoo = imports(&[("models", "odoo.models")]);
        assert!(is_model_base(&from_odoo, "models.Model"));
        assert!(is_model_base(&from_odoo, "models.AbstractModel"));
        assert!(!is_model_base(&from_odoo, "models.TransientModel"));
        assert!(is_model_base(&imports(&[("odoo", "odoo")]), "odoo.models.Model"));
        assert!(is_model_base(&imports(&[("Model", "odoo.models.Model")]), "Model"));
        // the same names from anywhere else, or never imported, are not Odoo's
        assert!(!is_model_base(&imports(&[("models", "django.db.models")]), "models.Model"));
        assert!(!is_model_base(&imports(&[]), "models.Model"));
        assert!(!is_model_base(&imports(&[("Model", "app.base.Model")]), "Model"));
    }

    fn assign(target: &str, value: &str) -> String {
        format!(r#"{{"node_type":"Assign","lineno":2,"col_offset":4,"children":{{"targets":[{{"node_type":"Name","lineno":2,"col_offset":4,"fields":{{"id":"{}"}}}}],"value":[{}]}}}}"#,
                target, value)
    }

    fn constant(s: &str) -> String {
        format!(r#"{{"node_type":"Constant","lineno":2,"col_offset":12,"fields":{{"value":"{}"}}}}"#, s)
    }

    #[test]
    fn the_model_name_is_its_name_else_the_model_it_extends() {
        let class = |body: Vec<String>| parse(&format!(r#"{{"node_type":"ClassDef","lineno":1,"col_offset":0,"fields":{{"name":"C"}},"children":{{"body":[{}]}}}}"#, body.join(",")));
        assert_eq!(model_name(&class(vec![assign("_inherit", &constant("x.base")), assign("_name", &constant("x.plot"))])).as_deref(), Some("x.plot"));
        let list = format!(r#"{{"node_type":"List","lineno":2,"col_offset":12,"children":{{"elts":[{},{}]}}}}"#, constant("x.base"), constant("mail.thread"));
        assert_eq!(model_name(&class(vec![assign("_inherit", &list)])).as_deref(), Some("x.base"));
        assert_eq!(model_name(&class(vec![assign("_order", &constant("id"))])), None);
    }
}

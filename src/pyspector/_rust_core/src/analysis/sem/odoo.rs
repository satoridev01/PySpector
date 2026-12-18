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

use std::collections::HashMap;

use super::astutil::{child, children, const_str, fstr, function_params, walk};
use super::frameworks::{AuthInfo, EntryInfo, InputInfo, OdooInfo, ParamInfo};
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

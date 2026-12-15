//! The two halves of a mass-assignment sink: a model class the project declares, and the request body
//! written into it as one mapping (`User(**request.get_json())`, `Note.objects.create(**request.POST.dict())`).
//!
//! A *model class* is a class of the scanned project whose bases reach the declarative model base of an ORM the
//! supported frameworks use: Flask-SQLAlchemy's `db.Model` (or the `.Model` of a name bound to `SQLAlchemy(...)`),
//! Django's `models.Model`, or a SQLAlchemy declarative base (`Base = declarative_base()`,
//! `class Base(DeclarativeBase)`).  Bases are followed through the project's own classes (an abstract base,
//! a mixin chain) and through imports, a few levels deep.
//!
//! A *whole request mapping* is the request body as one mapping: `request.get_json()`, `request.json`,
//! `request.form` (`.to_dict()`), `request.POST` (`.dict()`), DRF's `request.data`, `json.loads(request.body)`,
//! Starlette's `await request.json()`, `... or {}` around one of them; read directly, through the one local the
//! handler last binds before the call, or as a FastAPI body parameter typed `dict`.  Named fields
//! (`User(name=data["name"])`), a nested object of the body (`request.json["user"]`) and validated copies
//! (`User(**schema.load(data))`, `User(**item.dict())`) are none of these: only a client that can name *any*
//! field the model declares is mass assignment.

use super::astutil::{child, children, dotted_name, fstr, function_params};
use super::frameworks::{module_candidates, resolve_view, Target, ViewRef};
use super::index::SemIndex;
use super::sources::access_of;
use crate::ast_parser::AstNode;

/// How many bases deep a class is followed to its ORM base.
const MAX_DEPTH: u8 = 4;

/// Is `callee` (a call's dotted name as written, `User` or `models.User`) a model class the project declares?
pub fn is_model_callee(sem: &SemIndex, file: usize, callee: &str) -> bool {
    if callee.is_empty() || file >= sem.files.len() {
        return false;
    }
    if let Some(cached) = sem.model_cache_get(file, callee) {
        return cached;
    }
    let found = class_target(sem, file, callee).map_or(false, |(f, c)| is_model_class(sem, f, c, 0));
    sem.model_cache_put(file, callee, found);
    found
}

/// The project class `name` (as written in `file`, possibly qualified by a module alias) refers to.
fn class_target(sem: &SemIndex, file: usize, name: &str) -> Option<(usize, usize)> {
    let facts = sem.index(file).facts();
    let (module, last) = match name.rsplit_once('.') {
        Some((m, n)) => (Some(m.to_string()), n),
        None => (None, name),
    };
    let view = ViewRef { module, name: last.to_string(), as_view: false };
    match resolve_view(sem, file, facts, &view) {
        Some(Target::Class { file, class }) => Some((file, class)),
        _ => None,
    }
}

fn is_model_class(sem: &SemIndex, file: usize, class: usize, depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let bases: Vec<String> = sem.index(file).classes[class].bases.clone();
    bases.iter().any(|b| is_model_base(sem, file, b, (file, class), depth))
}

/// Is the base `base` (as written in `file`) an ORM's declarative model base, or a project class that reaches one?
fn is_model_base(sem: &SemIndex, file: usize, base: &str, own: (usize, usize), depth: u8) -> bool {
    let facts = sem.index(file).facts();
    let last = base.rsplit('.').next().unwrap_or(base);
    let head = base.split('.').next().unwrap_or(base);
    if last == "Model" && base.contains('.') {
        // Flask-SQLAlchemy: `db.Model`, the model base of the `SQLAlchemy()` instance
        if head == "db" || bound_to_call(sem, file, head, "SQLAlchemy", 0) {
            return true;
        }
        // Django: `models.Model` of `from django.db import models`
        if facts.imports.get(head).map_or(false, |m| m == "django.db.models") {
            return true;
        }
    }
    if base == "Model" && facts.imports.get("Model").map_or(false, |m| m == "django.db.models.Model") {
        return true;
    }
    // SQLAlchemy 2: `class Base(DeclarativeBase)`
    if matches!(last, "DeclarativeBase" | "DeclarativeBaseNoMeta") {
        return true;
    }
    // SQLAlchemy: `Base = declarative_base()`
    if !base.contains('.') && bound_to_call(sem, file, base, "declarative_base", 0) {
        return true;
    }
    // a project class that is a model itself (an abstract base, a chain of mixins)
    match class_target(sem, file, base) {
        Some(target) if target != own => is_model_class(sem, target.0, target.1, depth + 1),
        _ => false,
    }
}

/// Is `name` a module-level variable of `file` (or of the module it is imported from) bound to a call of `callee`
/// (the last part of its dotted name: `SQLAlchemy`, `declarative_base`)?
fn bound_to_call(sem: &SemIndex, file: usize, name: &str, callee: &str, depth: u8) -> bool {
    if depth > 2 {
        return false;
    }
    let idx = sem.index(file);
    if let Some(root) = &idx.file.ast {
        for stmt in children(root, "body") {
            if stmt.node_type != "Assign" {
                continue;
            }
            let binds = children(stmt, "targets").iter().any(|t| t.node_type == "Name" && fstr(t, "id") == Some(name));
            if !binds {
                continue;
            }
            if let Some(value) = child(stmt, "value").filter(|v| v.node_type == "Call") {
                let called = child(value, "func").and_then(dotted_name).unwrap_or_default();
                if called.rsplit('.').next() == Some(callee) {
                    return true;
                }
            }
        }
    }
    // imported: `from .database import Base`, `from app.extensions import db`
    let full = match idx.facts().imports.get(name) {
        Some(f) => f.clone(),
        None => return false,
    };
    let (module, imported) = match full.rsplit_once('.') {
        Some((m, n)) => (if m.is_empty() { ".".to_string() } else { m.to_string() }, n.to_string()),
        None => return false,
    };
    module_candidates(sem, &module, file)
        .into_iter()
        .filter(|f| *f != file)
        .any(|f| bound_to_call(sem, f, &imported, callee, depth + 1))
}

// ---------------------------------------------------------------------------------------------
// whole request mappings
// ---------------------------------------------------------------------------------------------

/// Request attributes (after the request object) that hold the whole body as one mapping.
const WHOLE_BODY: &[&str] = &["json", "get_json", "form", "POST", "data"];
/// Raw bodies a mapping is decoded from (`json.loads(request.body)`).
const RAW_BODY: &[&str] = &["body", "data", "get_data"];
/// Methods that copy a body mapping into a plain dict (`request.form.to_dict()`, `request.POST.dict()`).
const COPY_METHODS: &[&str] = &["to_dict", "dict"];

/// Is `node` - the value of a `**` argument inside `func` at line `line` - the request body as one mapping?
/// `request_like` tells which identifiers hold the request object besides `request`/`req`.
pub fn whole_request_mapping(node: &AstNode, func: Option<&AstNode>, line: isize, request_like: &dyn Fn(&str) -> bool) -> bool {
    whole(node, func, line, request_like, true)
}

fn whole(node: &AstNode, func: Option<&AstNode>, line: isize, request_like: &dyn Fn(&str) -> bool, follow_name: bool) -> bool {
    match node.node_type.as_str() {
        "Await" => child(node, "value").map_or(false, |v| whole(v, func, line, request_like, follow_name)),
        // `request.get_json() or {}`
        "BoolOp" => children(node, "values").first().map_or(false, |v| whole(v, func, line, request_like, follow_name)),
        "Call" => {
            let called = child(node, "func").and_then(dotted_name).unwrap_or_default();
            if called == "json.loads" {
                return children(node, "args").first().map_or(false, |a| body_read(a, request_like, RAW_BODY));
            }
            body_read(node, request_like, WHOLE_BODY)
        }
        "Attribute" => body_read(node, request_like, WHOLE_BODY),
        "Name" if follow_name => {
            let name = match fstr(node, "id") {
                Some(n) => n,
                None => return false,
            };
            let func = match func {
                Some(f) => f,
                None => return false,
            };
            if dict_parameter(func, name) {
                return true;
            }
            last_binding(func, name, line).map_or(false, |value| whole(value, Some(func), line, request_like, false))
        }
        _ => false,
    }
}

/// `<request>.<attr>` (called or not, then optionally copied with `.to_dict()`/`.dict()`) with `attr` in `attrs` and
/// no key read off it.
fn body_read(node: &AstNode, request_like: &dyn Fn(&str) -> bool, attrs: &[&str]) -> bool {
    let acc = access_of(node);
    if acc.key.is_some() {
        return false;
    }
    let mut comps: Vec<&str> = acc.components.iter().map(|s| s.as_str()).collect();
    let base = match comps.first() {
        Some(b) => *b,
        None => return false,
    };
    let start = if base == "self" && comps.get(1) == Some(&"request") {
        2
    } else if matches!(base, "request" | "req") || request_like(base) {
        1
    } else {
        return false;
    };
    comps.drain(..start);
    if comps.len() == 2 && COPY_METHODS.contains(&comps[1]) && acc.is_call {
        comps.pop();
    }
    comps.len() == 1 && attrs.contains(&comps[0])
}

/// A parameter of `func` named `name` annotated `dict` / `Dict[...]`: FastAPI fills it with the whole JSON body.
fn dict_parameter(func: &AstNode, name: &str) -> bool {
    function_params(func).into_iter().any(|(n, arg)| {
        n == name
            && child(arg, "annotation").map_or(false, |a| {
                let base = if a.node_type == "Subscript" { child(a, "value") } else { Some(a) };
                base.and_then(dotted_name).map_or(false, |d| matches!(d.as_str(), "dict" | "Dict" | "typing.Dict"))
            })
    })
}

/// The value of the last plain assignment `name = <value>` in `func`'s own body (not in nested definitions) at or
/// before `line`.
fn last_binding<'a>(func: &'a AstNode, name: &str, line: isize) -> Option<&'a AstNode> {
    let mut best: Option<&'a AstNode> = None;
    fn visit<'a>(node: &'a AstNode, root: &'a AstNode, name: &str, line: isize, best: &mut Option<&'a AstNode>) {
        if !std::ptr::eq(node, root) && matches!(node.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef" | "Lambda") {
            return;
        }
        let value = match node.node_type.as_str() {
            "Assign" if children(node, "targets").iter().any(|t| t.node_type == "Name" && fstr(t, "id") == Some(name)) => child(node, "value"),
            "AnnAssign" if child(node, "target").map_or(false, |t| t.node_type == "Name" && fstr(t, "id") == Some(name)) => child(node, "value"),
            _ => None,
        };
        if let Some(v) = value {
            if node.lineno <= line && best.map_or(true, |b| b.lineno <= v.lineno) {
                *best = Some(v);
            }
        }
        for list in node.children.values() {
            for c in list {
                visit(c, root, name, line, best);
            }
        }
    }
    visit(func, func, name, line, &mut best);
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn n(ty: &str, line: isize, fields: Vec<(&str, serde_json::Value)>, kids: Vec<(&str, Vec<AstNode>)>) -> AstNode {
        AstNode {
            node_type: ty.into(),
            lineno: line,
            col_offset: 0,
            end_lineno: line,
            end_col_offset: 1,
            children: kids.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            fields: fields.into_iter().map(|(k, v)| (k.to_string(), Some(v))).collect::<HashMap<_, _>>(),
        }
    }
    fn name(id: &str) -> AstNode {
        n("Name", 1, vec![("id", serde_json::json!(id))], vec![])
    }
    fn attr(base: AstNode, a: &str) -> AstNode {
        n("Attribute", 1, vec![("attr", serde_json::json!(a))], vec![("value", vec![base])])
    }
    fn call(func: AstNode, args: Vec<AstNode>) -> AstNode {
        n("Call", 1, vec![], vec![("func", vec![func]), ("args", args)])
    }
    fn dotted(parts: &[&str]) -> AstNode {
        let mut node = name(parts[0]);
        for p in &parts[1..] {
            node = attr(node, p);
        }
        node
    }
    fn constant(s: &str) -> AstNode {
        n("Constant", 1, vec![("value", serde_json::json!(s))], vec![])
    }
    fn assign(line: isize, target: &str, value: AstNode) -> AstNode {
        n("Assign", line, vec![], vec![("targets", vec![name(target)]), ("value", vec![value])])
    }
    fn none(_: &str) -> bool {
        false
    }

    #[test]
    fn the_request_body_read_as_one_mapping_is_whole() {
        assert!(whole_request_mapping(&call(dotted(&["request", "get_json"]), vec![]), None, 1, &none));
        assert!(whole_request_mapping(&dotted(&["request", "json"]), None, 1, &none));
        assert!(whole_request_mapping(&call(dotted(&["request", "form", "to_dict"]), vec![]), None, 1, &none));
        assert!(whole_request_mapping(&call(dotted(&["request", "POST", "dict"]), vec![]), None, 1, &none));
        assert!(whole_request_mapping(&dotted(&["request", "data"]), None, 1, &none));
        assert!(whole_request_mapping(&call(dotted(&["json", "loads"]), vec![dotted(&["request", "body"])]), None, 1, &none));
        let awaited = n("Await", 1, vec![], vec![("value", vec![call(dotted(&["request", "json"]), vec![])])]);
        assert!(whole_request_mapping(&awaited, None, 1, &none));
    }

    #[test]
    fn a_key_of_the_body_or_a_validated_copy_is_not_whole() {
        assert!(!whole_request_mapping(&call(dotted(&["request", "json", "get"]), vec![constant("user")]), None, 1, &none));
        assert!(!whole_request_mapping(&call(dotted(&["request", "args", "to_dict"]), vec![]), None, 1, &none));
        assert!(!whole_request_mapping(&call(dotted(&["schema", "load"]), vec![dotted(&["request", "json"])]), None, 1, &none));
        assert!(!whole_request_mapping(&call(dotted(&["item", "dict"]), vec![]), None, 1, &none));
    }

    #[test]
    fn a_local_is_whole_when_its_last_binding_before_the_call_is() {
        let read = assign(2, "data", call(dotted(&["request", "get_json"]), vec![]));
        let validated = assign(3, "data", call(dotted(&["schema", "load"]), vec![name("data")]));
        let func = n("FunctionDef", 1, vec![("name", serde_json::json!("create"))], vec![("body", vec![read.clone()])]);
        assert!(whole_request_mapping(&name("data"), Some(&func), 4, &none));
        let func = n("FunctionDef", 1, vec![("name", serde_json::json!("create"))], vec![("body", vec![read, validated])]);
        assert!(!whole_request_mapping(&name("data"), Some(&func), 4, &none));
    }
}

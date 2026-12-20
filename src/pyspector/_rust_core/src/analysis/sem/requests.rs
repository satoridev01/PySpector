//! Request-object evidence and the model of *request reads*.
//!
//! The taint rules only know a handful of call spellings (`request.args.get`, `request.GET.get`, ...).
//! Everything else a handler can read off the framework request object - aiohttp `request.query` /
//! `request.match_info` / `await request.post()`, Starlette `request.query_params` / `await
//! request.json()`, Django `request.COOKIES` / `request.META` / `request.body`, DRF `request.data` /
//! `request.query_params`, Flask `request.cookies` / `request.get_json()` / `request.view_args`, ... - is
//! modelled here, but only where there is evidence that the identifier really is the request object:
//!
//!   * a parameter named `request`/`req` of a function the scanner positively identifies as a web
//!     handler (decorator route, resolved registration, class-based view method, `@api_view`, ...),
//!     or of any function of a Django module (Django views are plain functions);
//!   * a parameter annotated with a framework request type (`web.Request`, `starlette.requests.Request`,
//!     `HttpRequest`, DRF `Request`, ...) whose name resolves through the module's imports;
//!   * `self.request` inside the methods of a class-based view (Django/DRF generic views, `web.View`);
//!   * Flask's global `request` proxy, when the module imports it from flask;
//!   * a local alias of one of the above (`req = request`).
//!
//! A "read" is `<request object>.<attribute>` where the attribute names *input* (query, form, body,
//! headers, cookies, path variables, ...). Non-input attributes (`request.app`, `request.method`,
//! `request.user`, `request.session`, ...) never taint. The taint engine represents all reads of a
//! function by one synthetic state key (`REQ_NAME`), so every existing propagation rule (assignments,
//! receivers, subscripts, f-strings, call arguments, returns, loops, ...) applies to them unchanged.

use super::astutil::{child, children, dotted_name, fstr, function_params, walk};
use super::frameworks::Target;
use super::index::SemIndex;
use crate::analysis::provenance::{is_operator_source_name, is_source_call};
use crate::analysis::taint_analysis::{get_full_call_name, get_subscript_container, HTTP_CONTAINERS};
use crate::ast_parser::AstNode;
use crate::rules::RuleSet;
use std::collections::HashSet;

/// Synthetic taint-state key standing for "some attacker input read off the request object". The
/// NUL prefix cannot collide with an identifier.
pub const REQ_NAME: &str = "\u{0}req";

/// Attributes of a request object that carry client-controlled input.
///
/// Union over the supported frameworks: the receiver is only ever a request object (see the module
/// documentation), so an attribute that exists in one framework only cannot be misread in another.
/// The URL itself (`request.path`, `request.url`, `request.host`, ...) is deliberately absent: it is
/// at best partially attacker-chosen and is mostly used for same-origin redirects and logging.
const INPUT_ATTRS: &[&str] = &[
    // query string
    "args", "GET", "query", "query_params", "query_string", "rel_url",
    // URL path variables
    "match_info", "view_args", "path_params",
    // form / multipart / files
    "form", "POST", "post", "values", "files", "FILES", "multipart",
    // body / parsed body
    "json", "get_json", "data", "body", "text", "read", "content", "stream", "get_data", "raw_post_data",
    // headers / cookies
    "headers", "META", "environ", "cookies", "COOKIES", "get_signed_cookie",
];

/// Source span of a node (line, column, end line, end column): the key under which per-node facts
/// survive the clone of the statements into the CFG.
pub type SpanKey = (isize, isize, isize, isize);

pub fn span_key(n: &AstNode) -> SpanKey {
    (n.lineno, n.col_offset, n.end_lineno, n.end_col_offset)
}

/// Which identifiers denote the request object inside one function, and how to recognise reads.
#[derive(Debug, Clone, Default)]
pub struct ReqView {
    /// Dotted names that denote the request object (`request`, `self.request`, `flask.request`, aliases).
    objects: Vec<String>,
    /// `self.kwargs` / `self.args` hold the URL arguments (Django/DRF class-based views).
    self_url_args: bool,
    /// Attribute accesses that belong to a chain the taint *rules* already treat as a source
    /// (`request.args.get(...)`, `request.GET[...]`, ...): they keep their established behaviour and are
    /// not reads of this model, so what the model adds never starts at a rule-defined source.
    owned: HashSet<SpanKey>,
    /// Parameter names of the function: a call on one is never an alias of what a source rule reads
    /// (`provenance::is_source_call`).
    pub params: HashSet<String>,
}

impl ReqView {
    pub fn is_active(&self) -> bool {
        !self.objects.is_empty() || self.self_url_args
    }

    /// Identifiers (without dots) that denote the request object: lets the source classifier treat
    /// `r.query.get(...)` as a request read when `r` is a parameter or alias of the request.
    pub fn plain_names(&self) -> impl Iterator<Item = &str> {
        self.objects.iter().filter(|o| !o.contains('.')).map(|o| o.as_str())
    }

    /// `node` is an attribute access `<request object>.<input attribute>` (or `self.kwargs`) that is
    /// not part of a rule-owned chain.
    pub fn is_read_attr(&self, node: &AstNode) -> bool {
        self.is_read_attr_unowned(node) && (self.owned.is_empty() || !self.owned.contains(&span_key(node)))
    }

    /// Like `is_read_attr` but ignoring rule ownership (used to compute the ownership itself).
    fn is_read_attr_unowned(&self, node: &AstNode) -> bool {
        if node.node_type != "Attribute" || !self.is_active() {
            return false;
        }
        let attr = match fstr(node, "attr") {
            Some(a) => a,
            None => return false,
        };
        let value = match child(node, "value") {
            Some(v) => v,
            None => return false,
        };
        if self.self_url_args && matches!(attr, "kwargs" | "args") && value.node_type == "Name" && fstr(value, "id") == Some("self") {
            return true;
        }
        if !INPUT_ATTRS.contains(&attr) {
            return false;
        }
        match dotted_name(value) {
            Some(d) => self.objects.iter().any(|o| *o == d),
            None => false,
        }
    }

    /// Does the access chain `a.b(...)[...].c` (through attributes, calls, subscripts, awaits) contain
    /// a read of the request object?
    pub fn chain_has_read(&self, node: &AstNode) -> bool {
        if !self.is_active() {
            return false;
        }
        let mut cur = node;
        loop {
            match cur.node_type.as_str() {
                "Attribute" => {
                    if self.is_read_attr(cur) {
                        return true;
                    }
                    match child(cur, "value") {
                        Some(v) => cur = v,
                        None => return false,
                    }
                }
                "Subscript" | "Await" | "Starred" => match child(cur, "value") {
                    Some(v) => cur = v,
                    None => return false,
                },
                "Call" => match child(cur, "func") {
                    Some(f) => cur = f,
                    None => return false,
                },
                _ => return false,
            }
        }
    }

    /// Outermost access chains inside `expr` that read the request object, in source order
    /// (`request.args.get("x")`, `(await request.json())["k"]`, `request.cookies["a"]`).
    pub fn reads_in<'a>(&self, expr: &'a AstNode) -> Vec<&'a AstNode> {
        let mut out: Vec<&'a AstNode> = Vec::new();
        if !self.is_active() {
            return out;
        }
        fn rec<'a>(rv: &ReqView, n: &'a AstNode, out: &mut Vec<&'a AstNode>) {
            if matches!(n.node_type.as_str(), "Attribute" | "Subscript" | "Await" | "Call") && rv.chain_has_read(n) {
                out.push(n);
                return;
            }
            for list in n.children.values() {
                for c in list {
                    rec(rv, c, out);
                }
            }
        }
        rec(self, expr, &mut out);
        super::astutil::sort_by_position(&mut out);
        out
    }
}

/// Everything the engine needs to know about request handling in one function.
#[derive(Debug, Clone, Default)]
pub struct ReqCx {
    pub view: ReqView,
    /// Handler parameters (URL variables, ...) to seed as attacker-controlled input.
    pub seeds: Vec<String>,
}

/// Annotation text of a parameter (`web.Request`, `Optional[Request]` -> `Request`), if any.
fn annotation_name(arg: &AstNode) -> Option<String> {
    let ann = child(arg, "annotation")?;
    match ann.node_type.as_str() {
        "Name" | "Attribute" => dotted_name(ann),
        // `Optional[Request]` / `"Request"` (string annotation)
        "Subscript" => child(ann, "slice").and_then(dotted_name),
        "Constant" => fstr(ann, "value").map(|s| s.trim().to_string()),
        _ => None,
    }
}

fn is_request_type_name(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name);
    matches!(last, "Request" | "HttpRequest" | "BaseRequest" | "WSGIRequest")
}

/// Does the annotation resolve, through the module's imports, to a type of a supported framework?
fn resolves_to_framework(imports: &std::collections::HashMap<String, String>, name: &str) -> bool {
    let head = name.split('.').next().unwrap_or(name);
    match imports.get(head) {
        Some(full) => {
            let top = full.trim_start_matches('.').split('.').next().unwrap_or("");
            // a relative import (`from .web_request import Request`) is the framework's own code
            !full.starts_with('.') && matches!(top, "aiohttp" | "starlette" | "fastapi" | "django" | "rest_framework" | "flask")
        }
        None => false,
    }
}

/// Build the request view of `func` (the node analysed by the taint engine).
pub fn build(sem: &SemIndex<'_>, file: u32, func: &AstNode, ruleset: &RuleSet) -> ReqCx {
    let fn_params: HashSet<String> = function_params(func).iter().map(|(n, _)| n.to_string()).collect();
    let none = ReqCx { view: ReqView { params: fn_params.clone(), ..ReqView::default() }, seeds: Vec::new() };
    if file == u32::MAX || !sem.any_framework_file() {
        return none;
    }
    let file_idx = file as usize;
    let flags = sem.file_flags(file_idx);
    if !flags.related {
        // the module mentions no framework: it can only be a handler if some other module registers it
        // (a views module without imports), which needs a request-looking parameter
        let has_req_param = function_params(func).iter().any(|(n, _)| matches!(*n, "request" | "req"));
        if !has_req_param {
            return none;
        }
    }
    let params = function_params(func);
    let first_is_self = params.first().map_or(false, |(n, _)| *n == "self");
    let has_req_param = params.iter().any(|(n, a)| {
        matches!(*n, "request" | "req") || annotation_name(a).map_or(false, |t| is_request_type_name(&t))
    });
    let idx = sem.index(file_idx);
    let (fi, finfo) = match idx.func_by_ptr(func as *const AstNode as usize) {
        Some(x) => x,
        None => return none,
    };
    // cheap candidate test before the (cached, but not free) entry inference
    let registered = sem.is_registered(Target::Func { file: file_idx, func: fi })
        || finfo.class.map_or(false, |c| sem.is_registered(Target::Class { file: file_idx, class: c }));
    let candidate = has_req_param || (first_is_self && flags.related) || !flags.flask_request.is_empty() || registered;
    if !candidate {
        return none;
    }
    let entry = sem.entry_info(file_idx, fi);
    let mut view = ReqView { params: fn_params, ..ReqView::default() };
    let handler = entry.is_entry || entry.strong || entry.view_class;
    for (name, arg) in &params {
        if *name == "self" || *name == "cls" {
            continue;
        }
        let by_annotation = annotation_name(arg).map_or(false, |t| {
            is_request_type_name(&t) && resolves_to_framework(&idx.facts().imports, &t)
        });
        let by_name = matches!(*name, "request" | "req") && handler && annotation_name(arg).map_or(true, |t| is_request_type_name(&t));
        if by_annotation || by_name {
            view.objects.push(name.to_string());
        }
    }
    if entry.self_request {
        view.objects.push("self.request".to_string());
    }
    if entry.self_request && matches!(entry.framework, Some("django") | Some("drf")) {
        view.self_url_args = true;
    }
    for o in &flags.flask_request {
        // a parameter or a local binding of the same name shadows Flask's global proxy
        if params.iter().any(|(n, _)| n == o) || binds_name(func, o) {
            continue;
        }
        view.objects.push(o.clone());
    }
    if view.objects.is_empty() && !view.self_url_args {
        return ReqCx { view, seeds: entry.seed_params.clone() };
    }
    // local aliases: `req = request`, `r = self.request`
    let mut grew = true;
    let mut rounds = 0;
    while grew && rounds < 3 {
        grew = false;
        rounds += 1;
        walk(func, &mut |n| {
            if n.node_type == "Assign" {
                if let (Some(v), [t]) = (child(n, "value"), children(n, "targets")) {
                    if t.node_type == "Name" {
                        if let (Some(target), Some(src)) = (fstr(t, "id"), dotted_name(v)) {
                            if view.objects.iter().any(|o| *o == src) && !view.objects.iter().any(|o| o == target) {
                                view.objects.push(target.to_string());
                                grew = true;
                            }
                        }
                    }
                }
            }
            // do not look into nested definitions: they have their own analysis
            !matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef") || std::ptr::eq(n, func)
        });
    }
    view.owned = rule_owned_attrs(&view, func, ruleset);
    ReqCx { view, seeds: entry.seed_params.clone() }
}

/// Is `name` bound inside `func` (assignment, loop variable, `with ... as`)? Python makes such a name
/// local to the whole function.
fn binds_name(func: &AstNode, name: &str) -> bool {
    let mut found = false;
    walk(func, &mut |n| {
        if found || (matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef") && !std::ptr::eq(n, func)) {
            return false;
        }
        let target_is = |t: &AstNode| t.node_type == "Name" && fstr(t, "id") == Some(name);
        match n.node_type.as_str() {
            "Assign" => found = children(n, "targets").iter().any(target_is),
            "AnnAssign" | "AugAssign" | "For" | "AsyncFor" => found = child(n, "target").map_or(false, target_is),
            "withitem" => found = child(n, "optional_vars").map_or(false, target_is),
            _ => {}
        }
        !found
    });
    found
}

/// Does the access chain starting at `node` (through calls, subscripts, attributes) end in something
/// the taint rules already model as a source? Chains through an `await` are never rule-owned: the
/// engine's rules see `x = await request.json()` as a plain name flow, not as a source call.
fn chain_is_rule_source(node: &AstNode, view: &ReqView, ruleset: &RuleSet) -> bool {
    let mut cur = node;
    let mut owned = false;
    loop {
        match cur.node_type.as_str() {
            "Await" => return false,
            "Call" => {
                let name = get_full_call_name(cur);
                if is_source_call(cur, view, ruleset) && !is_operator_source_name(&name) {
                    owned = true;
                }
                match child(cur, "func") {
                    Some(f) => cur = f,
                    None => break,
                }
            }
            "Subscript" => {
                let container = get_subscript_container(cur);
                if HTTP_CONTAINERS.iter().any(|c| container.contains(c)) {
                    owned = true;
                }
                match child(cur, "value") {
                    Some(v) => cur = v,
                    None => break,
                }
            }
            "Attribute" | "Starred" => match child(cur, "value") {
                Some(v) => cur = v,
                None => break,
            },
            _ => break,
        }
    }
    owned
}

/// Spans of the request-read attributes that sit in a chain the rules already treat as a source.
fn rule_owned_attrs(view: &ReqView, func: &AstNode, ruleset: &RuleSet) -> HashSet<SpanKey> {
    let mut owned: HashSet<SpanKey> = HashSet::new();
    // nodes of access chains that sit under an `await`: never rule-owned (see `chain_is_rule_source`)
    let mut awaited: HashSet<SpanKey> = HashSet::new();
    walk(func, &mut |n| {
        if matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef") && !std::ptr::eq(n, func) {
            return false;
        }
        if n.node_type == "Await" {
            let mut cur = n;
            loop {
                awaited.insert(span_key(cur));
                match cur.node_type.as_str() {
                    "Await" | "Subscript" | "Starred" | "Attribute" => match child(cur, "value") {
                        Some(v) => cur = v,
                        None => break,
                    },
                    "Call" => match child(cur, "func") {
                        Some(f) => cur = f,
                        None => break,
                    },
                    _ => break,
                }
            }
        }
        if matches!(n.node_type.as_str(), "Call" | "Subscript" | "Attribute") && !awaited.contains(&span_key(n)) && chain_is_rule_source(n, view, ruleset) {
            // mark every read attribute along this chain
            let mut cur = n;
            loop {
                match cur.node_type.as_str() {
                    "Attribute" => {
                        if view.is_read_attr_unowned(cur) {
                            owned.insert(span_key(cur));
                        }
                        match child(cur, "value") {
                            Some(v) => cur = v,
                            None => break,
                        }
                    }
                    "Subscript" | "Starred" => match child(cur, "value") {
                        Some(v) => cur = v,
                        None => break,
                    },
                    "Call" => match child(cur, "func") {
                        Some(f) => cur = f,
                        None => break,
                    },
                    _ => break,
                }
            }
        }
        true
    });
    owned
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn name(id: &str) -> AstNode {
        let mut fields = HashMap::new();
        fields.insert("id".to_string(), Some(serde_json::Value::String(id.into())));
        AstNode { node_type: "Name".into(), lineno: 1, col_offset: 0, end_lineno: 1, end_col_offset: 1, children: HashMap::new(), fields }
    }
    fn attr(base: AstNode, a: &str) -> AstNode {
        let mut fields = HashMap::new();
        fields.insert("attr".to_string(), Some(serde_json::Value::String(a.into())));
        let mut children = HashMap::new();
        children.insert("value".to_string(), vec![base]);
        AstNode { node_type: "Attribute".into(), lineno: 1, col_offset: 0, end_lineno: 1, end_col_offset: 1, children, fields }
    }
    fn view(objects: &[&str]) -> ReqView {
        ReqView { objects: objects.iter().map(|s| s.to_string()).collect(), self_url_args: false, owned: HashSet::new(), params: HashSet::new() }
    }

    #[test]
    fn only_input_attributes_of_the_request_object_are_reads() {
        let v = view(&["request", "self.request"]);
        assert!(v.is_read_attr(&attr(name("request"), "query")));
        assert!(v.is_read_attr(&attr(name("request"), "cookies")));
        assert!(v.is_read_attr(&attr(attr(name("self"), "request"), "GET")));
        // non-input attributes of the request object
        assert!(!v.is_read_attr(&attr(name("request"), "app")));
        assert!(!v.is_read_attr(&attr(name("request"), "method")));
        assert!(!v.is_read_attr(&attr(name("request"), "user")));
        assert!(!v.is_read_attr(&attr(name("request"), "session")));
        // the same attribute on something that is not the request object
        assert!(!v.is_read_attr(&attr(name("response"), "query")));
        assert!(!v.is_read_attr(&attr(name("other"), "cookies")));
        // an inactive view never matches
        assert!(!ReqView::default().is_read_attr(&attr(name("request"), "query")));
    }

    #[test]
    fn self_kwargs_only_in_class_based_views() {
        let mut v = view(&[]);
        assert!(!v.is_read_attr(&attr(name("self"), "kwargs")));
        v.self_url_args = true;
        assert!(v.is_read_attr(&attr(name("self"), "kwargs")));
        assert!(!v.is_read_attr(&attr(name("other"), "kwargs")));
    }

    #[test]
    fn annotation_resolution_requires_a_framework_import() {
        let mut imports = HashMap::new();
        imports.insert("web".to_string(), "aiohttp.web".to_string());
        imports.insert("Request".to_string(), "starlette.requests.Request".to_string());
        imports.insert("R2".to_string(), "requests.Request".to_string());
        imports.insert("Local".to_string(), ".web_request.Request".to_string());
        assert!(resolves_to_framework(&imports, "web.Request"));
        assert!(resolves_to_framework(&imports, "Request"));
        assert!(!resolves_to_framework(&imports, "R2"));
        assert!(!resolves_to_framework(&imports, "Local"));
        assert!(!resolves_to_framework(&imports, "Unknown"));
        assert!(is_request_type_name("web.Request") && is_request_type_name("HttpRequest") && !is_request_type_name("Response"));
    }
}

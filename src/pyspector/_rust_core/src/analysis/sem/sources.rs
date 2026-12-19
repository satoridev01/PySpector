//! Classification of taint sources into the closed `SOURCE_KINDS` vocabulary
//! (`http-query|http-form|http-json|http-body|http-header|http-cookie|http-path|http-file|http-any`
//! for attacker-controlled HTTP input, `socket-event` for the data of a Socket.IO event, labelled by
//! the payload from the handler's registration, `cli|env|file|network|unknown` otherwise).
//!
//! Classification is purely structural: it looks at the dotted access path of the source
//! expression (`request.args.get(...)`, `request.GET[...]`, `await request.post()`,
//! `request.match_info[...]`, `os.environ.get(...)`) and at the key that is read. It never decides
//! whether something *is* a source - the taint rules do that - it only labels the ones the engine
//! already accepted.

use super::astutil::{child, children, const_str, fstr};
use crate::ast_parser::AstNode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceClass {
    pub kind: &'static str,
    /// Key/parameter name read (`host` for `request.args.get("host")`).
    pub name: Option<String>,
}

/// Dotted components of an access chain (`request.args.get` -> [request, args, get]), the constant
/// key that is read (first string argument of the call, or the subscript constant) and whether the
/// chain ends in a call. Awaits are looked through.
pub struct Access {
    pub components: Vec<String>,
    pub key: Option<String>,
    pub is_call: bool,
}

/// String methods applied to a value after it is read (`request.headers.get("Authorization", "").replace("Bearer ", "")`):
/// their argument is not the key the request is read with.
const VALUE_TRANSFORMS: &[&str] = &[
    "replace", "strip", "lstrip", "rstrip", "split", "rsplit", "lower", "upper", "casefold", "title",
    "removeprefix", "removesuffix", "encode", "decode", "partition", "rpartition", "splitlines",
];

pub fn access_of(expr: &AstNode) -> Access {
    let mut node = expr;
    while matches!(node.node_type.as_str(), "Await" | "Starred") {
        match child(node, "value") {
            Some(n) => node = n,
            None => break,
        }
    }
    let mut key: Option<String> = None;
    let mut is_call = false;
    let mut comps: Vec<String> = Vec::new();
    let mut cur = node;
    let mut first = true;
    // the key comes from the outermost access that reads the request, past the transforms of the value it read
    // (string methods, numeric indexes of their result)
    let mut keyed = false;
    loop {
        match cur.node_type.as_str() {
            "Call" => {
                let transform = child(cur, "func")
                    .filter(|f| f.node_type == "Attribute")
                    .and_then(|f| fstr(f, "attr"))
                    .map_or(false, |a| VALUE_TRANSFORMS.contains(&a));
                if first {
                    is_call = true;
                }
                if !keyed && !transform {
                    key = children(cur, "args").first().and_then(|a| const_str(a).map(|s| s.to_string()));
                    keyed = true;
                }
                match child(cur, "func") {
                    Some(f) => cur = f,
                    None => break,
                }
            }
            "Subscript" => {
                let slice = child(cur, "slice");
                let numeric = slice.map_or(false, |s| s.node_type == "Constant" && const_str(s).is_none());
                if !keyed && !numeric {
                    key = slice.and_then(|s| const_str(s).map(|s| s.to_string()));
                    keyed = true;
                }
                match child(cur, "value") {
                    Some(v) => cur = v,
                    None => break,
                }
            }
            "Attribute" => {
                if let Some(a) = fstr(cur, "attr") {
                    comps.push(a.to_string());
                }
                match child(cur, "value") {
                    Some(v) => cur = v,
                    None => break,
                }
            }
            "Name" => {
                if let Some(i) = fstr(cur, "id") {
                    comps.push(i.to_string());
                }
                break;
            }
            "Await" | "Starred" => match child(cur, "value") {
                Some(v) => cur = v,
                None => break,
            },
            _ => break,
        }
        first = false;
    }
    comps.reverse();
    Access { components: comps, key, is_call }
}

fn is_request_name(s: &str) -> bool {
    matches!(s, "request" | "req" | "flask_request")
}

/// Map one path component to an HTTP location, if it names one.
fn http_location(component: &str) -> Option<&'static str> {
    match component {
        "args" | "GET" | "query" | "query_params" | "query_string" => Some("http-query"),
        "form" | "POST" | "post" => Some("http-form"),
        "json" | "get_json" | "get_json_data" => Some("http-json"),
        "data" | "body" | "get_data" | "read" | "text" | "stream" | "raw_post_data" | "content" => Some("http-body"),
        "headers" | "META" | "header" | "environ" => Some("http-header"),
        "cookies" | "COOKIES" | "get_signed_cookie" => Some("http-cookie"),
        "files" | "FILES" | "multipart" => Some("http-file"),
        "match_info" | "view_args" | "path_params" | "kwargs" => Some("http-path"),
        "values" => Some("http-any"),
        _ => None,
    }
}

/// Classify a rule-matched source expression.
///
/// `request_like(name)` tells whether a bare identifier is known to hold the framework request
/// object (the usual names plus parameters annotated `...Request`).
pub fn classify(expr: &AstNode, request_like: &dyn Fn(&str) -> bool) -> SourceClass {
    let acc = access_of(expr);
    let comps: Vec<&str> = acc.components.iter().map(|s| s.as_str()).collect();
    let joined = comps.join(".");
    let key = acc.key.clone();
    let with = |kind: &'static str| SourceClass { kind, name: key.clone() };

    // Non-HTTP sources first (they are identified by their full dotted name).
    if joined.contains("os.environ") || joined.ends_with("getenv") || joined == "environ.get" || joined == "environ" {
        return with("env");
    }
    if joined.contains("sys.argv") || joined == "argv" || joined.ends_with("parse_args") || joined.contains("click.argument") || joined == "input" {
        return with("cli");
    }
    if joined == "marshal.loads" {
        return with("unknown");
    }
    for fd in ["json.load", "yaml.load", "toml.load", "pickle.load"] {
        if joined.ends_with(fd) && !joined.ends_with("loads") {
            return with("file");
        }
    }
    if acc.is_call {
        for it in ["iter_lines", "iter_text", "iter_bytes", "iter_raw"] {
            if comps.last() == Some(&it) {
                return with("network");
            }
        }
    }

    // HTTP request object access: `<request>.<location>...`
    let base_is_request = comps.first().map_or(false, |b| is_request_name(b) || request_like(b))
        || (comps.len() > 1 && comps[0] == "self" && comps[1] == "request");
    if base_is_request {
        // the first component after the request object that names a location decides
        for c in comps.iter().skip(1) {
            if let Some(k) = http_location(c) {
                return with(k);
            }
        }
        // `request.get("x")` (TS001) and anything else read off the request
        return with("http-any");
    }
    // `.json()` on something that is not a request is an HTTP *response* body
    if acc.is_call && comps.last() == Some(&"json") {
        return with("network");
    }
    // rule-matched through a local alias (`args = request.args; args.get("x")`): label by component
    for c in comps.iter() {
        if let Some(k) = http_location(c) {
            if *c != "data" && *c != "read" && *c != "text" && *c != "content" && *c != "stream" {
                return with(k);
            }
        }
    }
    if comps.last() == Some(&"get") && comps.len() >= 2 && is_request_name(comps[0]) {
        return with("http-any");
    }
    with("unknown")
}

/// Location (`INPUT_LOCATIONS`) of a request input, from a source kind.
pub fn location_of_kind(kind: &str) -> &'static str {
    match kind {
        "http-query" => "query",
        "http-form" => "form",
        "http-json" => "json",
        "http-path" => "path",
        "http-header" => "header",
        "http-cookie" => "cookie",
        "http-file" => "file",
        "http-body" => "body",
        "socket-event" => "json",
        "odoo-rpc" => "json",
        _ => "query",
    }
}

/// Request encoding (`REQUEST_ENCODINGS`) implied by a source kind.
pub fn encoding_of_kind(kind: &str) -> &'static str {
    match kind {
        "http-query" => "query",
        "http-form" => "form",
        "http-json" => "json",
        "http-path" => "path",
        "http-header" => "header",
        "http-cookie" => "cookie",
        "http-file" => "multipart",
        "http-body" => "body",
        "socket-event" => "socketio",
        _ => "unknown",
    }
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
    fn constant(s: &str) -> AstNode {
        let mut fields = HashMap::new();
        fields.insert("value".to_string(), Some(serde_json::Value::String(s.into())));
        AstNode { node_type: "Constant".into(), lineno: 1, col_offset: 0, end_lineno: 1, end_col_offset: 1, children: HashMap::new(), fields }
    }
    fn call(func: AstNode, args: Vec<AstNode>) -> AstNode {
        let mut children = HashMap::new();
        children.insert("func".to_string(), vec![func]);
        if !args.is_empty() {
            children.insert("args".to_string(), args);
        }
        AstNode { node_type: "Call".into(), lineno: 1, col_offset: 0, end_lineno: 1, end_col_offset: 1, children, fields: HashMap::new() }
    }
    fn dotted(parts: &[&str]) -> AstNode {
        let mut n = name(parts[0]);
        for p in &parts[1..] {
            n = attr(n, p);
        }
        n
    }
    fn no_alias(_: &str) -> bool {
        false
    }

    #[test]
    fn http_locations_and_keys() {
        let c = classify(&call(dotted(&["request", "args", "get"]), vec![constant("host")]), &no_alias);
        assert_eq!((c.kind, c.name.as_deref()), ("http-query", Some("host")));
        let c = classify(&call(dotted(&["request", "POST", "get"]), vec![constant("cmd")]), &no_alias);
        assert_eq!(c.kind, "http-form");
        let c = classify(&call(dotted(&["request", "headers", "get"]), vec![constant("X-User")]), &no_alias);
        assert_eq!((c.kind, c.name.as_deref()), ("http-header", Some("X-User")));
        let c = classify(&call(dotted(&["request", "match_info", "get"]), vec![constant("id")]), &no_alias);
        assert_eq!(c.kind, "http-path");
        let c = classify(&call(dotted(&["request", "rel_url", "query", "get"]), vec![constant("next")]), &no_alias);
        assert_eq!(c.kind, "http-query");
        let c = classify(&call(dotted(&["request", "json"]), vec![]), &no_alias);
        assert_eq!(c.kind, "http-json");
        let c = classify(&call(dotted(&["request", "multipart"]), vec![]), &no_alias);
        assert_eq!(c.kind, "http-file");
        let c = classify(&call(dotted(&["request", "cookies", "get"]), vec![constant("sid")]), &no_alias);
        assert_eq!((c.kind, c.name.as_deref()), ("http-cookie", Some("sid")));
        let c = classify(&call(dotted(&["request", "path_params", "get"]), vec![constant("id")]), &no_alias);
        assert_eq!(c.kind, "http-path");
        let c = classify(&call(dotted(&["request", "get"]), vec![constant("cmd")]), &no_alias);
        assert_eq!(c.kind, "http-any");
    }

    #[test]
    fn the_key_is_the_one_the_request_is_read_with_not_a_transform_of_the_value() {
        // request.headers.get("Authorization", "").replace("Bearer ", "")
        let read = call(dotted(&["request", "headers", "get"]), vec![constant("Authorization"), constant("")]);
        let c = classify(&call(attr(read, "replace"), vec![constant("Bearer "), constant("")]), &no_alias);
        assert_eq!((c.kind, c.name.as_deref()), ("http-header", Some("Authorization")));
        // request.form.get("email").lower()
        let read = call(dotted(&["request", "form", "get"]), vec![constant("email")]);
        let c = classify(&call(attr(read, "lower"), vec![]), &no_alias);
        assert_eq!((c.kind, c.name.as_deref()), ("http-form", Some("email")));
    }

    #[test]
    fn non_http_sources() {
        assert_eq!(classify(&call(dotted(&["os", "environ", "get"]), vec![constant("HOME")]), &no_alias).kind, "env");
        assert_eq!(classify(&call(name("input"), vec![]), &no_alias).kind, "cli");
        assert_eq!(classify(&call(dotted(&["parser", "parse_args"]), vec![]), &no_alias).kind, "cli");
        assert_eq!(classify(&call(dotted(&["resp", "json"]), vec![]), &no_alias).kind, "network");
        assert_eq!(classify(&call(dotted(&["resp", "iter_lines"]), vec![]), &no_alias).kind, "network");
        assert_eq!(classify(&call(dotted(&["json", "load"]), vec![name("f")]), &no_alias).kind, "file");
        assert_eq!(classify(&call(dotted(&["marshal", "loads"]), vec![name("b")]), &no_alias).kind, "unknown");
    }

    #[test]
    fn aliased_request_parameter_is_request_like() {
        let alias = |n: &str| n == "r";
        let c = classify(&call(dotted(&["r", "query_params", "get"]), vec![constant("q")]), &alias);
        assert_eq!(c.kind, "http-query");
        let c = classify(&call(dotted(&["self", "request", "GET", "get"]), vec![constant("q")]), &no_alias);
        assert_eq!(c.kind, "http-query");
    }
}

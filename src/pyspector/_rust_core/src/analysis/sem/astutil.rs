//! Small, allocation-light helpers over the JSON AST used by the semantic layer.
//!
//! The AST is a tree of `AstNode { node_type, lineno, col_offset, end_*, children, fields }` where
//! `children` maps a field name to the list of child nodes and `fields` holds the scalar fields.
//! `children` is a `HashMap`, so its iteration order is unspecified: every helper here that has to
//! pick *one* node among several does so by source position, never by map order, which keeps the
//! payloads deterministic.

use crate::ast_parser::AstNode;

pub fn fstr<'a>(node: &'a AstNode, key: &str) -> Option<&'a str> {
    node.fields.get(key).and_then(|v| v.as_ref()).and_then(|v| v.as_str())
}

pub fn child<'a>(node: &'a AstNode, key: &str) -> Option<&'a AstNode> {
    node.children.get(key).and_then(|v| v.first())
}

pub fn children<'a>(node: &'a AstNode, key: &str) -> &'a [AstNode] {
    node.children.get(key).map(|v| v.as_slice()).unwrap_or(&[])
}

/// `a.b.c` for a chain of `Name`/`Attribute` nodes rooted at a `Name`; `None` otherwise.
pub fn dotted_name(node: &AstNode) -> Option<String> {
    match node.node_type.as_str() {
        "Name" => fstr(node, "id").map(|s| s.to_string()),
        "Attribute" => {
            let base = dotted_name(child(node, "value")?)?;
            Some(format!("{}.{}", base, fstr(node, "attr")?))
        }
        _ => None,
    }
}

/// Dotted callee name of a call as written (`os.system`, `request.args.get`), falling back to the
/// trailing attribute chain when the receiver is not a plain name (`"x".join` -> `join`,
/// `Path(p).read_text` -> `read_text`).
pub fn call_name(call: &AstNode) -> String {
    let func = match child(call, "func") {
        Some(f) => f,
        None => return String::new(),
    };
    if let Some(d) = dotted_name(func) {
        return d;
    }
    let mut parts: Vec<&str> = Vec::new();
    let mut cur = func;
    while cur.node_type == "Attribute" {
        if let Some(a) = fstr(cur, "attr") {
            parts.push(a);
        }
        match child(cur, "value") {
            Some(n) => cur = n,
            None => break,
        }
    }
    parts.reverse();
    parts.join(".")
}

/// The constant string key of a subscript (`headers["Access-Control-Allow-Origin"]`), looking through the
/// `Index` wrapper of Python 3.8 ASTs; `None` for any other key.
pub fn subscript_key(node: &AstNode) -> Option<&str> {
    if node.node_type != "Subscript" {
        return None;
    }
    let mut slice = child(node, "slice")?;
    if slice.node_type == "Index" {
        slice = child(slice, "value")?;
    }
    const_str(slice)
}

/// `container["key"]` for the subscript target of an assignment sink: the container written like a callee
/// (`response.headers`, or its trailing attribute chain when it is no plain dotted name) and the constant key
/// quoted as JSON writes a string.
pub fn subscript_name(node: &AstNode) -> String {
    let container = match child(node, "value") {
        Some(value) => dotted_name(value).unwrap_or_else(|| {
            let mut parts: Vec<&str> = Vec::new();
            let mut cur = value;
            while cur.node_type == "Attribute" {
                if let Some(a) = fstr(cur, "attr") {
                    parts.push(a);
                }
                match child(cur, "value") {
                    Some(n) => cur = n,
                    None => break,
                }
            }
            parts.reverse();
            parts.join(".")
        }),
        None => String::new(),
    };
    let key = subscript_key(node).unwrap_or("");
    format!("{}[{}]", container, serde_json::Value::String(key.to_string()))
}

/// Name at the root of an access chain `a.b(...)[...].c` (through attributes, calls, subscripts,
/// awaits), if the chain is rooted at a plain name.
pub fn access_base(node: &AstNode) -> Option<&str> {
    let mut cur = node;
    loop {
        match cur.node_type.as_str() {
            "Name" => return fstr(cur, "id"),
            "Attribute" | "Subscript" | "Await" | "Starred" => cur = child(cur, "value")?,
            "Call" => cur = child(cur, "func")?,
            _ => return None,
        }
    }
}

/// `Some(text)` for a string constant.
pub fn const_str(node: &AstNode) -> Option<&str> {
    if node.node_type == "Constant" {
        fstr(node, "value")
    } else {
        None
    }
}

/// Literal value of a `Constant` rendered as text (strings unquoted); `None` for non-constants and
/// `None`/Ellipsis constants.
pub fn const_text(node: &AstNode) -> Option<String> {
    if node.node_type != "Constant" {
        // `-1` is UnaryOp(USub, Constant(1))
        if node.node_type == "UnaryOp" {
            if let Some(op) = child(node, "operand") {
                if let Some(t) = const_text(op) {
                    return Some(format!("-{}", t));
                }
            }
        }
        return None;
    }
    match node.fields.get("value") {
        Some(Some(serde_json::Value::String(s))) => {
            if s == "Ellipsis" {
                None
            } else {
                Some(s.clone())
            }
        }
        Some(Some(serde_json::Value::Bool(b))) => Some(if *b { "True".into() } else { "False".into() }),
        Some(Some(serde_json::Value::Number(n))) => Some(n.to_string()),
        _ => None,
    }
}

/// True for the `...` literal (the AST encoder renders Ellipsis constants as the string "Ellipsis").
pub fn is_ellipsis(node: &AstNode) -> bool {
    node.node_type == "Constant" && fstr(node, "value") == Some("Ellipsis")
}

/// Pre-order walk calling `f` on every node; `f` returns false to skip a node's children.
pub fn walk<'a>(node: &'a AstNode, f: &mut dyn FnMut(&'a AstNode) -> bool) {
    if !f(node) {
        return;
    }
    for list in node.children.values() {
        for c in list {
            walk(c, f);
        }
    }
}

pub fn sort_by_position(nodes: &mut Vec<&AstNode>) {
    nodes.sort_by(|a, b| {
        (a.lineno, a.col_offset, std::cmp::Reverse(a.end_lineno), std::cmp::Reverse(a.end_col_offset))
            .cmp(&(b.lineno, b.col_offset, std::cmp::Reverse(b.end_lineno), std::cmp::Reverse(b.end_col_offset)))
    });
}

/// Keyword argument value of a call (`f(a, key=value)`).
pub fn keyword<'a>(call: &'a AstNode, name: &str) -> Option<&'a AstNode> {
    children(call, "keywords")
        .iter()
        .find(|k| fstr(k, "arg") == Some(name))
        .and_then(|k| child(k, "value"))
}

/// Strings of a literal list/tuple/set of string constants (`methods=["GET", "POST"]`).
pub fn str_list(node: &AstNode) -> Vec<String> {
    match node.node_type.as_str() {
        "List" | "Tuple" | "Set" => children(node, "elts")
            .iter()
            .filter_map(|e| const_str(e).map(|s| s.to_string()))
            .collect(),
        "Constant" => const_str(node).map(|s| vec![s.to_string()]).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Parameters of a function in definition order: (name, node of the `arg`), covering
/// positional-only, positional, `*args`, keyword-only and `**kwargs`.
pub fn function_params(func: &AstNode) -> Vec<(&str, &AstNode)> {
    let mut out: Vec<(&str, &AstNode)> = Vec::new();
    let args = match child(func, "args") {
        Some(a) => a,
        None => return out,
    };
    for key in ["posonlyargs", "args"] {
        for a in children(args, key) {
            if let Some(n) = fstr(a, "arg") {
                out.push((n, a));
            }
        }
    }
    if let Some(v) = child(args, "vararg") {
        if let Some(n) = fstr(v, "arg") {
            out.push((n, v));
        }
    }
    for a in children(args, "kwonlyargs") {
        if let Some(n) = fstr(a, "arg") {
            out.push((n, a));
        }
    }
    if let Some(v) = child(args, "kwarg") {
        if let Some(n) = fstr(v, "arg") {
            out.push((n, v));
        }
    }
    out
}

/// Default expression of the parameter at `index` among positional params (posonly + args), or of
/// the keyword-only parameter named `name`.
pub fn param_default<'a>(func: &'a AstNode, name: &str) -> Option<&'a AstNode> {
    let args = child(func, "args")?;
    let mut positional: Vec<&str> = Vec::new();
    for key in ["posonlyargs", "args"] {
        for a in children(args, key) {
            if let Some(n) = fstr(a, "arg") {
                positional.push(n);
            }
        }
    }
    let defaults = children(args, "defaults");
    if let Some(idx) = positional.iter().position(|n| *n == name) {
        // defaults align with the *last* len(defaults) positional parameters
        let first_default = positional.len().saturating_sub(defaults.len());
        if idx >= first_default {
            return defaults.get(idx - first_default);
        }
        return None;
    }
    // kw_defaults is a list with `None` placeholders; the encoder keeps only AST nodes in
    // `children` (a list containing None is stored as a stringified field), so keyword-only
    // defaults are looked up positionally when the list is complete.
    let kwonly: Vec<&str> = children(args, "kwonlyargs").iter().filter_map(|a| fstr(a, "arg")).collect();
    let kw_defaults = children(args, "kw_defaults");
    if kw_defaults.len() == kwonly.len() {
        if let Some(i) = kwonly.iter().position(|n| *n == name) {
            return kw_defaults.get(i);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> AstNode {
        serde_json::from_str(json).expect("test AST")
    }

    const HEADERS: &str = r#"{"node_type":"Attribute","lineno":1,"col_offset":0,"fields":{"attr":"headers"},
        "children":{"value":[{"node_type":"Name","lineno":1,"col_offset":0,"fields":{"id":"response"}}]}}"#;
    const KEY: &str = r#"{"node_type":"Constant","lineno":1,"col_offset":17,"fields":{"value":"Access-Control-Allow-Origin"}}"#;

    fn subscript(container: &str, slice: &str) -> AstNode {
        parse(&format!(r#"{{"node_type":"Subscript","lineno":1,"col_offset":0,"children":{{"value":[{}],"slice":[{}]}}}}"#,
                       container, slice))
    }

    #[test]
    fn the_constant_key_of_a_subscript_names_an_assignment_sink() {
        let modern = subscript(HEADERS, KEY);
        assert_eq!(subscript_key(&modern), Some("Access-Control-Allow-Origin"));
        assert_eq!(subscript_name(&modern), r#"response.headers["Access-Control-Allow-Origin"]"#);
        // Python 3.8 wraps the key in an `Index`
        let legacy = subscript(HEADERS, &format!(r#"{{"node_type":"Index","lineno":-1,"col_offset":-1,"children":{{"value":[{}]}}}}"#, KEY));
        assert_eq!(subscript_key(&legacy), Some("Access-Control-Allow-Origin"));
        // a number, a variable or no subscript at all is no key
        let numeric = subscript(HEADERS, r#"{"node_type":"Constant","lineno":1,"col_offset":17,"fields":{"value":0}}"#);
        assert_eq!(subscript_key(&numeric), None);
        let variable = subscript(HEADERS, r#"{"node_type":"Name","lineno":1,"col_offset":17,"fields":{"id":"key"}}"#);
        assert_eq!(subscript_key(&variable), None);
        assert_eq!(subscript_key(&parse(HEADERS)), None);
    }
}

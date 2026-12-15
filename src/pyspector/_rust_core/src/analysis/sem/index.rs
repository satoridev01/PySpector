//! Per-file structural index (functions, classes, qualified names) and the project-wide `SemIndex`
//! that hands out those indexes lazily.
//!
//! Everything here is *derived data* used to describe findings; the detection pipeline reads it only
//! through `requests` (request reads of recognised handlers) and `models` (the model class a
//! mass-assignment sink constructs). Indexes are built on first use
//! (a scan with no findings never builds one) and are `Sync`, so rayon workers may share them.
//!
//! Identity: a function is addressed by the address of its `AstNode` inside `PythonFile::ast` (the
//! call graph's `functions` map holds `&AstNode` into the very same storage), which is stable for
//! the lifetime of the scan. `by_ptr` maps that address to the `FuncInfo`.

use super::spans::{LineIndex, Span};
use crate::ast_parser::{AstNode, PythonFile};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use super::astutil::{children, dotted_name, fstr};

#[derive(Debug)]
pub struct FuncInfo<'a> {
    pub node: &'a AstNode,
    pub name: &'a str,
    /// Python-style `__qualname__`: `Class.method`, `outer.<locals>.inner`.
    pub qualname: String,
    /// Index into `FileIndex::classes` of the nearest enclosing class.
    pub class: Option<usize>,
    /// Index into `FileIndex::funcs` of the directly enclosing function.
    pub parent: Option<usize>,
    pub is_async: bool,
    /// Span of the whole definition (`lineno` is the `def` line, decorators excluded).
    pub span: Span,
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct ClassInfo<'a> {
    pub node: &'a AstNode,
    pub name: &'a str,
    pub qualname: String,
    pub span: Span,
    /// Base class expressions as written (`View`, `viewsets.ModelViewSet`).
    pub bases: Vec<String>,
}

#[derive(Debug)]
pub struct FileIndex<'a> {
    pub file: &'a PythonFile,
    pub lines: LineIndex,
    pub funcs: Vec<FuncInfo<'a>>,
    pub classes: Vec<ClassInfo<'a>>,
    by_ptr: HashMap<usize, usize>,
    facts: OnceLock<super::frameworks::ModuleFacts>,
}

/// Scope entry used while walking statements.
struct Scope<'a> {
    is_class: bool,
    qualname: String,
    class_idx: Option<usize>,
    func_idx: Option<usize>,
    _node: &'a AstNode,
}

const STMT_LISTS: [&str; 5] = ["body", "orelse", "finalbody", "handlers", "cases"];

impl<'a> FileIndex<'a> {
    pub fn build(file: &'a PythonFile) -> FileIndex<'a> {
        let mut idx = FileIndex {
            file,
            lines: LineIndex::new(&file.content),
            funcs: Vec::new(),
            classes: Vec::new(),
            by_ptr: HashMap::new(),
            facts: OnceLock::new(),
        };
        if let Some(root) = &file.ast {
            // Discovery order follows source order within each statement list but `children` is a
            // HashMap, so the final order is fixed by sorting on position below.
            let mut raw_funcs: Vec<RawFunc<'a>> = Vec::new();
            let mut raw_classes: Vec<RawClass<'a>> = Vec::new();
            let mut stack: Vec<Scope<'a>> = Vec::new();
            collect(root, &mut stack, &mut raw_funcs, &mut raw_classes);
            raw_classes.sort_by_key(|c| (c.node.lineno, c.node.col_offset));
            raw_funcs.sort_by_key(|f| (f.node.lineno, f.node.col_offset));
            let class_pos: HashMap<usize, usize> = raw_classes
                .iter()
                .enumerate()
                .map(|(i, c)| (c.node as *const AstNode as usize, i))
                .collect();
            let func_pos: HashMap<usize, usize> = raw_funcs
                .iter()
                .enumerate()
                .map(|(i, f)| (f.node as *const AstNode as usize, i))
                .collect();
            for c in &raw_classes {
                idx.classes.push(ClassInfo {
                    node: c.node,
                    name: fstr(c.node, "name").unwrap_or(""),
                    qualname: c.qualname.clone(),
                    span: Span::of(c.node),
                    bases: children(c.node, "bases")
                        .iter()
                        .map(|b| dotted_name(b).unwrap_or_else(|| idx.lines.node_text(&file.content, b).to_string()))
                        .collect(),
                });
            }
            for (i, f) in raw_funcs.iter().enumerate() {
                idx.by_ptr.insert(f.node as *const AstNode as usize, i);
                idx.funcs.push(FuncInfo {
                    node: f.node,
                    name: fstr(f.node, "name").unwrap_or(""),
                    qualname: f.qualname.clone(),
                    class: f.class_ptr.and_then(|p| class_pos.get(&p).copied()),
                    parent: f.parent_ptr.and_then(|p| func_pos.get(&p).copied()),
                    is_async: f.node.node_type == "AsyncFunctionDef",
                    span: Span::of(f.node),
                });
            }
        }
        idx
    }

    /// Imports, framework objects and route registrations of this module (built on first use).
    pub fn facts(&self) -> &super::frameworks::ModuleFacts {
        self.facts.get_or_init(|| super::frameworks::ModuleFacts::build(self))
    }

    pub fn func_by_ptr(&self, ptr: usize) -> Option<(usize, &FuncInfo<'a>)> {
        self.by_ptr.get(&ptr).map(|i| (*i, &self.funcs[*i]))
    }

    /// Innermost function whose definition spans `line`.
    pub fn enclosing_func(&self, line: u32) -> Option<(usize, &FuncInfo<'a>)> {
        let mut best: Option<(usize, &FuncInfo<'a>)> = None;
        for (i, f) in self.funcs.iter().enumerate() {
            if f.span.line <= line && line <= f.span.end_line.max(f.span.line) {
                match best {
                    // later start == more deeply nested (funcs are sorted by start position)
                    Some((_, b)) if b.span.line > f.span.line => {}
                    _ => best = Some((i, f)),
                }
            }
        }
        best
    }

    /// Source text of a node.
    pub fn text(&self, node: &AstNode) -> &'a str {
        self.lines.node_text(&self.file.content, node)
    }

    /// Source text of a span (empty when out of range).
    pub fn span_text(&self, span: Span) -> &'a str {
        self.lines.slice(&self.file.content, span).unwrap_or("")
    }

    /// Decorator expressions as written, without the `@`.
    pub fn decorator_texts(&self, func: &FuncInfo<'a>) -> Vec<String> {
        children(func.node, "decorator_list")
            .iter()
            .map(|d| super::spans::bounded(self.text(d)))
            .collect()
    }

    /// Parameter names in definition order (positional-only, positional, `*args`, keyword-only,
    /// `**kwargs`), `self`/`cls` included.
    pub fn param_names(&self, func: &FuncInfo<'a>) -> Vec<String> {
        super::astutil::function_params(func.node).into_iter().map(|(n, _)| n.to_string()).collect()
    }
}

struct RawFunc<'a> {
    node: &'a AstNode,
    qualname: String,
    class_ptr: Option<usize>,
    parent_ptr: Option<usize>,
}

struct RawClass<'a> {
    node: &'a AstNode,
    qualname: String,
}

fn collect<'a>(
    node: &'a AstNode,
    stack: &mut Vec<Scope<'a>>,
    funcs: &mut Vec<RawFunc<'a>>,
    classes: &mut Vec<RawClass<'a>>,
) {
    for key in STMT_LISTS {
        for stmt in children(node, key) {
            match stmt.node_type.as_str() {
                "FunctionDef" | "AsyncFunctionDef" => {
                    let name = fstr(stmt, "name").unwrap_or("");
                    let qualname = match stack.last() {
                        None => name.to_string(),
                        Some(s) if s.is_class => format!("{}.{}", s.qualname, name),
                        Some(s) => format!("{}.<locals>.{}", s.qualname, name),
                    };
                    let class_ptr = stack.iter().rev().find_map(|s| s.class_idx);
                    let parent_ptr = stack.iter().rev().find_map(|s| s.func_idx);
                    funcs.push(RawFunc { node: stmt, qualname: qualname.clone(), class_ptr, parent_ptr });
                    stack.push(Scope {
                        is_class: false,
                        qualname,
                        class_idx: None,
                        func_idx: Some(stmt as *const AstNode as usize),
                        _node: stmt,
                    });
                    collect(stmt, stack, funcs, classes);
                    stack.pop();
                }
                "ClassDef" => {
                    let name = fstr(stmt, "name").unwrap_or("");
                    let qualname = match stack.last() {
                        None => name.to_string(),
                        Some(s) if s.is_class => format!("{}.{}", s.qualname, name),
                        Some(s) => format!("{}.<locals>.{}", s.qualname, name),
                    };
                    classes.push(RawClass { node: stmt, qualname: qualname.clone() });
                    stack.push(Scope {
                        is_class: true,
                        qualname,
                        class_idx: Some(stmt as *const AstNode as usize),
                        func_idx: None,
                        _node: stmt,
                    });
                    collect(stmt, stack, funcs, classes);
                    stack.pop();
                }
                _ => collect(stmt, stack, funcs, classes),
            }
        }
    }
}

/// Cheap per-file facts used to decide whether a function can possibly be a web handler.
#[derive(Debug, Default)]
pub struct FileFlags {
    /// The module mentions a supported web framework and a request object.
    pub related: bool,
    /// Identifiers that denote Flask's global `request` proxy in this module
    /// (`request` after `from flask import request`, `flask.request` after `import flask`, ...).
    pub flask_request: Vec<String>,
}

/// Project-wide, lazily populated structural index.
pub struct SemIndex<'a> {
    pub files: &'a [PythonFile],
    by_path: HashMap<&'a str, usize>,
    indexes: Vec<OnceLock<FileIndex<'a>>>,
    pub(crate) routes: OnceLock<super::frameworks::RouteTable>,
    registered: OnceLock<HashSet<super::frameworks::Target>>,
    flags: Vec<OnceLock<FileFlags>>,
    any_framework: OnceLock<bool>,
    entries: Mutex<HashMap<(usize, usize), Arc<super::frameworks::EntryInfo>>>,
    /// Whether a callee written in a file is a model class of the project (`models::is_model_callee`).
    models: Mutex<HashMap<(usize, String), bool>>,
}

impl<'a> SemIndex<'a> {
    pub fn new(files: &'a [PythonFile]) -> SemIndex<'a> {
        let by_path = files.iter().enumerate().map(|(i, f)| (f.file_path.as_str(), i)).collect();
        SemIndex {
            files,
            by_path,
            indexes: files.iter().map(|_| OnceLock::new()).collect(),
            routes: OnceLock::new(),
            registered: OnceLock::new(),
            flags: files.iter().map(|_| OnceLock::new()).collect(),
            any_framework: OnceLock::new(),
            entries: Mutex::new(HashMap::new()),
            models: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn model_cache_get(&self, file: usize, callee: &str) -> Option<bool> {
        self.models.lock().ok().and_then(|g| g.get(&(file, callee.to_string())).copied())
    }

    pub(crate) fn model_cache_put(&self, file: usize, callee: &str, value: bool) {
        if let Ok(mut g) = self.models.lock() {
            g.insert((file, callee.to_string()), value);
        }
    }

    /// Does any scanned module mention a supported web framework (cached)? When none does, no
    /// function can be registered as a handler and the route table is never built.
    pub fn any_framework_file(&self) -> bool {
        *self
            .any_framework
            .get_or_init(|| self.files.iter().any(|f| f.ast.is_some() && super::frameworks::file_is_framework_related(&f.content)))
    }

    /// Framework/route/auth/input context of a function, computed once per function.
    pub fn entry_info(&self, file: usize, func: usize) -> Arc<super::frameworks::EntryInfo> {
        if let Some(v) = self.entries.lock().ok().and_then(|g| g.get(&(file, func)).cloned()) {
            return v;
        }
        let computed = Arc::new(super::frameworks::infer_entry(self, file, func));
        if let Ok(mut g) = self.entries.lock() {
            return g.entry((file, func)).or_insert(computed).clone();
        }
        computed
    }

    /// Is `target` registered as a view/handler by a route registration the scanner could resolve
    /// (urlconf, `add_url_rule`, `Route(...)`, `router.add_get(...)`, DRF routers, ...)?
    pub fn is_registered(&self, target: super::frameworks::Target) -> bool {
        self.registered
            .get_or_init(|| super::frameworks::route_table(self).entries.iter().map(|e| e.target).collect())
            .contains(&target)
    }

    /// Cheap per-file facts (cached). Only files that mention a supported framework pay for the
    /// import analysis behind `flask_request`.
    pub fn file_flags(&self, idx: usize) -> &FileFlags {
        self.flags[idx].get_or_init(|| {
            let f = &self.files[idx];
            if f.ast.is_none() || !super::frameworks::file_is_framework_related(&f.content) {
                return FileFlags::default();
            }
            let mut flags = FileFlags { related: f.content.contains("request"), flask_request: Vec::new() };
            if flags.related && f.content.contains("flask") {
                for (alias, full) in &self.index(idx).facts().imports {
                    if full == "flask.request" {
                        flags.flask_request.push(alias.clone());
                    } else if full == "flask" {
                        flags.flask_request.push(format!("{}.request", alias));
                    }
                }
                flags.flask_request.sort();
            }
            flags
        })
    }

    pub fn file_idx(&self, path: &str) -> Option<usize> {
        self.by_path.get(path).copied()
    }

    pub fn file(&self, idx: usize) -> &'a PythonFile {
        &self.files[idx]
    }

    pub fn index(&self, idx: usize) -> &FileIndex<'a> {
        self.indexes[idx].get_or_init(|| FileIndex::build(&self.files[idx]))
    }

    pub fn index_for_path(&self, path: &str) -> Option<(usize, &FileIndex<'a>)> {
        self.file_idx(path).map(|i| (i, self.index(i)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(ty: &str, line: isize, end: isize, name: Option<&str>, kids: Vec<(&str, Vec<AstNode>)>) -> AstNode {
        let mut fields = HashMap::new();
        if let Some(n) = name {
            fields.insert("name".to_string(), Some(serde_json::Value::String(n.to_string())));
        }
        AstNode {
            node_type: ty.into(),
            lineno: line,
            col_offset: 0,
            end_lineno: end,
            end_col_offset: 0,
            children: kids.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            fields,
        }
    }

    #[test]
    fn qualnames_for_methods_nested_functions_and_classes() {
        let inner = node("FunctionDef", 4, 5, Some("inner"), vec![]);
        let method = node("FunctionDef", 3, 5, Some("post"), vec![("body", vec![inner])]);
        let nested_cls = node("ClassDef", 8, 9, Some("Meta"), vec![]);
        let cls = node("ClassDef", 2, 9, Some("View"), vec![("body", vec![method, nested_cls])]);
        let top = node("FunctionDef", 11, 12, Some("helper"), vec![]);
        let root = node("Module", -1, -1, None, vec![("body", vec![cls, top])]);
        let file = PythonFile { file_path: "m.py".into(), content: String::new(), ast: Some(root) };
        let idx = FileIndex::build(&file);
        let names: Vec<&str> = idx.funcs.iter().map(|f| f.qualname.as_str()).collect();
        assert_eq!(names, vec!["View.post", "View.post.<locals>.inner", "helper"]);
        assert_eq!(idx.classes.iter().map(|c| c.qualname.as_str()).collect::<Vec<_>>(), vec!["View", "View.Meta"]);
        let (_, inner) = idx.funcs.iter().enumerate().find(|(_, f)| f.name == "inner").unwrap();
        assert!(inner.class.is_some() && inner.parent.is_some());
        assert_eq!(idx.enclosing_func(4).map(|(_, f)| f.qualname.as_str()), Some("View.post.<locals>.inner"));
        assert_eq!(idx.enclosing_func(3).map(|(_, f)| f.qualname.as_str()), Some("View.post"));
        assert!(idx.enclosing_func(7).is_none());
    }
}

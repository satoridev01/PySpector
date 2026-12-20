use crate::analysis::sem::SemIndex;
use crate::ast_parser::{AstNode, PythonFile};
use std::collections::HashMap;

/// A function the taint engine analyses.
pub struct FuncEntry {
    /// `<file>::<qualname>`, with `#<n>` appended to the n-th definition of a qualname its file repeats
    /// (`if ...: def f(): ... else: def f(): ...`, a property and its setter).
    pub id: String,
    /// Index of its file in the scanned files (the `SemIndex` file index).
    pub file: usize,
    /// Index into the file's `FileIndex::funcs`.
    pub func: usize,
}

#[derive(Default)]
pub struct CallGraph<'a> {
    /// Maps function ID (see `FuncEntry::id`) to its AST node
    pub functions: HashMap<String, &'a AstNode>,
    /// Every function, by file then source position.
    pub entries: Vec<FuncEntry>,
    /// Maps file path to file content for line extraction
    pub file_contents: HashMap<String, String>,
}

/// Returns true if a file path should be excluded from taint analysis.
/// Excluded: test files, documentation code, and example code.
///
/// These files are excluded because:
/// - Test files: test functions never receive real attacker-controlled data,
///   so they only add functions without adding security-relevant taint paths.
/// - Docs/examples: tutorial and example code uses hardcoded credentials,
///   simplified patterns, and intentional anti-patterns for illustration.
///   Including them as taint entry points produces false positives in the
///   library code being demonstrated.
fn is_test_file(file_path: &str) -> bool {
    let lower = file_path.to_lowercase();
    // Test infrastructure
    if lower.contains("/test") || lower.contains("\\test")
        || lower.starts_with("test")
        || lower.contains("/tests/") || lower.contains("\\tests\\")
        || lower.ends_with("_test.py")
        || lower.contains("/conftest") || lower.contains("\\conftest")
        || lower.contains("/fixture") || lower.contains("\\fixture")
        || (lower.contains("/mock") && lower.ends_with(".py"))
    {
        return true;
    }
    // Documentation, example code, and project maintenance scripts.
    // Entry points in these directories are for documentation or project tooling,
    // not production user-facing code. Including them as taint entry points produces
    // false positives in library code being demonstrated or maintained.
    lower.contains("/docs/") || lower.contains("\\docs\\")
        || lower.contains("/docs_src/") || lower.contains("\\docs_src\\")
        || lower.contains("/examples/") || lower.contains("\\examples\\")
        || lower.contains("/example/") || lower.contains("\\example\\")
        || lower.contains("/tutorial/") || lower.contains("\\tutorial\\")
        || lower.contains("/tutorials/") || lower.contains("\\tutorials\\")
        || lower.contains("/samples/") || lower.contains("\\samples\\")
        || lower.contains("/demo/") || lower.contains("\\demo\\")
        // Project maintenance scripts: documentation generation, release management,
        // linting/formatting, CI helpers. These are operator-run tools, not
        // user-facing entry points.
        || lower.contains("/scripts/") || lower.contains("\\scripts\\")
        || lower.starts_with("scripts/") || lower.starts_with("scripts\\")
        // Machine-generated data files — contain language docs/data as string literals.
        // They are not executable entry points; including them pollutes the call graph.
        || lower.contains("/pydoc_data/") || lower.contains("\\pydoc_data\\")
}

/// The functions of the scanned files the taint engine analyses, each under its own id.
///
/// `root` is the scan root: test/docs/example detection only looks at the path BELOW it, so a
/// project cloned under e.g. `/work/testing/proj` or `runs/testuser__repo` keeps its taint findings.
/// Which functions a call runs is `analysis::sem::calls`' to say.
pub fn build_call_graph<'a>(py_files: &'a [PythonFile], root: &str, sem: &SemIndex<'a>) -> CallGraph<'a> {
    let production: Vec<usize> = (0..py_files.len())
        .filter(|&i| !is_test_file(crate::rules::below_root(&py_files[i].file_path, root)))
        .collect();

    vprintln!("[*] Building call graph from {}/{} files (test files excluded from taint analysis)",
             production.len(), py_files.len());

    let mut call_graph = CallGraph::default();
    for &i in &production {
        let file = &py_files[i];
        if file.ast.is_some() {
            let mut seen: HashMap<&str, usize> = HashMap::new();
            for (j, f) in sem.index(i).funcs.iter().enumerate() {
                let n = seen.entry(f.qualname.as_str()).or_insert(0);
                *n += 1;
                let id = if *n == 1 {
                    format!("{}::{}", file.file_path, f.qualname)
                } else {
                    format!("{}::{}#{}", file.file_path, f.qualname, n)
                };
                call_graph.functions.insert(id.clone(), f.node);
                call_graph.entries.push(FuncEntry { id, file: i, func: j });
            }
        }
        call_graph.file_contents.insert(file.file_path.clone(), file.content.clone());
    }
    vprintln!("[+] Found {} total functions", call_graph.functions.len());
    call_graph
}

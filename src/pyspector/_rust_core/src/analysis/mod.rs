use crate::ast_parser::PythonFile;
use crate::graph::call_graph_builder;
use crate::issues::{Issue, Severity};
use crate::rules::RuleSet;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

/// Numeric ordering of severities so we can pick the "worse" of two findings
/// that fire at the same code location. Critical > High > Medium > Low.
fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

mod ast_analysis;
mod config_analysis;
mod enrich;
mod provenance;
pub(crate) mod sem;
mod taint_analysis;

pub struct AnalysisContext<'a> {
    pub root_path: String,
    pub exclusions: Vec<String>,
    pub ruleset: RuleSet,
    pub py_files: &'a [PythonFile],
}

pub fn run_analysis(mut context: AnalysisContext) -> Vec<Issue> {
    // Apply disabled_rule_ids from [defaults] before scanning
    if !context.ruleset.defaults.disabled_rule_ids.is_empty() {
        let disabled: std::collections::HashSet<&str> = context.ruleset.defaults
            .disabled_rule_ids.iter().map(|s| s.as_str()).collect();
        let before = context.ruleset.rules.len();
        context.ruleset.rules.retain(|r| !disabled.contains(r.id.as_str()));
        let removed = before - context.ruleset.rules.len();
        if removed > 0 {
            vprintln!("[*] Disabled {} rules via [defaults].disabled_rule_ids", removed);
        }
    }
    vprintln!("[*] Starting analysis with {} rules", context.ruleset.rules.len());
    
    let root_path = Path::new(&context.root_path);
    let mut files_to_scan: Vec<String> = Vec::new();
    
    // Add common test fixture patterns to exclusions
    let mut enhanced_exclusions = context.exclusions.clone();
    enhanced_exclusions.extend(vec![
        "*/tests/fixtures/*".to_string(),
        "*/test/fixtures/*".to_string(),
        "*_test.py".to_string(),
        "*/test_*.py".to_string(),
    ]);
    // Precompile each exclusion pattern once — is_excluded() is called once per
    // file in the walk below and once per file again in the AST pass, so
    // re-parsing every glob pattern with WildMatch::new() on every call (and
    // twice per call, at that) adds up on large codebases.
    let compiled_exclusions = compile_exclusions(&enhanced_exclusions);

    for entry in WalkDir::new(root_path).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        // Collect all files (not just .py) for regex scanning
        let below = crate::rules::below_root(path.to_str().unwrap_or_default(), &context.root_path);
        if path.is_file() && !is_excluded(Path::new(below), &compiled_exclusions) {
            if let Some(s) = path.to_str() {
                files_to_scan.push(s.to_string());
            }
        }
    }
    
    vprintln!("[+] Found {} files to scan ({} non-Python)", files_to_scan.len(),
             files_to_scan.iter().filter(|f| !f.ends_with(".py")).count());

    // Scan all files with regex patterns
    let t_config = std::time::Instant::now();
    let mut issues: Vec<Issue> = files_to_scan
        .par_iter()
        .flat_map(|file_path| {
            if let Ok(content) = fs::read_to_string(file_path) {
                config_analysis::scan_file(file_path, &content, &context.ruleset)
            } else {
                Vec::new()
            }
        })
        .collect();
    vprintln!("[*] Pattern/config scan: {:.2}s → {} issues", t_config.elapsed().as_secs_f64(), issues.len());

    // Process Python files with AST analysis
    let t_ast = std::time::Instant::now();
    let python_issues: Vec<Issue> = context.py_files
        .par_iter()
        .flat_map(|py_file| {
            let mut findings = Vec::new();
            let below = crate::rules::below_root(&py_file.file_path, &context.root_path);
            if is_excluded(Path::new(below), &compiled_exclusions) {
                return findings;
            }
            if let Some(ast) = &py_file.ast {
                let ast_findings = ast_analysis::scan_ast(ast, &py_file.file_path, &py_file.content, &context.ruleset);
                findings.extend(ast_findings);
            }
            findings
        })
        .collect();
    vprintln!("[*] AST analysis: {:.2}s → {} issues", t_ast.elapsed().as_secs_f64(), python_issues.len());
    issues.extend(python_issues);

    // Build the call graph and run taint analysis
    let t_callgraph = std::time::Instant::now();
    // Lazily built structural index (functions, qualnames, framework/route facts): it names the functions and
    // resolves the calls the taint engine links, and describes findings.
    let sem = sem::SemIndex::new(context.py_files);
    let call_graph = call_graph_builder::build_call_graph(context.py_files, &context.root_path, &sem);
    let calls = sem::calls::CallResolver::build(&sem, &call_graph.entries, &context.root_path);
    vprintln!("[*] Call graph build: {:.2}s", t_callgraph.elapsed().as_secs_f64());
    // Lines of the AST/pattern findings found so far: the taint pass observes (without influencing)
    // whether the calls on those lines receive tainted arguments.
    let mut probe_lines: HashMap<String, std::collections::BTreeSet<usize>> = HashMap::new();
    for i in &issues {
        probe_lines.entry(i.file_path.clone()).or_default().insert(i.line_number);
    }
    let (taint_issues, probes) = taint_analysis::analyze_program_for_taint(&call_graph, &calls, &context.ruleset, &sem, &probe_lines);
    vprintln!("[+] Found {} issues from taint analysis", taint_issues.len());
    issues.extend(taint_issues);
    
    // Same finding reported by several engines (pattern/AST/taint): keep the first issue, but let it
    // carry the taint engine's payload (source, trace) when the survivor has none.
    let mut first_by_fp: HashMap<String, usize> = HashMap::new();
    let mut deduped: Vec<Issue> = Vec::with_capacity(issues.len());
    for issue in issues {
        let fp = issue.get_fingerprint();
        match first_by_fp.get(&fp) {
            None => {
                first_by_fp.insert(fp, deduped.len());
                deduped.push(issue);
            }
            Some(&i) => {
                if enrich::is_taint_payload(&issue.semantic_json) && !enrich::is_taint_payload(&deduped[i].semantic_json) {
                    deduped[i].semantic_json = issue.semantic_json;
                }
            }
        }
    }
    let issues = deduped;

    // Cross-rule dedup by CWE: at the same (file, line), rules sharing a CWE
    // describe one vulnerability — keep the highest severity. Distinct CWEs
    // stay distinct so `os.system(eval(x))` reports both CWE-78 and CWE-94.
    //
    // Findings the taint engine reports only because of the request-object model (`additive`)
    // take part in this dedup among themselves, but never displace or merge away a finding the
    // rules alone produced at the same location: they are resolved against the rule-defined
    // survivors afterwards (see below), so the established issue set never shrinks.
    let (additive_issues, issues): (Vec<Issue>, Vec<Issue>) = issues.into_iter().partition(|i| i.additive);
    let mut by_cwe_loc: HashMap<(String, usize, String), Issue> = HashMap::new();
    let mut uncategorized: Vec<Issue> = Vec::new();
    for issue in issues {
        match &issue.cwe {
            Some(cwe) => {
                let key = (issue.file_path.clone(), issue.line_number, cwe.clone());
                match by_cwe_loc.get_mut(&key) {
                    Some(existing) => {
                        let new_rank = severity_rank(&issue.severity);
                        let old_rank = severity_rank(&existing.severity);
                        if new_rank > old_rank
                            || (new_rank == old_rank && issue.rule_id < existing.rule_id)
                        {
                            // the survivor keeps its own identity; a taint payload of the merged
                            // duplicate (same file/line/CWE) is carried over when it has none
                            let mut winner = issue;
                            if enrich::is_taint_payload(&existing.semantic_json) && !enrich::is_taint_payload(&winner.semantic_json) {
                                winner.semantic_json = existing.semantic_json.take();
                            }
                            *existing = winner;
                        } else if enrich::is_taint_payload(&issue.semantic_json) && !enrich::is_taint_payload(&existing.semantic_json) {
                            existing.semantic_json = issue.semantic_json;
                        }
                    }
                    None => { by_cwe_loc.insert(key, issue); }
                }
            }
            None => uncategorized.push(issue),
        }
    }
    // additive findings: the better of each (file, line, CWE) group, then merged into the established
    // survivor of that location when there is one (it keeps its identity and gains the payload)
    let mut additive_sorted = additive_issues;
    additive_sorted.sort_by(|a, b| {
        (&a.file_path, a.line_number, &a.rule_id, &a.semantic_json).cmp(&(&b.file_path, b.line_number, &b.rule_id, &b.semantic_json))
    });
    let mut additive_by_loc: HashMap<(String, usize, String), Issue> = HashMap::new();
    for issue in additive_sorted {
        match &issue.cwe {
            Some(cwe) => {
                let key = (issue.file_path.clone(), issue.line_number, cwe.clone());
                if let Some(existing) = by_cwe_loc.get_mut(&key) {
                    if enrich::is_taint_payload(&issue.semantic_json) && !enrich::is_taint_payload(&existing.semantic_json) {
                        existing.semantic_json = issue.semantic_json;
                    }
                    continue;
                }
                match additive_by_loc.get_mut(&key) {
                    Some(existing) => {
                        let new_rank = severity_rank(&issue.severity);
                        let old_rank = severity_rank(&existing.severity);
                        if new_rank > old_rank || (new_rank == old_rank && issue.rule_id < existing.rule_id) {
                            *existing = issue;
                        }
                    }
                    None => {
                        additive_by_loc.insert(key, issue);
                    }
                }
            }
            // no CWE: the legacy per-rule behaviour (the fingerprint dedup above already ran)
            None => uncategorized.push(issue),
        }
    }
    let merged = by_cwe_loc.len() + additive_by_loc.len();
    let mut issues: Vec<Issue> = by_cwe_loc.into_values().collect();
    issues.extend(additive_by_loc.into_values());
    issues.extend(uncategorized);

    // Describe the surviving AST/pattern findings (taint findings already carry their payload) and
    // return a deterministic order: the maps above iterate in an unspecified order.
    enrich::enrich_issues(&sem, &context.ruleset, &mut issues, &probes);
    issues.sort_by(|a, b| {
        (&a.file_path, a.line_number, &a.rule_id, &a.code).cmp(&(&b.file_path, b.line_number, &b.rule_id, &b.code))
    });

    let untagged = issues.len() - merged;
    if untagged > 0 {
        vprintln!(
            "[*] Total issues after deduplication: {} (CWE-tagged: {}, untagged: {})",
            issues.len(), merged, untagged
        );
    } else {
        vprintln!("[*] Total issues after deduplication: {}", issues.len());
    }
    issues
}

/// Either a precompiled glob pattern or a plain substring, decided once at
/// compile time (see `compile_exclusions`) instead of re-inspecting the raw
/// string and reparsing the glob on every file checked.
enum ExclusionPattern {
    Glob(wildmatch::WildMatch),
    Substring(String),
}

fn compile_exclusions(exclusions: &[String]) -> Vec<ExclusionPattern> {
    exclusions.iter().map(|ex| {
        if ex.contains('*') {
            ExclusionPattern::Glob(wildmatch::WildMatch::new(ex))
        } else {
            ExclusionPattern::Substring(ex.clone())
        }
    }).collect()
}

fn is_excluded(path: &Path, exclusions: &[ExclusionPattern]) -> bool {
    let path_str = path.to_str().unwrap_or_default();
    let path_filename = path.file_name().and_then(|s| s.to_str()).unwrap_or_default();

    exclusions.iter().any(|ex| match ex {
        ExclusionPattern::Glob(pattern) => {
            pattern.matches(path_str) || pattern.matches(path_filename)
        }
        ExclusionPattern::Substring(s) => {
            path_str.contains(s.as_str()) || path_filename.contains(s.as_str())
        }
    })
}

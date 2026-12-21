use crate::ast_parser::AstNode;
use crate::graph::call_graph_builder::CallGraph;
use crate::graph::cfg_builder::build_cfg;
use crate::graph::representation::{BasicBlock, BlockId, ControlFlowGraph};
use crate::issues::Issue;
use crate::rules::{RuleSet, TaintSinkRule};
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use super::enrich::ProbeMap;
use super::provenance::{holds_odoo_domain, is_source_call, merge_preds, odoo_key, FlowCx, FnEnv, FuncProvOut, GlobalProv, ProbeRecord};
use super::sem::astutil::{const_str, fstr, function_params, subscript_key, walk};
use super::sem::calls::{CallResolver, ParamLayout};
use super::sem::flow::shape_of;
use super::sem::models;
use super::sem::payload::{self, SinkSite, TaintFinding};
use super::sem::requests::{ReqView, REQ_NAME};
use super::sem::trace::{best_of, offer, Chain, ProvMap, Shape, StepKind};
use super::sem::SemIndex;

/// Provenance of a value — universal Python semantics, no framework knowledge.
///
/// The provenance lattice (least trusted → most trusted):
///   HttpRequest → ShellSanitized → OperatorConfig → DeveloperDefined / SystemGenerated
///
/// HttpRequest and ShellSanitized are attacker-controlled (trigger most sinks).
/// ShellSanitized specifically does NOT trigger shell injection sinks (PY102/SHELL*).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TaintOrigin {
    /// Attacker-controlled: request.GET.get(), request.POST, cookies, body,
    /// HTTP API responses (.json(), iter_lines()), CLI arguments.
    HttpRequest,

    /// Attacker-controlled data that has been through shlex.quote().
    /// Safe for shell metacharacter injection (PY102) — shlex.quote prevents that.
    /// Still dangerous for: path traversal (PATH813), f-string injection (FSTRING867),
    /// file open (OPEN1149), URL injection (SSRF_001), SQL injection (PY101).
    ShellSanitized,

    /// Attacker-controlled data that has been through html.escape() or format_html().
    /// Safe for HTML XSS — still dangerous for SQL, shell, path, URLs.
    HtmlSanitized,

    /// Attacker-controlled data that has been through quote_name() or similar SQL sanitizers.
    /// Safe for SQL identifier injection — still dangerous for shell, path, HTML.
    SqlSanitized,

    /// Operator-controlled: os.environ.get(), config files loaded at startup.
    OperatorConfig,

    /// Developer-defined: string literals, class attributes, module constants.
    DeveloperDefined,

    /// System-generated: tempfile.*, uuid4(), os.urandom(), secrets.*.
    SystemGenerated,

    /// Attacker-controlled input the engine knows only through the request-object model
    /// (`sem::requests`: reads off a request object, URL variables of resolved handlers). It behaves
    /// exactly like `HttpRequest`; the separate variant lets a finding be classified as *additive*
    /// ("reported only because of that model") and kept from displacing findings the rules alone
    /// already produced.
    ReqInput,

    /// The search domain an Odoo model's `_search` override receives (`sem::odoo`): a signed-in user chooses it.
    /// It serves one class only: it triggers the sinks whose policy is `odoo_domain` (a search of it as superuser)
    /// and no other, and it crosses no call boundary but the local callback the domain hands its conditions to
    /// (`map_conditions`), so a domain passed on to the ORM's own search never taints the ORM itself.
    OdooDomain,

    /// The value of a function's positional parameter `i` (numbered as its callers number their arguments), in the
    /// analysis that computes the function's summary only (`analyze_function_taint`'s `summary_mode`): no sink takes
    /// it, and a `return` that carries it makes a call's result carry the taint of that call's own argument `i`.
    Param(u16),

    // Legacy — kept for backward compatibility
    External,
}

impl TaintOrigin {
    /// True if this origin is attacker-controlled and should trigger sink findings.
    ///
    /// HtmlSanitized and SqlSanitized are NOT attacker-controlled for general sinks:
    /// - html.escape/format_html/conditional_escape are complete XSS mitigations
    /// - quote_name is a complete SQL injection mitigation
    /// These sanitizers clear taint for all sinks — they were comprehensive mitigations.
    ///
    /// ShellSanitized IS still attacker-controlled for non-shell sinks:
    /// - shlex.quote prevents shell injection but NOT path traversal, f-string, SSRF, SQL
    /// - So ShellSanitized data still triggers PATH813, OPEN1149, FSTRING867, SSRF_001, PY101
    pub fn is_attacker_controlled(&self) -> bool {
        matches!(self,
            TaintOrigin::HttpRequest |
            TaintOrigin::ReqInput |
            TaintOrigin::External |
            TaintOrigin::ShellSanitized
        )
    }

    /// True only for HttpRequest/External — not ShellSanitized.
    /// Used by shell injection sinks (PY102, SHELL*): shlex.quote is a valid mitigation.
    pub fn is_shell_injectable(&self) -> bool {
        matches!(self, TaintOrigin::HttpRequest | TaintOrigin::ReqInput | TaintOrigin::External)
    }

    /// True if this origin should still trigger SQL sinks.
    /// ShellSanitized is still SQL-injectable (shlex.quote doesn't sanitize SQL).
    pub fn is_sql_injectable(&self) -> bool {
        matches!(self, TaintOrigin::HttpRequest | TaintOrigin::ReqInput | TaintOrigin::External | TaintOrigin::ShellSanitized)
    }

    /// Convert a sanitizer's transforms_to string to a TaintOrigin.
    pub fn from_transforms_to(s: &str) -> Option<Self> {
        match s {
            "ShellSanitized" => Some(TaintOrigin::ShellSanitized),
            "HtmlSanitized"  => Some(TaintOrigin::HtmlSanitized),
            "SqlSanitized"   => Some(TaintOrigin::SqlSanitized),
            _                => None,
        }
    }
}

/// Subscript containers the engine treats as attacker-controlled (`request.GET["k"]`, ...).
pub(crate) const HTTP_CONTAINERS: &[&str] = &[
    "request.GET", "request.POST", "request.FILES",
    "request.COOKIES", "request.META", "request.headers",
    "request.args", "request.form", "request.values",
    "request.json",
];

/// Does any argument slot carry an origin the rules produce (everything but `ReqInput`)?
fn has_rule_origin(sets: &[HashSet<TaintOrigin>]) -> bool {
    sets.iter().any(|s| s.iter().any(|o| *o != TaintOrigin::ReqInput))
}

/// Does any argument slot carry the request-model origin?
fn has_req_origin(sets: &[HashSet<TaintOrigin>]) -> bool {
    sets.iter().any(|s| s.contains(&TaintOrigin::ReqInput))
}

/// Key of the call-site taint (and provenance) the conditions of an Odoo search domain give the first parameter of the
/// local callback with id `id` (`domain.map_conditions(adapt_condition)`, see `callback_of_tainted`): apart from the
/// arguments callers pass it, and explained under `odoo_key`. The NUL prefix cannot collide with an id.
fn callback_key(id: &str) -> String {
    format!("\u{0}cb:{}", id)
}

/// Per-block taint state: maps variable names to their taint origins.
/// If a variable is not in the map, it is untainted (safe).
pub(super) type TaintState = HashMap<String, HashSet<TaintOrigin>>;

/// Summary of a function's taint behavior, whoever calls it
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct FunctionSummary {
    /// True if the function returns a value its own sources taint (not the arguments of its callers)
    pub(super) returns_external_taint: bool,
    /// True if the function returns a value the request-object model taints (`TaintOrigin::ReqInput`), its own reads
    pub(super) returns_req_input: bool,
    /// Bit `i`: the function returns a value derived from the parameter in slot `i` of its `ParamLayout`
    /// (`TaintOrigin::Param`), so a call's result carries the taint of the argument that call binds to it
    pub(super) returns_params: u64,
}

/// The most parameters (`ParamLayout` slots) whose flow to a `return` a summary records.
const MAX_SUMMARY_PARAMS: usize = 64;

/// The taint the result of `call` carries by the summaries of the functions it can run (`sem::calls`): their own
/// returned taint, and the taint of the call's own arguments they return. `None` when the call runs no function of
/// the project, or constructs an instance (its value is the instance, not what `__init__` returns).
pub(super) fn call_result_origins(
    call: &AstNode,
    state: &TaintState,
    rq: &ReqView,
    ruleset: &RuleSet,
    global_ctx: &GlobalTaintContext,
    file: u32,
) -> Option<HashSet<TaintOrigin>> {
    if global_ctx.calls.is_construction(file, call) {
        return None;
    }
    let mut resolved = false;
    let mut out: HashSet<TaintOrigin> = HashSet::new();
    for callee in global_ctx.calls.targets(file, call) {
        resolved = true;
        let summary = match global_ctx.summaries.get(callee) {
            Some(s) => s,
            None => continue,
        };
        if summary.returns_external_taint {
            out.insert(TaintOrigin::External);
        }
        if summary.returns_req_input {
            out.insert(TaintOrigin::ReqInput);
        }
        let layout = match global_ctx.calls.layout(callee) {
            Some(l) if summary.returns_params != 0 => l,
            _ => continue,
        };
        for slot in 0..layout.names.len().min(MAX_SUMMARY_PARAMS) {
            if summary.returns_params & (1u64 << slot) != 0 {
                if let Some(arg) = layout.argument(call, slot) {
                    for name in extract_names(arg, rq) {
                        if let Some(o) = state.get(&name) {
                            out.extend(o.iter().cloned());
                        }
                    }
                    out.extend(inline_source_origins(arg, rq, ruleset));
                }
            }
        }
    }
    if resolved { Some(out) } else { None }
}

/// The classes whose methods assigned `self.<attr>` a value with an origin `keep` accepts (sorted).
fn classes_with_attr(attrs: &HashMap<(u32, String), HashSet<TaintOrigin>>, keep: impl Fn(&TaintOrigin) -> bool) -> Vec<u32> {
    let mut out: Vec<u32> = attrs.iter().filter(|(_, o)| o.iter().any(|x| keep(x))).map(|((c, _), _)| *c).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Does the function with id `func_id` read through `self` an attribute a method of one of `writers` assigned?
fn reads_attr_of(calls: &CallResolver, func_id: &str, writers: &[u32]) -> bool {
    match calls.self_class(func_id) {
        Some(c) => writers.iter().any(|w| calls.shares_self(c, *w)),
        None => false,
    }
}

/// Global context for inter-procedural analysis
pub(super) struct GlobalTaintContext<'s, 'a> {
    /// Summaries for all functions in the program
    pub(super) summaries: HashMap<String, FunctionSummary>,

    /// The functions each call can run (`sem::calls`): the only links between functions.
    pub(super) calls: &'s CallResolver,

    /// Call-site taint: maps callee function id → per-parameter taint origins (and, under `callback_key`, the
    /// conditions of an Odoo search domain handed to a local callback).
    call_site_taints: HashMap<String, Vec<HashSet<TaintOrigin>>>,

    /// Class attribute taint: (class number, attribute) → the origins a method of that class assigned `self.attr`
    /// (read by the methods of the classes sharing its `self`, `CallResolver::shares_self`).
    class_attr_taints: HashMap<(u32, String), HashSet<TaintOrigin>>,

    /// CFG cache: pre-built control flow graphs for all functions.
    /// build_cfg() is expensive (AST traversal + graph construction).
    /// Caching avoids rebuilding the same CFG in each iteration and the final pass.
    cfg_cache: HashMap<String, ControlFlowGraph>,

    /// Structural index used to describe findings (read-only; never consulted for detection).
    sem: &'s SemIndex<'a>,

    /// Provenance of values crossing function boundaries (side tables beside the sets above).
    pub(super) gprov: GlobalProv,

    /// Lines of AST/pattern findings per file: observed (never influenced) by the final pass.
    probe_lines: &'s HashMap<String, BTreeSet<usize>>,
}

/// Context for the intra-procedural fixed-point worklist algorithm
struct TaintContext {
    /// Entry taint state for each block
    entry_states: HashMap<BlockId, TaintState>,
    /// Exit taint state for each block
    exit_states: HashMap<BlockId, TaintState>,
    /// Provenance beside the states (never compared by the fixpoint).
    entry_provs: HashMap<BlockId, ProvMap>,
    exit_provs: HashMap<BlockId, ProvMap>,
}

impl TaintContext {
    fn new() -> Self {
        Self {
            entry_states: HashMap::new(),
            exit_states: HashMap::new(),
            entry_provs: HashMap::new(),
            exit_provs: HashMap::new(),
        }
    }
}

// Main entry point for inter-procedural taint analysis
pub fn analyze_program_for_taint(
    call_graph: &CallGraph,
    calls: &CallResolver,
    ruleset: &RuleSet,
    sem: &SemIndex<'_>,
    probe_lines: &HashMap<String, BTreeSet<usize>>,
) -> (Vec<Issue>, ProbeMap) {
    let t0 = std::time::Instant::now();
    vprintln!("[*] Starting inter-procedural taint analysis with {} functions", call_graph.functions.len());

    // Pre-build all CFGs once — reuse across convergence iterations and final pass.
    // Parallel build using Rayon: each function's CFG is independent.
    vprintln!("[*] Pre-building CFGs for {} functions (parallel)...", call_graph.functions.len());
    let cfg_cache: HashMap<String, ControlFlowGraph> = call_graph.functions
        .par_iter()
        .map(|(func_id, func_node)| (func_id.clone(), build_cfg(func_node)))
        .collect();
    vprintln!("[*] CFG pre-build: {:.2}s", t0.elapsed().as_secs_f64());

    let mut global_ctx = GlobalTaintContext {
        summaries: HashMap::new(),
        calls,
        call_site_taints: HashMap::new(),
        class_attr_taints: HashMap::new(),
        cfg_cache,
        sem,
        gprov: GlobalProv::default(),
        probe_lines,
    };

    // Initialize summaries for all functions
    for func_id in call_graph.functions.keys() {
        global_ctx.summaries.insert(func_id.clone(), FunctionSummary::default() as FunctionSummary);
    }
    
    let mut all_issues = Vec::new();
    let mut iterations = 0;
    const MAX_GLOBAL_ITERATIONS: usize = 10;

    // Pre-compute which files contain any taint source marker.
    // Functions in files with NO taint markers cannot have internal taint sources —
    // they may only receive taint from callers (handled by lazy call_site_taint filter).
    // This pre-filter eliminates ~80% of function analyses in typical codebases.
    const FILE_TAINT_MARKERS: &[&str] = &[
        // Django request access
        "request.GET", "request.POST", "request.FILES", "request.COOKIES",
        "request.META", "request.headers",
        // Flask / generic request
        "request.get(", "request.args", "request.form",
        "request.values", "request.json",
        // Environment / CLI
        "os.environ.get", "sys.argv",
        // HTTP streaming
        ".iter_lines", ".iter_text", ".iter_raw", ".iter_bytes",
        // Deserialization
        "marshal.loads", "json.load(", "json.loads(",
        ".json()",       // HTTP response .json() method
        "input(",        // CLI interactive input
    ];

    let taint_active_files: std::collections::HashSet<&str> = call_graph.file_contents
        .iter()
        .filter(|(_, content)| FILE_TAINT_MARKERS.iter().any(|m| content.contains(m)))
        .map(|(path, _)| path.as_str())
        .collect();
    // Web-framework modules that handle a request: reads off the request object (`request.cookies`,
    // `await request.json()`, ...) and URL variables of registered handlers are sources (see
    // `sem::requests`) that no marker above spells. Functions of these modules the established filters
    // would skip are still analysed, but only what the request model adds is reported from them (the
    // established analysis stays exactly as it was).
    let request_active_files: std::collections::HashSet<&str> = call_graph.file_contents
        .iter()
        .filter(|(path, content)| {
            !taint_active_files.contains(path.as_str())
                && content.contains("request")
                && super::sem::frameworks::file_is_framework_related(content)
        })
        .map(|(path, _)| path.as_str())
        .collect();

    vprintln!("[*] Taint-active files: {}/{} ({:.0}% of total)",
             taint_active_files.len(),
             call_graph.file_contents.len(),
             100.0 * taint_active_files.len() as f64 / call_graph.file_contents.len().max(1) as f64);

    let t_convergence = std::time::Instant::now();
    // functions that call one whose summary changed in the previous round: what they compute from its result is stale
    let mut dirty: HashSet<String> = HashSet::new();
    loop {
        let t_iter = std::time::Instant::now();
        iterations += 1;
        let mut summaries_changed = false;

        // Each function's summary, whoever calls it (`summary_mode`): computed for every function in the first round,
        // then again for those calling one whose summary changed.
        let summary_results: Vec<(String, FunctionSummary, Option<Chain>)> = call_graph.functions
            .par_iter()
            .filter(|(func_id, _)| iterations == 1 || dirty.contains(func_id.as_str()))
            .map(|(func_id, func_node)| {
                let cfg_owned;
                let cfg = match global_ctx.cfg_cache.get(func_id.as_str()) {
                    Some(c) => c,
                    None => { cfg_owned = build_cfg(func_node); &cfg_owned }
                };
                let file_path: &str = func_id.split("::").next().unwrap_or("");
                let default_content = String::new();
                let content = call_graph.file_contents.get(file_path).unwrap_or(&default_content);
                let (summary, _, _, _, prov_out) =
                    analyze_function_taint(&cfg, func_id, func_node, ruleset, file_path, content, &global_ctx, false, false, true);
                (func_id.clone(), summary, prov_out.ret)
            })
            .collect();

        // Analyze functions IN PARALLEL using Rayon.
        // Each function reads global_ctx (immutable snapshot of this iteration's state)
        // and returns (func_id, summary, call_sites, class_attrs).
        // Results are merged serially after all parallel analyses complete.
        // What triggers a re-analysis. The established triggers look at origins the rules produce
        // (`rule` below); taint that only the request model knows (`ReqInput`) triggers the analysis too,
        // but such a function ("req-only") may only contribute `ReqInput` information to the global
        // state, so the established part of the state evolves exactly as it always did.
        let classes_with_rule_attr = classes_with_attr(&global_ctx.class_attr_taints, |o| *o != TaintOrigin::ReqInput);
        let classes_with_req_attr = classes_with_attr(&global_ctx.class_attr_taints, |o| *o == TaintOrigin::ReqInput);
        let rule_trigger = |func_id: &str, func_node: &AstNode| -> bool {
            let file_path = func_id.split("::").next().unwrap_or("");
            let content = call_graph.file_contents.get(file_path).map(|c| c.as_str());
            !extract_cli_tainted_params(func_node).is_empty()
                || !mcp_tool_params(global_ctx.sem, file_path, content, func_node).is_empty()
                || !odoo_search_params(global_ctx.sem, file_path, content, func_node).is_empty()
                || !odoo_route_params(global_ctx.sem, file_path, content, func_node).is_empty()
                || global_ctx.call_site_taints.get(func_id).map_or(false, |s| has_rule_origin(s))
                || global_ctx.call_site_taints.get(&callback_key(func_id)).map_or(false, |s| has_rule_origin(s))
                || reads_attr_of(calls, func_id, &classes_with_rule_attr)
        };
        let req_trigger = |func_id: &str, _func_node: &AstNode| -> bool {
            global_ctx.call_site_taints.get(func_id).map_or(false, |s| has_req_origin(s))
                || reads_attr_of(calls, func_id, &classes_with_req_attr)
        };

        let iter_results: Vec<(String, FunctionSummary,
                                HashMap<String, Vec<HashSet<TaintOrigin>>>,
                                HashMap<(u32, String), HashSet<TaintOrigin>>,
                                FuncProvOut,
                                bool)> =
            call_graph.functions
                .par_iter()
                .filter(|(func_id, func_node)| {
                    if iterations == 1 { return true; }
                    rule_trigger(func_id, func_node) || req_trigger(func_id, func_node) || dirty.contains(func_id.as_str())
                })
                .map(|(func_id, func_node)| {
                    let cfg_owned;
                    let cfg = match global_ctx.cfg_cache.get(func_id.as_str()) {
                        Some(c) => c,
                        None => { cfg_owned = build_cfg(func_node); &cfg_owned }
                    };
                    let file_path: &str = func_id.split("::").next().unwrap_or("");
                    let default_content = String::new();
                    let content = call_graph.file_contents.get(file_path)
                        .unwrap_or(&default_content);
                    let (summary, call_sites, class_attrs, _issues, prov_out) =
                        analyze_function_taint(&cfg, func_id, func_node, ruleset, file_path, content, &global_ctx, false, false, false);
                    let req_only = iterations > 1 && !rule_trigger(func_id, func_node) && !dirty.contains(func_id.as_str());
                    (func_id.clone(), summary, call_sites, class_attrs, prov_out, req_only)
                })
                .collect();

        // Serial merge of parallel results into global_ctx: the summaries (and the chains explaining what a function
        // returns of its own) of the summary runs, then the call sites and class attributes of the others
        let mut changed_summaries: Vec<String> = Vec::new();
        for (func_id, new_summary, ret) in summary_results {
            global_ctx.gprov.merge(&func_id, FuncProvOut { ret, ..FuncProvOut::default() });
            if global_ctx.summaries.get(&func_id) != Some(&new_summary) {
                vprintln!("[*] Summary changed for {}", func_id);
                global_ctx.summaries.insert(func_id.clone(), new_summary);
                changed_summaries.push(func_id);
                summaries_changed = true;
            }
        }
        dirty = changed_summaries.iter().flat_map(|id| calls.callers_of(id)).map(|s| s.to_string()).collect();
        for (func_id, _summary, mut new_call_sites, mut new_class_attrs, mut prov_out, req_only) in iter_results {
            // what a function returns is its summary run's to explain
            prov_out.ret = None;
            if req_only {
                // explanations follow the same rule: only request-rooted chains may be offered
                for (_, chains) in prov_out.call_sites.iter_mut() {
                    for slot in chains.iter_mut() {
                        if slot.as_ref().map_or(false, |c| !c.is_weak()) {
                            *slot = None;
                        }
                    }
                }
                prov_out.class_attrs.retain(|_, c| c.is_weak());
            }
            // provenance is merged beside (never into) the taint sets; it cannot affect convergence
            global_ctx.gprov.merge(&func_id, prov_out);
            if req_only {
                // the established analysis would not have looked at this function again: keep only
                // what the request model adds
                for (_, slots) in new_call_sites.iter_mut() {
                    for slot in slots.iter_mut() {
                        slot.retain(|o| *o == TaintOrigin::ReqInput);
                    }
                }
                new_call_sites.retain(|_, slots| slots.iter().any(|s| !s.is_empty()));
                for (_, origins) in new_class_attrs.iter_mut() {
                    origins.retain(|o| *o == TaintOrigin::ReqInput);
                }
                new_class_attrs.retain(|_, origins| !origins.is_empty());
            }
            for (callee, param_taints) in new_call_sites {
                let entry = global_ctx.call_site_taints
                    .entry(callee)
                    .or_insert_with(Vec::new);
                let mut changed = false;
                for (i, origins) in param_taints.iter().enumerate() {
                    if i >= entry.len() { entry.resize(i + 1, HashSet::new()); }
                    let before_len = entry[i].len();
                    entry[i].extend(origins.iter().cloned());
                    if entry[i].len() > before_len { changed = true; }
                }
                if changed { summaries_changed = true; }
            }
            for (key, origins) in new_class_attrs {
                let entry = global_ctx.class_attr_taints
                    .entry(key).or_insert_with(HashSet::new);
                let before_len = entry.len();
                entry.extend(origins.iter().cloned());
                if entry.len() > before_len { summaries_changed = true; }
            }
        }

        vprintln!("[*] Iteration {} done in {:.2}s", iterations, t_iter.elapsed().as_secs_f64());
        if !summaries_changed || iterations >= MAX_GLOBAL_ITERATIONS {
            if summaries_changed {
                vprintln!("[!] Warning: Max global iterations reached without convergence");
            } else {
                vprintln!("[+] Global convergence reached after {} iterations in {:.2}s total",
                         iterations, t_convergence.elapsed().as_secs_f64());
            }
            break;
        }
    }

    // ── Final issue collection pass ──────────────────────────────────────────
    // After convergence: collect issues using the converged global_ctx.
    //
    // Optimization: for large codebases (>5k functions), apply a file-level
    // pre-filter to skip the ~80% of functions in files with no taint markers.
    // These functions cannot produce findings since they have no taint sources.
    // For small codebases, the filter overhead outweighs the savings — use
    // the simpler full par_iter which has lower overhead.
    const FILE_FILTER_THRESHOLD: usize = 5_000;
    let use_file_filter = call_graph.functions.len() > FILE_FILTER_THRESHOLD;

    let t_final_start = std::time::Instant::now();
    let parallel_issues: Vec<(Vec<Issue>, Vec<ProbeRecord>)> = if use_file_filter {
        let classes_with_req_attr = classes_with_attr(&global_ctx.class_attr_taints, |o| *o == TaintOrigin::ReqInput);
        // (function, additive_only): functions the established filter keeps are analysed as always; the
        // ones only the request model keeps report additive findings only
        let final_func_ids: Vec<(&String, bool)> = call_graph.functions
            .keys()
            .filter_map(|func_id| {
                let file_path = func_id.split("::").next().unwrap_or("");
                if taint_active_files.contains(file_path) { return Some((func_id, false)); }
                let func_node = call_graph.functions.get(func_id)?;
                if !extract_cli_tainted_params(func_node).is_empty() { return Some((func_id, false)); }
                let content = call_graph.file_contents.get(file_path).map(|c| c.as_str());
                if !mcp_tool_params(global_ctx.sem, file_path, content, func_node).is_empty()
                    || !odoo_search_params(global_ctx.sem, file_path, content, func_node).is_empty()
                    || !odoo_route_params(global_ctx.sem, file_path, content, func_node).is_empty()
                {
                    return Some((func_id, false));
                }
                let call_sites = global_ctx.call_site_taints.get(func_id.as_str());
                if call_sites.map_or(false, |s| has_rule_origin(s)) { return Some((func_id, false)); }
                // a local callback a tainted object hands its conditions to
                if global_ctx.call_site_taints.get(&callback_key(func_id)).map_or(false, |s| has_rule_origin(s)) {
                    return Some((func_id, false));
                }
                if request_active_files.contains(file_path)
                    || call_sites.map_or(false, |s| has_req_origin(s))
                    || reads_attr_of(calls, func_id, &classes_with_req_attr)
                {
                    return Some((func_id, true));
                }
                None
            })
            .collect();
        vprintln!("[*] Final pass (parallel+filter): {}/{} functions ({}% filtered out)",
                 final_func_ids.len(), call_graph.functions.len(),
                 100 - 100 * final_func_ids.len() / call_graph.functions.len().max(1));
        final_func_ids
            .par_iter()
            .filter_map(|(func_id, additive_only)| call_graph.functions.get(*func_id).map(|fn_node| {
                let cfg_owned;
                let cfg = match global_ctx.cfg_cache.get(*func_id) {
                    Some(c) => c,
                    None => { cfg_owned = build_cfg(fn_node); &cfg_owned }
                };
                let file_path: &str = func_id.split("::").next().unwrap_or("");
                let default_content = String::new();
                let content = call_graph.file_contents.get(file_path).unwrap_or(&default_content);
                let (_, _, _, issues, prov_out) = analyze_function_taint(
                    &cfg, func_id, fn_node, ruleset, file_path, content, &global_ctx, true, *additive_only, false
                );
                (issues, prov_out.probes)
            }))
            .collect()
    } else {
        let t_final = t_final_start;
        vprintln!("[*] Final pass (parallel): {} functions...", call_graph.functions.len());
        let result = call_graph.functions
            .par_iter()
            .map(|(func_id, func_node)| {
                let cfg_owned;
                let cfg = match global_ctx.cfg_cache.get(func_id.as_str()) {
                    Some(c) => c,
                    None => { cfg_owned = build_cfg(func_node); &cfg_owned }
                };
                let file_path: &str = func_id.split("::").next().unwrap_or("");
                let default_content = String::new();
                let content = call_graph.file_contents.get(file_path).unwrap_or(&default_content);
                let (_, _, _, issues, prov_out) = analyze_function_taint(
                    &cfg, func_id, func_node, ruleset, file_path, content, &global_ctx, true, false, false
                );
                (issues, prov_out.probes)
            })
            .collect();
        vprintln!("[*] Final pass done in {:.2}s", t_final.elapsed().as_secs_f64());
        result
    };
    let mut probe_map: ProbeMap = HashMap::new();
    let mut probe_span: HashMap<(String, u32, u32), u32> = HashMap::new();
    for (issues, probes) in parallel_issues {
        all_issues.extend(issues);
        for p in probes {
            // narrowest observing statement wins; ties go to the better (shorter) chain
            let better = match probe_span.get(&p.key) {
                None => true,
                Some(&len) if p.span_len < len => true,
                Some(&len) if p.span_len == len => match (&p.hit.chain, probe_map.get(&p.key).and_then(|h| h.chain.as_ref())) {
                    (Some(new), Some(old)) => new.is_better_than(old),
                    _ => false,
                },
                _ => false,
            };
            if better {
                probe_span.insert(p.key.clone(), p.span_len);
                probe_map.insert(p.key, p.hit);
            }
        }
    }
    vprintln!("[*] Total taint analysis: {:.2}s", t0.elapsed().as_secs_f64());

    // Deduplicate issues. The parallel pass returns them in an unspecified order, so sort first:
    // when two findings share a fingerprint (same rule/file/line/code) the survivor - and with it
    // the semantic payload - is then always the same one.
    all_issues.sort_by(|a, b| {
        (&a.file_path, a.line_number, &a.rule_id, a.additive, a.semantic_rank, &a.semantic_json)
            .cmp(&(&b.file_path, b.line_number, &b.rule_id, b.additive, b.semantic_rank, &b.semantic_json))
    });
    let mut unique_issues = Vec::new();
    let mut seen_fingerprints = HashSet::new();
    for issue in all_issues {
        let fp = issue.get_fingerprint();
        if !seen_fingerprints.contains(&fp) {
            seen_fingerprints.insert(fp);
            unique_issues.push(issue);
        }
    }

    vprintln!("[+] Found {} unique taint issues", unique_issues.len());
    (unique_issues, probe_map)
}

/// Return type: (summary, call_site_taints, class_attr_taints, issues)
/// - call_site_taints: Map<callee id, Vec<taint_per_param>> — collected at each call site, for each function the
///   call can run (`sem::calls`), in the slots of the callee's `ParamLayout`
/// - class_attr_taints: Map<(class number, attr), origins> — from `self.attr = tainted` assignments
fn analyze_function_taint(
    cfg: &ControlFlowGraph,
    func_id: &str,
    func_node: &AstNode,
    ruleset: &RuleSet,
    file_path: &str,
    content: &str,
    global_ctx: &GlobalTaintContext,
    emit: bool,
    additive_only: bool,
    summary_mode: bool,
) -> (FunctionSummary, HashMap<String, Vec<HashSet<TaintOrigin>>>, HashMap<(u32, String), HashSet<TaintOrigin>>, Vec<Issue>, FuncProvOut) {
    let mut ctx = TaintContext::new();
    let mut env = FnEnv::new(global_ctx.sem, file_path, func_node, ruleset, emit, if emit { global_ctx.probe_lines.get(file_path) } else { None });
    env.additive_only = additive_only;
    if additive_only && !env.rq.is_active() && env.seeds.is_empty() {
        // nothing in this function reads the request and nothing seeds it: unless request-model taint
        // reaches it from outside there is nothing to report
        let from_callers = global_ctx.call_site_taints.get(func_id).map_or(false, |s| has_req_origin(s));
        let from_class = reads_attr_of(global_ctx.calls, func_id,
            &classes_with_attr(&global_ctx.class_attr_taints, |o| *o == TaintOrigin::ReqInput));
        if !from_callers && !from_class {
            return (FunctionSummary::default(), HashMap::new(), HashMap::new(), Vec::new(), FuncProvOut::default());
        }
    }
    let env = env;
    let mut prov_out = FuncProvOut::default();
    let mut initial_prov = ProvMap::new();
    let param_nodes: HashMap<&str, &AstNode> = function_params(func_node).into_iter().collect();
    
    let mut initial_state = TaintState::new();
    
    // Seed 1: decorator-detected entry-point parameters.
    let mut entry_params = extract_cli_tainted_params(func_node);
    // ... and the parameters of an MCP tool: the client that calls the tool chooses them
    for param in mcp_tool_params(global_ctx.sem, file_path, Some(content), func_node) {
        if !entry_params.http.contains(&param) {
            entry_params.http.push(param);
        }
    }
    // ... and the parameters of an Odoo controller route: the request chooses them
    for param in odoo_route_params(global_ctx.sem, file_path, Some(content), func_node) {
        if !entry_params.http.contains(&param) {
            entry_params.http.push(param);
        }
    }
    // HTTP params (routes, API endpoints) → HttpRequest: attacker-controlled via network
    {
        let seed_cx = FlowCx::new(&env, ProvMap::new());
        for param in &entry_params.http {
            let mut origins = HashSet::new();
            origins.insert(TaintOrigin::HttpRequest);
            initial_state.insert(param.clone(), origins);
            if let Some(arg) = param_nodes.get(param.as_str()) {
                offer(&mut initial_prov, param, seed_cx.param_seed(param, arg));
            }
        }
        // the domain of an Odoo model's `_search` override → OdooDomain: the caller of any search on the model chooses
        // it (only the sinks of a search of it as superuser take it, see `TaintOrigin::OdooDomain`); its chain lives
        // under a key of its own (`odoo_key`), beside any explanation callers give the same parameter
        for param in odoo_search_params(global_ctx.sem, file_path, Some(content), func_node) {
            if initial_state.contains_key(&param) {
                continue;
            }
            let mut origins = HashSet::new();
            origins.insert(TaintOrigin::OdooDomain);
            if let Some(arg) = param_nodes.get(param.as_str()) {
                offer(&mut initial_prov, &odoo_key(&param), seed_cx.param_seed(&param, arg));
            }
            initial_state.insert(param, origins);
        }
    }
    // Seed 1b: handlers the decorator detection above does not recognise (registered by call, class-based
    // views, `@api_view`, ...). Reads off the request object are tainted through the synthetic `REQ_NAME`
    // key; URL variables and the like are seeded as parameters. Never overrides a seed made above.
    if env.rq.is_active() {
        let mut origins = HashSet::new();
        origins.insert(TaintOrigin::ReqInput);
        initial_state.insert(REQ_NAME.to_string(), origins);
    }
    {
        let seed_cx = FlowCx::new(&env, ProvMap::new());
        for param in &env.seeds {
            if initial_state.contains_key(param) {
                continue;
            }
            let mut origins = HashSet::new();
            origins.insert(TaintOrigin::ReqInput);
            initial_state.insert(param.clone(), origins);
            if let Some(arg) = param_nodes.get(param.as_str()) {
                offer(&mut initial_prov, param, seed_cx.param_seed_weak(param, arg));
            }
        }
    }
    // CLI params (commands, options) → OperatorConfig: trusted operator chose these.
    // Sinks like PATH813/SSRF/PY102 check is_attacker_controlled() which returns false
    // for OperatorConfig, so they won't fire. FILE_DESERIALIZERS will upgrade file
    // *contents* to HttpRequest, preserving supply-chain detection.
    for param in &entry_params.operator {
        let mut origins = HashSet::new();
        origins.insert(TaintOrigin::OperatorConfig);
        initial_state.insert(param.clone(), origins);
    }

    // Seed 2: inter-procedural call-site taint — if callers passed tainted args,
    // seed the matching parameters with their accumulated taint.
    //
    // Call-site taint is recorded in the slots of the function's `ParamLayout`: the positional parameters (a method's
    // `self`/`cls` left out: the caller writes `obj.method(arg0)`), then the keyword-only ones.
    let layout = ParamLayout::of(func_node);
    // the calls that can run this function, and the tainted object that hands its conditions to this function as a
    // local callback (`domain.map_conditions(adapt_condition)`, see `map_conditions_callback`)
    let own_key = callback_key(func_id);
    if summary_mode {
        // the summary is the function's, whoever calls it: its parameters hold the markers of their slots, and
        // what its callers pass them is theirs to apply (`call_result_origins`)
        for (i, name) in layout.names.iter().enumerate().take(MAX_SUMMARY_PARAMS) {
            initial_state.entry(name.clone()).or_insert_with(HashSet::new).insert(TaintOrigin::Param(i as u16));
        }
    }
    let seed_keys: &[&str] = if summary_mode { &[] } else { &[func_id, own_key.as_str()] };
    for key in seed_keys.iter().copied() {
        let param_taints = match global_ctx.call_site_taints.get(key) {
            Some(t) => t,
            None => continue,
        };
        let seed_cx = FlowCx::new(&env, ProvMap::new());
        for (i, origins) in param_taints.iter().enumerate() {
            if !origins.is_empty() {
                if let Some(param_name) = layout.names.get(i) {
                    let entry = initial_state.entry(param_name.clone()).or_insert_with(HashSet::new);
                    entry.extend(origins.iter().cloned());
                    if let Some(arg) = param_nodes.get(param_name.as_str()) {
                        let caller = global_ctx.gprov.call_sites.get(key).and_then(|v| v.get(i)).and_then(|c| c.as_ref());
                        // the callback's own key carries only an Odoo search domain, explained under its own key
                        let slot = if key == own_key { odoo_key(param_name) } else { param_name.clone() };
                        offer(&mut initial_prov, &slot, seed_cx.param_from_callers(caller, param_name, arg));
                    }
                }
            }
        }
    }

    // Seed 3: class attribute taint — a method of a class that shares this function's `self` (the class, its
    // bases, its subclasses, an Odoo model's classes: `CallResolver::shares_self`) assigned `self.attr = tainted`,
    // in any file: this function reads it through `self`, whatever called it.
    let own_class = global_ctx.calls.self_class(func_id);
    for ((writer, attr_name), origins) in &global_ctx.class_attr_taints {
        if own_class.map_or(false, |c| global_ctx.calls.shares_self(c, *writer)) && !origins.is_empty() {
            let key = format!("self.{}", attr_name);
            let entry = initial_state.entry(key).or_insert_with(HashSet::new);
            entry.extend(origins.iter().cloned());
            // Seed bare attr name for BinOp like `base / self.output_dir`
            let entry2 = initial_state.entry(attr_name.clone()).or_insert_with(HashSet::new);
            entry2.extend(origins.iter().cloned());
            let seed_cx = FlowCx::new(&env, ProvMap::new());
            let chain = global_ctx.gprov.class_attrs.get(&(*writer, attr_name.clone()));
            let seeded = seed_cx.field_seed(chain, attr_name, func_node);
            offer(&mut initial_prov, &format!("self.{}", attr_name), seeded.clone());
            offer(&mut initial_prov, attr_name, seeded);
        }
    }
    
    // Initialize blocks
    for block_id in cfg.blocks.keys() {
        ctx.entry_states.insert(*block_id, TaintState::new());
        ctx.exit_states.insert(*block_id, TaintState::new());
    }
    
    // Set entry block state
    ctx.entry_states.insert(cfg.entry, initial_state);
    ctx.entry_provs.insert(cfg.entry, initial_prov.clone());
    
    // Worklist algorithm
    let mut worklist: VecDeque<BlockId> = VecDeque::new();
    worklist.push_back(cfg.entry);
    let mut in_worklist: HashSet<BlockId> = HashSet::new();
    in_worklist.insert(cfg.entry);
    
    let mut iterations = 0;
    while let Some(block_id) = worklist.pop_front() {
        in_worklist.remove(&block_id);
        iterations += 1;
        if iterations > 1000 { break; }
        
        let block = match cfg.blocks.get(&block_id) {
            Some(b) => b,
            None => continue,
        };
        
        // Compute entry state
        let mut entry_state = if block_id == cfg.entry {
            ctx.entry_states.get(&cfg.entry).cloned().unwrap_or_default()
        } else {
            TaintState::new()
        };
        
        if block_id != cfg.entry {
             entry_state = compute_entry_state(block, &ctx.exit_states);
        } else {
            // Merge back-edges for entry block
            let back_edge_state = compute_entry_state(block, &ctx.exit_states);
            merge_states(&mut entry_state, &back_edge_state);
        }
        
        ctx.entry_states.insert(block_id, entry_state.clone());

        // Provenance entry map: shortest chain per variable over the predecessors' exit maps
        // (plus the seeds for the entry block). Purely informational.
        let mut entry_prov = if block_id == cfg.entry { initial_prov.clone() } else { ProvMap::new() };
        super::sem::trace::merge_into(
            &mut entry_prov,
            &merge_preds(block.predecessors.iter().filter_map(|p| ctx.exit_provs.get(p))),
        );
        ctx.entry_provs.insert(block_id, entry_prov.clone());
        let mut cx = FlowCx::new(&env, entry_prov);

        // Transfer function
        let (exit_state, _) = transfer_function(
            block,
            entry_state,
            ruleset,
            file_path,
            content,
            global_ctx,
            &mut cx,
        );
        ctx.exit_provs.insert(block_id, cx.prov);

        // Check change
        let prev_exit = ctx.exit_states.get(&block_id).cloned().unwrap_or_default();
        if exit_state != prev_exit {
            ctx.exit_states.insert(block_id, exit_state);
            for succ_id in block.successors.keys() {
                if !in_worklist.contains(succ_id) {
                    worklist.push_back(*succ_id);
                    in_worklist.insert(*succ_id);
                }
            }
        }
    }
    
    // Collect issues, summary, call-site taints, and class-attr taints
    let mut issues = Vec::new();
    let mut summary = FunctionSummary::default();
    // call_site_taints: callee_func_name → per-arg taint origins
    let mut call_site_taints: HashMap<String, Vec<HashSet<TaintOrigin>>> = HashMap::new();
    // class_attr_taints: (class number, attr_name) → origins from `self.attr = tainted`
    let mut class_attr_taints: HashMap<(u32, String), HashSet<TaintOrigin>> = HashMap::new();

    for block in cfg.blocks.values() {
        let entry_state = ctx.entry_states.get(&block.id).cloned().unwrap_or_default();
        let mut cx = FlowCx::new(&env, ctx.entry_provs.get(&block.id).cloned().unwrap_or_default());
        cx.emit = env.emit;
        // transfer_function moves `cx.prov` forward; keep the block's entry provenance for the probes
        let (exit_state, block_issues) = transfer_function(
            block,
            entry_state.clone(),
            ruleset,
            file_path,
            content,
            global_ctx,
            &mut cx,
        );
        issues.extend(block_issues);
        prov_out.probes.append(&mut cx.probes);

        // Scan all statements for:
        // 1. Function calls with tainted arguments → record call-site taint
        // 2. self.attr = tainted assignments → record class attr taint
        // 3. Return statements → update function summary
        // Use exit_state as running_state so we see all assignments in the block.
        // This is conservative (uses end-of-block state for all stmts) but avoids
        // false negatives from forward assignments in the same block.
        let running_state = exit_state.clone();
        for stmt in &block.statements {
            // Track self.attr = tainted assignments
            if stmt.node_type == "Assign" {
                // Check targets for `self.attr` pattern
                if let Some(targets) = stmt.children.get("targets") {
                    for target in targets {
                        if target.node_type == "Attribute" {
                            let attr_name = target.fields.get("attr")
                                .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                                .unwrap_or("");
                            let is_self = target.children.get("value")
                                .and_then(|v| v.get(0))
                                .and_then(|v| v.fields.get("id"))
                                .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                                .map(|s| s == "self")
                                .unwrap_or(false);
                            if let (true, false, Some(writer)) = (is_self, attr_name.is_empty(), own_class) {
                                // Get the value being assigned and check if it's tainted
                                if let Some(val) = stmt.children.get("value").and_then(|v| v.get(0)) {
                                    let val_names = extract_names(val, &env.rq);
                                    let mut origins: HashSet<TaintOrigin> = HashSet::new();
                                    for name in &val_names {
                                        if let Some(o) = running_state.get(name) {
                                            origins.extend(o.iter().filter(|o| o.is_attacker_controlled()).cloned());
                                        }
                                    }
                                    if !origins.is_empty() {
                                        class_attr_taints
                                            .entry((writer, attr_name.to_string()))
                                            .or_insert_with(HashSet::new)
                                            .extend(origins.iter().cloned());
                                        // provenance: how the assigned value became tainted
                                        let explained = cx.explain_expr(val, &running_state, ruleset, global_ctx);
                                        let chain = explained.map(|c| {
                                            c.push(cx.step(StepKind::Field, stmt, &format!("`self.{}` assigned a tainted value", attr_name)))
                                        });
                                        let slot = prov_out.class_attrs.remove(&(writer, attr_name.to_string()));
                                        if let Some(best) = best_of(slot, chain) {
                                            prov_out.class_attrs.insert((writer, attr_name.to_string()), best);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Track function calls with tainted arguments → call-site taint, recorded for each function the call can
            // run (`sem::calls`: `p.initialize(config)` with `p = Plugin()` registers under `Plugin.initialize`'s id)
            let mut call_nodes: Vec<&AstNode> = Vec::new();
            find_call_sites(stmt, &mut call_nodes);
            for call_node in call_nodes {
                let lookup_names: Vec<&str> = global_ctx.calls.targets(env.file, call_node).collect();

                if !lookup_names.is_empty() {
                    // each argument's taint: the positional ones by position, the keyword ones by name (`**mapping`
                    // binds no parameter the call names)
                    let mut tainted_args: Vec<(Option<usize>, Option<&str>, HashSet<TaintOrigin>, Option<Chain>)> = Vec::new();
                    let positional = call_node.children.get("args").map(|a| a.as_slice()).unwrap_or(&[]);
                    let keywords = call_node.children.get("keywords").map(|a| a.as_slice()).unwrap_or(&[]);
                    let bound = positional.iter().enumerate().map(|(i, a)| (Some(i), None, a)).chain(keywords.iter().filter_map(|k| {
                        let name = fstr(k, "arg")?;
                        k.children.get("value").and_then(|v| v.get(0)).map(|v| (None, Some(name), v))
                    }));
                    for (index, keyword, arg) in bound {
                        let mut origins: HashSet<TaintOrigin> = inline_source_origins(arg, &env.rq, ruleset);
                        for name in extract_names(arg, &env.rq) {
                            if let Some(o) = running_state.get(&name) {
                                origins.extend(o.iter().filter(|o| o.is_attacker_controlled()).cloned());
                            }
                        }
                        if !origins.is_empty() {
                            let chain = cx.call_arg_chain(call_node, index.unwrap_or(0), keyword, arg, &running_state, ruleset, global_ctx);
                            tainted_args.push((index, keyword, origins, chain));
                        }
                    }
                    for key in &lookup_names {
                        let layout = match global_ctx.calls.layout(key) {
                            Some(l) => l,
                            None => continue,
                        };
                        for (index, keyword, origins, chain) in &tainted_args {
                            let slot = match (index, keyword) {
                                (Some(i), _) => layout.positional_slot(*i),
                                (None, Some(k)) => layout.keyword_slot(k),
                                _ => None,
                            };
                            let slot = match slot {
                                Some(s) => s,
                                None => continue,
                            };
                            let entry = call_site_taints.entry(key.to_string()).or_insert_with(Vec::new);
                            if entry.len() <= slot { entry.resize(slot + 1, HashSet::new()); }
                            entry[slot].extend(origins.iter().cloned());
                            let pentry = prov_out.call_sites.entry(key.to_string()).or_default();
                            if pentry.len() <= slot { pentry.resize(slot + 1, None); }
                            pentry[slot] = best_of(pentry[slot].take(), chain.clone());
                        }
                    }
                }

                // `domain.map_conditions(adapt_condition)`: the domain calls the local callback with each of its
                // conditions, so the callback's first parameter holds the tainted object's data
                if let Some((callback, origins, chain)) =
                    callback_of_tainted(call_node, func_node, &running_state, &env, &cx)
                {
                    let id = match global_ctx.calls.id_of(global_ctx.sem, env.file, callback) {
                        Some(id) => id,
                        None => continue,
                    };
                    let key = callback_key(id);
                    let entry = call_site_taints.entry(key.clone()).or_insert_with(Vec::new);
                    if entry.is_empty() { entry.push(HashSet::new()); }
                    entry[0].extend(origins);
                    let pentry = prov_out.call_sites.entry(key).or_default();
                    if pentry.is_empty() { pentry.push(None); }
                    pentry[0] = best_of(pentry[0].take(), chain);
                }
            }

            // running_state = exit_state (already set above, no per-stmt update needed)
        }

        // Check Return statements for summary using exit_state
        // Also check for sinks inside return values (e.g. `return FunctionType(tainted_code, ...)`)
        for stmt in &block.statements {
            if stmt.node_type == "Return" {
                if let Some(value) = stmt.children.get("value").and_then(|v| v.get(0)) {
                    let mut returned: Vec<TaintOrigin> = Vec::new();
                    if value.node_type == "Call" {
                        // Check if return value is a sink with tainted argument
                        check_sink_and_report(value, &exit_state, ruleset, file_path, content, &mut issues, &cx);

                        if is_source_call(value, &env.rq, ruleset) { summary.returns_external_taint = true; }
                        // `return helper(x)`: what the functions the call runs return
                        if let Some(o) = call_result_origins(value, &exit_state, &env.rq, ruleset, global_ctx, env.file) {
                            returned.extend(o);
                        }
                    }
                    let names = extract_names(value, &env.rq);
                    for name in names {
                        if let Some(origins) = exit_state.get(&name) {
                            returned.extend(origins.iter().cloned());
                        }
                    }
                    for origin in &returned {
                        match origin {
                            TaintOrigin::External | TaintOrigin::HttpRequest =>
                                summary.returns_external_taint = true,
                            TaintOrigin::ReqInput => summary.returns_req_input = true,
                            TaintOrigin::Param(i) => summary.returns_params |= 1u64 << *i,
                            _ => {}
                        }
                    }
                    if summary.returns_external_taint || summary.returns_req_input {
                        // provenance of the returned value (informational)
                        if let Some(c) = cx.explain_expr(value, &exit_state, ruleset, global_ctx) {
                            let c = c.push(cx.step(StepKind::Return, stmt, "tainted value returned"));
                            prov_out.ret = best_of(prov_out.ret.take(), Some(c));
                        }
                    }
                }
            }
        }
    }

    if (summary.returns_external_taint || summary.returns_req_input) && prov_out.ret.is_none() && env.known() {
        // the engine says the function returns tainted data but no explanation was derivable
        let cx = FlowCx::new(&env, ProvMap::new());
        prov_out.ret = Some(cx.unknown_return(func_node));
    }

    (summary, call_site_taints, class_attr_taints, issues, prov_out)
}

fn compute_entry_state(
    block: &BasicBlock,
    exit_states: &HashMap<BlockId, TaintState>,
) -> TaintState {
    let mut entry_state = TaintState::new();
    
    for pred_id in &block.predecessors {
        if let Some(pred_exit) = exit_states.get(pred_id) {
            merge_states(&mut entry_state, pred_exit);
        }
    }
    
    entry_state
}

fn merge_states(target: &mut TaintState, source: &TaintState) {
    for (var, origins) in source {
        target.entry(var.clone())
            .or_insert_with(HashSet::new)
            .extend(origins.iter().cloned());
    }
}

fn transfer_function(
    block: &BasicBlock,
    mut state: TaintState,
    ruleset: &RuleSet,
    file_path: &str,
    content: &str,
    global_ctx: &GlobalTaintContext,
    cx: &mut FlowCx,
) -> (TaintState, Vec<Issue>) {
    let mut issues = Vec::new();
    // request-object evidence of the analysed function (a copy of the shared reference, so it does
    // not borrow `cx`)
    let env = cx.env;
    let rq: &ReqView = &env.rq;
    
    for stmt in &block.statements {
        // observe (never alter) taint at calls on AST/pattern-finding lines
        cx.probe_stmt(stmt, &state, ruleset, global_ctx);
        match stmt.node_type.as_str() {
            "Assign" => {
                if let Some(value_node) = stmt.children.get("value").and_then(|v| v.get(0)) {
                    let targets: Vec<String> = stmt.children.get("targets")
                        .map(|targets| {
                            targets.iter()
                                .filter_map(|t| get_name_from_node(t))
                                .collect()
                        })
                        .unwrap_or_default();

                    // --- Phase 2: Subscript taint sources ---
                    // Handles: attr = request.GET['key']  (Subscript node, not a Call)
                    if value_node.node_type == "Subscript" {
                        let container = get_subscript_container(value_node);
                        // HTTP request containers (`HTTP_CONTAINERS`) — attacker-controlled
                        // Operator-supplied containers — trusted (CLI, env config)
                        // sys.argv is set by whoever invokes the program (the operator).
                        // os.environ is set by the deployment environment (the operator).
                        // Neither is attacker-controlled in the HTTP threat model.
                        const OPERATOR_CONTAINERS: &[&str] = &[
                            "sys.argv", "os.environ",
                        ];
                        if HTTP_CONTAINERS.iter().any(|tc| container.contains(tc)) {
                            let mut origins = HashSet::new();
                            origins.insert(TaintOrigin::External);
                            for target in &targets {
                                state.insert(target.clone(), origins.clone());
                            }
                        } else if OPERATOR_CONTAINERS.iter().any(|tc| container.contains(tc)) {
                            let mut origins = HashSet::new();
                            origins.insert(TaintOrigin::OperatorConfig);
                            for target in &targets {
                                state.insert(target.clone(), origins.clone());
                            }
                        } else {
                            let mut new_origins = HashSet::new();

                            // Propagate taint from the subscript base if already tainted
                            // e.g. data = tainted_dict['key'] → data is tainted
                            let base_names = get_subscript_base_names(value_node, rq);
                            for name in &base_names {
                                if let Some(origins) = state.get(name.as_str()) {
                                    new_origins.extend(origins.iter().cloned());
                                }
                            }

                            // Also: if the subscript base is itself a taint source CALL,
                            // the subscript result is tainted.
                            // e.g. msg = r.json()["key"] → r.json() is a taint source → msg tainted
                            if let Some(base_value) = value_node.children.get("value").and_then(|v| v.get(0)) {
                                if base_value.node_type == "Call" {
                                    if is_source_call(base_value, rq, ruleset) {
                                        new_origins.insert(TaintOrigin::HttpRequest);
                                    }
                                }
                            }

                            if !new_origins.is_empty() {
                                for target in &targets {
                                    state.insert(target.clone(), new_origins.clone());
                                }
                            }
                        }
                    } else if value_node.node_type == "Call" {
                        let call_name = get_full_call_name(value_node);
                        
                        // 1. Check for Taint Source
                        let is_source = is_source_call(value_node, rq, ruleset);
                        
                        // Check for SystemGenerated sources — tempfile/uuid/secrets
                        // These are never attacker-controlled regardless of framework
                        const SYSTEM_GENERATED_CALLS: &[&str] = &[
                            "tempfile.", "uuid.", "secrets.", "os.urandom",
                            "random.randbytes", "hashlib.new",
                        ];
                        let is_system_generated = !call_name.is_empty() &&
                            SYSTEM_GENERATED_CALLS.iter().any(|sg| call_name.starts_with(sg) || call_name == *sg);

                        // json.load(f) is an independent taint source: file contents can
                        // come from third parties (plugins, packages) even if the file PATH
                        // is operator-chosen. This allows CLI decorator params to be
                        // OperatorConfig (trusted) while still catching supply-chain attacks
                        // via loaded config files.
                        // json.loads (string parsing) is taint-PRESERVING instead — the
                        // string's own trust level determines the output trust level.
                        const FILE_DESERIALIZERS: &[&str] = &[
                            "json.load",    // reads from file handle — contents are external
                            "yaml.load",    // reads from file — check separate for SafeLoader
                            "toml.load",    // reads from file
                            "pickle.load",  // reads from file (also caught by PY301 pattern)
                        ];
                        let is_file_deserializer = !call_name.is_empty() &&
                            FILE_DESERIALIZERS.iter().any(|fd| call_name.contains(fd));

                        // Type conversion wrappers and deserializers that preserve taint:
                        // list(), tuple(), json.load(f), etc. — output has the same trust
                        // level as input. Propagate taint from first argument.
                        // INTENTIONALLY NARROW: only type conversions that preserve the
                        // data identity (list/tuple/set) AND JSON deserialization.
                        // Do NOT include sorted/reversed/enumerate/zip/map/filter —
                        // those push taint into DoS/join/sorted rules and produce
                        // massive false positives across large codebases.
                        const TAINT_PRESERVING_CALLS: &[&str] = &[
                            "list", "tuple", "set", "frozenset",
                            "json.loads",
                            // Regex operations propagate taint from input to match objects
                            "re.search", "re.match", "re.fullmatch",
                            "re.findall", "re.finditer",
                            "group", "groups", "groupdict",
                            // Path construction/normalization — taint from any component
                            // propagates to the result. os.path.join(base, user_path) and
                            // Path(user_path) both carry the taint forward to file-operation sinks.
                            "os.path.join", "os.path.normpath", "os.path.abspath",
                            // pathlib.Path constructor: Path(tainted_str) → tainted Path object
                            // → .read_text(), .write_text(), .open() etc. fire PATH813/OPEN1149
                            "Path", "PurePath", "PosixPath", "WindowsPath",
                            // URL parsing/construction: taint flows through URL manipulation.
                            // os.environ["CI_URL"] → urlsplit() → _replace() → urlunsplit() →
                            // git fetch <url>  triggers ENV_GIT_URL001 / PY102 / SSRF_001.
                            "urlsplit", "urlunsplit", "urlparse", "urlunparse",
                            "urljoin", "urlencode",
                            "urllib.parse.urlsplit", "urllib.parse.urlunsplit",
                            "urllib.parse.urlparse", "urllib.parse.urlunparse",
                            "urllib.parse.urljoin", "urllib.parse.urlencode",
                            // An archive opened over an uploaded file (and the in-memory file it is often read
                            // into) carries the upload: tarfile.open(fileobj=upload.stream).extractall(dest)
                            // reaches the extraction with the request's member names.
                            "tarfile.open", "zipfile.ZipFile", "ZipFile", "io.BytesIO", "BytesIO",
                        ];
                        // Match both exact names (re.match) and method suffixes (m.group → .group)
                        let is_taint_preserving = !call_name.is_empty() &&
                            TAINT_PRESERVING_CALLS.iter().any(|tp| {
                                call_name == *tp ||
                                call_name.ends_with(&format!(".{}", tp))
                            });

                        if is_taint_preserving {
                            // Propagate taint from arguments (positional and keyword: tarfile.open(fileobj=f))
                            // to the result
                            let mut new_origins: HashSet<TaintOrigin> = HashSet::new();
                            let keyword_values = value_node.children.get("keywords").into_iter().flatten()
                                .filter_map(|k| k.children.get("value").and_then(|v| v.get(0)));
                            for arg in value_node.children.get("args").into_iter().flatten().chain(keyword_values) {
                                for name in extract_names(arg, rq) {
                                    if let Some(origins) = state.get(&name) {
                                        new_origins.extend(origins.iter().cloned());
                                    }
                                }
                            }
                            if !new_origins.is_empty() {
                                for target in &targets {
                                    state.insert(target.clone(), new_origins.clone());
                                }
                            }
                        } else if is_system_generated {
                            for target in &targets {
                                let mut origins = HashSet::new();
                                origins.insert(TaintOrigin::SystemGenerated);
                                state.insert(target.clone(), origins);
                            }
                        } else if is_file_deserializer || is_source {
                            // Operator-config call sources: os.environ.get(), os.getenv()
                            // These read values set by the deployment operator, not by
                            // HTTP request senders.
                            const OPERATOR_CALL_SOURCES: &[&str] = &[
                                "os.environ.get", "os.getenv", "os.environ[",
                            ];
                            let is_operator_source = !call_name.is_empty() &&
                                OPERATOR_CALL_SOURCES.iter().any(|op| call_name.contains(op));

                            if is_operator_source {
                                for target in &targets {
                                    let mut origins = HashSet::new();
                                    origins.insert(TaintOrigin::OperatorConfig);
                                    state.insert(target.clone(), origins);
                                }
                            } else {
                                // is_file_deserializer: json.load(f), yaml.load(f), etc.
                                //   — always HttpRequest regardless of f's trust level,
                                //     because file contents can be third-party (supply chain)
                                // is_source: request.GET.get(), iter_lines(), .json(), etc.
                                for target in &targets {
                                    let mut origins = HashSet::new();
                                    origins.insert(TaintOrigin::HttpRequest);
                                    state.insert(target.clone(), origins);
                                }
                            }
                        } else {
                            // 2. Check for Sanitizer
                            // If transforms_to is set: transform taint origin instead of clearing.
                            // If no transforms_to: clear taint (data is fully sanitized).
                            let matching_sanitizer = ruleset.taint_sanitizers.iter().find(|san| {
                                call_name.contains(&san.function_call) ||
                                san.function_call.contains(&call_name)
                            });

                            if let Some(san) = matching_sanitizer {
                                if let Some(ref transforms_to) = san.transforms_to {
                                    // Partial sanitization: transform origin, preserve taintedness
                                    if let Some(new_origin) = TaintOrigin::from_transforms_to(transforms_to) {
                                        for target in &targets {
                                            let mut new_origins = HashSet::new();
                                            new_origins.insert(new_origin.clone());
                                            state.insert(target.clone(), new_origins);
                                        }
                                    } else {
                                        // Unknown transforms_to value — fall back to clearing
                                        for target in &targets { state.remove(target); }
                                    }
                                } else {
                                    // Full sanitization: clear taint completely
                                    for target in &targets { state.remove(target); }
                                }
                            } else {
                                // 2b. Known sink call: propagate taint to result if a
                                // vulnerable argument is tainted (e.g. b=bytes(tainted))
                                let sink_taint = {
                                    let mut found = HashSet::new();
                                    for sink in &ruleset.taint_sinks {
                                        if sink.subscript_key.is_some() || sink.sudo_receiver {
                                            // an assignment sink is never a call; a superuser search reports, it does
                                            // not make its result tainted (no flow changes because the sink exists)
                                            continue;
                                        }
                                        let matches = if sink.function_call.contains('.') {
                                            // Forward-only: "urllib.request.urlopen".contains("open") would be a FP
                                            call_name.contains(&sink.function_call)
                                        } else if sink.is_method {
                                            let dc = call_name.chars().filter(|&c| c == '.').count();
                                            match dc {
                                                0 => call_name == sink.function_call,
                                                _ => {
                                                    const MP: &[&str] = &["posixpath.","ntpath.","genericpath.","pathlib.","os.","sys.","re.","json.","urllib.","http.","xml.","html.","csv.","io.","base64.","hashlib.","hmac.","struct.","itertools.","functools.","operator.","execute.","ops.","eager."];
                                                    call_name.ends_with(&format!(".{}", sink.function_call)) && !MP.iter().any(|pfx| call_name.starts_with(pfx))
                                                }
                                            }
                                        } else {
                                            call_name == sink.function_call
                                        };
                                        if !matches || !receiver_allowed(sink, value_node) { continue; }
                                        // Check if the vulnerable argument is tainted
                                        let direct_names: Vec<String> = if sink.vulnerable_receiver {
                                            if let Some(func) = value_node.children.get("func").and_then(|v| v.get(0)) {
                                                if func.node_type == "Attribute" {
                                                    if let Some(recv) = func.children.get("value").and_then(|v| v.get(0)) {
                                                        get_direct_taint_names(recv, rq)
                                                    } else { Vec::new() }
                                                } else { Vec::new() }
                                            } else { Vec::new() }
                                        } else {
                                            if let Some(args) = value_node.children.get("args") {
                                                if args.len() > sink.vulnerable_parameter_index {
                                                    get_direct_taint_names(&args[sink.vulnerable_parameter_index], rq)
                                                } else { Vec::new() }
                                            } else { Vec::new() }
                                        };
                                        // External, or - when only the request-object model tainted the
                                        // argument - the same flavour, so findings downstream stay additive
                                        if let Some(flavor) = taint_flavor(&state, &direct_names) {
                                            found.insert(flavor);
                                            break;
                                        }
                                    }
                                    found
                                };
                                if !sink_taint.is_empty() {
                                    for target in &targets {
                                        state.insert(target.clone(), sink_taint.clone());
                                    }
                                }

                                // 3. Check for Inter-procedural Taint (Summaries) of the functions the call can run
                                
                                let mut new_origins = HashSet::new();
                                let summarised = call_result_origins(value_node, &state, rq, ruleset, global_ctx, env.file);
                                let resolved = summarised.is_some();
                                new_origins.extend(summarised.unwrap_or_default());
                                if !resolved {
                                    // Method receiver propagation ONLY:
                                    // tainted_obj.method() → result is tainted.
                                    // We do NOT propagate through positional args of unknown functions
                                    // (disabled: causes taint explosion through every utility call).
                                    if let Some(func) = value_node.children.get("func").and_then(|v| v.get(0)) {
                                        if func.node_type == "Attribute" {
                                            if let Some(receiver) = func.children.get("value").and_then(|v| v.get(0)) {
                                                let names = extract_names(receiver, rq);
                                                for name in names {
                                                    if let Some(origins) = state.get(&name) {
                                                        new_origins.extend(origins.iter().cloned());
                                                    }
                                                }
                                            }
                                        // dead code below — kept for structure
                                        } else {
                                            let _ = (); // no positional arg propagation
                                        }
                                    }
                                }
                                
                                if !new_origins.is_empty() {
                                    for target in &targets {
                                        state.insert(target.clone(), new_origins.clone());
                                    }
                                }
                            }
                        }
                    } else if value_node.node_type == "Constant" || value_node.node_type == "JoinedStr" {
                        // Tier 3: Constant folding — string/numeric literals are DeveloperDefined.
                        // "text" or f"text with {constant}" → developer wrote it, never user input.
                        // This handles: INTERNAL_RESET_SESSION_TOKEN = "_password_reset_token"
                        // and all other module-level or class-level constant assignments.
                        let is_all_constant = value_node.node_type == "Constant" || {
                            // For f-strings: DeveloperDefined only if ALL FormattedValues are also constants/DeveloperDefined
                            value_node.children.get("values").map_or(true, |vals| {
                                vals.iter().all(|v| {
                                    v.node_type == "Constant" || (
                                        v.node_type == "FormattedValue" &&
                                        v.children.get("value").and_then(|vv| vv.get(0))
                                            .map_or(false, |expr| {
                                                // Check if the expr name is DeveloperDefined in state
                                                get_direct_taint_names(expr, rq).iter().all(|n| {
                                                    state.get(n).map_or(true, |origins| {
                                                        origins.iter().all(|o| !o.is_attacker_controlled())
                                                    })
                                                })
                                            })
                                    )
                                })
                            })
                        };
                        if is_all_constant {
                            for target in &targets {
                                let mut origins = HashSet::new();
                                origins.insert(TaintOrigin::DeveloperDefined);
                                state.insert(target.clone(), origins);
                            }
                        }
                    } else {
                        // Transitive propagation (Assignment from Name/Attribute/etc.)
                        let mut new_origins = HashSet::new();
                        let src_names = extract_names(value_node, rq);
                        for name in src_names {
                            if let Some(origins) = state.get(&name) {
                                new_origins.extend(origins.iter().cloned());
                            }
                        }
                        if !new_origins.is_empty() {
                            for target in &targets {
                                state.insert(target.clone(), new_origins.clone());
                            }
                        }
                    }

                    // BinOp taint propagation: x = tainted % "..." or "..." % tainted
                    // Handles Python string formatting: sql = "SELECT * FROM %s" % table
                    if value_node.node_type == "BinOp" {
                        let mut binop_origins = HashSet::new();
                        for side in ["left", "right"] {
                            if let Some(operand) = value_node.children.get(side).and_then(|v| v.get(0)) {
                                let names = get_direct_taint_names(operand, rq);
                                for name in names {
                                    if let Some(origins) = state.get(&name) {
                                        binop_origins.extend(origins.iter().cloned());
                                    }
                                }
                            }
                        }
                        if !binop_origins.is_empty() {
                            for target in &targets {
                                state.insert(target.clone(), binop_origins.clone());
                            }
                        }
                    }

                    // BoolOp taint propagation: x = a or b, x = a and b
                    // If any operand is tainted, x is tainted.
                    // Handles: config = plugin_config or {}  →  config is tainted if plugin_config is
                    if value_node.node_type == "BoolOp" {
                        let mut bool_origins = HashSet::new();
                        if let Some(values) = value_node.children.get("values") {
                            for val in values {
                                for name in extract_names(val, rq) {
                                    if let Some(origins) = state.get(&name) {
                                        bool_origins.extend(origins.iter().cloned());
                                    }
                                }
                                // a source read is an operand itself: data = request.get_json(silent=True) or {}
                                // (the origin a bare `data = request.get_json()` gets: the operator's own
                                // configuration stays OperatorConfig, `os.environ.get("X") or "default"`)
                                if val.node_type == "Call" {
                                    if let Some(origin) = source_call_origin(val, rq, ruleset) {
                                        bool_origins.insert(origin);
                                    }
                                }
                            }
                        }
                        if !bool_origins.is_empty() {
                            for target in &targets {
                                state.insert(target.clone(), bool_origins.clone());
                            }
                        }
                    }

                    // Check ALL call nodes within the RHS for sinks.
                    // Using find_call_sites (not just the outermost call) catches nested
                    // sinks like: result = env.from_string(tainted).render()
                    // where from_string is the dangerous call, not render.
                    if value_node.node_type == "Call" {
                        let mut rhs_calls = Vec::new();
                        find_call_sites(value_node, &mut rhs_calls);
                        for call in rhs_calls {
                            check_sink_and_report(call, &state, ruleset, file_path, content, &mut issues, &*cx);
                        }
                    }
                    // f-string: x = f"...{tainted}..."
                    // 1. Flag FSTRING867 if any slot contains tainted variable.
                    // 2. Propagate taint to x (the f-string result carries taint forward).
                    if value_node.node_type == "JoinedStr" {
                        check_fstring_taint(value_node, &state, ruleset, file_path, content, &mut issues, &*cx);
                        // Propagate: if any FormattedValue is tainted, result is tainted
                        let mut origins = HashSet::new();
                        if let Some(values) = value_node.children.get("values") {
                            for val in values {
                                if val.node_type == "FormattedValue" {
                                    if let Some(expr) = val.children.get("value").and_then(|v| v.get(0)) {
                                        for name in extract_names(expr, rq) {
                                            if let Some(o) = state.get(&name) {
                                                origins.extend(o.iter().cloned());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if !origins.is_empty() {
                            for target in &targets {
                                state.insert(target.clone(), origins.clone());
                            }
                        }
                    }
                }
                // `container["key"] = value`: the assignment sinks (a response header granted from request data)
                check_subscript_sinks(stmt, &state, ruleset, file_path, content, &mut issues, &*cx);
            }
            // For-loop variable binding: `for x in tainted_collection` → x is tainted.
            // The CFG flattens for-loops so the For node appears as a statement
            // in the header block. Propagate taint from iter to target.
            "For" => {
                if let Some(iter) = stmt.children.get("iter").and_then(|v| v.get(0)) {
                    let iter_names = extract_names(iter, rq);
                    let mut loop_origins: HashSet<TaintOrigin> = HashSet::new();
                    for name in &iter_names {
                        if let Some(origins) = state.get(name) {
                            loop_origins.extend(origins.iter().cloned());
                        }
                    }
                    if !loop_origins.is_empty() {
                        if let Some(target) = stmt.children.get("target").and_then(|v| v.get(0)) {
                            let target_names: Vec<String> = match target.node_type.as_str() {
                                "Name" => target.fields.get("id")
                                    .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                                    .map(|s| vec![s.to_string()])
                                    .unwrap_or_default(),
                                "Tuple" => target.children.get("elts")
                                    .map(|elts| elts.iter()
                                        .filter_map(|e| e.fields.get("id")
                                            .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                                            .map(|s| s.to_string()))
                                        .collect())
                                    .unwrap_or_default(),
                                _ => vec![],
                            };
                            for name in target_names {
                                state.insert(name, loop_origins.clone());
                            }
                        }
                    }
                }
                // provenance of the loop binding must be in place before the sink checks below
                cx.after_stmt(stmt, &state, ruleset, global_ctx);
                // Also check any sink calls in the for-loop header
                let mut call_sites = Vec::new();
                find_call_sites(stmt, &mut call_sites);
                for call_node in call_sites {
                    check_sink_and_report(call_node, &state, ruleset, file_path, content, &mut issues, &*cx);
                }
            }
            "Expr" => {
                if let Some(value) = stmt.children.get("value").and_then(|v| v.get(0)) {
                    if value.node_type == "Call" {
                        check_sink_and_report(value, &state, ruleset, file_path, content, &mut issues, &*cx);
                    }
                    if value.node_type == "JoinedStr" {
                        check_fstring_taint(value, &state, ruleset, file_path, content, &mut issues, &*cx);
                    }
                }
            }
            // With statement: `with expr as var` → var inherits taint from expr.
            // Handles: with open(tainted_path) as f → f is tainted
            //          with tainted_ctx as val → val is tainted
            "With" => {
                if let Some(items) = stmt.children.get("items") {
                    for item in items {
                        // context_expr is the expression (e.g. open(path))
                        // optional_vars is the `as var` binding
                        let ctx_tainted: HashSet<TaintOrigin> = {
                            let mut origins = HashSet::new();
                            if let Some(ctx) = item.children.get("context_expr").and_then(|v| v.get(0)) {
                                // Check if context_expr is a call that is a sink (e.g. open())
                                // and whether its arguments are tainted → ctx gets taint
                                if ctx.node_type == "Call" {
                                    check_sink_and_report(ctx, &state, ruleset, file_path, content, &mut issues, &*cx);
                                    // Propagate taint from call arguments (positional and keyword:
                                    // tarfile.open(fileobj=f)) to context var
                                    let keyword_values = ctx.children.get("keywords").into_iter().flatten()
                                        .filter_map(|k| k.children.get("value").and_then(|v| v.get(0)));
                                    for arg in ctx.children.get("args").into_iter().flatten().chain(keyword_values) {
                                        for name in extract_names(arg, rq) {
                                            if let Some(o) = state.get(&name) {
                                                origins.extend(o.iter().cloned());
                                            }
                                        }
                                    }
                                } else {
                                    for name in extract_names(ctx, rq) {
                                        if let Some(o) = state.get(&name) {
                                            origins.extend(o.iter().cloned());
                                        }
                                    }
                                }
                            }
                            origins
                        };
                        if !ctx_tainted.is_empty() {
                            if let Some(opt_vars) = item.children.get("optional_vars").and_then(|v| v.get(0)) {
                                if let Some(var_name) = opt_vars.fields.get("id")
                                    .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                                {
                                    state.insert(var_name.to_string(), ctx_tainted);
                                }
                            }
                        }
                    }
                }
                // provenance of the `with ... as x` binding must be in place before the sink checks below
                cx.after_stmt(stmt, &state, ruleset, global_ctx);
                // Also check sinks in the With body via the fallthrough
                let mut call_sites = Vec::new();
                find_call_sites(stmt, &mut call_sites);
                for call_node in call_sites {
                    check_sink_and_report(call_node, &state, ruleset, file_path, content, &mut issues, &*cx);
                }
            }
            _ => {
                let mut call_sites = Vec::new();
                find_call_sites(stmt, &mut call_sites);
                for call_node in call_sites {
                    check_sink_and_report(call_node, &state, ruleset, file_path, content, &mut issues, &*cx);
                }
            }
        }
        // provenance bookkeeping for what this statement just did to the state (informational only)
        cx.after_stmt(stmt, &state, ruleset, global_ctx);
    }

    (state, issues)
}

/// How the named variables are tainted: `External` when any of them carries an attacker-controlled
/// origin the rules produced, `ReqInput` when the request-object model is the only reason they are
/// tainted, `None` when none is tainted.
fn taint_flavor(state: &TaintState, names: &[String]) -> Option<TaintOrigin> {
    let mut flavor = None;
    for n in names {
        if let Some(origins) = state.get(n) {
            for o in origins {
                if o.is_attacker_controlled() {
                    if *o != TaintOrigin::ReqInput {
                        return Some(TaintOrigin::External);
                    }
                    flavor = Some(TaintOrigin::ReqInput);
                }
            }
        }
    }
    flavor
}

/// Returns only the DIRECT variable name(s) of an AST node for taint checking.
/// Unlike `extract_names`, this does NOT recurse into attribute receivers.
/// - Name("attr")     → ["attr"]
/// - Attribute("self.STANDARD_UNIT") → ["STANDARD_UNIT"]  (not "self")
/// - Subscript(d["key"]) → ["d"]
/// Returns true if the state contains attacker-controlled taint for this name.
/// DeveloperDefined, SystemGenerated, OperatorConfig do NOT trigger sinks.
pub(super) fn is_attacker_tainted(state: &TaintState, name: &str) -> bool {
    state.get(name).map_or(false, |origins| {
        origins.iter().any(|o| o.is_attacker_controlled())
    })
}

/// The taint policy of the sinks only an Odoo model's search domain triggers (`TaintOrigin::OdooDomain`).
pub(super) const ODOO_DOMAIN: &str = "odoo_domain";

/// Check taint considering the sink's triggers_on policy.
///
/// "all" (default)        — fires for all attacker-controlled origins.
/// "shell_injectable"     — fires for all EXCEPT ShellSanitized.
///                          Use for PY102 — shlex.quote is valid shell mitigation.
/// "sql_injectable"       — fires for all EXCEPT SqlSanitized.
///                          Use for PY101 — quote_name is valid SQL mitigation.
/// "html_injectable"      — fires for all EXCEPT HtmlSanitized.
///                          Use for XSS sinks — html.escape/format_html are valid.
/// "injectable_only"      — fires ONLY for HttpRequest/External (no sanitized variants).
///                          Legacy / strict mode.
fn is_tainted_for_sink(state: &TaintState, name: &str, triggers_on: &str) -> bool {
    state.get(name).map_or(false, |origins| origins.iter().any(|o| origin_triggers(o, triggers_on)))
}

/// Does a value with this origin trigger a sink with the given `triggers_on` policy?
fn origin_triggers(o: &TaintOrigin, triggers_on: &str) -> bool {
    match triggers_on {
        "shell_injectable" => o.is_shell_injectable(),   // HttpRequest|External only
        "sql_injectable"   => o.is_sql_injectable(),     // HttpRequest|External|ShellSanitized
        "html_injectable"  => o.is_attacker_controlled(), // all (HtmlSanitized is not attacker-controlled)
        "injectable_only"  => o.is_shell_injectable(),
        ODOO_DOMAIN        => *o == TaintOrigin::OdooDomain, // an Odoo model's search domain, nothing else
        _                  => o.is_attacker_controlled(), // "all" default
    }
}

fn get_direct_taint_names(node: &AstNode, rq: &ReqView) -> Vec<String> {
    match node.node_type.as_str() {
        "Name" => {
            if let Some(id) = node.fields.get("id").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) {
                return vec![id.to_string()];
            }
        }
        "Attribute" => {
            // Only return the attribute name itself, NOT the receiver.
            // This prevents self.STANDARD_UNIT from matching because self is tainted.
            if let Some(attr) = node.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) {
                // `request.query`, `request.cookies`, ...: a read of client input
                if rq.is_read_attr(node) {
                    return vec![attr.to_string(), REQ_NAME.to_string()];
                }
                return vec![attr.to_string()];
            }
        }
        "Subscript" => {
            // Return the container name for subscript access (e.g., dict["key"] → "dict")
            if let Some(value) = node.children.get("value").and_then(|v| v.get(0)) {
                return get_direct_taint_names(value, rq);
            }
        }
        // `await request.json()`, `request.args.get("x")`: the call itself reads client input
        "Call" | "Await" => {
            if rq.chain_has_read(node) {
                return vec![REQ_NAME.to_string()];
            }
        }
        _ => {}
    }
    Vec::new()
}

/// Does `sink` fire on `call_node` when the variables are tainted as in `state`? Returns the argument
/// (or receiver) that made it fire.
fn detect_taint<'n>(
    sink: &TaintSinkRule,
    call_node: &'n AstNode,
    state: &TaintState,
    ruleset: &RuleSet,
    rq: &ReqView,
) -> Option<SinkHit<'n>> {
    let mut found_taint = false;
    // Which argument made the sink fire (recorded for the semantic payload only).
    let mut hit: Option<SinkHit> = None;

    let triggers_on = sink.triggers_on.as_str();

    if sink.vulnerable_receiver {
        // Check method receiver: tainted_obj.method(...) → receiver is tainted.
        // Use extract_names so inline expressions like Path(tainted).mkdir()
        // are correctly detected — Path(output) is a Call whose arg "output" is tainted.
        if let Some(func) = call_node.children.get("func").and_then(|v| v.get(0)) {
            if func.node_type == "Attribute" {
                if let Some(receiver) = func.children.get("value").and_then(|v| v.get(0)) {
                    let names = extract_names(receiver, rq);
                    for name in names {
                        if is_tainted_for_sink(state, &name, triggers_on) {
                            found_taint = true;
                            hit = Some(SinkHit { arg: Some(receiver), index: None, keyword: None, receiver: true, direct_names: false, inline: None });
                            break;
                        }
                    }
                }
            }
        }
    } else {
        // Check positional argument at vulnerable_parameter_index.
        // When vulnerable_keyword is specified, skip Phase 1 entirely — the sink
        // is keyword-only (e.g. create(password=tainted), not create(tainted)).
        // Without this guard, Q.create(tainted_list) fires PLAIN_PWD001 because
        // args[0] is tainted even though no password= keyword is present.
        let skip_positional = sink.vulnerable_keyword.is_some() || sink.unpacked_mapping;
        if !skip_positional {
        if let Some(args) = call_node.children.get("args") {
            if args.len() > sink.vulnerable_parameter_index {
                let arg = &args[sink.vulnerable_parameter_index];
                let arg_names = extract_names(arg, rq);
                for name in arg_names {
                    if is_tainted_for_sink(state, &name, triggers_on) {
                        found_taint = true;
                        hit = Some(SinkHit { arg: Some(arg), index: Some(sink.vulnerable_parameter_index), keyword: None, receiver: false, direct_names: false, inline: None });
                        break;
                    }
                }
                // Also check if the arg contains an inline taint source call
                // e.g. httpx.stream("GET", r.json()["url"]) — r.json() is a source
                // (never for a sink only an Odoo search domain triggers: no rule source is one)
                if !found_taint && triggers_on != ODOO_DOMAIN {
                    let mut inline_calls: Vec<&AstNode> = Vec::new();
                    find_call_sites(arg, &mut inline_calls);
                    for inline_call in inline_calls {
                        if is_source_call(inline_call, rq, ruleset) {
                            found_taint = true;
                            hit = Some(SinkHit { arg: Some(arg), index: Some(sink.vulnerable_parameter_index), keyword: None, receiver: false, direct_names: false, inline: Some(inline_call) });
                            break;
                        }
                    }
                }
            }
        }
        } // end skip_positional guard
    }

    // Phase 3: keyword arguments for positional-arg sinks only.
    // If vulnerable_keyword is set, only that named kwarg triggers.
    // Otherwise, any tainted kwarg can trigger (for sinks that accept kwargs).
    if !found_taint && !sink.vulnerable_receiver {
        if let Some(keywords) = call_node.children.get("keywords") {
            for kw in keywords {
                let kw_arg_name = kw.fields.get("arg")
                    .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                    .unwrap_or("");
                // a mapping unpacked into the call (`**data`): only that argument stands for the sink
                if sink.unpacked_mapping {
                    if kw.fields.get("arg").and_then(|v| v.as_ref()).and_then(|v| v.as_str()).is_some() { continue; }
                } else if let Some(ref vk) = sink.vulnerable_keyword {
                    if kw_arg_name != vk.as_str() { continue; }
                } else if let Some(ref pn) = sink.parameter_name {
                    // the vulnerable positional parameter passed by name: only that keyword stands for it (818
                    // SSRF findings of run43-30d in a day were a fixed URL's json=, params=, headers=, data=)
                    if kw_arg_name != pn.as_str() { continue; }
                }
                if let Some(kw_value) = kw.children.get("value").and_then(|v| v.get(0)) {
                    let kw_names = get_direct_taint_names(kw_value, rq);
                    for name in kw_names {
                        // a sink only an Odoo search domain triggers takes no other taint by keyword either
                        let tainted = if triggers_on == ODOO_DOMAIN {
                            is_tainted_for_sink(state, &name, triggers_on)
                        } else {
                            is_attacker_tainted(state, &name)
                        };
                        if tainted {
                            found_taint = true;
                            // an unpacked mapping has no keyword of its own: every argument of the call carries it
                            let keyword = if sink.unpacked_mapping { None } else { Some(kw_arg_name.to_string()) };
                            hit = Some(SinkHit { arg: Some(kw_value), index: None, keyword, receiver: false, direct_names: true, inline: None });
                            break;
                        }
                    }
                    // a mapping read off the request in the call itself (`User(**request.get_json())`)
                    if !found_taint && sink.unpacked_mapping {
                        let mut inline_calls: Vec<&AstNode> = Vec::new();
                        find_call_sites(kw_value, &mut inline_calls);
                        if let Some(inline_call) = inline_calls.into_iter().find(|c| matches!(source_call_origin(c, rq, ruleset), Some(TaintOrigin::HttpRequest))) {
                            found_taint = true;
                            hit = Some(SinkHit { arg: Some(kw_value), index: None, keyword: None, receiver: false, direct_names: true, inline: Some(inline_call) });
                        }
                    }
                }
                if found_taint { break; }
            }
        }
    }
    if found_taint { hit } else { None }
}

fn check_sink_and_report(
    call_node: &AstNode,
    state: &TaintState,
    ruleset: &RuleSet,
    file_path: &str,
    content: &str,
    issues: &mut Vec<Issue>,
    cx: &FlowCx,
) {
    let call_name = get_full_call_name(call_node);

    // Skip unresolvable calls (empty name matches everything via contains(""))
    if call_name.is_empty() {
        return;
    }

    // the state as the rules alone would have produced it (built on demand, see `additive` below)
    let mut stripped: Option<TaintState> = None;
    for sink in &ruleset.taint_sinks {
        if sink.subscript_key.is_some() {
            continue;   // an assignment sink (see `check_subscript_sinks`), never a call
        }
        // A model constructor (`User(**data)`): the callee must be a model class the project declares; only calls
        // that unpack a mapping are resolved (the lookup is cached per file and callee)
        if sink.model_constructor {
            let unpacks = call_node.children.get("keywords").map_or(false, |kws| {
                kws.iter().any(|k| k.fields.get("arg").and_then(|v| v.as_ref()).and_then(|v| v.as_str()).is_none())
            });
            if !unpacks || !cx.env.known() || !models::is_model_callee(cx.env.sem, cx.env.file as usize, &call_name) {
                continue;
            }
        }
        // Matching strategy:
        // - Dotted sink paths ("subprocess.run"): substring match
        // - Method sinks (is_method=true, e.g. "replace", "join", "format"):
        //     call_name must end with ".funcname" (avoids "set" matching builtin "set()")
        // - Builtin sinks (is_method=false, e.g. "set", "open", "getattr"):
        //     call_name must equal funcname exactly (prevents "cache.set" matching "set")
        let matches = if sink.model_constructor {
            true
        } else if sink.function_call.contains('.') {
            // Forward-only: "urllib.request.urlopen".contains("open") is a FP
            call_name.contains(&sink.function_call)
        } else if sink.is_method {
            // Method sinks (replace, join, center, etc.):
            // - 0 dots: receiver was a literal/constant → exact match
            // - 1 dot: normal method call "s.method" → ends_with ".method"
            //   EXCEPT when receiver looks like a module (posixpath, ntpath, etc.)
            // - 2+ dots: module path → NOT a method, skip
            const MODULE_PREFIXES: &[&str] = &[
                "posixpath.", "ntpath.", "genericpath.", "pathlib.",
                "os.", "sys.", "re.", "json.", "urllib.", "http.",
                "xml.", "html.", "csv.", "io.", "base64.", "hashlib.",
                "hmac.", "struct.", "itertools.", "functools.", "operator.",
                // ML framework module prefixes that have .execute() but are NOT SQL sinks:
                //   execute.execute(b"Fill", ...) — eager op execution
                //   ops.execute(...)              — operation execution
                "execute.", "ops.", "eager.",
            ];
            let dot_count = call_name.chars().filter(|&c| c == '.').count();
            // For dot_count=0 (e.g. the receiver was a literal, so get_full_call_name
            // only returns the method name), require the func node to be an Attribute
            // to distinguish `'/'.join(parts)` (method on literal) from `execute(x)` (standalone).
            let func_is_attribute = call_node.children.get("func")
                .and_then(|v| v.get(0))
                .map(|f| f.node_type == "Attribute")
                .unwrap_or(false);
            match dot_count {
                0 => func_is_attribute && call_name == sink.function_call,
                _ => {
                    call_name.ends_with(&format!(".{}", sink.function_call)) &&
                    !MODULE_PREFIXES.iter().any(|pfx| call_name.starts_with(pfx))
                }
            }
        } else {
            call_name == sink.function_call
        };
        if !matches || !receiver_allowed(sink, call_node) {
            continue;
        }
        if sink.pattern_receiver && !receiver_is_compiled_pattern(call_node, cx) {
            continue;
        }
        if sink.path_receiver && !receiver_is_path(call_node, cx) {
            continue;
        }
        if sink.triggers_on == "sql_injectable" && argument_is_odoo_sql(call_node, sink, cx) {
            continue;
        }
        // an open redirect needs the target's scheme and host: a target built for one of the app's own endpoints, or
        // that starts with one of its paths, stays on the app's origin whatever the request adds (62% of run43-30d's
        // OPEN_REDIRECT001 findings of a day were redirect(url_for(...)) or redirect(f"/login/?next={...}"))
        if sink.vulnerability_id == "OPEN_REDIRECT001" && redirect_stays_on_origin(call_node, sink) {
            continue;
        }

        let triggers_on = sink.triggers_on.as_str();
        if let Some(h) = detect_taint(sink, call_node, state, ruleset, &cx.env.rq) {
            // a mapping unpacked into a model must be the request body as a whole: named fields and validated copies
            // carry taint too, but the client cannot choose which fields they write
            if sink.unpacked_mapping && !h.arg.map_or(false, |a| unpacks_whole_body(a, call_node, cx)) {
                continue;
            }
            // additive: fires only because of the request-object model (see `TaintOrigin::ReqInput`)
            let additive = has_req_input(state) && {
                let old = stripped.get_or_insert_with(|| strip_req_input(state));
                detect_taint(sink, call_node, old, ruleset, &cx.env.rq).is_none()
            };
            if cx.env.additive_only && !additive {
                continue;
            }
            // The established findings keep their (name-based) behaviour; what the request model adds
            // is held to a stricter standard: a value wrapped inline in a sanitizer or a numeric
            // coercion (`"echo " + shlex.quote(host)`, `int(request.query["n"])`) does not reach the sink.
            let mut forced: Option<Chain> = None;
            if additive {
                let pruned = prune_neutralised(call_node, ruleset, triggers_on);
                if detect_taint(sink, &pruned, state, ruleset, &cx.env.rq).is_none() {
                    continue;
                }
                // ... and it must be explainable: a chain from a request-model source to the sink
                // argument. A flow the provenance cannot attribute (taint that travelled through the
                // engine's cruder rules, e.g. the result of a sink call) is not reported.
                if cx.env.known() {
                    forced = request_chain(&h, state, cx, triggers_on);
                    if forced.is_none() {
                        continue;
                    }
                }
            }
            vprintln!("[!] VULNERABILITY: Tainted variable flows to sink '{}'", call_name);
            let report = SinkReport { hit: h, state, cx, triggers_on, fstring: false, forced };
            report_issue(ruleset, &sink.vulnerability_id, file_path, call_node, content, issues, Some(&report), additive);
        }
    }
}

/// The assignment sinks of `stmt` (`container["key"] = value`, see `TaintSinkRule::subscript_key`): the assigned value
/// must carry attacker taint (`response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")`). A
/// value assigned only after it was found in an allowlist (`if origin in ALLOWED:`) is not reported. Findings that
/// fire only because of the request-object model follow the rules of `check_sink_and_report`.
fn check_subscript_sinks(
    stmt: &AstNode,
    state: &TaintState,
    ruleset: &RuleSet,
    file_path: &str,
    content: &str,
    issues: &mut Vec<Issue>,
    cx: &FlowCx,
) {
    if !ruleset.taint_sinks.iter().any(|s| s.subscript_key.is_some()) {
        return;
    }
    let value = match stmt.children.get("value").and_then(|v| v.get(0)) {
        Some(v) => v,
        None => return,
    };
    let rq = &cx.env.rq;
    for target in stmt.children.get("targets").map(|t| t.as_slice()).unwrap_or(&[]) {
        let key = match subscript_key(target) {
            Some(k) => k,
            None => continue,
        };
        for sink in &ruleset.taint_sinks {
            match &sink.subscript_key {
                Some(wanted) if wanted.eq_ignore_ascii_case(key) => {}
                _ => continue,
            }
            let triggers_on = sink.triggers_on.as_str();
            let hit = match value_hit(value, state, ruleset, rq, triggers_on) {
                Some(h) => h,
                None => continue,
            };
            if guarded_by_membership(value, stmt, cx) {
                continue;
            }
            // additive: fires only because of the request-object model (see `TaintOrigin::ReqInput`)
            let additive = has_req_input(state)
                && value_hit(value, &strip_req_input(state), ruleset, rq, triggers_on).is_none();
            if cx.env.additive_only && !additive {
                continue;
            }
            let mut forced: Option<Chain> = None;
            if additive {
                // a value wrapped in a sanitizer or a numeric coercion does not reach the sink, and the flow must be
                // explainable from a request-model source
                if value.node_type == "Call" && call_neutralises(value, ruleset, triggers_on) {
                    continue;
                }
                let pruned = prune_neutralised(value, ruleset, triggers_on);
                if value_hit(&pruned, state, ruleset, rq, triggers_on).is_none() {
                    continue;
                }
                if cx.env.known() {
                    forced = request_chain(&hit, state, cx, triggers_on);
                    if forced.is_none() {
                        continue;
                    }
                }
            }
            vprintln!("[!] VULNERABILITY: Tainted value assigned to the '{}' subscript", key);
            let report = SinkReport { hit, state, cx, triggers_on, fstring: false, forced };
            report_issue(ruleset, &sink.vulnerability_id, file_path, target, content, issues, Some(&report), additive);
        }
    }
}

/// Whether the assigned `value` carries attacker taint for a sink with `triggers_on`: one of its names is tainted, or
/// it calls a taint source that reads attacker data inline (never the operator's own configuration).
fn value_hit<'n>(value: &'n AstNode, state: &TaintState, ruleset: &RuleSet, rq: &ReqView, triggers_on: &str) -> Option<SinkHit<'n>> {
    let hit = |inline: Option<&'n AstNode>| SinkHit {
        arg: Some(value), index: None, keyword: None, receiver: false, direct_names: false, inline,
    };
    if extract_names(value, rq).iter().any(|name| is_tainted_for_sink(state, name, triggers_on)) {
        return Some(hit(None));
    }
    let mut calls: Vec<&AstNode> = Vec::new();
    find_call_sites(value, &mut calls);
    calls
        .into_iter()
        .find(|call| source_call_origin(call, rq, ruleset).map_or(false, |o| o.is_attacker_controlled()))
        .map(|call| hit(Some(call)))
}

/// Whether `stmt` sits in the body of an `if name in ALLOWED:` test (see `membership_guards`) of a name its `value`
/// is built from.
fn guarded_by_membership(value: &AstNode, stmt: &AstNode, cx: &FlowCx) -> bool {
    if cx.env.membership_guards.is_empty() {
        return false;
    }
    let names = extract_names(value, &cx.env.rq);
    cx.env
        .membership_guards
        .iter()
        .any(|(name, first, last)| *first <= stmt.lineno && stmt.lineno <= *last && names.iter().any(|n| n == name))
}

/// The bodies of the `if name in ALLOWED:` tests of `func` (also as one operand of an `and`), as `(name, first line,
/// last line)`: inside such a body the value is one of the members of what it was compared with - the Python form of
/// the allowlist check JSSpector recognises (`if (ALLOWED.includes(origin)) res.setHeader(...)`). `in` a string
/// literal is a substring test, no such check.
pub(super) fn membership_guards(func: &AstNode) -> Vec<(String, isize, isize)> {
    let mut out = Vec::new();
    walk(func, &mut |node| {
        if node.node_type == "If" {
            let body = node.children.get("body").map(|b| b.as_slice()).unwrap_or(&[]);
            if let (Some(test), Some(first), Some(last)) = (node.children.get("test").and_then(|t| t.get(0)), body.first(), body.last()) {
                for name in membership_names(test) {
                    out.push((name, first.lineno, last.end_lineno.max(last.lineno)));
                }
            }
        }
        true
    });
    out
}

/// The names a test checks for membership: `name in collection`, or such a comparison among the operands of `and`.
fn membership_names(test: &AstNode) -> Vec<String> {
    match test.node_type.as_str() {
        "Compare" => {
            let ops = test.children.get("ops").map(|o| o.as_slice()).unwrap_or(&[]);
            let comparators = test.children.get("comparators").map(|c| c.as_slice()).unwrap_or(&[]);
            let left = test.children.get("left").and_then(|l| l.get(0));
            let in_collection = ops.len() == 1
                && ops[0].node_type == "In"
                && comparators.len() == 1
                && const_str(&comparators[0]).is_none()
                && comparators[0].node_type != "JoinedStr";
            match left {
                Some(l) if in_collection && l.node_type == "Name" => fstr(l, "id").map(|id| vec![id.to_string()]).unwrap_or_default(),
                _ => Vec::new(),
            }
        }
        "BoolOp" => {
            let and = test.children.get("op").and_then(|o| o.get(0)).map_or(false, |o| o.node_type == "And");
            if !and {
                return Vec::new();
            }
            test.children.get("values").map(|v| v.as_slice()).unwrap_or(&[]).iter().flat_map(membership_names).collect()
        }
        _ => Vec::new(),
    }
}

/// Whether the unpacked mapping `arg` of `call_node` is the request body as one mapping (`models::whole_request_mapping`):
/// read directly, through the local the handler last binds before the call, or as a FastAPI `dict` body parameter.
fn unpacks_whole_body(arg: &AstNode, call_node: &AstNode, cx: &FlowCx) -> bool {
    let func = if cx.env.known() {
        cx.env.sem.index(cx.env.file as usize).func_by_ptr(cx.env.func_ptr).map(|(_, f)| f.node)
    } else {
        None
    };
    let request_like = |n: &str| cx.env.request_names.contains(n) || cx.env.rq.plain_names().any(|o| o == n);
    models::whole_request_mapping(arg, func, call_node.lineno, &request_like)
}

/// Whether the target of the redirect `call_node` stays on the app's own origin whatever the request adds: a URL the
/// framework builds for one of the app's endpoints (`url_for(...)`, Django's `reverse(...)`), or one that starts with a
/// path of the app (`f"/login/?next={...}"`, `"/moods/" + slug`, `reverse("launch") + "?" + query`): no scheme and
/// host can follow it.  A bare "/" can (`"/" + target` is `//evil.com`) and is no such path.
fn redirect_stays_on_origin(call_node: &AstNode, sink: &TaintSinkRule) -> bool {
    call_node
        .children
        .get("args")
        .and_then(|args| args.get(sink.vulnerable_parameter_index))
        .map(|target| leads_with_own_path(target, 0))
        .unwrap_or(false)
}

fn leads_with_own_path(node: &AstNode, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match node.node_type.as_str() {
        "Call" => {
            let name = get_full_call_name(node);
            let last = name.rsplit('.').next().unwrap_or("");
            last == "url_for" || last == "reverse"
        }
        "Constant" => node
            .fields
            .get("value")
            .and_then(|v| v.as_ref())
            .and_then(|v| v.as_str())
            .map(is_own_path)
            .unwrap_or(false),
        "JoinedStr" => node
            .children
            .get("values")
            .and_then(|values| values.first())
            .map(|first| first.node_type == "Constant" && leads_with_own_path(first, depth + 1))
            .unwrap_or(false),
        "BinOp" => {
            let adds = node
                .children
                .get("op")
                .and_then(|op| op.first())
                .map(|op| op.node_type == "Add")
                .unwrap_or(false);
            adds && node
                .children
                .get("left")
                .and_then(|left| left.first())
                .map(|left| leads_with_own_path(left, depth + 1))
                .unwrap_or(false)
        }
        _ => false,
    }
}

/// A literal that starts with one of the app's paths: a '/' and then neither '/' nor '\\'.
fn is_own_path(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next() == Some('/') && matches!(chars.next(), Some(c) if c != '/' && c != '\\')
}

/// Check if an f-string (JoinedStr) contains a directly tainted variable and report FSTRING867.
///
/// Uses get_direct_taint_names (not extract_names) so only DIRECT variable references
/// inside the f-string slots trigger the rule. This prevents FPs where tainted data is
/// wrapped in a safe function call: `f"count: {len(data)}"` does NOT fire because `len()`
/// transforms the tainted data before interpolation (result is an integer, not injectable).
///
/// Cases that fire:
///   f"{user_input}"           — direct Name reference, tainted → fires
///   f"{obj.field}"            — Attribute, field is tainted → fires
///   f"{data[key]}"            — Subscript, data is tainted → fires
///
/// Cases that do NOT fire (correctly suppressed):
///   f"{len(tainted_list)}"    — len() wraps it, returns int, not injectable
///   f"{str(tainted)}"         — str() is a safe conversion
///   f"{repr(tainted)}"        — repr() wraps it safely
///   f"{x!r}"                  — !r conversion quotes the value (same as repr)
///   f"{x!a}"                  — !a conversion applies ascii(), quotes non-ASCII
fn check_fstring_taint(
    node: &AstNode,
    state: &TaintState,
    ruleset: &RuleSet,
    file_path: &str,
    content: &str,
    issues: &mut Vec<Issue>,
    cx: &FlowCx,
) {
    if let Some(expr) = fstring_tainted_slot(node, state, &cx.env.rq) {
        // additive: fires only because of the request-object model (see `TaintOrigin::ReqInput`)
        let additive = has_req_input(state) && fstring_tainted_slot(node, &strip_req_input(state), &cx.env.rq).is_none();
        if cx.env.additive_only && !additive {
            return;
        }
        let hit = SinkHit { arg: Some(expr), index: None, keyword: None, receiver: false, direct_names: true, inline: None };
        let mut forced: Option<Chain> = None;
        if additive && cx.env.known() {
            forced = request_chain(&hit, state, cx, "all");
            if forced.is_none() {
                return;
            }
        }
        let report = SinkReport { hit, state, cx, triggers_on: "all", fstring: true, forced };
        // report once per f-string
        report_issue(ruleset, "FSTRING867", file_path, node, content, issues, Some(&report), additive);
    }
}

/// The first slot of an f-string whose expression is directly tainted.
fn fstring_tainted_slot<'n>(node: &'n AstNode, state: &TaintState, rq: &ReqView) -> Option<&'n AstNode> {
    // JoinedStr.children["values"] contains Constant and FormattedValue nodes.
    let values = node.children.get("values")?;
    for val in values {
        if val.node_type == "FormattedValue" {
            // Skip slots with repr/ascii conversion: {x!r} and {x!a} quote the value,
            // making it safe for injection. conversion field: 114='r', 97='a', 115='s', -1=none.
            let conversion = val.fields.get("conversion")
                .and_then(|v| v.as_ref()).and_then(|v| v.as_i64())
                .unwrap_or(-1);
            if conversion == 114 || conversion == 97 { // !r or !a
                continue;
            }
            // FormattedValue.children["value"] is the expression inside {}.
            if let Some(expr) = val.children.get("value").and_then(|v| v.get(0)) {
                // Use get_direct_taint_names: only direct Name/Attribute/Subscript
                // references — NOT recursive into function call arguments.
                if get_direct_taint_names(expr, rq).iter().any(|name| is_attacker_tainted(state, name)) {
                    return Some(expr);
                }
            }
        }
    }
    None
}

/// Builtins whose result is a number/boolean: tainted text does not survive them.
const NUMERIC_COERCIONS: &[&str] = &["int", "float", "bool", "len", "abs", "round", "ord", "hash", "id"];

/// Does this call neutralise its argument for a sink with the given policy: a numeric coercion, or a
/// sanitizer rule whose result origin does not trigger the sink?
fn call_neutralises(call: &AstNode, ruleset: &RuleSet, triggers_on: &str) -> bool {
    let name = get_full_call_name(call);
    if name.is_empty() {
        return false;
    }
    if NUMERIC_COERCIONS.contains(&name.as_str()) {
        return true;
    }
    ruleset
        .taint_sanitizers
        .iter()
        .find(|san| name.contains(&san.function_call) || (name.len() >= 4 && san.function_call.contains(&name)))
        .map_or(false, |san| match san.transforms_to.as_deref().and_then(TaintOrigin::from_transforms_to) {
            // full sanitizer (or unknown transform: the engine clears taint as well)
            None => true,
            Some(origin) => !origin_triggers(&origin, triggers_on),
        })
}

/// Copy of `node` in which every call that neutralises its argument is replaced by a constant.
fn prune_neutralised(node: &AstNode, ruleset: &RuleSet, triggers_on: &str) -> AstNode {
    let mut out = node.clone();
    out.children.clear();
    for (key, list) in &node.children {
        let pruned: Vec<AstNode> = list
            .iter()
            .map(|c| {
                if c.node_type == "Call" && call_neutralises(c, ruleset, triggers_on) {
                    let mut k = c.clone();
                    k.node_type = "Constant".to_string();
                    k.children.clear();
                    k.fields.clear();
                    k.fields.insert("value".to_string(), Some(serde_json::Value::String(String::new())));
                    k
                } else {
                    prune_neutralised(c, ruleset, triggers_on)
                }
            })
            .collect();
        out.children.insert(key.clone(), pruned);
    }
    out
}

/// The chain that explains an additive finding: the best chain rooted at a request-model source among
/// the variables (and inline reads) of the sink argument. `None` when provenance cannot attribute it.
fn request_chain(hit: &SinkHit, state: &TaintState, cx: &FlowCx, triggers_on: &str) -> Option<Chain> {
    let arg = hit.arg?;
    let rq = &cx.env.rq;
    let names = if hit.direct_names { get_direct_taint_names(arg, rq) } else { extract_names(arg, rq) };
    let mut best: Option<Chain> = None;
    for name in names {
        if name == REQ_NAME {
            continue;
        }
        if is_tainted_for_sink(state, &name, triggers_on) {
            if let Some(c) = cx.prov.get(&name) {
                if c.is_weak() {
                    best = best_of(best, Some(c.clone()));
                }
            }
        }
    }
    let best = best_of(best, cx.read_chain(arg))?;
    if path_source_is_inert(&best, cx.env.sem) {
        return None;
    }
    Some(best)
}

/// A read of a URL variable whose route constrains it to digits/letters/`_`/`-` (`<int:pk>`,
/// `(?P<id>\d+)`, `{id:int}`) cannot carry a payload.
fn path_source_is_inert(chain: &Chain, sem: &SemIndex) -> bool {
    let root = chain.root();
    let tag = match &root.src {
        Some(t) => t,
        None => return false,
    };
    if tag.kind != Some("http-path") {
        return false;
    }
    let name = match &tag.name {
        Some(n) => n.to_string(),
        None => return false,
    };
    let (fi, _) = match sem.index(root.file as usize).func_by_ptr(root.func) {
        Some(x) => x,
        None => return false,
    };
    let entry = sem.entry_info(root.file as usize, fi);
    let specs: Vec<String> = entry
        .route_paths
        .iter()
        .flat_map(|p| super::sem::frameworks::path_param_specs(p))
        .filter(|(n, _)| *n == name)
        .map(|(_, sp)| sp)
        .collect();
    !specs.is_empty() && specs.iter().all(|sp| super::sem::frameworks::spec_is_inert(sp))
}

/// True when some variable is tainted by the request-object model (`TaintOrigin::ReqInput`).
fn has_req_input(state: &TaintState) -> bool {
    state.values().any(|o| o.contains(&TaintOrigin::ReqInput))
}

/// The state as the rules alone would have produced it: every `ReqInput` origin removed (and
/// variables that carried nothing else dropped). A finding that no longer fires on this state is
/// *additive*.
fn strip_req_input(state: &TaintState) -> TaintState {
    state
        .iter()
        .filter_map(|(k, origins)| {
            let kept: HashSet<TaintOrigin> = origins.iter().filter(|o| **o != TaintOrigin::ReqInput).cloned().collect();
            if kept.is_empty() { None } else { Some((k.clone(), kept)) }
        })
        .collect()
}

/// Returns a dotted string representing the container of a Subscript node.
/// For `request.GET['key']` returns "request.GET".
pub(crate) fn get_subscript_container(node: &AstNode) -> String {
    if let Some(value) = node.children.get("value").and_then(|v| v.get(0)) {
        match value.node_type.as_str() {
            "Attribute" => {
                let mut parts = Vec::new();
                let mut cur = value;
                loop {
                    if let Some(attr) = cur.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) {
                        parts.push(attr.to_string());
                    }
                    if let Some(next) = cur.children.get("value").and_then(|v| v.get(0)) {
                        cur = next;
                    } else {
                        break;
                    }
                }
                if let Some(base) = cur.fields.get("id").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) {
                    parts.push(base.to_string());
                }
                parts.reverse();
                parts.join(".")
            }
            "Name" => value.fields.get("id")
                .and_then(|v| v.as_ref())
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            _ => String::new(),
        }
    } else {
        String::new()
    }
}

/// Returns all Name identifiers in the base (non-slice) part of a Subscript.
/// For `tainted_dict['key']` returns ["tainted_dict"].
fn get_subscript_base_names(node: &AstNode, rq: &ReqView) -> Vec<String> {
    if let Some(value) = node.children.get("value").and_then(|v| v.get(0)) {
        extract_names(value, rq)
    } else {
        Vec::new()
    }
}

/// Every identifier mentioned anywhere in `node`, plus the synthetic `REQ_NAME` for each read of
/// client input off the request object (`rq`), so name-based taint propagation sees those reads as
/// tainted variables.
pub(super) fn extract_names(node: &AstNode, rq: &ReqView) -> Vec<String> {
    let mut names = Vec::new();
    collect_names(node, rq, &mut names);
    names
}

fn collect_names(node: &AstNode, rq: &ReqView, names: &mut Vec<String>) {
    if let Some(name) = get_name_from_node(node) {
        names.push(name);
    }
    if rq.is_read_attr(node) {
        names.push(REQ_NAME.to_string());
    }
    for child_list in node.children.values() {
        for child in child_list {
            collect_names(child, rq, names);
        }
    }
}

// --- Helper functions ---

pub(super) fn find_call_sites<'a>(node: &'a AstNode, sites: &mut Vec<&'a AstNode>) {
    if node.node_type == "Call" { 
        sites.push(node); 
    }
    for child_list in node.children.values() { 
        for child in child_list { 
            find_call_sites(child, sites); 
        } 
    }
}

pub(super) fn get_name_from_node(node: &AstNode) -> Option<String> {
    match node.node_type.as_str() {
        "Name" => node.fields.get("id").and_then(|v| v.as_ref()).and_then(|v| v.as_str().map(String::from)),
        "Attribute" => node.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str().map(String::from)),
        _ => None
    }
}

/// The attacker-controlled origins of the sources an expression reads inline (`helper(request.args.get("x"))`,
/// `helper(request.GET["x"])`): the taint an argument passes to the function the call runs, beside that of the
/// variables it mentions.
fn inline_source_origins(expr: &AstNode, rq: &ReqView, ruleset: &RuleSet) -> HashSet<TaintOrigin> {
    let mut out = HashSet::new();
    walk(expr, &mut |n| {
        match n.node_type.as_str() {
            "Call" => {
                if let Some(origin) = source_call_origin(n, rq, ruleset).filter(|o| o.is_attacker_controlled()) {
                    out.insert(origin);
                }
            }
            "Subscript" => {
                let container = get_subscript_container(n);
                if HTTP_CONTAINERS.iter().any(|tc| container.contains(tc)) {
                    out.insert(TaintOrigin::External);
                }
            }
            // a nested function's own reads are its own
            "Lambda" => return false,
            _ => {}
        }
        true
    });
    out
}

/// The taint origin of a call that is a taint source by the rule set (the same match an assignment's call uses): the
/// operator's own configuration (`os.environ.get`, `os.getenv`) is `OperatorConfig`, any other source
/// `HttpRequest`; `None` when the call is no source.
fn source_call_origin(call: &AstNode, rq: &ReqView, ruleset: &RuleSet) -> Option<TaintOrigin> {
    if !is_source_call(call, rq, ruleset) {
        return None;
    }
    let call_name = get_full_call_name(call);
    const OPERATOR_CALL_SOURCES: &[&str] = &["os.environ.get", "os.getenv", "os.environ["];
    if OPERATOR_CALL_SOURCES.iter().any(|op| call_name.contains(op)) {
        Some(TaintOrigin::OperatorConfig)
    } else {
        Some(TaintOrigin::HttpRequest)
    }
}

pub(crate) fn get_full_call_name(call_node: &AstNode) -> String {
    if let Some(func) = call_node.children.get("func").and_then(|v| v.get(0)) {
        match func.node_type.as_str() {
            "Name" => return get_name_from_node(func).unwrap_or_default(),
            "Attribute" => {
                let mut parts = Vec::new();
                let mut current = func;
                while current.node_type == "Attribute" {
                    if let Some(attr) = current.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) { 
                        parts.push(attr.to_string()); 
                    }
                    if let Some(next_node) = current.children.get("value").and_then(|v| v.get(0)) { 
                        current = next_node; 
                    } else { break; }
                }
                if let Some(base) = get_name_from_node(current) { 
                    parts.push(base); 
                }
                parts.reverse();
                return parts.join(".");
            }
            _ => {}
        }
    }
    String::new()
}

/// Inspect a FunctionDef node's decorator_list and return the names of parameters
/// that receive user-controlled input based on known entry-point decorators.
///
/// Supported frameworks and decorator patterns:
///
/// **CLI** (click, typer, argparse):
///   @click.command / @click.option("--flag", "param_name") / @click.argument("name")
///   @app.command() / @typer.option / @typer.argument  (Typer uses same conventions)
///
/// **Web** (Flask, FastAPI, Django REST, aiohttp, Bottle, Falcon, Starlette):
///   @app.route("/path") / @app.get / @app.post / @app.put / @app.delete / @app.patch
///   @router.get / @router.post / @api_view / @require_http_methods
///   @web.get / @web.post  (aiohttp)
///
/// **Task queues** (Celery, RQ, Huey, Dramatiq):
///   @app.task / @celery.task / @shared_task / @dramatiq.actor / @huey.task
///   @periodic_task / @rq.job
///
/// **Event handlers** (Django signals, Flask signals, AWS Lambda, GCP Functions):
///   @receiver(signal) / @app.before_request / @app.after_request
///   @lambda_handler / @functions_framework.http
///
/// For all of these, ALL parameters (except self/cls) are considered user-controlled
/// because the framework injects request/event/message data into them.
/// Parameters classified by decorator type and the taint origin they should receive.
struct EntryPointParams {
    /// HTTP decorator params (@app.route, @api_view) → TaintOrigin::HttpRequest.
    /// Attacker-controlled: any internet user can send arbitrary values.
    http: Vec<String>,
    /// CLI decorator params (@app.command, @click.option) → TaintOrigin::OperatorConfig.
    /// Operator-trusted: the person running the tool chose these values.
    /// FILE_DESERIALIZERS still produce HttpRequest when reading file *contents*,
    /// so supply-chain detection is preserved even for operator-specified file paths.
    operator: Vec<String>,
}

impl EntryPointParams {
    fn is_empty(&self) -> bool { self.http.is_empty() && self.operator.is_empty() }
}

fn extract_cli_tainted_params(func_node: &AstNode) -> EntryPointParams {
    let mut result = EntryPointParams { http: Vec::new(), operator: Vec::new() };

    let decorator_list = match func_node.children.get("decorator_list") {
        Some(d) => d,
        None => return result,
    };

    // HTTP entry points — parameters receive attacker-controlled data from network requests.
    // These produce HttpRequest taint which triggers all security sinks.
    const HTTP_TAINT_DECORATOR_ATTRS: &[&str] = &[
        // Web frameworks — route/endpoint decorators
        "route", "get", "post", "put", "delete", "patch", "head", "options",
        // Django REST Framework
        "api_view", "action", "require_http_methods", "require_GET", "require_POST",
        // aiohttp
        "view", "endpoint",
        // Starlette / FastAPI router
        "add_route",
        // Task queues — tasks receive data from external message brokers
        "task", "shared_task", "periodic_task", "actor", "job",
        // Event handlers
        "receiver", "before_request", "after_request", "teardown_request",
        "before_app_request", "after_app_request",
        // Serverless
        "handler",
    ];

    // CLI entry points (Click, Typer) are treated the same as HTTP entry points:
    // both produce HttpRequest taint on all parameters.
    // Rationale: CLI tools that process third-party file contents (plugin configs,
    // user-supplied data) share the same supply-chain risk as HTTP handlers.
    const CLI_TAINT_DECORATOR_ATTRS: &[&str] = &[
        "command", "group",
    ];

    let mut has_http_taint_decorator = false;
    let mut has_cli_taint_decorator = false;
    let mut click_option_params: Vec<String> = Vec::new();

    for decorator in decorator_list {
        if decorator.node_type != "Call" {
            // Bare decorator (no parens): @app.route, @app.command
            if let Some(func) = decorator.children.get("func").and_then(|v| v.get(0)) {
                let attr = func.fields.get("attr")
                    .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                    .unwrap_or("");
                if HTTP_TAINT_DECORATOR_ATTRS.contains(&attr) {
                    has_http_taint_decorator = true;
                } else if CLI_TAINT_DECORATOR_ATTRS.contains(&attr) {
                    has_cli_taint_decorator = true;
                }
            }
            continue;
        }

        // Call decorator: @click.option("--flag", "param_name") etc.
        let func = match decorator.children.get("func").and_then(|v| v.get(0)) {
            Some(f) => f,
            None => continue,
        };

        let attr = func.fields.get("attr")
            .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
            .unwrap_or("");

        if HTTP_TAINT_DECORATOR_ATTRS.contains(&attr) {
            has_http_taint_decorator = true;
            continue;
        } else if CLI_TAINT_DECORATOR_ATTRS.contains(&attr) {
            has_cli_taint_decorator = true;
            continue;
        }

        // click.option("--flag-name", "python_param_name") or just ("--flag-name")
        if attr == "option" {
            let args = decorator.children.get("args").map(|v| v.as_slice()).unwrap_or(&[]);
            let param_name = if args.len() >= 2 {
                // Second positional arg is the explicit Python parameter name
                args[1].fields.get("value")
                    .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            } else if args.len() == 1 {
                // Derive from flag: "--my-option" → "my_option"
                args[0].fields.get("value")
                    .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                    .map(|s| s.trim_start_matches('-').replace('-', "_"))
            } else {
                None
            };
            if let Some(name) = param_name {
                click_option_params.push(name);
            }
        }

        // click.argument("param_name") or typer.argument
        if attr == "argument" {
            let args = decorator.children.get("args").map(|v| v.as_slice()).unwrap_or(&[]);
            if let Some(first) = args.first() {
                if let Some(name) = first.fields.get("value")
                    .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                {
                    click_option_params.push(name.to_lowercase());
                }
            }
        }
    }

    // Helper closure: collect all non-self/cls parameter names
    let collect_params = |args_node: &AstNode| -> Vec<String> {
        let mut names = Vec::new();
        for key in &["args", "posonlyargs", "kwonlyargs"] {
            if let Some(params) = args_node.children.get(*key) {
                for param in params {
                    if let Some(name) = param.fields.get("arg")
                        .and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                    {
                        if name != "self" && name != "cls" {
                            names.push(name.to_string());
                        }
                    }
                }
            }
        }
        names
    };

    // Socket.IO event handlers (`@socketio.on("run")`, `@sio.event`): what the client sends with the event is
    // attacker-controlled; python-socketio passes the connection's session id first (`sid`), which the server assigns
    if super::sem::frameworks::socket_event_of(func_node).is_some() {
        if let Some(args_node) = func_node.children.get("args").and_then(|v| v.get(0)) {
            for name in collect_params(args_node) {
                if name != "sid" {
                    result.http.push(name);
                }
            }
        }
        return result;
    }

    if has_http_taint_decorator {
        // HTTP entry point: all params → HttpRequest (attacker-controlled via network)
        if let Some(args_node) = func_node.children.get("args").and_then(|v| v.get(0)) {
            for name in collect_params(args_node) {
                result.http.push(name);
            }
        }
    } else if has_cli_taint_decorator {
        // CLI entry point: all params → OperatorConfig (operator chose these values).
        // The operator is trusted for PATH/URL choices. File CONTENTS they point to
        // may be third-party — FILE_DESERIALIZERS will upgrade those to HttpRequest.
        if let Some(args_node) = func_node.children.get("args").and_then(|v| v.get(0)) {
            for name in collect_params(args_node) {
                result.operator.push(name);
            }
        }
    } else {
        // @click.option / @click.argument without a command decorator:
        // these are also operator-controlled inputs
        result.operator.extend(click_option_params);
    }

    result
}

/// The parameters of a function registered as an MCP tool (`@mcp.tool()` on a FastMCP server, `@server.call_tool()`
/// on the SDK's low-level server; see `sem::frameworks`): the client that calls the tool chooses their values, as a
/// request chooses a route's. Empty for every other function; a module that never mentions MCP is not looked at.
fn mcp_tool_params(sem: &SemIndex<'_>, file_path: &str, content: Option<&str>, func_node: &AstNode) -> Vec<String> {
    let mentions = content.map_or(false, |c| c.contains("mcp") || c.contains("MCP"));
    let decorated = func_node.children.get("decorator_list").map_or(false, |d| !d.is_empty());
    if !mentions || !decorated {
        return Vec::new();
    }
    let file = match sem.file_idx(file_path) {
        Some(f) => f,
        None => return Vec::new(),
    };
    let func = match sem.index(file).func_by_ptr(func_node as *const AstNode as usize) {
        Some((fi, _)) => fi,
        None => return Vec::new(),
    };
    let entry = sem.entry_info(file, func);
    if entry.framework == Some("mcp") {
        entry.seed_params.clone()
    } else {
        Vec::new()
    }
}

/// The `domain` parameter of an Odoo model's `_search` override (see `sem::odoo`): the caller of any search on the
/// model chooses it, as a request chooses a route's parameters. Empty for every other function; a module that never
/// mentions odoo is not looked at.
fn odoo_search_params(sem: &SemIndex<'_>, file_path: &str, content: Option<&str>, func_node: &AstNode) -> Vec<String> {
    let named = func_node.fields.get("name").and_then(|v| v.as_ref()).and_then(|v| v.as_str())
        == Some(super::sem::odoo::SEARCH_METHOD);
    if !named || !content.map_or(false, |c| c.contains("odoo")) {
        return Vec::new();
    }
    let file = match sem.file_idx(file_path) {
        Some(f) => f,
        None => return Vec::new(),
    };
    let func = match sem.index(file).func_by_ptr(func_node as *const AstNode as usize) {
        Some((fi, _)) => fi,
        None => return Vec::new(),
    };
    let entry = sem.entry_info(file, func);
    if entry.framework == Some("odoo") {
        entry.seed_params.clone()
    } else {
        Vec::new()
    }
}

/// The parameters of an Odoo controller route (`@http.route`, see `sem::odoo`): the request chooses their values.
/// Empty for every other function; a module that never mentions odoo is not looked at.
fn odoo_route_params(sem: &SemIndex<'_>, file_path: &str, content: Option<&str>, func_node: &AstNode) -> Vec<String> {
    let decorated = func_node.children.get("decorator_list").map_or(false, |d| !d.is_empty());
    if !decorated || !content.map_or(false, |c| c.contains("odoo")) {
        return Vec::new();
    }
    let file = match sem.file_idx(file_path) {
        Some(f) => f,
        None => return Vec::new(),
    };
    let func = match sem.index(file).func_by_ptr(func_node as *const AstNode as usize) {
        Some((fi, _)) => fi,
        None => return Vec::new(),
    };
    let entry = sem.entry_info(file, func);
    if entry.framework == Some("odoo") && entry.odoo_route.is_some() {
        entry.seed_params.clone()
    } else {
        Vec::new()
    }
}

/// `(callback, origins, chain)` when `call` is `<receiver>.map_conditions(<callback>)` with a receiver that holds an
/// Odoo search domain (`TaintOrigin::OdooDomain`) and a callback `func` defines itself
/// (`sem::odoo::map_conditions_callback`, `sem::odoo::local_def`): the domain calls the callback with each of its
/// conditions, so the callback's first parameter carries them. Only that form: a callback the function does not
/// define, any other method taking one, or any other taint propagates nothing.
fn callback_of_tainted<'f>(
    call: &AstNode,
    func: &'f AstNode,
    state: &TaintState,
    env: &FnEnv,
    cx: &FlowCx,
) -> Option<(&'f AstNode, HashSet<TaintOrigin>, Option<Chain>)> {
    let (callback, receiver) = super::sem::odoo::map_conditions_callback(call)?;
    // the domain an Odoo model's search override receives: the observed form, the only taint the callback carries
    let origins: HashSet<TaintOrigin> = extract_names(receiver, &env.rq)
        .iter()
        .filter_map(|n| state.get(n))
        .flat_map(|o| o.iter().filter(|o| **o == TaintOrigin::OdooDomain).cloned())
        .collect();
    if origins.is_empty() {
        return None;
    }
    let def = super::sem::odoo::local_def(func, callback)?;
    let chain = cx.explain_odoo(receiver, state).map(|c| {
        c.push(cx.step(StepKind::CallArg, call, &format!("the conditions of `{}` passed to the callback `{}`",
                                                           get_full_call_name(call).trim_end_matches(".map_conditions"),
                                                           callback)))
    });
    Some((def, origins, chain))
}

/// Does the receiver chain of the method `call` call `.sudo()` (`self.env['x'].sudo()._search(...)`,
/// `records.sudo().with_context(...).search(...)`)? Only the call without arguments switches to the superuser:
/// `.sudo(False)` leaves it.
fn receiver_calls_sudo(call: &AstNode) -> bool {
    let mut node = call
        .children
        .get("func")
        .and_then(|v| v.get(0))
        .filter(|f| f.node_type == "Attribute")
        .and_then(|f| f.children.get("value"))
        .and_then(|v| v.get(0));
    while let Some(n) = node {
        node = match n.node_type.as_str() {
            "Call" => {
                let func = n.children.get("func").and_then(|v| v.get(0));
                let no_arguments = n.children.get("args").map_or(true, |a| a.is_empty())
                    && n.children.get("keywords").map_or(true, |k| k.is_empty());
                let attr = func
                    .filter(|f| f.node_type == "Attribute")
                    .and_then(|f| f.fields.get("attr"))
                    .and_then(|v| v.as_ref())
                    .and_then(|v| v.as_str());
                if no_arguments && attr == Some("sudo") {
                    return true;
                }
                func
            }
            "Attribute" | "Subscript" => n.children.get("value").and_then(|v| v.get(0)),
            _ => None,
        };
    }
    false
}

/// Is `node` a call of `re.compile` / `regex.compile` as the module imports it (`re.compile(...)` after `import re`,
/// `compile(...)` after `from re import compile`)?
fn is_compile_call(node: &AstNode, imports: &HashMap<String, String>) -> bool {
    if node.node_type != "Call" {
        return false;
    }
    let func = match node.children.get("func").and_then(|v| v.get(0)) {
        Some(f) => f,
        None => return false,
    };
    let name = match super::sem::astutil::dotted_name(func) {
        Some(n) => n,
        None => return false,
    };
    let (head, tail) = match name.split_once('.') {
        Some((h, t)) => (h.to_string(), Some(t.to_string())),
        None => (name.clone(), None),
    };
    let full = match (imports.get(&head), tail) {
        (Some(m), Some(t)) => format!("{}.{}", m, t),
        (Some(m), None) => m.clone(),
        (None, _) => return false,
    };
    full == "re.compile" || full == "regex.compile"
}

/// Does one of `body`'s statements (not those of nested definitions) bind `target` - a name, or `self.<attr>` /
/// `cls.<attr>` - to a compiled regular expression?
fn binds_compiled(body: &AstNode, target: &str, imports: &HashMap<String, String>) -> bool {
    let mut found = false;
    super::sem::astutil::walk(body, &mut |n| {
        if found {
            return false;
        }
        if matches!(n.node_type.as_str(), "Assign" | "AnnAssign") {
            let value = n.children.get("value").and_then(|v| v.get(0));
            if value.map_or(false, |v| is_compile_call(v, imports)) {
                let targets: Vec<&AstNode> = match n.node_type.as_str() {
                    "Assign" => n.children.get("targets").map(|t| t.iter().collect()).unwrap_or_default(),
                    _ => n.children.get("target").map(|t| t.iter().collect()).unwrap_or_default(),
                };
                if targets.iter().any(|t| super::sem::astutil::dotted_name(t).as_deref() == Some(target)) {
                    found = true;
                }
            }
        }
        std::ptr::eq(n, body) || !matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef" | "Lambda")
    });
    found
}

/// Is the receiver of the method `call` a compiled regular expression (`TaintSinkRule::pattern_receiver`): a
/// `re.compile(...)` call, a name the function or its module binds to one, or an attribute (`self._re`, `cls._re`,
/// `Klass._re`) its class body or one of the class's methods binds to one?
fn receiver_is_compiled_pattern(call: &AstNode, cx: &FlowCx) -> bool {
    let receiver = match call
        .children
        .get("func")
        .and_then(|v| v.get(0))
        .filter(|f| f.node_type == "Attribute")
        .and_then(|f| f.children.get("value"))
        .and_then(|v| v.get(0))
    {
        Some(r) => r,
        None => return false,
    };
    let env = cx.env;
    if env.file == u32::MAX {
        return false;
    }
    let file = env.sem.index(env.file as usize);
    let imports = &file.facts().imports;
    if is_compile_call(receiver, imports) {
        return true;
    }
    let func = file.func_by_ptr(env.func_ptr).map(|(_, f)| f);
    match receiver.node_type.as_str() {
        "Name" => {
            let name = match receiver.fields.get("id").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) {
                Some(n) => n,
                None => return false,
            };
            if func.map_or(false, |f| binds_compiled(f.node, name, imports)) {
                return true;
            }
            // the module's own statements (its functions and classes have their own names)
            file.file.ast.as_ref().map_or(false, |module| {
                module.children.get("body").map_or(false, |body| {
                    body.iter().any(|stmt| {
                        !matches!(stmt.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef")
                            && binds_compiled(stmt, name, imports)
                    })
                })
            })
        }
        "Attribute" => {
            let attr = match receiver.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) {
                Some(a) => a,
                None => return false,
            };
            let class = match func.and_then(|f| f.class) {
                Some(c) => &file.classes[c],
                None => return false,
            };
            let in_body = class.node.children.get("body").map_or(false, |body| {
                body.iter().any(|stmt| {
                    !matches!(stmt.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef")
                        && binds_compiled(stmt, attr, imports)
                })
            });
            in_body
                || file.funcs.iter().filter(|f| f.class.map_or(false, |c| std::ptr::eq(file.classes[c].node, class.node)))
                    .any(|f| binds_compiled(f.node, &format!("self.{}", attr), imports)
                        || binds_compiled(f.node, &format!("cls.{}", attr), imports))
        }
        _ => false,
    }
}

/// `pathlib`'s path classes, as a module's imports name them.
const PATH_CLASSES: [&str; 6] = ["pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath",
                                 "pathlib.PurePosixPath", "pathlib.PureWindowsPath"];
/// The methods of a path that return a path.
const PATH_METHODS: [&str; 8] = ["joinpath", "with_name", "with_suffix", "with_stem", "resolve", "absolute",
                                 "expanduser", "relative_to"];

fn resolves_to(name: &str, imports: &HashMap<String, String>) -> Option<String> {
    let (head, tail) = match name.split_once('.') {
        Some((h, t)) => (h, Some(t)),
        None => (name, None),
    };
    let module = imports.get(head)?;
    Some(match tail {
        Some(t) => format!("{}.{}", module, t),
        None => module.clone(),
    })
}

/// Does `node` build a filesystem path: a `pathlib` class called, a `/` join (neither a string nor a record divides),
/// a method of a path that returns one, or a path's `parent`?
fn builds_path(node: &AstNode, imports: &HashMap<String, String>, depth: u8) -> bool {
    if depth > 8 {
        return false;
    }
    let child0 = |key: &str| node.children.get(key).and_then(|v| v.get(0));
    match node.node_type.as_str() {
        "BinOp" => child0("op").map_or(false, |op| op.node_type == "Div"),
        "Call" => {
            let func = match child0("func") {
                Some(f) => f,
                None => return false,
            };
            if let Some(name) = super::sem::astutil::dotted_name(func) {
                if resolves_to(&name, imports).map_or(false, |full| PATH_CLASSES.contains(&full.as_str())) {
                    return true;
                }
            }
            func.node_type == "Attribute"
                && func.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str())
                    .map_or(false, |a| PATH_METHODS.contains(&a))
                && func.children.get("value").and_then(|v| v.get(0)).map_or(false, |v| builds_path(v, imports, depth + 1))
        }
        "Attribute" => {
            node.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) == Some("parent")
                && child0("value").map_or(false, |v| builds_path(v, imports, depth + 1))
        }
        _ => false,
    }
}

/// Does one of `body`'s statements (not those of nested definitions) bind the name `target` to a path (see
/// [`builds_path`])?
fn binds_path(body: &AstNode, target: &str, imports: &HashMap<String, String>) -> bool {
    let mut found = false;
    super::sem::astutil::walk(body, &mut |n| {
        if found {
            return false;
        }
        if matches!(n.node_type.as_str(), "Assign" | "AnnAssign") {
            let value = n.children.get("value").and_then(|v| v.get(0));
            if value.map_or(false, |v| builds_path(v, imports, 0)) {
                let key = if n.node_type == "Assign" { "targets" } else { "target" };
                if n.children.get(key).map_or(false, |ts| {
                    ts.iter().any(|t| t.node_type == "Name"
                        && t.fields.get("id").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) == Some(target))
                }) {
                    found = true;
                }
            }
        }
        std::ptr::eq(n, body) || !matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef" | "Lambda")
    });
    found
}

/// Is the receiver of the method `call` a filesystem path (`TaintSinkRule::path_receiver`): built in the expression
/// itself, a name the function or its module binds to one, or a parameter annotated with a `pathlib` class?
fn receiver_is_path(call: &AstNode, cx: &FlowCx) -> bool {
    let receiver = match call
        .children
        .get("func")
        .and_then(|v| v.get(0))
        .filter(|f| f.node_type == "Attribute")
        .and_then(|f| f.children.get("value"))
        .and_then(|v| v.get(0))
    {
        Some(r) => r,
        None => return false,
    };
    let env = cx.env;
    if env.file == u32::MAX {
        return false;
    }
    let file = env.sem.index(env.file as usize);
    let imports = &file.facts().imports;
    if builds_path(receiver, imports, 0) {
        return true;
    }
    let name = match receiver.node_type.as_str() {
        "Name" => match receiver.fields.get("id").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) {
            Some(n) => n,
            None => return false,
        },
        _ => return false,
    };
    if let Some((_, func)) = file.func_by_ptr(env.func_ptr) {
        if binds_path(func.node, name, imports) {
            return true;
        }
        let annotated = super::sem::astutil::function_params(func.node).into_iter().any(|(n, arg)| {
            n == name
                && arg.children.get("annotation").and_then(|v| v.get(0))
                    .and_then(super::sem::astutil::dotted_name)
                    .and_then(|a| resolves_to(&a, imports))
                    .map_or(false, |full| PATH_CLASSES.contains(&full.as_str()))
        });
        if annotated {
            return true;
        }
    }
    file.file.ast.as_ref().map_or(false, |module| {
        module.children.get("body").map_or(false, |body| {
            body.iter().any(|stmt| {
                !matches!(stmt.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef")
                    && binds_path(stmt, name, imports)
            })
        })
    })
}

/// Odoo's query builder, as a module's imports name it (`from odoo.tools import SQL`).
const ODOO_SQL: [&str; 2] = ["odoo.tools.SQL", "odoo.tools.sql.SQL"];

/// Is `node` a query composed with Odoo's `SQL`: `SQL("... WHERE id = %s", value)` with a literal template (its other
/// arguments are passed as parameters, or composed when they are `SQL` themselves), `SQL.identifier(name)` (a quoted
/// identifier), or `SQL(" AND ").join(parts)`? None of its arguments reaches the query as text.
fn is_odoo_sql(node: &AstNode, imports: &HashMap<String, String>) -> bool {
    if node.node_type != "Call" {
        return false;
    }
    let func = match node.children.get("func").and_then(|v| v.get(0)) {
        Some(f) => f,
        None => return false,
    };
    if func.node_type == "Attribute"
        && func.fields.get("attr").and_then(|v| v.as_ref()).and_then(|v| v.as_str()) == Some("join")
    {
        return func.children.get("value").and_then(|v| v.get(0)).map_or(false, |v| is_odoo_sql(v, imports));
    }
    let full = match super::sem::astutil::dotted_name(func).and_then(|n| resolves_to(&n, imports)) {
        Some(f) => f,
        None => return false,
    };
    if ODOO_SQL.iter().any(|q| full == format!("{}.identifier", q)) {
        return true;
    }
    ODOO_SQL.contains(&full.as_str())
        && node.children.get("args").and_then(|a| a.first())
            .map_or(false, |t| super::sem::astutil::const_str(t).is_some())
}

/// Is the argument a SQL sink executes (`cr.execute(query)`) a query composed with Odoo's `SQL` (see
/// [`is_odoo_sql`])? 13 SQL injection findings of an online run's addon repositories were such queries.
fn argument_is_odoo_sql(call: &AstNode, sink: &TaintSinkRule, cx: &FlowCx) -> bool {
    let env = cx.env;
    if env.file == u32::MAX {
        return false;
    }
    let arg = match call.children.get("args").and_then(|a| a.get(sink.vulnerable_parameter_index)) {
        Some(a) => a,
        None => return false,
    };
    is_odoo_sql(arg, &env.sem.index(env.file as usize).facts().imports)
}

/// Whether `sink` may fire on `call` at all, beyond its name: a sink that needs a `.sudo()` receiver
/// (`TaintSinkRule::sudo_receiver`) only on such a call.
fn receiver_allowed(sink: &TaintSinkRule, call: &AstNode) -> bool {
    !sink.sudo_receiver || receiver_calls_sudo(call)
}

/// The argument (or receiver) through which tainted data reached a sink.
struct SinkHit<'n> {
    arg: Option<&'n AstNode>,
    index: Option<usize>,
    keyword: Option<String>,
    receiver: bool,
    /// The engine matched through `get_direct_taint_names` (keywords, f-strings) rather than
    /// `extract_names`.
    direct_names: bool,
    /// Inline taint-source call found inside the argument.
    inline: Option<&'n AstNode>,
}

struct SinkReport<'x, 'n, 'e, 's, 'a> {
    hit: SinkHit<'n>,
    state: &'x TaintState,
    cx: &'x FlowCx<'e, 's, 'a>,
    triggers_on: &'x str,
    fstring: bool,
    /// For additive findings: the request-rooted chain that explains the flow (see `request_chain`).
    forced: Option<Chain>,
}

/// Render the semantic payload of a taint finding (only in the final pass, `cx.env.emit`).
fn taint_semantics(sink_node: &AstNode, rep: &SinkReport) -> Option<(String, u32)> {
    let env = rep.cx.env;
    if !rep.cx.emit || !env.known() {
        return None;
    }
    let hit = &rep.hit;
    // names that made the engine fire, with their provenance; the shortest chain explains the finding
    let mut chain: Option<Chain> = rep.forced.clone();
    if chain.is_some() {
        // an additive finding is explained by its request-rooted chain (see `request_chain`)
    } else if let Some(arg) = hit.arg {
        let names = if hit.direct_names { get_direct_taint_names(arg, &rep.cx.env.rq) } else { extract_names(arg, &rep.cx.env.rq) };
        // a sink only an Odoo search domain triggers is explained by the domain's own chain (`odoo_key`)
        let odoo = rep.triggers_on == ODOO_DOMAIN;
        for name in names {
            if is_tainted_for_sink(rep.state, &name, rep.triggers_on) {
                let slot = if odoo { odoo_key(&name) } else { name.clone() };
                if let Some(c) = rep.cx.prov.get(&slot) {
                    chain = best_of(chain, Some(c.clone()));
                }
            }
        }
    }
    if chain.is_none() {
        if let Some(inline) = hit.inline {
            chain = Some(rep.cx.inline_source_chain(inline));
        }
    }
    // an argument that reads the request object directly (`os.system(request.args.get("x"))`)
    if chain.is_none() {
        if let Some(arg) = hit.arg {
            chain = rep.cx.read_chain(arg);
        }
    }
    let mut resolved = true;
    if chain.is_none() {
        resolved = false;
        chain = Some(rep.cx.unknown_for(sink_node));
    }
    // Quality of the explanation, used to pick between duplicate emissions of one finding: a traced
    // origin beats an unresolved one, then the shorter chain wins.
    let rank = chain.as_ref().map_or(u32::MAX, |c| {
        let unresolved = !resolved || c.steps().iter().any(|s| s.src.as_ref().map_or(false, |t| t.kind == Some("unknown")));
        (if unresolved { 1_000 } else { 0 }) + c.len() as u32
    });
    let state = rep.state;
    let prov = &rep.cx.prov;
    let shape = if rep.fstring {
        Shape::FString
    } else {
        match hit.arg {
            Some(a) if rep.triggers_on == ODOO_DOMAIN => {
                shape_of(a, &|n| prov.contains_key(&odoo_key(n)) && holds_odoo_domain(state, n))
            }
            Some(a) => shape_of(a, &|n| prov.contains_key(n) && is_attacker_tainted(state, n)),
            None => Shape::Unknown,
        }
    };
    let site = SinkSite {
        node: sink_node,
        fstring: rep.fstring,
        arg: hit.arg,
        arg_index: hit.index,
        arg_keyword: hit.keyword.clone(),
        receiver: hit.receiver,
        arg_tainted: true,
        shape,
    };
    Some((
        payload::taint_payload(
            env.sem,
            &TaintFinding { file: env.file as usize, func_ptr: env.func_ptr, sink: site, chain },
        ),
        rank,
    ))
}

fn report_issue(ruleset: &RuleSet, vuln_id: &str, file_path: &str, stmt: &AstNode, content: &str, issues: &mut Vec<Issue>, report: Option<&SinkReport>, additive: bool) {
    if let Some(vuln_rule) = ruleset.rules.iter().find(|r| r.id == vuln_id) {
        // Apply global and rule-level file exclusions (path + content) to taint findings
        if vuln_rule.is_excluded(file_path, content, &ruleset.defaults) {
            return;
        }
        let line_content = content.lines().nth(stmt.lineno.saturating_sub(1) as usize).unwrap_or("").to_string();
        let semantic = report.and_then(|r| taint_semantics(stmt, r));
        let rank = semantic.as_ref().map_or(u32::MAX, |(_, rank)| *rank);
        let semantic = semantic.map(|(json, _)| json);
        issues.push(Issue::new(
            vuln_rule.id.clone(),
            vuln_rule.description.clone(),
            file_path.to_string(),
            stmt.lineno as usize,
            line_content,
            vuln_rule.severity.clone(),
            vuln_rule.confidence.clone(),
            vuln_rule.remediation.clone(),
            vuln_rule.cwe.clone(),
        ).with_semantic_ranked(semantic, rank).with_additive(additive));
    }
}

#[cfg(test)]
mod membership_guard_tests {
    use super::*;

    fn parse(json: &str) -> AstNode {
        serde_json::from_str(json).expect("test AST")
    }

    fn name(id: &str, line: isize) -> String {
        format!(r#"{{"node_type":"Name","lineno":{},"col_offset":0,"fields":{{"id":"{}"}}}}"#, line, id)
    }

    fn compare_in(left: &str, right: &str, line: isize) -> String {
        format!(r#"{{"node_type":"Compare","lineno":{},"col_offset":0,"children":{{"left":[{}],"ops":[{{"node_type":"In","lineno":-1,"col_offset":-1}}],"comparators":[{}]}}}}"#,
                line, left, right)
    }

    /// `if <test>:` at `line` whose body is one statement per line up to `last`.
    fn if_stmt(test: &str, line: isize, last: isize) -> String {
        let body: Vec<String> = ((line + 1)..=last)
            .map(|l| format!(r#"{{"node_type":"Pass","lineno":{},"col_offset":8,"end_lineno":{},"end_col_offset":12}}"#, l, l))
            .collect();
        format!(r#"{{"node_type":"If","lineno":{},"col_offset":4,"children":{{"test":[{}],"body":[{}]}}}}"#, line, test, body.join(","))
    }

    #[test]
    fn a_membership_test_guards_its_body_and_a_substring_test_does_not() {
        let allowlist = if_stmt(&compare_in(&name("origin", 2), &name("ALLOWED", 2), 2), 2, 3);
        let both = format!(r#"{{"node_type":"BoolOp","lineno":4,"col_offset":7,"children":{{"op":[{{"node_type":"And","lineno":-1,"col_offset":-1}}],"values":[{},{}]}}}}"#,
                           name("origin", 4), compare_in(&name("origin", 4), &name("ALLOWED", 4), 4));
        let and_form = if_stmt(&both, 4, 6);
        let literal = r#"{"node_type":"Constant","lineno":7,"col_offset":17,"fields":{"value":"https://app.example.com"}}"#;
        let substring = if_stmt(&compare_in(&name("origin", 7), literal, 7), 7, 8);
        let either = format!(r#"{{"node_type":"BoolOp","lineno":9,"col_offset":7,"children":{{"op":[{{"node_type":"Or","lineno":-1,"col_offset":-1}}],"values":[{},{}]}}}}"#,
                             name("debug", 9), compare_in(&name("origin", 9), &name("ALLOWED", 9), 9));
        let or_form = if_stmt(&either, 9, 10);
        let func = parse(&format!(r#"{{"node_type":"FunctionDef","lineno":1,"col_offset":0,"fields":{{"name":"grant"}},"children":{{"body":[{},{},{},{}]}}}}"#,
                                  allowlist, and_form, substring, or_form));
        assert_eq!(membership_guards(&func), vec![("origin".to_string(), 3, 3), ("origin".to_string(), 5, 6)]);
    }
}

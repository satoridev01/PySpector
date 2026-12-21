//! Provenance tracking threaded through the taint engine.
//!
//! The engine in `taint_analysis.rs` decides which findings exist. This module only *explains* them:
//! it keeps a side map `ProvMap` (variable name -> `Chain`) next to every `TaintState`, updates it
//! after each statement the engine processed, and carries chains across function boundaries in
//! `GlobalProv` (call-site arguments, returned values, class attributes) so that a finding can show
//! `source -> assign -> call-arg -> param -> return -> sink`.
//!
//! Hard rules (they keep the issue set identical to the engine without provenance):
//!   * nothing here reads or writes `TaintState`, summaries or call-site taint sets;
//!   * provenance is never compared by the fixpoint (an improved chain does not re-queue anything);
//!   * a variable the engine considers tainted but for which no explanation can be derived gets an
//!     explicit `source` step of kind `unknown` - never a missing finding.

use super::sem::astutil::{access_base, child, children, fstr, sort_by_position};
use super::sem::flow::shape_of;
use super::sem::sources::classify;
use super::sem::payload::{self, ProbeHit};
use super::sem::requests::{self, ReqCx, ReqView, REQ_NAME};
use super::sem::spans::Span;
use super::sem::trace::{best_of, merge_into, Chain, ProvMap, Shape, SrcTag, Step, StepKind};
use super::sem::SemIndex;
use super::taint_analysis::{
    extract_names, find_call_sites, get_full_call_name, get_name_from_node, get_subscript_container, is_attacker_tainted,
    GlobalTaintContext, TaintOrigin, TaintState, HTTP_CONTAINERS,
};
use crate::ast_parser::AstNode;
use crate::rules::RuleSet;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Provenance of values that cross function boundaries, merged serially between fixpoint rounds.
#[derive(Default, Clone)]
pub struct GlobalProv {
    /// callee key (same keys as `call_site_taints`) -> per-argument best chain ending at the `call-arg` step.
    pub call_sites: HashMap<String, Vec<Option<Chain>>>,
    /// function id -> best chain from the source to a `return` of that function.
    pub returns: HashMap<String, Chain>,
    /// (class number, attribute) -> best chain ending at the `self.attr = ...` assignment.
    pub class_attrs: HashMap<(u32, String), Chain>,
}

/// Taint evidence for a call found by an AST/pattern rule: collected by observing the taint state at
/// the statement containing the call (never feeds back into detection).
#[derive(Clone)]
pub struct ProbeRecord {
    /// (file path, line, column) of the call node.
    pub key: (String, u32, u32),
    pub hit: ProbeHit,
    /// Line span of the statement the observation was made at (narrower wins).
    pub span_len: u32,
}

/// What one function analysis contributes to `GlobalProv`.
#[derive(Default)]
pub struct FuncProvOut {
    pub call_sites: HashMap<String, Vec<Option<Chain>>>,
    pub ret: Option<Chain>,
    pub class_attrs: HashMap<(u32, String), Chain>,
    pub probes: Vec<ProbeRecord>,
}

impl GlobalProv {
    pub fn merge(&mut self, func_id: &str, out: FuncProvOut) {
        for (callee, chains) in out.call_sites {
            let entry = self.call_sites.entry(callee).or_default();
            if entry.len() < chains.len() {
                entry.resize(chains.len(), None);
            }
            for (i, c) in chains.into_iter().enumerate() {
                entry[i] = best_of(entry[i].take(), c);
            }
        }
        if let Some(c) = out.ret {
            let slot = self.returns.remove(func_id);
            if let Some(best) = best_of(slot, Some(c)) {
                self.returns.insert(func_id.to_string(), best);
            }
        }
        for (k, c) in out.class_attrs {
            let slot = self.class_attrs.remove(&k);
            if let Some(best) = best_of(slot, Some(c)) {
                self.class_attrs.insert(k, best);
            }
        }
    }
}

/// Static facts about the function being analysed.
pub struct FnEnv<'s, 'a> {
    pub sem: &'s SemIndex<'a>,
    /// Index into `SemIndex::files`, `u32::MAX` when the file is unknown to the index.
    pub file: u32,
    /// Address of the `FunctionDef` node.
    pub func_ptr: usize,
    /// Build semantic payloads for reported issues (final pass only).
    pub emit: bool,
    /// Lines of AST/pattern findings in this function's file (final pass only): the taint state at
    /// the statements covering them is observed to find tainted call arguments.
    pub probe_lines: Option<&'s BTreeSet<usize>>,
    /// Identifiers known to hold the framework request object.
    pub request_names: HashSet<String>,
    /// Describe (never detect) request reads in recognised web handlers: lets AST/pattern findings
    /// in handlers the taint engine does not seed (e.g. Starlette/aiohttp endpoints registered by
    /// call) still name the request input that reaches their dangerous argument.
    pub describe: bool,
    /// Request-object evidence of this function: which expressions read client input (a detection
    /// input - see `sem::requests`) and which handler parameters are seeded.
    pub rq: ReqView,
    pub seeds: Vec<String>,
    /// Report only findings the request model adds (functions that only the model asks us to analyse).
    pub additive_only: bool,
    /// Bodies of the function's `if name in ALLOWED:` tests (name, first line, last line): see
    /// `taint_analysis::membership_guards`.
    pub membership_guards: Vec<(String, isize, isize)>,
}

impl<'s, 'a> FnEnv<'s, 'a> {
    pub fn new(
        sem: &'s SemIndex<'a>,
        file_path: &str,
        func_node: &AstNode,
        ruleset: &RuleSet,
        emit: bool,
        probe_lines: Option<&'s BTreeSet<usize>>,
    ) -> FnEnv<'s, 'a> {
        let file = sem.file_idx(file_path).map(|i| i as u32).unwrap_or(u32::MAX);
        let mut request_names = HashSet::new();
        for (name, arg) in super::sem::astutil::function_params(func_node) {
            let ann = child(arg, "annotation").and_then(super::sem::astutil::dotted_name).unwrap_or_default();
            if name == "request" || name == "req" || ann.ends_with("Request") || ann.ends_with("HttpRequest") {
                request_names.insert(name.to_string());
            }
        }
        let func_ptr = func_node as *const AstNode as usize;
        let ReqCx { view: rq, seeds } = requests::build(sem, file, func_node, ruleset);
        // aliases of the request object (`r = request`) classify like the request itself
        for n in rq.plain_names() {
            request_names.insert(n.to_string());
        }
        let describe = emit
            && probe_lines.is_some()
            && file != u32::MAX
            && sem
                .index(file as usize)
                .func_by_ptr(func_ptr)
                .map_or(false, |(fi, _)| sem.entry_info(file as usize, fi).is_entry);
        let membership_guards = super::taint_analysis::membership_guards(func_node);
        FnEnv { sem, file, func_ptr, emit, probe_lines, request_names, describe, rq, seeds, additive_only: false,
                membership_guards }
    }

    pub fn known(&self) -> bool {
        self.file != u32::MAX
    }
}

pub struct FlowCx<'e, 's, 'a> {
    pub env: &'e FnEnv<'s, 'a>,
    pub prov: ProvMap,
    /// True only while collecting the final issues (the fixpoint's repeated transfers stay cheap).
    pub emit: bool,
    pub probes: Vec<ProbeRecord>,
}

const MAX_NOTE: usize = 120;

fn note(s: String) -> String {
    if s.len() <= MAX_NOTE {
        s
    } else {
        let mut cut = MAX_NOTE;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s[..cut].to_string()
    }
}

impl<'e, 's, 'a> FlowCx<'e, 's, 'a> {
    pub fn new(env: &'e FnEnv<'s, 'a>, prov: ProvMap) -> Self {
        FlowCx { env, prov, emit: false, probes: Vec::new() }
    }

    /// Observe taint at the calls on probe lines inside `stmt` (state is the pre-statement state).
    pub fn probe_stmt(&mut self, stmt: &AstNode, state: &TaintState, ruleset: &RuleSet, g: &GlobalTaintContext) {
        if !self.emit || !self.env.known() {
            return;
        }
        let lines = match self.env.probe_lines {
            Some(l) => l,
            None => return,
        };
        if stmt.lineno <= 0 || stmt.end_lineno < stmt.lineno {
            return;
        }
        let (lo, hi) = (stmt.lineno as usize, stmt.end_lineno as usize);
        let wanted: Vec<usize> = lines.range(lo..=hi).copied().collect();
        if wanted.is_empty() {
            return;
        }
        // Compound statements appear in a CFG block together with their whole subtree, while the
        // statements of their bodies are separate block entries observed with their own (more
        // precise) state: only look at the header expressions here. Nested definitions have their
        // own analysis.
        let roots: Vec<&AstNode> = match stmt.node_type.as_str() {
            "FunctionDef" | "AsyncFunctionDef" | "ClassDef" => return,
            "If" | "While" => children(stmt, "test").iter().collect(),
            "For" => children(stmt, "iter").iter().collect(),
            "With" => children(stmt, "items").iter().collect(),
            _ => vec![stmt],
        };
        let span_len = (stmt.end_lineno - stmt.lineno) as u32;
        let file_path = self.env.sem.file(self.env.file as usize).file_path.clone();
        for line in wanted {
            let calls: Vec<&AstNode> = roots.iter().flat_map(|r| payload::calls_on_line(r, line as u32)).collect();
            for call in calls {
                for (i, arg) in children(call, "args").iter().enumerate() {
                    let explained = self.explain_expr(arg, state, ruleset, g).or_else(|| {
                        if self.env.describe { self.explain_described(arg) } else { None }
                    });
                    if let Some(chain) = explained {
                        self.probes.push(ProbeRecord {
                            key: (file_path.clone(), call.lineno.max(0) as u32, call.col_offset.max(0) as u32),
                            hit: ProbeHit { arg_index: i, chain: Some(chain), func_ptr: self.env.func_ptr },
                            span_len,
                        });
                        break;
                    }
                }
            }
        }
    }

    pub fn step(&self, kind: StepKind, node: &AstNode, text: &str) -> Step {
        Step::new(kind, self.env.file, self.env.func_ptr, Span::of(node), &note(text.to_string()))
    }

    fn is_request_like(&self, name: &str) -> bool {
        self.env.request_names.contains(name)
    }

    /// Chain of the root `source` step for a rule-matched source expression.
    fn source_chain(&self, expr: &AstNode, label: &str) -> Chain {
        let cls = classify(expr, &|n: &str| self.is_request_like(n));
        let mut s = self.step(StepKind::Source, expr, &format!("{} `{}`", label, short_call_name(expr)));
        s.src = Some(SrcTag { kind: Some(cls.kind), name: cls.name.map(|n| Arc::from(n.as_str())) });
        Chain::new(s)
    }

    fn unknown_chain(&self, node: &AstNode) -> Chain {
        let mut s = self.step(StepKind::Source, node, "taint source not resolved");
        s.src = Some(SrcTag { kind: Some("unknown"), name: None });
        Chain::new(s)
    }

    /// Chain for a taint source call found inline inside a sink argument.
    pub fn inline_source_chain(&self, call: &AstNode) -> Chain {
        self.source_chain(call, "taint source")
    }

    /// Placeholder explanation used when the engine reports a finding whose origin cannot be traced.
    pub fn unknown_for(&self, node: &AstNode) -> Chain {
        self.unknown_chain(node)
    }

    /// Placeholder for a function that returns tainted data of unresolved origin.
    pub fn unknown_return(&self, func: &AstNode) -> Chain {
        let root = self.unknown_chain(func);
        root.push(self.step(StepKind::Return, func, "tainted value returned"))
    }

    /// Seed for a handler parameter the framework fills from the request.
    pub fn param_seed(&self, name: &str, arg: &AstNode) -> Chain {
        let request_obj = self.env.request_names.contains(name);
        let kind = if request_obj { StepKind::Param } else { StepKind::Source };
        let mut s = self.step(kind, arg, &format!("handler parameter `{}`", name));
        s.req_obj = request_obj;
        s.src = Some(SrcTag { kind: None, name: Some(Arc::from(name)) });
        Chain::new(s)
    }

    /// Seed for a URL variable / `**kwargs` of a handler recognised through the route model (not by
    /// the engine's decorator rules): never preferred over a rule-defined explanation.
    pub fn param_seed_weak(&self, name: &str, arg: &AstNode) -> Chain {
        let mut s = self.step(StepKind::Source, arg, &format!("handler parameter `{}`", name));
        s.src = Some(SrcTag { kind: None, name: Some(Arc::from(name)) });
        s.weak = true;
        Chain::new(s)
    }

    /// `callee` parameter seeded by tainted call-site arguments.
    pub fn param_from_callers(&self, caller: Option<&Chain>, name: &str, arg: &AstNode) -> Chain {
        let step = self.step(StepKind::Param, arg, &format!("parameter `{}` receives a tainted argument", name));
        match caller {
            Some(c) => c.push(step),
            None => {
                let mut root = self.step(StepKind::Source, arg, "taint source not resolved");
                root.src = Some(SrcTag { kind: Some("unknown"), name: None });
                Chain::new(root).push(step)
            }
        }
    }

    /// Reading a tainted `self.attr` assigned in another method of the same class.
    pub fn field_seed(&self, chain: Option<&Chain>, attr: &str, func: &AstNode) -> Chain {
        let step = self.step(StepKind::Field, func, &format!("class attribute `self.{}` holds tainted data", attr));
        match chain {
            Some(c) => c.push(step),
            None => {
                let mut root = self.step(StepKind::Source, func, "taint source not resolved");
                root.src = Some(SrcTag { kind: Some("unknown"), name: None });
                Chain::new(root).push(step)
            }
        }
    }

    /// Explain why `expr` is tainted: the shortest chain from a source, using the provenance of the
    /// names it mentions, inline source calls, HTTP container subscripts and returned taint of
    /// called functions. The chain does not yet include a step for the expression itself.
    pub fn explain_expr(&self, expr: &AstNode, state: &TaintState, ruleset: &RuleSet, g: &GlobalTaintContext) -> Option<Chain> {
        let mut best: Option<Chain> = None;

        // inline source calls (`request.args.get("x")`, `r.json()`), engine predicate
        let mut calls: Vec<&AstNode> = Vec::new();
        find_call_sites(expr, &mut calls);
        sort_by_position(&mut calls);
        for c in &calls {
            let name = get_full_call_name(c);
            if name.is_empty() {
                continue;
            }
            // a read of the request object that the request model owns (`await request.json()`) is
            // explained by its own chain below, even though a rule also names the call
            if self.env.rq.chain_has_read(c) {
                continue;
            }
            if (is_source_call(c, &self.env.rq, ruleset) || is_file_deserializer_name(&name)) && !is_operator_source_name(&name) {
                best = best_of(best, Some(self.source_chain(c, "taint source")));
            }
        }
        // HTTP container subscripts (`request.args["x"]`)
        let mut subs: Vec<&AstNode> = Vec::new();
        collect_nodes(expr, "Subscript", &mut subs);
        sort_by_position(&mut subs);
        for s in &subs {
            let container = get_subscript_container(s);
            if HTTP_CONTAINERS.iter().any(|c| container.contains(c)) {
                best = best_of(best, Some(self.source_chain(s, "taint source")));
            }
        }
        // names with their own provenance
        let mut names: Vec<String> = extract_names(expr, &self.env.rq);
        names.sort();
        names.dedup();
        for name in &names {
            if !is_attacker_tainted(state, name) {
                continue;
            }
            if name == REQ_NAME {
                // reads of the request object have no variable of their own; explained below
                continue;
            }
            if let Some(c) = self.prov.get(name) {
                let root = c.root();
                if root.req_obj && c.len() == 1 {
                    // the request object itself: the interesting step is what is read from it
                    if let Some(access) = find_access_of(expr, name) {
                        let cls = classify(access, &|n: &str| self.is_request_like(n));
                        let mut s = self.step(StepKind::Source, access, &format!("read from request object `{}`", name));
                        s.src = Some(SrcTag { kind: Some(cls.kind), name: cls.name.map(|n| Arc::from(n.as_str())) });
                        best = best_of(best, Some(c.push(s)));
                        continue;
                    }
                }
                best = best_of(best, Some(c.clone()));
            }
        }
        // taint returned by a called function (summary)
        if let Some(c) = self.return_chain_for_calls(&calls, state, ruleset, g) {
            best = best_of(best, Some(c));
        }
        // a read of the request object (`request.cookies.get("k")`, `await request.json()`): a candidate
        // like the others - chains rooted at rule-defined sources always rank above it, so flows the
        // rules already cover keep their payload, while the read itself beats a longer path through a
        // call-site taint of the same function (name collisions)
        best = best_of(best, self.read_chain(expr));
        best
    }

    /// Explain why `expr` holds an Odoo search domain (`TaintOrigin::OdooDomain`): the shortest of the chains kept
    /// under `odoo_key` for the names it mentions. Nothing else explains a domain, and a domain explains nothing else.
    pub fn explain_odoo(&self, expr: &AstNode, state: &TaintState) -> Option<Chain> {
        let mut names: Vec<String> = extract_names(expr, &self.env.rq);
        names.sort();
        names.dedup();
        names
            .iter()
            .filter(|n| holds_odoo_domain(state, n))
            .filter_map(|n| self.prov.get(&odoo_key(n)).cloned())
            .fold(None, |best, c| best_of(best, Some(c)))
    }

    /// The Odoo search domain chains of an assignment's `targets` (`odoo_key`): a target that holds a domain after it
    /// extends the chain of the assigned value; any other target loses its own.
    fn odoo_assign(&mut self, stmt: &AstNode, targets: &[String], state: &TaintState) {
        let value = child(stmt, "value");
        let explained = value.and_then(|v| self.explain_odoo(v, state));
        for t in targets {
            match &explained {
                Some(c) if holds_odoo_domain(state, t) => {
                    let mut s = self.step(StepKind::Assign, stmt, &format!("assigned to `{}`", t));
                    s.var = Some(Arc::from(t.as_str()));
                    if let Some(v) = value {
                        let prov = &self.prov;
                        s.shape = shape_of(v, &|n| prov.contains_key(&odoo_key(n)) && holds_odoo_domain(state, n));
                    }
                    self.prov.insert(odoo_key(t), c.push(s));
                }
                _ => {
                    self.prov.remove(&odoo_key(t));
                }
            }
        }
    }

    /// Source chain of the first read of client input off the request object inside `expr`.
    pub fn read_chain(&self, expr: &AstNode) -> Option<Chain> {
        let reads = self.env.rq.reads_in(expr);
        reads.first().map(|r| {
            let cls = classify(r, &|n: &str| self.is_request_like(n));
            let mut s = self.step(StepKind::Source, r, &format!("request input `{}`", short_call_name(r)));
            s.src = Some(SrcTag { kind: Some(cls.kind), name: cls.name.map(|n| Arc::from(n.as_str())) });
            s.weak = true;
            Chain::new(s)
        })
    }

    /// The best chain to the value one of `calls` returns (`sem::calls`): the chain to what a function the call runs
    /// returns of its own, or the call's own argument that function returns.
    fn return_chain_for_calls(&self, calls: &[&AstNode], state: &TaintState, ruleset: &RuleSet, g: &GlobalTaintContext) -> Option<Chain> {
        let mut best: Option<Chain> = None;
        for c in calls {
            let mut returned: Option<Chain> = None;
            // a construction's value is the new instance, not what `__init__` returns
            if g.calls.is_construction(self.env.file, c) {
                continue;
            }
            for callee in g.calls.targets(self.env.file, c) {
                let summary = match g.summaries.get(callee) {
                    Some(s) => s,
                    None => continue,
                };
                if summary.returns_external_taint || summary.returns_req_input {
                    returned = best_of(returned, g.gprov.returns.get(callee).cloned());
                }
                if let Some(layout) = g.calls.layout(callee) {
                    for slot in 0..layout.names.len().min(64) {
                        if summary.returns_params & (1u64 << slot) != 0 {
                            if let Some(arg) = layout.argument(c, slot) {
                                returned = best_of(returned, self.explain_expr(arg, state, ruleset, g));
                            }
                        }
                    }
                }
            }
            if let Some(ret) = returned {
                let name = get_full_call_name(c);
                best = best_of(best, Some(ret.push(self.step(StepKind::CallArg, c, &format!("tainted value returned by `{}`", name)))));
            }
        }
        best
    }

    /// True when `expr` is itself a read of attacker input (a source call, an HTTP container
    /// subscript, or an access chain rooted at the request object).
    fn is_source_expr(&self, expr: &AstNode, ruleset: &RuleSet) -> bool {
        let mut e = expr;
        while matches!(e.node_type.as_str(), "Await" | "Starred") {
            match child(e, "value") {
                Some(v) => e = v,
                None => break,
            }
        }
        match e.node_type.as_str() {
            "Call" => {
                let name = get_full_call_name(e);
                (is_source_call(e, &self.env.rq, ruleset) && !is_operator_source_name(&name))
                    || access_base(e).map_or(false, |b| self.env.request_names.contains(b) || b == "request")
            }
            "Subscript" | "Attribute" => access_base(e).map_or(false, |b| self.env.request_names.contains(b) || b == "request"),
            _ => false,
        }
    }

    /// Descriptive explanation of `expr`: a read of the request object (`request.query.get("x")`,
    /// `await request.json()`) or a variable assigned from one. Independent of the taint state.
    fn explain_described(&self, expr: &AstNode) -> Option<Chain> {
        let mut best: Option<Chain> = None;
        let mut reads: Vec<&AstNode> = Vec::new();
        fn rec<'n>(n: &'n AstNode, names: &HashSet<String>, out: &mut Vec<&'n AstNode>) {
            if matches!(n.node_type.as_str(), "Call" | "Subscript" | "Attribute")
                && access_base(n).map_or(false, |b| names.contains(b) || b == "request")
            {
                out.push(n);
                return;
            }
            for list in n.children.values() {
                for c in list {
                    rec(c, names, out);
                }
            }
        }
        rec(expr, &self.env.request_names, &mut reads);
        sort_by_position(&mut reads);
        for r in reads {
            let cls = classify(r, &|n: &str| self.is_request_like(n));
            if cls.kind.starts_with("http-") && cls.kind != "http-any" {
                let mut s = self.step(StepKind::Source, r, "request input read in the handler");
                s.src = Some(SrcTag { kind: Some(cls.kind), name: cls.name.map(|n| Arc::from(n.as_str())) });
                best = best_of(best, Some(Chain::new(s)));
                break;
            }
        }
        let mut names = extract_names(expr, &self.env.rq);
        names.sort();
        names.dedup();
        for n in names {
            if let Some(c) = self.prov.get(&desc_key(&n)) {
                best = best_of(best, Some(c.clone()));
            }
        }
        best
    }

    /// Track assignments from request reads (descriptive only; see `FnEnv::describe`).
    fn describe_stmt(&mut self, stmt: &AstNode) {
        if stmt.node_type != "Assign" {
            return;
        }
        let targets: Vec<String> = children(stmt, "targets").iter().filter_map(get_name_from_node).collect();
        let value = match child(stmt, "value") {
            Some(v) => v,
            None => return,
        };
        let explained = self.explain_described(value);
        for t in targets {
            match &explained {
                Some(c) => {
                    let mut s = self.step(StepKind::Assign, stmt, &format!("assigned to `{}`", t));
                    s.var = Some(Arc::from(t.as_str()));
                    s.shape = shape_of(value, &|n| self.prov.contains_key(&desc_key(n)));
                    let chain = c.push(s);
                    self.prov.insert(desc_key(&t), chain);
                }
                None => {
                    self.prov.remove(&desc_key(&t));
                }
            }
        }
    }

    /// Update provenance after the engine processed `stmt` (state is the post-statement state).
    pub fn after_stmt(&mut self, stmt: &AstNode, state: &TaintState, ruleset: &RuleSet, g: &GlobalTaintContext) {
        if self.emit && self.env.describe {
            self.describe_stmt(stmt);
        }
        match stmt.node_type.as_str() {
            "Assign" => {
                let targets: Vec<String> = children(stmt, "targets").iter().filter_map(get_name_from_node).collect();
                if targets.is_empty() {
                    return;
                }
                self.odoo_assign(stmt, &targets, state);
                let tainted: Vec<&String> = targets.iter().filter(|t| is_attacker_tainted(state, t)).collect();
                for t in &targets {
                    if !tainted.contains(&t) {
                        self.prov.remove(t);
                    }
                }
                if tainted.is_empty() {
                    return;
                }
                let value = child(stmt, "value");
                let explained = value.and_then(|v| self.explain_expr(v, state, ruleset, g));
                for t in tainted {
                    match &explained {
                        Some(c) => {
                            let mut s = self.step(StepKind::Assign, stmt, &format!("assigned to `{}`", t));
                            s.var = Some(Arc::from(t.as_str()));
                            if let Some(v) = value {
                                let prov = &self.prov;
                                s.shape = if self.is_source_expr(v, ruleset) {
                                    // the value *is* the source read: nothing is embedded around it
                                    Shape::Direct
                                } else {
                                    shape_of(v, &|n| prov.contains_key(n) && is_attacker_tainted(state, n))
                                };
                            }
                            self.prov.insert(t.clone(), c.push(s));
                        }
                        None => {
                            if !self.prov.contains_key(t) {
                                let root = self.unknown_chain(stmt);
                                let s = self.step(StepKind::Assign, stmt, &format!("assigned to `{}`", t));
                                self.prov.insert(t.clone(), root.push(s));
                            }
                        }
                    }
                }
            }
            "For" => {
                let target = match child(stmt, "target") {
                    Some(t) => t,
                    None => return,
                };
                let names: Vec<String> = match target.node_type.as_str() {
                    "Name" => fstr(target, "id").map(|s| vec![s.to_string()]).unwrap_or_default(),
                    "Tuple" => children(target, "elts").iter().filter_map(|e| fstr(e, "id").map(|s| s.to_string())).collect(),
                    _ => vec![],
                };
                let explained = child(stmt, "iter").and_then(|it| self.explain_expr(it, state, ruleset, g));
                for n in names {
                    // an Odoo search domain is followed through assignments only (`odoo_assign`)
                    self.prov.remove(&odoo_key(&n));
                    if !is_attacker_tainted(state, &n) {
                        continue;
                    }
                    if let Some(c) = &explained {
                        let s = self.step(StepKind::Assign, stmt, &format!("loop variable `{}` iterates over tainted data", n));
                        self.prov.insert(n, c.push(s));
                    }
                }
            }
            "With" => {
                for item in children(stmt, "items") {
                    let var = child(item, "optional_vars").and_then(|v| fstr(v, "id"));
                    let (var, ctx) = match (var, child(item, "context_expr")) {
                        (Some(v), Some(c)) => (v, c),
                        _ => continue,
                    };
                    self.prov.remove(&odoo_key(var));
                    if !is_attacker_tainted(state, var) {
                        continue;
                    }
                    if let Some(c) = self.explain_expr(ctx, state, ruleset, g) {
                        let s = self.step(StepKind::Assign, item, &format!("`{}` bound by `with`", var));
                        self.prov.insert(var.to_string(), c.push(s));
                    }
                }
            }
            _ => {}
        }
    }

    /// Chain explaining the taint of call argument `arg` of `call` (used for call-site seeding): the positional
    /// argument at `index`, or the keyword argument `keyword`.
    pub fn call_arg_chain(&self, call: &AstNode, index: usize, keyword: Option<&str>, arg: &AstNode, state: &TaintState, ruleset: &RuleSet, g: &GlobalTaintContext) -> Option<Chain> {
        let base = self.explain_expr(arg, state, ruleset, g)?;
        let name = get_full_call_name(call);
        let what = match keyword {
            Some(k) => format!("tainted argument `{}=` passed to `{}`", k, name),
            None => format!("tainted argument {} passed to `{}`", index, name),
        };
        Some(base.push(self.step(StepKind::CallArg, call, &what)))
    }
}

/// Key under which the provenance of an Odoo search domain held by `name` lives in the `ProvMap`, apart from any other
/// explanation of the same variable: a domain (`TaintOrigin::OdooDomain`) triggers only its own sinks, and only this
/// chain explains them. The NUL prefix cannot collide with an identifier.
pub fn odoo_key(name: &str) -> String {
    format!("\u{0}o:{}", name)
}

/// Does `name` hold an Odoo search domain (`TaintOrigin::OdooDomain`)?
pub(super) fn holds_odoo_domain(state: &TaintState, name: &str) -> bool {
    state.get(name).map_or(false, |o| o.contains(&TaintOrigin::OdooDomain))
}

/// Key under which descriptive (non-taint) provenance of `name` lives in the `ProvMap`; the NUL
/// prefix cannot collide with an identifier.
fn desc_key(name: &str) -> String {
    format!("\u{0}d:{}", name)
}

fn short_call_name(expr: &AstNode) -> String {
    let n = get_full_call_name(expr);
    if n.is_empty() {
        super::sem::sources::access_of(expr).components.join(".")
    } else {
        n
    }
}

fn collect_nodes<'a>(node: &'a AstNode, ty: &str, out: &mut Vec<&'a AstNode>) {
    if node.node_type == ty {
        out.push(node);
    }
    for list in node.children.values() {
        for c in list {
            collect_nodes(c, ty, out);
        }
    }
}

/// Outermost call/subscript/attribute inside `expr` whose access chain is rooted at `name`.
fn find_access_of<'a>(expr: &'a AstNode, name: &str) -> Option<&'a AstNode> {
    let mut found: Vec<&AstNode> = Vec::new();
    fn rec<'a>(n: &'a AstNode, name: &str, found: &mut Vec<&'a AstNode>) {
        if matches!(n.node_type.as_str(), "Call" | "Subscript" | "Attribute") && access_base(n) == Some(name) {
            found.push(n);
            return;
        }
        for list in n.children.values() {
            for c in list {
                rec(c, name, found);
            }
        }
    }
    rec(expr, name, &mut found);
    sort_by_position(&mut found);
    found.first().copied()
}

/// Merge the exit provenance of predecessor blocks (shortest chain per variable).
pub fn merge_preds<'x>(preds: impl Iterator<Item = &'x ProvMap>) -> ProvMap {
    let mut out = ProvMap::new();
    for p in preds {
        merge_into(&mut out, p);
    }
    out
}

/// The engine's own predicate for "this call is a taint source" (detection and explanations both use it, so they
/// agree): its dotted name (`get_full_call_name`) names a rule's call or contains it (`request.args.get`,
/// `request.httprequest.args.get`). A name that is only the end of a rule's (`args.get` of `request.args.get`,
/// `environ.get` of `os.environ.get`, `get` of `request.get`) stands for an alias of what the rule reads (`args =
/// request.args; args.get("x")`, `from os import environ`) and counts only where it can be one:
///
///   * not on a parameter of the function (`def tool(env, args): args.get("name")`): what a parameter holds is its
///     callers' to say, through the arguments they pass;
///   * on a call's result or a subscript (the dotted name then lost its receiver: `json.loads(record.field).get("k")`
///     reads as `get`) only when that receiver reads the request or another source
///     (`json.loads(request.httprequest.data).get("k")`, `request.get_json().get("k")`, `r.json().get("k")`).
///
/// Any other part of a rule's name is no alias: `request(...)` calls something named like the request object, it
/// reads nothing off it.
pub fn is_source_call(call: &AstNode, rq: &ReqView, ruleset: &RuleSet) -> bool {
    let name = get_full_call_name(call);
    if name.is_empty() {
        return false;
    }
    let tail = format!(".{}", name);
    let mut fragment = false;
    for s in &ruleset.taint_sources {
        if s.function_call.contains('.') {
            if name.contains(&s.function_call) {
                return true;
            }
            fragment |= s.function_call.ends_with(&tail);
        } else if name == s.function_call {
            return true;
        }
    }
    if !fragment {
        return false;
    }
    // what the dotted name hangs off
    let mut base = match child(call, "func") {
        Some(f) => f,
        None => return false,
    };
    while base.node_type == "Attribute" {
        match child(base, "value") {
            Some(v) => base = v,
            None => return false,
        }
    }
    if base.node_type == "Name" {
        return fstr(base, "id").map_or(false, |id| !rq.params.contains(id));
    }
    reads_request_or_source(base, rq, ruleset)
}

/// Does `node` mention the request object (`request`, `req`, an alias or parameter that holds it) or call a source
/// by its full name?
fn reads_request_or_source(node: &AstNode, rq: &ReqView, ruleset: &RuleSet) -> bool {
    let mut found = false;
    super::sem::astutil::walk(node, &mut |n| {
        if found {
            return false;
        }
        match n.node_type.as_str() {
            "Name" => {
                if let Some(id) = fstr(n, "id") {
                    found = matches!(id, "request" | "req" | "flask_request") || rq.plain_names().any(|o| o == id);
                }
            }
            "Call" => {
                let name = get_full_call_name(n);
                found = !name.is_empty()
                    && ruleset.taint_sources.iter().any(|s| {
                        if s.function_call.contains('.') { name.contains(&s.function_call) } else { name == s.function_call }
                    });
            }
            _ => {}
        }
        !found
    });
    found
}

/// `json.load(f)`, `yaml.load(f)`, ... : the engine treats the *contents* of files as attacker data
/// (it checks this after the taint-preserving calls such as `json.loads`).
pub fn is_file_deserializer_name(call_name: &str) -> bool {
    const FILE_DESERIALIZERS: [&str; 4] = ["json.load", "yaml.load", "toml.load", "pickle.load"];
    !call_name.is_empty()
        && !call_name.ends_with("json.loads")
        && FILE_DESERIALIZERS.iter().any(|fd| call_name.contains(fd))
}

/// Sources that yield operator-controlled (not attacker-controlled) values.
pub fn is_operator_source_name(call_name: &str) -> bool {
    const OPERATOR_CALL_SOURCES: [&str; 3] = ["os.environ.get", "os.getenv", "os.environ["];
    OPERATOR_CALL_SOURCES.iter().any(|op| call_name.contains(op))
}

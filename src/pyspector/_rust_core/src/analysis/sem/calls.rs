//! Which functions of the project a call can run: the links the taint engine follows between functions (the
//! arguments a caller passes, the value a callee returns).
//!
//! A call resolves to the project functions its code says it runs, and to nothing else:
//!
//! * `f(...)`: the `f` its scope defines (a nested `def` of an enclosing function, then the module's own), else the one
//!   its module imports under that name from a module of the project (`from pkg.mod import g as f`, a star import,
//!   through the modules that re-export it). A builtin, a class (its construction) or a name from outside the project
//!   runs none.
//! * `self.m(...)` / `cls.m(...)` in a method of class `C`: `m` as `C` resolves it (its own, else the first of its
//!   bases in the project that defines it) and the overrides of `m` in `C`'s subclasses. On an Odoo model also every
//!   class of the project that defines or extends the model, of the models it inherits (`_inherit`), of `base` (the
//!   model all models inherit), and of the models that inherit it under a name of their own (`self` may be one of their
//!   records).
//! * `super().m(...)` in a method of `C`: `m` as `C`'s bases resolve it, and on an Odoo model the model's other
//!   classes.
//! * `env['model'].m(...)` (`self.env`, `request.env`, any `env`), also through the recordset methods that return
//!   records of the same model (`sudo()`, `browse(...)`, `search(...)`, `with_context(...)`, ...): the classes of that
//!   model. A recordset method on `self` keeps `self`'s model.
//! * `x.m(...)` where `x` holds an instance of a class `C` of the project or records of a model: a local variable every
//!   binding of which says so (`x = C(...)`, `x = env['model'].browse(...)`, `for x in records:`), a class attribute
//!   bound to `C(...)` (`Entry.objects` after `objects = Manager()`), or what a function of the project returns when
//!   all its `return`s agree (`signer = self._signer(...)`).
//! * `mod.m(...)` with `mod` a module of the project (`from . import mod`, `import pkg.mod`, `pkg.mod` after
//!   `import pkg.mod`): that module's `m`; `C.m(...)` with `C` a class of the project, or a module-level alias of one
//!   (`AbstractModel = BaseModel`): `m` as `C` resolves it.
//!
//! Anything else (a method of an object whose class the code does not say, of a literal, of a module from outside the
//! project) runs no project function the engine can name: no taint crosses it.
//!
//! A call is addressed by its file and source span: the control flow graph the engine walks holds copies of the
//! statements, so the span, not the node, is what both share.

use std::collections::{HashMap, HashSet, VecDeque};

use rayon::prelude::*;

use super::astutil::{child, children, const_str, dotted_name, fstr, function_params, subscript_key, walk};
use super::index::SemIndex;
use super::odoo::model_name;
use crate::ast_parser::AstNode;
use crate::graph::call_graph_builder::FuncEntry;

/// Recordset methods that return records of the model they are called on (`env['x'].sudo().browse(ids)`).
const SAME_MODEL: [&str; 15] = [
    "sudo", "with_user", "with_context", "with_company", "with_prefetch", "browse", "exists", "search", "search_fetch",
    "create", "new", "filtered", "sorted", "concat", "union",
];
/// The ORM classes an Odoo model class derives from (`odoo.models.<name>`).
const ODOO_MODEL_CLASSES: [&str; 4] = ["Model", "AbstractModel", "TransientModel", "CachedModel"];
/// The model every Odoo model inherits.
const BASE_MODEL: &str = "base";
/// How many modules deep an imported name is followed through the modules that re-export it.
const MAX_REEXPORT: usize = 4;
/// How many classes deep a method is looked up through bases or subclasses.
const MAX_CLASS_DEPTH: usize = 16;
/// How many calls deep the value a function returns is followed (`signer = self._signer(...)` when `_signer` returns
/// what another of its calls returned, ...).
const RETURN_ROUNDS: usize = 3;

/// A call's file (`SemIndex` index) and source span.
type Span4 = (u32, i32, i32, i32, i32);

fn span_of(file: usize, node: &AstNode) -> Span4 {
    (file as u32, node.lineno as i32, node.col_offset as i32, node.end_lineno as i32, node.end_col_offset as i32)
}

/// The project functions each call of the analysed functions can run.
#[derive(Default)]
pub struct CallResolver {
    /// Function ids (`FuncEntry::id`), indexed by the numbers `targets` holds.
    ids: Vec<String>,
    /// Number of each function by its file and `FileIndex::funcs` index.
    by_func: HashMap<(usize, usize), u32>,
    /// Call span -> the functions it can run (sorted, never empty).
    targets: HashMap<Span4, Box<[u32]>>,
    /// Function id -> its number.
    numbers: HashMap<String, u32>,
    /// Function number -> the functions with a call that can run it (sorted).
    callers: Vec<Box<[u32]>>,
}

impl CallResolver {
    /// The ids of the functions `call` (in the file with `SemIndex` index `file`) can run, in a fixed order.
    pub fn targets<'s>(&'s self, file: u32, call: &AstNode) -> impl Iterator<Item = &'s str> + 's {
        let key = (file, call.lineno as i32, call.col_offset as i32, call.end_lineno as i32, call.end_col_offset as i32);
        self.targets
            .get(&key)
            .map(|t| &t[..])
            .unwrap_or(&[])
            .iter()
            .map(move |i| self.ids[*i as usize].as_str())
    }

    /// The ids of the functions with a call that can run the function with id `id`, in a fixed order.
    pub fn callers_of<'s>(&'s self, id: &str) -> impl Iterator<Item = &'s str> + 's {
        let callers = self.numbers.get(id).map(|n| &self.callers[*n as usize][..]).unwrap_or(&[]);
        callers.iter().map(move |i| self.ids[*i as usize].as_str())
    }

    /// The id of the function `def` defines in the file with `SemIndex` index `file`.
    pub fn id_of(&self, sem: &SemIndex, file: u32, def: &AstNode) -> Option<&str> {
        if file == u32::MAX {
            return None;
        }
        let idx = sem.index(file as usize);
        let func = idx.funcs.iter().position(|f| f.node.lineno == def.lineno && f.node.col_offset == def.col_offset)?;
        self.by_func.get(&(file as usize, func)).map(|i| self.ids[*i as usize].as_str())
    }

    pub fn build(sem: &SemIndex, functions: &[FuncEntry], root: &str) -> CallResolver {
        let mut ids = Vec::with_capacity(functions.len());
        let mut by_func = HashMap::with_capacity(functions.len());
        for (n, f) in functions.iter().enumerate() {
            ids.push(f.id.clone());
            by_func.insert((f.file, f.func), n as u32);
        }
        let mut project = Project::build(sem, &by_func, root);
        // what each function returns, followed `RETURN_ROUNDS` calls deep
        project.rets = vec![Sym::Unknown; functions.len()];
        for _ in 0..RETURN_ROUNDS {
            let rets: Vec<Sym> = functions.par_iter().map(|f| project.returns_of(f.file, f.func)).collect();
            if rets == project.rets {
                break;
            }
            project.rets = rets;
        }
        let resolved: Vec<(u32, Span4, Box<[u32]>)> = functions
            .par_iter()
            .enumerate()
            .flat_map_iter(|(n, f)| project.calls_of(f.file, f.func).into_iter().map(move |(span, t)| (n as u32, span, t)))
            .collect();
        let mut targets = HashMap::with_capacity(resolved.len());
        let mut callers: Vec<Vec<u32>> = vec![Vec::new(); ids.len()];
        for (caller, span, t) in resolved {
            for callee in t.iter() {
                callers[*callee as usize].push(caller);
            }
            targets.insert(span, t);
        }
        let callers = callers
            .into_iter()
            .map(|mut c| {
                c.sort_unstable();
                c.dedup();
                c.into_boxed_slice()
            })
            .collect();
        let numbers = ids.iter().enumerate().map(|(n, id)| (id.clone(), n as u32)).collect();
        CallResolver { ids, by_func, targets, numbers, callers }
    }
}

/// An import as written: `import a.b` (bound to `a`, `name` None), `import a.b as x` (`module` `a.b`), `from M import n`
/// (`name` Some), relative ones with their `level`.
#[derive(Clone)]
struct Import {
    level: usize,
    module: String,
    name: Option<String>,
}

/// What a module binds at its top level.
#[derive(Default)]
struct Module {
    imports: HashMap<String, Import>,
    stars: Vec<Import>,
    /// top-level function name -> `FileIndex::funcs` indexes (redefinitions included)
    funcs: HashMap<String, Vec<usize>>,
    /// top-level class name -> class number (the last definition)
    classes: HashMap<String, usize>,
}

struct Class {
    /// direct method name -> function numbers
    methods: HashMap<String, Vec<u32>>,
    /// bases that are classes of the project (class numbers), in order
    bases: Vec<usize>,
    /// the Odoo model the class defines or extends (Odoo model classes only)
    model: Option<String>,
    /// every model it inherits (`_inherit`), Odoo model classes only
    inherits: Vec<String>,
}

/// What a name or expression denotes, as far as calls through it go.
#[derive(Clone, Debug, PartialEq)]
enum Sym {
    /// functions of the project (function numbers)
    Funcs(Vec<u32>),
    Class(usize),
    Module(usize),
    /// records of an Odoo model
    Model(String),
    /// `self`/`cls` in a method of the class
    SelfOf(usize),
    /// an instance of the class (`x = C(...)`)
    Instance(usize),
    /// `super()` in a method of the class
    Super(usize),
    Unknown,
}

struct Project<'s, 'a> {
    sem: &'s SemIndex<'a>,
    by_func: &'s HashMap<(usize, usize), u32>,
    modules: Vec<Module>,
    /// file -> FileIndex class index -> class number
    class_no: HashMap<(usize, usize), usize>,
    classes: Vec<Class>,
    subclasses: Vec<Vec<usize>>,
    /// model -> class numbers of every class whose methods a record of the model runs (its own, its inherited
    /// models', `base`'s)
    families: HashMap<String, Vec<usize>>,
    /// dotted module path (each suffix of the path below the root) -> files
    by_dotted: HashMap<String, Vec<usize>>,
    /// (file, function, name) -> the functions of that name the function's own body defines
    nested: HashMap<(usize, usize, String), Vec<u32>>,
    /// (file, line, column) of a class definition -> class number
    class_at: HashMap<(usize, isize, isize), usize>,
    /// (class number, attribute) -> what a class attribute its body binds to `C(...)` holds (`objects = Manager()`)
    class_attrs: HashMap<(usize, String), Sym>,
    /// model -> the classes whose methods the records of the models that inherit it under a name of their own run
    /// (`_name = 'b'`, `_inherit = ['a', 'mixin']`, at any depth: their families): a method of `a` runs on their
    /// records too, and `self` there is one of them
    heirs: HashMap<String, Vec<usize>>,
    /// function number -> what it returns (`Sym::SelfOf` for its receiver's records or instance: `return self`,
    /// `return self.browse()`), `Sym::Unknown` when its returns disagree
    rets: Vec<Sym>,
}

impl<'s, 'a> Project<'s, 'a> {
    fn build(sem: &'s SemIndex<'a>, by_func: &'s HashMap<(usize, usize), u32>, root: &str) -> Project<'s, 'a> {
        let n = sem.files.len();
        let mut by_dotted: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, f) in sem.files.iter().enumerate() {
            if f.ast.is_none() {
                continue;
            }
            let rel = crate::rules::below_root(&f.file_path, root).replace('\\', "/");
            let rel = rel.trim_start_matches('/');
            let stem = match rel.strip_suffix(".py") {
                Some(s) => s,
                None => continue,
            };
            let stem = stem.strip_suffix("/__init__").unwrap_or(stem);
            let parts: Vec<&str> = stem.split('/').filter(|p| !p.is_empty()).collect();
            for k in 0..parts.len() {
                by_dotted.entry(parts[k..].join(".")).or_default().push(i);
            }
        }
        let modules: Vec<Module> = (0..n).into_par_iter().map(|i| collect_module(sem, i)).collect();

        // classes of every file, numbered by file then position
        let mut class_no = HashMap::new();
        let mut class_at = HashMap::new();
        let mut nested: HashMap<(usize, usize, String), Vec<u32>> = HashMap::new();
        let mut classes = Vec::new();
        for i in 0..n {
            if sem.files[i].ast.is_none() {
                continue;
            }
            let idx = sem.index(i);
            for (j, f) in idx.funcs.iter().enumerate() {
                if let (Some(parent), Some(no)) = (f.parent, by_func.get(&(i, j))) {
                    if f.qualname == format!("{}.<locals>.{}", idx.funcs[parent].qualname, f.name) {
                        nested.entry((i, parent, f.name.to_string())).or_default().push(*no);
                    }
                }
            }
            for (c, info) in idx.classes.iter().enumerate() {
                class_no.insert((i, c), classes.len());
                class_at.insert((i, info.node.lineno, info.node.col_offset), classes.len());
                let prefix = format!("{}.", info.qualname);
                let mut methods: HashMap<String, Vec<u32>> = HashMap::new();
                for (j, f) in idx.funcs.iter().enumerate() {
                    if f.qualname.len() == prefix.len() + f.name.len() && f.qualname.starts_with(&prefix) {
                        if let Some(no) = by_func.get(&(i, j)) {
                            methods.entry(f.name.to_string()).or_default().push(*no);
                        }
                    }
                }
                classes.push(Class { methods, bases: Vec::new(), model: None, inherits: Vec::new() });
            }
        }
        let mut project = Project {
            sem,
            by_func,
            modules,
            class_no,
            classes,
            subclasses: Vec::new(),
            families: HashMap::new(),
            by_dotted,
            nested,
            class_at,
            class_attrs: HashMap::new(),
            heirs: HashMap::new(),
            rets: Vec::new(),
        };
        // top-level classes by name
        for i in 0..n {
            if sem.files[i].ast.is_none() {
                continue;
            }
            for (c, info) in sem.index(i).classes.iter().enumerate() {
                if !info.qualname.contains('.') {
                    let no = project.class_no[&(i, c)];
                    project.modules[i].classes.insert(info.name.to_string(), no);
                }
            }
        }
        // module-level aliases of classes (`AbstractModel = BaseModel`), aliases of aliases included
        for _ in 0..2 {
            for i in 0..n {
                let root = match &sem.files[i].ast {
                    Some(r) => r,
                    None => continue,
                };
                let mut found: Vec<(String, usize)> = Vec::new();
                for stmt in children(root, "body") {
                    let targets = children(stmt, "targets");
                    if stmt.node_type != "Assign" || targets.len() != 1 || targets[0].node_type != "Name" {
                        continue;
                    }
                    let name = fstr(&targets[0], "id").unwrap_or("");
                    if project.modules[i].classes.contains_key(name) || project.modules[i].funcs.contains_key(name) {
                        continue;
                    }
                    if let Some(Sym::Class(c)) = child(stmt, "value")
                        .filter(|v| matches!(v.node_type.as_str(), "Name" | "Attribute"))
                        .map(|v| project.expr_symbol_in_module(i, v))
                    {
                        found.push((name.to_string(), c));
                    }
                }
                for (name, c) in found {
                    project.modules[i].classes.insert(name, c);
                }
            }
        }
        // bases, and whether the class is an Odoo model
        let mut bases: Vec<(Vec<usize>, bool)> = Vec::with_capacity(project.classes.len());
        for i in 0..n {
            if sem.files[i].ast.is_none() {
                continue;
            }
            for info in &sem.index(i).classes {
                let mut resolved = Vec::new();
                let mut orm = false;
                for b in children(info.node, "bases") {
                    if let Sym::Class(c) = project.expr_symbol_in_module(i, b) {
                        resolved.push(c);
                    }
                    orm |= project.is_orm_base(i, b);
                }
                bases.push((resolved, orm));
            }
        }
        let mut orm: Vec<bool> = bases.iter().map(|(_, o)| *o).collect();
        for (no, (resolved, _)) in bases.into_iter().enumerate() {
            project.classes[no].bases = resolved;
        }
        // a class deriving from a model class of the project is one too
        for _ in 0..MAX_CLASS_DEPTH {
            let mut changed = false;
            for no in 0..project.classes.len() {
                if !orm[no] && project.classes[no].bases.iter().any(|b| orm[*b]) {
                    orm[no] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut subclasses = vec![Vec::new(); project.classes.len()];
        for no in 0..project.classes.len() {
            for b in project.classes[no].bases.clone() {
                subclasses[b].push(no);
            }
        }
        project.subclasses = subclasses;
        let mut by_model: HashMap<String, Vec<usize>> = HashMap::new();
        for i in 0..n {
            if sem.files[i].ast.is_none() {
                continue;
            }
            for (c, info) in sem.index(i).classes.iter().enumerate() {
                let no = project.class_no[&(i, c)];
                if !orm[no] {
                    continue;
                }
                if let Some(model) = model_name(info.node) {
                    by_model.entry(model.clone()).or_default().push(no);
                    project.classes[no].model = Some(model);
                    project.classes[no].inherits = inherited_models(info.node);
                }
            }
        }
        // class attributes bound to an instance of a class of the project
        let mut class_attrs = HashMap::new();
        for i in 0..n {
            if sem.files[i].ast.is_none() {
                continue;
            }
            for (c, info) in sem.index(i).classes.iter().enumerate() {
                let no = project.class_no[&(i, c)];
                for stmt in children(info.node, "body") {
                    let targets = children(stmt, "targets");
                    if stmt.node_type != "Assign" || targets.len() != 1 || targets[0].node_type != "Name" {
                        continue;
                    }
                    let value = match child(stmt, "value") {
                        Some(v) if v.node_type == "Call" => v,
                        _ => continue,
                    };
                    if let Some(Sym::Class(k)) = child(value, "func").map(|f| project.expr_symbol_in_module(i, f)) {
                        class_attrs.insert((no, fstr(&targets[0], "id").unwrap_or("").to_string()), Sym::Instance(k));
                    }
                }
            }
        }
        project.class_attrs = class_attrs;
        let base = family(&project.classes, &by_model, BASE_MODEL, &[]);
        let mut families = HashMap::new();
        for model in by_model.keys() {
            let f = if model == BASE_MODEL { base.clone() } else { family(&project.classes, &by_model, model, &base) };
            families.insert(model.clone(), f);
        }
        families.insert(BASE_MODEL.to_string(), base);
        project.families = families;
        // heirs: model -> models listing it in `_inherit` under another `_name`, transitively
        let mut children_of: HashMap<&str, Vec<&str>> = HashMap::new();
        for c in &project.classes {
            if let Some(model) = &c.model {
                for inh in &c.inherits {
                    if inh != model {
                        children_of.entry(inh.as_str()).or_default().push(model.as_str());
                    }
                }
            }
        }
        let mut heirs: HashMap<String, Vec<usize>> = HashMap::new();
        for model in by_model.keys() {
            let mut seen: HashSet<&str> = HashSet::new();
            let mut queue: VecDeque<&str> = VecDeque::new();
            queue.push_back(model.as_str());
            let mut out: Vec<usize> = Vec::new();
            while let Some(m) = queue.pop_front() {
                for heir in children_of.get(m).map(|v| v.as_slice()).unwrap_or(&[]) {
                    if *heir != model.as_str() && seen.insert(heir) {
                        out.extend(project.families.get(*heir).map(|v| v.as_slice()).unwrap_or(&[]));
                        queue.push_back(heir);
                    }
                }
            }
            if !out.is_empty() {
                out.sort_unstable();
                out.dedup();
                heirs.insert(model.clone(), out);
            }
        }
        project.heirs = heirs;
        project
    }

    /// Is `base` (a base class expression written in `file`) one of the ORM's model classes?
    fn is_orm_base(&self, file: usize, base: &AstNode) -> bool {
        let dotted = match dotted_name(base) {
            Some(d) => d,
            None => return false,
        };
        let (head, rest) = match dotted.split_once('.') {
            Some((h, r)) => (h.to_string(), Some(r.to_string())),
            None => (dotted.clone(), None),
        };
        let imp = match self.modules[file].imports.get(&head) {
            Some(i) => i,
            None => return false,
        };
        let mut full = match &imp.name {
            Some(n) if imp.module.is_empty() => n.clone(),
            Some(n) => format!("{}.{}", imp.module, n),
            None if rest.is_some() && imp.module == head => head.clone(),
            None => imp.module.clone(),
        };
        if let Some(r) = rest {
            full = format!("{}.{}", full, r);
        }
        match full.rsplit_once('.') {
            Some((module, class)) => module == "odoo.models" && ODOO_MODEL_CLASSES.contains(&class),
            None => false,
        }
    }

    /// The file a module path names, from `from` (the importing file): a relative path from the importing
    /// file's package, an absolute one by its path below the scan root (an Odoo addon also as `odoo.addons.<addon>`),
    /// the candidate nearest to the importing file when several match.
    fn resolve_module(&self, from: usize, level: usize, dotted: &str) -> Option<usize> {
        if level > 0 {
            let path = self.sem.files[from].file_path.replace('\\', "/");
            let mut dir = path.rsplit_once('/').map(|(d, _)| d.to_string())?;
            for _ in 1..level {
                dir = dir.rsplit_once('/').map(|(d, _)| d.to_string())?;
            }
            let base = if dotted.is_empty() { dir } else { format!("{}/{}", dir, dotted.replace('.', "/")) };
            return self
                .file_named(&format!("{}.py", base))
                .or_else(|| self.file_named(&format!("{}/__init__.py", base)));
        }
        if dotted.is_empty() {
            return None;
        }
        let cands = self
            .by_dotted
            .get(dotted)
            .or_else(|| dotted.strip_prefix("odoo.addons.").and_then(|rest| self.by_dotted.get(rest)))?;
        if cands.len() == 1 {
            return Some(cands[0]);
        }
        let from_path = self.sem.files[from].file_path.as_str();
        cands.iter().copied().max_by(|a, b| {
            let pa = self.sem.files[*a].file_path.as_str();
            let pb = self.sem.files[*b].file_path.as_str();
            common_prefix(from_path, pa).cmp(&common_prefix(from_path, pb)).then_with(|| pb.cmp(pa))
        })
    }

    fn file_named(&self, path: &str) -> Option<usize> {
        self.sem.file_idx(path).filter(|i| self.sem.files[*i].ast.is_some())
    }

    /// What the top-level name `name` of module `file` denotes.
    fn module_symbol(&self, file: usize, name: &str, depth: usize) -> Sym {
        let m = &self.modules[file];
        if let Some(funcs) = m.funcs.get(name) {
            let nos: Vec<u32> = funcs.iter().filter_map(|j| self.by_func.get(&(file, *j)).copied()).collect();
            return Sym::Funcs(nos);
        }
        if let Some(c) = m.classes.get(name) {
            return Sym::Class(*c);
        }
        if let Some(imp) = m.imports.get(name) {
            return self.import_symbol(file, imp, name, depth);
        }
        if depth < MAX_REEXPORT {
            for star in &m.stars {
                if let Some(target) = self.resolve_module(file, star.level, &star.module) {
                    let s = self.module_symbol(target, name, depth + 1);
                    if s != Sym::Unknown {
                        return s;
                    }
                }
            }
        }
        Sym::Unknown
    }

    fn import_symbol(&self, file: usize, imp: &Import, alias: &str, depth: usize) -> Sym {
        match &imp.name {
            // `import a.b.c` binds `a`; `import a.b.c as x` binds `x` to `a.b.c`
            None => {
                let module = if imp.module.split('.').next() == Some(alias) { alias } else { imp.module.as_str() };
                match self.resolve_module(file, 0, module) {
                    Some(f) => Sym::Module(f),
                    None => Sym::Unknown,
                }
            }
            Some(n) => {
                let sub = if imp.module.is_empty() { n.clone() } else { format!("{}.{}", imp.module, n) };
                if let Some(f) = self.resolve_module(file, imp.level, &sub) {
                    return Sym::Module(f);
                }
                match self.resolve_module(file, imp.level, &imp.module) {
                    Some(f) if f != file && depth < MAX_REEXPORT => self.module_symbol(f, n, depth + 1),
                    _ => Sym::Unknown,
                }
            }
        }
    }

    /// `name.attr` where `name` denotes `sym`.
    fn member(&self, sym: Sym, attr: &str) -> Sym {
        match sym {
            Sym::Module(f) => {
                let path = self.sem.files[f].file_path.replace('\\', "/");
                if let Some(dir) = path.strip_suffix("/__init__.py") {
                    if let Some(sub) = self.file_named(&format!("{}/{}.py", dir, attr))
                        .or_else(|| self.file_named(&format!("{}/{}/__init__.py", dir, attr)))
                    {
                        return Sym::Module(sub);
                    }
                }
                self.module_symbol(f, attr, 0)
            }
            _ => Sym::Unknown,
        }
    }

    /// What a dotted expression (`Name`/`Attribute` chain) written at the top level of module `file` denotes.
    fn expr_symbol_in_module(&self, file: usize, node: &AstNode) -> Sym {
        match node.node_type.as_str() {
            "Name" => fstr(node, "id").map_or(Sym::Unknown, |n| self.module_symbol(file, n, 0)),
            "Attribute" => match (child(node, "value"), fstr(node, "attr")) {
                (Some(v), Some(a)) => self.member(self.expr_symbol_in_module(file, v), a),
                _ => Sym::Unknown,
            },
            _ => Sym::Unknown,
        }
    }

    /// `m` as class `c` resolves it: its own, else the first of its bases (depth first, in order) that defines it.
    fn mro(&self, c: usize, m: &str, depth: usize, out: &mut Vec<u32>) -> bool {
        if let Some(fs) = self.classes[c].methods.get(m) {
            out.extend(fs);
            return true;
        }
        if depth >= MAX_CLASS_DEPTH {
            return false;
        }
        for b in &self.classes[c].bases {
            if self.mro(*b, m, depth + 1, out) {
                return true;
            }
        }
        false
    }

    /// What the class attribute `a` of class `c` (or of the first of its bases that binds it) holds.
    fn class_attr(&self, c: usize, a: &str, depth: usize) -> Sym {
        if let Some(s) = self.class_attrs.get(&(c, a.to_string())) {
            return s.clone();
        }
        if depth < MAX_CLASS_DEPTH {
            for b in &self.classes[c].bases {
                let s = self.class_attr(*b, a, depth + 1);
                if s != Sym::Unknown {
                    return s;
                }
            }
        }
        Sym::Unknown
    }

    /// The overrides of `m` in the subclasses of `c` (all depths).
    fn overrides(&self, c: usize, m: &str, out: &mut Vec<u32>) {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
        queue.push_back((c, 0));
        while let Some((k, depth)) = queue.pop_front() {
            if depth >= MAX_CLASS_DEPTH {
                continue;
            }
            for s in &self.subclasses[k] {
                if seen.insert(*s) {
                    if let Some(fs) = self.classes[*s].methods.get(m) {
                        out.extend(fs);
                    }
                    queue.push_back((*s, depth + 1));
                }
            }
        }
    }

    /// The methods named `m` a record of `model` runs: those of its classes (`families`), else as their bases
    /// resolve it (the ORM's own, when the project is Odoo itself).
    fn model_methods(&self, model: &str, m: &str, skip: Option<usize>, out: &mut Vec<u32>) {
        let family = self.families.get(model).or_else(|| self.families.get(BASE_MODEL));
        for c in family.map(|f| f.as_slice()).unwrap_or(&[]) {
            if Some(*c) != skip {
                self.mro(*c, m, 0, out);
            }
        }
    }

    /// The methods named `m` the records of the models that inherit `model` under a name of their own run.
    fn heir_methods(&self, model: &str, m: &str, out: &mut Vec<u32>) {
        for c in self.heirs.get(model).map(|v| v.as_slice()).unwrap_or(&[]) {
            self.mro(*c, m, 0, out);
        }
    }

    /// The functions `<sym>.m(...)` runs.
    fn method_targets(&self, sym: &Sym, m: &str) -> Vec<u32> {
        let mut out = Vec::new();
        match sym {
            Sym::SelfOf(c) => {
                self.mro(*c, m, 0, &mut out);
                self.overrides(*c, m, &mut out);
                if let Some(model) = &self.classes[*c].model {
                    self.model_methods(model, m, None, &mut out);
                    self.heir_methods(model, m, &mut out);
                }
            }
            Sym::Super(c) => {
                for b in &self.classes[*c].bases {
                    self.mro(*b, m, 1, &mut out);
                }
                if let Some(model) = &self.classes[*c].model {
                    self.model_methods(model, m, Some(*c), &mut out);
                }
            }
            Sym::Model(model) => self.model_methods(model, m, None, &mut out),
            Sym::Instance(c) | Sym::Class(c) => {
                self.mro(*c, m, 0, &mut out);
            }
            Sym::Module(f) => {
                if let Sym::Funcs(fs) = self.member(Sym::Module(*f), m) {
                    out = fs;
                }
            }
            Sym::Funcs(_) | Sym::Unknown => {}
        }
        out
    }

    /// What function `func` of `file` returns: what all its `return <value>` statements agree on (`return` and
    /// `return None` aside).
    fn returns_of(&self, file: usize, func: usize) -> Sym {
        let scope = Scope::new(self, file, func);
        let node = self.sem.index(file).funcs[func].node;
        let mut out: Option<Sym> = None;
        walk(node, &mut |n| {
            if std::ptr::eq(n, node) {
                return true;
            }
            if matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef" | "Lambda") {
                return false;
            }
            if n.node_type == "Return" {
                if let Some(v) = child(n, "value").filter(|v| !(v.node_type == "Constant" && v.fields.get("value").map_or(true, |x| x.is_none()))) {
                    let sym = scope.value_symbol(v);
                    out = match out.take() {
                        None => Some(sym),
                        Some(prev) if prev == sym => Some(prev),
                        Some(_) => Some(Sym::Unknown),
                    };
                }
                return false;
            }
            true
        });
        match out {
            Some(s @ (Sym::Model(_) | Sym::Instance(_) | Sym::SelfOf(_))) => s,
            _ => Sym::Unknown,
        }
    }

    /// The spans of the calls in the own body of function `func` of `file`, each with the functions it can run.
    fn calls_of(&self, file: usize, func: usize) -> Vec<(Span4, Box<[u32]>)> {
        let scope = Scope::new(self, file, func);
        let mut out = Vec::new();
        let node = self.sem.index(file).funcs[func].node;
        walk(node, &mut |n| {
            if std::ptr::eq(n, node) {
                return true;
            }
            if matches!(n.node_type.as_str(), "FunctionDef" | "AsyncFunctionDef" | "ClassDef") {
                return false;
            }
            if n.node_type == "Call" {
                let mut t = scope.call_targets(n);
                if !t.is_empty() {
                    t.sort_unstable();
                    t.dedup();
                    out.push((span_of(file, n), t.into_boxed_slice()));
                }
            }
            true
        });
        out
    }
}

/// What a function's own names denote: its parameters and locals (typed where every binding agrees), the receiver
/// of the method it is or is nested in, the functions it and its enclosing functions define.
struct Scope<'p, 's, 'a> {
    p: &'p Project<'s, 'a>,
    file: usize,
    func: usize,
    /// names bound in the function (parameters, assignments, loop targets, ...) -> what they denote
    locals: HashMap<String, Sym>,
    /// the class whose instance (or class) `receiver` names
    receiver: Option<(String, usize)>,
}

impl<'p, 's, 'a> Scope<'p, 's, 'a> {
    fn new(p: &'p Project<'s, 'a>, file: usize, func: usize) -> Scope<'p, 's, 'a> {
        let idx = p.sem.index(file);
        let mut scope = Scope { p, file, func, locals: HashMap::new(), receiver: None };
        // the receiver of the method this function is, or is nested in (a closure over `self`)
        let mut cur = Some(func);
        let mut shadowed: HashSet<&str> = HashSet::new();
        while let Some(k) = cur {
            let f = &idx.funcs[k];
            let params: Vec<&str> = function_params(f.node).iter().map(|(n, _)| *n).collect();
            if let Some(c) = f.class {
                let cls = &idx.classes[c];
                let is_method = f.qualname.len() == cls.qualname.len() + 1 + f.name.len() && f.qualname.starts_with(&cls.qualname);
                let is_static = children(f.node, "decorator_list").iter().any(|d| fstr(d, "id") == Some("staticmethod"));
                if is_method && !is_static {
                    if let Some(first) = params.first() {
                        if !shadowed.contains(first) {
                            if let Some(no) = p.class_no.get(&(file, c)) {
                                scope.receiver = Some((first.to_string(), *no));
                            }
                        }
                    }
                    break;
                }
            }
            shadowed.extend(params);
            cur = f.parent;
        }
        for (name, _) in function_params(idx.funcs[func].node) {
            scope.locals.insert(name.to_string(), Sym::Unknown);
        }
        if let Some((r, c)) = &scope.receiver {
            scope.locals.insert(r.clone(), Sym::SelfOf(*c));
        }
        // locals: two passes, so a loop over a local bound later in the source still gets its type
        let node = idx.funcs[func].node;
        for _ in 0..2 {
            let mut bound: HashMap<String, Sym> = HashMap::new();
            walk(node, &mut |n| {
                if std::ptr::eq(n, node) {
                    return true;
                }
                match n.node_type.as_str() {
                    // a nested function is found by name (`Scope::name_symbol`)
                    "FunctionDef" | "AsyncFunctionDef" => return false,
                    "ClassDef" => {
                        if let Some(name) = fstr(n, "name") {
                            let sym = p.class_at.get(&(file, n.lineno, n.col_offset)).map_or(Sym::Unknown, |c| Sym::Class(*c));
                            bind(&mut bound, name, sym);
                        }
                        return false;
                    }
                    "Lambda" => return false,
                    "Assign" => {
                        let value = child(n, "value");
                        let targets = children(n, "targets");
                        for t in targets {
                            if t.node_type == "Name" && targets.len() == 1 {
                                let sym = value.map_or(Sym::Unknown, |v| scope.value_symbol(v));
                                bind(&mut bound, fstr(t, "id").unwrap_or(""), sym);
                            } else {
                                names_in_target(t, &mut |name| bind(&mut bound, name, Sym::Unknown));
                            }
                        }
                    }
                    "For" | "AsyncFor" => {
                        let target = child(n, "target");
                        let iter = child(n, "iter");
                        match (target, iter) {
                            (Some(t), Some(it)) if t.node_type == "Name" => {
                                // iterating records yields records of the same model
                                let sym = match scope.value_symbol(it) {
                                    s @ Sym::Model(_) => s,
                                    Sym::SelfOf(c) if p.classes[c].model.is_some() => Sym::SelfOf(c),
                                    _ => Sym::Unknown,
                                };
                                bind(&mut bound, fstr(t, "id").unwrap_or(""), sym);
                            }
                            (Some(t), _) => names_in_target(t, &mut |name| bind(&mut bound, name, Sym::Unknown)),
                            _ => {}
                        }
                    }
                    "AugAssign" | "AnnAssign" | "NamedExpr" => {
                        if let Some(t) = child(n, "target") {
                            names_in_target(t, &mut |name| bind(&mut bound, name, Sym::Unknown));
                        }
                    }
                    "withitem" => {
                        if let Some(t) = child(n, "optional_vars") {
                            names_in_target(t, &mut |name| bind(&mut bound, name, Sym::Unknown));
                        }
                    }
                    "ExceptHandler" => {
                        if let Some(name) = fstr(n, "name") {
                            bind(&mut bound, name, Sym::Unknown);
                        }
                    }
                    "comprehension" => {
                        if let Some(t) = child(n, "target") {
                            names_in_target(t, &mut |name| bind(&mut bound, name, Sym::Unknown));
                        }
                    }
                    "Import" | "ImportFrom" => {
                        for a in children(n, "names") {
                            let alias = fstr(a, "asname").or_else(|| fstr(a, "name").map(|s| s.split('.').next().unwrap_or(s)));
                            if let Some(alias) = alias {
                                // a local import binds what the module's own import of it would
                                let sym = scope.p.module_symbol_of_import(scope.file, n, a);
                                bind(&mut bound, alias, sym);
                            }
                        }
                    }
                    "Global" | "Nonlocal" => {
                        for name in str_names(n) {
                            bound.remove(&name);
                            bound.insert(name, Sym::Unknown);
                        }
                    }
                    _ => {}
                }
                true
            });
            for (name, sym) in bound {
                scope.locals.insert(name, sym);
            }
            // parameters stay unknown, whatever the body binds them to
            for (name, _) in function_params(idx.funcs[func].node) {
                if scope.receiver.as_ref().map_or(true, |(r, _)| r != name) {
                    scope.locals.insert(name.to_string(), Sym::Unknown);
                }
            }
        }
        scope
    }

    /// What the name `name` denotes in this function.
    fn name_symbol(&self, name: &str) -> Sym {
        if let Some(s) = self.locals.get(name) {
            return s.clone();
        }
        if let Some((r, c)) = &self.receiver {
            if r == name {
                return Sym::SelfOf(*c);
            }
        }
        // a function this function or an enclosing one defines
        let idx = self.p.sem.index(self.file);
        let mut cur = Some(self.func);
        while let Some(k) = cur {
            if let Some(nos) = self.p.nested.get(&(self.file, k, name.to_string())) {
                return Sym::Funcs(nos.clone());
            }
            cur = idx.funcs[k].parent;
        }
        self.p.module_symbol(self.file, name, 0)
    }

    /// What an expression denotes, as far as calls through it go.
    fn value_symbol(&self, node: &AstNode) -> Sym {
        // records of the same model through `sudo()`, `browse(...)`, ...
        let mut base = node;
        let mut through_recordset = false;
        while base.node_type == "Call" {
            let func = match child(base, "func") {
                Some(f) if f.node_type == "Attribute" && SAME_MODEL.contains(&fstr(f, "attr").unwrap_or("")) => f,
                _ => break,
            };
            match child(func, "value") {
                Some(v) => {
                    base = v;
                    through_recordset = true;
                }
                None => break,
            }
        }
        if let Some(model) = env_model(base) {
            return Sym::Model(model.to_string());
        }
        if through_recordset {
            // only records keep their model through a recordset method
            return match self.value_symbol(base) {
                Sym::SelfOf(c) if self.p.classes[c].model.is_some() => Sym::SelfOf(c),
                s @ Sym::Model(_) => s,
                _ => Sym::Unknown,
            };
        }
        match node.node_type.as_str() {
            "Name" => self.name_symbol(fstr(node, "id").unwrap_or("")),
            "Attribute" => {
                // `odoo.modules.db` after `import odoo.modules.db`: the module of that path, packages without an
                // `__init__.py` included
                if let Some(d) = dotted_name(node) {
                    let head = d.split('.').next().unwrap_or("");
                    let plain = !self.locals.contains_key(head)
                        && self.p.modules[self.file].imports.get(head).map_or(false, |i| i.name.is_none() && i.level == 0);
                    if plain {
                        if let Some(f) = self.p.resolve_module(self.file, 0, &d) {
                            return Sym::Module(f);
                        }
                    }
                }
                match (child(node, "value"), fstr(node, "attr")) {
                    (Some(v), Some(a)) => match self.value_symbol(v) {
                        s @ Sym::Module(_) => self.p.member(s, a),
                        Sym::Class(c) => self.p.class_attr(c, a, 0),
                        _ => Sym::Unknown,
                    },
                    _ => Sym::Unknown,
                }
            }
            "Call" => {
                // `C(...)`: an instance of a class of the project
                let func = match child(node, "func") {
                    Some(f) => f,
                    None => return Sym::Unknown,
                };
                if func.node_type == "Name" && fstr(func, "id") == Some("super") {
                    return match &self.receiver {
                        Some((_, c)) => Sym::Super(*c),
                        None => Sym::Unknown,
                    };
                }
                if let Sym::Class(c) = self.value_symbol(func) {
                    return Sym::Instance(c);
                }
                self.returned(node, func)
            }
            _ => Sym::Unknown,
        }
    }

    /// What `call` returns: what every function it can run returns (their receiver's records or instance for those
    /// that return their own), when they agree.
    fn returned(&self, call: &AstNode, func: &AstNode) -> Sym {
        let targets = self.call_targets(call);
        let mut out: Option<Sym> = None;
        for t in targets {
            let sym = match &self.p.rets[t as usize] {
                Sym::SelfOf(_) => match (func.node_type.as_str(), child(func, "value")) {
                    ("Attribute", Some(recv)) => match self.value_symbol(recv) {
                        s @ (Sym::Model(_) | Sym::SelfOf(_) | Sym::Instance(_)) => s,
                        _ => Sym::Unknown,
                    },
                    _ => Sym::Unknown,
                },
                s => s.clone(),
            };
            out = match out {
                None => Some(sym),
                Some(prev) if prev == sym => Some(prev),
                Some(_) => return Sym::Unknown,
            };
        }
        out.unwrap_or(Sym::Unknown)
    }

    /// The functions a call can run.
    fn call_targets(&self, call: &AstNode) -> Vec<u32> {
        let func = match child(call, "func") {
            Some(f) => f,
            None => return Vec::new(),
        };
        match func.node_type.as_str() {
            "Name" => match self.name_symbol(fstr(func, "id").unwrap_or("")) {
                Sym::Funcs(fs) => fs,
                _ => Vec::new(),
            },
            "Attribute" => {
                let m = fstr(func, "attr").unwrap_or("");
                match child(func, "value") {
                    Some(v) => self.p.method_targets(&self.value_symbol(v), m),
                    None => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }
}

impl<'s, 'a> Project<'s, 'a> {
    /// What the alias `a` (one of the names of the import statement `stmt` in `file`) denotes.
    fn module_symbol_of_import(&self, file: usize, stmt: &AstNode, a: &AstNode) -> Sym {
        let imp = match import_of(stmt, a) {
            Some((_, imp)) => imp,
            None => return Sym::Unknown,
        };
        let alias = fstr(a, "asname").or_else(|| fstr(a, "name").map(|s| s.split('.').next().unwrap_or(s))).unwrap_or("");
        self.import_symbol(file, &imp, alias, 0)
    }
}

/// `env['model']`, `self.env['model']`, `request.env['model']`: the model name.
fn env_model(node: &AstNode) -> Option<&str> {
    if node.node_type != "Subscript" {
        return None;
    }
    let value = child(node, "value")?;
    let is_env = match value.node_type.as_str() {
        "Attribute" => fstr(value, "attr") == Some("env"),
        "Name" => fstr(value, "id") == Some("env"),
        _ => false,
    };
    if is_env {
        subscript_key(node)
    } else {
        None
    }
}

fn bind(bound: &mut HashMap<String, Sym>, name: &str, sym: Sym) {
    if name.is_empty() {
        return;
    }
    match bound.get(name) {
        None => {
            bound.insert(name.to_string(), sym);
        }
        Some(prev) if *prev == sym => {}
        Some(_) => {
            bound.insert(name.to_string(), Sym::Unknown);
        }
    }
}

/// Names bound by an assignment target (`a`, `a, b`, `[a, *b]`); attributes and subscripts bind none.
fn names_in_target(t: &AstNode, f: &mut dyn FnMut(&str)) {
    match t.node_type.as_str() {
        "Name" => {
            if let Some(n) = fstr(t, "id") {
                f(n)
            }
        }
        "Tuple" | "List" => {
            for e in children(t, "elts") {
                names_in_target(e, f);
            }
        }
        "Starred" => {
            if let Some(v) = child(t, "value") {
                names_in_target(v, f);
            }
        }
        _ => {}
    }
}

/// Names of a `global`/`nonlocal` statement.
fn str_names(n: &AstNode) -> Vec<String> {
    match n.fields.get("names").and_then(|v| v.as_ref()) {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect(),
        _ => Vec::new(),
    }
}

/// The import of alias node `a` in the import statement `stmt`: (the name it binds, what it imports).
fn import_of(stmt: &AstNode, a: &AstNode) -> Option<(String, Import)> {
    let name = fstr(a, "name")?;
    match stmt.node_type.as_str() {
        "Import" => {
            let alias = fstr(a, "asname").unwrap_or_else(|| name.split('.').next().unwrap_or(name));
            Some((alias.to_string(), Import { level: 0, module: name.to_string(), name: None }))
        }
        "ImportFrom" => {
            let module = fstr(stmt, "module").unwrap_or("").to_string();
            let level = stmt.fields.get("level").and_then(|v| v.as_ref()).and_then(|v| v.as_i64()).unwrap_or(0).max(0) as usize;
            let alias = fstr(a, "asname").unwrap_or(name);
            Some((alias.to_string(), Import { level, module, name: Some(name.to_string()) }))
        }
        _ => None,
    }
}

/// The imports (anywhere in the module: a function's own imports count as the module's) and top-level functions
/// of file `i`.
fn collect_module(sem: &SemIndex, i: usize) -> Module {
    let mut m = Module::default();
    let root = match &sem.files[i].ast {
        Some(r) => r,
        None => return m,
    };
    for (j, f) in sem.index(i).funcs.iter().enumerate() {
        if !f.qualname.contains('.') {
            m.funcs.entry(f.name.to_string()).or_default().push(j);
        }
    }
    let mut stmts: Vec<&AstNode> = Vec::new();
    walk(root, &mut |n| {
        if matches!(n.node_type.as_str(), "Import" | "ImportFrom") {
            stmts.push(n);
            return false;
        }
        true
    });
    // later imports of a name win, as they do when the module runs
    super::astutil::sort_by_position(&mut stmts);
    for stmt in stmts {
        for a in children(stmt, "names") {
            if fstr(a, "name") == Some("*") {
                if let Some((_, imp)) = import_of(stmt, a) {
                    m.stars.push(Import { name: None, ..imp });
                }
                continue;
            }
            if let Some((alias, imp)) = import_of(stmt, a) {
                m.imports.insert(alias, imp);
            }
        }
    }
    m
}

/// Every model `_inherit` names (a string or a list of strings).
fn inherited_models(class: &AstNode) -> Vec<String> {
    let mut out = Vec::new();
    for stmt in children(class, "body") {
        if stmt.node_type != "Assign" {
            continue;
        }
        if !children(stmt, "targets").iter().any(|t| fstr(t, "id") == Some("_inherit")) {
            continue;
        }
        if let Some(value) = child(stmt, "value") {
            match value.node_type.as_str() {
                "List" | "Tuple" => out.extend(children(value, "elts").iter().filter_map(const_str).map(|s| s.to_string())),
                _ => out.extend(const_str(value).map(|s| s.to_string())),
            }
        }
    }
    out
}

/// The classes whose methods a record of `model` runs: the model's own classes and, transitively, those of the models
/// they inherit; then `base`'s (`base_family`).
fn family(classes: &[Class], by_model: &HashMap<String, Vec<usize>>, model: &str, base_family: &[usize]) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    let mut seen_models: HashSet<&str> = HashSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    queue.push_back(model);
    seen_models.insert(model);
    while let Some(m) = queue.pop_front() {
        for c in by_model.get(m).map(|v| v.as_slice()).unwrap_or(&[]) {
            out.push(*c);
            for inh in &classes[*c].inherits {
                if seen_models.insert(inh.as_str()) {
                    queue.push_back(inh.as_str());
                }
            }
        }
    }
    out.extend(base_family.iter().copied());
    out.sort_unstable();
    out.dedup();
    out
}

fn common_prefix(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

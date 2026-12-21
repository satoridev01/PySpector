//! Which functions of the project a call can run: the links the taint engine follows between functions (the
//! arguments a caller passes, the value a callee returns).
//!
//! A call resolves to the project functions its code says it runs, and to nothing else:
//!
//! * `f(...)`: the `f` its scope defines (a nested `def` of an enclosing function, then the module's own), else the one
//!   its module imports under that name from a module of the project (`from pkg.mod import g as f`, a star import,
//!   through the modules that re-export it). A builtin or a name from outside the project runs none.
//! * `C(...)` with `C` a class of the project (by name, through a module, a module-level alias): `C.__init__` as `C`
//!   resolves it, which the call's arguments reach; the value of the call is the new instance, never what `__init__`
//!   returns (`CallResolver::is_construction`).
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
//!   binding of which says so (`x = C(...)`, `x = env['model'].browse(...)`, `for x in records:`), a parameter every
//!   call of the function that the project makes passes one (`self._render(booking.type_id)`), a class attribute
//!   bound to `C(...)` (`Entry.objects` after `objects = Manager()`), what a function of the project returns when all
//!   its `return`s agree (`signer = self._signer(...)`), a relational field of records (`self.partner_id`, declared
//!   `fields.Many2one('res.partner')` by a class of the model or of a model it inherits), `env[self._name]` (the
//!   records' own model) or `env.website` (Odoo's current website, records of `website`).
//! * `mod.m(...)` with `mod` a module of the project (`from . import mod`, `import pkg.mod`, `pkg.mod` after
//!   `import pkg.mod`): that module's `m`; `C.m(...)` with `C` a class of the project, or a module-level alias of one
//!   (`AbstractModel = BaseModel`): `m` as `C` resolves it.
//!
//! Anything else (a method of an object whose class the code does not say, of a literal, of a module from outside the
//! project) runs no project function the engine can name: no taint crosses it.
//!
//! A call is addressed by its file and source span: the control flow graph the engine walks holds copies of the
//! statements, so the span, not the node, is what both share.
//!
//! An argument reaches the parameter Python binds it to (`ParamLayout`): a positional one the parameter at its
//! position, a keyword one the parameter of its name.
//!
//! `self.attr` is the same attribute for the methods of every class an object can be an instance of while one of them
//! runs (`CallResolver::shares_self`): the class, its bases, its subclasses, and on an Odoo model the classes of the
//! records `self` can be (the classes `self.m(...)` reaches).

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
/// How many calls deep the value a function returns, and the value its callers pass a parameter, are followed
/// (`signer = self._signer(...)` when `_signer` returns what another of its calls returned, a parameter passed on to
/// another function, ...).
const TYPE_ROUNDS: usize = 3;
/// The Odoo field types whose value is records of the model they name (`comodel_name`, or their first argument).
const RELATIONAL_FIELDS: [&str; 3] = ["Many2one", "One2many", "Many2many"];

/// A call's file (`SemIndex` index) and source span.
type Span4 = (u32, i32, i32, i32, i32);

fn span_of(file: usize, node: &AstNode) -> Span4 {
    (file as u32, node.lineno as i32, node.col_offset as i32, node.end_lineno as i32, node.end_col_offset as i32)
}

/// The parameters a call's arguments bind, in the order of the slots call-site taint is recorded in: the positional
/// ones (`posonlyargs`, `args`; a method's `self`/`cls` left out, the call names it through its receiver), then the
/// keyword-only ones.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParamLayout {
    pub names: Vec<String>,
    /// how many of `names` take a positional argument
    pub positional: usize,
    /// how many of `names` take a positional argument only (no keyword binds them)
    pub posonly: usize,
}

impl ParamLayout {
    pub fn of(func: &AstNode) -> ParamLayout {
        let args = match child(func, "args") {
            Some(a) => a,
            None => return ParamLayout::default(),
        };
        let posonly: Vec<&str> = children(args, "posonlyargs").iter().filter_map(|a| fstr(a, "arg")).collect();
        let mut positional: Vec<&str> = posonly.clone();
        positional.extend(children(args, "args").iter().filter_map(|a| fstr(a, "arg")));
        let mut posonly = posonly.len();
        if matches!(positional.first(), Some(&"self") | Some(&"cls")) {
            positional.remove(0);
            posonly = posonly.saturating_sub(1);
        }
        let count = positional.len();
        let mut names: Vec<String> = positional.into_iter().map(|n| n.to_string()).collect();
        names.extend(children(args, "kwonlyargs").iter().filter_map(|a| fstr(a, "arg")).map(|n| n.to_string()));
        ParamLayout { names, positional: count, posonly }
    }

    /// The slot of the `i`-th positional argument (none past the positional parameters: `*args` takes it).
    pub fn positional_slot(&self, i: usize) -> Option<usize> {
        if i < self.positional { Some(i) } else { None }
    }

    /// The slot of the keyword argument `name` (none for a positional-only parameter, or a name `**kwargs` takes).
    pub fn keyword_slot(&self, name: &str) -> Option<usize> {
        self.names.iter().position(|n| n == name).filter(|k| *k >= self.posonly)
    }

    /// The argument of `call` its parameter in `slot` receives: the positional one at its position, else the keyword
    /// one of its name.
    pub fn argument<'n>(&self, call: &'n AstNode, slot: usize) -> Option<&'n AstNode> {
        if slot < self.positional {
            if let Some(a) = children(call, "args").get(slot) {
                return Some(a);
            }
        }
        if slot < self.posonly {
            return None;
        }
        let name = self.names.get(slot)?;
        children(call, "keywords").iter().find(|k| fstr(k, "arg") == Some(name.as_str())).and_then(|k| child(k, "value"))
    }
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
    /// Function number -> the parameters its calls' arguments bind.
    layouts: Vec<ParamLayout>,
    /// The calls that construct an instance of a class of the project (their targets are its `__init__`).
    constructions: HashSet<Span4>,
    /// Function number -> the class whose instance its `self` is (a method, or a function nested in one).
    self_class: Vec<Option<u32>>,
    /// Class number -> the classes whose methods can run on the same object as its own (sorted, itself included).
    related: Vec<Box<[u32]>>,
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

    /// The parameters the arguments of a call to the function with id `id` bind.
    pub fn layout(&self, id: &str) -> Option<&ParamLayout> {
        self.numbers.get(id).map(|n| &self.layouts[*n as usize])
    }

    /// Does `call` construct an instance of a class of the project (`C(...)`)? Its value is that instance.
    pub fn is_construction(&self, file: u32, call: &AstNode) -> bool {
        let key = (file, call.lineno as i32, call.col_offset as i32, call.end_lineno as i32, call.end_col_offset as i32);
        self.constructions.contains(&key)
    }

    /// The class whose instance `self` is in the function with id `id`.
    pub fn self_class(&self, id: &str) -> Option<u32> {
        self.numbers.get(id).and_then(|n| self.self_class[*n as usize])
    }

    /// Can a method of class `reader` read through `self` an attribute a method of class `writer` sets on `self`?
    pub fn shares_self(&self, reader: u32, writer: u32) -> bool {
        self.related.get(reader as usize).map_or(false, |r| r.binary_search(&writer).is_ok())
    }

    pub fn build(sem: &SemIndex, functions: &[FuncEntry], root: &str) -> CallResolver {
        let mut ids = Vec::with_capacity(functions.len());
        let mut by_func = HashMap::with_capacity(functions.len());
        for (n, f) in functions.iter().enumerate() {
            ids.push(f.id.clone());
            by_func.insert((f.file, f.func), n as u32);
        }
        let mut project = Project::build(sem, &by_func, root);
        project.layouts = functions.iter().map(|f| ParamLayout::of(sem.index(f.file).funcs[f.func].node)).collect();
        // what each function returns and what its callers pass its parameters, followed `TYPE_ROUNDS` calls deep
        project.rets = vec![Sym::Unknown; functions.len()];
        for _ in 0..TYPE_ROUNDS {
            let rets: Vec<Sym> = functions.par_iter().map(|f| project.returns_of(f.file, f.func)).collect();
            let passed: Vec<Vec<(u32, usize, Sym)>> =
                functions.par_iter().map(|f| project.arguments_of(f.file, f.func)).collect();
            let params = agreed_params(passed.into_iter().flatten(), &project.layouts);
            if rets == project.rets && params == project.params {
                break;
            }
            project.rets = rets;
            project.params = params;
        }
        let per_function: Vec<(Option<usize>, Vec<(Span4, Box<[u32]>, bool)>)> =
            functions.par_iter().map(|f| project.calls_of(f.file, f.func)).collect();
        let mut targets = HashMap::new();
        let mut constructions = HashSet::new();
        let mut callers: Vec<Vec<u32>> = vec![Vec::new(); ids.len()];
        let mut self_class = Vec::with_capacity(ids.len());
        for (caller, (receiver, calls)) in per_function.into_iter().enumerate() {
            self_class.push(receiver.map(|c| c as u32));
            for (span, t, construction) in calls {
                for callee in t.iter() {
                    callers[*callee as usize].push(caller as u32);
                }
                if construction {
                    constructions.insert(span);
                }
                targets.insert(span, t);
            }
        }
        let related = (0..project.classes.len()).into_par_iter().map(|c| project.related(c)).collect();
        let layouts = std::mem::take(&mut project.layouts);
        let callers = callers
            .into_iter()
            .map(|mut c| {
                c.sort_unstable();
                c.dedup();
                c.into_boxed_slice()
            })
            .collect();
        let numbers = ids.iter().enumerate().map(|(n, id)| (id.clone(), n as u32)).collect();
        CallResolver { ids, by_func, targets, numbers, callers, layouts, constructions, self_class, related }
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
    /// function number -> the parameters its calls' arguments bind
    layouts: Vec<ParamLayout>,
    /// function number -> what each of its parameters (`ParamLayout` slots) holds when every call of it the project
    /// makes passes the same: records of a model, an instance or a class (`Sym::Unknown` otherwise)
    params: HashMap<u32, Vec<Sym>>,
    /// (class number, field) -> the model of the records an Odoo relational field the class declares holds
    rel_fields: HashMap<(usize, String), String>,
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
            layouts: Vec::new(),
            params: HashMap::new(),
            rel_fields: HashMap::new(),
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
                    for (field, comodel) in project.relational_fields(i, info.node) {
                        project.rel_fields.insert((no, field), comodel);
                    }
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

    /// The relational fields an Odoo model class declares (`partner_id = fields.Many2one('res.partner', ...)`, with
    /// `fields` imported from `odoo`): (field, the model of the records it holds).
    fn relational_fields(&self, file: usize, class: &AstNode) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for stmt in children(class, "body") {
            let targets = children(stmt, "targets");
            if stmt.node_type != "Assign" || targets.len() != 1 || targets[0].node_type != "Name" {
                continue;
            }
            let call = match child(stmt, "value") {
                Some(v) if v.node_type == "Call" => v,
                _ => continue,
            };
            let func = match child(call, "func") {
                Some(f) if f.node_type == "Attribute" && RELATIONAL_FIELDS.contains(&fstr(f, "attr").unwrap_or("")) => f,
                _ => continue,
            };
            let from_odoo = child(func, "value").and_then(|v| fstr(v, "id")).and_then(|n| self.modules[file].imports.get(n))
                .map_or(false, |imp| imp.level == 0 && imp.module == "odoo" && imp.name.as_deref() == Some("fields"));
            if !from_odoo {
                continue;
            }
            let comodel = children(call, "keywords").iter()
                .find(|k| fstr(k, "arg") == Some("comodel_name"))
                .and_then(|k| child(k, "value"))
                .or_else(|| children(call, "args").first())
                .and_then(const_str);
            if let (Some(field), Some(comodel)) = (fstr(&targets[0], "id"), comodel) {
                out.push((field.to_string(), comodel.to_string()));
            }
        }
        out
    }

    /// The model of the records the relational field `field` of records of `model` holds: as a class of the model or
    /// of a model it inherits declares it.
    fn field_model(&self, model: &str, field: &str) -> Option<String> {
        let family = self.families.get(model)?;
        family.iter().find_map(|c| self.rel_fields.get(&(*c, field.to_string())).cloned())
    }

    /// What the calls in the own body of function `func` of `file` pass the parameters of the functions they can run:
    /// (callee, `ParamLayout` slot, what the argument holds, as a parameter keeps it).
    fn arguments_of(&self, file: usize, func: usize) -> Vec<(u32, usize, Sym)> {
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
                for callee in scope.call_targets(n) {
                    let layout = &self.layouts[callee as usize];
                    for slot in 0..layout.names.len() {
                        if let Some(arg) = layout.argument(n, slot) {
                            out.push((callee, slot, self.as_param(scope.value_symbol(arg))));
                        }
                    }
                }
            }
            true
        });
        out
    }

    /// What a parameter holds when it is passed `sym`: records of a model, an instance or a class (the receiver of a
    /// method passed on: its model's records, else an instance of its class).
    fn as_param(&self, sym: Sym) -> Sym {
        match sym {
            s @ (Sym::Model(_) | Sym::Instance(_) | Sym::Class(_)) => s,
            Sym::SelfOf(c) => match &self.classes[c].model {
                Some(m) => Sym::Model(m.clone()),
                None => Sym::Instance(c),
            },
            _ => Sym::Unknown,
        }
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

    /// The class whose instance `self` is in function `func` of `file`, and the spans of the calls in its own body,
    /// each with the functions it can run and whether it constructs an instance of a class of the project.
    fn calls_of(&self, file: usize, func: usize) -> (Option<usize>, Vec<(Span4, Box<[u32]>, bool)>) {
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
                let construction = scope.constructed(n).is_some();
                let mut t = scope.call_targets(n);
                if !t.is_empty() {
                    t.sort_unstable();
                    t.dedup();
                    out.push((span_of(file, n), t.into_boxed_slice(), construction));
                }
            }
            true
        });
        (scope.receiver.as_ref().map(|(_, c)| *c), out)
    }

    /// The classes whose methods can run on the same object as a method of class `c` (`self.m(...)` reaches their
    /// methods): `c`, its bases and its subclasses at any depth, and on an Odoo model the classes of the records
    /// `self` can be (the model's family and its heirs). Sorted.
    fn related(&self, c: usize) -> Box<[u32]> {
        let mut out: Vec<u32> = vec![c as u32];
        let mut walk_up: VecDeque<(usize, usize)> = VecDeque::from([(c, 0)]);
        let mut walk_down: VecDeque<(usize, usize)> = VecDeque::from([(c, 0)]);
        let mut seen: HashSet<usize> = HashSet::from([c]);
        while let Some((k, depth)) = walk_up.pop_front() {
            if depth < MAX_CLASS_DEPTH {
                for b in &self.classes[k].bases {
                    if seen.insert(*b) {
                        out.push(*b as u32);
                        walk_up.push_back((*b, depth + 1));
                    }
                }
            }
        }
        let mut seen_down: HashSet<usize> = HashSet::from([c]);
        while let Some((k, depth)) = walk_down.pop_front() {
            if depth < MAX_CLASS_DEPTH {
                for s in &self.subclasses[k] {
                    if seen_down.insert(*s) {
                        out.push(*s as u32);
                        walk_down.push_back((*s, depth + 1));
                    }
                }
            }
        }
        if let Some(model) = &self.classes[c].model {
            let family = self.families.get(model).map(|v| v.as_slice()).unwrap_or(&[]);
            let heirs = self.heirs.get(model).map(|v| v.as_slice()).unwrap_or(&[]);
            out.extend(family.iter().chain(heirs).map(|k| *k as u32));
        }
        out.sort_unstable();
        out.dedup();
        out.into_boxed_slice()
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
        // what every call of this function the project makes passes a parameter (`Project::params`)
        let mut typed: HashMap<String, Sym> = HashMap::new();
        if let Some(no) = p.by_func.get(&(file, func)) {
            if let (Some(slots), Some(layout)) = (p.params.get(no), p.layouts.get(*no as usize)) {
                for (slot, sym) in slots.iter().enumerate() {
                    if *sym != Sym::Unknown {
                        if let Some(name) = layout.names.get(slot) {
                            typed.insert(name.clone(), sym.clone());
                        }
                    }
                }
            }
        }
        for (name, _) in function_params(idx.funcs[func].node) {
            scope.locals.insert(name.to_string(), typed.get(name).cloned().unwrap_or(Sym::Unknown));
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
            let rebound: HashSet<String> = bound.keys().cloned().collect();
            for (name, sym) in bound {
                scope.locals.insert(name, sym);
            }
            // a parameter holds what its callers pass (when they agree, and the body never binds it again), whatever
            // the body binds it to
            for (name, _) in function_params(idx.funcs[func].node) {
                if scope.receiver.as_ref().map_or(true, |(r, _)| r != name) {
                    let sym = if rebound.contains(name) { None } else { typed.get(name).cloned() };
                    scope.locals.insert(name.to_string(), sym.unwrap_or(Sym::Unknown));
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
        if let Some(model) = self.env_own_model(base) {
            return Sym::Model(model);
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
                    // Odoo's current website (`Environment.website`: `self['website'].browse(...)`)
                    (Some(v), Some("website")) if is_env(v) => Sym::Model("website".to_string()),
                    (Some(v), Some(a)) => match self.value_symbol(v) {
                        s @ Sym::Module(_) => self.p.member(s, a),
                        Sym::Class(c) => self.p.class_attr(c, a, 0),
                        // a relational field of records: records of the model it names
                        Sym::Model(m) => self.p.field_model(&m, a).map_or(Sym::Unknown, Sym::Model),
                        Sym::SelfOf(c) => match &self.p.classes[c].model {
                            Some(m) => self.p.field_model(m, a).map_or(Sym::Unknown, Sym::Model),
                            None => Sym::Unknown,
                        },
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

    /// `env[self._name]`, `self.env[records._name]`: the model of the records whose `_name` names it.
    fn env_own_model(&self, node: &AstNode) -> Option<String> {
        if node.node_type != "Subscript" || !child(node, "value").map_or(false, is_env) {
            return None;
        }
        let mut key = child(node, "slice")?;
        if key.node_type == "Index" {
            key = child(key, "value")?;
        }
        if key.node_type != "Attribute" || fstr(key, "attr") != Some("_name") {
            return None;
        }
        match self.value_symbol(child(key, "value")?) {
            Sym::Model(m) => Some(m),
            Sym::SelfOf(c) => self.p.classes[c].model.clone(),
            _ => None,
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

    /// The class of the project `call` constructs an instance of (`C(...)`, `mod.C(...)`).
    fn constructed(&self, call: &AstNode) -> Option<usize> {
        let func = child(call, "func").filter(|f| matches!(f.node_type.as_str(), "Name" | "Attribute"))?;
        match self.value_symbol(func) {
            Sym::Class(c) => Some(c),
            _ => None,
        }
    }

    /// The functions a call can run.
    fn call_targets(&self, call: &AstNode) -> Vec<u32> {
        let func = match child(call, "func") {
            Some(f) => f,
            None => return Vec::new(),
        };
        // `C(...)`: `C.__init__` as `C` resolves it
        if let Some(c) = self.constructed(call) {
            let mut out = Vec::new();
            self.p.mro(c, "__init__", 0, &mut out);
            return out;
        }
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
    if child(node, "value").map_or(false, is_env) {
        subscript_key(node)
    } else {
        None
    }
}

/// An Odoo environment: `env`, `self.env`, `request.env`.
fn is_env(node: &AstNode) -> bool {
    match node.node_type.as_str() {
        "Attribute" => fstr(node, "attr") == Some("env"),
        "Name" => fstr(node, "id") == Some("env"),
        _ => false,
    }
}

/// What the parameters of the functions the project calls hold when every call passes them the same (`Sym::Unknown`
/// where two calls disagree or one passes something no call can be resolved through): function number -> one entry
/// per `ParamLayout` slot.
fn agreed_params(passed: impl Iterator<Item = (u32, usize, Sym)>, layouts: &[ParamLayout]) -> HashMap<u32, Vec<Sym>> {
    let mut agreed: HashMap<(u32, usize), Option<Sym>> = HashMap::new();
    for (callee, slot, sym) in passed {
        let sym = if sym == Sym::Unknown { None } else { Some(sym) };
        match agreed.get_mut(&(callee, slot)) {
            None => {
                agreed.insert((callee, slot), sym);
            }
            Some(prev) => {
                if *prev != sym {
                    *prev = None;
                }
            }
        }
    }
    let mut out: HashMap<u32, Vec<Sym>> = HashMap::new();
    for ((callee, slot), sym) in agreed {
        if let Some(sym) = sym {
            let slots = out.entry(callee).or_insert_with(|| vec![Sym::Unknown; layouts[callee as usize].names.len()]);
            slots[slot] = sym;
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    fn node(json: &str) -> AstNode {
        serde_json::from_str(json).expect("test AST")
    }

    fn arg(name: &str) -> String {
        format!(r#"{{"node_type":"arg","lineno":1,"col_offset":0,"fields":{{"arg":"{}"}}}}"#, name)
    }

    fn def(posonly: &[&str], args: &[&str], vararg: Option<&str>, kwonly: &[&str]) -> AstNode {
        let list = |names: &[&str]| names.iter().map(|n| arg(n)).collect::<Vec<_>>().join(",");
        let vararg = vararg.map(|v| format!(r#","vararg":[{}]"#, arg(v))).unwrap_or_default();
        node(&format!(
            r#"{{"node_type":"FunctionDef","lineno":1,"col_offset":0,"fields":{{"name":"f"}},"children":{{"args":[
                {{"node_type":"arguments","lineno":1,"col_offset":0,"children":{{"posonlyargs":[{}],"args":[{}],
                "kwonlyargs":[{}]{}}}}}]}}}}"#,
            list(posonly), list(args), list(kwonly), vararg))
    }

    fn name(id: &str) -> String {
        format!(r#"{{"node_type":"Name","lineno":1,"col_offset":0,"fields":{{"id":"{}"}}}}"#, id)
    }

    /// `f(<positional names>, <keyword>=<name>, ...)`
    fn call(positional: &[&str], keywords: &[(&str, &str)]) -> AstNode {
        let args = positional.iter().map(|p| name(p)).collect::<Vec<_>>().join(",");
        let kws = keywords.iter()
            .map(|(k, v)| format!(r#"{{"node_type":"keyword","lineno":1,"col_offset":0,"fields":{{"arg":"{}"}},
                "children":{{"value":[{}]}}}}"#, k, name(v)))
            .collect::<Vec<_>>().join(",");
        node(&format!(r#"{{"node_type":"Call","lineno":1,"col_offset":0,"children":{{"func":[{}],"args":[{}],
            "keywords":[{}]}}}}"#, name("f"), args, kws))
    }

    #[test]
    fn a_method_s_receiver_takes_no_slot_and_keyword_only_parameters_follow_the_positional_ones() {
        let layout = ParamLayout::of(&def(&[], &["self", "speed", "svg"], None, &["mode"]));
        assert_eq!(layout.names, vec!["speed", "svg", "mode"]);
        assert_eq!((layout.positional, layout.posonly), (2, 0));
        assert_eq!(layout.positional_slot(1), Some(1));
        assert_eq!(layout.positional_slot(2), None);          // past the positional parameters: `*args` would take it
        assert_eq!(layout.keyword_slot("svg"), Some(1));
        assert_eq!(layout.keyword_slot("mode"), Some(2));
        assert_eq!(layout.keyword_slot("self"), None);
        assert_eq!(layout.keyword_slot("other"), None);       // a name only `**kwargs` would take
    }

    #[test]
    fn an_argument_is_the_one_python_binds_to_the_parameter() {
        let layout = ParamLayout::of(&def(&["key"], &["value"], Some("rest"), &["mode"]));
        assert_eq!(layout.names, vec!["key", "value", "mode"]);
        assert_eq!((layout.positional, layout.posonly), (2, 1));
        assert_eq!(layout.keyword_slot("key"), None);         // positional-only
        let c = call(&["a"], &[("value", "b"), ("mode", "c")]);
        let bound = |slot| layout.argument(&c, slot).and_then(|n| fstr(n, "id"));
        assert_eq!((bound(0), bound(1), bound(2)), (Some("a"), Some("b"), Some("c")));
        let by_position = call(&["a", "b"], &[]);
        assert_eq!(layout.argument(&by_position, 1).and_then(|n| fstr(n, "id")), Some("b"));
        assert!(layout.argument(&by_position, 2).is_none());
    }
}

//! Static framework / route / auth / request-input inference for the handler that contains a
//! finding (Flask, FastAPI/Starlette, Django/DRF, aiohttp).
//!
//! Everything is derived from the scanned sources only (never by importing or running them):
//!   * same-file decorators (`@app.route`, `@router.get`, `@routes.post`, `@api_view`, ...),
//!   * same-file registrations (`add_url_rule`, `register_blueprint`, `include_router`, `Route(...)`,
//!     `app.router.add_get`, `web.get(...)`, `router.register(...)`),
//!   * Django urlconfs (`path()`/`re_path()`/`url()`, `include("pkg.urls")`, `include(router.urls)`)
//!     resolved across the *scanned project* by module name,
//!   * class-based views (`View`, `APIView`, `ViewSet`, `MethodView`, `web.View`),
//!   * the request inputs a handler reads (query/form/json/header/cookie/file/path), with
//!     required/default information.
//!
//! The result is best-effort and conservative: unknown stays unknown (`methods: []`,
//! `auth.required: null`). Cross-file resolution beyond module-name matching is left to the Python
//! adapters. None of this influences which issues are reported.

use super::astutil::{
    child, children, const_str, const_text, dotted_name, fstr, function_params, is_ellipsis, keyword, param_default,
    str_list, walk,
};
use super::index::{FileIndex, FuncInfo, SemIndex};
use super::sources::{access_of, classify, location_of_kind};
use crate::ast_parser::AstNode;
use std::collections::{HashMap, HashSet};

// ---------------------------------------------------------------------------------------------
// Output model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct RouteInfo {
    pub path: Option<String>,
    pub methods: Vec<String>,
    pub decorator: Option<String>,
    pub handler: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuthInfo {
    pub required: Option<bool>,
    pub mechanisms: Vec<String>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct InputInfo {
    pub name: String,
    pub location: &'static str,
    pub required: Option<bool>,
    pub default: Option<String>,
}

/// How a handler *parameter* receives its value (decides the `source.kind` of parameter-rooted
/// taint and the `inputs` list).
#[derive(Debug, Clone)]
#[allow(dead_code)] // required/default are kept for adapters that consume the Rust-side model
pub struct ParamInfo {
    pub kind: &'static str, // http-* kind
    pub required: Option<bool>,
    pub default: Option<String>,
    /// Wire name when it differs from the Python name (`x_forwarded_for` -> `x-forwarded-for`).
    pub wire_name: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EntryInfo {
    pub framework: Option<&'static str>,
    pub evidence: Vec<String>,
    pub route: Option<RouteInfo>,
    pub auth: AuthInfo,
    pub inputs: Vec<InputInfo>,
    /// Handler parameter -> how it is populated (only for framework-injected parameters).
    pub params: HashMap<String, ParamInfo>,
    /// Parameter holding the framework request object (`request`), if any.
    pub request_param: Option<String>,
    /// True when the function is a recognised HTTP entry point (route/view/handler).
    pub is_entry: bool,
    /// True when the function is *positively* identified as a handler: a decorator route, a resolved
    /// registration (urlconf, `add_url_rule`, `Route(...)`, `router.add_get(...)`, DRF routers), an HTTP
    /// verb / viewset action of a class-based view, or a `@api_view` / `@require_*` / `@action`
    /// function. `is_entry` alone is weaker: for Django modules it also covers plain functions.
    pub strong: bool,
    /// Method of a class-based view whose instances carry the request in `self.request`
    /// (Django/DRF generic views, `web.View`).
    pub self_request: bool,
    /// Method of a class-based view (any supported framework).
    pub view_class: bool,
    /// Handler parameters the framework fills from the URL/request on a *strong* entry that the
    /// engine's decorator detection does not seed (URL variables, `**kwargs` of Django views, ...).
    pub seed_params: Vec<String>,
    /// Every route path the handler is reachable under (a class registered several times has several).
    pub route_paths: Vec<String>,
    /// The MCP server and tool a tool function is registered as (`framework == "mcp"`).
    pub mcp: Option<McpInfo>,
    /// The Socket.IO event the function handles (`@socketio.on("run")`): its arguments are what the client sends
    /// with the event, not an HTTP request.
    pub socket: Option<SocketEvent>,
    /// The Odoo model method a search domain arrives in (`framework == "odoo"`, see `sem::odoo`).
    pub odoo: Option<OdooInfo>,
    /// The Odoo controller route the method serves (`@http.route`, `framework == "odoo"`, see `sem::odoo`).
    pub odoo_route: Option<OdooRoute>,
}

/// How an Odoo controller route is called: what its decorator declares.
#[derive(Debug, Clone)]
pub struct OdooRoute {
    /// The decorator's `type` as written: `http` (the default: the handler's arguments are the request's query and
    /// form parameters) or `jsonrpc` (`json` before Odoo 19: a JSON-RPC call, the arguments are its `params`).
    pub kind: String,
    /// The decorator's `auth`: `user` (the default: a signed-in user), `public`, `none` or `bearer`.
    pub auth: String,
    /// The decorator's `csrf` when it is a literal (`csrf=False`: a POST needs no CSRF token); `None` when unset.
    pub csrf: Option<bool>,
    /// Every path the decorator lists.
    pub paths: Vec<String>,
    /// The handler's `**kwargs` parameter (`**kw`): it holds every parameter the request sends.
    pub kwarg: Option<String>,
}

/// The Odoo model method whose domain parameter is a caller's search domain.
#[derive(Debug, Clone)]
pub struct OdooInfo {
    /// The model: its `_name`, else the model it extends (`_inherit`).
    pub model: Option<String>,
    /// The many2one field the method's `map_conditions` callback compares (`cond.field_expr != 'current_terms_id'`).
    pub field: Option<String>,
    /// The method the domain arrives in (`_search`).
    pub method: &'static str,
}

/// An MCP tool registration: the server object it is registered on and the tool's name.
#[derive(Debug, Clone)]
pub struct McpInfo {
    /// The server object as the module names it (`mcp` of `mcp = FastMCP("notes")`).
    pub server: String,
    /// The name the server is created with (`notes`), when it is a literal.
    pub name: Option<String>,
    /// The tool's name: the decorator's `name`, else the function's; `None` for the low-level server's
    /// `call_tool` handler, which serves every tool the server lists.
    pub tool: Option<String>,
    /// `fastmcp` (`@mcp.tool()`) or `lowlevel` (`@server.call_tool()`).
    pub api: &'static str,
}

/// A Socket.IO event a handler is registered for, and the namespace it is registered in (`None`: the default `/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEvent {
    pub event: String,
    pub namespace: Option<String>,
}

/// Names Socket.IO servers are bound to in the handlers' modules: Flask-SocketIO's `socketio = SocketIO(app)` and
/// python-socketio's `sio = socketio.Server()`.
const SOCKET_SERVERS: [&str; 2] = ["socketio", "sio"];
/// Events the Socket.IO server raises itself when a connection opens or closes: no event data comes with them.
const SOCKET_BUILTIN_EVENTS: [&str; 2] = ["connect", "disconnect"];

/// The Socket.IO event `func` is registered for by its decorators: Flask-SocketIO and python-socketio
/// `@socketio.on("run")` / `@sio.on("run", namespace="/jobs")`, and python-socketio `@sio.event` (the event is the
/// function's name).  `None` for any other function and for the connection events.
pub fn socket_event_of(func: &AstNode) -> Option<SocketEvent> {
    for dec in children(func, "decorator_list") {
        let (call, target) = if dec.node_type == "Call" {
            match child(dec, "func") {
                Some(f) => (Some(dec), f),
                None => continue,
            }
        } else {
            (None, dec)
        };
        if target.node_type != "Attribute" {
            continue;
        }
        let receiver = child(target, "value").filter(|v| v.node_type == "Name").and_then(|v| fstr(v, "id")).unwrap_or("");
        if !SOCKET_SERVERS.contains(&receiver) {
            continue;
        }
        let event = match (fstr(target, "attr"), call) {
            (Some("on"), Some(c)) => children(c, "args").first().and_then(const_str).map(|s| s.to_string()),
            (Some("event"), None) => fstr(func, "name").map(|s| s.to_string()),
            _ => None,
        };
        let event = match event {
            Some(e) => e,
            None => continue,
        };
        if SOCKET_BUILTIN_EVENTS.contains(&event.as_str()) {
            return None;
        }
        let namespace = call.and_then(|c| keyword(c, "namespace")).and_then(const_str).map(|s| s.to_string());
        return Some(SocketEvent { event, namespace });
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Per-file module facts
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    FlaskApp,
    FlaskBlueprint,
    FastApi,
    ApiRouter,
    Starlette,
    AiohttpRoutes,
    AiohttpApp,
    AiohttpResource,
    DrfRouter,
    /// `FastMCP(...)` of the MCP SDK (`mcp.server.fastmcp`) or of the `fastmcp` package.
    FastMcp,
    /// The MCP SDK's low-level `Server(...)` (`mcp.server`, `mcp.server.lowlevel`).
    McpServer,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ObjInfo {
    pub kind: ObjKind,
    pub prefix: Option<String>,
    pub dependencies: Vec<String>,
    pub line: u32,
    /// The literal name an MCP server is created with (`FastMCP("notes")`).
    pub name: Option<String>,
}

/// Reference to a view in a registration: `views.ping`, `ping`, `Cls.as_view()`, `mod.Cls`.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct ViewRef {
    pub module: Option<String>, // alias/module as written (`views`, `pkg.views`)
    pub name: String,
    pub as_view: bool,
}

#[derive(Debug, Clone)]
pub enum Include {
    /// `include("pkg.urls")`
    Module(String),
    /// `include(router.urls)` / `include(router)`
    Router(String),
    Unresolved,
}

#[derive(Debug, Clone)]
pub enum Reg {
    RegisterBlueprint { bp: String, prefix: Option<String>, line: u32 },
    IncludeRouter { router: String, prefix: Option<String>, dependencies: Vec<String>, line: u32 },
    /// `app` is the aiohttp application (variable name) the route is registered on, when known.
    Route { framework: &'static str, path: String, methods: Vec<String>, view: ViewRef, line: u32, text: String, app: Option<String> },
    Django { route: String, regex: bool, view: Option<ViewRef>, include: Option<Include>, line: u32, text: String },
    DrfRegister { router: String, prefix: String, view: ViewRef, line: u32 },
}

#[derive(Debug, Default)]
pub struct ModuleFacts {
    /// local alias -> fully qualified name (`Flask` -> `flask.Flask`, `views` -> `.django_views`)
    pub imports: HashMap<String, String>,
    pub frameworks: HashSet<&'static str>,
    pub objects: HashMap<String, ObjInfo>,
    pub regs: Vec<Reg>,
    /// aiohttp `parent.add_subapp("/prefix", child)`: (parent app, prefix, child) where `child` is a
    /// variable name or `factory()` for a call.
    pub subapps: Vec<(String, String, String)>,
    /// aiohttp `app.add_routes(table)` / `app.router.add_routes(table)`: (app, route-table variable).
    pub add_routes: Vec<(String, String)>,
    /// function name -> variable it returns (`return api`): lets a sub-application factory be resolved.
    pub returns: HashMap<String, String>,
}

fn framework_of_module(module: &str) -> Option<&'static str> {
    let top = module.trim_start_matches('.').split('.').next().unwrap_or("");
    match top {
        "flask" | "flask_restful" | "flask_login" | "flask_jwt_extended" | "flask_restx" | "flask_smorest" | "flask_httpauth" => Some("flask"),
        "fastapi" => Some("fastapi"),
        "starlette" => Some("starlette"),
        "django" => Some("django"),
        "rest_framework" => Some("drf"),
        "aiohttp" => Some("aiohttp"),
        _ => None,
    }
}

impl Reg {
    /// Source line of the registration (deterministic ordering key).
    fn line(&self) -> u32 {
        match self {
            Reg::RegisterBlueprint { line, .. }
            | Reg::IncludeRouter { line, .. }
            | Reg::Route { line, .. }
            | Reg::Django { line, .. }
            | Reg::DrfRegister { line, .. } => *line,
        }
    }
}

impl ModuleFacts {
    pub fn build(file: &FileIndex) -> ModuleFacts {
        let mut facts = ModuleFacts::default();
        if let Some(root) = &file.file.ast {
            facts.scan(root, file, "", "");
        }
        // `children` maps iterate in unspecified order: fix the registration order by position so
        // route resolution never depends on it.
        facts.regs.sort_by_key(|r| r.line());
        facts
    }

    fn scan(&mut self, node: &AstNode, file: &FileIndex, mount_prefix: &str, app_ctx: &str) {
        match node.node_type.as_str() {
            "FunctionDef" | "AsyncFunctionDef" => {
                // `return api` at the top level of the body: a factory of the sub-application `api`
                if let Some(name) = fstr(node, "name") {
                    for stmt in children(node, "body") {
                        if stmt.node_type == "Return" {
                            if let Some(v) = child(stmt, "value").filter(|v| v.node_type == "Name").and_then(|v| fstr(v, "id")) {
                                self.returns.insert(name.to_string(), v.to_string());
                            }
                        }
                    }
                }
            }
            "Import" => {
                for a in children(node, "names") {
                    if let Some(name) = fstr(a, "name") {
                        let alias = fstr(a, "asname").map(|s| s.to_string()).unwrap_or_else(|| name.split('.').next().unwrap_or(name).to_string());
                        let full = if fstr(a, "asname").is_some() { name.to_string() } else { alias.clone() };
                        if let Some(fw) = framework_of_module(name) {
                            self.frameworks.insert(fw);
                        }
                        self.imports.insert(alias, full);
                    }
                }
            }
            "ImportFrom" => {
                let module = fstr(node, "module").unwrap_or("");
                let level = node.fields.get("level").and_then(|v| v.as_ref()).and_then(|v| v.as_i64()).unwrap_or(0);
                let prefix = format!("{}{}", ".".repeat(level.max(0) as usize), module);
                if let Some(fw) = framework_of_module(module) {
                    if level == 0 {
                        self.frameworks.insert(fw);
                    }
                }
                for a in children(node, "names") {
                    if let Some(name) = fstr(a, "name") {
                        let alias = fstr(a, "asname").unwrap_or(name).to_string();
                        let full = if prefix.is_empty() || prefix.chars().all(|c| c == '.') {
                            format!("{}{}", prefix, name)
                        } else {
                            format!("{}.{}", prefix, name)
                        };
                        self.imports.insert(alias, full);
                    }
                }
            }
            "Assign" => {
                self.scan_assign(node, file);
            }
            "Call" => {
                // Mount("/prefix", routes=[...]) shifts the prefix of the routes it contains.
                let callee = dotted_name_of_func(node);
                if callee.rsplit('.').next() == Some("Mount") {
                    if let Some(p) = children(node, "args").first().and_then(const_str).or_else(|| keyword(node, "path").and_then(const_str)) {
                        let inner = format!("{}{}", mount_prefix, p.trim_end_matches('/'));
                        self.record_call(node, file, mount_prefix, app_ctx);
                        for list in node.children.values() {
                            for c in list {
                                self.scan(c, file, &inner, app_ctx);
                            }
                        }
                        return;
                    }
                }
                self.record_call(node, file, mount_prefix, app_ctx);
                // `app.add_routes([web.get(...), ...])`: the routes inside belong to `app`
                if callee.rsplit('.').next() == Some("add_routes") {
                    let inner_app = aiohttp_app_of(&callee);
                    for list in node.children.values() {
                        for c in list {
                            self.scan(c, file, mount_prefix, &inner_app);
                        }
                    }
                    return;
                }
            }
            _ => {}
        }
        for list in node.children.values() {
            for c in list {
                self.scan(c, file, mount_prefix, app_ctx);
            }
        }
    }

    fn scan_assign(&mut self, node: &AstNode, file: &FileIndex) {
        let value = match child(node, "value") {
            Some(v) if v.node_type == "Call" => v,
            _ => return,
        };
        let callee = dotted_name_of_func(value);
        let last = callee.rsplit('.').next().unwrap_or("");
        if last == "add_resource" {
            // `resource = app.router.add_resource("/res/{id}")`: remember the path for `resource.add_route(...)`
            if let Some(path) = children(value, "args").first().and_then(const_str) {
                for t in children(node, "targets") {
                    if let Some(name) = dotted_name(t) {
                        self.objects.insert(name, ObjInfo { kind: ObjKind::AiohttpResource, prefix: Some(path.to_string()), dependencies: Vec::new(), line: node.lineno.max(0) as u32, name: None });
                    }
                }
            }
            return;
        }
        if let Some(kind) = self.mcp_server_kind(&callee) {
            // `mcp = FastMCP("notes")` / `server = Server("notes")`: the name is the first argument or `name=`
            let name = children(value, "args")
                .first()
                .and_then(const_str)
                .or_else(|| keyword(value, "name").and_then(const_str))
                .map(|s| s.to_string());
            for t in children(node, "targets") {
                if let Some(target) = dotted_name(t) {
                    self.objects.insert(target, ObjInfo { kind, prefix: None, dependencies: Vec::new(), line: node.lineno.max(0) as u32, name: name.clone() });
                }
            }
            return;
        }
        let kind = match last {
            "Flask" => ObjKind::FlaskApp,
            "Blueprint" => ObjKind::FlaskBlueprint,
            "FastAPI" => ObjKind::FastApi,
            "APIRouter" => ObjKind::ApiRouter,
            "Starlette" => ObjKind::Starlette,
            "RouteTableDef" => ObjKind::AiohttpRoutes,
            "Application" if callee.starts_with("web.") || callee.starts_with("aiohttp.") || self.imports.get("Application").map_or(false, |f| f.contains("aiohttp")) => ObjKind::AiohttpApp,
            "DefaultRouter" | "SimpleRouter" => ObjKind::DrfRouter,
            _ => return,
        };
        let prefix = keyword(value, "url_prefix").or_else(|| keyword(value, "prefix")).and_then(const_str).map(|s| s.to_string());
        let dependencies: Vec<String> = keyword(value, "dependencies")
            .map(|d| children(d, "elts").iter().map(|e| file.text(e).to_string()).collect())
            .unwrap_or_default();
        for t in children(node, "targets") {
            if let Some(name) = dotted_name(t) {
                self.objects.insert(name, ObjInfo { kind, prefix: prefix.clone(), dependencies: dependencies.clone(), line: node.lineno.max(0) as u32, name: None });
            }
        }
    }

    /// The MCP server class `callee` constructs, resolved through the module's imports: the SDK's `FastMCP`
    /// (`mcp.server.fastmcp`) or the `fastmcp` package's, and the SDK's low-level `Server` (`mcp.server`,
    /// `mcp.server.lowlevel`). A class of the same name from anywhere else is not one.
    fn mcp_server_kind(&self, callee: &str) -> Option<ObjKind> {
        let (head, tail) = match callee.split_once('.') {
            Some((h, t)) => (h, Some(t)),
            None => (callee, None),
        };
        let base = self.imports.get(head)?;
        let full = match tail {
            Some(t) => format!("{}.{}", base, t),
            None => base.clone(),
        };
        let (module, class) = full.rsplit_once('.')?;
        let top = module.split('.').next().unwrap_or("");
        match class {
            "FastMCP" if module.starts_with("mcp.server.fastmcp") || top == "fastmcp" => Some(ObjKind::FastMcp),
            "Server" if module == "mcp.server" || module.starts_with("mcp.server.lowlevel") => Some(ObjKind::McpServer),
            _ => None,
        }
    }

    fn record_call(&mut self, call: &AstNode, file: &FileIndex, mount_prefix: &str, app_ctx: &str) {
        let callee = dotted_name_of_func(call);
        if callee.is_empty() {
            return;
        }
        let last = callee.rsplit('.').next().unwrap_or("");
        let args = children(call, "args");
        let line = call.lineno.max(0) as u32;
        let text = super::spans::bounded(file.text(call));
        let methods_kw = keyword(call, "methods").map(str_list).unwrap_or_default();
        let join = |p: &str| -> String { format!("{}{}", mount_prefix, p) };
        // the aiohttp application a registration belongs to (`api.router.add_get` -> `api`; calls
        // inside `api.add_routes([...])` inherit the enclosing application)
        let app: Option<String> = {
            let own = aiohttp_app_of(&callee);
            if !own.is_empty() && callee.contains('.') && !callee.starts_with("web.") && !callee.starts_with("aiohttp.") {
                Some(own)
            } else if !app_ctx.is_empty() {
                Some(app_ctx.to_string())
            } else {
                None
            }
        };
        match last {
            "register_blueprint" => {
                if let Some(bp) = args.first().and_then(dotted_name) {
                    let prefix = keyword(call, "url_prefix").and_then(const_str).map(|s| s.to_string());
                    self.regs.push(Reg::RegisterBlueprint { bp, prefix, line });
                }
            }
            "include_router" => {
                if let Some(router) = args.first().and_then(dotted_name) {
                    let prefix = keyword(call, "prefix").and_then(const_str).map(|s| s.to_string());
                    let dependencies: Vec<String> = keyword(call, "dependencies")
                        .map(|d| children(d, "elts").iter().map(|e| file.text(e).to_string()).collect())
                        .unwrap_or_default();
                    self.regs.push(Reg::IncludeRouter { router, prefix, dependencies, line });
                }
            }
            "add_url_rule" => {
                let path = args.first().and_then(const_str).or_else(|| keyword(call, "rule").and_then(const_str));
                let view_expr = args.get(2).or_else(|| keyword(call, "view_func"));
                if let (Some(path), Some(view_expr)) = (path, view_expr) {
                    if let Some(view) = view_ref(view_expr) {
                        let mut methods = methods_kw.clone();
                        if methods.is_empty() {
                            methods.push("GET".into());
                        }
                        self.regs.push(Reg::Route { framework: "flask", path: path.to_string(), methods, view, line, text, app: None });
                    }
                }
            }
            "add_api_route" | "add_api_websocket_route" => {
                if let (Some(path), Some(view_expr)) = (args.first().and_then(const_str), args.get(1).or_else(|| keyword(call, "endpoint"))) {
                    if let Some(view) = view_ref(view_expr) {
                        let mut methods = methods_kw.clone();
                        if methods.is_empty() {
                            methods.push("GET".into());
                        }
                        self.regs.push(Reg::Route { framework: "fastapi", path: path.to_string(), methods, view, line, text, app: None });
                    }
                }
            }
            "add_route" => {
                // aiohttp: add_route("GET", "/p", handler)   starlette: add_route("/p", endpoint, methods=[..])
                // aiohttp resource: `resource.add_route("GET", handler)`
                let first = args.first().and_then(const_str);
                let is_method = |m: &str| is_http_method(m) || m == "*";
                if args.len() == 2 && first.map_or(false, is_method) {
                    let receiver = callee.rsplit_once('.').map(|(r, _)| r.to_string()).unwrap_or_default();
                    let resource_path = self.objects.get(&receiver).filter(|o| o.kind == ObjKind::AiohttpResource).and_then(|o| o.prefix.clone());
                    if let (Some(path), Some(view)) = (resource_path, view_ref(&args[1])) {
                        let methods = if first == Some("*") { vec![] } else { vec![first.unwrap_or("").to_uppercase()] };
                        self.regs.push(Reg::Route { framework: "aiohttp", path, methods, view, line, text, app: None });
                    }
                } else if args.len() >= 3 && first.map_or(false, is_method) {
                    if let (Some(path), Some(view)) = (args.get(1).and_then(const_str), view_ref(&args[2])) {
                        let methods = if first == Some("*") { vec![] } else { vec![first.unwrap_or("").to_uppercase()] };
                        self.regs.push(Reg::Route { framework: "aiohttp", path: path.to_string(), methods, view, line, text, app: app.clone() });
                    }
                } else if let (Some(path), Some(view)) = (first.filter(|p| p.starts_with('/')), args.get(1).or_else(|| keyword(call, "route")).and_then(view_ref)) {
                    let methods = if methods_kw.is_empty() { vec!["GET".into()] } else { methods_kw };
                    self.regs.push(Reg::Route { framework: "starlette", path: join(path), methods, view, line, text, app: None });
                }
            }
            "add_get" | "add_post" | "add_put" | "add_delete" | "add_patch" | "add_head" | "add_options" => {
                if let (Some(path), Some(view)) = (args.first().and_then(const_str), args.get(1).or_else(|| keyword(call, "handler")).and_then(view_ref)) {
                    let method = last.trim_start_matches("add_").to_uppercase();
                    self.regs.push(Reg::Route { framework: "aiohttp", path: path.to_string(), methods: vec![method], view, line, text, app: app.clone() });
                }
            }
            "add_subapp" => {
                if let (Some(prefix), Some(child_expr)) = (args.first().and_then(const_str), args.get(1)) {
                    let parent = aiohttp_app_of(&callee);
                    let child = match child_expr.node_type.as_str() {
                        "Name" => fstr(child_expr, "id").map(|s| s.to_string()),
                        "Call" => dotted_name_of_func(child_expr).rsplit('.').next().map(|f| format!("{}()", f)),
                        _ => None,
                    };
                    if let Some(child) = child {
                        self.subapps.push((parent, prefix.to_string(), child));
                    }
                }
            }
            "add_routes" => {
                if let Some(table) = args.first().filter(|a| a.node_type == "Name").and_then(|a| fstr(a, "id")) {
                    self.add_routes.push((aiohttp_app_of(&callee), table.to_string()));
                }
            }
            "add_view" => {
                if let (Some(path), Some(view)) = (args.first().and_then(const_str), args.get(1).and_then(view_ref)) {
                    self.regs.push(Reg::Route { framework: "aiohttp", path: path.to_string(), methods: vec![], view, line, text, app: app.clone() });
                }
            }
            "get" | "post" | "put" | "delete" | "patch" | "head" | "options" | "view" | "route"
                if callee.starts_with("web.") || callee.starts_with("aiohttp.web.") =>
            {
                // web.get("/p", handler) / web.view("/p", Cls) / web.route("GET", "/p", handler)
                let (method, path, view_expr) = if last == "route" {
                    (args.first().and_then(const_str).map(|s| s.to_uppercase()), args.get(1).and_then(const_str), args.get(2))
                } else if last == "view" {
                    (None, args.first().and_then(const_str), args.get(1))
                } else {
                    (Some(last.to_uppercase()), args.first().and_then(const_str), args.get(1))
                };
                if let (Some(path), Some(view)) = (path, view_expr.and_then(view_ref)) {
                    let methods = method.filter(|m| m != "*").map(|m| vec![m]).unwrap_or_default();
                    self.regs.push(Reg::Route { framework: "aiohttp", path: path.to_string(), methods, view, line, text, app: app.clone() });
                }
            }
            "Route" | "WebSocketRoute" if args.len() >= 2 || keyword(call, "endpoint").is_some() => {
                if let (Some(path), Some(view)) = (args.first().and_then(const_str), args.get(1).or_else(|| keyword(call, "endpoint")).and_then(view_ref)) {
                    let methods = if methods_kw.is_empty() { vec!["GET".into()] } else { methods_kw };
                    self.regs.push(Reg::Route { framework: "starlette", path: join(path), methods, view, line, text, app: None });
                }
            }
            "register" if args.len() >= 2 => {
                let receiver = callee.rsplit_once('.').map(|(r, _)| r.to_string()).unwrap_or_default();
                let is_drf_router = self.objects.get(&receiver).map_or(false, |o| o.kind == ObjKind::DrfRouter) || receiver.to_lowercase().contains("router");
                if is_drf_router {
                    if let (Some(prefix), Some(view)) = (const_str(&args[0]), view_ref(&args[1])) {
                        self.regs.push(Reg::DrfRegister { router: receiver, prefix: prefix.to_string(), view, line });
                    }
                }
            }
            "path" | "re_path" | "url" if args.len() >= 2 => {
                let django_urls = self.imports.get(last).map_or(false, |f| f.contains("django")) || self.frameworks.contains("django");
                if !django_urls {
                    return;
                }
                let route = match const_str(&args[0]) {
                    Some(r) => r.to_string(),
                    None => return,
                };
                let regex = last != "path";
                let view_expr = &args[1];
                if view_expr.node_type == "Call" && dotted_name_of_func(view_expr).rsplit('.').next() == Some("include") {
                    let inc = children(view_expr, "args").first();
                    let include = match inc {
                        Some(a) if const_str(a).is_some() => Include::Module(const_str(a).unwrap_or("").to_string()),
                        Some(a) => match dotted_name(a) {
                            Some(d) => Include::Router(d.trim_end_matches(".urls").to_string()),
                            None => Include::Unresolved,
                        },
                        None => Include::Unresolved,
                    };
                    self.regs.push(Reg::Django { route, regex, view: None, include: Some(include), line, text });
                } else {
                    self.regs.push(Reg::Django { route, regex, view: view_ref(view_expr), include: None, line, text });
                }
            }
            _ => {}
        }
    }
}

/// The aiohttp application a registration call is made on: `api.router.add_get` and `api.add_routes`
/// both name `api`. Empty when the callee has no receiver.
fn aiohttp_app_of(callee: &str) -> String {
    let receiver = callee.rsplit_once('.').map(|(r, _)| r).unwrap_or("");
    receiver.strip_suffix(".router").unwrap_or(receiver).to_string()
}

impl ModuleFacts {
    /// URL prefix under which the aiohttp application `app` is mounted by `add_subapp` calls of this
    /// module (`""` when it is the root application or the mount is not visible in this module).
    pub fn app_prefix(&self, app: &str, depth: u8) -> String {
        if depth > 5 || app.is_empty() {
            return String::new();
        }
        for (parent, prefix, child) in &self.subapps {
            let via_factory = self.returns.iter().any(|(f, v)| v == app && *child == format!("{}()", f));
            if child == app || via_factory {
                let base = self.app_prefix(parent, depth + 1);
                return format!("{}{}", base.trim_end_matches('/'), format!("/{}", prefix.trim_matches('/')).trim_end_matches('/'));
            }
        }
        String::new()
    }
}

fn is_http_method(m: &str) -> bool {
    matches!(m.to_uppercase().as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "TRACE")
}

/// Dotted name of a call's callee (empty when the callee is not a plain dotted name).
fn dotted_name_of_func(call: &AstNode) -> String {
    child(call, "func").and_then(dotted_name).unwrap_or_default()
}

/// Parse a view expression: `views.ping`, `ping`, `Cls.as_view()`, `mod.Cls.as_view("x")`,
/// `login_required(views.ping)`, `csrf_exempt(Cls.as_view())`.
pub fn view_ref(expr: &AstNode) -> Option<ViewRef> {
    match expr.node_type.as_str() {
        "Name" | "Attribute" => {
            let d = dotted_name(expr)?;
            let (module, name) = match d.rsplit_once('.') {
                Some((m, n)) => (Some(m.to_string()), n.to_string()),
                None => (None, d),
            };
            Some(ViewRef { module, name, as_view: false })
        }
        "Call" => {
            let callee = dotted_name_of_func(expr);
            if let Some(base) = callee.strip_suffix(".as_view") {
                let (module, name) = match base.rsplit_once('.') {
                    Some((m, n)) => (Some(m.to_string()), n.to_string()),
                    None => (None, base.to_string()),
                };
                return Some(ViewRef { module, name, as_view: true });
            }
            // decorator-style wrappers: first positional argument is the real view
            let first = children(expr, "args").first()?;
            let mut v = view_ref(first)?;
            if v.name.is_empty() {
                v.name = String::new();
            }
            Some(v)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Project route table
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    Func { file: usize, func: usize },
    Class { file: usize, class: usize },
}

#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub framework: &'static str,
    pub path: String,
    pub methods: Vec<String>,
    pub target: Target,
    /// Evidence shown to the user (`urls.py:12: path("ping/", views.ping)`).
    pub via: String,
    /// DRF viewset registration (path is the collection prefix).
    pub viewset: bool,
    /// Where the registration lives (file index, line) - used for deterministic ordering.
    pub origin: (usize, u32),
    /// Authentication hints contributed by the registration (router-level dependencies).
    pub dependencies: Vec<String>,
}

#[derive(Debug, Default)]
pub struct RouteTable {
    pub entries: Vec<RouteEntry>,
}

impl RouteTable {
    pub fn for_target(&self, t: Target) -> Vec<&RouteEntry> {
        self.entries.iter().filter(|e| e.target == t).collect()
    }
}

/// A module can only register routes with one of these frameworks if it mentions it (imports are
/// the only way to reach `Flask`, `FastAPI`, `path()`, `web.get`, ...).
const FRAMEWORK_MARKERS: [&str; 6] = ["flask", "fastapi", "starlette", "django", "rest_framework", "aiohttp"];

pub(crate) fn file_is_framework_related(content: &str) -> bool {
    FRAMEWORK_MARKERS.iter().any(|m| content.contains(m))
}

fn join_url(prefix: &str, path: &str) -> String {
    let p = prefix.trim_end_matches('/');
    let rest = path.trim_start_matches('/');
    if p.is_empty() {
        format!("/{}", rest)
    } else if rest.is_empty() {
        p.to_string()
    } else {
        format!("{}/{}", p, rest)
    }
}

/// Strip regex anchors from a Django `re_path`.
fn clean_regex_route(r: &str) -> String {
    r.trim_start_matches('^').trim_end_matches('$').to_string()
}

pub(crate) fn module_candidates(sem: &SemIndex, module: &str, from_file: usize) -> Vec<usize> {
    // module: "pkg.views", ".views", "..pkg.views", "views"
    let dots = module.chars().take_while(|c| *c == '.').count();
    let bare = module.trim_start_matches('.');
    if bare.is_empty() {
        return Vec::new();
    }
    let as_path = bare.replace('.', "/");
    let suffix_py = format!("/{}.py", as_path);
    let suffix_init = format!("/{}/__init__.py", as_path);
    let mut found: Vec<usize> = Vec::new();
    for (i, f) in sem.files.iter().enumerate() {
        let p = f.file_path.replace('\\', "/");
        let norm = format!("/{}", p.trim_start_matches('/'));
        if norm.ends_with(&suffix_py) || norm.ends_with(&suffix_init) {
            found.push(i);
        }
    }
    if found.len() > 1 {
        // prefer the candidate closest to the importing file (same directory / relative import)
        let from_dir = sem.files[from_file].file_path.replace('\\', "/");
        let from_dir = from_dir.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
        let pref: Vec<usize> = found
            .iter()
            .copied()
            .filter(|i| {
                let p = sem.files[*i].file_path.replace('\\', "/");
                let dir = p.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
                if dots > 0 { dir == from_dir } else { p.starts_with(&from_dir) || from_dir.starts_with(&dir) }
            })
            .collect();
        if !pref.is_empty() {
            found = pref;
        }
        found.sort();
    }
    found
}

/// The one method called `name` defined in `file` (a handler registered as a bound method).
fn bound_method(sem: &SemIndex, file: usize, name: &str) -> Option<Target> {
    let idx = sem.index(file);
    let mut found: Option<usize> = None;
    for (i, f) in idx.funcs.iter().enumerate() {
        if f.class.is_some() && f.parent.is_none() && f.name == name {
            if found.is_some() {
                return None; // ambiguous
            }
            found = Some(i);
        }
    }
    found.map(|func| Target::Func { file, func })
}

fn find_top_level(sem: &SemIndex, file: usize, name: &str) -> Option<Target> {
    let idx = sem.index(file);
    if let Some(i) = idx.classes.iter().position(|c| c.qualname == name) {
        return Some(Target::Class { file, class: i });
    }
    if let Some(i) = idx.funcs.iter().position(|f| f.qualname == name) {
        return Some(Target::Func { file, func: i });
    }
    None
}

/// Resolve a view reference written in `reg_file` to a function or class in the project.
pub fn resolve_view(sem: &SemIndex, reg_file: usize, facts: &ModuleFacts, v: &ViewRef) -> Option<Target> {
    match &v.module {
        Some(m) => {
            // alias of an imported module (`from . import django_views as views`, `import pkg.views as views`)
            let head = m.split('.').next().unwrap_or(m);
            let full = facts.imports.get(head).cloned().unwrap_or_else(|| head.to_string());
            let mut module = full;
            let rest: Vec<&str> = m.split('.').skip(1).collect();
            if !rest.is_empty() {
                module = format!("{}.{}", module.trim_end_matches('.'), rest.join("."));
            }
            let cands = module_candidates(sem, &module, reg_file);
            cands
                .iter()
                .find_map(|f| find_top_level(sem, *f, &v.name))
                // `self.handle` / `handlers.lookup` where the receiver is an instance, not a module
                .or_else(|| if facts.imports.contains_key(head) { None } else { bound_method(sem, reg_file, &v.name) })
        }
        None => {
            if let Some(t) = find_top_level(sem, reg_file, &v.name) {
                return Some(t);
            }
            let full = facts.imports.get(&v.name)?.clone();
            let (module, name) = full.rsplit_once('.')?;
            let module = if module.is_empty() { "." } else { module };
            let cands = module_candidates(sem, module, reg_file);
            cands.iter().find_map(|f| find_top_level(sem, *f, name))
        }
    }
}

fn build_route_table(sem: &SemIndex) -> RouteTable {
    let mut table = RouteTable::default();
    let related: Vec<usize> = sem
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| f.ast.is_some() && file_is_framework_related(&f.content))
        .map(|(i, _)| i)
        .collect();
    let facts = |fi: usize| -> &ModuleFacts { sem.index(fi).facts() };

    // ---- Django urlconf (with include() prefixes) ---------------------------------------------
    let django_files: Vec<usize> = related
        .iter()
        .copied()
        .filter(|fi| facts(*fi).regs.iter().any(|r| matches!(r, Reg::Django { .. })))
        .collect();
    // roots first: files that no other urlconf includes
    let mut included_files: HashSet<usize> = HashSet::new();
    for &fi in &django_files {
        for r in &facts(fi).regs {
            if let Reg::Django { include: Some(Include::Module(m)), .. } = r {
                for c in module_candidates(sem, m, fi) {
                    included_files.insert(c);
                }
            }
        }
    }
    // mounts[file] = url prefixes under which the urlconf is reachable
    let mut mounts: HashMap<usize, Vec<String>> = HashMap::new();
    for &fi in &django_files {
        if !included_files.contains(&fi) {
            mounts.entry(fi).or_default().push(String::new());
        }
    }
    // propagate prefixes through include("module") (bounded depth, cycles cannot loop forever)
    for _ in 0..6 {
        let snapshot: Vec<(usize, Vec<String>)> = {
            let mut v: Vec<(usize, Vec<String>)> = mounts.iter().map(|(k, v)| (*k, v.clone())).collect();
            v.sort();
            v
        };
        for (fi, prefixes) in snapshot {
            for r in &facts(fi).regs {
                if let Reg::Django { route, regex, include: Some(Include::Module(m)), .. } = r {
                    let seg = if *regex { clean_regex_route(route) } else { route.clone() };
                    for c in module_candidates(sem, m, fi) {
                        let e = mounts.entry(c).or_default();
                        for p in &prefixes {
                            let np = format!("{}{}", p, seg);
                            if !e.contains(&np) && e.len() < 16 {
                                e.push(np);
                            }
                        }
                    }
                }
            }
        }
    }
    for &fi in &django_files {
        let prefixes = mounts.get(&fi).cloned().unwrap_or_else(|| vec![String::new()]);
        let f = facts(fi);
        // DRF routers included from this urlconf: router var -> prefixes
        let mut router_prefix: HashMap<String, Vec<String>> = HashMap::new();
        for r in &f.regs {
            if let Reg::Django { route, regex, include: Some(Include::Router(var)), .. } = r {
                let seg = if *regex { clean_regex_route(route) } else { route.clone() };
                for p in &prefixes {
                    router_prefix.entry(var.clone()).or_default().push(format!("{}{}", p, seg));
                }
            }
        }
        for r in &f.regs {
            match r {
                Reg::Django { route, regex, view: Some(v), include: None, line, text } => {
                    let seg = if *regex { clean_regex_route(route) } else { route.clone() };
                    if let Some(t) = resolve_view(sem, fi, f, v) {
                        for p in &prefixes {
                            table.entries.push(RouteEntry {
                                framework: "django",
                                path: join_url("", &format!("{}{}", p, seg)),
                                methods: vec![],
                                target: t,
                                via: format!("{}:{}: {}", short_path(sem, fi), line, text),
                                viewset: false,
                                origin: (fi, *line),
                                dependencies: vec![],
                            });
                        }
                    }
                }
                Reg::DrfRegister { router, prefix, view, line } => {
                    if let Some(t) = resolve_view(sem, fi, f, view) {
                        let bases = router_prefix.get(router).cloned().unwrap_or_else(|| vec![String::new()]);
                        for b in bases {
                            table.entries.push(RouteEntry {
                                framework: "drf",
                                path: join_url("", &format!("{}{}", b, prefix.trim_matches('/'))),
                                methods: vec![],
                                target: t,
                                via: format!("{}:{}: {}.register({:?}, {})", short_path(sem, fi), line, router, prefix, view.name),
                                viewset: true,
                                origin: (fi, *line),
                                dependencies: vec![],
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // ---- Flask / FastAPI / Starlette / aiohttp registrations ------------------------------------
    for &fi in &related {
        let f = facts(fi);
        for r in &f.regs {
            if let Reg::Route { framework, path, methods, view, line, text, app } = r {
                if let Some(t) = resolve_view(sem, fi, f, view) {
                    let prefix = app.as_deref().map(|a| f.app_prefix(a, 0)).unwrap_or_default();
                    table.entries.push(RouteEntry {
                        framework,
                        path: if prefix.is_empty() { path.clone() } else { join_url(&prefix, path) },
                        methods: methods.clone(),
                        target: t,
                        via: format!("{}:{}: {}", short_path(sem, fi), line, text),
                        viewset: false,
                        origin: (fi, *line),
                        dependencies: vec![],
                    });
                }
            }
        }
    }
    table.entries.sort_by(|a, b| (a.origin, &a.path).cmp(&(b.origin, &b.path)));
    table
}

fn short_path(sem: &SemIndex, file: usize) -> String {
    let p = sem.files[file].file_path.replace('\\', "/");
    p.rsplit('/').next().unwrap_or(&p).to_string()
}

pub fn route_table<'s>(sem: &'s SemIndex) -> &'s RouteTable {
    sem.routes.get_or_init(|| build_route_table(sem))
}

// ---------------------------------------------------------------------------------------------
// Handler inference
// ---------------------------------------------------------------------------------------------

const ROUTE_ATTRS: [&str; 16] = [
    "route", "get", "post", "put", "delete", "patch", "head", "options", "trace", "websocket", "api_route", "view",
    "websocket_route", "on_event", "task", "action",
];

const HTTP_VERBS: [&str; 8] = ["get", "post", "put", "patch", "delete", "head", "options", "trace"];

const VIEWSET_ACTIONS: [(&str, &str, &str); 6] = [
    ("list", "GET", ""),
    ("create", "POST", ""),
    ("retrieve", "GET", "{pk}"),
    ("update", "PUT", "{pk}"),
    ("partial_update", "PATCH", "{pk}"),
    ("destroy", "DELETE", "{pk}"),
];

/// Names of URL variables in a route template (`<int:uid>`, `{id}`, `{p:path}`, `(?P<slug>..)`).
pub fn path_params(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let bytes: Vec<char> = path.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            '<' => {
                // django/flask converter `<int:uid>` or `<uid>`; regex group `(?P<name>`
                if let Some(end) = bytes[i + 1..].iter().position(|c| *c == '>') {
                    let inner: String = bytes[i + 1..i + 1 + end].iter().collect();
                    let name = inner.rsplit(':').next().unwrap_or(&inner).trim_start_matches("?P<").to_string();
                    let name = name.trim_start_matches('<').to_string();
                    if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                        out.push(name);
                    }
                    i += end + 2;
                    continue;
                }
            }
            '{' => {
                if let Some(end) = bytes[i + 1..].iter().position(|c| *c == '}') {
                    let inner: String = bytes[i + 1..i + 1 + end].iter().collect();
                    let name = inner.split(':').next().unwrap_or(&inner).to_string();
                    if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                        out.push(name);
                    }
                    i += end + 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let mut seen = HashSet::new();
    out.retain(|n| seen.insert(n.clone()));
    out
}

/// URL variables of a route template with the constraint written for them: `(name, spec)` where `spec`
/// is the converter (`int`, `slug`, `path`, `uuid`, empty for the default string) or the regular
/// expression (`\d+`, `[a-z\-]+`) of the variable.
pub fn path_param_specs(path: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = path.chars().collect();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    // text between `open` (exclusive) and its matching `close`, honouring nesting; returns the end index
    let grab = |from: usize, open: char, close: char| -> Option<(String, usize)> {
        let mut depth = 1;
        let mut j = from;
        while j < chars.len() {
            if chars[j] == open {
                depth += 1;
            } else if chars[j] == close {
                depth -= 1;
                if depth == 0 {
                    return Some((chars[from..j].iter().collect(), j));
                }
            }
            j += 1;
        }
        None
    };
    while i < chars.len() {
        if chars[i] == '(' && chars.get(i + 1) == Some(&'?') && chars.get(i + 2) == Some(&'P') && chars.get(i + 3) == Some(&'<') {
            // regex group `(?P<name>regex)`
            if let Some(gt) = chars[i + 4..].iter().position(|c| *c == '>') {
                let name: String = chars[i + 4..i + 4 + gt].iter().collect();
                if let Some((spec, end)) = grab(i + 5 + gt, '(', ')') {
                    out.push((name, spec));
                    i = end + 1;
                    continue;
                }
            }
        } else if chars[i] == '<' {
            // `<int:uid>`, `<int(min=1):uid>`, `<uid>`
            if let Some((inner, end)) = grab(i + 1, '<', '>') {
                let (conv, name) = match inner.split_once(':') {
                    Some((c, n)) => (c.split('(').next().unwrap_or(c).trim().to_string(), n.trim().to_string()),
                    None => (String::new(), inner.trim().to_string()),
                };
                if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    out.push((name, conv));
                }
                i = end + 1;
                continue;
            }
        } else if chars[i] == '{' {
            // `{id}`, `{id:int}`, `{id:\d{1,3}}`
            if let Some((inner, end)) = grab(i + 1, '{', '}') {
                let (name, spec) = match inner.split_once(':') {
                    Some((n, sp)) => (n.trim().to_string(), sp.trim().to_string()),
                    None => (inner.trim().to_string(), String::new()),
                };
                if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    out.push((name, spec));
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// A URL-variable constraint that only admits digits, letters, `_` and `-`: such a value cannot carry a
/// shell, SQL, path or URL payload (no quote, space, separator or dot), so it is not attacker input.
pub fn spec_is_inert(spec: &str) -> bool {
    let spec = spec.trim();
    if matches!(spec, "int" | "uuid" | "slug" | "float" | "number" | "integer") {
        return true;
    }
    // converters that admit any text (`str` is Django's/Flask's default, `path` also admits `/`)
    if spec.is_empty() || matches!(spec, "str" | "string" | "path" | "any") {
        return false;
    }
    // regex: a sequence of atoms (`\d`, `\w`, a safe literal, a safe character class), each with an
    // optional quantifier
    let c: Vec<char> = spec.chars().collect();
    let mut i = 0;
    let safe = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-';
    let mut atoms = 0;
    while i < c.len() {
        match c[i] {
            '\\' => {
                match c.get(i + 1) {
                    Some('d') | Some('w') | Some('-') => i += 2,
                    _ => return false,
                }
            }
            '[' => {
                let end = match c[i + 1..].iter().position(|x| *x == ']') {
                    Some(p) => i + 1 + p,
                    None => return false,
                };
                let body = &c[i + 1..end];
                if body.is_empty() || body[0] == '^' {
                    return false;
                }
                let mut k = 0;
                while k < body.len() {
                    if body[k] == '\\' {
                        match body.get(k + 1) {
                            Some('d') | Some('w') | Some('-') => k += 2,
                            _ => return false,
                        }
                    } else if safe(body[k]) {
                        k += 1;
                    } else {
                        return false;
                    }
                }
                i = end + 1;
            }
            ch if safe(ch) => i += 1,
            _ => return false,
        }
        atoms += 1;
        // quantifier
        match c.get(i) {
            Some('+') | Some('*') | Some('?') => i += 1,
            Some('{') => match c[i..].iter().position(|x| *x == '}') {
                Some(p) if c[i + 1..i + p].iter().all(|x| x.is_ascii_digit() || *x == ',') => i += p + 1,
                _ => return false,
            },
            _ => {}
        }
    }
    atoms > 0
}

struct DecoratorRoute {
    framework: &'static str,
    path: Option<String>,
    methods: Vec<String>,
    text: String,
    object: String,
    extra_dependencies: Vec<String>,
}

fn is_router_like(name: &str) -> bool {
    let l = name.to_lowercase();
    ["app", "bp", "blueprint", "router", "routes", "api", "web", "server", "rest", "ns", "bot"].iter().any(|k| l.contains(k))
}

fn decorator_route(file: &FileIndex, facts: &ModuleFacts, dec: &AstNode) -> Option<DecoratorRoute> {
    let (call, func_expr) = if dec.node_type == "Call" {
        (Some(dec), child(dec, "func")?)
    } else {
        (None, dec)
    };
    if func_expr.node_type != "Attribute" {
        return None;
    }
    let attr = fstr(func_expr, "attr")?;
    if !ROUTE_ATTRS.contains(&attr) {
        return None;
    }
    let object = dotted_name(child(func_expr, "value")?)?;
    let obj = facts.objects.get(&object);
    let known = obj.is_some();
    let framework_hint = !facts.frameworks.is_empty() && facts.frameworks.iter().any(|f| matches!(*f, "flask" | "fastapi" | "starlette" | "aiohttp"));
    if !(known || (framework_hint && is_router_like(&object))) {
        return None;
    }
    if matches!(attr, "on_event" | "task" | "action") {
        return None;
    }
    let framework: &'static str = match obj.map(|o| o.kind) {
        Some(ObjKind::FlaskApp) | Some(ObjKind::FlaskBlueprint) => "flask",
        Some(ObjKind::FastApi) | Some(ObjKind::ApiRouter) => "fastapi",
        Some(ObjKind::Starlette) => "starlette",
        Some(ObjKind::AiohttpRoutes) | Some(ObjKind::AiohttpApp) => "aiohttp",
        _ => {
            if facts.frameworks.contains("aiohttp") {
                "aiohttp"
            } else if facts.frameworks.contains("fastapi") {
                "fastapi"
            } else if facts.frameworks.contains("starlette") {
                "starlette"
            } else {
                "flask"
            }
        }
    };
    let args: &[AstNode] = call.map(|c| children(c, "args")).unwrap_or(&[]);
    let path: Option<String>;
    let mut methods: Vec<String> = Vec::new();
    if framework == "aiohttp" && attr == "route" {
        // routes.route("POST", "/p")
        methods = args.first().and_then(const_str).map(|m| vec![m.to_uppercase()]).unwrap_or_default();
        path = args.get(1).and_then(const_str).map(|s| s.to_string());
    } else {
        path = args
            .first()
            .and_then(const_str)
            .or_else(|| call.and_then(|c| keyword(c, "path").or_else(|| keyword(c, "rule")).and_then(const_str)))
            .map(|s| s.to_string());
    }
    if methods.is_empty() {
        match attr {
            "route" | "api_route" => {
                if let Some(c) = call {
                    methods = keyword(c, "methods").map(str_list).unwrap_or_default();
                }
                if methods.is_empty() && framework == "flask" && attr == "route" {
                    methods = vec!["GET".into()];
                }
            }
            "view" | "websocket" | "websocket_route" => {}
            v if HTTP_VERBS.contains(&v) => methods = vec![v.to_uppercase()],
            _ => {}
        }
    }
    let extra_dependencies: Vec<String> = call
        .and_then(|c| keyword(c, "dependencies"))
        .map(|d| children(d, "elts").iter().map(|e| file.text(e).to_string()).collect())
        .unwrap_or_default();
    Some(DecoratorRoute { framework, path, methods, text: super::spans::bounded(file.text(dec)), object, extra_dependencies })
}

/// Is the parameter annotated with a scalar type FastAPI coerces to a number/date/uuid (`int`,
/// `Optional[float]`, `UUID`, ...)?
fn annotation_is_scalar(arg: &AstNode) -> bool {
    let ann = match child(arg, "annotation") {
        Some(a) => a,
        None => return false,
    };
    let name = match ann.node_type.as_str() {
        "Name" | "Attribute" => dotted_name(ann),
        "Subscript" => child(ann, "slice").and_then(dotted_name),
        _ => None,
    };
    name.map_or(false, |n| {
        matches!(n.rsplit('.').next().unwrap_or(""), "int" | "float" | "bool" | "Decimal" | "UUID" | "date" | "datetime" | "time")
    })
}

fn is_request_annotation(file: &FileIndex, arg: &AstNode) -> bool {
    child(arg, "annotation").map_or(false, |a| {
        let t = file.text(a);
        t.ends_with("Request") || t.ends_with("HttpRequest") || t.contains("Request]") || t == "Request"
    })
}

/// Name of the parameter that holds the request object, if any.
fn find_request_param(file: &FileIndex, func: &FuncInfo) -> Option<String> {
    let params = function_params(func.node);
    for (n, a) in &params {
        if is_request_annotation(file, a) {
            return Some(n.to_string());
        }
    }
    for (n, _) in &params {
        if matches!(*n, "request" | "req") {
            return Some(n.to_string());
        }
    }
    None
}

const AUTH_MARKERS: [&str; 14] = [
    "login_required", "jwt_required", "auth_required", "requires_auth", "require_auth", "token_required", "permission_required",
    "user_passes_test", "staff_member_required", "superuser_required", "roles_required", "role_required", "roles_accepted",
    "authenticated",
];

fn auth_marker_in(text: &str) -> Option<bool> {
    let l = text.to_lowercase();
    if l.contains("login_not_required") || l.contains("allowany") || l.contains("allow_any") || l.contains("public_endpoint") {
        return Some(false);
    }
    if l.contains("optional") {
        return None;
    }
    if AUTH_MARKERS.iter().any(|m| l.contains(m)) || l.contains("admin_required") || l.contains("fresh_login") {
        return Some(true);
    }
    None
}

const FASTAPI_SECURITY_CLASSES: [&str; 10] = [
    "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "HTTPBearer", "HTTPBasic", "HTTPDigest", "APIKeyHeader",
    "APIKeyQuery", "APIKeyCookie", "OpenIdConnect", "SecurityScopes",
];

/// Does the `Depends(x)`/`Security(x)` target look like authentication, judging by the same-file
/// definition of `x` (or its name)?
fn dependency_is_auth(file: &FileIndex, facts: &ModuleFacts, dep_text: &str, depth: u8) -> bool {
    let inner = dep_text
        .trim()
        .trim_start_matches("Depends(")
        .trim_start_matches("Security(")
        .trim_end_matches(')')
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if inner.is_empty() {
        return false;
    }
    let lname = inner.to_lowercase();
    if ["current_user", "get_user", "authenticate", "verify_token", "verify_jwt", "require_auth", "require_user", "get_current", "auth", "token", "bearer", "api_key", "apikey", "oauth", "login", "credentials", "security"]
        .iter()
        .any(|m| lname.contains(m))
    {
        return true;
    }
    if FASTAPI_SECURITY_CLASSES.iter().any(|c| inner.contains(c)) {
        return true;
    }
    // security scheme object defined in this module
    let base = inner.split('(').next().unwrap_or("");
    if facts.objects.contains_key(base) {
        return false;
    }
    if depth >= 3 {
        return false;
    }
    if let Some(root) = &file.file.ast {
        let mut hit = false;
        let mut def: Option<&AstNode> = None;
        walk(root, &mut |n| {
            if n.node_type == "Assign" {
                for t in children(n, "targets") {
                    if dotted_name(t).as_deref() == Some(base) {
                        if let Some(v) = child(n, "value") {
                            let ctor = dotted_name_of_func(v);
                            if FASTAPI_SECURITY_CLASSES.iter().any(|c| ctor.ends_with(c)) {
                                hit = true;
                            }
                        }
                    }
                }
            }
            if (n.node_type == "FunctionDef" || n.node_type == "AsyncFunctionDef") && fstr(n, "name") == Some(base) {
                def = Some(n);
            }
            true
        });
        if hit {
            return true;
        }
        if let Some(d) = def {
            for (_, pa) in function_params(d) {
                if let Some(def_expr) = param_default(d, fstr(pa, "arg").unwrap_or("")) {
                    let t = file.text(def_expr);
                    if (t.starts_with("Depends(") || t.starts_with("Security(")) && dependency_is_auth(file, facts, t, depth + 1) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// Permission classes (`IsAuthenticated`, `AllowAny`, ...) -> (required, mechanism text).
fn drf_permissions(file: &FileIndex, list: &AstNode, auth: &mut AuthInfo, methods: &[String]) {
    let mut any_allow = false;
    let mut any_require = false;
    let mut any_custom = false;
    for e in children(list, "elts") {
        let t = file.text(e).to_string();
        let name = dotted_name(e).unwrap_or_else(|| t.clone());
        let last = name.rsplit('.').next().unwrap_or(&name).to_string();
        push_unique(&mut auth.mechanisms, format!("permission_classes:{}", last));
        match last.as_str() {
            "AllowAny" => any_allow = true,
            "IsAuthenticated" | "IsAdminUser" | "DjangoModelPermissions" | "DjangoObjectPermissions" | "TokenHasScope" | "TokenHasReadWriteScope" => any_require = true,
            "IsAuthenticatedOrReadOnly" | "DjangoModelPermissionsOrAnonReadOnly" => {
                // authentication is demanded only for unsafe methods
                let unsafe_methods = methods.is_empty() || methods.iter().any(|m| !matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS"));
                if unsafe_methods {
                    any_require = true;
                }
            }
            _ => any_custom = true,
        }
    }
    if any_require {
        auth.required = Some(true);
    } else if any_allow && !any_custom {
        auth.required = Some(false);
    }
}

fn class_attr<'a>(class: &'a AstNode, name: &str) -> Option<&'a AstNode> {
    for stmt in children(class, "body") {
        if stmt.node_type == "Assign" {
            for t in children(stmt, "targets") {
                if dotted_name(t).as_deref() == Some(name) {
                    return child(stmt, "value");
                }
            }
        }
        if stmt.node_type == "AnnAssign" {
            if let Some(t) = child(stmt, "target") {
                if dotted_name(t).as_deref() == Some(name) {
                    return child(stmt, "value");
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct ReadInput {
    name: String,
    location: &'static str,
    required: Option<bool>,
    default: Option<String>,
    pos: (isize, isize),
}

/// Request inputs read by the handler body: `request.args.get("x", "d")`, `request.form["y"]`,
/// aliases (`form = await request.post(); form.get("z")`), headers, cookies, files, ...
fn collect_reads(func: &FuncInfo, request_names: &HashSet<String>) -> Vec<ReadInput> {
    let mut reads: Vec<ReadInput> = Vec::new();
    let is_req = |n: &str| request_names.contains(n);
    let request_like = |n: &str| request_names.contains(n);
    // pass 1: aliases `x = <request access without key>`
    let mut aliases: HashMap<String, &'static str> = HashMap::new();
    walk(func.node, &mut |n| {
        if n.node_type == "Assign" {
            if let (Some(v), Some(t)) = (child(n, "value"), children(n, "targets").first()) {
                if let Some(target) = dotted_name(t) {
                    let acc = access_of(v);
                    let base_ok = acc.components.first().map_or(false, |b| is_req(b) || (b == "self" && acc.components.get(1).map(|s| s == "request").unwrap_or(false)));
                    if base_ok && acc.key.is_none() {
                        let cls = classify(v, &request_like);
                        if cls.kind != "http-any" && cls.kind != "unknown" {
                            aliases.insert(target, location_of_kind(cls.kind));
                        }
                    }
                }
            }
        }
        true
    });
    // pass 2: reads
    walk(func.node, &mut |n| {
        match n.node_type.as_str() {
            "Subscript" => {
                if let Some(key) = child(n, "slice").and_then(const_str) {
                    let acc = access_of(n);
                    let base = acc.components.first().cloned().unwrap_or_default();
                    let location = if let Some(l) = aliases.get(&base) {
                        if acc.components.len() == 1 { Some(*l) } else { None }
                    } else if is_req(&base) || (base == "self" && acc.components.get(1).map(|s| s == "request").unwrap_or(false)) {
                        let k = classify(n, &request_like).kind;
                        if k.starts_with("http-") { Some(location_of_kind(k)) } else { None }
                    } else {
                        None
                    };
                    if let Some(location) = location {
                        reads.push(ReadInput { name: key.to_string(), location, required: Some(true), default: None, pos: (n.lineno, n.col_offset) });
                    }
                }
            }
            "Call" => {
                let acc = access_of(n);
                let last = acc.components.last().map(|s| s.as_str()).unwrap_or("");
                if matches!(last, "get" | "getlist" | "getall" | "pop") {
                    if let Some(key) = &acc.key {
                        let base = acc.components.first().cloned().unwrap_or_default();
                        let location = if let Some(l) = aliases.get(&base) {
                            if acc.components.len() == 2 { Some(*l) } else { None }
                        } else if is_req(&base) || (base == "self" && acc.components.get(1).map(|s| s == "request").unwrap_or(false)) {
                            let k = classify(n, &request_like).kind;
                            // `request.get("x")` (aiohttp) is the app/request mapping, not an input
                            if k.starts_with("http-") && k != "http-any" { Some(location_of_kind(k)) } else { None }
                        } else {
                            None
                        };
                        if let Some(location) = location {
                            let args = children(n, "args");
                            let default = args.get(1).or_else(|| keyword(n, "default")).and_then(const_text);
                            reads.push(ReadInput { name: key.clone(), location, required: Some(false), default, pos: (n.lineno, n.col_offset) });
                        }
                    }
                }
            }
            _ => {}
        }
        true
    });
    reads.sort_by_key(|r| r.pos);
    reads
}

fn dedupe_inputs(inputs: Vec<InputInfo>) -> Vec<InputInfo> {
    let mut out: Vec<InputInfo> = Vec::new();
    for i in inputs {
        if let Some(existing) = out.iter_mut().find(|e| e.name == i.name && e.location == i.location) {
            if i.required == Some(true) {
                existing.required = Some(true);
            }
            if existing.default.is_none() {
                existing.default = i.default;
            }
        } else {
            out.push(i);
        }
    }
    out
}

fn fastapi_param(file: &FileIndex, func: &FuncInfo, name: &str, arg: &AstNode, path_names: &[String], models: &HashMap<String, Vec<InputInfo>>, inputs_json: &mut Vec<InputInfo>) -> Option<ParamInfo> {
    let annotation = child(arg, "annotation").map(|a| file.text(a).to_string()).unwrap_or_default();
    let default_node = param_default(func.node, name);
    let default_text = default_node.map(|d| file.text(d).to_string());
    let ann_base = annotation.trim_start_matches("Optional[").trim_end_matches(']').trim().to_string();
    // dependency / framework-injected parameters are not request inputs
    if let Some(dt) = &default_text {
        if dt.starts_with("Depends(") || dt.starts_with("Security(") {
            return None;
        }
    }
    if ann_base.ends_with("Request") || ann_base.ends_with("WebSocket") || ann_base.ends_with("Response") || ann_base.ends_with("BackgroundTasks") || ann_base.contains("SecurityScopes") {
        return None;
    }
    let ctor = default_node.filter(|d| d.node_type == "Call").map(dotted_name_of_func).unwrap_or_default();
    let ctor_last = ctor.rsplit('.').next().unwrap_or("").to_string();
    let mut kind: &'static str = match ctor_last.as_str() {
        "Query" => "http-query",
        "Path" => "http-path",
        "Header" => "http-header",
        "Cookie" => "http-cookie",
        "Form" => "http-form",
        "File" => "http-file",
        "Body" => "http-json",
        _ => "",
    };
    if kind.is_empty() {
        if ann_base.ends_with("UploadFile") || annotation.contains("UploadFile") {
            kind = "http-file";
        } else if path_names.iter().any(|p| p == name) {
            kind = "http-path";
        } else if models.contains_key(ann_base.as_str()) || ann_base == "dict" || ann_base.starts_with("Dict[") || ann_base.starts_with("List[") && models.contains_key(ann_base.trim_start_matches("List[").trim_end_matches(']')) {
            kind = "http-json";
        } else {
            kind = "http-query";
        }
    }
    // required/default
    let mut required: Option<bool> = Some(true);
    let mut default: Option<String> = None;
    if let Some(d) = default_node {
        if d.node_type == "Call" && !ctor_last.is_empty() && matches!(ctor_last.as_str(), "Query" | "Path" | "Header" | "Cookie" | "Form" | "File" | "Body") {
            let first = children(d, "args").first().or_else(|| keyword(d, "default"));
            match first {
                Some(f) if is_ellipsis(f) => required = Some(true),
                Some(f) => {
                    required = Some(false);
                    default = const_text(f);
                }
                None => required = Some(true),
            }
        } else if is_ellipsis(d) {
            required = Some(true);
        } else {
            required = Some(false);
            default = const_text(d);
        }
    }
    if kind == "http-path" {
        required = Some(true);
    }
    let wire = if kind == "http-header" {
        keyword(default_node.unwrap_or(arg), "alias").and_then(const_str).map(|s| s.to_string()).or_else(|| Some(name.replace('_', "-")))
    } else {
        default_node.and_then(|d| keyword(d, "alias")).and_then(const_str).map(|s| s.to_string())
    };
    let loc = location_of_kind(kind);
    if kind == "http-json" {
        if let Some(fields) = models.get(ann_base.as_str()).or_else(|| models.get(ann_base.trim_start_matches("List[").trim_end_matches(']'))) {
            inputs_json.extend(fields.iter().cloned());
        } else {
            inputs_json.push(InputInfo { name: name.to_string(), location: loc, required, default: default.clone() });
        }
    } else {
        inputs_json.push(InputInfo { name: wire.clone().unwrap_or_else(|| name.to_string()), location: loc, required, default: default.clone() });
    }
    Some(ParamInfo { kind, required, default, wire_name: wire })
}

/// Fields of the pydantic-style models (`class X(BaseModel)`) defined in the file.
fn pydantic_models(file: &FileIndex) -> HashMap<String, Vec<InputInfo>> {
    let mut out: HashMap<String, Vec<InputInfo>> = HashMap::new();
    for c in &file.classes {
        if !c.bases.iter().any(|b| b.ends_with("BaseModel") || b.ends_with("SQLModel") || b.ends_with("BaseSettings")) {
            continue;
        }
        let mut fields: Vec<InputInfo> = Vec::new();
        for stmt in children(c.node, "body") {
            if stmt.node_type == "AnnAssign" {
                if let Some(t) = child(stmt, "target").and_then(dotted_name) {
                    let ann = child(stmt, "annotation").map(|a| file.text(a)).unwrap_or("");
                    let default = child(stmt, "value");
                    let optional = ann.starts_with("Optional[") || ann.contains("| None") || ann.contains("None |");
                    let (required, dtext) = match default {
                        None => (Some(!optional), None),
                        Some(d) if d.node_type == "Call" && dotted_name_of_func(d).ends_with("Field") => {
                            let first = children(d, "args").first().or_else(|| keyword(d, "default"));
                            match first {
                                Some(f) if is_ellipsis(f) => (Some(true), None),
                                Some(f) => (Some(false), const_text(f)),
                                None => (Some(!optional), None),
                            }
                        }
                        Some(d) => (Some(false), const_text(d)),
                    };
                    fields.push(InputInfo { name: t, location: "json", required, default: dtext });
                }
            }
        }
        out.insert(c.name.to_string(), fields);
    }
    out
}

const DJANGO_VIEW_BASES: [&str; 14] = [
    "View", "TemplateView", "ListView", "DetailView", "CreateView", "UpdateView", "DeleteView", "FormView", "RedirectView",
    "ArchiveIndexView", "BaseDetailView", "BaseListView", "ProcessFormView", "TemplateResponseMixin",
];
const DRF_BASES: [&str; 16] = [
    "APIView", "ViewSet", "ModelViewSet", "ReadOnlyModelViewSet", "GenericViewSet", "GenericAPIView", "ListAPIView", "CreateAPIView",
    "RetrieveAPIView", "UpdateAPIView", "DestroyAPIView", "ListCreateAPIView", "RetrieveUpdateAPIView", "RetrieveDestroyAPIView",
    "RetrieveUpdateDestroyAPIView", "ViewSetMixin",
];

fn base_last(b: &str) -> &str {
    b.rsplit('.').next().unwrap_or(b)
}

fn class_framework(bases: &[String]) -> Option<&'static str> {
    if bases.iter().any(|b| DRF_BASES.contains(&base_last(b))) {
        return Some("drf");
    }
    if bases.iter().any(|b| base_last(b) == "MethodView") {
        return Some("flask");
    }
    if bases.iter().any(|b| base_last(b) == "HTTPEndpoint") {
        return Some("starlette");
    }
    if bases.iter().any(|b| b == "web.View" || b == "aiohttp.web.View" || b == "web.AbstractView") {
        return Some("aiohttp");
    }
    if bases.iter().any(|b| DJANGO_VIEW_BASES.contains(&base_last(b)) || base_last(b).ends_with("Mixin") && b.contains("auth") || base_last(b).ends_with("View")) {
        return Some("django");
    }
    None
}

fn drf_action_info(func: &FuncInfo) -> Option<(Vec<String>, Option<String>, bool)> {
    for d in children(func.node, "decorator_list") {
        if d.node_type == "Call" && dotted_name_of_func(d).rsplit('.').next() == Some("action") {
            let methods: Vec<String> = keyword(d, "methods").map(str_list).unwrap_or_default().into_iter().map(|m| m.to_uppercase()).collect();
            let url_path = keyword(d, "url_path").and_then(const_str).map(|s| s.to_string());
            let detail = keyword(d, "detail").map_or(true, |n| const_text(n).map_or(true, |t| t == "True"));
            return Some((if methods.is_empty() { vec!["GET".into()] } else { methods }, url_path, detail));
        }
    }
    None
}

/// The MCP server a module registers tools on but imports from another module of the project
/// (`from app.server import mcp` ... `@mcp.tool()`).
fn imported_mcp_server(sem: &SemIndex, file_idx: usize, facts: &ModuleFacts, object: &str) -> Option<ObjInfo> {
    let full = facts.imports.get(object)?;
    let (module, attr) = full.rsplit_once('.')?;
    module_candidates(sem, module, file_idx).into_iter().find_map(|other| {
        sem.index(other)
            .facts()
            .objects
            .get(attr)
            .filter(|o| matches!(o.kind, ObjKind::FastMcp | ObjKind::McpServer))
            .cloned()
    })
}

/// A parameter annotated with FastMCP's `Context` (`ctx: Context`, `ctx: Context[ServerSession, None]`): the
/// server injects it, a client never sends it.
fn is_mcp_context(arg: &AstNode) -> bool {
    let ann = match child(arg, "annotation") {
        Some(a) => a,
        None => return false,
    };
    let ann = if ann.node_type == "Subscript" { child(ann, "value").unwrap_or(ann) } else { ann };
    dotted_name(ann).map_or(false, |n| n.rsplit('.').next() == Some("Context"))
}

/// The entry of a function registered as an MCP tool: `@mcp.tool(...)` on a FastMCP server, `@server.call_tool()` on
/// the SDK's low-level server (the decorator's receiver is a server object the module creates or imports, see
/// [`ModuleFacts::mcp_server_kind`]). The client that calls the tool chooses every argument, so each parameter is
/// input, the `Context` FastMCP injects excepted; the low-level handler receives the tool's name and its arguments.
fn mcp_registration(sem: &SemIndex, file_idx: usize, func: &FuncInfo, dec: &AstNode) -> Option<EntryInfo> {
    if dec.node_type != "Call" {
        return None;
    }
    let file = sem.index(file_idx);
    let facts = file.facts();
    let target = child(dec, "func").filter(|f| f.node_type == "Attribute")?;
    let attr = fstr(target, "attr")?;
    if !matches!(attr, "tool" | "call_tool") {
        return None;
    }
    let object = dotted_name(child(target, "value")?)?;
    let obj = match facts.objects.get(&object) {
        Some(o) => o.clone(),
        None => imported_mcp_server(sem, file_idx, facts, &object)?,
    };
    let api = match (obj.kind, attr) {
        (ObjKind::FastMcp, "tool") => "fastmcp",
        (ObjKind::McpServer, "call_tool") => "lowlevel",
        _ => return None,
    };
    // `@mcp.tool()` names the tool after the function; `@mcp.tool("name")` / `@mcp.tool(name="name")` otherwise
    let tool = (api == "fastmcp").then(|| {
        children(dec, "args")
            .first()
            .and_then(const_str)
            .or_else(|| keyword(dec, "name").and_then(const_str))
            .map(|s| s.to_string())
            .unwrap_or_else(|| func.name.to_string())
    });
    let text = super::spans::bounded(file.text(dec));
    let mut info = EntryInfo::default();
    info.framework = Some("mcp");
    info.evidence.push(format!("decorator @{}", text));
    info.evidence.push(format!("{} server `{}`", if api == "fastmcp" { "FastMCP" } else { "MCP" }, object));
    info.route = Some(RouteInfo { path: tool.clone(), methods: Vec::new(), decorator: Some(text), handler: func.qualname.clone() });
    info.is_entry = true;
    info.strong = true;
    for (name, arg) in function_params(func.node) {
        if name == "self" || name == "cls" || (api == "fastmcp" && is_mcp_context(arg)) {
            continue;
        }
        let default = param_default(func.node, name).map(|d| super::spans::bounded(file.text(d)));
        let required = Some(default.is_none());
        info.params.insert(name.to_string(), ParamInfo { kind: "mcp", required, default: default.clone(), wire_name: None });
        info.inputs.push(InputInfo { name: name.to_string(), location: "json", required, default });
        // the server validates the arguments against the annotations: one typed as a number, a date or a UUID
        // cannot carry a payload (as a FastAPI parameter so typed)
        if !annotation_is_scalar(arg) {
            info.seed_params.push(name.to_string());
        }
    }
    info.mcp = Some(McpInfo { server: object, name: obj.name.clone(), tool, api });
    Some(info)
}

/// Infer the entry-point context of `func` (index `func_idx` in `file_idx`).
pub fn infer_entry(sem: &SemIndex, file_idx: usize, func_idx: usize) -> EntryInfo {
    let file = sem.index(file_idx);
    let func = &file.funcs[func_idx];
    let mut info = EntryInfo::default();
    let class = func.class.map(|c| &file.classes[c]);

    // Cheap pre-filter: scans of code that never mentions a web framework (libraries, scripts,
    // data pipelines) must not pay for route resolution, and neither must functions that are
    // plainly not handlers (no decorators, no class, no request in sight) when nothing else could
    // register them.
    let has_decorators = !children(func.node, "decorator_list").is_empty();
    if !has_decorators && func.class.is_none() && !sem.any_framework_file() {
        return info;
    }

    let facts = file.facts();

    // ---- MCP tool registrations ------------------------------------------------------------------
    if let Some(mcp) = children(func.node, "decorator_list").iter().find_map(|d| mcp_registration(sem, file_idx, func, d)) {
        return mcp;
    }

    // ---- the `_search` override of an Odoo model: its domain is the caller's (`sem::odoo`) ----------------------
    if let Some(odoo) = super::odoo::search_entry(sem, file_idx, func) {
        return odoo;
    }

    // ---- an Odoo controller route (`@http.route`): its arguments are the request's (`sem::odoo`) -----------------
    if has_decorators {
        if let Some(route) = super::odoo::route_entry(sem, file_idx, func) {
            return route;
        }
    }

    // ---- Socket.IO event handlers ------------------------------------------------------------------
    // Not an HTTP route: the handler's arguments arrive with an event over a Socket.IO connection, which the
    // application object of its module serves (Flask-SocketIO wraps the Flask app it is created with).
    if let Some(ev) = socket_event_of(func.node) {
        let flask_socketio = facts.imports.values().any(|m| m == "flask_socketio" || m.starts_with("flask_socketio."));
        info.framework = if facts.frameworks.len() == 1 {
            facts.frameworks.iter().next().copied()
        } else if flask_socketio || facts.frameworks.contains("flask") {
            Some("flask")
        } else {
            None
        };
        info.evidence.push(format!("socket.io event {:?}", ev.event));
        info.is_entry = true;
        info.socket = Some(ev);
        return info;
    }

    // ---- framework + route ---------------------------------------------------------------------
    let decorators: Vec<&AstNode> = children(func.node, "decorator_list").iter().collect();
    let mut deco_route: Option<DecoratorRoute> = None;
    for d in &decorators {
        if let Some(r) = decorator_route(file, facts, d) {
            deco_route = Some(r);
            break;
        }
    }
    let mut route: Option<RouteInfo> = None;
    let mut framework: Option<&'static str> = None;
    let mut route_deps: Vec<String> = Vec::new();
    // how the route was found (feeds `EntryInfo::strong`)
    let mut route_resolved = false;
    // every path a registered view is reachable under (a class registered several times)
    let mut all_route_paths: Vec<String> = Vec::new();
    let mut class_paths: Vec<String> = Vec::new();

    if let Some(r) = &deco_route {
        framework = Some(r.framework);
        info.evidence.push(format!("decorator @{}", r.text));
        let obj = facts.objects.get(&r.object);
        // blueprint / router prefixes
        let mut full = r.path.clone();
        if let Some(p) = &r.path {
            let mut prefix = String::new();
            match obj.map(|o| o.kind) {
                Some(ObjKind::FlaskBlueprint) => {
                    let reg_prefix = facts.regs.iter().find_map(|g| match g {
                        Reg::RegisterBlueprint { bp, prefix, .. } if *bp == r.object => Some(prefix.clone()),
                        _ => None,
                    });
                    let own = obj.and_then(|o| o.prefix.clone());
                    prefix = match reg_prefix {
                        Some(Some(p)) => p,
                        _ => own.unwrap_or_default(),
                    };
                }
                Some(ObjKind::AiohttpRoutes) => {
                    // `sub.add_routes(routes)` mounts the table; `app.add_subapp("/p", sub)` prefixes it
                    if let Some((app, _)) = facts.add_routes.iter().find(|(_, t)| *t == r.object) {
                        prefix = facts.app_prefix(app, 0);
                    }
                }
                Some(ObjKind::ApiRouter) => {
                    let inc = facts.regs.iter().find_map(|g| match g {
                        Reg::IncludeRouter { router, prefix, dependencies, .. } if *router == r.object => Some((prefix.clone(), dependencies.clone())),
                        _ => None,
                    });
                    let own = obj.and_then(|o| o.prefix.clone()).unwrap_or_default();
                    if let Some((ip, deps)) = inc {
                        prefix = format!("{}{}", ip.unwrap_or_default().trim_end_matches('/'), own);
                        route_deps.extend(deps);
                    } else {
                        prefix = own;
                    }
                    if let Some(o) = obj {
                        route_deps.extend(o.dependencies.iter().cloned());
                    }
                }
                _ => {}
            }
            let joined = if prefix.is_empty() {
                p.clone()
            } else {
                join_url(&prefix, p)
            };
            full = Some(joined);
        }
        route_deps.extend(r.extra_dependencies.iter().cloned());
        route = Some(RouteInfo { path: full, methods: r.methods.clone(), decorator: Some(r.text.clone()), handler: func.qualname.clone() });
        route_resolved = true;
    }

    // class-based handlers: aiohttp `@routes.view("/p")` on the class
    if route.is_none() {
        if let Some(c) = class {
            for d in children(c.node, "decorator_list") {
                if let Some(r) = decorator_route(file, facts, d) {
                    if HTTP_VERBS.contains(&func.name) {
                        framework = Some(r.framework);
                        info.evidence.push(format!("class decorator @{}", r.text));
                        route = Some(RouteInfo { path: r.path.clone(), methods: vec![func.name.to_uppercase()], decorator: Some(r.text.clone()), handler: func.qualname.clone() });
                        route_resolved = true;
                    }
                    break;
                }
            }
        }
    }

    // registration-based routes (urlconf, add_url_rule, Route(), router.add_get, ...)
    if route.is_none() {
        let table = route_table(sem);
        let mut candidates: Vec<(&RouteEntry, Option<String>, Vec<String>)> = Vec::new();
        if let Some(ci) = func.class {
            // a method of a class registered as a view
            let entries = table.for_target(Target::Class { file: file_idx, class: ci });
            // every path the class is reachable under, also for helper methods that are no handlers
            class_paths = entries.iter().map(|e| e.path.clone()).collect();
            for e in entries {
                if e.viewset {
                    // DRF router: derive the per-action path and verb
                    if let Some((m, url_path, detail)) = drf_action_info(func) {
                        let seg = url_path.unwrap_or_else(|| func.name.replace('_', "-"));
                        let path = if detail { format!("{}/{{pk}}/{}/", e.path.trim_end_matches('/'), seg) } else { format!("{}/{}/", e.path.trim_end_matches('/'), seg) };
                        candidates.push((e, Some(path), m));
                    } else if let Some((_, verb, suffix)) = VIEWSET_ACTIONS.iter().find(|(a, _, _)| *a == func.name) {
                        let path = if suffix.is_empty() { format!("{}/", e.path.trim_end_matches('/')) } else { format!("{}/{}/", e.path.trim_end_matches('/'), suffix) };
                        candidates.push((e, Some(path), vec![verb.to_string()]));
                    }
                } else if HTTP_VERBS.contains(&func.name) {
                    candidates.push((e, None, vec![func.name.to_uppercase()]));
                } else if func.name == "dispatch_request" && e.framework == "flask" {
                    // flask.views.View: `dispatch_request` serves every method of the registration
                    candidates.push((e, None, e.methods.clone()));
                }
            }
            // a bound method registered directly (`router.add_get("/p", self.handle)`)
            for e in table.for_target(Target::Func { file: file_idx, func: func_idx }) {
                candidates.push((e, None, e.methods.clone()));
            }
        } else if func.parent.is_none() {
            for e in table.for_target(Target::Func { file: file_idx, func: func_idx }) {
                candidates.push((e, None, e.methods.clone()));
            }
        }
        all_route_paths = candidates.iter().map(|(e, p, _)| p.clone().unwrap_or_else(|| e.path.clone())).collect();
        if all_route_paths.is_empty() {
            all_route_paths = class_paths.clone();
        }
        if let Some((e, path, methods)) = candidates.first() {
            route_resolved = true;
            framework = Some(e.framework);
            info.evidence.push(e.via.clone());
            route_deps.extend(e.dependencies.iter().cloned());
            route = Some(RouteInfo {
                path: Some(path.clone().unwrap_or_else(|| e.path.clone())),
                methods: methods.clone(),
                decorator: None,
                handler: func.qualname.clone(),
            });
        }
    }

    // ---- framework fallback (no route found) ----------------------------------------------------
    // `class PingView(View)` with `View` imported from `flask.views` is a Flask pluggable view, not a
    // Django one (the base-name heuristic cannot tell them apart)
    let class_fw = class.and_then(|c| class_framework(&c.bases)).map(|fw| {
        let from_flask = class.map_or(false, |c| {
            c.bases.iter().any(|b| facts.imports.get(b.split('.').next().unwrap_or("")).map_or(false, |full| full.starts_with("flask")))
        });
        if fw == "django" && from_flask { "flask" } else { fw }
    });
    if framework.is_none() {
        framework = class_fw;
        if let (Some(c), Some(_)) = (class, class_fw) {
            info.evidence.push(format!("class {}({})", c.name, c.bases.join(", ")));
        }
    }
    let dec_names: Vec<String> = decorators
        .iter()
        .map(|d| if d.node_type == "Call" { dotted_name_of_func(d) } else { dotted_name(d).unwrap_or_default() })
        .collect();
    if framework.is_none() {
        for dn in &dec_names {
            let last = dn.rsplit('.').next().unwrap_or("");
            let fw = match last {
                "api_view" => Some("drf"),
                "require_POST" | "require_GET" | "require_safe" | "require_http_methods" | "csrf_exempt" | "login_required" | "permission_required" | "csrf_protect" => Some("django"),
                _ => None,
            };
            if let Some(f) = fw {
                framework = Some(f);
                info.evidence.push(format!("decorator @{}", dn));
                break;
            }
        }
    }
    if framework.is_none() {
        // plain function view: first parameter named `request` in a module that imports django
        if facts.frameworks.contains("django") || facts.frameworks.contains("drf") {
            framework = Some(if facts.frameworks.contains("drf") && dec_names.iter().any(|d| d.ends_with("api_view")) { "drf" } else { "django" });
            info.evidence.push("django import".to_string());
        } else if facts.frameworks.len() == 1 {
            framework = facts.frameworks.iter().next().copied();
            info.evidence.push(format!("import {}", framework.unwrap_or("")));
        }
    }

    // Django/DRF decorator-declared methods
    let mut methods_from_decorators: Vec<String> = Vec::new();
    for d in &decorators {
        let name = if d.node_type == "Call" { dotted_name_of_func(d) } else { dotted_name(d).unwrap_or_default() };
        match name.rsplit('.').next().unwrap_or("") {
            "require_POST" => methods_from_decorators = vec!["POST".into()],
            "require_GET" => methods_from_decorators = vec!["GET".into()],
            "require_safe" => methods_from_decorators = vec!["GET".into(), "HEAD".into()],
            "require_http_methods" | "api_view" => {
                if let Some(a) = children(d, "args").first() {
                    methods_from_decorators = str_list(a).into_iter().map(|m| m.to_uppercase()).collect();
                } else if let Some(m) = keyword(d, "http_method_names").or_else(|| keyword(d, "methods")) {
                    methods_from_decorators = str_list(m).into_iter().map(|m| m.to_uppercase()).collect();
                } else if name.ends_with("api_view") {
                    methods_from_decorators = vec!["GET".into()];
                }
            }
            "action" => {
                if let Some((m, _, _)) = drf_action_info(func) {
                    methods_from_decorators = m;
                }
            }
            _ => {}
        }
    }
    if let Some(r) = route.as_mut() {
        if r.methods.is_empty() && !methods_from_decorators.is_empty() {
            r.methods = methods_from_decorators.clone();
        }
    } else if matches!(framework, Some("django") | Some("drf")) && (func.parent.is_none()) {
        // known framework, handler not mapped by a scanned urlconf: still report the handler
        if !methods_from_decorators.is_empty() || func.class.is_none() {
            route = Some(RouteInfo { path: None, methods: methods_from_decorators.clone(), decorator: None, handler: func.qualname.clone() });
        } else if HTTP_VERBS.contains(&func.name) {
            route = Some(RouteInfo { path: None, methods: vec![func.name.to_uppercase()], decorator: None, handler: func.qualname.clone() });
        }
    } else if framework.is_some() && class_fw.is_some() && HTTP_VERBS.contains(&func.name) {
        route = Some(RouteInfo { path: None, methods: vec![func.name.to_uppercase()], decorator: None, handler: func.qualname.clone() });
    }

    // DRF views are Django views registered through the urlconf: report the more specific name
    if framework == Some("django") && (class_fw == Some("drf") || dec_names.iter().any(|d| d.ends_with("api_view"))) {
        framework = Some("drf");
    }
    info.framework = framework;
    info.route = route;
    info.is_entry = info.route.is_some() || deco_route.is_some();
    if framework.is_none() {
        return info;
    }

    // ---- request parameter -----------------------------------------------------------------------
    info.request_param = find_request_param(file, func);
    let mut request_names: HashSet<String> = HashSet::new();
    if let Some(r) = &info.request_param {
        request_names.insert(r.clone());
    }
    if class.is_some() {
        request_names.insert("self.request".to_string());
    }
    // Flask's global `request` proxy
    request_names.insert("request".to_string());

    // ---- path params ------------------------------------------------------------------------------
    let path_names: Vec<String> = info.route.as_ref().and_then(|r| r.path.as_deref()).map(path_params).unwrap_or_default();
    let params = function_params(func.node);
    let mut inputs: Vec<InputInfo> = Vec::new();
    for p in &path_names {
        inputs.push(InputInfo { name: p.clone(), location: "path", required: Some(true), default: None });
    }

    // ---- parameters -------------------------------------------------------------------------------
    let fw = framework.unwrap_or("");
    let models = pydantic_models(file);
    // FastAPI also routes undecorated functions registered with `add_api_route`
    let decorated = deco_route.is_some() || info.route.is_some();
    let mut fastapi_inputs: Vec<InputInfo> = Vec::new();
    for (name, arg) in &params {
        if *name == "self" || *name == "cls" {
            continue;
        }
        if info.request_param.as_deref() == Some(*name) {
            continue;
        }
        match fw {
            "fastapi" | "starlette" if decorated => {
                if let Some(p) = fastapi_param(file, func, name, arg, &path_names, &models, &mut fastapi_inputs) {
                    info.params.insert(name.to_string(), p);
                }
            }
            "flask" => {
                // Flask passes URL variables only
                info.params.insert(name.to_string(), ParamInfo { kind: "http-path", required: Some(true), default: None, wire_name: None });
                if !path_names.iter().any(|p| p == name) {
                    inputs.push(InputInfo { name: name.to_string(), location: "path", required: Some(true), default: None });
                }
            }
            "django" | "drf" | "aiohttp" => {
                // positional URL kwargs after `request`
                if !matches!(*name, "args" | "kwargs") {
                    info.params.insert(name.to_string(), ParamInfo { kind: "http-path", required: Some(true), default: None, wire_name: None });
                    if !path_names.iter().any(|p| p == name) && func.class.is_none() || path_names.iter().any(|p| p == name) && !inputs.iter().any(|i| i.name == *name) {
                        inputs.push(InputInfo { name: name.to_string(), location: "path", required: Some(true), default: None });
                    }
                }
            }
            _ => {}
        }
    }
    inputs.extend(fastapi_inputs);

    // ---- handler strength and the parameters the taint engine seeds ---------------------------------
    let class_verb = class_fw.is_some()
        && (HTTP_VERBS.contains(&func.name)
            || (class_fw == Some("flask") && func.name == "dispatch_request")
            || VIEWSET_ACTIONS.iter().any(|(a, _, _)| *a == func.name)
            || drf_action_info(func).is_some());
    info.route_paths = all_route_paths.clone();
    if let Some(p) = info.route.as_ref().and_then(|r| r.path.clone()) {
        if !info.route_paths.contains(&p) {
            info.route_paths.push(p);
        }
    }
    info.strong = deco_route.is_some() || route_resolved || class_verb || !methods_from_decorators.is_empty();
    info.view_class = class.is_some() && class_fw.is_some();
    info.self_request = info.view_class && matches!(class_fw, Some("django") | Some("drf") | Some("aiohttp"));
    if info.strong {
        let path_known = info.route.as_ref().map_or(false, |r| r.path.is_some());
        for (name, _) in &params {
            let name: &str = name;
            if name == "self" || name == "cls" || info.request_param.as_deref() == Some(name) {
                continue;
            }
            // a variable constrained to digits/letters/`_`/`-` (`<int:pk>`, `(?P<id>\d+)`, `{id:int}`) or
            // annotated with a numeric type cannot carry a payload: it is not attacker input
            let numeric = params.iter().find(|(n, _)| *n == name).map_or(false, |(_, a)| annotation_is_scalar(a));
            let mut specs: Vec<String> = Vec::new();
            for rp in all_route_paths.iter().chain(info.route.as_ref().and_then(|r| r.path.as_ref())) {
                for (n, spec) in path_param_specs(rp) {
                    if n == name {
                        specs.push(spec);
                    }
                }
            }
            let inert = numeric || (!specs.is_empty() && specs.iter().all(|sp| spec_is_inert(sp)));
            // `**kwargs` collects the URL keywords: input unless every variable of every route is inert
            let kwargs_inert = name == "kwargs" && {
                let all: Vec<(String, String)> = all_route_paths
                    .iter()
                    .chain(info.route.as_ref().and_then(|r| r.path.as_ref()))
                    .flat_map(|rp| path_param_specs(rp))
                    .collect();
                !all.is_empty() && all.iter().all(|(_, sp)| spec_is_inert(sp))
            };
            let inert = inert || kwargs_inert;
            let seed = !inert && match fw {
                "fastapi" | "starlette" => info.params.contains_key(name),
                // Flask passes URL variables only
                "flask" => true,
                // URL variables: named by the route template, or - when no template is known - the
                // parameters without a default (those can only be filled from the URL); `**kwargs`
                // of a Django view collects the URL keyword arguments
                "django" | "drf" | "aiohttp" => match name {
                    "args" => false,
                    "kwargs" => fw != "aiohttp",
                    n => {
                        path_names.iter().any(|p| p == n)
                            || all_route_paths.iter().any(|rp| path_params(rp).iter().any(|p| p == n))
                            || (!path_known && param_default(func.node, n).is_none())
                    }
                },
                _ => false,
            };
            if seed {
                if name == "kwargs" {
                    info.params.insert(name.to_string(), ParamInfo { kind: "http-path", required: Some(false), default: None, wire_name: None });
                }
                info.seed_params.push(name.to_string());
            }
        }
    }

    // ---- reads inside the body ---------------------------------------------------------------------
    for r in collect_reads(func, &request_names) {
        inputs.push(InputInfo { name: r.name, location: r.location, required: r.required, default: r.default });
    }
    info.inputs = dedupe_inputs(inputs);

    // ---- authentication -------------------------------------------------------------------------------
    let mut auth = AuthInfo::default();
    let methods: Vec<String> = info.route.as_ref().map(|r| r.methods.clone()).unwrap_or_default();
    for d in &decorators {
        let text = super::spans::bounded(file.text(d));
        let name = if d.node_type == "Call" { dotted_name_of_func(d) } else { dotted_name(d).unwrap_or_default() };
        let last = name.rsplit('.').next().unwrap_or("").to_string();
        if last == "permission_classes" {
            if let Some(list) = children(d, "args").first() {
                drf_permissions(file, list, &mut auth, &methods);
                push_unique(&mut auth.evidence, format!("@{}", text));
            }
            continue;
        }
        if last == "authentication_classes" {
            push_unique(&mut auth.mechanisms, "authentication_classes".to_string());
            push_unique(&mut auth.evidence, format!("@{}", text));
            continue;
        }
        if let Some(req) = auth_marker_in(&name) {
            push_unique(&mut auth.mechanisms, last.clone());
            push_unique(&mut auth.evidence, format!("@{}", text));
            match (auth.required, req) {
                (_, false) => auth.required = Some(false),
                (None, true) => auth.required = Some(true),
                _ => {}
            }
        }
    }
    // class-level: mixins, permission_classes, class decorators
    if let Some(c) = class {
        for b in &c.bases {
            let l = base_last(b);
            if matches!(l, "LoginRequiredMixin" | "PermissionRequiredMixin" | "UserPassesTestMixin" | "AccessMixin") {
                push_unique(&mut auth.mechanisms, l.to_string());
                push_unique(&mut auth.evidence, format!("class {}({})", c.name, c.bases.join(", ")));
                if auth.required.is_none() {
                    auth.required = Some(true);
                }
            }
        }
        if let Some(list) = class_attr(c.node, "permission_classes") {
            if matches!(list.node_type.as_str(), "List" | "Tuple") {
                drf_permissions(file, list, &mut auth, &methods);
                push_unique(&mut auth.evidence, format!("permission_classes = {}", file.text(list)));
            }
        }
        if let Some(list) = class_attr(c.node, "authentication_classes") {
            push_unique(&mut auth.mechanisms, "authentication_classes".to_string());
            push_unique(&mut auth.evidence, format!("authentication_classes = {}", file.text(list)));
        }
        for d in children(c.node, "decorator_list") {
            let name = if d.node_type == "Call" { dotted_name_of_func(d) } else { dotted_name(d).unwrap_or_default() };
            if let Some(req) = auth_marker_in(&name) {
                push_unique(&mut auth.mechanisms, name.rsplit('.').next().unwrap_or("").to_string());
                push_unique(&mut auth.evidence, format!("@{}", file.text(d)));
                if req && auth.required.is_none() {
                    auth.required = Some(true);
                } else if !req {
                    auth.required = Some(false);
                }
            }
        }
        // Flask MethodView: `decorators = [login_required]`
        if let Some(list) = class_attr(c.node, "decorators") {
            for e in children(list, "elts") {
                let t = file.text(e).to_string();
                if auth_marker_in(&t) == Some(true) {
                    push_unique(&mut auth.mechanisms, t.clone());
                    push_unique(&mut auth.evidence, format!("decorators = {}", file.text(list)));
                    auth.required = Some(true);
                }
            }
        }
    }
    // FastAPI/Starlette: Depends()/Security() parameters and router-level dependencies
    if matches!(fw, "fastapi" | "starlette") {
        let mut dep_texts: Vec<String> = route_deps.clone();
        for (name, _) in &params {
            if let Some(d) = param_default(func.node, name) {
                let t = file.text(d);
                if t.starts_with("Depends(") || t.starts_with("Security(") {
                    dep_texts.push(t.to_string());
                }
            }
        }
        for t in dep_texts {
            if dependency_is_auth(file, facts, &t, 0) {
                push_unique(&mut auth.mechanisms, super::spans::bounded(&t));
                push_unique(&mut auth.evidence, super::spans::bounded(&t));
                if auth.required.is_none() {
                    auth.required = Some(true);
                }
            }
        }
    }
    info.auth = auth;
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    fn specs(path: &str) -> Vec<(String, String)> {
        path_param_specs(path)
    }

    #[test]
    fn route_template_variables_carry_their_constraint() {
        assert_eq!(specs("/items/<int:pk>/x/<name>/"), vec![("pk".into(), "int".into()), ("name".into(), "".into())]);
        assert_eq!(specs("/f/<int(min=1):n>"), vec![("n".into(), "int".into())]);
        assert_eq!(specs("/res/{rid}/{n:\\d{1,3}}/{p:path}"), vec![("rid".into(), "".into()), ("n".into(), "\\d{1,3}".into()), ("p".into(), "path".into())]);
        assert_eq!(specs("/a/(?P<id>\\d+)/(?P<w>[a-z\\-]+)/(?P<v>[^/]+)/"), vec![("id".into(), "\\d+".into()), ("w".into(), "[a-z\\-]+".into()), ("v".into(), "[^/]+".into())]);
        // nested groups inside a regex variable do not end it early
        assert_eq!(specs("/(?P<x>(a|b)+)/"), vec![("x".into(), "(a|b)+".into())]);
        assert!(specs("/plain/path/").is_empty());
    }

    #[test]
    fn mcp_servers_are_recognised_through_the_module_imports() {
        let mut facts = ModuleFacts::default();
        for (alias, full) in [
            ("FastMCP", "mcp.server.fastmcp.FastMCP"),
            ("fastmcp", "fastmcp"),
            ("Server", "mcp.server.lowlevel.Server"),
            ("mcp", "mcp"),
            ("HTTPServer", "http.server.HTTPServer"),
            ("Local", ".server.FastMCP"),
        ] {
            facts.imports.insert(alias.to_string(), full.to_string());
        }
        assert_eq!(facts.mcp_server_kind("FastMCP"), Some(ObjKind::FastMcp));
        assert_eq!(facts.mcp_server_kind("fastmcp.FastMCP"), Some(ObjKind::FastMcp));
        assert_eq!(facts.mcp_server_kind("Server"), Some(ObjKind::McpServer));
        assert_eq!(facts.mcp_server_kind("mcp.server.Server"), Some(ObjKind::McpServer));
        // a class of the same name anywhere else, or one never imported, is not an MCP server
        assert_eq!(facts.mcp_server_kind("HTTPServer"), None);
        assert_eq!(facts.mcp_server_kind("Local"), None);
        assert_eq!(facts.mcp_server_kind("Unknown"), None);
    }

    #[test]
    fn only_alphabets_that_cannot_carry_a_payload_are_inert() {
        for inert in ["int", "uuid", "slug", "float", "\\d+", "[0-9]+", "\\d{1,5}", "[a-z\\-]+", "[\\w-]+", "[-\\w]+", "\\w+", "[a-zA-Z0-9_-]+", "abc"] {
            assert!(spec_is_inert(inert), "{} should be inert", inert);
        }
        for risky in ["", "str", "string", "path", "any", "[^/]+", ".+", "[\\w.-]+", "[a-z/]+", "\\S+", "(a|b)+", "[^a-z]+", "[a-z", "\\d+\\."] {
            assert!(!spec_is_inert(risky), "{:?} must not be inert", risky);
        }
    }

    fn node(ty: &str, fields: Vec<(&str, serde_json::Value)>, kids: Vec<(&str, Vec<AstNode>)>) -> AstNode {
        AstNode {
            node_type: ty.into(),
            lineno: 1,
            col_offset: 0,
            end_lineno: 1,
            end_col_offset: 1,
            children: kids.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            fields: fields.into_iter().map(|(k, v)| (k.to_string(), Some(v))).collect(),
        }
    }

    fn handler(name: &str, decorator: AstNode) -> AstNode {
        node("FunctionDef", vec![("name", serde_json::json!(name))], vec![("decorator_list", vec![decorator])])
    }

    fn on(receiver: &str, attr: &str, event: Option<&str>, namespace: Option<&str>) -> AstNode {
        let target = node("Attribute", vec![("attr", serde_json::json!(attr))],
                          vec![("value", vec![node("Name", vec![("id", serde_json::json!(receiver))], vec![])])]);
        let mut kids = vec![("func", vec![target])];
        if let Some(e) = event {
            kids.push(("args", vec![node("Constant", vec![("value", serde_json::json!(e))], vec![])]));
        }
        if let Some(ns) = namespace {
            let value = node("Constant", vec![("value", serde_json::json!(ns))], vec![]);
            kids.push(("keywords", vec![node("keyword", vec![("arg", serde_json::json!("namespace"))], vec![("value", vec![value])])]));
        }
        node("Call", vec![], kids)
    }

    #[test]
    fn socket_io_decorators_name_the_event_their_handler_receives() {
        let ev = socket_event_of(&handler("run", on("socketio", "on", Some("run job"), None))).unwrap();
        assert_eq!((ev.event.as_str(), ev.namespace), ("run job", None));
        let ev = socket_event_of(&handler("h", on("sio", "on", Some("run"), Some("/jobs")))).unwrap();
        assert_eq!((ev.event.as_str(), ev.namespace.as_deref()), ("run", Some("/jobs")));
        let bare = node("Attribute", vec![("attr", serde_json::json!("event"))],
                        vec![("value", vec![node("Name", vec![("id", serde_json::json!("sio"))], vec![])])]);
        assert_eq!(socket_event_of(&handler("convert", bare)).map(|e| e.event), Some("convert".to_string()));
        // connection events carry no event data; other receivers are not Socket.IO servers
        assert!(socket_event_of(&handler("c", on("socketio", "on", Some("connect"), None))).is_none());
        assert!(socket_event_of(&handler("h", on("emitter", "on", Some("run"), None))).is_none());
    }
}

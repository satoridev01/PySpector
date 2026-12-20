//! Semantic layer: everything that *describes* a finding, plus (`requests`, and the route/handler
//! inference it builds on) the web-handler evidence the taint engine uses to decide which request
//! reads and handler parameters are attacker input, and (`models`) the model classes and whole request
//! bodies a mass-assignment sink is matched against.
//!
//! * `spans`      - byte-accurate source text from AST positions
//! * `astutil`    - small deterministic AST helpers
//! * `calls`      - the project functions a call can run (the links the taint engine follows)
//! * `index`      - lazy per-file function/class index (qualnames) and the project `SemIndex`
//! * `trace`      - taint provenance chains (side map beside the taint state)
//! * `sources`    - classification of taint sources into `SOURCE_KINDS`
//! * `requests`   - request-object evidence and the model of request reads (detection input)
//! * `flow`       - flow-shape classification
//! * `frameworks` - static framework/route/auth/request-input inference
//! * `models`     - model classes of the project's ORMs and request bodies written into them wholesale
//! * `odoo`       - Odoo models and the search domain their `_search` override receives
//! * `payload`    - rendering of `Issue.semantic_json`

pub mod astutil;
pub mod calls;
pub mod flow;
pub mod frameworks;
pub mod index;
pub mod models;
pub mod odoo;
pub mod payload;
pub mod requests;
pub mod sources;
pub mod spans;
pub mod trace;

pub use index::SemIndex;

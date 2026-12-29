//! Native reimplementation of the official "geek graph" automation engine
//! (`autoLocal_service` v2.0.4), clean-room from the behaviour spec.
//!
//! | module | role |
//! |---|---|
//! | `js` | JavaScript value semantics (`String(v)`, `Number(s)`, `JSON.stringify`, loose equality) |
//! | `jsonz` | official `.jsonz` / `.cfg` file format (u32le length, raw deflate, XXH3 trailer) |
//! | `signal` | wire values, tri-state algebra, `compareValue` |
//! | `node` | `Node` trait, `NodeBase` validation, `NodeCtx` effects |
//! | `nodes` | the 26 node types (`nodes::ALL_NODES`) |
//! | `graph` | a running graph (nodes in array order) |
//! | `engine` | synchronous core: construction, delivery, timers, backups, startup |
//! | `api` | `setGraph`/`getGraph`/… and variable APIs with official errors |
//! | `migrate` | one-time import of the previous central link's graphs and `geek_vars.json` |
//! | `runtime` | async wrapper, timer driver, primary-only bus daemon |
//! | `holiday`, `sun` | holiday table (`isInHoliday`) with cloud sync, sunrise/sunset (SunCalc) |
//! | `backup` | local backup store behind the UI's 恢复与备份 page (replaces the FDS service) |
//! | `storage`, `logger`, `vardb`, `hotkv`, `params`, `timers`, `clock`, `device` | services |
//!
//! Extending: see `EXTENDING.md` in this directory. Node status: see `nodes/mod.rs`.

pub mod api;
pub mod backup;
pub mod calculator;
pub mod clock;
pub mod device;
pub mod engine;
pub mod graph;
#[cfg(test)]
pub mod harness;
pub mod holiday;
pub mod hotkv;
pub mod js;
pub mod jsonz;
pub mod logger;
pub mod migrate;
pub mod node;
pub mod nodes;
pub mod params;
pub mod runtime;
pub mod signal;
pub mod storage;
pub mod sun;
pub mod timers;
pub mod vardb;

pub use api::{ApiError, ApiResult};
pub use engine::Engine;
pub use runtime::{current, install_device_io, run_geek_engine_fenced, GeekEngine, HomeInfo};

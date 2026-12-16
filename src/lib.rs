//! 智净 CleanPilot 核心库。
//!
//! GUI（`cleanpilot`）与 MCP（`cleanpilot-mcp`）共用扫描 / 清理实现，
//! 避免两套入口各抄一份规则与校验逻辑。

pub mod ai;
pub mod app;
pub mod bigfiles;
pub mod buildinfo;
pub mod cleaner;
pub mod config;
pub mod diskfiles;
pub mod drives;
pub mod extgroup;
pub mod model;
pub mod reveal;
pub mod rules;
pub mod scanner;

#[cfg(feature = "mcp")]
pub mod mcp;

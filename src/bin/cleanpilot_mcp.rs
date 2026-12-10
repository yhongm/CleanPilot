//! 智净 CleanPilot MCP 入口：stdio JSON-RPC，供 Cursor / Claude Desktop 等第三方模型调用。
//!
//! 日志只写 stderr——stdout 是 MCP 协议通道，写一句调试信息都会把客户端弄挂。

use anyhow::Result;
use cleanpilot::mcp;

#[tokio::main]
async fn main() -> Result<()> {
    mcp::run().await
}

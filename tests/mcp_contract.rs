//! MCP feature 契约：未启用 feature 时本文件为空；启用后校验危险操作门闸语义。

#![cfg(feature = "mcp")]

use cleanpilot::model::Risk;

#[test]
fn review_risk_stays_non_recommended_under_mcp_feature() {
    // MCP 清理路径依赖同一套 Risk 语义；Review 绝不能变成「推荐清理」
    assert!(!Risk::Review.recommended());
}

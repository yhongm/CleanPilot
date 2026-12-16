# CleanPilot MCP

把智净的扫描 / 勾选 / 清理能力通过 **MCP stdio** 暴露给 Cursor、Claude Desktop 等第三方模型。

## 构建

```bash
cargo build --release --features mcp --bin cleanpilot-mcp
```

产物：

- Windows: `target/release/cleanpilot-mcp.exe`
- macOS / Linux: `target/release/cleanpilot-mcp`

GUI 二进制不受影响；`mcp` feature 不会编进默认 `cleanpilot`。

## Cursor 配置示例

把路径换成你机器上的绝对路径：

```json
{
  "mcpServers": {
    "cleanpilot": {
      "command": "D:/codeRepo/cleanpilot/target/release/cleanpilot-mcp.exe",
      "args": []
    }
  }
}
```

## Claude Desktop 配置示例

编辑 `claude_desktop_config.json`：

```json
{
  "mcpServers": {
    "cleanpilot": {
      "command": "/绝对路径/cleanpilot-mcp",
      "args": []
    }
  }
}
```

## 工具一览

| 工具 | 作用 |
|------|------|
| `about` | 版本 / 平台 / 编译信息 |
| `list_categories` | 分类与风险 id |
| `scan` | 扫描并写入会话 |
| `list_items` | 分页列出扫描结果 |
| `get_item` | 单项详情与文件路径 |
| `select` | `recommended` / `none` / `ids` 勾选 |
| `clean` | 清理勾选项（需 `confirm=true`） |
| `reveal` | 在资源管理器 / Finder 定位路径 |

## 安全约定

- `clean` 必须 `confirm=true`，否则拒绝
- 默认 `mode=recycle_bin`；`permanent` 还要 `confirm_permanent=true`
- `Review` 永远不可清
- `Manual` 默认跳过，需 `include_manual=true`

推荐模型调用顺序：`about` → `scan` → `list_items` → `select`（可选）→ `clean`。

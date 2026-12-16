# 贡献指南

感谢参与智净 CleanPilot。下面是最小可行约定，方便 PR 顺利合入。

## 环境

- Rust：仓库根目录 `rust-toolchain.toml` 指定的版本（当前 1.99.1）
- 平台：Windows 或 macOS（GUI 依赖 Rune，CI 也跑这两端）

## 开发流程

1. Fork / 建分支：`feat/...`、`fix/...`、`docs/...`
2. 改代码前先跑一遍现有测试，确认基线通过
3. 提交前本地检查：

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --features mcp -- -D warnings
cargo test --lib
cargo test --lib --features mcp
```

4. 打开 PR，说明：**改了什么 / 为什么 / 怎么验证**

## 代码约定

- **安全优先**：涉及删除路径、规则匹配、风险分级的改动，必须有理由说明，并尽量补测试
- **注释**：只写 Why（业务取舍、边界、危险点）；不要复述代码在干什么；注释用中文
- **不要**在 MCP / GUI 里绕过 `confirm` 或把 `Risk::Review` 默认勾选
- 大文件改动请拆成小 PR；`app.rs` 尤其大，尽量局部改

## 测试

| 层级 | 位置 | 说明 |
|------|------|------|
| 单元测试 | `src/**/*.rs` 内 `#[cfg(test)]` | 规则、扫描、清理、扩展名聚合等 |
| 集成测试 | `tests/` | 库 API / MCP 烟雾测试，不依赖真实磁盘大数据 |

新增规则或清理行为时，优先在对应模块补单测；跨模块契约放进 `tests/`。

跑较慢的基准 / 报告类测试可用：

```bash
cargo test --lib -- --skip bench_ --skip report_
```

## Issue / PR

- Bug：复现步骤、系统版本、期望 vs 实际
- 功能：场景与边界（尤其是「绝不能误删」的路径）
- 安全相关：请私下联系，勿公开完整利用路径

## License

贡献内容默认按仓库 [MIT](LICENSE) 授权。

# 智净 CleanPilot

本地磁盘清理工具：扫描缓存与大文件，确认后再清理。Windows / macOS 原生 GUI，另提供可选 MCP 接口供第三方 Agent 调用。

**原则：默认可恢复、人工确认、不碰用户数据与系统关键路径。**

## 功能

- **规则扫描**：按内置规则扫描浏览器缓存、系统临时目录、开发工具缓存等
- **全盘扫描**：按盘符 / 卷扫描可清理目录，边扫边汇总
- **大文件**：按体积阈值列出大文件，支持清理或移动
- **扩展名聚合**：大目录按扩展名分组，并给出可再生性建议（仅建议，不替用户做决定）
- **安全清理**：优先进入回收站 / 废纸篓；高风险项强制人工确认
- **MCP**（可选）：stdio JSON-RPC，方便 Cursor / Claude Desktop 等接入

## 截图

### 主界面（概览）

![智净 CleanPilot 主界面](docs/images/dashboard.png)

### 扫描结果（垃圾清理）

![智净 CleanPilot 扫描结果](docs/images/results.png)

## 安装

### 预编译包

见 [Releases](https://github.com/yhongm/cleanpilot/releases)。

| 平台 | 产物 |
|------|------|
| Windows | `CleanPilot-vX.Y.Z.exe`，可选 `CleanPilot-MCP-vX.Y.Z.exe` |
| macOS | `CleanPilot-vX.Y.Z-macOS.zip`（内含 `.app`）、可选 `.dmg`、`CleanPilot-MCP-vX.Y.Z-macOS` |

macOS 构建由 GitHub Actions（`macos-latest`）完成；ad-hoc 签名，首次打开若被 Gatekeeper 拦截，到「隐私与安全性」选择仍要打开。

### 从源码构建

需要 Rust **1.99.1+**（见 `rust-toolchain.toml`）。

```bash
# GUI
cargo build --release --bin cleanpilot

# MCP 服务（需 feature）
cargo build --release --features mcp --bin cleanpilot-mcp
```

Windows 可用 `scripts/build-win.ps1`，macOS 可用 `scripts/build-mac.sh`（会打出版本化产物到 `dist/`）。

## 快速使用

1. 启动 `cleanpilot`
2. 选择「规则扫描」「全盘扫描」或「大文件」
3. 勾选要处理的项 → 确认 → 清理 / 移动

环境变量：

| 变量 | 作用 |
|------|------|
| `CLEANPILOT_OPAQUE=1` | 关闭透明 / Mica，强制不透明窗口 |

MCP 接入说明见 [`docs/mcp.md`](docs/mcp.md)。

## 项目结构

```
cleanpilot/
├── src/                 # 核心库 + GUI / MCP 入口
│   ├── lib.rs           # 库根：扫描 / 清理 / 规则共用
│   ├── main.rs          # GUI 入口 (bin: cleanpilot)
│   ├── bin/             # MCP 入口 (bin: cleanpilot-mcp)
│   ├── app.rs           # GUI 状态与界面
│   ├── scanner.rs       # 规则扫描
│   ├── diskfiles.rs     # 全盘扫描
│   ├── bigfiles.rs      # 大文件扫描
│   ├── cleaner.rs       # 清理 / 回收站
│   ├── rules.rs         # 清理规则
│   ├── mcp.rs           # MCP tools（feature = "mcp"）
│   └── ...
├── tests/               # 集成测试
├── docs/                # 架构图 / MCP 等文档
├── scripts/             # 发布脚本
├── assets/              # 图标等资源
└── .github/workflows/   # CI
```

库 crate 名：`cleanpilot`。GUI 与 MCP 共用同一套扫描 / 清理实现，避免两套入口各写一份规则。

## 开发

```bash
cargo test --lib
cargo test --lib --features mcp
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

架构与时序见 [`docs/architecture.md`](docs/architecture.md)。贡献流程见 [CONTRIBUTING.md](CONTRIBUTING.md)。变更记录见 [CHANGELOG.md](CHANGELOG.md)。

## 安全说明

- **Manual** 类规则不会自动勾选，必须用户显式确认
- **Review** 类路径（用户文档、媒体等）永不进入自动清理
- MCP 的写操作要求 `confirm=true`；未确认只返回预览
- 清理优先进回收站；废纸篓内文件在 macOS 上会永久删除（系统限制）

发现安全问题请私下联系维护者，勿直接开公开 Issue 贴利用细节。

## License

[MIT](LICENSE) © yhongm

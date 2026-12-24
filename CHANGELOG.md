# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added
- GitHub Actions Release：Windows / macOS 双端产物自动挂到 Release
- macOS 规则扫描：按应用拆分 `~/Library/Caches` 与 `Logs`，补上沙箱 `Containers/*/Data/Library/Caches`、Darwin 用户缓存目录、Xcode 模拟器缓存 / 设备数据，以及下载目录的 `.dmg` / `.pkg` / 未完成下载
- macOS 全盘扫描纳入本机外接卷（排除启动盘 firmlink 与网络挂载）

### Changed
- 注释与文档按开源发布标准清洗（只保留 Why / 安全 / 边界说明）
- 补齐 README、CONTRIBUTING、CI、集成测试目录
- macOS 界面统计改为本机规则表来源数；大文件归档提示改为 POSIX 路径

### Fixed
- macOS：`$TMPDIR` / 废纸篓等基目录规则可通过白名单测试；回收站路径识别兼容 `\` 分隔符
- macOS：`~/Library/Caches` 整树规则与子目录规则不再重复计数

## [0.17.0] - 2026-12-10

### Added
- MCP stdio 服务（`cleanpilot-mcp`，feature `mcp`）
- 扫描进度按完成度推进，并显示真实耗时与当前目标
- 大文件扫描边扫边推清单；清理 / 移动进度带耗时

### Fixed
- macOS：基目录规则不再被末段白名单静默丢掉；临时目录改为用户 `$TMPDIR`
- macOS：回收站改用 NSFileManager；废纸篓内文件改为永久删除
- 全盘 / 规则扫描进度与状态栏文案对齐

## [0.16.0] - 2026-12-08

### Added
- 「关于」页：作者、版本、源码指纹、程序时间与路径
- 点击文件在资源管理器 / Finder 中定位

[Unreleased]: https://github.com/yhongm/cleanpilot/compare/v0.17.0...HEAD
[0.17.0]: https://github.com/yhongm/cleanpilot/releases/tag/v0.17.0
[0.16.0]: https://github.com/yhongm/cleanpilot/releases/tag/v0.16.0

# 架构与流程

智净 CleanPilot：**双入口（GUI / MCP），一套扫描与清理内核**。本文档用 Mermaid 描述模块关系、业务流与关键时序，便于评审与对外展示。

在线预览：[Mermaid Live Editor](https://mermaid.live)

## 1. 程序架构

```mermaid
flowchart TB
  subgraph Clients["入口层"]
    GUI["cleanpilot<br/>Rune GUI"]
    MCP["cleanpilot-mcp<br/>stdio MCP"]
  end

  subgraph Core["核心库 cleanpilot"]
    APP["app<br/>状态 / 界面 / 进度"]
    MODEL["model<br/>Risk · Category · 选项"]
    RULES["rules<br/>白名单 / 规则表 / 发现"]
    SCAN["scanner<br/>规则扫描"]
    DISK["diskfiles + drives<br/>全盘扫描"]
    BIG["bigfiles<br/>大文件扫描 / 移动"]
    EXT["extgroup<br/>扩展名聚合预判"]
    CLEAN["cleaner<br/>校验 + 回收站/永久删"]
    CFG["config · buildinfo · reveal · ai"]
  end

  subgraph OS["操作系统"]
    FS["文件系统"]
    TRASH["回收站 / 废纸篓"]
    EXP["资源管理器 / Finder"]
  end

  GUI --> APP
  MCP --> RULES
  MCP --> SCAN
  MCP --> CLEAN
  APP --> SCAN
  APP --> DISK
  APP --> BIG
  APP --> CLEAN
  APP --> EXT
  APP --> CFG
  SCAN --> RULES
  DISK --> RULES
  CLEAN --> RULES
  SCAN --> FS
  DISK --> FS
  BIG --> FS
  CLEAN --> FS
  CLEAN --> TRASH
  CFG --> EXP
```

| 模块 | 职责 |
|------|------|
| `app` | GUI 状态机、进度、确认门闸 |
| `rules` | 平台规则表、末段白名单、目录发现 |
| `scanner` / `diskfiles` / `bigfiles` | 三类扫描，经 `mpsc` 推送事件 |
| `extgroup` | 大目录按扩展名预判（仅建议） |
| `cleaner` | 路径校验后进回收站或永久删除 |
| `mcp` | feature `mcp`；与 GUI 共用上述实现 |

## 2. 业务流程图

扫描 → 勾选 → 确认 → 校验 → 清理：

```mermaid
flowchart TD
  START([启动]) --> MODE{选择模式}

  MODE -->|规则扫描| RS[discover_rules]
  MODE -->|全盘扫描| DS[按盘符/卷遍历]
  MODE -->|大文件| BS[按体积阈值匹配]

  RS --> WORK[后台线程扫描<br/>mpsc 推送事件]
  DS --> WORK
  BS --> WORK

  WORK --> UI[界面汇总结果<br/>进度按完成事件推进]
  UI --> GROUP{大目录?}
  GROUP -->|是| EG[extgroup 按扩展名预判<br/>仅建议，可取消]
  GROUP -->|否| SEL[用户勾选]
  EG --> SEL

  SEL --> GATE{确认门闸}
  GATE -->|取消| SEL
  GATE -->|确认| VAL[cleaner 白名单校验<br/>路径/符号链接/受保护文件]

  VAL --> RISK{风险等级}
  RISK -->|Review| BLOCK[拒绝清理]
  RISK -->|Safe / Low / Manual| DEL{删除模式}
  DEL -->|回收站| TR[移入回收站/废纸篓]
  DEL -->|永久| PM[永久删除]
  TR --> REPORT[写入清理报告]
  PM --> REPORT
  BLOCK --> END([结束])
  REPORT --> END
```

## 3. 时序图

### 3.1 GUI：规则扫描 → 清理

```mermaid
sequenceDiagram
  autonumber
  actor User as 用户
  participant UI as app (GUI)
  participant TH as 扫描线程
  participant SC as scanner
  participant RL as rules
  participant CL as cleaner
  participant FS as 文件系统

  User->>UI: 开始规则扫描
  UI->>TH: spawn scan_async
  TH->>RL: discover_rules(options)
  RL-->>TH: CacheRule[]
  TH->>SC: 并行遍历规则根
  loop 每个 RootFinished / Item
    SC->>FS: 读目录/文件
    SC-->>UI: ScanEvent (mpsc)
    UI->>UI: 更新进度与列表
  end
  SC-->>UI: Finished(summary)

  User->>UI: 勾选项并确认清理
  UI->>TH: spawn clean_async
  TH->>CL: validate + 分批删除
  CL->>FS: 回收站 / 永久删除
  CL-->>UI: CleanEvent::Progress / Finished
  UI-->>User: 展示结果与报告路径
```

### 3.2 MCP：第三方 Agent

```mermaid
sequenceDiagram
  autonumber
  actor Agent as 第三方 Agent
  participant MCP as cleanpilot-mcp
  participant LIB as scanner / cleaner
  participant FS as 文件系统

  Agent->>MCP: tools/list
  MCP-->>Agent: about, scan, list_items, clean...

  Agent->>MCP: scan(...)
  MCP->>LIB: run_scan
  LIB->>FS: 扫描
  LIB-->>MCP: items + summary
  MCP->>MCP: 写入会话 session
  MCP-->>Agent: 汇总 + top_items

  Agent->>MCP: list_items(filter, page)
  MCP-->>Agent: 分页结果

  Agent->>MCP: clean(confirm=false)
  MCP-->>Agent: 仅预览，不删除

  Agent->>MCP: clean(confirm=true)
  Note over MCP: Review 永不清理<br/>Manual 需显式允许
  MCP->>LIB: clean_async 等价路径
  LIB->>FS: 校验后删除
  MCP-->>Agent: CleanupSummary
```

## 相关文档

- [MCP 接入](mcp.md)
- [贡献指南](../CONTRIBUTING.md)
- [安全策略](../SECURITY.md)

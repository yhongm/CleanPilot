//! CleanPilot MCP 服务：把扫描 / 勾选 / 清理能力暴露给第三方模型。
//!
//! 删除默认走回收站，且必须显式 `confirm=true`；永久删除还要额外 `confirm_permanent`。
//! `Risk::Review` 永远不可清，与 GUI 一致。

use crate::buildinfo;
use crate::cleaner::{self, CleanEvent};
use crate::model::{
    CacheItem, Category, CleanupFile, CleanupSummary, DeleteMode, Risk, ScanOptions, ScanSummary,
    format_size,
};
use crate::reveal;
use crate::rules;
use crate::scanner::{self, ScanEvent};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{ErrorData as McpError, Implementation, ServerCapabilities, ServerConfig};
use rmcp::schemars;
use rmcp::service::ServiceExt;
use rmcp::transport::stdio;
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

const INSTRUCTIONS: &str = "\
智净 CleanPilot：安全优先的缓存 / 垃圾清理工具。
推荐流程：about → scan → list_items / get_item → select（可选）→ clean（confirm=true）。
默认只清 Safe/Low；Manual 需 include_manual；Review 永远不可清。
删除默认进回收站/废纸篓；永久删除必须 confirm_permanent=true。
";

#[derive(Default)]
struct Session {
    items: Vec<CacheItem>,
    summary: Option<ScanSummary>,
    warnings: Vec<String>,
}

#[derive(Clone)]
pub struct CleanPilotMcp {
    session: Arc<Mutex<Session>>,
    tool_router: ToolRouter<Self>,
}

impl Default for CleanPilotMcp {
    fn default() -> Self {
        Self {
            session: Arc::new(Mutex::new(Session::default())),
            tool_router: Self::tool_router(),
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct EmptyArgs {}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ScanArgs {
    /// 要扫描的分类，PascalCase，如 Temporary、WebCache。空则用全部。
    #[serde(default)]
    categories: Vec<String>,
    /// 只扫至少静置这么多小时的文件；默认 24。
    #[serde(default = "default_min_age")]
    min_age_hours: u64,
    /// 每个规则根最多收录的文件数；默认 50000。
    #[serde(default = "default_max_files")]
    max_files_per_root: usize,
}

fn default_min_age() -> u64 {
    24
}

fn default_max_files() -> usize {
    50_000
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ListItemsArgs {
    #[serde(default)]
    offset: usize,
    /// 最多返回多少条；默认 50，上限 200。
    #[serde(default = "default_page")]
    limit: usize,
    /// 只返回该风险：Safe / Low / Review / Manual。
    #[serde(default)]
    risk: Option<String>,
    /// 只返回该分类（PascalCase）。
    #[serde(default)]
    category: Option<String>,
    /// 为 true 时只返回当前已勾选的项。
    #[serde(default)]
    selected_only: bool,
}

fn default_page() -> usize {
    50
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct GetItemArgs {
    /// 扫描结果里的 item id。
    id: String,
    /// 最多返回多少个文件路径；默认 100。
    #[serde(default = "default_file_limit")]
    file_limit: usize,
}

fn default_file_limit() -> usize {
    100
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SelectArgs {
    /// recommended=勾选 Safe/Low；none=全不选；ids=按 item_ids 操作。
    #[serde(default = "default_select_mode")]
    mode: String,
    /// mode=ids 时生效。
    #[serde(default)]
    item_ids: Vec<String>,
    /// mode=ids 时：true 勾选，false 取消。
    #[serde(default = "default_true")]
    selected: bool,
}

fn default_select_mode() -> String {
    "recommended".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CleanArgs {
    /// 必须为 true，否则拒绝执行。
    confirm: bool,
    /// recycle_bin（默认）或 permanent。
    #[serde(default = "default_delete_mode")]
    mode: String,
    /// 永久删除时必须再给 true。
    #[serde(default)]
    confirm_permanent: bool,
    /// 是否允许清理 Manual 风险项；默认 false。
    #[serde(default)]
    include_manual: bool,
}

fn default_delete_mode() -> String {
    "recycle_bin".into()
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RevealArgs {
    /// 要在资源管理器 / Finder 中定位的文件或目录路径。
    path: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct AboutOut {
    name: String,
    version: String,
    authors: String,
    platform: String,
    profile: String,
    build_hash: String,
    built_at: String,
    program_path: String,
    catalog_rules: usize,
    junk_patterns: usize,
}

#[derive(Serialize, schemars::JsonSchema)]
struct CategoryOut {
    id: String,
    label: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct CategoriesOut {
    categories: Vec<CategoryOut>,
    risks: Vec<CategoryOut>,
}

#[derive(Serialize, schemars::JsonSchema)]
struct ItemSummaryOut {
    id: String,
    title: String,
    source: String,
    category: String,
    category_label: String,
    risk: String,
    risk_label: String,
    root: String,
    bytes: u64,
    size: String,
    files: usize,
    selected: bool,
    selected_files: usize,
    selected_bytes: u64,
}

#[derive(Serialize, schemars::JsonSchema)]
struct ScanOut {
    roots: usize,
    files: usize,
    bytes: u64,
    size: String,
    warnings: usize,
    cancelled: bool,
    item_count: usize,
    selected_items: usize,
    selected_bytes: u64,
    selected_size: String,
    warning_samples: Vec<String>,
    top_items: Vec<ItemSummaryOut>,
}

#[derive(Serialize, schemars::JsonSchema)]
struct ListItemsOut {
    total: usize,
    offset: usize,
    items: Vec<ItemSummaryOut>,
}

#[derive(Serialize, schemars::JsonSchema)]
struct FileOut {
    path: String,
    bytes: u64,
    size: String,
    selected: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
struct ItemDetailOut {
    item: ItemSummaryOut,
    description: String,
    min_age_hours: u64,
    truncated: bool,
    files_returned: usize,
    files_total: usize,
    files: Vec<FileOut>,
}

#[derive(Serialize, schemars::JsonSchema)]
struct SelectOut {
    item_count: usize,
    selected_items: usize,
    selected_files: usize,
    selected_bytes: u64,
    selected_size: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct CleanOut {
    deleted_files: usize,
    deleted_bytes: u64,
    deleted_size: String,
    skipped_files: usize,
    failed: bool,
    permanent: bool,
    message: String,
    report_path: Option<String>,
}

#[derive(Serialize, schemars::JsonSchema)]
struct RevealOut {
    path: String,
    ok: bool,
    error: Option<String>,
}

#[tool_router]
impl CleanPilotMcp {
    #[tool(
        name = "about",
        description = "返回智净 CleanPilot 版本、平台、编译信息与规则库规模"
    )]
    fn about(&self, Parameters(_args): Parameters<EmptyArgs>) -> Json<AboutOut> {
        Json(AboutOut {
            name: "智净 CleanPilot".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            authors: env!("CARGO_PKG_AUTHORS").into(),
            platform: buildinfo::platform(),
            profile: buildinfo::profile().into(),
            build_hash: buildinfo::short_hash().into(),
            built_at: buildinfo::built_at(),
            program_path: buildinfo::program_path(),
            catalog_rules: rules::catalog_size(),
            junk_patterns: rules::junk_pattern_count(),
        })
    }

    #[tool(
        name = "list_categories",
        description = "列出可扫描分类与风险等级（id 用于 scan/list_items 参数）"
    )]
    fn list_categories(
        &self,
        Parameters(_args): Parameters<EmptyArgs>,
    ) -> Json<CategoriesOut> {
        Json(CategoriesOut {
            categories: Category::ALL
                .iter()
                .map(|category| CategoryOut {
                    id: format!("{category:?}"),
                    label: category.label().into(),
                })
                .collect(),
            risks: [Risk::Safe, Risk::Low, Risk::Review, Risk::Manual]
                .into_iter()
                .map(|risk| CategoryOut {
                    id: format!("{risk:?}"),
                    label: risk.label().into(),
                })
                .collect(),
        })
    }

    #[tool(
        name = "scan",
        description = "扫描本机缓存/垃圾并写入会话。返回汇总与体积最大的若干项；完整列表用 list_items"
    )]
    fn scan(&self, Parameters(args): Parameters<ScanArgs>) -> Result<Json<ScanOut>, McpError> {
        let options = build_scan_options(&args)?;
        let (items, summary, warnings) = run_scan(options);
        let top_items = top_summaries(&items, 20);
        let selected_items = items.iter().filter(|item| item.selected).count();
        let selected_bytes: u64 = items.iter().map(CacheItem::selected_bytes).sum();
        let out = ScanOut {
            roots: summary.roots,
            files: summary.files,
            bytes: summary.bytes,
            size: format_size(summary.bytes),
            warnings: summary.warnings,
            cancelled: summary.cancelled,
            item_count: items.len(),
            selected_items,
            selected_bytes,
            selected_size: format_size(selected_bytes),
            warning_samples: warnings.into_iter().take(10).collect(),
            top_items,
        };
        let mut session = self
            .session
            .lock()
            .map_err(|_| McpError::internal_error("会话锁损坏", None))?;
        session.items = items;
        session.summary = Some(summary);
        session.warnings.clear();
        Ok(Json(out))
    }

    #[tool(
        name = "list_items",
        description = "分页列出最近一次 scan 的结果，可按风险/分类/勾选过滤"
    )]
    fn list_items(
        &self,
        Parameters(args): Parameters<ListItemsArgs>,
    ) -> Result<Json<ListItemsOut>, McpError> {
        let session = self
            .session
            .lock()
            .map_err(|_| McpError::internal_error("会话锁损坏", None))?;
        if session.items.is_empty() {
            return Err(McpError::invalid_params(
                "还没有扫描结果，请先调用 scan",
                None,
            ));
        }
        let risk = args
            .risk
            .as_deref()
            .map(parse_risk)
            .transpose()?;
        let category = args
            .category
            .as_deref()
            .map(parse_category)
            .transpose()?;
        let filtered: Vec<&CacheItem> = session
            .items
            .iter()
            .filter(|item| risk.is_none_or(|value| item.risk == value))
            .filter(|item| category.is_none_or(|value| item.category == value))
            .filter(|item| !args.selected_only || item.selected)
            .collect();
        let total = filtered.len();
        let limit = args.limit.clamp(1, 200);
        let items = filtered
            .into_iter()
            .skip(args.offset)
            .take(limit)
            .map(item_summary)
            .collect();
        Ok(Json(ListItemsOut {
            total,
            offset: args.offset,
            items,
        }))
    }

    #[tool(
        name = "get_item",
        description = "查看单个扫描项详情与部分文件路径"
    )]
    fn get_item(
        &self,
        Parameters(args): Parameters<GetItemArgs>,
    ) -> Result<Json<ItemDetailOut>, McpError> {
        let session = self
            .session
            .lock()
            .map_err(|_| McpError::internal_error("会话锁损坏", None))?;
        let item = session
            .items
            .iter()
            .find(|item| item.id == args.id)
            .ok_or_else(|| McpError::invalid_params(format!("找不到 item：{}", args.id), None))?;
        let file_limit = args.file_limit.clamp(1, 1000);
        let files_total = item.files.len();
        let files = item
            .files
            .iter()
            .take(file_limit)
            .map(|file| FileOut {
                path: file.path.display().to_string(),
                bytes: file.size,
                size: format_size(file.size),
                selected: file.selected,
            })
            .collect::<Vec<_>>();
        Ok(Json(ItemDetailOut {
            item: item_summary(item),
            description: item.description.clone(),
            min_age_hours: item.min_age_hours,
            truncated: item.truncated,
            files_returned: files.len(),
            files_total,
            files,
        }))
    }

    #[tool(
        name = "select",
        description = "调整会话中的勾选：recommended / none / ids"
    )]
    fn select(&self, Parameters(args): Parameters<SelectArgs>) -> Result<Json<SelectOut>, McpError> {
        let mut session = self
            .session
            .lock()
            .map_err(|_| McpError::internal_error("会话锁损坏", None))?;
        if session.items.is_empty() {
            return Err(McpError::invalid_params(
                "还没有扫描结果，请先调用 scan",
                None,
            ));
        }
        match args.mode.as_str() {
            "recommended" => {
                for item in &mut session.items {
                    if item.risk.recommended() {
                        item.selected = true;
                        item.sync_file_selection();
                    } else {
                        item.deselect_all();
                    }
                }
            }
            "none" => {
                for item in &mut session.items {
                    item.deselect_all();
                }
            }
            "ids" => {
                if args.item_ids.is_empty() {
                    return Err(McpError::invalid_params(
                        "mode=ids 时必须提供 item_ids",
                        None,
                    ));
                }
                for item in &mut session.items {
                    if !args.item_ids.iter().any(|id| id == &item.id) {
                        continue;
                    }
                    if args.selected {
                        if !item.risk.selectable() {
                            continue;
                        }
                        item.selected = true;
                        if item.item_toggle_overrides_files() {
                            item.sync_file_selection();
                        }
                    } else {
                        item.deselect_all();
                    }
                }
            }
            other => {
                return Err(McpError::invalid_params(
                    format!("未知 mode：{other}（支持 recommended / none / ids）"),
                    None,
                ));
            }
        }
        Ok(Json(select_summary(&session.items)))
    }

    #[tool(
        name = "clean",
        description = "清理当前勾选项。必须 confirm=true；永久删除还需 confirm_permanent=true"
    )]
    fn clean(&self, Parameters(args): Parameters<CleanArgs>) -> Result<Json<CleanOut>, McpError> {
        if !args.confirm {
            return Err(McpError::invalid_params(
                "拒绝清理：请显式传入 confirm=true",
                None,
            ));
        }
        let mode = parse_delete_mode(&args.mode)?;
        if mode.is_permanent() && !args.confirm_permanent {
            return Err(McpError::invalid_params(
                "永久删除不可恢复：请同时传入 confirm_permanent=true",
                None,
            ));
        }
        let files = {
            let session = self
                .session
                .lock()
                .map_err(|_| McpError::internal_error("会话锁损坏", None))?;
            if session.items.is_empty() {
                return Err(McpError::invalid_params(
                    "还没有扫描结果，请先调用 scan",
                    None,
                ));
            }
            collect_cleanup_files(&session.items, args.include_manual)
        };
        if files.is_empty() {
            return Err(McpError::invalid_params(
                "没有可清理的勾选文件（Review 不可清；Manual 需 include_manual=true）",
                None,
            ));
        }
        let summary = run_clean(files, mode);
        Ok(Json(CleanOut {
            deleted_files: summary.deleted_files,
            deleted_bytes: summary.deleted_bytes,
            deleted_size: format_size(summary.deleted_bytes),
            skipped_files: summary.skipped_files,
            failed: summary.failed,
            permanent: summary.permanent,
            message: summary.message,
            report_path: summary.report_path.map(|path| path.display().to_string()),
        }))
    }

    #[tool(
        name = "reveal",
        description = "在系统文件管理器中定位并选中给定路径"
    )]
    fn reveal(&self, Parameters(args): Parameters<RevealArgs>) -> Json<RevealOut> {
        match reveal::open(std::path::Path::new(&args.path)) {
            Ok(()) => Json(RevealOut {
                path: args.path,
                ok: true,
                error: None,
            }),
            Err(error) => Json(RevealOut {
                path: args.path,
                ok: false,
                error: Some(error),
            }),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for CleanPilotMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(INSTRUCTIONS)
            .with_server_info(
                Implementation::new("cleanpilot", env!("CARGO_PKG_VERSION"))
                    .with_title("智净 CleanPilot"),
            )
    }
}

/// 启动 stdio MCP 服务，直到客户端断开。
pub async fn run() -> anyhow::Result<()> {
    // 协议走 stdout；提示只能写 stderr
    eprintln!(
        "cleanpilot-mcp {} ready (stdio)",
        env!("CARGO_PKG_VERSION")
    );
    let server = CleanPilotMcp::default();
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

fn build_scan_options(args: &ScanArgs) -> Result<ScanOptions, McpError> {
    let enabled_categories = if args.categories.is_empty() {
        Category::ALL.to_vec()
    } else {
        args.categories
            .iter()
            .map(|name| parse_category(name))
            .collect::<Result<Vec<_>, _>>()?
    };
    Ok(ScanOptions {
        enabled_categories,
        min_age_hours: args.min_age_hours,
        max_files_per_root: args.max_files_per_root.max(1),
    })
}

fn parse_category(raw: &str) -> Result<Category, McpError> {
    for category in Category::ALL {
        if format!("{category:?}").eq_ignore_ascii_case(raw) || category.label() == raw {
            return Ok(category);
        }
    }
    Err(McpError::invalid_params(
        format!("未知分类：{raw}（先调用 list_categories）"),
        None,
    ))
}

fn parse_risk(raw: &str) -> Result<Risk, McpError> {
    for risk in [Risk::Safe, Risk::Low, Risk::Review, Risk::Manual] {
        if format!("{risk:?}").eq_ignore_ascii_case(raw) || risk.label() == raw {
            return Ok(risk);
        }
    }
    Err(McpError::invalid_params(
        format!("未知风险：{raw}"),
        None,
    ))
}

fn parse_delete_mode(raw: &str) -> Result<DeleteMode, McpError> {
    match raw.to_ascii_lowercase().as_str() {
        "recycle_bin" | "recycle" | "trash" | "回收站" | "废纸篓" => Ok(DeleteMode::RecycleBin),
        "permanent" | "delete" | "直接删除" => Ok(DeleteMode::Permanent),
        other => Err(McpError::invalid_params(
            format!("未知删除方式：{other}（recycle_bin / permanent）"),
            None,
        )),
    }
}

fn run_scan(options: ScanOptions) -> (Vec<CacheItem>, ScanSummary, Vec<String>) {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    scanner::scan_async(options, tx, cancel);
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut summary = ScanSummary::default();
    while let Ok(event) = rx.recv() {
        match event {
            ScanEvent::Item(item) => items.push(item),
            ScanEvent::Warning(message) => warnings.push(message),
            ScanEvent::Finished(finished) => {
                summary = finished;
                break;
            }
            ScanEvent::Started { .. }
            | ScanEvent::RootStarted { .. }
            | ScanEvent::RootFinished { .. } => {}
        }
    }
    (items, summary, warnings)
}

fn run_clean(files: Vec<CleanupFile>, mode: DeleteMode) -> CleanupSummary {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    cleaner::clean_async(files, mode, tx, cancel);
    let mut summary = CleanupSummary::default();
    while let Ok(event) = rx.recv() {
        match event {
            CleanEvent::Progress { .. } => {}
            CleanEvent::Finished(finished) => {
                summary = finished;
                break;
            }
        }
    }
    summary
}

fn collect_cleanup_files(items: &[CacheItem], include_manual: bool) -> Vec<CleanupFile> {
    let mut files = Vec::new();
    for item in items {
        if !item.has_selected_files() {
            continue;
        }
        if item.risk == Risk::Review {
            continue;
        }
        if item.risk == Risk::Manual && !include_manual {
            continue;
        }
        for file in &item.files {
            if !file.selected {
                continue;
            }
            files.push(CleanupFile {
                item_id: item.id.clone(),
                root: item.root.clone(),
                path: file.path.clone(),
                size: file.size,
                min_age_hours: item.min_age_hours,
                pattern: item.pattern,
            });
        }
    }
    files
}

fn item_summary(item: &CacheItem) -> ItemSummaryOut {
    ItemSummaryOut {
        id: item.id.clone(),
        title: item.title.clone(),
        source: item.source.clone(),
        category: format!("{:?}", item.category),
        category_label: item.category.label().into(),
        risk: format!("{:?}", item.risk),
        risk_label: item.risk.label().into(),
        root: item.root.display().to_string(),
        bytes: item.total_size,
        size: format_size(item.total_size),
        files: item.file_count(),
        selected: item.selected,
        selected_files: item.selected_file_count(),
        selected_bytes: item.selected_bytes(),
    }
}

fn top_summaries(items: &[CacheItem], limit: usize) -> Vec<ItemSummaryOut> {
    let mut ranked: Vec<&CacheItem> = items.iter().collect();
    ranked.sort_by(|left, right| right.total_size.cmp(&left.total_size));
    ranked.into_iter().take(limit).map(item_summary).collect()
}

fn select_summary(items: &[CacheItem]) -> SelectOut {
    let selected_items = items.iter().filter(|item| item.selected).count();
    let selected_files = items
        .iter()
        .map(CacheItem::selected_file_count)
        .sum::<usize>();
    let selected_bytes = items.iter().map(CacheItem::selected_bytes).sum::<u64>();
    SelectOut {
        item_count: items.len(),
        selected_items,
        selected_files,
        selected_bytes,
        selected_size: format_size(selected_bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FileRecord;
    use std::path::PathBuf;

    fn sample_item(id: &str, risk: Risk, selected: bool) -> CacheItem {
        CacheItem {
            id: id.into(),
            title: id.into(),
            source: "test".into(),
            category: Category::Temporary,
            root: PathBuf::from("/tmp/cache"),
            description: String::new(),
            risk,
            pattern: None,
            files: vec![FileRecord {
                path: PathBuf::from("/tmp/cache/a.tmp"),
                size: 10,
                selected,
            }],
            total_size: 10,
            min_age_hours: 24,
            truncated: false,
            selected,
            ai_verdict: None,
        }
    }

    #[test]
    fn cleanup_skips_review_and_manual_by_default() {
        let items = vec![
            sample_item("safe", Risk::Safe, true),
            sample_item("review", Risk::Review, true),
            sample_item("manual", Risk::Manual, true),
        ];
        let files = collect_cleanup_files(&items, false);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].item_id, "safe");
    }

    #[test]
    fn cleanup_can_include_manual_when_requested() {
        let items = vec![sample_item("manual", Risk::Manual, true)];
        assert_eq!(collect_cleanup_files(&items, true).len(), 1);
    }

    #[test]
    fn parse_category_accepts_label_and_debug_name() {
        assert_eq!(parse_category("Temporary").unwrap(), Category::Temporary);
        assert_eq!(parse_category("临时文件").unwrap(), Category::Temporary);
    }
}

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// 通用「缓存性质」维度，刻意不按软件品牌划分；来源软件名只存在 `CacheItem::source` 里展示。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Category {
    Temporary,
    WebCache,
    MediaCache,
    Logs,
    CrashDumps,
    UpdateCache,
    DevCache,
    SystemJunk,
    Backups,
    DownloadJunk,
}

impl Category {
    pub const ALL: [Category; 10] = [
        Category::Temporary,
        Category::WebCache,
        Category::MediaCache,
        Category::Logs,
        Category::CrashDumps,
        Category::UpdateCache,
        Category::DevCache,
        Category::SystemJunk,
        Category::Backups,
        Category::DownloadJunk,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Temporary => "临时文件",
            Category::WebCache => "网页缓存",
            Category::MediaCache => "媒体缓存",
            Category::Logs => "运行日志",
            Category::CrashDumps => "崩溃转储",
            Category::UpdateCache => "更新缓存",
            Category::DevCache => "开发缓存",
            Category::SystemJunk => "系统垃圾",
            Category::Backups => "备份残留",
            Category::DownloadJunk => "下载残留",
        }
    }
}

/// 文件型垃圾的匹配模式。
///
/// 与目录型规则不同，这类规则按文件名 / 扩展名找散落垃圾。清理器会对每个文件再校验一次模式，
/// 因此即便扫描根是「下载」或「桌面」，也不会删到文档、照片、聊天数据。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum JunkPattern {
    TempFiles,
    Backups,
    LogFiles,
    Dumps,
    Installers,
    PartialDownloads,
    Thumbnails,
    Prefetch,
    EditorLeftovers,
    PackageLeftovers,
    CacheBlobs,
    BuildLeftovers,
    /// 与 `EditorLeftovers` 分开：`.DS_Store` 是 Finder 的正常产物，混统会让描述失真。
    MacDsStore,
    /// 从 Windows / 旧 macOS 拷贝来的 `._*` 资源分叉残留。
    MacAppleDouble,
    MacCacheBlobs,
}

impl JunkPattern {
    pub const ALL: [JunkPattern; 15] = [
        JunkPattern::TempFiles,
        JunkPattern::Backups,
        JunkPattern::LogFiles,
        JunkPattern::Dumps,
        JunkPattern::Installers,
        JunkPattern::PartialDownloads,
        JunkPattern::Thumbnails,
        JunkPattern::Prefetch,
        JunkPattern::EditorLeftovers,
        JunkPattern::PackageLeftovers,
        JunkPattern::CacheBlobs,
        JunkPattern::BuildLeftovers,
        JunkPattern::MacDsStore,
        JunkPattern::MacAppleDouble,
        JunkPattern::MacCacheBlobs,
    ];

    pub fn label(self) -> &'static str {
        match self {
            JunkPattern::TempFiles => "临时文件",
            JunkPattern::Backups => "备份残留",
            JunkPattern::LogFiles => "日志报告",
            JunkPattern::Dumps => "内存转储",
            JunkPattern::Installers => "安装包",
            JunkPattern::PartialDownloads => "未完成下载",
            JunkPattern::Thumbnails => "缩略图缓存",
            JunkPattern::Prefetch => "预读取",
            JunkPattern::EditorLeftovers => "编辑器遗留",
            JunkPattern::PackageLeftovers => "依赖包遗留",
            JunkPattern::CacheBlobs => "单文件缓存",
            JunkPattern::BuildLeftovers => "编译中间产物",
            JunkPattern::MacDsStore => "Finder 目录元数据",
            JunkPattern::MacAppleDouble => "AppleDouble 残留",
            JunkPattern::MacCacheBlobs => "沙箱缓存块",
        }
    }

    /// 缩略图缓存是 `.db`，只有文件名严格匹配 `thumbcache_*` / `iconcache_*` 才越过保护规则。
    pub fn allows_protected_extension(self) -> bool {
        matches!(self, JunkPattern::Thumbnails)
    }

    pub fn matches(self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        let extension = lower.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
        match self {
            JunkPattern::TempFiles => {
                lower.starts_with("~$")
                    || lower.ends_with(".tmp~")
                    || matches!(extension, "tmp" | "temp" | "$$$" | "dmp_tmp")
            }
            JunkPattern::Backups => {
                matches!(
                    extension,
                    "bak" | "bak1" | "bkp" | "old" | "orig" | "rej" | "backup" | "bak2"
                )
            }
            JunkPattern::LogFiles => {
                matches!(
                    extension,
                    "log" | "log0" | "log1" | "log2" | "log3" | "etl" | "wer" | "trace" | "trc"
                )
            }
            JunkPattern::Dumps => {
                lower == "memory.dmp"
                    || matches!(extension, "dmp" | "mdmp" | "hdmp" | "dump" | "core")
            }
            JunkPattern::Installers => {
                matches!(
                    extension,
                    "msi" | "msu" | "cab" | "appx" | "msix" | "msp" | "dmg" | "pkg"
                ) || (extension == "exe"
                    && (lower.contains("setup")
                        || lower.contains("install")
                        || lower.contains("安装")
                        || lower.starts_with("vc_redist")))
            }
            JunkPattern::PartialDownloads => matches!(
                extension,
                "crdownload"
                    | "opdownload"
                    | "downloading"
                    | "part"
                    | "partial"
                    | "!ut"
                    | "td"
                    | "download"
                    | "tmpdl"
            ),
            JunkPattern::Thumbnails => {
                lower == "thumbs.db"
                    || lower == "ehthumbs.db"
                    || (extension == "db"
                        && (lower.starts_with("thumbcache_") || lower.starts_with("iconcache_")))
            }
            JunkPattern::Prefetch => extension == "pf",
            JunkPattern::EditorLeftovers => {
                // LibreOffice 锁文件形如 `.~lock.报告.docx#`，扩展名不固定。
                (lower.starts_with(".~lock.") && lower.ends_with('#'))
                    // Emacs 锁文件与 AppleDouble。
                    || lower.starts_with(".#")
                    || lower.starts_with("._")
                    || matches!(
                        extension,
                        "swp" | "swo" | "swn" | "swx" | "swpx" | "kate-swp" | "chck" | "gid"
                    )
            }
            JunkPattern::PackageLeftovers => {
                matches!(
                    extension,
                    "nupkg" | "snupkg" | "whl" | "egg" | "crate" | "gem" | "vsix"
                )
            }
            JunkPattern::CacheBlobs => {
                // 刻意不收 `.blob`：可能是虚拟磁盘镜像，须人工复核。
                matches!(
                    extension,
                    "cache" | "cached" | "cacache" | "cachedata" | "cachefile"
                )
            }
            JunkPattern::BuildLeftovers => {
                // 刻意不收 `.obj`（3D 模型）、`.exp`（证书导出）、`.pdb` / `.sdf`（用户数据库）、
                // `.map`（游戏地图）：均有非垃圾用途。仅保留语义唯一的编译中间产物。
                matches!(extension, "pch" | "ilk" | "tlog" | "ipch")
            }
            // 必须精确匹配整个文件名，`.DS_Store.bak` 之类不是 Finder 产物；删除后 Finder 会重建。
            JunkPattern::MacDsStore => lower == ".ds_store",
            // 只认 `._` 前缀，普通隐藏文件（单个 `.` 开头）一律不碰。
            JunkPattern::MacAppleDouble => lower.starts_with("._"),
            JunkPattern::MacCacheBlobs => {
                matches!(
                    extension,
                    "cache" | "cached" | "cacache" | "cachedata" | "cachefile"
                )
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Risk {
    Safe,
    Low,
    Review,
    /// 默认不勾选但允许手动勾选；与 `Review`（锁定不可勾选）相对。清理仍走 `cleaner::validate_prepared`
    Manual,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Safe => "可安全清理",
            Risk::Low => "关闭应用后清理",
            Risk::Review => "需要复核",
            Risk::Manual => "用户数据 · 默认不勾选",
        }
    }

    pub fn recommended(self) -> bool {
        matches!(self, Risk::Safe | Risk::Low)
    }

    /// 只有 [`Risk::Review`] 被锁定，防止手滑删掉系统或工具链文件。
    pub fn selectable(self) -> bool {
        self != Risk::Review
    }
}

#[derive(Clone, Debug)]
pub struct FileRecord {
    pub path: PathBuf,
    pub size: u64,
    /// 文件级勾选：清理的是勾选的文件而非全部，默认跟随所属 item，见 [`CacheItem::sync_file_selection`]。
    pub selected: bool,
}

#[derive(Clone, Debug)]
pub struct CacheItem {
    pub id: String,
    pub title: String,
    /// 来源软件名（如「微信」「钉钉」），仅用于展示与搜索。
    pub source: String,
    pub category: Category,
    pub root: PathBuf,
    pub description: String,
    pub risk: Risk,
    /// 目录型缓存规则为 `None`；文件型垃圾规则带有必须匹配的模式。
    pub pattern: Option<JunkPattern>,
    pub files: Vec<FileRecord>,
    pub total_size: u64,
    pub min_age_hours: u64,
    pub truncated: bool,
    pub selected: bool,
    pub ai_verdict: Option<AiVerdict>,
}

impl CacheItem {
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn selected_file_count(&self) -> usize {
        self.files.iter().filter(|file| file.selected).count()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.files
            .iter()
            .filter(|file| file.selected)
            .map(|file| file.size)
            .sum()
    }

    /// 把 item 的勾选状态同步给所有文件。反向不成立：item 是整体开关，
    /// item 未勾选时文件即使被勾上也不清理；文件级状态只负责局部排除。
    pub fn sync_file_selection(&mut self) {
        let selected = self.selected;
        for file in &mut self.files {
            file.selected = selected;
        }
    }

    /// 勾选 item 时是否覆盖文件级状态。规则库担保的项成立（整目录都是缓存）；
    /// [`Risk::Manual`] 不成立：目录里混着可再生文件和用户数据
    /// （`D:\TMP` 实测 39.9 GB `.tmp` + 32.57 GB `.jpg`），一键全选会误删照片。
    pub fn item_toggle_overrides_files(&self) -> bool {
        self.risk != Risk::Manual
    }

    pub fn toggle_item(&mut self) {
        self.selected = !self.selected;
        if self.item_toggle_overrides_files() {
            self.sync_file_selection();
        } else if !self.selected {
            // 取消 item 必须清空文件级勾选，避免残留预选。
            self.sync_file_selection();
        }
    }

    /// 无论风险级别都清空文件级勾选；「清空勾选」按钮与 AI 判定共用。
    pub fn deselect_all(&mut self) {
        self.selected = false;
        self.sync_file_selection();
    }

    pub fn has_selected_files(&self) -> bool {
        self.selected && self.files.iter().any(|file| file.selected)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiAction {
    Clean,
    Review,
    Keep,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiVerdict {
    pub action: AiAction,
    pub reason: String,
    #[serde(default = "default_confidence")]
    pub confidence: f32,
}

fn default_confidence() -> f32 {
    0.0
}

/// 清理的删除方式，默认走回收站；直接删除不可恢复，UI 会用危险色与二次确认提示。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteMode {
    #[default]
    RecycleBin,
    Permanent,
}

impl DeleteMode {
    pub fn is_permanent(self) -> bool {
        matches!(self, DeleteMode::Permanent)
    }

    /// Windows 叫「回收站」，macOS 叫「废纸篓」，文案统一从这里取。
    pub fn bin_label() -> &'static str {
        if cfg!(target_os = "macos") {
            "废纸篓"
        } else {
            "回收站"
        }
    }

    /// 写入清理报告的英文标识，便于跨平台比对日志。
    pub fn report_method(self) -> &'static str {
        match self {
            DeleteMode::RecycleBin => {
                if cfg!(target_os = "macos") {
                    "macOS Trash"
                } else {
                    "Windows Recycle Bin"
                }
            }
            DeleteMode::Permanent => "Permanent Delete",
        }
    }

    /// 返回 `String`：回收站 / 废纸篓的叫法按平台在运行时决定。
    pub fn label(self) -> String {
        match self {
            DeleteMode::RecycleBin => format!("放入{}", Self::bin_label()),
            DeleteMode::Permanent => "直接删除".to_owned(),
        }
    }

    pub fn result_label(self) -> String {
        match self {
            DeleteMode::RecycleBin => format!("移入{}", Self::bin_label()),
            DeleteMode::Permanent => "直接删除".to_owned(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanOptions {
    pub enabled_categories: Vec<Category>,
    pub min_age_hours: u64,
    pub max_files_per_root: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            enabled_categories: Category::ALL.to_vec(),
            min_age_hours: 24,
            max_files_per_root: 50_000,
        }
    }
}

impl ScanOptions {
    pub fn category_enabled(&self, category: Category) -> bool {
        self.enabled_categories.contains(&category)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScanSummary {
    pub roots: usize,
    pub files: usize,
    pub bytes: u64,
    pub warnings: usize,
    pub cancelled: bool,
}

#[derive(Clone, Debug)]
pub struct CleanupFile {
    pub item_id: String,
    pub root: PathBuf,
    pub path: PathBuf,
    pub size: u64,
    pub min_age_hours: u64,
    /// 清理器会按此模式对路径二次校验。
    pub pattern: Option<JunkPattern>,
}

#[derive(Clone, Debug, Default)]
pub struct CleanupSummary {
    pub deleted_files: usize,
    pub deleted_bytes: u64,
    pub skipped_files: usize,
    pub failed: bool,
    pub message: String,
    pub report_path: Option<PathBuf>,
    pub permanent: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BigFileState {
    Found,
    /// 已移动，可从恢复清单撤销。
    Done,
}

#[derive(Clone, Debug)]
pub struct BigFileRecord {
    pub id: String,
    pub path: PathBuf,
    pub name: String,
    pub extension: String,
    pub size: u64,
    pub modified_days: u64,
    pub root: PathBuf,
    pub selected: bool,
    pub state: BigFileState,
}

impl BigFileRecord {
    pub fn kind(&self) -> &'static str {
        match self.extension.to_ascii_lowercase().as_str() {
            "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "ts" | "m2ts" | "webm" => "视频",
            "mp3" | "flac" | "wav" | "aac" | "m4a" | "ape" => "音频",
            "zip" | "rar" | "7z" | "tar" | "gz" | "iso" | "cab" => "压缩包",
            "exe" | "msi" | "appx" | "dmg" | "pkg" => "安装包",
            "psd" | "ai" | "sketch" | "fig" | "raw" | "cr2" | "nef" => "设计稿",
            "vmdk" | "vhd" | "vhdx" | "qcow2" | "img" | "bin" => "镜像",
            "pdb" | "dmp" | "log" | "tmp" | "bak" => "转储",
            _ => "其他文件",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BigFileOptions {
    pub min_size_mb: u64,
    pub max_results: usize,
    pub min_age_days: u64,
    pub roots: Vec<PathBuf>,
    pub move_target: String,
}

impl Default for BigFileOptions {
    fn default() -> Self {
        Self {
            min_size_mb: 100,
            max_results: 300,
            min_age_days: 7,
            roots: Vec::new(),
            move_target: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BigScanSummary {
    pub scanned: usize,
    pub matched: usize,
    pub bytes: u64,
    pub warnings: usize,
    pub cancelled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct MoveSummary {
    pub moved_files: usize,
    pub moved_bytes: u64,
    pub skipped_files: usize,
    pub failed: bool,
    pub message: String,
    pub report_path: Option<PathBuf>,
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item_with_files(count: usize, selected: bool) -> CacheItem {
        CacheItem {
            id: "test".into(),
            title: "测试".into(),
            source: "测试".into(),
            category: Category::Temporary,
            root: PathBuf::from("C:\\test"),
            description: String::new(),
            risk: Risk::Safe,
            pattern: None,
            files: (0..count)
                .map(|index| FileRecord {
                    path: PathBuf::from(format!("f{index}.tmp")),
                    size: 100,
                    selected,
                })
                .collect(),
            total_size: count as u64 * 100,
            min_age_hours: 0,
            truncated: false,
            selected,
            ai_verdict: None,
        }
    }

    #[test]
    fn file_level_selection_changes_totals() {
        let mut item = item_with_files(4, true);
        assert_eq!(item.selected_file_count(), 4);
        assert_eq!(item.selected_bytes(), 400);
        item.files[0].selected = false;
        assert_eq!(item.selected_file_count(), 3);
        assert_eq!(item.selected_bytes(), 300);
        for file in &mut item.files {
            file.selected = false;
        }
        assert_eq!(item.selected_file_count(), 0);
        assert_eq!(item.selected_bytes(), 0);
        assert!(!item.has_selected_files());
    }

    #[test]
    fn unchecked_item_never_contributes_files() {
        let mut item = item_with_files(3, true);
        item.selected = false;
        assert!(!item.has_selected_files(), "item 未勾选时不应有可清理内容");
    }

    #[test]
    fn toggling_item_syncs_all_files() {
        let mut item = item_with_files(3, true);
        item.selected = false;
        item.sync_file_selection();
        assert!(
            item.files.iter().all(|file| !file.selected),
            "取消 item 后所有文件都应取消"
        );
        item.selected = true;
        item.sync_file_selection();
        assert!(
            item.files.iter().all(|file| file.selected),
            "勾选 item 后所有文件都应勾选"
        );
    }

    /// 确认对话框靠它判断是否提示「本次不会清理这些项」。
    #[test]
    fn selected_item_without_checked_files_is_empty() {
        let mut item = item_with_files(2, false);
        item.selected = true;
        assert!(!item.has_selected_files());
    }

    #[test]
    fn formats_sizes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1024), "1.00 KB");
        assert_eq!(format_size(5 * 1024 * 1024), "5.00 MB");
    }

    #[test]
    fn default_scan_is_conservative() {
        let options = ScanOptions::default();
        assert_eq!(options.min_age_hours, 24);
        assert!(options.category_enabled(Category::Temporary));
    }

    #[test]
    fn categories_are_generic_not_brand_names() {
        for category in Category::ALL {
            let label = category.label();
            assert!(!label.contains("微信") && !label.contains("QQ"));
        }
        assert_eq!(Category::ALL.len(), 10);
    }

    #[test]
    fn junk_patterns_only_match_junk_names() {
        assert!(JunkPattern::TempFiles.matches("~$report.docx"));
        assert!(JunkPattern::TempFiles.matches("setup.tmp"));
        assert!(!JunkPattern::TempFiles.matches("报告.docx"));
        assert!(JunkPattern::Backups.matches("config.bak"));
        assert!(!JunkPattern::Backups.matches("照片.jpg"));
        assert!(JunkPattern::Installers.matches("WeChatSetup.exe"));
        assert!(!JunkPattern::Installers.matches("微信.exe"));
        assert!(JunkPattern::Installers.matches("CleanPilot.dmg"));
        assert!(JunkPattern::Installers.matches("Xcode.pkg"));
        assert!(!JunkPattern::Installers.matches("家庭合影.jpg"));
        assert!(JunkPattern::PartialDownloads.matches("电影.mp4.crdownload"));
        assert!(JunkPattern::Thumbnails.matches("thumbcache_256.db"));
        assert!(!JunkPattern::Thumbnails.matches("messages.db"));
        assert!(JunkPattern::Prefetch.matches("EXPLORER.EXE-1A2B3C4D.pf"));
        assert!(JunkPattern::EditorLeftovers.matches(".main.rs.swp"));
        assert!(JunkPattern::EditorLeftovers.matches(".~lock.报告.docx#"));
        assert!(!JunkPattern::EditorLeftovers.matches("报告.docx"));
        assert!(JunkPattern::PackageLeftovers.matches("serde-1.0.1.crate"));
        assert!(JunkPattern::CacheBlobs.matches("shader.cache"));
        assert!(JunkPattern::BuildLeftovers.matches("stdafx.pch"));
        for pattern in JunkPattern::ALL {
            assert!(!pattern.matches("聊天记录.db"));
            assert!(!pattern.matches("工作总结.docx"));
            assert!(!pattern.matches("家庭合影.jpg"));
            assert!(!pattern.matches("account.json"));
        }
    }

    #[test]
    fn new_patterns_never_touch_user_documents() {
        for name in [
            "model.obj",       // 3D 模型
            "certificate.exp", // 证书导出
            "contacts.pdb",    // Palm 数据库
            "level.map",       // 游戏地图
            "disk.blob",       // 虚拟磁盘镜像
            "avatar.cache",    // 合法：缓存后缀在下方单独校验
        ] {
            let matched = [
                JunkPattern::BuildLeftovers,
                JunkPattern::CacheBlobs,
                JunkPattern::PackageLeftovers,
                JunkPattern::EditorLeftovers,
            ]
            .iter()
            .any(|pattern| pattern.matches(name));
            if name == "avatar.cache" {
                assert!(matched, "{name} 应命中缓存模式");
            } else {
                assert!(!matched, "{name} 绝不能被任何新增模式命中");
            }
        }
    }

    #[test]
    fn editor_leftovers_do_not_match_real_source_files() {
        for name in [
            "main.rs",
            "index.ts",
            "config.yaml",
            "报告.docx",
            "照片.jpg",
        ] {
            assert!(
                !JunkPattern::EditorLeftovers.matches(name),
                "{name} 是真实文件，不应被当作编辑器遗留"
            );
        }
        assert!(JunkPattern::EditorLeftovers.matches(".#main.rs"));
        assert!(JunkPattern::EditorLeftovers.matches("._preview.png"));
    }

    #[test]
    fn all_patterns_have_distinct_labels() {
        let mut labels: Vec<&str> = JunkPattern::ALL.iter().map(|p| p.label()).collect();
        labels.sort_unstable();
        let count = labels.len();
        labels.dedup();
        assert_eq!(labels.len(), count, "模式标签必须互不相同");
        assert_eq!(JunkPattern::ALL.len(), 15);
    }

    #[test]
    fn big_file_kinds_are_classified() {
        let mut record = BigFileRecord {
            id: "x".into(),
            path: PathBuf::from("a.mp4"),
            name: "a.mp4".into(),
            extension: "mp4".into(),
            size: 1,
            modified_days: 10,
            root: PathBuf::new(),
            selected: true,
            state: BigFileState::Found,
        };
        assert_eq!(record.kind(), "视频");
        record.extension = "zip".into();
        assert_eq!(record.kind(), "压缩包");
    }
}

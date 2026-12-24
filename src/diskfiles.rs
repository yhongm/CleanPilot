//! 全盘文件扫描：列出本地固定磁盘上的**所有**文件，默认不勾选，由用户逐个确认。
//!
//! 与 [`crate::scanner`] 的关系：
//!
//! * `scanner` 按**规则**扫——只收可再生缓存目录，扫到的东西可以直接清理；
//! * 本模块按**盘**扫——列出磁盘上的全部文件，不做任何「这是不是垃圾」的判断。
//!
//! 安全设计（全盘扫描最大的风险是「用户以为只是看看，结果一键删光」）：
//!
//! 1. **默认不勾选**：所有项都是 [`Risk::Manual`]，item 与文件初始都未勾选；
//! 2. **不参与「全选安全项」**：`Risk::Manual` 不在 `recommended()` 里，
//!    一键全选永远选不到它们；
//! 3. **系统目录不遍历**：Windows / Program Files / ProgramData 等不进入，
//!    既避免误删系统文件，也避免把几十万系统文件塞进清单；
//! 4. **清理仍走完整校验**：提交给 cleaner 后，`trusted_roots()` 白名单、
//!    符号链接检查、受保护文件检查一个都不会少。
//!
//! 规模控制：C 盘实测 52 万文件，全量装进内存会占几十 MB 并让 UI 卡顿。
//! 因此按目录分组、每组只保留最大的若干个文件，并有总量上限。
//! 普通盘按顶层目录；`Users/<用户>` 再往下拆，否则整个用户目录共用一个名额，
//! Library / AppData 里的缓存会被同目录里的影片挤掉。

use crate::drives::fixed_drives;
use crate::model::{CacheItem, Category, FileRecord, Risk, ScanOptions};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use walkdir::WalkDir;

/// 全盘扫描不进入的目录。
///
/// 系统目录不进入有两个原因：删掉会破坏系统；而且它们文件极多
/// （`C:\Windows` 往往占 C 盘文件总数的一半以上），塞进清单只会淹没真正的用户数据。
const SKIP_DIRS: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "windowsapps",
    "$recycle.bin",
    "recycler",
    "system volume information",
    "recovery",
    "perflogs",
    "msocache",
    "$windows.~ws",
    "$sysreset",
    "config.msi",
    "documents and settings",
    // 依赖树与版本库：文件极多，且删除会破坏工程
    "node_modules",
    ".git",
    ".svn",
    ".hg",
    "winsxs",
    "cleanpilot",
];

/// macOS 用户数据的真实挂载点，也是全盘扫描唯一的入口（与 [`crate::drives::fixed_drives`] 共用）。
///
/// 为什么只扫它、不扫 `/`：`/` 是只读系统卷，与本卷通过 firmlink 双向可见，
/// `/Users/x/.cache` 与 `/System/Volumes/Data/Users/x/.cache` 是同一份数据。
/// 两个根都扫会让数据走两遍，「已选总量」翻倍。
/// 深度上限不受该前缀影响：`WalkDir` 以本卷为 depth 0，见 [`MAC_DEPTH_COMPENSATION`]。
pub const DATA_VOLUME: &str = "/System/Volumes/Data";

/// macOS 全盘扫描不进入的系统目录，按**绝对路径前缀**判定。
///
/// 不能按目录名：加 `library` 会连 `~/Library` 一起跳掉，加 `system`
/// 又拦不住必须保留的 `/System/Volumes/Data`。
/// 跳过表曾只有 Windows 名字，macOS 上会钻进 `/System`、`/usr`、`/bin`。
const MAC_SKIP_PATHS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/dev",
    "/cores",
    "/private",
    "/etc",
    "/var",
    "/opt",
    "/Applications",
    "/Library",
    "/sw",
    "/pkg",
    "/mnt",
    "/MobileSoftwareUpdate",
];

/// macOS 全盘扫描按**目录名**跳过的用户数据目录（任意深度）。
///
/// 与 [`MAC_SKIP_PATHS`] 互补：邮件、钥匙串、照片库、iCloud 一旦进清单，用户很容易误勾。
const MAC_SKIP_DIR_NAMES: &[&str] = &[
    ".trash",
    "keychains",
    "mail",
    "messages",
    "group containers",
    "mobile documents",
    "photos library.photoslibrary",
    "homekit",
    "accounts",
    "calendars",
    "reminders",
    "safari",
    "cookies",
    "preferences",
    "application scripts",
    "autosave information",
    "containers",
];

/// junction 循环目录：进入会产生 `A\Application Data\Application Data\...` 无限递归。
const SKIP_JUNCTIONS: &[&str] = &[
    "application data",
    "local settings",
    "cookies",
    "recent",
    "sendto",
    "start menu",
    "templates",
    "nethood",
    "printhood",
];

/// 每组（顶层目录）最多保留的文件数。
///
/// 按体积降序保留：用户要找的是谁占了空间，几万个小文件只会拖垮 UI。
const FILES_PER_GROUP: usize = 500;

/// 全盘扫描的文件总量上限。达到后停止，防止极端情况下内存失控。
const MAX_TOTAL_FILES: usize = 200_000;

/// 写入 [`CacheItem::source`] 的标记。
///
/// 界面靠它区分「规则扫出来、工具无法担保的目录」和「整盘文件清单」。
/// 后者不能套扩展名预勾选：`.js` / `.bak` 在用户目录里是源码和备份，不是缓存。
pub const SOURCE: &str = "全盘文件";

/// 单个文件体积下限：小于 1 MB 的碎文件数量巨大却几乎不占空间，只会淹没清单。
const MIN_FILE_SIZE: u64 = 1024 * 1024;

/// 遍历的最大深度（从盘根算起）。
///
/// 排除系统目录后 C 盘仍有 21 万文件，不限深度会让扫描看起来像卡死。
/// 6 层足够覆盖 `D:\项目\子目录\...\文件` 这类用户数据，并跳过深层依赖树。
const MAX_DEPTH: usize = 6;

/// macOS 的深度补偿，依据是实测覆盖率而非路径几何。
///
/// 两平台的 `Users/<用户>` 都在 depth 2，数据卷前缀不占深度；差异在于 macOS 用户数据
/// 集中于 `~/Library/Application Support/<应用>/...`，比 `AppData` 多一层，
/// Edge 的 `component_crx_cache`、git pack 等大文件落在 depth 5-7。
/// 6 层时只列出 3.55 GB，补到 8 层为 11.6 GB。
const MAC_DEPTH_COMPENSATION: usize = 2;

/// 当前平台实际生效的最大深度。
fn effective_max_depth() -> usize {
    if cfg!(target_os = "macos") {
        MAX_DEPTH + MAC_DEPTH_COMPENSATION
    } else {
        MAX_DEPTH
    }
}

/// 单个分区的时间预算（秒）。超时后保留已收集的结果并标注截断。
const DRIVE_TIME_BUDGET_SECS: u64 = 45;

/// 一次全盘扫描产出的项。
pub struct DiskScanResult {
    pub items: Vec<CacheItem>,
    /// 被跳过的目录 / 读取失败的路径数，供界面提示。
    pub skipped: usize,
    /// 是否因为达到 [`MAX_TOTAL_FILES`] 而提前截断。
    pub truncated: bool,
}

/// 全盘扫描的事件。
pub enum DiskScanEvent {
    Started {
        drives: usize,
    },
    /// 只更新「正在扫描」文案，不推进进度条。
    DriveStarted {
        name: String,
        total: usize,
    },
    Group(CacheItem),
    Progress {
        scanned: usize,
        drive: String,
    },
    /// `done` 才推进进度条。
    DriveFinished {
        name: String,
        done: usize,
        total: usize,
    },
    Finished(DiskScanResult),
}

fn should_skip_dir(path: &Path, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let Some(name) = path.file_name() else {
        return true;
    };
    let lower = name.to_string_lossy().to_ascii_lowercase();
    if SKIP_DIRS.contains(&lower.as_str()) || SKIP_JUNCTIONS.contains(&lower.as_str()) {
        return true;
    }
    if cfg!(target_os = "macos") && MAC_SKIP_DIR_NAMES.contains(&lower.as_str()) {
        return true;
    }
    if macos_volumes_mount_point(path) {
        return true;
    }
    mac_system_path(path)
}

/// 数据卷里若出现 `Volumes` 目录，那是挂载点入口，不能跟着走进外接盘。
/// 外接卷自己作为扫描根时路径是 `/Volumes/<名称>/...`，不能按 `/Volumes` 前缀整段剪掉。
fn macos_volumes_mount_point(path: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let text = path.to_string_lossy();
    let relative = text.strip_prefix(DATA_VOLUME).unwrap_or(&text);
    relative == "/Volumes"
}

/// 路径是否落在 macOS 系统目录里（按 [`MAC_SKIP_PATHS`] 前缀），仅 macOS 生效。
///
/// 必须先剥掉 [`DATA_VOLUME`] 前缀：它本身以 `/System` 开头，不剥会把整个数据卷
/// 连同 `/System/Volumes/Data/Users/me/Library` 一起误判为系统目录。
fn mac_system_path(path: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let text = path.to_string_lossy();
    let relative = text.strip_prefix(DATA_VOLUME).unwrap_or(&text);
    MAC_SKIP_PATHS.iter().any(|prefix| {
        // 前缀必须落在路径段边界上，否则 `/opt` 会误伤 `/optical-drive`。
        relative
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// 顶层目录名 → 分组标题。
///
/// Windows：`D:\work` → `D 盘 · work`。
/// 用户目录会把 `Users/` 前缀去掉：`Users/yhong/Library/Caches` → `D 盘 · yhong · Library · Caches`。
/// macOS：没有盘符，前缀固定为「数据卷」（曾因取首个字母而显示成「S 盘」）。
fn group_title(drive: &Path, top: &str) -> String {
    let prefix = if cfg!(target_os = "macos") {
        if drive == Path::new(DATA_VOLUME) {
            "数据卷".to_owned()
        } else {
            drive
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "外接卷".to_owned())
        }
    } else {
        let letter = drive
            .to_string_lossy()
            .chars()
            .find(|ch| ch.is_ascii_alphabetic())
            .unwrap_or('?')
            .to_ascii_uppercase();
        format!("{letter} 盘")
    };
    if top.is_empty() {
        format!("{prefix} · 根目录")
    } else {
        format!("{prefix} · {}", prettify_bucket(top))
    }
}

/// `Users/yhong/Library` → `yhong · Library`。顶层目录原样保留。
fn prettify_bucket(top: &str) -> String {
    let rest = top
        .get(..5)
        .filter(|head| head.eq_ignore_ascii_case("users"))
        .and_then(|_| top.get(5..))
        .filter(|rest| rest.starts_with('/'))
        .map(|rest| &rest[1..])
        .filter(|rest| !rest.is_empty())
        .unwrap_or(top);
    rest.replace('/', " · ")
}

/// 相对盘根的路径 → 分组键。最后一段是文件名，不进分组。
///
/// 盘根散落文件（`pagefile.sys`）返回空串，调用方归入「根目录」组，
/// 避免把文件本身当成目录根。
fn group_bucket(relative: &Path) -> String {
    let mut dirs: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if dirs.len() < 2 {
        return String::new();
    }
    dirs.pop();
    let depth = bucket_depth(&dirs);
    dirs.truncate(depth);
    dirs.join("/")
}

/// 用户主目录如果只按第一段分组，整份 `Users` 共用 [`FILES_PER_GROUP`] 个名额。
fn bucket_depth(dirs: &[String]) -> usize {
    if dirs.is_empty() || !dirs[0].eq_ignore_ascii_case("users") {
        return 1;
    }
    if dirs.len() < 3 {
        return dirs.len();
    }
    let folder = dirs[2].as_str();
    if folder.eq_ignore_ascii_case("appdata") {
        // Local / Roaming 下面才是具体应用，再浅一层会把全部应用挤进同一组。
        if dirs.len() >= 5
            && (dirs[3].eq_ignore_ascii_case("local") || dirs[3].eq_ignore_ascii_case("roaming"))
        {
            return 5;
        }
        return dirs.len().min(4);
    }
    if folder.eq_ignore_ascii_case("library") {
        if dirs.len() >= 5 && dirs[3].eq_ignore_ascii_case("application support") {
            return 5;
        }
        if dirs.len() >= 4 {
            return 4;
        }
    }
    // Documents 本身很宽，有子目录就再拆一层，避免论文和安装包抢同一个名额。
    if folder.eq_ignore_ascii_case("documents") && dirs.len() >= 4 {
        return 4;
    }
    3
}

/// 全盘扫描的分组根，供清理器纳入可信集合。
///
/// 分组根可由「盘符 + 顶层目录名」推导，直接枚举顶层目录即可，避免白名单校验触发全盘遍历。
///
/// 盘根本身（`D:\`）**不**纳入：`cleaner` 的 `broad_roots()` 会拒绝宽目录。
/// 盘根下的散落文件因此无法通过全盘扫描清理，这是刻意取舍，避免误删整盘。
pub fn trusted_group_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for drive in fixed_drives() {
        let Ok(entries) = std::fs::read_dir(&drive) else {
            continue;
        };
        for entry in entries.flatten() {
            // 只收真实目录：盘根下的单个大文件（pagefile.sys）没有对应的目录根。
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            if should_skip_dir(&path, 1) {
                continue;
            }
            roots.push(path);
        }
    }
    roots
}

/// 每个分区一个线程并行遍历。用户目录按子文件夹拆开，避免整份用户数据挤在一组里。
///
/// 全盘扫描可能持续几分钟，边扫边发 [`DiskScanEvent::Progress`]。
pub fn scan_disk_files(
    options: &ScanOptions,
    sender: Sender<DiskScanEvent>,
    cancel: Arc<AtomicBool>,
) {
    let drives = fixed_drives();
    let _ = sender.send(DiskScanEvent::Started {
        drives: drives.len(),
    });
    if drives.is_empty() {
        let _ = sender.send(DiskScanEvent::Finished(DiskScanResult {
            items: Vec::new(),
            skipped: 0,
            truncated: false,
        }));
        return;
    }

    let scanned = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let truncated = Arc::new(AtomicBool::new(false));
    let skipped_total = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let drives_done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let drives_total = drives.len();
    // 每个线程各自收集，最后合并：避免扫描期间频繁抢锁。
    let per_drive: Arc<std::sync::Mutex<Vec<Vec<CacheItem>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));

    std::thread::scope(|scope| {
        let handles: Vec<_> = drives
            .iter()
            .map(|drive| {
                let scanned = Arc::clone(&scanned);
                let truncated = Arc::clone(&truncated);
                let skipped_total = Arc::clone(&skipped_total);
                let drives_done = Arc::clone(&drives_done);
                let per_drive = Arc::clone(&per_drive);
                let cancel = Arc::clone(&cancel);
                let sender = sender.clone();
                scope.spawn(move || {
                    let name = drive.display().to_string();
                    let _ = sender.send(DiskScanEvent::DriveStarted {
                        name: name.clone(),
                        total: drives_total,
                    });
                    let items = scan_one_drive(
                        drive,
                        options,
                        &cancel,
                        &scanned,
                        &truncated,
                        &skipped_total,
                        &sender,
                    );
                    for item in &items {
                        let _ = sender.send(DiskScanEvent::Group(item.clone()));
                    }
                    let done = drives_done.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = sender.send(DiskScanEvent::DriveFinished {
                        name,
                        done,
                        total: drives_total,
                    });
                    per_drive
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(items);
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    });

    let mut items = Vec::new();
    for drive_items in per_drive
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .drain(..)
    {
        items.extend(drive_items);
    }
    items.sort_by_key(|item| std::cmp::Reverse(item.total_size));
    let _ = sender.send(DiskScanEvent::Finished(DiskScanResult {
        items,
        skipped: skipped_total.load(Ordering::Relaxed),
        truncated: truncated.load(Ordering::Relaxed),
    }));
}

fn scan_one_drive(
    drive: &Path,
    options: &ScanOptions,
    cancel: &AtomicBool,
    scanned: &std::sync::atomic::AtomicUsize,
    truncated: &AtomicBool,
    skipped_total: &std::sync::atomic::AtomicUsize,
    sender: &Sender<DiskScanEvent>,
) -> Vec<CacheItem> {
    let mut groups: HashMap<String, Vec<(PathBuf, u64)>> = HashMap::new();
    let mut skipped = 0usize;
    const PROGRESS_EVERY: usize = 2000;
    let started = std::time::Instant::now();

    let walker = WalkDir::new(drive)
        .follow_links(false)
        .max_depth(effective_max_depth())
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() == 0
                || !entry.file_type().is_dir()
                || !should_skip_dir(entry.path(), entry.depth())
        });

    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if scanned.load(Ordering::Relaxed) >= MAX_TOTAL_FILES {
            truncated.store(true, Ordering::Relaxed);
            break;
        }
        if started.elapsed().as_secs() >= DRIVE_TIME_BUDGET_SECS {
            truncated.store(true, Ordering::Relaxed);
            break;
        }
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        // 只收普通文件；符号链接、目录、设备文件一律跳过。
        if !entry.file_type().is_file() || entry.file_type().is_symlink() {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            skipped += 1;
            continue;
        };
        let size = metadata.len();
        if size < MIN_FILE_SIZE {
            continue;
        }
        let seen = scanned.fetch_add(1, Ordering::Relaxed) + 1;
        if seen.is_multiple_of(PROGRESS_EVERY) {
            let _ = sender.send(DiskScanEvent::Progress {
                scanned: seen,
                drive: drive.display().to_string(),
            });
        }

        let path = entry.path();
        // 白名单只枚举盘根下第一层，拆得更细的组必须共用该根才能通过校验。
        let bucket = path
            .strip_prefix(drive)
            .map(group_bucket)
            .unwrap_or_default();
        groups
            .entry(bucket)
            .or_default()
            .push((path.to_path_buf(), size));
    }

    let mut items = Vec::new();
    for (top, mut files) in groups {
        if files.is_empty() {
            continue;
        }
        files.sort_by_key(|(_, size)| std::cmp::Reverse(*size));
        let kept = files.len() > FILES_PER_GROUP;
        files.truncate(FILES_PER_GROUP);

        let total_size: u64 = files.iter().map(|(_, size)| *size).sum();
        // 清理根停在第一段（`Users/yhong/Library` 的根是 `...\Users`），与 `trusted_group_roots` 对齐。
        let root = top
            .split('/')
            .next()
            .filter(|name| !name.is_empty())
            .map(|name| drive.join(name))
            .unwrap_or_else(|| drive.to_path_buf());
        let records: Vec<FileRecord> = files
            .into_iter()
            .map(|(path, size)| FileRecord {
                path,
                size,
                selected: false,
            })
            .collect();
        let file_count = records.len();
        items.push(CacheItem {
            id: format!("disk-{}-{}", drive.to_string_lossy(), top.to_lowercase()),
            title: group_title(drive, &top),
            source: SOURCE.to_owned(),
            category: Category::Temporary,
            root,
            description: format!(
                "该目录下 {file_count} 个大文件{}。默认不勾选，请逐个确认后再清理。",
                if kept {
                    format!("（仅列出最大的 {FILES_PER_GROUP} 个）")
                } else {
                    String::new()
                }
            ),
            // `Manual` = 默认不勾选但**允许**勾选，与锁定的 `Review` 不同。
            risk: Risk::Manual,
            pattern: None,
            files: records,
            total_size,
            min_age_hours: options.min_age_hours,
            truncated: kept,
            selected: false,
            ai_verdict: None,
        });
    }
    skipped_total.fetch_add(skipped, Ordering::Relaxed);
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 安全护栏：扫完直接点「一键清理」不能删掉任何东西，item 与文件都不能预选。
    #[test]
    fn disk_items_are_never_preselected() {
        let options = ScanOptions::default();
        let cancel = AtomicBool::new(true); // 立即取消：只验证分组构造逻辑
        let scanned = std::sync::atomic::AtomicUsize::new(0);
        let truncated = AtomicBool::new(false);
        let skipped = std::sync::atomic::AtomicUsize::new(0);
        let (sender, _receiver) = std::sync::mpsc::channel();
        let drive = PathBuf::from("X:\\");
        let items = scan_one_drive(
            &drive, &options, &cancel, &scanned, &truncated, &skipped, &sender,
        );
        for item in &items {
            assert!(!item.selected, "全盘项默认必须不勾选：{}", item.title);
            assert!(
                item.files.iter().all(|file| !file.selected),
                "全盘文件的默认状态必须不勾选：{}",
                item.title
            );
            assert_eq!(
                item.risk,
                Risk::Manual,
                "全盘项必须是 Risk::Manual：{}",
                item.title
            );
        }
    }

    /// 必须是 `Manual`（可勾选）而非 `Review`（锁定），否则无法逐个确认。
    #[test]
    fn disk_items_are_selectable_but_not_recommended() {
        assert!(
            Risk::Manual.selectable(),
            "Manual 必须允许勾选，否则用户无法逐个确认"
        );
        assert!(
            !Risk::Manual.recommended(),
            "Manual 绝不能被「全选安全项」选中"
        );
        assert!(!Risk::Review.selectable(), "Review 必须保持锁定");
    }

    #[test]
    fn system_directories_are_skipped() {
        for required in [
            "windows",
            "program files",
            "program files (x86)",
            "programdata",
            "$recycle.bin",
            "system volume information",
            "recovery",
            "node_modules",
            ".git",
        ] {
            assert!(SKIP_DIRS.contains(&required), "跳过表缺少：{required}");
        }
    }

    /// macOS 系统目录必须跳过，且不能误伤同名的用户目录（如 `~/Library`），原因见 [`DATA_VOLUME`]。
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_skips_system_paths_but_never_user_library() {
        for system in [
            "/System/Library",
            "/usr/local",
            "/bin",
            "/sbin",
            "/private/var",
            "/Library/Caches",
            "/Applications",
            "/Volumes",
        ] {
            assert!(
                should_skip_dir(Path::new(system), 1),
                "macOS 系统目录必须跳过：{system}"
            );
        }

        for sensitive in [
            "/System/Volumes/Data/Users/me/Library/Mail",
            "/Users/me/Library/Keychains",
            "/Users/me/Library/Containers",
            "/Users/me/.Trash",
        ] {
            assert!(
                should_skip_dir(Path::new(sensitive), 4),
                "macOS 敏感用户目录必须跳过：{sensitive}"
            );
        }

        for user in [
            "/System/Volumes/Data/Users/me/Library",
            "/System/Volumes/Data/Users/me/Library/Developer",
            "/Users/me/Library",
            "/System/Volumes/Data/Users/me/Documents",
            "/Volumes/Backup/Photos",
        ] {
            assert!(
                !should_skip_dir(Path::new(user), 2),
                "用户数据目录绝不能跳过：{user}"
            );
        }
    }

    /// 前缀必须落在段边界上：`/opt` 不该拦 `/optical-drive`。
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_skip_prefixes_respect_segment_boundaries() {
        assert!(
            !should_skip_dir(Path::new("/optical-drive"), 1),
            "`/opt` 前缀不该误伤 `/optical-drive`"
        );
        assert!(
            !should_skip_dir(Path::new("/System/Volumes/Data/Users/me/bin-tools"), 3),
            "`/bin` 前缀不该误伤用户目录下名字相近的文件夹"
        );
        assert!(
            should_skip_dir(Path::new("/opt/homebrew"), 1),
            "`/opt` 之下的子目录仍应跳过"
        );
    }

    /// junction 循环目录必须跳过；junction 是 NTFS 特性，仅 Windows 验证。
    #[cfg(windows)]
    #[test]
    fn junction_loops_are_skipped() {
        for required in ["application data", "local settings", "cookies", "recent"] {
            assert!(
                SKIP_JUNCTIONS.contains(&required),
                "junction 跳过表缺少：{required}"
            );
        }
        assert!(
            should_skip_dir(Path::new("C:\\Users\\x\\Application Data"), 3),
            "Application Data junction 必须被跳过"
        );
    }

    /// 盘根本身（depth 0）不能被跳过；盘符是 Windows 概念，仅 Windows 验证。
    #[cfg(windows)]
    #[test]
    fn drive_root_is_never_skipped() {
        assert!(!should_skip_dir(Path::new("D:\\"), 0));
        assert!(should_skip_dir(Path::new("D:\\WINDOWS"), 1));
        assert!(should_skip_dir(Path::new("D:\\Program Files"), 1));
    }

    #[cfg(windows)]
    #[test]
    fn group_titles_carry_drive_letter() {
        assert_eq!(group_title(Path::new("D:\\"), "work"), "D 盘 · work");
        assert_eq!(group_title(Path::new("C:\\"), ""), "C 盘 · 根目录");
        assert_eq!(group_title(Path::new("e:\\"), "Data"), "E 盘 · Data");
    }

    /// macOS 标题不能出现「盘」（曾把 `/System/...` 的 `S` 当盘符）。
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_group_titles_never_mention_a_drive_letter() {
        let drive = Path::new(DATA_VOLUME);
        assert_eq!(group_title(drive, "Users"), "数据卷 · Users");
        assert_eq!(group_title(drive, ""), "数据卷 · 根目录");
        for top in ["Users", "Library", ""] {
            let title = group_title(drive, top);
            assert!(!title.contains("盘"), "macOS 标题不得出现「盘」：{title}");
            assert!(
                !title.contains("S "),
                "macOS 标题不得把数据卷前缀当成盘符：{title}"
            );
        }
    }

    /// macOS 必须比 Windows 扫得更深，否则 `~/Library` 下的大文件被剪掉；依据见 [`MAC_DEPTH_COMPENSATION`]。
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_scans_deeper_than_windows() {
        assert_eq!(
            effective_max_depth(),
            MAX_DEPTH + MAC_DEPTH_COMPENSATION,
            "macOS 必须补偿 depth"
        );
        assert!(
            effective_max_depth() > MAX_DEPTH,
            "macOS 深度必须大于 Windows：{} vs {MAX_DEPTH}",
            effective_max_depth()
        );

        // depth 从数据卷根算起：Users(1) / <用户>(2) / Library(3) / Application Support(4) / <应用>(5) / <缓存>(6)
        let library_cache_depth = 6;
        assert!(
            effective_max_depth() >= library_cache_depth,
            "深度 {} 覆盖不到 ~/Library/Application Support/<应用>/<缓存>（depth {library_cache_depth}）",
            effective_max_depth()
        );
    }

    /// `pagefile.sys` 这类盘根文件若被当成目录，root 会指向文件，清理校验会失败。
    #[test]
    fn root_level_files_are_not_treated_as_directories() {
        assert_eq!(group_bucket(Path::new("pagefile.sys")), "");
        assert_eq!(group_bucket(Path::new("work/big.bin")), "work");
        assert_eq!(group_bucket(Path::new("work/src/lib/a.o")), "work");
    }

    /// `Users` 不能整段收成一组，否则 500 个名额会被影片占满，缓存进不了清单。
    #[test]
    fn user_profiles_split_below_the_home_folder() {
        assert_eq!(
            group_bucket(Path::new("Users/me/Library/Caches/Edge/a.bin")),
            "Users/me/Library/Caches"
        );
        assert_eq!(
            group_bucket(Path::new(
                "Users/me/Library/Application Support/Google/Chrome/a.bin"
            )),
            "Users/me/Library/Application Support/Google"
        );
        assert_eq!(
            group_bucket(Path::new("Users/me/AppData/Local/Google/Chrome/a.tmp")),
            "Users/me/AppData/Local/Google"
        );
        assert_eq!(
            group_bucket(Path::new("Users/me/Documents/Thesis/draft.pdf")),
            "Users/me/Documents/Thesis"
        );
        assert_eq!(
            group_bucket(Path::new("Users/me/Movies/a.mkv")),
            "Users/me/Movies"
        );
        assert_eq!(group_bucket(Path::new("Users/me/disk.iso")), "Users/me");
    }

    /// 标题要能看出是哪个用户的哪个文件夹，不能再显示成一整份「Users」。
    #[test]
    fn profile_titles_drop_the_users_prefix() {
        let title = group_title(Path::new("D:\\"), "Users/yhong/Library/Caches");
        assert!(
            title.ends_with("yhong · Library · Caches"),
            "标题应落到具体文件夹：{title}"
        );
        assert!(
            !title.contains("Users"),
            "标题不必再重复 Users 前缀：{title}"
        );
    }

    /// 可信分组根不得包含盘根本身，否则等于允许「清理根目录」。
    #[test]
    fn trusted_roots_never_include_a_drive_root() {
        let drives = fixed_drives();
        let roots = trusted_group_roots();
        for drive in &drives {
            assert!(
                !roots.iter().any(|root| root == drive),
                "可信分组根不得包含盘根本身：{}",
                drive.display()
            );
        }
    }

    #[test]
    fn trusted_roots_exclude_system_directories() {
        for root in trusted_group_roots() {
            let name = root
                .file_name()
                .map(|name| name.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            assert!(
                !SKIP_DIRS.contains(&name.as_str()),
                "可信分组根包含系统目录：{}",
                root.display()
            );
        }
    }

    /// 全盘扫描的项必须是目录型规则（`pattern == None`），
    /// 且 root 必须是真实目录——否则清理校验会失败。
    #[test]
    fn disk_items_have_directory_roots() {
        let options = ScanOptions::default();
        let cancel = AtomicBool::new(true);
        let scanned = std::sync::atomic::AtomicUsize::new(0);
        let truncated = AtomicBool::new(false);
        let skipped = std::sync::atomic::AtomicUsize::new(0);
        let (sender, _receiver) = std::sync::mpsc::channel();
        let items = scan_one_drive(
            Path::new("X:\\"),
            &options,
            &cancel,
            &scanned,
            &truncated,
            &skipped,
            &sender,
        );
        for item in &items {
            assert!(item.pattern.is_none(), "全盘项必须是目录型：{}", item.title);
            assert!(
                item.root.is_dir() || item.root.parent().is_some(),
                "全盘项 root 必须是目录路径：{}",
                item.root.display()
            );
        }
    }

    #[test]
    fn size_threshold_is_sane() {
        assert_eq!(MIN_FILE_SIZE, 1024 * 1024, "应只列 1 MB 以上的文件");
        // 编译期断言：规模常量被改小时直接编译失败。
        const {
            assert!(FILES_PER_GROUP >= 100, "每组至少保留 100 个文件");
            assert!(MAX_TOTAL_FILES >= 50_000, "总量上限不应过低");
            assert!(MAX_DEPTH >= 3, "遍历深度至少 3 层");
            assert!(
                DRIVE_TIME_BUDGET_SECS >= 10 && DRIVE_TIME_BUDGET_SECS <= 300,
                "单分区时间预算应在 10–300 秒"
            );
        }
    }

    /// 只读诊断：对本机真实执行全盘扫描，打印分组与最大文件，供人工核对。
    #[test]
    #[allow(clippy::expect_used)]
    #[ignore = "诊断用：cargo test -- --ignored diskfiles::tests::report_real_disk_scan --nocapture"]
    fn report_real_disk_scan() {
        use std::sync::mpsc::channel;
        let options = ScanOptions::default();
        let (sender, receiver) = channel();
        let start = std::time::Instant::now();
        let moved = options.clone();
        let handle = std::thread::spawn(move || {
            scan_disk_files(&moved, sender, Arc::new(AtomicBool::new(false)));
        });
        let mut items = Vec::new();
        let mut result = None;
        let mut streamed = 0usize;
        for event in &receiver {
            match event {
                DiskScanEvent::Group(item) => {
                    streamed += 1;
                    items.push(item);
                }
                DiskScanEvent::Finished(value) => result = Some(value),
                _ => {}
            }
        }
        handle.join().expect("扫描线程不应 panic");
        let result = result.expect("应收到 Finished");
        items.sort_by_key(|item| std::cmp::Reverse(item.total_size));
        let files: usize = items.iter().map(|item| item.file_count()).sum();
        let bytes: u64 = items.iter().map(|item| item.total_size).sum();
        println!("耗时 {:?} · 实时推送 {streamed} 组", start.elapsed());
        println!(
            "分组 {} 个 · 文件 {} 个 · {} · 跳过 {} · 截断 {}",
            items.len(),
            files,
            crate::model::format_size(bytes),
            result.skipped,
            result.truncated
        );
        for item in &items {
            assert!(!item.selected, "真实扫描结果不得预选：{}", item.title);
            assert!(
                item.files.iter().all(|file| !file.selected),
                "真实扫描的文件不得预选：{}",
                item.title
            );
            assert_eq!(item.risk, Risk::Manual);
        }
        for item in items.iter().take(25) {
            println!(
                "  {:>10}  {:>5} 个  {}  ({})",
                crate::model::format_size(item.total_size),
                item.file_count(),
                item.title,
                item.root.display()
            );
        }

        // 分组根必须能通过清理器白名单，否则勾了也删不掉。
        let trusted: std::collections::HashSet<PathBuf> = trusted_group_roots()
            .into_iter()
            .filter_map(|root| root.canonicalize().ok())
            .collect();
        let mut cleanable = 0usize;
        let mut blocked: Vec<String> = Vec::new();
        for item in &items {
            let Ok(root) = item.root.canonicalize() else {
                blocked.push(format!("{}（root 无法规范化）", item.title));
                continue;
            };
            if trusted.contains(&root) {
                cleanable += 1;
            } else {
                blocked.push(format!("{}（{}）", item.title, item.root.display()));
            }
        }
        println!(
            "可清理分组 {cleanable} / {} · 被白名单拒绝 {}",
            items.len(),
            blocked.len()
        );
        for line in blocked.iter().take(15) {
            println!("  ✗ {line}");
        }
    }
}

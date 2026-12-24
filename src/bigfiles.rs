use crate::config;
use crate::model::{BigFileOptions, BigFileRecord, BigFileState, BigScanSummary, MoveSummary};
use anyhow::{Context, Result, bail};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

const BATCH_SIZE: usize = 10;

pub enum BigScanEvent {
    Started {
        roots: usize,
    },
    /// 只更新「正在检查」文案。
    RootStarted {
        title: String,
        index: usize,
        total: usize,
    },
    /// `done` 才推进进度条。
    RootFinished {
        done: usize,
        total: usize,
        title: String,
    },
    Progress {
        scanned: usize,
        matched: usize,
    },
    Item(BigFileRecord),
    Warning(String),
    Finished(BigScanSummary),
}

pub enum MoveEvent {
    Progress {
        completed: usize,
        total: usize,
        bytes: u64,
    },
    Finished(MoveSummary),
}

/// 默认只扫描用户内容目录，绝不遍历系统盘根目录或程序安装目录。
pub fn default_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for candidate in [
        dirs::desktop_dir(),
        dirs::download_dir(),
        dirs::document_dir(),
        dirs::video_dir(),
        dirs::picture_dir(),
        dirs::audio_dir(),
    ]
    .into_iter()
    .flatten()
    {
        if candidate.is_dir() {
            roots.push(candidate);
        }
    }
    if roots.is_empty()
        && let Some(home) = dirs::home_dir().filter(|path| path.is_dir())
    {
        for name in [
            "Desktop",
            "Downloads",
            "Documents",
            "Videos",
            "Pictures",
            "Music",
        ] {
            let path = home.join(name);
            if path.is_dir() {
                roots.push(path);
            }
        }
    }
    dedup_paths(&mut roots);
    roots
}

fn dedup_paths(paths: &mut Vec<PathBuf>) {
    let mut seen = HashSet::new();
    paths.retain(|path| {
        let key = path
            .canonicalize()
            .unwrap_or_else(|_| path.clone())
            .to_string_lossy()
            .to_lowercase();
        seen.insert(key)
    });
}

const EXCLUDED_DIRS: [&str; 16] = [
    "appdata",
    "$recycle.bin",
    "system volume information",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "cleanpilot",
    "node_modules",
    ".git",
    ".svn",
    "windowsapps",
    "recovery",
    "perflogs",
    "msocache",
    "$windows.~ws",
];

fn is_excluded_dir(path: &Path, depth: usize, target: Option<&Path>) -> bool {
    if depth == 0 {
        return false;
    }
    if let Some(target) = target
        && path == target
    {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if EXCLUDED_DIRS.contains(&name.as_str()) {
        return true;
    }
    // 自定义根若指到 home，也不能钻进 Library / 废纸篓。Windows 上叫 Library 的普通文件夹仍应扫描。
    cfg!(target_os = "macos") && matches!(name.as_str(), "library" | ".trash")
}

/// 系统关键文件与符号链接永不作为移动候选。
fn is_system_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    const SYSTEM_NAMES: [&str; 9] = [
        "pagefile.sys",
        "hiberfil.sys",
        "swapfile.sys",
        "ntuser.dat",
        "desktop.ini",
        "thumbs.db",
        "bootmgr",
        "ntldr",
        "dumps",
    ];
    if SYSTEM_NAMES.contains(&name.as_str()) || name.starts_with("~$") {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "sys" | "dll" | "drv" | "efi" | "lnk" | "msi" | "pdb" | "vhd" | "vhdx"
    )
}

fn days_since(modified: Option<SystemTime>) -> u64 {
    let Some(modified) = modified else {
        return 0;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age.as_secs() / 86_400)
        .unwrap_or(0)
}

pub fn scan_async(options: BigFileOptions, sender: Sender<BigScanEvent>, cancel: Arc<AtomicBool>) {
    let mut roots = options.roots.clone();
    if roots.is_empty() {
        roots = default_roots();
    }
    roots.retain(|root| root.is_dir());
    dedup_paths(&mut roots);
    let target = validate_target(&options.move_target).ok();
    let _ = sender.send(BigScanEvent::Started { roots: roots.len() });

    let threshold = options
        .min_size_mb
        .saturating_mul(1024 * 1024)
        .max(1024 * 1024);
    let min_age = Duration::from_secs(options.min_age_days.saturating_mul(86_400));
    let mut summary = BigScanSummary::default();
    let mut found: Vec<BigFileRecord> = Vec::new();

    let roots_total = roots.len();
    for (index, root) in roots.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            summary.cancelled = true;
            break;
        }
        let title = root.display().to_string();
        let _ = sender.send(BigScanEvent::RootStarted {
            title: title.clone(),
            index: index + 1,
            total: roots_total,
        });
        let walker = WalkDir::new(root)
            .follow_links(false)
            .max_open(32)
            .into_iter()
            .filter_entry(|entry| !is_excluded_dir(entry.path(), entry.depth(), target.as_deref()));
        for entry in walker {
            if cancel.load(Ordering::Relaxed) {
                summary.cancelled = true;
                break;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    summary.warnings += 1;
                    let _ = sender.send(BigScanEvent::Warning(format!(
                        "目录读取受限，已跳过：{error}"
                    )));
                    continue;
                }
            };
            let path = entry.path();
            if !entry.file_type().is_file() || entry.file_type().is_symlink() {
                continue;
            }
            summary.scanned += 1;
            if is_system_file(path) {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                summary.warnings += 1;
                continue;
            };
            if metadata.len() < threshold {
                continue;
            }
            let modified = metadata.modified().ok();
            if options.min_age_days > 0
                && modified.is_some_and(|time| {
                    SystemTime::now()
                        .duration_since(time)
                        .is_ok_and(|age| age < min_age)
                })
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let record = BigFileRecord {
                id: format!("big-{:04}", found.len() + 1),
                extension: path
                    .extension()
                    .and_then(|value| value.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                name,
                path: path.to_path_buf(),
                size: metadata.len(),
                modified_days: days_since(modified),
                root: root.clone(),
                selected: false,
                state: BigFileState::Found,
            };
            // 边扫边推，收尾时 UI 再按体积截断到 max_results。
            found.push(record.clone());
            let _ = sender.send(BigScanEvent::Item(record));
            if summary.scanned % 400 == 0 {
                let _ = sender.send(BigScanEvent::Progress {
                    scanned: summary.scanned,
                    matched: found.len(),
                });
            }
        }
        let done = index + 1;
        let _ = sender.send(BigScanEvent::RootFinished {
            done,
            total: roots_total,
            title,
        });
        if summary.cancelled {
            break;
        }
    }

    found.sort_by_key(|record| std::cmp::Reverse(record.size));
    found.truncate(options.max_results.clamp(1, 2000));
    summary.matched = found.len();
    summary.bytes = found.iter().map(|record| record.size).sum();
    let _ = sender.send(BigScanEvent::Progress {
        scanned: summary.scanned,
        matched: summary.matched,
    });
    let _ = sender.send(BigScanEvent::Finished(summary));
}

#[derive(Clone, Serialize, Deserialize)]
struct MoveEntry {
    source: PathBuf,
    destination: PathBuf,
    size: u64,
    status: String,
    method: String,
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct MoveReport {
    created_at: String,
    target: PathBuf,
    entries: Vec<MoveEntry>,
    completed: bool,
}

fn report_dir() -> PathBuf {
    config::data_dir().join("logs")
}

fn new_report_path(prefix: &str) -> PathBuf {
    report_dir().join(format!(
        "{prefix}-{}.json",
        Local::now().format("%Y%m%d-%H%M%S")
    ))
}

fn save_report(path: &Path, report: &MoveReport) -> Result<()> {
    let parent = path.parent().context("恢复清单路径无效")?;
    fs::create_dir_all(parent)?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, serde_json::to_vec_pretty(report)?)?;
    fs::rename(temporary, path)?;
    Ok(())
}

/// 目标目录必须是一个明确、绝对、非系统的普通目录。
pub fn validate_target(raw: &str) -> Result<PathBuf> {
    let raw = raw.trim().trim_matches('"');
    if raw.is_empty() {
        if cfg!(target_os = "macos") {
            bail!("请先填写目标文件夹，例如 /Users/你/大文件归档");
        }
        bail!("请先填写目标文件夹，例如 D:\\大文件归档");
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        if cfg!(target_os = "macos") {
            bail!("目标文件夹需要是绝对路径");
        }
        bail!("目标文件夹需要是绝对路径（请包含盘符）");
    }
    let protected = [
        env_opt("WINDIR"),
        env_opt("PROGRAMFILES"),
        env_opt("PROGRAMFILES(X86)"),
        env_opt("PROGRAMDATA"),
        dirs::home_dir(),
    ];
    for base in protected.into_iter().flatten() {
        if canonicalish(&path) == canonicalish(&base) {
            bail!("不能把系统或用户根目录作为移动目标");
        }
    }
    let own = canonicalish(&config::data_dir());
    if canonicalish(&path).starts_with(&own) {
        bail!("不能把本工具的数据目录作为移动目标");
    }
    if path.is_file() {
        bail!("目标路径是一个文件，请选择文件夹");
    }
    fs::create_dir_all(&path).context("无法创建目标文件夹")?;
    let canonical = path.canonicalize().context("目标文件夹无法访问")?;
    if !canonical.is_dir() {
        bail!("目标路径不是文件夹");
    }
    Ok(canonical)
}

fn env_opt(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

fn canonicalish(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn split_name(name: &str) -> (String, String) {
    match name.rfind('.') {
        Some(index) if index > 0 => (name[..index].to_owned(), name[index..].to_owned()),
        _ => (name.to_owned(), String::new()),
    }
}

/// 目标已有同名文件时自动加序号，绝不覆盖。
pub(crate) fn unique_destination(target: &Path, name: &str) -> PathBuf {
    let direct = target.join(name);
    if !direct.exists() {
        return direct;
    }
    let (stem, ext) = split_name(name);
    for index in 1..1000 {
        let candidate = target.join(format!("{stem} ({index}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    target.join(format!("{stem} ({}){ext}", Local::now().format("%H%M%S")))
}

fn validate_source(record: &BigFileRecord) -> Result<()> {
    let metadata = fs::symlink_metadata(&record.path).context("源文件无法访问")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("只允许移动普通文件：{}", record.path.display());
    }
    if is_system_file(&record.path) {
        bail!("系统关键文件受保护：{}", record.path.display());
    }
    if metadata.len() != record.size {
        bail!("文件大小已变化，已跳过：{}", record.path.display());
    }
    Ok(())
}

fn move_one(source: &Path, destination: &Path, size: u64) -> Result<&'static str> {
    if fs::rename(source, destination).is_ok() {
        verify_destination(destination, size)?;
        return Ok("rename");
    }
    // 跨盘：复制并校验后才把源文件移入回收站（可恢复），失败则回滚副本。
    fs::copy(source, destination).context("跨盘复制失败")?;
    if let Err(error) = verify_destination(destination, size) {
        let _ = fs::remove_file(destination);
        return Err(error);
    }
    match trash::delete(source) {
        Ok(()) if !source.exists() => Ok("copy + 回收站"),
        _ => {
            let _ = fs::remove_file(destination);
            bail!("源文件无法移入回收站，已回滚副本（原文件未改动）")
        }
    }
}

fn verify_destination(destination: &Path, size: u64) -> Result<()> {
    let metadata = fs::metadata(destination).context("目标文件校验失败")?;
    if metadata.len() != size {
        bail!("目标文件大小不一致，已停止移动");
    }
    Ok(())
}

pub fn move_async(
    files: Vec<BigFileRecord>,
    target_raw: String,
    sender: Sender<MoveEvent>,
    cancel: Arc<AtomicBool>,
) {
    let summary = move_files(&files, &target_raw, &sender, &cancel);
    let _ = sender.send(MoveEvent::Finished(summary));
}

fn move_files(
    files: &[BigFileRecord],
    target_raw: &str,
    sender: &Sender<MoveEvent>,
    cancel: &AtomicBool,
) -> MoveSummary {
    let mut summary = MoveSummary::default();
    let selected: Vec<&BigFileRecord> = files
        .iter()
        .filter(|record| record.selected && record.state == BigFileState::Found)
        .collect();
    let total = selected.len();
    if total == 0 {
        summary.message = "没有勾选任何大文件".to_owned();
        return summary;
    }
    let target = match validate_target(target_raw) {
        Ok(path) => path,
        Err(error) => {
            summary.failed = true;
            summary.message = format!("目标文件夹无效：{error}");
            return summary;
        }
    };
    if selected.iter().any(|record| {
        record
            .path
            .parent()
            .is_some_and(|parent| canonicalish(parent) == target)
    }) {
        summary.failed = true;
        summary.message = "目标文件夹不能是源文件所在目录；请换一个归档位置".to_owned();
        return summary;
    }

    let report_path = new_report_path("move");
    let mut report = MoveReport {
        created_at: Local::now().to_rfc3339(),
        target: target.clone(),
        entries: selected
            .iter()
            .map(|record| MoveEntry {
                source: record.path.clone(),
                destination: PathBuf::new(),
                size: record.size,
                status: "pending".to_owned(),
                method: String::new(),
                error: None,
            })
            .collect(),
        completed: false,
    };
    if let Err(error) = save_report(&report_path, &report) {
        summary.failed = true;
        summary.message = format!("无法创建恢复清单，已取消移动：{error}");
        return summary;
    }
    summary.report_path = Some(report_path.clone());

    for (batch_index, batch) in selected.chunks(BATCH_SIZE).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            summary.failed = true;
            summary.message = "移动已取消；未处理的文件保持原样".to_owned();
            break;
        }
        let mut batch_failed = false;
        for (offset, record) in batch.iter().enumerate() {
            let index = batch_index * BATCH_SIZE + offset;
            let destination = unique_destination(&target, &record.name);
            if let Err(error) = validate_source(record) {
                report.entries[index].status = "skipped".to_owned();
                report.entries[index].error = Some(error.to_string());
                summary.skipped_files += 1;
                continue;
            }
            match move_one(&record.path, &destination, record.size) {
                Ok(method) => {
                    report.entries[index].status = "moved".to_owned();
                    report.entries[index].destination = destination;
                    report.entries[index].method = method.to_owned();
                    summary.moved_files += 1;
                    summary.moved_bytes = summary.moved_bytes.saturating_add(record.size);
                }
                Err(error) => {
                    report.entries[index].status = "failed".to_owned();
                    report.entries[index].error = Some(error.to_string());
                    summary.failed = true;
                    summary.message = format!("移动已停止：{error}");
                    batch_failed = true;
                    break;
                }
            }
        }
        let _ = save_report(&report_path, &report);
        let completed = (batch_index * BATCH_SIZE + batch.len()).min(total);
        let _ = sender.send(MoveEvent::Progress {
            completed,
            total,
            bytes: summary.moved_bytes,
        });
        if batch_failed {
            break;
        }
    }

    report.completed = !summary.failed;
    let _ = save_report(&report_path, &report);
    if summary.message.is_empty() {
        summary.message = format!(
            "已移动 {} 个文件 · {}（可从恢复清单撤销）",
            summary.moved_files,
            crate::model::format_size(summary.moved_bytes)
        );
    }
    summary
}

/// 撤销最近一次移动；原位置有同名文件时自动改名。
pub fn restore_last() -> Result<String> {
    let dir = report_dir();
    let mut reports: Vec<PathBuf> = fs::read_dir(&dir)
        .context("没有找到恢复清单")?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("move-") && name.ends_with(".json"))
        })
        .collect();
    reports.sort();
    let Some(path) = reports.last() else {
        bail!("没有可撤销的移动记录");
    };
    let bytes = fs::read(path).context("无法读取恢复清单")?;
    let report: MoveReport = serde_json::from_slice(&bytes).context("恢复清单格式无效")?;
    let mut restored = 0usize;
    let mut skipped = 0usize;
    let mut entries = Vec::new();
    for entry in &report.entries {
        let mut result: MoveEntry = (*entry).clone();
        if entry.status != "moved" || !entry.destination.exists() {
            skipped += 1;
            result.status = "skipped".to_owned();
            entries.push(result);
            continue;
        }
        let Some(parent) = entry.source.parent() else {
            skipped += 1;
            result.status = "skipped".to_owned();
            entries.push(result);
            continue;
        };
        let name = entry
            .source
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("restored");
        let destination = unique_destination(parent, name);
        match move_one(&entry.destination, &destination, entry.size) {
            Ok(method) => {
                restored += 1;
                result.status = "restored".to_owned();
                result.destination = destination;
                result.method = method.to_owned();
            }
            Err(error) => {
                skipped += 1;
                result.status = "failed".to_owned();
                result.error = Some(error.to_string());
            }
        }
        entries.push(result);
    }
    let restore_report = MoveReport {
        created_at: Local::now().to_rfc3339(),
        target: report.target.clone(),
        entries,
        completed: skipped == 0,
    };
    let restore_path = new_report_path("restore");
    save_report(&restore_path, &restore_report)?;
    Ok(format!(
        "已还原 {restored} 个文件，跳过 {skipped} 个 · 清单：{}",
        restore_path.display()
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn system_files_are_protected() {
        assert!(is_system_file(Path::new("C:/Windows/pagefile.sys")));
        assert!(is_system_file(Path::new(
            "C:/Users/me/Downloads/driver.sys"
        )));
        assert!(is_system_file(Path::new(
            "C:/Users/me/Downloads/~$report.docx"
        )));
        assert!(!is_system_file(Path::new(
            "C:/Users/me/Downloads/holiday.mp4"
        )));
    }

    #[test]
    fn target_requires_absolute_path() {
        assert!(validate_target("").is_err());
        assert!(validate_target("归档").is_err());
    }

    #[test]
    fn unique_destination_never_overwrites() {
        let directory = tempfile::tempdir().expect("tempdir");
        fs::write(directory.path().join("movie.mp4"), b"x").expect("write");
        let first = unique_destination(directory.path(), "movie.mp4");
        assert_ne!(first, directory.path().join("movie.mp4"));
        fs::write(&first, b"y").expect("write");
        let second = unique_destination(directory.path(), "movie.mp4");
        assert_ne!(second, first);
        assert_ne!(second, directory.path().join("movie.mp4"));
    }

    #[test]
    fn split_name_keeps_extension() {
        assert_eq!(
            split_name("a.tar.gz"),
            ("a.tar".to_owned(), ".gz".to_owned())
        );
        assert_eq!(split_name("README"), ("README".to_owned(), String::new()));
    }

    #[test]
    fn excluded_dirs_are_case_insensitive() {
        assert!(is_excluded_dir(Path::new("C:/Users/me/AppData"), 1, None));
        assert!(is_excluded_dir(
            Path::new("C:/Users/me/NODE_MODULES"),
            1,
            None
        ));
        assert!(!is_excluded_dir(
            Path::new("C:/Users/me/Downloads"),
            1,
            None
        ));
        assert!(!is_excluded_dir(Path::new("C:/Users/me"), 0, None));
    }
}

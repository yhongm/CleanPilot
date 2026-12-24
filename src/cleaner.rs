use crate::config;
use crate::model::{CleanupFile, CleanupSummary, DeleteMode};
use crate::rules::discover_rules;
use crate::scanner::{is_protected_file, old_enough};
use anyhow::{Context, Result, bail};
use chrono::Local;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;

/// 单批提交数。回收站用一次 IFileOperation 提交整批，逐个创建 COM 操作是速度瓶颈。
const DELETE_BATCH: usize = 256;
const VALIDATE_CHUNK: usize = 64;

pub enum CleanEvent {
    Progress {
        completed: usize,
        total: usize,
        bytes: u64,
    },
    Finished(CleanupSummary),
}

#[derive(Serialize)]
struct ReportEntry {
    item_id: String,
    path: PathBuf,
    root: PathBuf,
    size: u64,
    status: String,
    error: Option<String>,
}

#[derive(Serialize)]
struct CleanupReport {
    created_at: String,
    method: String,
    entries: Vec<ReportEntry>,
    completed: bool,
}

#[derive(Clone)]
enum Check {
    Ready,
    AlreadyMissing,
    NewOrModified,
    Fail(String),
}

pub fn clean_async(
    files: Vec<CleanupFile>,
    mode: DeleteMode,
    sender: Sender<CleanEvent>,
    cancel: Arc<AtomicBool>,
) {
    let summary = clean(files, mode, &sender, &cancel);
    let _ = sender.send(CleanEvent::Finished(summary));
}

fn clean(
    files: Vec<CleanupFile>,
    mode: DeleteMode,
    sender: &Sender<CleanEvent>,
    cancel: &AtomicBool,
) -> CleanupSummary {
    let mut summary = CleanupSummary {
        permanent: mode.is_permanent(),
        ..CleanupSummary::default()
    };
    let total = files.len();
    if total == 0 {
        summary.message = "没有可清理的文件".to_string();
        return summary;
    }
    let report_path = config::data_dir().join("logs").join(format!(
        "cleanup-{}.json",
        Local::now().format("%Y%m%d-%H%M%S")
    ));
    let mut report = CleanupReport {
        created_at: Local::now().to_rfc3339(),
        method: mode.report_method().to_owned(),
        entries: files
            .iter()
            .map(|file| ReportEntry {
                item_id: file.item_id.clone(),
                path: file.path.clone(),
                root: file.root.clone(),
                size: file.size,
                status: "pending".to_string(),
                error: None,
            })
            .collect(),
        completed: false,
    };
    if let Err(error) = save_report(&report_path, &report) {
        summary.failed = true;
        summary.message = format!("无法创建清理清单，已取消清理：{error}");
        return summary;
    }
    summary.report_path = Some(report_path.clone());
    let trusted = match trusted_roots() {
        Ok(roots) => roots,
        Err(error) => {
            summary.failed = true;
            summary.message = error.to_string();
            return summary;
        }
    };

    // 根目录与宽目录只 canonicalize 一次。
    let mut roots: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    for file in &files {
        roots
            .entry(file.root.clone())
            .or_insert_with(|| file.root.canonicalize().ok());
    }
    let broad = broad_roots();

    // 任何一个文件校验失败就整体取消，不先删一部分再出错。
    let checks = validate_all(&files, &trusted, &roots, &broad);
    let mut ready: Vec<usize> = Vec::new();
    let mut fatal: Option<String> = None;
    for (index, check) in checks.into_iter().enumerate() {
        match check {
            Check::Ready => ready.push(index),
            Check::AlreadyMissing => {
                report.entries[index].status = "already_missing".to_string();
                summary.skipped_files += 1;
            }
            Check::NewOrModified => {
                report.entries[index].status = "skipped_new_or_modified".to_string();
                summary.skipped_files += 1;
            }
            Check::Fail(error) => {
                report.entries[index].status = "failed".to_string();
                report.entries[index].error = Some(error.clone());
                if fatal.is_none() {
                    fatal = Some(error);
                }
            }
        }
    }
    if let Some(error) = fatal {
        summary.failed = true;
        summary.message = format!("安全校验失败，清理已取消且未删除任何文件：{error}");
        let _ = save_report(&report_path, &report);
        return summary;
    }
    let _ = save_report(&report_path, &report);
    let _ = sender.send(CleanEvent::Progress {
        completed: summary.skipped_files,
        total,
        bytes: 0,
    });

    for batch in ready.chunks(DELETE_BATCH) {
        if cancel.load(Ordering::Relaxed) {
            summary.failed = true;
            summary.message = "清理已取消；未处理的文件保持原样".to_string();
            break;
        }
        let paths: Vec<PathBuf> = batch
            .iter()
            .map(|index| files[*index].path.clone())
            .collect();
        let results = match mode {
            DeleteMode::RecycleBin => recycle_batch(&paths),
            DeleteMode::Permanent => delete_batch(&paths),
        };
        let mut stop = false;
        let mut failures = 0usize;
        for (offset, result) in results.into_iter().enumerate() {
            let index = batch[offset];
            match result {
                Ok(()) => {
                    report.entries[index].status = match mode {
                        DeleteMode::RecycleBin => "recycled",
                        DeleteMode::Permanent => "deleted",
                    }
                    .to_owned();
                    summary.deleted_files += 1;
                    summary.deleted_bytes = summary.deleted_bytes.saturating_add(files[index].size);
                }
                Err(error) => {
                    report.entries[index].status = "failed".to_string();
                    report.entries[index].error = Some(error.clone());
                    if !summary.failed {
                        summary.message = if mode.is_permanent() {
                            format!("无法直接删除：{error}。请关闭相关应用后重试")
                        } else {
                            format!("无法移入回收站：{error}。请关闭相关应用后重试")
                        };
                    }
                    summary.failed = true;
                    failures += 1;
                    stop = true;
                }
            }
        }
        let _ = save_report(&report_path, &report);
        let completed = (summary.skipped_files + summary.deleted_files + failures).min(total);
        let _ = sender.send(CleanEvent::Progress {
            completed,
            total,
            bytes: summary.deleted_bytes,
        });
        if stop {
            break;
        }
    }

    report.completed = !summary.failed;
    let _ = save_report(&report_path, &report);
    if summary.message.is_empty() {
        summary.message = format!("已{} {} 个文件", mode.result_label(), summary.deleted_files);
    }
    summary
}

/// 并行只读校验，只做 stat / 路径检查。
fn validate_all(
    files: &[CleanupFile],
    trusted: &HashSet<PathBuf>,
    roots: &HashMap<PathBuf, Option<PathBuf>>,
    broad: &HashSet<PathBuf>,
) -> Vec<Check> {
    let workers = worker_count().min(files.len().max(1));
    let mut out = vec![Check::AlreadyMissing; files.len()];
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let start = next.fetch_add(VALIDATE_CHUNK, Ordering::Relaxed);
                        if start >= files.len() {
                            break;
                        }
                        for (index, file) in
                            files.iter().enumerate().skip(start).take(VALIDATE_CHUNK)
                        {
                            local.push((index, classify(file, trusted, roots, broad)));
                        }
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            for (index, check) in handle.join().unwrap_or_default() {
                out[index] = check;
            }
        }
    });
    out
}

fn classify(
    file: &CleanupFile,
    trusted: &HashSet<PathBuf>,
    roots: &HashMap<PathBuf, Option<PathBuf>>,
    broad: &HashSet<PathBuf>,
) -> Check {
    let Some(root) = roots.get(&file.root).and_then(|value| value.as_deref()) else {
        return Check::Fail("清理根目录无法校验".to_owned());
    };
    let metadata = match fs::symlink_metadata(&file.path) {
        Ok(metadata) => metadata,
        Err(_) => return Check::AlreadyMissing,
    };
    if let Err(error) = validate_prepared(file, root, &metadata, trusted, broad) {
        return Check::Fail(error.to_string());
    }
    if !old_enough(metadata.modified().ok(), file.min_age_hours) {
        return Check::NewOrModified;
    }
    Check::Ready
}

/// 已在废纸篓 / 回收站内的路径不能再「移入废纸篓」（Finder / NSFileManager 常失败），须永久删除。
fn is_inside_trash(path: &Path) -> bool {
    // 测试与跨平台路径会混用 `/` 与 `\`；只靠 `components()` 在 Unix 上拆不开 `C:\$Recycle.Bin\...`。
    path.to_string_lossy().split(['/', '\\']).any(|name| {
        name.eq_ignore_ascii_case(".Trash")
            || name.eq_ignore_ascii_case("$RECYCLE.BIN")
            || name.eq_ignore_ascii_case("RECYCLER")
    })
}

fn explain_delete_error(error: &dyn std::fmt::Display) -> String {
    let text = error.to_string();
    let lower = text.to_ascii_lowercase();
    if cfg!(target_os = "macos")
        && (lower.contains("permission")
            || lower.contains("not permitted")
            || lower.contains("denied")
            || lower.contains("osascript")
            || lower.contains("(-1743)")
            || lower.contains("not authorized"))
    {
        return format!(
            "{text}（macOS 可能需要在「系统设置 → 隐私与安全性」里给智净完全磁盘访问权限）"
        );
    }
    text
}

/// 整批移入回收站，失败时退回逐个处理以保留精确错误。
///
/// macOS 走 `NSFileManager`，不依赖 Finder 自动化权限；已在废纸篓内的文件改为直接删除。
fn recycle_batch(paths: &[PathBuf]) -> Vec<Result<(), String>> {
    let mut results = vec![Ok(()); paths.len()];
    let mut trash_indices = Vec::new();
    let mut purge_indices = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        if is_inside_trash(path) {
            purge_indices.push(index);
        } else {
            trash_indices.push(index);
        }
    }

    if !purge_indices.is_empty() {
        let purge_paths: Vec<PathBuf> = purge_indices
            .iter()
            .map(|&index| paths[index].clone())
            .collect();
        let purged = delete_batch(&purge_paths);
        for (slot, result) in purge_indices.into_iter().zip(purged) {
            results[slot] = result;
        }
    }

    if trash_indices.is_empty() {
        return results;
    }

    let trash_paths: Vec<&Path> = trash_indices
        .iter()
        .map(|&index| paths[index].as_path())
        .collect();
    let batch_error = move_to_trash(&trash_paths);
    if let Some(fallback) = batch_error {
        for &index in &trash_indices {
            results[index] = match move_one_to_trash(&paths[index]) {
                Ok(()) => Ok(()),
                Err(error) => Err(format!("{fallback}；{error}")),
            };
        }
    }
    for &index in &trash_indices {
        if results[index].is_ok() && paths[index].exists() {
            results[index] = Err("删除操作后文件仍存在".to_owned());
        }
    }
    results
}

fn move_to_trash(paths: &[&Path]) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        use trash::TrashContext;
        use trash::macos::{DeleteMethod, TrashContextExtMacos};
        // Finder 方案需要自动化权限，未授权时整批失败且提示含糊；NSFileManager 无此依赖。
        let mut context = TrashContext::default();
        context.set_delete_method(DeleteMethod::NsFileManager);
        context
            .delete_all(paths.iter().copied())
            .err()
            .map(|error| explain_delete_error(&error))
    }
    #[cfg(not(target_os = "macos"))]
    {
        trash::delete_all(paths.iter().copied())
            .err()
            .map(|error| explain_delete_error(&error))
    }
}

fn move_one_to_trash(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use trash::TrashContext;
        use trash::macos::{DeleteMethod, TrashContextExtMacos};
        let mut context = TrashContext::default();
        context.set_delete_method(DeleteMethod::NsFileManager);
        context
            .delete(path)
            .map_err(|error| explain_delete_error(&error))
    }
    #[cfg(not(target_os = "macos"))]
    {
        trash::delete(path).map_err(|error| explain_delete_error(&error))
    }
}

fn delete_batch(paths: &[PathBuf]) -> Vec<Result<(), String>> {
    let workers = worker_count().min(paths.len().max(1));
    let mut out = vec![Err("未处理".to_owned()); paths.len()];
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= paths.len() {
                            break;
                        }
                        let result = remove_one(&paths[index])
                            .map_err(|error| error.to_string())
                            .and_then(|()| {
                                if paths[index].exists() {
                                    Err("删除操作后文件仍存在".to_owned())
                                } else {
                                    Ok(())
                                }
                            });
                        local.push((index, result));
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            for (index, result) in handle.join().unwrap_or_default() {
                out[index] = result;
            }
        }
    });
    out
}

fn remove_one(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(first) => {
            if clear_owner_write(path).is_ok() {
                fs::remove_file(path)
            } else {
                Err(first)
            }
        }
    }
}

/// 去掉只读，便于删除；Unix 上只加所有者写位，避免 `set_readonly(false)` 把权限放成全局可写。
fn clear_owner_write(path: &Path) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if mode & 0o200 == 0 {
            let mut permissions = metadata.permissions();
            permissions.set_mode(mode | 0o200);
            fs::set_permissions(path, permissions)?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut permissions = metadata.permissions();
            if permissions.readonly() {
                permissions.set_readonly(false);
                fs::set_permissions(path, permissions)?;
            }
        }
        Ok(())
    }
}

fn worker_count() -> usize {
    std::env::var("CLEANPILOT_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(4)
                .clamp(2, 8)
        })
        .clamp(1, 16)
}

fn trusted_roots() -> Result<HashSet<PathBuf>> {
    let options = crate::model::ScanOptions::default();
    let mut result = HashSet::new();
    for rule in discover_rules(&options) {
        if let Ok(root) = rule.root.canonicalize() {
            result.insert(root);
        }
    }
    // 全盘扫描的分组根需纳入白名单，否则用户勾选的文件会被拒绝。
    // 安全性不降低：`validate_prepared` 仍校验越界、符号链接与受保护文件，
    // `broad_roots()` 仍拒绝主目录等宽目录。
    for root in crate::diskfiles::trusted_group_roots() {
        if let Ok(root) = root.canonicalize() {
            result.insert(root);
        }
    }
    Ok(result)
}

/// 这些宽目录本身绝不能当清理根：整棵树可删会连带用户数据或系统。
fn broad_roots() -> HashSet<PathBuf> {
    let mut broad = vec![
        dirs::home_dir(),
        dirs::document_dir(),
        dirs::data_dir(),
        dirs::data_local_dir(),
        dirs::download_dir(),
        dirs::desktop_dir(),
        dirs::picture_dir(),
        dirs::audio_dir(),
        dirs::video_dir(),
    ];
    broad.push(std::env::var_os("WINDIR").map(PathBuf::from));
    broad.push(std::env::var_os("PROGRAMFILES").map(PathBuf::from));
    broad.push(std::env::var_os("PROGRAMFILES(X86)").map(PathBuf::from));
    if cfg!(target_os = "macos") {
        // Windows 环境变量在 macOS 上为空，需显式列出。
        // `~/Library` 也算宽目录：Caches 可清，但 Mail / Keychains 绝不能整棵清。
        broad.push(dirs::home_dir().map(|home| home.join("Library")));
        broad.push(Some(PathBuf::from("/")));
        broad.push(Some(PathBuf::from("/System")));
        broad.push(Some(PathBuf::from("/Library")));
        broad.push(Some(PathBuf::from("/Applications")));
        broad.push(Some(PathBuf::from("/Users")));
        broad.push(Some(PathBuf::from("/private")));
        broad.push(Some(PathBuf::from("/usr")));
        broad.push(Some(PathBuf::from("/bin")));
        broad.push(Some(PathBuf::from("/sbin")));
        broad.push(Some(PathBuf::from("/Volumes")));
        broad.push(Some(PathBuf::from(crate::diskfiles::DATA_VOLUME)));
        broad.push(Some(PathBuf::from(format!(
            "{}/Users",
            crate::diskfiles::DATA_VOLUME
        ))));
    }
    broad
        .into_iter()
        .flatten()
        .filter_map(|path| path.canonicalize().ok())
        .collect()
}

/// 测试用完整校验入口；生产路径走 `validate_prepared`。
#[cfg(test)]
fn validate_file(file: &CleanupFile, trusted: &HashSet<PathBuf>) -> Result<()> {
    let root = file.root.canonicalize().context("清理根目录无法校验")?;
    let metadata = fs::symlink_metadata(&file.path).context("文件无法访问")?;
    validate_prepared(file, &root, &metadata, trusted, &broad_roots())
}

fn validate_prepared(
    file: &CleanupFile,
    root: &Path,
    metadata: &fs::Metadata,
    trusted: &HashSet<PathBuf>,
    broad: &HashSet<PathBuf>,
) -> Result<()> {
    if !trusted.contains(root) {
        bail!("目录不在内置清理白名单中：{}", file.root.display());
    }
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("只允许清理普通文件：{}", file.path.display());
    }
    if let Some(pattern) = file.pattern {
        // 文件型规则的根目录可能很宽（下载 / 桌面），约束来自文件名模式。
        let path = file.path.canonicalize().context("文件路径无法校验")?;
        if !path.starts_with(root) || path == root {
            bail!("文件越过清理目录边界：{}", file.path.display());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if !pattern.matches(name) {
            bail!("文件名不匹配垃圾文件模式：{}", path.display());
        }
        if !pattern.allows_protected_extension() && is_protected_file(&path) {
            bail!("数据库、配置或凭据文件受保护：{}", path.display());
        }
        let depth = path
            .strip_prefix(root)
            .map(|relative| relative.components().count())
            .unwrap_or(usize::MAX);
        if depth > 4 {
            bail!("文件层级过深，拒绝清理：{}", path.display());
        }
        for component in path.strip_prefix(root).unwrap_or(&path).components() {
            let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
            if crate::rules::junk_dir_excluded(&segment) {
                bail!("路径包含受保护目录，拒绝清理：{}", path.display());
            }
        }
    } else {
        if broad.contains(root) {
            bail!("禁止把用户根目录作为清理目标：{}", root.display());
        }
        // 规范化后确认仍在规则根内，防止符号链接逃逸。
        let path = file.path.canonicalize().context("文件路径无法校验")?;
        if !path.starts_with(root) || path == root {
            bail!("文件越过清理目录边界：{}", file.path.display());
        }
        if is_protected_file(&file.path) {
            bail!("数据库、配置或凭据文件受保护：{}", file.path.display());
        }
    }
    Ok(())
}

fn save_report(path: &Path, report: &CleanupReport) -> Result<()> {
    let parent = path.parent().context("恢复清单路径无效")?;
    fs::create_dir_all(parent)?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, serde_json::to_vec_pretty(report)?)?;
    fs::rename(temporary, path)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn untrusted_directory_is_rejected() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("cache.tmp");
        fs::write(&path, b"cache").expect("cache");
        let file = CleanupFile {
            item_id: "test".into(),
            root: directory.path().to_path_buf(),
            path,
            size: 5,
            min_age_hours: 0,
            pattern: None,
        };
        let error = validate_file(&file, &HashSet::new()).expect_err("must reject");
        assert!(error.to_string().contains("白名单"));
    }

    #[test]
    fn protected_file_is_rejected_even_under_trusted_root() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().canonicalize().expect("canonical root");
        let path = directory.path().join("messages.db");
        fs::write(&path, b"messages").expect("database");
        let file = CleanupFile {
            item_id: "test".into(),
            root: root.clone(),
            path,
            size: 8,
            min_age_hours: 0,
            pattern: None,
        };
        let trusted = HashSet::from([root]);
        let error = validate_file(&file, &trusted).expect_err("must protect database");
        assert!(error.to_string().contains("受保护"), "{error}");
    }

    #[test]
    fn file_junk_requires_matching_name() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().canonicalize().expect("canonical root");
        let document = directory.path().join("家庭合影.jpg");
        fs::write(&document, b"photo").expect("photo");
        let trusted = HashSet::from([root.clone()]);

        let wrong = CleanupFile {
            item_id: "junk".into(),
            root: root.clone(),
            path: document.clone(),
            size: 5,
            min_age_hours: 0,
            pattern: Some(crate::model::JunkPattern::TempFiles),
        };
        let error = validate_file(&wrong, &trusted).expect_err("must reject photo");
        assert!(error.to_string().contains("不匹配"));

        let backup = directory.path().join("report.bak");
        fs::write(&backup, b"backup").expect("backup");
        let right = CleanupFile {
            item_id: "junk".into(),
            root,
            path: backup,
            size: 6,
            min_age_hours: 0,
            pattern: Some(crate::model::JunkPattern::Backups),
        };
        validate_file(&right, &trusted).expect("matching backup is allowed");
    }

    #[test]
    fn file_junk_never_touches_protected_dirs() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().canonicalize().expect("canonical root");
        let nested = directory.path().join("node_modules");
        fs::create_dir_all(&nested).expect("mkdir");
        let path = nested.join("leftover.tmp");
        fs::write(&path, b"temp").expect("temp");
        let file = CleanupFile {
            item_id: "junk".into(),
            root,
            path,
            size: 4,
            min_age_hours: 0,
            pattern: Some(crate::model::JunkPattern::TempFiles),
        };
        let trusted = HashSet::from([directory.path().canonicalize().expect("root")]);
        let error = validate_file(&file, &trusted).expect_err("must reject node_modules");
        assert!(error.to_string().contains("受保护目录"));
    }

    #[test]
    fn fresh_files_require_revalidation() {
        assert!(!old_enough(Some(SystemTime::now()), 24));
        assert!(old_enough(Some(SystemTime::now()), 0));
    }

    #[test]
    fn permanent_delete_removes_files_in_parallel() {
        let directory = tempfile::tempdir().expect("tempdir");
        let paths: Vec<PathBuf> = (0..24)
            .map(|index| {
                let path = directory.path().join(format!("junk-{index}.tmp"));
                fs::write(&path, b"junk").expect("write");
                path
            })
            .collect();
        let results = delete_batch(&paths);
        assert!(results.iter().all(|result| result.is_ok()));
        assert!(paths.iter().all(|path| !path.exists()));
    }

    #[test]
    fn delete_mode_defaults_to_recycle_bin() {
        assert_eq!(DeleteMode::default(), DeleteMode::RecycleBin);
        assert!(!DeleteMode::default().is_permanent());
        assert_eq!(DeleteMode::Permanent.result_label(), "直接删除");
    }

    #[test]
    fn trash_paths_are_detected_on_both_platforms() {
        assert!(is_inside_trash(Path::new("/Users/me/.Trash/old.zip")));
        assert!(is_inside_trash(Path::new(
            r"C:\$Recycle.Bin\S-1-5\file.tmp"
        )));
        assert!(!is_inside_trash(Path::new(
            "/Users/me/Library/Caches/a.tmp"
        )));
    }

    #[test]
    fn emptying_trash_permanently_deletes_instead_of_re_trashing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let trash = directory.path().join(".Trash");
        fs::create_dir_all(&trash).expect("mkdir");
        let path = trash.join("gone.tmp");
        fs::write(&path, b"x").expect("write");
        let results = recycle_batch(std::slice::from_ref(&path));
        assert!(results[0].is_ok(), "{:?}", results[0]);
        assert!(!path.exists(), "废纸篓里的文件应被直接删掉");
    }

    /// 手工基准：临时目录内比较不同线程数的永久删除。
    #[test]
    #[ignore = "manual benchmark, writes temporary files only"]
    fn bench_permanent_delete() {
        use std::time::Instant;
        let directory = tempfile::tempdir().expect("tempdir");
        let paths: Vec<PathBuf> = (0..600)
            .map(|index| {
                let path = directory.path().join(format!("bench-{index}.tmp"));
                fs::write(&path, b"junk").expect("write");
                path
            })
            .collect();
        let start = Instant::now();
        let results = delete_batch(&paths);
        println!(
            "permanent delete {:?} ok={}",
            start.elapsed(),
            results.iter().filter(|r| r.is_ok()).count()
        );
    }
}

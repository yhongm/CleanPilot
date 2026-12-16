use crate::model::{CacheItem, FileRecord, ScanOptions, ScanSummary};
use crate::rules::{CacheRule, discover_rules, junk_dir_excluded};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

/// 空闲系统上 8 路并行实测比串行快约 30%；磁盘被占满时可用 CLEANPILOT_THREADS=1 退回单线程。
const DEFAULT_MAX_SCAN_THREADS: usize = 8;
const MAX_SCAN_THREADS: usize = 16;

pub enum ScanEvent {
    Started {
        total: usize,
    },
    /// 只更新「正在检查」文案；并行任务几乎同时启动，按开始计数进度会虚高，须等 [`Self::RootFinished`]。
    RootStarted {
        title: String,
    },
    /// `done` 是已完成数，进度条以它为准。
    RootFinished {
        done: usize,
        total: usize,
        title: String,
    },
    Item(CacheItem),
    Warning(String),
    Finished(ScanSummary),
}

pub fn scan_async(options: ScanOptions, sender: Sender<ScanEvent>, cancel: Arc<AtomicBool>) {
    scan_with_threads(options, sender, cancel, worker_count());
}

fn scan_with_threads(
    options: ScanOptions,
    sender: Sender<ScanEvent>,
    cancel: Arc<AtomicBool>,
    threads: usize,
) {
    let rules = discover_rules(&options);
    // 目录型规则覆盖的根，文件型规则整棵跳过，避免重复统计。
    let covered: Arc<HashSet<PathBuf>> = Arc::new(
        rules
            .iter()
            .filter(|rule| rule.pattern.is_none())
            .map(|rule| rule.root.clone())
            .collect(),
    );
    let mut summary = ScanSummary {
        roots: rules.len(),
        ..ScanSummary::default()
    };

    // 同根的文件型规则合并成一次遍历，否则每加一条规则都要重走一遍 %LOCALAPPDATA%。
    let mut file_groups: HashMap<PathBuf, Vec<CacheRule>> = HashMap::new();
    let mut directory_jobs: Vec<Vec<CacheRule>> = Vec::new();
    for rule in rules {
        if rule.pattern.is_some() {
            file_groups.entry(rule.root.clone()).or_default().push(rule);
        } else {
            directory_jobs.push(vec![rule]);
        }
    }
    // 文件型任务（全量遍历）先入队，避免最后串行等一棵大树。
    let mut jobs: Vec<Vec<CacheRule>> = file_groups.into_values().collect();
    jobs.extend(directory_jobs);
    let total = jobs.len();
    let _ = sender.send(ScanEvent::Started { total });

    let queue = Arc::new(Mutex::new(VecDeque::from(jobs)));
    let options = Arc::new(options);
    let completed = Arc::new(AtomicUsize::new(0));
    let workers = threads.clamp(1, 16).min(total.max(1));

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let sender = sender.clone();
                let queue = Arc::clone(&queue);
                let options = Arc::clone(&options);
                let covered = Arc::clone(&covered);
                let cancel = Arc::clone(&cancel);
                let completed = Arc::clone(&completed);
                scope.spawn(move || {
                    let mut local = ScanSummary::default();
                    loop {
                        let job = queue
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .pop_front();
                        let Some(job) = job else { break };
                        if cancel.load(Ordering::Relaxed) {
                            local.cancelled = true;
                            break;
                        }
                        let title = job
                            .first()
                            .map(|rule| rule.title.clone())
                            .unwrap_or_default();
                        let _ = sender.send(ScanEvent::RootStarted {
                            title: title.clone(),
                        });
                        match scan_job(job, &options, &cancel, &covered) {
                            Ok(results) => {
                                for (item, skipped) in results {
                                    local.files += item.file_count();
                                    local.bytes += item.total_size;
                                    local.warnings += skipped;
                                    if !item.files.is_empty() {
                                        let _ = sender.send(ScanEvent::Item(item));
                                    }
                                }
                            }
                            Err(error) => {
                                local.warnings += 1;
                                let _ =
                                    sender.send(ScanEvent::Warning(format!("{title}：{error}")));
                            }
                        }
                        let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                        let _ = sender.send(ScanEvent::RootFinished {
                            done,
                            total,
                            title,
                        });
                    }
                    local
                })
            })
            .collect();
        for handle in handles {
            let part = handle.join().unwrap_or_default();
            summary.files += part.files;
            summary.bytes += part.bytes;
            summary.warnings += part.warnings;
            summary.cancelled |= part.cancelled;
        }
    });
    let _ = sender.send(ScanEvent::Finished(summary));
}

fn worker_count() -> usize {
    std::env::var("CLEANPILOT_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(4)
                .clamp(2, DEFAULT_MAX_SCAN_THREADS)
        })
        .clamp(1, MAX_SCAN_THREADS)
}

fn scan_job(
    job: Vec<CacheRule>,
    options: &ScanOptions,
    cancel: &AtomicBool,
    covered: &HashSet<PathBuf>,
) -> anyhow::Result<Vec<(CacheItem, usize)>> {
    if job.len() == 1 && job[0].pattern.is_none() {
        let (item, skipped) = scan_rule(&job[0], options, cancel, covered)?;
        return Ok(vec![(item, skipped)]);
    }
    scan_file_group(&job, options, cancel, covered)
}

fn make_item(rule: &CacheRule, options: &ScanOptions) -> CacheItem {
    CacheItem {
        id: rule.id.clone(),
        title: rule.title.clone(),
        source: rule.source.clone(),
        category: rule.category,
        root: rule.root.clone(),
        description: rule.description.clone(),
        risk: rule.risk,
        pattern: rule.pattern,
        files: Vec::new(),
        total_size: 0,
        min_age_hours: rule.min_age_hours.unwrap_or(options.min_age_hours),
        truncated: false,
        selected: rule.risk.recommended(),
        ai_verdict: None,
    }
}

/// 一次遍历服务同根的所有文件型规则：每个文件只 stat 一次，只归入第一个匹配的规则。
fn scan_file_group(
    group: &[CacheRule],
    options: &ScanOptions,
    cancel: &AtomicBool,
    covered: &HashSet<PathBuf>,
) -> anyhow::Result<Vec<(CacheItem, usize)>> {
    let root = &group[0].root;
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        anyhow::bail!("垃圾扫描根目录不是普通目录，已跳过");
    }
    let mut items: Vec<CacheItem> = group.iter().map(|rule| make_item(rule, options)).collect();
    let max_depth = group.iter().filter_map(|rule| rule.max_depth).max();

    let mut walker = WalkDir::new(root).follow_links(false).max_open(64);
    if let Some(depth) = max_depth {
        walker = walker.max_depth(depth);
    }
    let walker = walker.into_iter().filter_entry(|entry| {
        if entry.depth() == 0 || !entry.file_type().is_dir() {
            return true;
        }
        if covered.contains(entry.path()) {
            return false;
        }
        !junk_dir_excluded(&entry.file_name().to_string_lossy())
    });

    let mut skipped = 0;
    let limit = options.max_files_per_root.max(1);
    // 每个 item 独立缓存保留集合的最小值，避免逐文件线性扫描（D:\TMP 实测 34s → 162s）。
    let mut smallest_size = vec![u64::MAX; items.len()];
    let mut smallest_index = vec![0usize; items.len()];
    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if !entry.file_type().is_file() || entry.file_type().is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let modified = metadata.modified().ok();
        let size = metadata.len();
        for (index, rule) in group.iter().enumerate() {
            let Some(pattern) = rule.pattern else {
                continue;
            };
            if !pattern.matches(name) {
                continue;
            }
            if rule.max_depth.is_some_and(|depth| entry.depth() > depth) {
                continue;
            }
            if !pattern.allows_protected_extension() && is_protected_file(path) {
                skipped += 1;
                continue;
            }
            let min_age = rule.min_age_hours.unwrap_or(options.min_age_hours);
            if !old_enough(modified, min_age) {
                continue;
            }
            let item = &mut items[index];
            // 截断策略同 `scan_rule`：达到上限后继续遍历，只保留最大的 `limit` 个。
            item.total_size = item.total_size.saturating_add(size);
            if item.files.len() < limit {
                item.files.push(FileRecord {
                    path: path.to_path_buf(),
                    size,
                    selected: item.selected,
                });
                if size < smallest_size[index] {
                    smallest_size[index] = size;
                    smallest_index[index] = item.files.len() - 1;
                }
                // 一个文件只计入一条规则，避免重复计数。
                break;
            }
            item.truncated = true;
            if size > smallest_size[index] {
                let slot = smallest_index[index];
                item.files[slot] = FileRecord {
                    path: path.to_path_buf(),
                    size,
                    selected: item.selected,
                };
                let mut min_size = u64::MAX;
                let mut min_slot = 0usize;
                for (position, file) in item.files.iter().enumerate() {
                    if file.size < min_size {
                        min_size = file.size;
                        min_slot = position;
                    }
                }
                smallest_size[index] = min_size;
                smallest_index[index] = min_slot;
            }
            break;
        }
    }
    let mut results: Vec<(CacheItem, usize)> = items.into_iter().map(|item| (item, 0)).collect();
    if let Some((_, skipped_slot)) = results.first_mut() {
        *skipped_slot = skipped;
    }
    Ok(results)
}

fn scan_rule(
    rule: &CacheRule,
    options: &ScanOptions,
    cancel: &AtomicBool,
    covered: &HashSet<PathBuf>,
) -> anyhow::Result<(CacheItem, usize)> {
    let metadata = fs::symlink_metadata(&rule.root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        anyhow::bail!("缓存根目录不是普通目录，已跳过");
    }
    let min_age_hours = rule.min_age_hours.unwrap_or(options.min_age_hours);
    let mut item = make_item(rule, options);
    let mut skipped = 0;

    let mut walker = WalkDir::new(&rule.root).follow_links(false).max_open(64);
    if let Some(depth) = rule.max_depth {
        walker = walker.max_depth(depth);
    }
    // 文件型规则会走用户资料目录，遍历阶段就要剪掉工程 / 聊天 / 系统目录。
    let is_file_rule = rule.pattern.is_some();
    let walker = walker.into_iter().filter_entry(|entry| {
        if entry.depth() == 0 || !entry.file_type().is_dir() {
            return true;
        }
        if is_file_rule && covered.contains(entry.path()) {
            return false;
        }
        !junk_dir_excluded(&entry.file_name().to_string_lossy())
    });

    let limit = options.max_files_per_root.max(1);
    // 缓存保留集合的最小体积，只在替换时重算，避免逐文件线性扫描（D:\TMP 实测 34s → 162s）。
    let mut smallest_size = u64::MAX;
    let mut smallest_index = 0usize;
    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if !entry.file_type().is_file() || entry.file_type().is_symlink() {
            continue;
        }
        let path = entry.path();
        if let Some(pattern) = rule.pattern {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if !pattern.matches(name) {
                continue;
            }
            if pattern.allows_protected_extension() {
                // 缩略图缓存是 .db，但文件名已严格限定，放行。
            } else if is_protected_file(path) {
                skipped += 1;
                continue;
            }
        } else if is_protected_file(path) {
            skipped += 1;
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if !old_enough(metadata.modified().ok(), min_age_hours) {
            continue;
        }
        let size = metadata.len();
        // 达到上限后不能 break：WalkDir 深度优先，先扫到的不一定最大
        // （曾因此漏掉 `D:\TMP` 里 538 MB 的 `win-resources.tar`）。
        // 继续遍历并淘汰当前最小的；`total_size` 统计全部命中文件。
        item.total_size = item.total_size.saturating_add(size);
        if item.files.len() < limit {
            item.files.push(FileRecord {
                path: path.to_path_buf(),
                size,
                selected: item.selected,
            });
            if size < smallest_size {
                smallest_size = size;
                smallest_index = item.files.len() - 1;
            }
            continue;
        }
        item.truncated = true;
        if size <= smallest_size {
            continue;
        }
        item.files[smallest_index] = FileRecord {
            path: path.to_path_buf(),
            size,
            selected: item.selected,
        };
        smallest_size = u64::MAX;
        for (position, file) in item.files.iter().enumerate() {
            if file.size < smallest_size {
                smallest_size = file.size;
                smallest_index = position;
            }
        }
    }
    Ok((item, skipped))
}

pub(crate) fn old_enough(modified: Option<SystemTime>, minimum_hours: u64) -> bool {
    if minimum_hours == 0 {
        return true;
    }
    let Some(modified) = modified else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age >= Duration::from_secs(minimum_hours.saturating_mul(3600)))
}

const PROTECTED_NAMES: [&str; 11] = [
    "cookies",
    "history",
    "bookmarks",
    "preferences",
    "login data",
    "local state",
    "current",
    "lock",
    "manifest",
    "web data",
    "secure preferences",
];
const PROTECTED_EXTENSIONS: [&str; 10] = [
    "db", "sqlite", "sqlite3", "ldb", "ini", "config", "xml", "json", "key", "pem",
];

/// 扫描热路径，用无分配的 ASCII 忽略大小写比较，避免每个文件构造临时 String。
pub(crate) fn is_protected_file(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let name = name.to_string_lossy();
    if PROTECTED_NAMES
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
    {
        return true;
    }
    if name
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("manifest-"))
    {
        return true;
    }
    let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
        return false;
    };
    PROTECTED_EXTENSIONS
        .iter()
        .any(|candidate| extension.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::model::{Category, JunkPattern, Risk};
    use std::sync::atomic::AtomicBool;

    fn rule(root: &Path, pattern: Option<JunkPattern>) -> CacheRule {
        CacheRule {
            id: "test".into(),
            title: "测试缓存".into(),
            source: "测试应用".into(),
            category: Category::Temporary,
            root: root.to_path_buf(),
            description: "测试".into(),
            risk: Risk::Safe,
            min_age_hours: Some(0),
            pattern,
            max_depth: None,
        }
    }

    #[test]
    fn scans_only_cache_files_and_skips_databases() {
        let directory = tempfile::tempdir().expect("tempdir");
        fs::write(directory.path().join("image.cache"), b"cache").expect("cache");
        fs::write(directory.path().join("messages.db"), b"user data").expect("database");
        fs::create_dir(directory.path().join("nested")).expect("nested");
        fs::write(directory.path().join("nested/temp.tmp"), b"temp").expect("temp");
        let options = ScanOptions {
            min_age_hours: 0,
            ..ScanOptions::default()
        };
        let (item, _) = scan_rule(
            &rule(directory.path(), None),
            &options,
            &AtomicBool::new(false),
            &HashSet::new(),
        )
        .expect("scan");
        assert_eq!(item.file_count(), 2);
        assert!(
            item.files
                .iter()
                .all(|file| file.path.extension().and_then(|x| x.to_str()) != Some("db"))
        );
    }

    /// 回归：截断时必须保留全局最大的文件。旧实现达到上限就 `break`，
    /// 漏掉了 `D:\TMP` 里 538 MB 的 `win-resources.tar`；这里把最大文件放在遍历末尾（`zzz`）。
    #[test]
    fn truncation_keeps_the_largest_files_not_the_first_scanned() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path();
        fs::create_dir(root.join("aaa-first")).expect("dir");
        for index in 0..40 {
            fs::write(
                root.join("aaa-first").join(format!("small-{index:03}.tmp")),
                vec![b'x'; 1024],
            )
            .expect("write");
        }
        fs::create_dir(root.join("zzz-last")).expect("dir");
        fs::write(
            root.join("zzz-last").join("huge.bin"),
            vec![b'y'; 64 * 1024],
        )
        .expect("write");

        let options = ScanOptions {
            min_age_hours: 0,
            max_files_per_root: 5,
            ..ScanOptions::default()
        };
        let (item, _) = scan_rule(
            &rule(root, None),
            &options,
            &AtomicBool::new(false),
            &HashSet::new(),
        )
        .expect("scan");

        assert!(item.truncated, "超出上限必须标记截断");
        assert_eq!(item.files.len(), 5, "只保留上限个数的文件");
        assert!(
            item.files
                .iter()
                .any(|file| file.path.ends_with("huge.bin")),
            "全局最大的文件必须被保留——它虽然在遍历顺序末尾，但体积最大。实际保留：{:?}",
            item.files
                .iter()
                .map(|file| file.path.display().to_string())
                .collect::<Vec<_>>()
        );
        let kept: u64 = item.files.iter().map(|file| file.size).sum();
        assert!(
            item.total_size > kept,
            "total_size 必须是全部命中文件的体积（{}），不能只算保留的（{}）",
            item.total_size,
            kept
        );
        assert_eq!(
            item.total_size,
            40 * 1024 + 64 * 1024,
            "total_size 应等于全部 41 个文件的体积之和"
        );
    }

    #[test]
    fn retained_files_are_the_top_n_by_size() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path();
        for (index, size) in [10u64, 500, 30, 900, 70, 200, 40, 600]
            .into_iter()
            .enumerate()
        {
            fs::write(
                root.join(format!("file-{index:02}.tmp")),
                vec![b'z'; size as usize],
            )
            .expect("write");
        }
        let options = ScanOptions {
            min_age_hours: 0,
            max_files_per_root: 3,
            ..ScanOptions::default()
        };
        let (item, _) = scan_rule(
            &rule(root, None),
            &options,
            &AtomicBool::new(false),
            &HashSet::new(),
        )
        .expect("scan");
        let mut sizes: Vec<u64> = item.files.iter().map(|file| file.size).collect();
        sizes.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(sizes, vec![900, 600, 500], "必须保留最大的 3 个");
    }

    #[test]
    fn pattern_rules_collect_only_matching_files() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path();
        fs::write(root.join("thumbcache_256.db"), b"thumb").expect("write");
        fs::write(root.join("messages.db"), b"db").expect("write");
        fs::write(root.join("report.bak"), b"bak").expect("write");
        fs::write(root.join("family.jpg"), b"jpg").expect("write");
        fs::create_dir(root.join("node_modules")).expect("mkdir");
        fs::write(root.join("node_modules/leftover.bak"), b"bak").expect("write");

        let options = ScanOptions {
            min_age_hours: 0,
            ..ScanOptions::default()
        };
        let base = CacheRule {
            max_depth: Some(3),
            ..rule(root, Some(JunkPattern::Thumbnails))
        };
        let (item, _) =
            scan_rule(&base, &options, &AtomicBool::new(false), &HashSet::new()).expect("scan");
        assert_eq!(item.file_count(), 1, "only thumbcache should match");
        assert!(item.files[0].path.ends_with("thumbcache_256.db"));

        let backups = CacheRule {
            pattern: Some(JunkPattern::Backups),
            ..base.clone()
        };
        let (item, _) =
            scan_rule(&backups, &options, &AtomicBool::new(false), &HashSet::new()).expect("scan");
        assert_eq!(item.file_count(), 1, "excluded dirs must be pruned");
        assert!(item.files[0].path.ends_with("report.bak"));
    }

    #[test]
    fn grouped_pattern_rules_walk_the_tree_once() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path();
        fs::write(root.join("report.bak"), b"bak").expect("write");
        fs::write(root.join("session.tmp"), b"tmp").expect("write");
        fs::write(root.join("family.jpg"), b"jpg").expect("write");
        let mut backups = rule(root, Some(JunkPattern::Backups));
        backups.id = "backups".into();
        let mut temps = rule(root, Some(JunkPattern::TempFiles));
        temps.id = "temps".into();
        let options = ScanOptions {
            min_age_hours: 0,
            ..ScanOptions::default()
        };
        let results = scan_file_group(
            &[backups, temps],
            &options,
            &AtomicBool::new(false),
            &HashSet::new(),
        )
        .expect("group scan");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0.file_count(), 1, "only .bak in backups");
        assert_eq!(results[1].0.file_count(), 1, "only .tmp in temps");
    }

    #[test]
    fn protected_names_are_case_insensitive() {
        assert!(is_protected_file(Path::new("Cache/Cookies")));
        assert!(is_protected_file(Path::new("Cache/MANIFEST-0001")));
        assert!(is_protected_file(Path::new("Cache/account.JSON")));
        assert!(!is_protected_file(Path::new("Cache/image.cache")));
    }

    /// 手工基准：交替跑 1 路与 8 路，比较并行加速比。
    #[test]
    #[ignore = "manual benchmark against the real filesystem"]
    fn bench_real_scan() {
        for threads in [1, 8, 1, 8] {
            let (tx, rx) = std::sync::mpsc::channel();
            let start = std::time::Instant::now();
            scan_with_threads(
                ScanOptions::default(),
                tx,
                Arc::new(AtomicBool::new(false)),
                threads,
            );
            let mut count = 0usize;
            let mut summary = ScanSummary::default();
            for event in rx {
                match event {
                    ScanEvent::Item(_) => count += 1,
                    ScanEvent::Finished(value) => summary = value,
                    _ => {}
                }
            }
            println!(
                "threads={threads} {:?}: roots={} items={count} files={} bytes={} warnings={}",
                start.elapsed(),
                summary.roots,
                summary.files,
                summary.bytes,
                summary.warnings
            );
        }
    }

    /// 手工诊断：只读，真实扫描后输出命中明细。
    #[test]
    #[ignore = "manual diagnostic against the real filesystem"]
    fn report_real_scan_coverage() {
        let discover_start = std::time::Instant::now();
        let rules = discover_rules(&ScanOptions::default());
        println!(
            "discover_rules: {:?} for {} rules",
            discover_start.elapsed(),
            rules.len()
        );

        let (tx, rx) = std::sync::mpsc::channel();
        let start = std::time::Instant::now();
        scan_with_threads(
            ScanOptions::default(),
            tx,
            Arc::new(AtomicBool::new(false)),
            worker_count(),
        );
        let mut items: Vec<CacheItem> = Vec::new();
        let mut summary = ScanSummary::default();
        for event in rx {
            match event {
                ScanEvent::Item(item) => items.push(item),
                ScanEvent::Finished(value) => summary = value,
                _ => {}
            }
        }
        items.sort_by_key(|item| std::cmp::Reverse(item.total_size));
        println!(
            "elapsed={:?} roots={} items={} files={} bytes={} warnings={}",
            start.elapsed(),
            summary.roots,
            items.len(),
            summary.files,
            summary.bytes,
            summary.warnings
        );
        for item in items.iter().take(40) {
            println!(
                "  {:>10}  {:>7} files  [{}] {}  ({})",
                crate::model::format_size(item.total_size),
                item.file_count(),
                item.category.label(),
                item.title,
                item.root.display()
            );
        }
    }
}

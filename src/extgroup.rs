//! 按扩展名把 item 内的文件聚合成「类型组」，并给出可再生性预判。
//!
//! 动机：`D:\TMP` 这类目录有 11 万个文件，让用户逐个勾选等于把「是不是垃圾」
//! 的判断全推给用户。实测 `.tmp` 占 39.9 GB 且可再生，`.jpg` 占 32.57 GB 可能是
//! 用户数据，真正需要人看的只有后者。
//!
//! 预判只是建议、默认勾选，用户可随时取消；无法识别的扩展名一律不预勾选

use crate::model::{CacheItem, FileRecord, Risk};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 删除后可由应用重新生成，默认勾选。
    Regenerable,
    /// 可能是用户数据或不可再生的产物，默认不勾选。
    NeedsReview,
}

struct Rule {
    extensions: &'static [&'static str],
    verdict: Verdict,
    label: &'static str,
    reason: &'static str,
}

// 可再生的收录标准：删除后必能重新生成 / 下载且不含用户创作内容，拿不准的放 NeedsReview
const RULES: &[Rule] = &[
    Rule {
        extensions: &["tmp", "temp"],
        verdict: Verdict::Regenerable,
        label: "临时文件",
        reason: "程序运行时的中间产物，删除后由程序重新生成",
    },
    Rule {
        extensions: &["log", "logs"],
        verdict: Verdict::Regenerable,
        label: "日志",
        reason: "运行日志，删除后由程序重新写入",
    },
    Rule {
        extensions: &["js", "mjs", "cjs"],
        verdict: Verdict::Regenerable,
        label: "脚本片段",
        reason: "网页 / 打包工具的脚本缓存片段，可从原始资源重新生成",
    },
    Rule {
        extensions: &["css", "map"],
        verdict: Verdict::Regenerable,
        label: "样式与映射",
        reason: "构建产物，可由源码重新生成",
    },
    Rule {
        extensions: &["pch", "obj", "ilk", "idb"],
        verdict: Verdict::Regenerable,
        label: "编译中间产物",
        reason: "C/C++ 编译缓存，删除后重新编译即可生成",
    },
    Rule {
        extensions: &["cache", "cached"],
        verdict: Verdict::Regenerable,
        label: "缓存文件",
        reason: "应用缓存，删除后会在下次使用时重建",
    },
    Rule {
        extensions: &["dmp", "dump", "mdmp"],
        verdict: Verdict::Regenerable,
        label: "崩溃转储",
        reason: "崩溃时的内存快照，排查完即可删除",
    },
    Rule {
        extensions: &["bak", "old", "orig"],
        verdict: Verdict::Regenerable,
        label: "备份残留",
        reason: "程序自动生成的备份副本，原文件仍在",
    },
    Rule {
        extensions: &["crdownload", "part", "partial", "downloading"],
        verdict: Verdict::Regenerable,
        label: "未完成下载",
        reason: "中断的下载片段，重新下载即可",
    },
    Rule {
        extensions: &["node", "wasm"],
        verdict: Verdict::Regenerable,
        label: "运行时模块",
        reason: "打包工具的运行时模块，可由依赖重新生成",
    },
    Rule {
        extensions: &[
            "jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "tiff", "ico",
        ],
        verdict: Verdict::NeedsReview,
        label: "图片",
        reason: "可能是你的照片或截图，删除后无法找回",
    },
    Rule {
        extensions: &["mp4", "mkv", "avi", "mov", "wmv", "flv", "webm"],
        verdict: Verdict::NeedsReview,
        label: "视频",
        reason: "可能是你下载的视频，删除后需要重新下载",
    },
    Rule {
        extensions: &["mp3", "wav", "flac", "aac", "m4a", "ogg"],
        verdict: Verdict::NeedsReview,
        label: "音频",
        reason: "可能是你的音频文件，删除后无法找回",
    },
    Rule {
        extensions: &["zip", "rar", "7z", "tar", "gz", "bz2", "xz", "iso"],
        verdict: Verdict::NeedsReview,
        label: "压缩包与镜像",
        reason: "可能是你下载的安装包，删除后需要重新下载",
    },
    Rule {
        extensions: &["exe", "msi", "apk", "dmg", "pkg", "deb", "rpm"],
        verdict: Verdict::NeedsReview,
        label: "安装包",
        reason: "安装程序本身，删除后需要重新下载",
    },
    Rule {
        extensions: &["dll", "so", "dylib", "sys", "ocx", "drv"],
        verdict: Verdict::NeedsReview,
        label: "程序组件",
        reason: "可能是某个程序的一部分，删除可能导致它无法运行",
    },
    Rule {
        extensions: &[
            "txt", "md", "rtf", "doc", "docx", "pdf", "xls", "xlsx", "ppt", "pptx",
        ],
        verdict: Verdict::NeedsReview,
        label: "文档",
        reason: "可能是你写的文档，删除后无法找回",
    },
    Rule {
        extensions: &["db", "sqlite", "sqlite3", "mdb", "accdb"],
        verdict: Verdict::NeedsReview,
        label: "数据库",
        reason: "可能含应用数据，删除后可能丢失记录",
    },
    Rule {
        extensions: &["ttd", "bin", "dat", "pak", "asar"],
        verdict: Verdict::NeedsReview,
        label: "数据包",
        reason: "可能是程序资源包，删除后需要重新安装对应程序",
    },
];

#[derive(Debug, Clone)]
pub struct ExtGroup {
    pub key: String,
    pub label: String,
    pub verdict: Verdict,
    pub reason: String,
    pub indices: Vec<usize>,
    pub total_size: u64,
}

impl ExtGroup {
    pub fn file_count(&self) -> usize {
        self.indices.len()
    }

    pub fn recommended(&self) -> bool {
        self.verdict == Verdict::Regenerable
    }

    pub fn selected_count(&self, files: &[FileRecord]) -> usize {
        self.indices
            .iter()
            .filter_map(|&index| files.get(index))
            .filter(|file| file.selected)
            .count()
    }

    pub fn selected_bytes(&self, files: &[FileRecord]) -> u64 {
        self.indices
            .iter()
            .filter_map(|&index| files.get(index))
            .filter(|file| file.selected)
            .map(|file| file.size)
            .sum()
    }
}

fn extension_of(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
}

fn lookup(extension: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|rule| rule.extensions.contains(&extension))
}

// 按体积降序；体积守恒，供测试断言
pub fn group_by_extension(files: &[FileRecord]) -> Vec<ExtGroup> {
    let mut buckets: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, file) in files.iter().enumerate() {
        let key = extension_of(&file.path).unwrap_or_else(|| "(无扩展名)".to_owned());
        buckets.entry(key).or_default().push(index);
    }

    let mut groups: Vec<ExtGroup> = buckets
        .into_iter()
        .map(|(key, indices)| {
            let total_size = indices
                .iter()
                .filter_map(|&index| files.get(index))
                .map(|file| file.size)
                .sum();
            match lookup(&key) {
                Some(rule) => ExtGroup {
                    key,
                    label: rule.label.to_owned(),
                    verdict: rule.verdict,
                    reason: rule.reason.to_owned(),
                    indices,
                    total_size,
                },
                None => ExtGroup {
                    key,
                    label: "未识别类型".to_owned(),
                    // 不认识的类型宁可让用户多看一眼，也不默认删
                    verdict: Verdict::NeedsReview,
                    reason: "工具不认识这种文件，无法判断是否可再生，请自行确认".to_owned(),
                    indices,
                    total_size,
                },
            }
        })
        .collect();
    groups.sort_by_key(|group| std::cmp::Reverse(group.total_size));
    groups
}

// 只改文件级勾选，返回改动数；会覆盖用户先前的选择，
// 所以调用方只能在入库时或文件级勾选为空时调用
pub fn apply_verdict(files: &mut [FileRecord], groups: &[ExtGroup]) -> usize {
    let mut changed = 0usize;
    for group in groups {
        let target = group.recommended();
        for &index in &group.indices {
            if let Some(file) = files.get_mut(index)
                && file.selected != target
            {
                file.selected = target;
                changed += 1;
            }
        }
    }
    changed
}

// 只有 Risk::Manual 走预判：规则库项的文件常无扩展名（如 data_1），按扩展名判会全落进需确认
// item 级必须同步勾选：清理要求 item 与 file 同时勾选，否则整项被过滤
pub fn preselect_unverified(item: &mut CacheItem) -> usize {
    if item.risk != Risk::Manual || item.files.is_empty() {
        return 0;
    }
    let groups = group_by_extension(&item.files);
    let changed = apply_verdict(&mut item.files, &groups);
    item.selected = item.files.iter().any(|file| file.selected);
    changed
}

// 取消 item 会清空文件级勾选，重新勾选时不恢复就变成「勾了但什么都不删」
// 仅在文件级勾选为空时恢复，避免覆盖用户手动选择
pub fn restore_verdict_if_empty(item: &mut CacheItem) {
    if item.risk != Risk::Manual
        || item.files.is_empty()
        || item.files.iter().any(|file| file.selected)
    {
        return;
    }
    let groups = group_by_extension(&item.files);
    apply_verdict(&mut item.files, &groups);
}

pub fn verdict_totals(groups: &[ExtGroup]) -> (u64, u64) {
    let mut regenerable = 0u64;
    let mut review = 0u64;
    for group in groups {
        match group.verdict {
            Verdict::Regenerable => regenerable += group.total_size,
            Verdict::NeedsReview => review += group.total_size,
        }
    }
    (regenerable, review)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn record(path: &str, size: u64) -> FileRecord {
        FileRecord {
            path: PathBuf::from(path),
            size,
            selected: false,
        }
    }

    /// 可再生扩展名必须判为 `Regenerable`，且带可解释的理由。
    #[test]
    fn regenerable_extensions_are_classified_and_explained() {
        for extension in [
            "tmp",
            "log",
            "js",
            "pch",
            "cache",
            "dmp",
            "bak",
            "crdownload",
        ] {
            let files = vec![record(&format!("a.{extension}"), 1024)];
            let groups = group_by_extension(&files);
            assert_eq!(groups.len(), 1);
            assert_eq!(
                groups[0].verdict,
                Verdict::Regenerable,
                ".{extension} 应判为可再生"
            );
            assert!(
                !groups[0].reason.is_empty(),
                ".{extension} 的判断必须带理由"
            );
            assert!(groups[0].recommended(), ".{extension} 应默认勾选");
        }
    }

    /// 用户数据扩展名必须判为 `NeedsReview` 且默认不勾选。
    #[test]
    fn user_data_extensions_need_review_and_are_not_preselected() {
        for extension in ["jpg", "png", "mp4", "zip", "exe", "apk", "txt", "pdf", "db"] {
            let files = vec![record(&format!("a.{extension}"), 1024)];
            let groups = group_by_extension(&files);
            assert_eq!(
                groups[0].verdict,
                Verdict::NeedsReview,
                ".{extension} 是用户数据，必须需人工确认"
            );
            assert!(!groups[0].recommended(), ".{extension} 绝不能默认勾选");
            assert!(!groups[0].reason.is_empty(), ".{extension} 必须带理由");
        }
    }

    /// 不认识的扩展名与无扩展名一律不预勾选——安全默认值。
    #[test]
    fn unknown_extensions_default_to_review() {
        for path in ["weird.xyz", "noext", "archive.qwerty"] {
            let files = vec![record(path, 100)];
            let groups = group_by_extension(&files);
            assert_eq!(
                groups[0].verdict,
                Verdict::NeedsReview,
                "{path} 不认识，必须需人工确认"
            );
            assert!(!groups[0].recommended());
        }
    }

    /// 扩展名判断必须大小写不敏感。
    #[test]
    fn extension_matching_is_case_insensitive() {
        let files = vec![record("A.TMP", 1), record("b.Jpg", 2), record("c.Tmp", 3)];
        let groups = group_by_extension(&files);
        assert_eq!(groups.len(), 2, "大小写不同的同扩展名应归为同一组");
        let Some(tmp) = groups.iter().find(|group| group.key == "tmp") else {
            panic!("应有 tmp 组，实际分组：{:?}", groups);
        };
        assert_eq!(tmp.file_count(), 2);
        assert_eq!(tmp.verdict, Verdict::Regenerable);
    }

    /// 分组必须体积守恒，且按体积降序。
    #[test]
    fn grouping_conserves_bytes_and_sorts_by_size() {
        let files = vec![
            record("a.tmp", 100),
            record("b.jpg", 900),
            record("c.tmp", 200),
            record("d.log", 50),
        ];
        let groups = group_by_extension(&files);
        let total: u64 = groups.iter().map(|group| group.total_size).sum();
        let expected: u64 = files.iter().map(|file| file.size).sum();
        assert_eq!(total, expected, "分组体积必须守恒");
        assert_eq!(groups[0].key, "jpg", "体积最大的组排第一");
        assert_eq!(groups[1].key, "tmp");
        assert_eq!(groups[2].key, "log");
        // 下标不能丢也不能重复。
        let mut all: Vec<usize> = groups.iter().flat_map(|g| g.indices.clone()).collect();
        all.sort_unstable();
        assert_eq!(all, vec![0, 1, 2, 3], "每个文件恰好出现一次");
    }

    /// 预判套用：可再生组勾选，其余取消。
    #[test]
    fn apply_verdict_selects_regenerable_groups_only() {
        let mut files = vec![
            record("a.tmp", 100),
            record("b.jpg", 900),
            record("c.log", 50),
        ];
        let groups = group_by_extension(&files);
        // .jpg 初始就是未勾选，预判后仍不勾选 → 不算「改动」。
        let changed = apply_verdict(&mut files, &groups);
        assert_eq!(changed, 2, "只有 .tmp 和 .log 的状态被改写");
        assert!(files[0].selected, ".tmp 应被勾选");
        assert!(!files[1].selected, ".jpg 不应被勾选");
        assert!(files[2].selected, ".log 应被勾选");
    }

    /// 套用预判后，体积统计要能直接告诉用户「多少可放心删 / 多少需确认」。
    #[test]
    fn verdict_totals_split_regenerable_from_review() {
        let files = vec![record("a.tmp", 400), record("b.jpg", 600)];
        let groups = group_by_extension(&files);
        let (regenerable, review) = verdict_totals(&groups);
        assert_eq!(regenerable, 400);
        assert_eq!(review, 600);
    }

    /// 真实场景回归：`D:\TMP` 的构成是 5.4 万个 .tmp + 3 万个 .jpg。
    /// 分组后应该是 2 行，而不是 8.4 万行。
    #[test]
    fn real_world_temp_directory_collapses_to_a_handful_of_groups() {
        let mut files = Vec::new();
        for index in 0..200 {
            files.push(record(&format!("t{index}.tmp"), 1024));
        }
        for index in 0..150 {
            files.push(record(&format!("p{index}.jpg"), 2048));
        }
        files.push(record("readme.txt", 100));
        files.push(record("setup.exe", 5000));
        let groups = group_by_extension(&files);
        assert_eq!(groups.len(), 4, "352 个文件应收敛成 4 个类型组");
        let (regenerable, review) = verdict_totals(&groups);
        assert_eq!(regenerable, 200 * 1024, ".tmp 可再生");
        assert_eq!(review, 150 * 2048 + 100 + 5000, "图片/文档/安装包需确认");
    }

    /// 按 `D:\TMP` 的真实规模（8.4 万个文件）验证：用户看到的仍然只是几行，
    /// 且预判绝不会把任何一张照片放进待清理集合。
    ///
    /// 这条是 v0.15 的核心验收标准——用户批评的正是
    /// 「一次性展示几千个文件，如何判断有用没用」。
    #[test]
    fn full_scale_temp_directory_never_preselects_a_single_photo() {
        const TMP_COUNT: usize = 53_745;
        const JPG_COUNT: usize = 30_623;
        let mut item = item_with(Risk::Manual, &[]);
        item.files = (0..TMP_COUNT)
            .map(|index| record(&format!("t{index}.tmp"), 741_000))
            .chain((0..JPG_COUNT).map(|index| record(&format!("p{index}.jpg"), 1_063_000)))
            .chain([
                record("setup.exe", 71_000_000),
                record("readme.txt", 4_096),
                record("data_1", 8_192),
            ])
            .collect();
        item.total_size = item.files.iter().map(|file| file.size).sum();

        let groups = group_by_extension(&item.files);
        assert!(
            groups.len() <= 6,
            "8.4 万个文件必须收敛成几行，实际 {} 组",
            groups.len()
        );

        preselect_unverified(&mut item);

        // 安全性：一张照片都不能被自动勾选。
        let photos_selected = item
            .files
            .iter()
            .filter(|file| {
                file.path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("jpg"))
            })
            .filter(|file| file.selected)
            .count();
        assert_eq!(photos_selected, 0, "照片绝不能被预判勾选");

        // 有效性：可再生文件必须真的进了待清理集合。
        let tmp_selected = item
            .files
            .iter()
            .filter(|file| {
                file.path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
            })
            .filter(|file| file.selected)
            .count();
        assert_eq!(tmp_selected, TMP_COUNT, ".tmp 应全部被预勾选");
        assert!(item.selected, "有可再生文件时 item 必须参与清理");

        // 体积守恒：预判不能吞掉任何字节。
        let (regenerable, review) = verdict_totals(&groups);
        assert_eq!(regenerable + review, item.total_size, "分组体积必须守恒");
        assert_eq!(
            item.selected_bytes() + (item.total_size - item.selected_bytes()),
            item.total_size
        );
    }

    fn item_with(risk: Risk, names: &[&str]) -> CacheItem {
        let files: Vec<FileRecord> = names.iter().map(|name| record(name, 1024)).collect();
        CacheItem {
            id: "test".to_owned(),
            title: "测试项".to_owned(),
            source: "测试".to_owned(),
            category: crate::model::Category::Temporary,
            root: PathBuf::from(r"D:\\TMP"),
            description: String::new(),
            risk,
            pattern: None,
            total_size: files.iter().map(|file| file.size).sum(),
            files,
            min_age_hours: 24,
            truncated: false,
            selected: false,
            ai_verdict: None,
        }
    }

    /// 预判必须同时勾上 item，否则清理时整项被过滤，预判形同虚设。
    #[test]
    fn preselect_marks_the_item_as_participating_when_anything_is_regenerable() {
        let mut item = item_with(Risk::Manual, &["a.tmp", "b.jpg"]);
        preselect_unverified(&mut item);
        assert!(item.files[0].selected, ".tmp 应被预勾选");
        assert!(!item.files[1].selected, ".jpg 不应被预勾选");
        assert!(
            item.selected,
            "有可再生文件时 item 必须参与清理，否则 start_clean 会整项过滤掉"
        );
        assert!(item.has_selected_files());
    }

    /// 全是用户数据时，item 绝不能被自动勾上——这是误删照片的最后一道闸。
    #[test]
    fn preselect_leaves_pure_user_data_untouched() {
        let mut item = item_with(Risk::Manual, &["a.jpg", "b.mp4", "c.zip"]);
        preselect_unverified(&mut item);
        assert!(
            item.files.iter().all(|file| !file.selected),
            "图片/视频/压缩包都不应被自动勾选"
        );
        assert!(!item.selected, "没有可再生文件时 item 不应参与清理");
        assert!(!item.has_selected_files());
    }

    /// 规则库担保的项绝不能走扩展名预判。
    ///
    /// Chrome 缓存这类目录里的文件常常没有扩展名或叫 `data_1`，
    /// 按扩展名判会全部落进「需确认」，一键清理就废了。
    #[test]
    fn known_cache_rules_are_never_overridden_by_extension_guessing() {
        for risk in [Risk::Safe, Risk::Low, Risk::Review] {
            let mut item = item_with(risk, &["data_1", "index", "f_000001"]);
            item.selected = risk.recommended();
            let selected_before = item
                .files
                .iter()
                .map(|file| file.selected)
                .collect::<Vec<_>>();
            let changed = preselect_unverified(&mut item);
            assert_eq!(changed, 0, "{risk:?} 项不应被扩展名预判改动");
            assert_eq!(
                item.files
                    .iter()
                    .map(|file| file.selected)
                    .collect::<Vec<_>>(),
                selected_before,
                "{risk:?} 项的文件级勾选必须保持原样"
            );
            assert_eq!(item.selected, risk.recommended());
        }
    }

    /// `Manual` 项勾选 item 不能把 3 万张照片连带全选——否则预判白做且会误删。
    ///
    /// 这里模拟 UI 的真实调用序列：`toggle_item` 之后接 `restore_verdict_if_empty`。
    /// 恢复逻辑放在调用点而不是 `toggle_item` 内部，是为了让 `model` 不依赖
    /// `extgroup`（否则会形成循环依赖）。
    #[test]
    fn toggling_a_manual_item_does_not_select_every_file() {
        let mut item = item_with(Risk::Manual, &["a.tmp", "b.jpg"]);
        preselect_unverified(&mut item);
        assert!(item.selected, "预判后 item 应参与清理");

        // 用户取消 → 文件级必须全清，否则「取消后仍会被清理」会让人误解。
        item.toggle_item();
        assert!(!item.selected);
        assert!(item.files.iter().all(|file| !file.selected));

        // 用户重新勾选 → 恢复预判，而不是全选。
        item.toggle_item();
        restore_verdict_if_empty(&mut item);
        assert!(item.selected);
        assert!(item.files[0].selected, ".tmp 应被恢复勾选");
        assert!(
            !item.files[1].selected,
            "重新勾选 item 也不应把 .jpg 一起选上"
        );
    }

    /// 用户已经手动挑过文件时，恢复预判不能覆盖他的选择。
    #[test]
    fn restoring_the_verdict_never_overwrites_a_manual_choice() {
        let mut item = item_with(Risk::Manual, &["a.tmp", "b.jpg"]);
        preselect_unverified(&mut item);
        // 用户明确勾上了 .jpg。
        item.files[1].selected = true;
        restore_verdict_if_empty(&mut item);
        assert!(
            item.files[1].selected,
            "文件级已有勾选时不应重跑预判覆盖用户选择"
        );
    }

    /// 取消后重新勾选，必须能恢复预判而不是留下一个空项。
    #[test]
    fn restoring_the_verdict_refills_an_emptied_item() {
        let mut item = item_with(Risk::Manual, &["a.tmp", "b.jpg"]);
        preselect_unverified(&mut item);
        item.deselect_all();
        assert!(item.files.iter().all(|file| !file.selected));
        restore_verdict_if_empty(&mut item);
        assert!(item.files[0].selected, ".tmp 应恢复勾选");
        assert!(!item.files[1].selected, ".jpg 仍不勾选");
    }

    /// 取消勾选必须清空文件级，否则「取消后仍会被清理」会让人误解。
    #[test]
    fn deselecting_clears_file_level_selection_for_every_risk() {
        for risk in [Risk::Safe, Risk::Manual] {
            let mut item = item_with(risk, &["a.tmp", "b.jpg"]);
            for file in &mut item.files {
                file.selected = true;
            }
            item.selected = true;
            item.deselect_all();
            assert!(!item.selected);
            assert!(
                item.files.iter().all(|file| !file.selected),
                "{risk:?} 项取消后不应残留文件级勾选"
            );
        }
    }

    /// 规则库担保的项仍然保持「勾选 item = 全选」的直觉语义。
    #[test]
    fn toggling_a_known_rule_item_still_selects_all_files() {
        let mut item = item_with(Risk::Safe, &["data_1", "index"]);
        item.selected = true;
        item.sync_file_selection();
        assert!(item.files.iter().all(|file| file.selected));
        item.toggle_item();
        assert!(!item.selected);
        assert!(item.files.iter().all(|file| !file.selected));
    }

    /// 量化分组开销：`detail_block` 是纯函数，`view` 每帧都会调用它，
    /// 所以分组必须便宜到可以忽略。
    ///
    /// 跑法：`cargo test -- --ignored bench_grouping --nocapture`
    #[test]
    #[ignore = "手动基准：验证分组在真实规模下的单次耗时"]
    fn bench_grouping_cost() {
        let mut item = item_with(Risk::Manual, &[]);
        item.files = (0..53_745)
            .map(|index| record(&format!("t{index}.tmp"), 741_000))
            .chain((0..30_623).map(|index| record(&format!("p{index}.jpg"), 1_063_000)))
            .collect();
        let started = std::time::Instant::now();
        let groups = group_by_extension(&item.files);
        let elapsed = started.elapsed();
        println!(
            "group_by_extension: {} 个文件 → {} 组，单次 {:?}",
            item.files.len(),
            groups.len(),
            elapsed
        );
        // 60 fps 下每帧预算 16.6ms，分组必须远低于这个数。
        assert!(
            elapsed.as_millis() < 50,
            "单次分组 {elapsed:?} 太慢，view 每帧都会调用"
        );
    }

    /// 最坏情况：每个文件一个扩展名，`BTreeMap` 桶数 = 文件数。
    #[test]
    #[ignore = "手动基准：验证最坏情况（每个文件一个扩展名）"]
    fn bench_grouping_worst_case() {
        let mut item = item_with(Risk::Manual, &[]);
        item.files = (0..20_000)
            .map(|index| record(&format!("f{index}.e{index}"), 1024))
            .collect();
        let started = std::time::Instant::now();
        let groups = group_by_extension(&item.files);
        let elapsed = started.elapsed();
        println!(
            "最坏情况：{} 个文件 → {} 组，单次 {:?}",
            item.files.len(),
            groups.len(),
            elapsed
        );
        assert!(elapsed.as_millis() < 100, "最坏情况 {elapsed:?} 太慢");
    }
}

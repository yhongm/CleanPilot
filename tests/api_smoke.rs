//! 库级烟雾测试：不扫真实大盘，只验证核心 API 契约。

use cleanpilot::buildinfo;
use cleanpilot::extgroup::{group_by_extension, Verdict};
use cleanpilot::model::{FileRecord, Risk, ScanOptions};
use cleanpilot::rules::{catalog_size, discover_rules, junk_dir_excluded};
use std::path::PathBuf;

#[test]
fn catalog_is_non_empty() {
    assert!(catalog_size() > 0, "规则目录不应为空");
}

#[test]
fn discover_rules_does_not_panic() {
    let _ = discover_rules(&ScanOptions::default());
}

#[test]
fn junk_dir_excludes_known_user_data() {
    assert!(junk_dir_excluded("WeChat Files"));
    assert!(junk_dir_excluded("FileStorage"));
    assert!(!junk_dir_excluded("Cache"));
}

#[test]
fn extgroup_marks_tmp_regenerable() {
    let files = vec![FileRecord {
        path: PathBuf::from("C:/tmp/a.tmp"),
        size: 100,
        selected: true,
    }];
    let groups = group_by_extension(&files);
    assert!(!groups.is_empty());
    assert!(
        groups.iter().any(|g| g.verdict == Verdict::Regenerable),
        "`.tmp` 应预判为可再生"
    );
}

#[test]
fn review_is_never_recommended() {
    assert!(!Risk::Review.recommended());
    assert!(!Risk::Manual.recommended());
    assert!(!Risk::Review.selectable());
    assert!(Risk::Manual.selectable());
    assert!(Risk::Safe.recommended());
}

#[test]
fn buildinfo_version_matches_cargo() {
    assert!(buildinfo::VERSION_TAG.starts_with('v'));
    assert!(buildinfo::VERSION_TAG.contains(env!("CARGO_PKG_VERSION")));
}

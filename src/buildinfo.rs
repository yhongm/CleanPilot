//! 可执行文件的身份：版本、源码指纹与程序时间。
//!
//! 指纹由 `build.rs` 按源码内容生成；程序时间读运行中 exe 的修改时间，
//! 避免源码没变、build.rs 没重跑时显示旧戳记

use chrono::{DateTime, Local};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const VERSION_TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));
pub const AUTHOR: &str = env!("CARGO_PKG_AUTHORS");
pub const HASH: &str = env!("CLEANPILOT_BUILD_HASH");

const BUILD_EPOCH: &str = env!("CLEANPILOT_BUILD_EPOCH");
const SHORT_HASH_LEN: usize = 8;
const UNKNOWN: &str = "未知";

/// 侧栏放不下完整指纹，取前几位就够区分两次编译。
pub fn short_hash() -> &'static str {
    HASH.get(..SHORT_HASH_LEN).unwrap_or(HASH)
}

fn format_local(time: SystemTime) -> Option<String> {
    let seconds = time.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    DateTime::from_timestamp(seconds, 0).map(|utc| {
        utc.with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    })
}

fn stamp_from_env() -> Option<String> {
    BUILD_EPOCH
        .parse::<i64>()
        .ok()
        .filter(|seconds| *seconds > 0)
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
        .map(|utc| {
            utc.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
}

/// 当前这份程序文件的修改时间。读不到文件时退回编译脚本写入的时间戳。
pub fn built_at() -> String {
    program_file()
        .and_then(|path| std::fs::metadata(path).ok())
        .and_then(|meta| meta.modified().ok())
        .and_then(format_local)
        .or_else(stamp_from_env)
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

pub fn program_file() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

/// 正在运行的程序完整路径，方便确认开的是不是 dist 里的旧包。
pub fn program_path() -> String {
    program_file()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

/// 调试版没有优化，扫描明显更慢，不能当成正式程序分发。
pub fn profile() -> &'static str {
    if cfg!(debug_assertions) {
        "调试版"
    } else {
        "发布版"
    }
}

pub fn platform() -> String {
    format!("{} · {}", std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_sixteen_lowercase_hex_digits() {
        assert_eq!(HASH.len(), 16, "指纹应是 64 位的十六进制：{HASH}");
        assert!(
            HASH.chars()
                .all(|digit| digit.is_ascii_digit() || ('a'..='f').contains(&digit)),
            "指纹只能是小写十六进制：{HASH}"
        );
        assert!(HASH.starts_with(short_hash()));
        assert_eq!(short_hash().len(), SHORT_HASH_LEN);
    }

    #[test]
    fn program_time_comes_from_the_running_binary() {
        let shown = built_at();
        assert_ne!(shown, UNKNOWN, "程序时间读不到");
        assert!(
            chrono::NaiveDateTime::parse_from_str(&shown, "%Y-%m-%d %H:%M:%S").is_ok(),
            "程序时间格式不对：{shown}"
        );
        let path = program_path();
        assert_ne!(path, UNKNOWN);
        assert!(
            path.to_ascii_lowercase().contains("cleanpilot"),
            "应是本程序路径：{path}"
        );
    }

    #[test]
    fn author_and_version_come_from_the_manifest() {
        assert_eq!(AUTHOR, "yhongm");
        assert_eq!(VERSION_TAG, format!("v{}", env!("CARGO_PKG_VERSION")));
    }
}

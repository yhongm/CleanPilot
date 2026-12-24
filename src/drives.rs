//! 本地固定磁盘枚举。
//!
//! 全盘扫描只覆盖「本地固定磁盘」（`GetDriveTypeW` 返回 `DRIVE_FIXED`）。
//! 明确排除：
//!
//! * **网络盘**（`DRIVE_REMOTE`）：扫描 14TB 共享存储极慢，且可能误删他人数据；
//! * **可移动盘 / 光驱 / RAM 盘**：可能是备份介质，中途拔盘会导致扫描与清理出错。
//!
//! 这是全项目唯一一处 FFI——`GetDriveTypeW` 是区分固定盘与网络盘最可靠的来源，
//! 纯路径探测做不到。调用点用 `#[allow(unsafe_code)]` 局部放行，`Cargo.toml` 的
//! `unsafe_code` lint 相应从 `forbid` 降为 `deny`。

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;

    const DRIVE_FIXED: u32 = 3;

    // SAFETY: 整个模块只声明并调用一个无副作用的 Win32 查询函数 `GetDriveTypeW`，
    // 传入的缓冲区由 `drive_type` 构造并在整个调用期间保持存活。
    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    }

    /// `GetDriveTypeW` 需要以 `\` 结尾的 UTF-16 盘符根路径。
    pub(super) fn drive_type(root: &str) -> u32 {
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` 是以 NUL 结尾的合法 UTF-16 缓冲区，调用期间保持存活；
        // `GetDriveTypeW` 只读取该缓冲区，不写出、不保留指针。
        #[allow(unsafe_code)]
        unsafe {
            GetDriveTypeW(wide.as_ptr())
        }
    }

    pub fn fixed_drives() -> Vec<PathBuf> {
        let mut drives = Vec::new();
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            if !PathBuf::from(&root).is_dir() {
                continue;
            }
            if drive_type(&root) == DRIVE_FIXED {
                drives.push(PathBuf::from(root));
            }
        }
        drives
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// macOS 以数据卷为启动盘入口，不返回 `/`（firmlink 会让数据重复遍历，详见
    /// [`crate::diskfiles::DATA_VOLUME`]）。本机外接卷挂在 `/Volumes`，需单独纳入。
    ///
    /// Linux 没有可靠的固定磁盘判定，返回空列表，全盘扫描不启用。
    pub fn fixed_drives() -> Vec<PathBuf> {
        if !cfg!(target_os = "macos") {
            return Vec::new();
        }
        let mut drives = Vec::new();
        // 常量集中在 `diskfiles`，避免入口与跳过判定各写一份而脱节。
        let data = PathBuf::from(crate::diskfiles::DATA_VOLUME);
        if data.is_dir() {
            drives.push(data);
        }
        drives.extend(macos_external_volumes());
        drives
    }

    /// `/Volumes/Macintosh HD` 是启动盘 firmlink，扫它会与数据卷重复。
    /// 网络盘 / FUSE 可能是备份或远程目录，中途断开会让扫描与清理出错。
    fn macos_external_volumes() -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir("/Volumes") else {
            return Vec::new();
        };
        let mount_text = Command::new("mount")
            .output()
            .ok()
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .unwrap_or_default();
        let mut volumes = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if is_boot_volume_firmlink(&path) {
                continue;
            }
            if !mount_text.is_empty() && !macos_mount_is_local_disk(&mount_text, &path) {
                continue;
            }
            volumes.push(path);
        }
        volumes
    }

    fn is_boot_volume_firmlink(path: &Path) -> bool {
        let Ok(canonical) = path.canonicalize() else {
            return false;
        };
        canonical == Path::new("/")
            || canonical == Path::new(crate::diskfiles::DATA_VOLUME)
            || canonical.starts_with("/System/Volumes")
    }

    fn macos_mount_is_local_disk(mount_text: &str, path: &Path) -> bool {
        let display = path.display().to_string();
        let canonical = path
            .canonicalize()
            .ok()
            .map(|value| value.display().to_string());
        for line in mount_text.lines() {
            let matched = line.contains(&format!(" on {display} ("))
                || canonical
                    .as_ref()
                    .is_some_and(|value| line.contains(&format!(" on {value} (")));
            if !matched {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.contains("smbfs")
                || lower.contains("nfs")
                || lower.contains("afpfs")
                || lower.contains("macfuse")
                || lower.contains("autofs")
                || lower.contains("webdav")
            {
                return false;
            }
            return lower.contains("local");
        }
        false
    }
}

pub use imp::fixed_drives;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fixed_drives_are_returned() {
        let drives = fixed_drives();
        for drive in &drives {
            let text = drive.to_string_lossy();
            if cfg!(target_os = "windows") {
                assert!(text.ends_with(":\\"), "盘符必须以 \\ 结尾：{text}");
            } else {
                assert!(text.starts_with('/'), "卷根必须是绝对路径：{text}");
            }
            assert!(drive.is_dir(), "返回的分区必须真实存在：{text}");
        }
    }

    /// macOS 必须以数据卷为启动盘入口，绝不能扫 `/`（firmlink 会重复计数）。
    /// 外接本机卷可以追加，但启动盘的 `/Volumes/Macintosh HD` 不得再出现一次。
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_scans_a_single_volume_root() {
        let drives = fixed_drives();
        assert!(
            drives
                .iter()
                .any(|drive| drive.to_string_lossy() == "/System/Volumes/Data"),
            "入口必须包含数据卷：{drives:?}"
        );
        assert!(
            drives.iter().all(|drive| drive.to_string_lossy() != "/"),
            "不能把 `/` 当扫描根：{drives:?}"
        );
        for drive in &drives {
            if drive.to_string_lossy() == "/System/Volumes/Data" {
                continue;
            }
            let text = drive.to_string_lossy();
            assert!(
                text.starts_with("/Volumes/"),
                "追加卷只能来自 /Volumes：{text}"
            );
            if let Ok(canonical) = drive.canonicalize() {
                assert_ne!(
                    canonical,
                    std::path::Path::new("/"),
                    "启动盘 firmlink 不得重复入表"
                );
                assert_ne!(
                    canonical,
                    std::path::Path::new("/System/Volumes/Data"),
                    "数据卷不得以外接卷名义再扫一遍"
                );
            }
        }
    }

    /// 本机若挂着网络盘 / 光驱 / U 盘，绝不能出现在结果里。
    #[cfg(windows)]
    #[test]
    fn network_and_removable_drives_are_excluded() {
        for drive in fixed_drives() {
            let text = drive.to_string_lossy().to_string();
            assert_eq!(
                imp::drive_type(&text),
                3,
                "返回了非固定磁盘：{text}（GetDriveTypeW 应为 3）"
            );
        }
    }

    #[test]
    #[ignore = "诊断用，cargo test -- --ignored drives::report_fixed_drives"]
    fn report_fixed_drives() {
        let drives = fixed_drives();
        println!("本地固定磁盘共 {} 个：", drives.len());
        for drive in &drives {
            println!("  {}", drive.display());
        }
    }

    #[test]
    fn drives_are_deduplicated() {
        let drives = fixed_drives();
        let mut seen = std::collections::HashSet::new();
        for drive in &drives {
            assert!(
                seen.insert(drive.to_string_lossy().to_ascii_uppercase()),
                "分区重复：{}",
                drive.display()
            );
        }
    }
}

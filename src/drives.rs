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
    use std::path::PathBuf;

    /// macOS 只返回数据卷根，不返回 `/`（firmlink 会让数据重复遍历，详见
    /// [`crate::diskfiles::DATA_VOLUME`]）。
    ///
    /// Linux 没有可靠的固定磁盘判定，返回空列表，全盘扫描不启用。
    pub fn fixed_drives() -> Vec<PathBuf> {
        if !cfg!(target_os = "macos") {
            return Vec::new();
        }
        // 常量集中在 `diskfiles`，避免入口与跳过判定各写一份而脱节。
        [crate::diskfiles::DATA_VOLUME]
            .into_iter()
            .map(PathBuf::from)
            .filter(|path| path.is_dir())
            .collect()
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

    /// macOS 只能有一个卷根，否则 firmlink 会让数据重复计数（见 `diskfiles::DATA_VOLUME`）。
    #[test]
    #[cfg(target_os = "macos")]
    fn macos_scans_a_single_volume_root() {
        let drives = fixed_drives();
        assert_eq!(drives.len(), 1, "macOS 只能有一个数据卷入口：{drives:?}");
        assert_eq!(
            drives[0].to_string_lossy(),
            "/System/Volumes/Data",
            "入口必须是数据卷，不能是 `/`"
        );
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

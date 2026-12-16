use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 参与编译指纹的输入。任何一项变了，指纹和编译时间都会跟着变。
const FINGERPRINT_INPUTS: &[&str] = &[
    "src",
    "assets/icon.ico",
    "build.rs",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
];

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn find_toolkit() -> Option<String> {
    // winres 默认通过 reg.exe 查找 Windows SDK；沙箱环境可能禁止注册表查询，
    // 因此直接从 SDK 安装目录推断最新的 x64 工具链路径。
    let root = std::path::PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut candidates: Vec<_> = std::fs::read_dir(root)
        .ok()?
        .flatten()
        .filter(|entry| entry.path().join(r"x64\rc.exe").is_file())
        .collect();
    candidates.sort_by_key(|entry| entry.file_name());
    candidates
        .last()
        .map(|entry| entry.path().join("x64").to_string_lossy().into_owned())
}

/// 目录下只认 `.rs`：编辑器的交换文件和备份不算源码，不能让它们改掉指纹。
fn collect_sources(directory: &Path, found: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_sources(&path, found)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
    Ok(())
}

fn fingerprint_files() -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for input in FINGERPRINT_INPUTS {
        let path = Path::new(input);
        if path.is_dir() {
            collect_sources(path, &mut files)?;
        } else {
            files.push(path.to_path_buf());
        }
    }
    // 遍历顺序由文件系统决定，不排序的话同一份源码在两台机器上会算出两个值。
    files.sort();
    Ok(files)
}

fn is_text(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension, "rs" | "toml" | "lock"))
}

fn mix(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME)
}

/// 源码内容的 FNV-1a 指纹。
///
/// 仓库不一定有 git 提交，所以不取提交号，直接算内容：没提交的改动也会换一个值。
/// 标准库的 `DefaultHasher` 不保证跨版本稳定，换个工具链同一份源码就对不上了。
fn source_fingerprint() -> io::Result<u64> {
    let mut hash = FNV_OFFSET;
    for path in fingerprint_files()? {
        let content = std::fs::read(&path)
            .map_err(|err| io::Error::new(err.kind(), format!("{}：{err}", path.display())))?;
        let name = path.to_string_lossy().replace('\\', "/");
        hash = name.bytes().fold(hash, mix);
        hash = mix(hash, 0);
        // Windows 检出可能是 CRLF，同一份源码在两个平台要得到同一个指纹。
        let skip_carriage_return = is_text(&path);
        hash = content
            .iter()
            .filter(|byte| !(skip_carriage_return && **byte == b'\r'))
            .fold(hash, |hash, byte| mix(hash, *byte));
        hash = mix(hash, 0);
    }
    Ok(hash)
}

/// 把指纹写进可执行文件。「关于」页的程序时间优先读 exe 修改时间，
/// 这里的 epoch 只是读不到文件时的兜底（测试 / 特殊宿主）。
fn emit_build_stamp() {
    for input in FINGERPRINT_INPUTS {
        println!("cargo:rerun-if-changed={input}");
    }
    let hash = source_fingerprint().unwrap_or_else(|err| panic!("无法计算编译指纹：{err}"));
    let built_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    println!("cargo:rustc-env=CLEANPILOT_BUILD_HASH={hash:016x}");
    println!("cargo:rustc-env=CLEANPILOT_BUILD_EPOCH={built_at}");
}

fn main() {
    emit_build_stamp();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resource = winres::WindowsResource::new();
        if let Some(toolkit) = find_toolkit() {
            resource.set_toolkit_path(&toolkit);
        }
        resource.set_icon("assets/icon.ico");
        if let Err(error) = resource.compile() {
            // 图标嵌入失败不应阻断构建；窗口仍可通过 PNG 设置图标。
            eprintln!("cargo:warning=无法嵌入 exe 图标: {error}");
        }
    }
}

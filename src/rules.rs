use crate::model::{Category, JunkPattern, Risk, ScanOptions};
use std::cell::RefCell;
use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use walkdir::WalkDir;

#[derive(Clone, Debug)]
pub struct CacheRule {
    pub id: String,
    pub title: String,
    pub source: String,
    pub category: Category,
    pub root: PathBuf,
    pub description: String,
    pub risk: Risk,
    pub min_age_hours: Option<u64>,
    /// 目录型缓存规则为 `None`；文件型垃圾规则必须带有匹配模式。
    pub pattern: Option<JunkPattern>,
    /// 文件型垃圾规则限制遍历深度，避免深入用户资料目录。
    pub max_depth: Option<usize>,
}

/// 可清理目录的语义白名单：规则根路径末段必须命中其一
/// 判据是「删除后应用或系统会自行重建」，而非名字含 cache
/// 按词边界匹配（见 [`segment_words`]）：`GPUCache`、`Logs/CBS` 通过，`template`、`Catalog` 不误中
/// 硬性护栏：即使规则表写错，也不会把聊天记录、接收文件、数据库等用户数据当清理目标
const SAFE_WORDS: &[&str] = &[
    // 缓存
    "cache",
    "caches",
    "cached",
    "cacheddata",
    "cachestorage",
    "cacache",
    "cache2",
    // 临时
    "temp",
    "tmp",
    "temporary",
    // 日志与诊断
    "log",
    "logs",
    "logging",
    "trace",
    "traces",
    "telemetry",
    "diag",
    "diagnostics",
    "perf",
    // 崩溃与内存转储
    "crash",
    "crashes",
    "crashpad",
    "crashdumps",
    "dump",
    "dumps",
    "minidump",
    "minidumps",
    // 诊断报告
    "report",
    "reports",
    "wer",
    // 更新与安装残留
    "update",
    "updates",
    "updater",
    // 缩略图与着色器
    "thumb",
    "thumbs",
    "thumbnail",
    "thumbnails",
    "iconcache",
    "shader",
    "shadercache",
    // 系统与构建产物
    "cbs",
    "daemon",
    "target",
    "build",
    // 系统预读取与安装器补丁缓存：Windows 会自动重建，不含用户数据。
    "prefetch",
    "patchcache",
    // 显卡 / 字体 / 传递优化等系统级可再生缓存。
    "dxcache",
    "glcache",
    "fontcache",
    "shadercache",
    "deliveryoptimization",
    "softwaredistribution",
    // 部署与更新日志目录：DISM 只写诊断日志。
    "dism",
    "logfiles",
    // 更新器与安装器的下载 / 解包暂存目录。
    "downloader",
    "staging",
    "tempwork",
    "umdlogs",
    // 进程间共享内存残留。
    "interprocess",
    // 应用自管的二进制缓存目录。
    "blobstorage",
    "webstorage",
    "serviceworker",
    "dawncache",
    "grshadercache",
    "dxilcache",
    "graphitecache",
    "dawngraphitecache",
    "dawnwebgpucache",
    "gpupersistentcache",
    "modulecache",
    "compilecache",
    "cachestorage",
];

/// 需整段匹配的多词目录名
/// 刻意不收 `downloaded`、`package`、`program`、`templates` 这类单词：用户目录里太常见，按词匹配会误伤
const SAFE_NAMES: &[&str] = &[
    "downloaded installations",
    "cache_data",
    "crashdumps",
    "download cache",
    "deliveryoptimization cache",
    "package cache",
    "officefilecache",
    "webviewcache",
    "hyperionlocalcache",
    "localcache",
    "tempwork",
    // 系统诊断与更新暂存目录：整段匹配，避免 `measured` / `peak` 这类单词过泛。
    "measuredboot",
    "mosetup",
    "peak files",
    "boost_interprocess",
    // 测试框架下载的浏览器二进制：可重新下载，整目录可再生。
    "ms-playwright",
    "ms-playwright-go",
    // 桌面端工具链的缓存根目录（整段匹配，避免 `tool` / `devtools` 单词过泛）。
    ".dart-tool",
    ".flutter-devtools",
    "cmaketools",
    "androidemulator",
    "chrome-devtools-mcp",
];

/// 仅供 `SPECS` 显式规则表使用的额外目录名
/// 通用发现中单独的 `Download` / `Install` / `Temp` 语义太弱故不放行；显式表父目录已人工审计，才允许
const EXPLICIT_SAFE_NAMES: &[&str] = &[
    "download",
    "downloads",
    "install",
    "installer",
    "installer2",
    "updates",
    "downloaded program files",
    // macOS 退出时自动保存的窗口状态，删除只影响恢复窗口位置
    // 整段匹配：拆词后 `state` / `application` 太弱，不可按词放行
    "saved application state",
    // Xcode 构建产物与设备符号：`DerivedData` 下次编译即有；`DeviceSupport` 需连真机重下，规则表标 `Manual`
    // `AndroidStudio` 曾在此：实测 2.6 GB 是已安装插件（`plugins/`）与用户配置（`options/`、`codestyles/`），不可再生，已移除
    "deriveddata",
    "ios devicesupport",
    "watchos devicesupport",
    "devicelogs",
    // macOS 系统组件缓存：名字不含 cache，但由系统自管、可再生
    "webkit",
    "geoservices",
    "fontcache",
    "diagnosticreports",
    "coresimulator",
    // macOS 开发工具链缓存根：下载缓存可重新下载
    "homebrew",
    "npm",
    "pnpm",
    "pip",
    "yarn",
    "typescript",
    "bazelisk",
    "org.swift.swiftpm",
    "com.apple.dt.xcode",
    "cursor-compile-cache",
    "ms-playwright",
    // macOS 应用缓存根
    "wetype",
    "rustdesk",
    "com.netease.uuremote",
    "com.tencent.lemonmonitor",
    "com.apple.helpd",
    "httpstorages",
    // macOS 浏览器与 IDE 缓存子目录
    // `androidstudio` 不在此列：其 `plugins/`（544 MB/版本）是已安装插件，`options/`、`codestyles/` 是用户配置，放行会误删
    "component_crx_cache",
    "graphitedawncache",
    "微信开发者工具",
    // 包管理器本地仓库与解包目录：父目录是确定的工具链根，内容可重新下载
    "store",
    "packages",
    "repository",
    "pkgs",
    "conda-meta",
    "src",
    "db",
    "checkouts",
    "lib-bad",
    "lib-bkp",
    "dist",
    "tools",
    "native",
    "notifications",
    "workers",
    "runtime",
    "nbconvert",
    // 升级 / 卸载遗留的备份目录。
    "backup",
    "qqpcmgr",
];

/// 路径中任何一段命中这些词，整条规则直接丢弃。
const BLOCKED_SEGMENTS: [&str; 23] = [
    "filerecv",
    "msg",
    "message",
    "messages",
    "database",
    "databases",
    "contacts",
    "favorite",
    "favorites",
    "chat",
    "credentials",
    "login",
    "password",
    "secrets",
    "tokens",
    "wallet",
    "bookmarks",
    "history",
    // 浏览器/Electron 的持久化存储：删掉会丢登录态、扩展设置或离线数据。
    "indexeddb",
    "local storage",
    "session storage",
    "leveldb",
    "extensions",
];

#[derive(Clone, Copy)]
enum Base {
    Local,
    Roaming,
    Documents,
    Home,
    ProgramData,
    Windir,
    TempEnv,
    Downloads,
    Desktop,
    Pictures,
    Videos,
    /// macOS `~/Library/Caches`
    /// 不复用 `Base::Local`：macOS 上它指向 `Application Support`（登录态、数据库、聊天记录），与缓存分属两个目录
    MacCaches,
    /// macOS `~/Library/Logs`——系统与应用日志的规范位置。
    MacLogs,
    /// macOS `~/Library/Containers`——沙箱应用的容器根（每个应用一个子目录）。
    MacContainers,
    /// macOS `~/Library/Application Support`
    /// 仅用于必须写明 `Application Support/<App>/Cache` 深层路径的规则，与 `Base::Local` 分开避免平台互相污染
    MacAppSupport,
    /// macOS `/Library`（系统级，全局可再生缓存与日志）。
    MacSystemLibrary,
    /// macOS `/private/var/folders`——系统临时目录的真正位置。
    MacVarFolders,
    /// macOS 用户废纸篓 `~/.Trash`。
    MacTrash,
    /// macOS `~/Library/Developer`
    /// 独立基目录，用于区分 `DerivedData`（可再生）与 `Archives`（用户产物，绝不能删）
    MacDeveloper,
    /// macOS Darwin 用户缓存目录 `/var/folders/.../C`，与 `$TMPDIR`（`.../T`）并列。
    MacUserCache,
}

struct Dirs {
    local: Option<PathBuf>,
    roaming: Option<PathBuf>,
    documents: Option<PathBuf>,
    home: Option<PathBuf>,
    program_data: Option<PathBuf>,
    windir: Option<PathBuf>,
    temp_env: Option<PathBuf>,
    downloads: Option<PathBuf>,
    desktop: Option<PathBuf>,
    pictures: Option<PathBuf>,
    videos: Option<PathBuf>,
    mac_caches: Option<PathBuf>,
    mac_logs: Option<PathBuf>,
    mac_containers: Option<PathBuf>,
    mac_app_support: Option<PathBuf>,
    mac_system_library: Option<PathBuf>,
    mac_var_folders: Option<PathBuf>,
    mac_trash: Option<PathBuf>,
    mac_developer: Option<PathBuf>,
    mac_user_cache: Option<PathBuf>,
}

impl Dirs {
    fn resolve() -> Self {
        let home = dirs::home_dir();
        let documents = dirs::document_dir().or_else(|| home.as_ref().map(|p| p.join("Documents")));
        // macOS 专属目录只在 macOS 解析，其他平台留 `None` 使规则跳过
        let mac = |suffix: &str| -> Option<PathBuf> {
            if !cfg!(target_os = "macos") {
                return None;
            }
            home.as_ref().map(|path| path.join(suffix))
        };
        Self {
            local: dirs::data_local_dir(),
            roaming: dirs::config_dir(),
            documents,
            home: home.clone(),
            program_data: env::var_os("PROGRAMDATA").map(PathBuf::from),
            windir: env::var_os("WINDIR").map(PathBuf::from),
            temp_env: env::var_os("TEMP").map(PathBuf::from),
            downloads: dirs::download_dir(),
            desktop: dirs::desktop_dir(),
            pictures: dirs::picture_dir(),
            videos: dirs::video_dir(),
            mac_caches: mac("Library/Caches"),
            mac_logs: mac("Library/Logs"),
            mac_containers: mac("Library/Containers"),
            mac_app_support: mac("Library/Application Support"),
            mac_system_library: if cfg!(target_os = "macos") {
                Some(PathBuf::from("/Library"))
            } else {
                None
            },
            // 只扫当前用户临时目录（`/var/folders/.../T`）
            // 写死 `/private/var/folders` 会扫入全机用户且很慢，末段 `folders` 也过不了白名单
            mac_var_folders: if cfg!(target_os = "macos") {
                Some(env::temp_dir())
            } else {
                None
            },
            mac_trash: mac(".Trash"),
            mac_developer: mac("Library/Developer"),
            mac_user_cache: if cfg!(target_os = "macos") {
                darwin_user_cache_dir()
            } else {
                None
            },
        }
    }

    fn get(&self, base: Base) -> Option<&PathBuf> {
        match base {
            Base::Local => self.local.as_ref(),
            Base::Roaming => self.roaming.as_ref(),
            Base::Documents => self.documents.as_ref(),
            Base::Home => self.home.as_ref(),
            Base::ProgramData => self.program_data.as_ref(),
            Base::Windir => self.windir.as_ref(),
            Base::TempEnv => self.temp_env.as_ref(),
            Base::Downloads => self.downloads.as_ref(),
            Base::Desktop => self.desktop.as_ref(),
            Base::Pictures => self.pictures.as_ref(),
            Base::Videos => self.videos.as_ref(),
            Base::MacCaches => self.mac_caches.as_ref(),
            Base::MacLogs => self.mac_logs.as_ref(),
            Base::MacContainers => self.mac_containers.as_ref(),
            Base::MacAppSupport => self.mac_app_support.as_ref(),
            Base::MacSystemLibrary => self.mac_system_library.as_ref(),
            Base::MacVarFolders => self.mac_var_folders.as_ref(),
            Base::MacTrash => self.mac_trash.as_ref(),
            Base::MacDeveloper => self.mac_developer.as_ref(),
            Base::MacUserCache => self.mac_user_cache.as_ref(),
        }
    }
}

/// `$TMPDIR` 是 `.../T`，兄弟目录 `.../C` 才是 Darwin 用户缓存（`confstr(_CS_DARWIN_USER_CACHE_DIR)`）。
fn darwin_user_cache_dir() -> Option<PathBuf> {
    let temp = env::temp_dir();
    if temp.file_name().is_none_or(|name| name != "T") {
        return None;
    }
    let cache = temp.parent()?.join("C");
    cache.is_dir().then_some(cache)
}

/// 一条应用规则。`accounts = true` 时会枚举 `container` 下的一级子目录（多账号 / 多配置档），
/// 再把 `subs` 拼到每个子目录下；微信 / QQ / 浏览器 / Electron 应用普遍采用这种结构。
struct Spec {
    slug: &'static str,
    source: &'static str,
    category: Category,
    base: Base,
    container: &'static str,
    subs: &'static [&'static str],
    accounts: bool,
    risk: Risk,
    age: Option<u64>,
    desc: &'static str,
}

const BROWSER_SUBS: &[&str] = &[
    "Cache/Cache_Data",
    "Code Cache",
    "GPUCache",
    "Service Worker/CacheStorage",
];

const ELECTRON_SUBS: &[&str] = &["Cache", "Code Cache", "GPUCache", "logs"];

/// 规则表：系统与常用中国软件的可再生缓存目录。
/// 只写「缓存 / 临时 / 日志 / 转储 / 更新」子目录，绝不指向用户数据目录。
static SPECS: &[Spec] = &[
    // ---- 系统：临时文件与更新缓存 ----
    Spec {
        slug: "user-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Local,
        container: "Temp",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "应用与系统产生的临时文件，跳过近期文件和占用文件",
    },
    Spec {
        slug: "env-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::TempEnv,
        container: "",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "环境变量指定的临时目录",
    },
    Spec {
        slug: "shader",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Local,
        container: "D3DSCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "可自动重建的显卡着色器缓存",
    },
    Spec {
        slug: "inet",
        source: "Windows",
        category: Category::WebCache,
        base: Base::Local,
        container: "Microsoft/Windows/INetCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "系统组件的网页缓存，不含密码和表单",
    },
    Spec {
        slug: "webcache",
        source: "Windows",
        category: Category::WebCache,
        base: Base::Local,
        container: "Microsoft/Windows/WebCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "系统网页缓存数据库目录，仅清理临时索引文件",
    },
    Spec {
        slug: "crash-dumps",
        source: "Windows",
        category: Category::CrashDumps,
        base: Base::Local,
        container: "CrashDumps",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "崩溃诊断转储，仅清理超过 7 天的文件",
    },
    Spec {
        slug: "windows-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Windir,
        container: "Temp",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(24),
        desc: "系统临时目录，需要相应权限",
    },
    Spec {
        slug: "windows-update",
        source: "Windows",
        category: Category::UpdateCache,
        base: Base::Windir,
        container: "SoftwareDistribution/Download",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(168),
        desc: "更新下载文件；存在待安装更新时请勿清理",
    },
    Spec {
        slug: "cbs-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "Logs/CBS",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "组件服务安装日志",
    },
    Spec {
        slug: "wer-archive",
        source: "Windows",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "Microsoft/Windows/WER/ReportArchive",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "已归档的错误报告",
    },
    Spec {
        slug: "wer-queue",
        source: "Windows",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "Microsoft/Windows/WER/ReportQueue",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "等待上传的错误报告",
    },
    // ---- 系统：更多临时目录、更新残留与诊断日志 ----
    Spec {
        slug: "system-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Windir,
        container: "SystemTemp",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(24),
        desc: "系统服务账户使用的临时目录，仅清理 24 小时前的文件",
    },
    Spec {
        slug: "cbs-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Windir,
        container: "CbsTemp",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "组件服务安装过程留下的临时文件",
    },
    Spec {
        slug: "winsxs-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Windir,
        container: "WinSxS/Temp",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "组件存储更新时的临时文件；仅清理 14 天前的残留，默认不勾选",
    },
    Spec {
        slug: "localservice-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Windir,
        container: "ServiceProfiles/LocalService/AppData/Local/Temp",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(72),
        desc: "LocalService 账户的临时文件",
    },
    Spec {
        slug: "networkservice-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Windir,
        container: "ServiceProfiles/NetworkService/AppData/Local/Temp",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(72),
        desc: "NetworkService 账户的临时文件",
    },
    Spec {
        slug: "live-kernel-reports",
        source: "Windows",
        category: Category::CrashDumps,
        base: Base::Windir,
        container: "LiveKernelReports",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(336),
        desc: "硬件驱动崩溃时生成的内核转储，仅用于诊断",
    },
    Spec {
        slug: "dism-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "Logs/DISM",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "系统映像部署日志",
    },
    Spec {
        slug: "measuredboot-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "Logs/MeasuredBoot",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(336),
        desc: "启动完整性测量日志，删除后下次启动重新生成",
    },
    Spec {
        slug: "mosetup-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "Logs/MoSetup",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "功能更新安装日志",
    },
    Spec {
        slug: "windowsupdate-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "Logs/WindowsUpdate",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Windows 更新日志",
    },
    Spec {
        slug: "modem-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "ModemLogs",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "调制解调器与网络诊断日志",
    },
    Spec {
        slug: "sys32-logfiles",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "System32/LogFiles",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(336),
        desc: "系统服务日志目录；仅清理 14 天前的文件，不影响服务运行",
    },
    Spec {
        slug: "syswow64-logfiles",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "SysWOW64/LogFiles",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(336),
        desc: "32 位系统服务日志目录；仅清理 14 天前的文件",
    },
    Spec {
        slug: "pla-reports",
        source: "Windows",
        category: Category::Logs,
        base: Base::Windir,
        container: "PLA/Reports",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "性能计数器诊断报告",
    },
    Spec {
        slug: "download-program-files",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Windir,
        container: "Downloaded Program Files",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: "旧式 ActiveX 控件下载缓存；仅清理 30 天前的残留，默认不勾选",
    },
    Spec {
        slug: "installer-patchcache",
        source: "Windows",
        category: Category::UpdateCache,
        base: Base::Windir,
        container: "Installer/$PatchCache$",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: "已安装补丁的缓存副本，删除后卸载补丁需重新下载；默认不勾选",
    },
    Spec {
        slug: "squirrel-temp",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Local,
        container: "SquirrelTemp",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "Squirrel 安装框架（VS Code / Slack / Discord 等）的更新临时目录",
    },
    Spec {
        slug: "font-cache",
        source: "Windows",
        category: Category::SystemJunk,
        base: Base::Local,
        container: "FontCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "字体渲染缓存，删除后系统会自动重建",
    },
    Spec {
        slug: "microsoft-fontcache",
        source: "Windows",
        category: Category::SystemJunk,
        base: Base::Local,
        container: "Microsoft/FontCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "系统字体缓存服务的数据文件，可重建",
    },
    Spec {
        slug: "feeds-cache",
        source: "Windows",
        category: Category::SystemJunk,
        base: Base::Local,
        container: "Microsoft/Feeds Cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "RSS 订阅源缓存，删除后重新同步",
    },
    Spec {
        slug: "identity-cache",
        source: "Windows",
        category: Category::SystemJunk,
        base: Base::Local,
        container: "Microsoft/IdentityCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: "账户令牌缓存，删除后需重新登录；默认不勾选",
    },
    Spec {
        slug: "office-file-cache",
        source: "Microsoft Office",
        category: Category::Temporary,
        base: Base::Local,
        container: "Microsoft/Office/16.0/OfficeFileCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Office 文档上传缓存；请先关闭 Office 后清理",
    },
    Spec {
        slug: "office-file-cache-15",
        source: "Microsoft Office",
        category: Category::Temporary,
        base: Base::Local,
        container: "Microsoft/Office/15.0/OfficeFileCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Office 2013 文档上传缓存；请先关闭 Office 后清理",
    },
    // ---- 显卡着色器缓存：均可自动重建 ----
    Spec {
        slug: "nvidia-dxcache",
        source: "NVIDIA",
        category: Category::Temporary,
        base: Base::Local,
        container: "NVIDIA/DXCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "DirectX 着色器缓存，删除后首次运行游戏会重新编译",
    },
    Spec {
        slug: "nvidia-glcache",
        source: "NVIDIA",
        category: Category::Temporary,
        base: Base::Local,
        container: "NVIDIA/GLCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "OpenGL 着色器缓存，可自动重建",
    },
    Spec {
        slug: "amd-dxcache",
        source: "AMD",
        category: Category::Temporary,
        base: Base::Local,
        container: "AMD/DxCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "DirectX 着色器缓存，可自动重建",
    },
    Spec {
        slug: "amd-glcache",
        source: "AMD",
        category: Category::Temporary,
        base: Base::Local,
        container: "AMD/GLCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "OpenGL 着色器缓存，可自动重建",
    },
    Spec {
        slug: "intel-shadercache",
        source: "Intel",
        category: Category::Temporary,
        base: Base::Local,
        container: "Intel/ShaderCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "核显着色器缓存，可自动重建",
    },
    Spec {
        slug: "directx-shadercache",
        source: "Windows",
        category: Category::Temporary,
        base: Base::Local,
        container: "Microsoft/DirectX/ShaderCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "DirectX 着色器缓存，可自动重建",
    },
    // ---- 更新器与安装包缓存 ----
    Spec {
        slug: "programdata-package-cache",
        source: "Windows",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Package Cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: "Visual Studio / .NET 等安装包的缓存副本，删除后修复或卸载需重新下载；默认不勾选",
    },
    Spec {
        slug: "local-package-cache",
        source: "Windows",
        category: Category::UpdateCache,
        base: Base::Local,
        container: "Package Cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: "用户级安装包缓存；删除后修复或卸载需重新下载，默认不勾选",
    },
    Spec {
        slug: "delivery-optimization",
        source: "Windows",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Microsoft/Windows/DeliveryOptimization",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "更新与商店应用的分发缓存，可重新下载",
    },
    Spec {
        slug: "edge-update",
        source: "Microsoft Edge",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Microsoft/EdgeUpdate",
        subs: &["Download"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Edge 更新包下载目录",
    },
    Spec {
        slug: "chrome-update",
        source: "Google Chrome",
        category: Category::UpdateCache,
        base: Base::Local,
        container: "Google/Update",
        subs: &["Download", "Install"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Chrome 更新包下载与解包目录",
    },
    Spec {
        slug: "google-updater",
        source: "Google",
        category: Category::UpdateCache,
        base: Base::Local,
        container: "Google/GoogleUpdater",
        subs: &["Download", "Install"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Google 更新器下载与解包目录",
    },
    // ---- 国际浏览器 ----
    Spec {
        slug: "edge",
        source: "Microsoft Edge",
        category: Category::WebCache,
        base: Base::Local,
        container: "Microsoft/Edge/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本 / 图形缓存，请先关闭浏览器",
    },
    Spec {
        slug: "chrome",
        source: "Google Chrome",
        category: Category::WebCache,
        base: Base::Local,
        container: "Google/Chrome/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本 / 图形缓存，请先关闭浏览器",
    },
    Spec {
        slug: "chromium",
        source: "Chromium",
        category: Category::WebCache,
        base: Base::Local,
        container: "Chromium/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本 / 图形缓存",
    },
    Spec {
        slug: "firefox",
        source: "Firefox",
        category: Category::WebCache,
        base: Base::Local,
        container: "Mozilla/Firefox/Profiles",
        subs: &["cache2"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "网页磁盘缓存；请先关闭 Firefox",
    },
    // ---- 中国常用浏览器 ----
    Spec {
        slug: "qqbrowser",
        source: "QQ 浏览器",
        category: Category::WebCache,
        base: Base::Local,
        container: "Tencent/QQBrowser/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本缓存",
    },
    Spec {
        slug: "360chrome",
        source: "360 浏览器",
        category: Category::WebCache,
        base: Base::Local,
        container: "360Chrome/Chrome/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本缓存",
    },
    Spec {
        slug: "360se",
        source: "360 安全浏览器",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "360se6/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本缓存",
    },
    Spec {
        slug: "sogou-explorer",
        source: "搜狗高速浏览器",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "SogouExplorer/Webkit",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "浏览器网页缓存；请先关闭浏览器",
    },
    Spec {
        slug: "2345explorer",
        source: "2345 加速浏览器",
        category: Category::WebCache,
        base: Base::Local,
        container: "2345Explorer/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本缓存",
    },
    Spec {
        slug: "ucbrowser",
        source: "UC 浏览器",
        category: Category::WebCache,
        base: Base::Local,
        container: "UCBrowser/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本缓存",
    },
    Spec {
        slug: "quark-browser",
        source: "夸克浏览器",
        category: Category::WebCache,
        base: Base::Local,
        container: "Quark/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本缓存",
    },
    Spec {
        slug: "baidu-browser",
        source: "百度浏览器",
        category: Category::WebCache,
        base: Base::Local,
        container: "Baidu/BaiduBrowser/User Data",
        subs: BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器可再生页面 / 脚本缓存",
    },
    Spec {
        slug: "maxthon",
        source: "傲游浏览器",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Maxthon3/Users",
        subs: &["Cache"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "浏览器网页缓存",
    },
    // ---- 即时通讯与办公协作 ----
    Spec {
        slug: "wechat",
        source: "微信",
        category: Category::MediaCache,
        base: Base::Documents,
        container: "WeChat Files",
        subs: &["FileStorage/Cache", "FileStorage/Temp"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "聊天窗口可重建的图片 / 临时缓存；不含聊天记录和接收文件",
    },
    Spec {
        slug: "wechat-new",
        source: "微信（新版）",
        category: Category::MediaCache,
        base: Base::Documents,
        container: "xwechat_files",
        subs: &["FileStorage/Cache", "FileStorage/Temp", "Cache"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "新版微信可重建缓存；不含消息数据库与接收文件",
    },
    Spec {
        slug: "wechat-log",
        source: "微信",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Tencent/WeChat/log",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "客户端运行日志",
    },
    Spec {
        slug: "wechat-local",
        source: "微信",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Tencent/WeChat",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "客户端本地可再生缓存",
    },
    Spec {
        slug: "wecom",
        source: "企业微信",
        category: Category::MediaCache,
        base: Base::Documents,
        container: "WXWork",
        subs: &["Cache", "Temp"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "企业微信可再生缓存；不含聊天和文件数据",
    },
    Spec {
        slug: "wecom-local",
        source: "企业微信",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Tencent/WXWork",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "企业微信程序缓存",
    },
    Spec {
        slug: "wecom-roaming",
        source: "企业微信",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Tencent/WXWork",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "企业微信漫游缓存",
    },
    Spec {
        slug: "qq-temp",
        source: "QQ",
        category: Category::Temporary,
        base: Base::Local,
        container: "Tencent/QQ",
        subs: &["Temp"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "QQ 临时文件；请先退出 QQ",
    },
    Spec {
        slug: "qq-nt",
        source: "QQ（NT 版）",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Tencent/QQ/nt_qq",
        subs: &["cache", "Cache"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "QQ NT 可重建缓存；不含消息数据库",
    },
    Spec {
        slug: "qq-roaming",
        source: "QQ",
        category: Category::Temporary,
        base: Base::Roaming,
        container: "Tencent/QQ",
        subs: &["Temp", "Cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "QQ 漫游临时文件与可重建缓存",
    },
    Spec {
        slug: "qq-files",
        source: "QQ",
        category: Category::Temporary,
        base: Base::Documents,
        container: "Tencent Files",
        subs: &["Temp"],
        accounts: true,
        risk: Risk::Safe,
        age: None,
        desc: "QQ 账号临时目录；不触碰 FileRecv 和消息记录",
    },
    Spec {
        slug: "dingtalk",
        source: "钉钉",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "DingTalk",
        subs: &["Cache", "cache"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "钉钉可再生缓存；不含组织与聊天数据",
    },
    Spec {
        slug: "dingtalk-log",
        source: "钉钉",
        category: Category::Logs,
        base: Base::Roaming,
        container: "DingTalk",
        subs: &["log", "logs"],
        accounts: true,
        risk: Risk::Safe,
        age: None,
        desc: "钉钉运行日志",
    },
    Spec {
        slug: "dingtalk-local",
        source: "钉钉",
        category: Category::MediaCache,
        base: Base::Local,
        container: "DingTalk",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "钉钉本地缓存",
    },
    Spec {
        slug: "feishu",
        source: "飞书",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Lark",
        subs: &["Cache", "cache", "GPUCache"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "飞书可再生缓存；不含文档与消息数据",
    },
    Spec {
        slug: "feishu-logs",
        source: "飞书",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Lark",
        subs: &["logs", "log"],
        accounts: true,
        risk: Risk::Safe,
        age: None,
        desc: "飞书运行日志",
    },
    Spec {
        slug: "feishu-cn",
        source: "飞书",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Feishu",
        subs: &["Cache", "cache"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "飞书可再生缓存",
    },
    Spec {
        slug: "wemeet",
        source: "腾讯会议",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Tencent/WeMeet",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "会议客户端可再生缓存；不含录制文件",
    },
    Spec {
        slug: "wemeet-logs",
        source: "腾讯会议",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Tencent/WeMeet",
        subs: &["Logs", "log"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "会议客户端运行日志",
    },
    Spec {
        slug: "tim",
        source: "TIM",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Tencent/TIM",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "TIM 可再生缓存",
    },
    // ---- 音乐 / 视频 / 内容 ----
    Spec {
        slug: "cloudmusic",
        source: "网易云音乐",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Netease/CloudMusic",
        subs: &["Cache", "cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "音乐与封面缓存，可重新下载；不含下载歌曲",
    },
    Spec {
        slug: "cloudmusic-log",
        source: "网易云音乐",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Netease/CloudMusic",
        subs: &["logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "客户端日志与缓存",
    },
    Spec {
        slug: "qqmusic",
        source: "QQ 音乐",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Tencent/QQMusic",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "音乐与封面缓存；不含本地歌曲",
    },
    Spec {
        slug: "qqmusic-roaming",
        source: "QQ 音乐",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Tencent/QQMusic",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "音乐客户端漫游缓存",
    },
    Spec {
        slug: "kugou",
        source: "酷狗音乐",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Kugou",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "音乐与封面缓存",
    },
    Spec {
        slug: "kugou-roaming",
        source: "酷狗音乐",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Kugou",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "音乐客户端缓存",
    },
    Spec {
        slug: "kuwo",
        source: "酷我音乐",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Kuwo",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "音乐与封面缓存",
    },
    Spec {
        slug: "bilibili",
        source: "哔哩哔哩",
        category: Category::MediaCache,
        base: Base::Local,
        container: "bilibili",
        subs: &["Cache", "cache", "GPUCache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "客户端页面与封面缓存；不含下载视频",
    },
    Spec {
        slug: "bilibili-roaming",
        source: "哔哩哔哩",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "bilibili",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "客户端漫游缓存",
    },
    Spec {
        slug: "douyin",
        source: "抖音",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Douyin",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "短视频播放缓存；不含下载内容",
    },
    Spec {
        slug: "douyin-roaming",
        source: "抖音",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "douyin",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "短视频播放缓存",
    },
    Spec {
        slug: "iqiyi",
        source: "爱奇艺",
        category: Category::MediaCache,
        base: Base::Local,
        container: "IQIYI",
        subs: &["Cache", "cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "视频播放缓存；不含下载剧集",
    },
    Spec {
        slug: "qqlive",
        source: "腾讯视频",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Tencent/QQLive",
        subs: &["Cache", "cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "视频播放缓存；不含下载剧集",
    },
    Spec {
        slug: "qqlive-log",
        source: "腾讯视频",
        category: Category::Logs,
        base: Base::Local,
        container: "Tencent/QQLive",
        subs: &["Log", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "视频客户端运行日志",
    },
    Spec {
        slug: "youku",
        source: "优酷",
        category: Category::MediaCache,
        base: Base::Local,
        container: "youku",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "视频播放缓存",
    },
    Spec {
        slug: "mgtv",
        source: "芒果 TV",
        category: Category::MediaCache,
        base: Base::Local,
        container: "MGTV",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "视频播放缓存",
    },
    Spec {
        slug: "jianying",
        source: "剪映专业版",
        category: Category::MediaCache,
        base: Base::Local,
        container: "JianyingPro",
        subs: &["Cache", "CachedData", "GPUCache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "剪辑软件素材预览缓存；不含草稿工程",
    },
    Spec {
        slug: "jianying-logs",
        source: "剪映专业版",
        category: Category::Logs,
        base: Base::Local,
        container: "JianyingPro",
        subs: &["Logs", "log"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "剪辑软件运行日志",
    },
    Spec {
        slug: "capcut",
        source: "CapCut",
        category: Category::MediaCache,
        base: Base::Local,
        container: "CapCut",
        subs: &["Cache", "CachedData"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "剪辑软件预览缓存；不含草稿工程",
    },
    Spec {
        slug: "ximalaya",
        source: "喜马拉雅",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Ximalaya",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "音频播放缓存",
    },
    // ---- 网盘 / 下载 / 办公 ----
    Spec {
        slug: "baidunetdisk",
        source: "百度网盘",
        category: Category::MediaCache,
        base: Base::Local,
        container: "BaiduNetdisk",
        subs: &["Cache", "cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "网盘缩略图与传输缓存；不含已下载文件",
    },
    Spec {
        slug: "baidunetdisk-roaming",
        source: "百度网盘",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "baidunetdisk",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "网盘客户端缓存",
    },
    Spec {
        slug: "adrive",
        source: "阿里云盘",
        category: Category::MediaCache,
        base: Base::Local,
        container: "aDrive",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "网盘缩略图缓存",
    },
    Spec {
        slug: "adrive-roaming",
        source: "阿里云盘",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "aDrive",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "网盘客户端缓存",
    },
    Spec {
        slug: "quark-cloud",
        source: "夸克网盘",
        category: Category::MediaCache,
        base: Base::Local,
        container: "QuarkCloud",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "网盘缩略图缓存",
    },
    Spec {
        slug: "weiyun",
        source: "腾讯微云",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Tencent/Weiyun",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "微云客户端缓存",
    },
    Spec {
        slug: "nutstore",
        source: "坚果云",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Nutstore",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "同步客户端缓存；不含同步文件夹",
    },
    Spec {
        slug: "thunder",
        source: "迅雷",
        category: Category::Temporary,
        base: Base::Local,
        container: "Thunder Network",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "下载器缓存；存在未完成任务时请勿清理",
    },
    Spec {
        slug: "thunder-roaming",
        source: "迅雷",
        category: Category::Temporary,
        base: Base::Roaming,
        container: "Thunder Network",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "下载器缓存；存在未完成任务时请勿清理",
    },
    Spec {
        slug: "wps",
        source: "WPS Office",
        category: Category::Temporary,
        base: Base::Local,
        container: "Kingsoft/WPS Office",
        subs: &["Cache", "Temp", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "办公软件临时缓存；不触碰文档备份",
    },
    Spec {
        slug: "wps-roaming",
        source: "WPS Office",
        category: Category::Temporary,
        base: Base::Roaming,
        container: "Kingsoft/WPS Office",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "办公软件临时缓存；不触碰文档备份",
    },
    Spec {
        slug: "foxmail",
        source: "Foxmail",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Foxmail",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "邮件客户端缓存；不触碰邮件数据与附件",
    },
    Spec {
        slug: "foxit",
        source: "福昕 PDF",
        category: Category::Temporary,
        base: Base::Local,
        container: "Foxit",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "PDF 阅读器缓存",
    },
    Spec {
        slug: "youdao",
        source: "有道词典",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Youdao",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "词典客户端缓存",
    },
    Spec {
        slug: "sogou-input",
        source: "搜狗输入法",
        category: Category::Temporary,
        base: Base::Local,
        container: "SogouInput",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "输入法缓存；不触碰用户词库",
    },
    Spec {
        slug: "sogou-input-roaming",
        source: "搜狗输入法",
        category: Category::Temporary,
        base: Base::Roaming,
        container: "SogouInput",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "输入法缓存；不触碰用户词库",
    },
    Spec {
        slug: "baidu-input",
        source: "百度输入法",
        category: Category::Temporary,
        base: Base::Local,
        container: "BaiduInput",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "输入法缓存；不触碰用户词库",
    },
    Spec {
        slug: "iflytek-input",
        source: "讯飞输入法",
        category: Category::Temporary,
        base: Base::Local,
        container: "iFlytek",
        subs: &["Cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "输入法缓存；不触碰用户词库",
    },
    // ---- 游戏与平台 ----
    Spec {
        slug: "wegame",
        source: "WeGame",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Tencent/WeGame",
        subs: &["Cache", "cache", "Temp"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "游戏平台缓存；不含已安装游戏",
    },
    Spec {
        slug: "wegame-roaming",
        source: "WeGame",
        category: Category::MediaCache,
        base: Base::Roaming,
        container: "Tencent/WeGame",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "游戏平台漫游缓存",
    },
    Spec {
        slug: "hoyoverse",
        source: "米哈游启动器",
        category: Category::UpdateCache,
        base: Base::Local,
        container: "HoYoverse",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "启动器资源缓存；正在更新时请勿清理",
    },
    Spec {
        slug: "mihoyo",
        source: "米哈游启动器",
        category: Category::UpdateCache,
        base: Base::Local,
        container: "miHoYo",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "启动器资源缓存；正在更新时请勿清理",
    },
    Spec {
        slug: "mumu",
        source: "MuMu 模拟器",
        category: Category::MediaCache,
        base: Base::Local,
        container: "Netease/MuMu",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "模拟器运行缓存",
    },
    // ---- Electron / 桌面应用（含国产 AI 客户端、设计协作工具）----
    Spec {
        slug: "vscode",
        source: "VS Code",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "Code",
        subs: &["Cache", "CachedData", "GPUCache", "logs"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "编辑器可再生缓存与日志；不含扩展与工作区设置",
    },
    Spec {
        slug: "cursor",
        source: "Cursor",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "Cursor",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "编辑器可再生缓存与日志",
    },
    Spec {
        slug: "trae",
        source: "Trae",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "Trae",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "编辑器可再生缓存与日志",
    },
    Spec {
        slug: "jetbrains",
        source: "JetBrains IDE",
        category: Category::DevCache,
        base: Base::Local,
        container: "JetBrains",
        subs: &["tmp", "log"],
        accounts: true,
        risk: Risk::Review,
        age: None,
        desc: "IDE 临时目录与日志；正在运行项目时请勿清理",
    },
    Spec {
        slug: "wechat-devtools",
        source: "微信开发者工具",
        category: Category::DevCache,
        base: Base::Local,
        container: "微信开发者工具/User Data",
        subs: ELECTRON_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "开发者工具缓存；不含项目源码",
    },
    Spec {
        slug: "apifox",
        source: "Apifox",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "Apifox",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "接口工具缓存；不含接口数据",
    },
    Spec {
        slug: "postman",
        source: "Postman",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "Postman",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "接口工具缓存；不含集合数据",
    },
    Spec {
        slug: "yuque",
        source: "语雀",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Yuque",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "文档客户端缓存；不含文档内容",
    },
    Spec {
        slug: "notion",
        source: "Notion",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Notion",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "文档客户端缓存",
    },
    Spec {
        slug: "pixso",
        source: "Pixso",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Pixso",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "设计工具缓存；不含设计文件",
    },
    Spec {
        slug: "mastergo",
        source: "MasterGo",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "MasterGo",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "设计工具缓存；不含设计文件",
    },
    Spec {
        slug: "doubao",
        source: "豆包",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Doubao",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 客户端缓存；不含对话记录",
    },
    Spec {
        slug: "doubao-local",
        source: "豆包",
        category: Category::WebCache,
        base: Base::Local,
        container: "Doubao",
        subs: &["Cache", "cache"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 客户端本地缓存",
    },
    Spec {
        slug: "yuanbao",
        source: "腾讯元宝",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Yuanbao",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 客户端缓存；不含对话记录",
    },
    Spec {
        slug: "kimi",
        source: "Kimi",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Kimi",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 客户端缓存；不含对话记录",
    },
    Spec {
        slug: "tongyi",
        source: "通义千问",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Tongyi",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 客户端缓存；不含对话记录",
    },
    Spec {
        slug: "ernie",
        source: "文心一言",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Ernie",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 客户端缓存；不含对话记录",
    },
    Spec {
        slug: "spark",
        source: "讯飞星火",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Spark",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 客户端缓存；不含对话记录",
    },
    // ---- 开发构建缓存 ----
    Spec {
        slug: "npm-cache",
        source: "npm",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "npm-cache",
        subs: &["_cacache/tmp", "_logs"],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "包管理器临时目录与日志；不触碰已缓存的依赖包",
    },
    Spec {
        slug: "npm-local",
        source: "npm",
        category: Category::DevCache,
        base: Base::Local,
        container: "npm-cache",
        subs: &["_logs"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "包管理器日志",
    },
    Spec {
        slug: "yarn-cache",
        source: "Yarn",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "Yarn",
        subs: &["logs", "Cache/tmp"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "包管理器日志；不触碰依赖缓存",
    },
    Spec {
        slug: "pip-cache",
        source: "pip",
        category: Category::DevCache,
        base: Base::Local,
        container: "pip/Cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "Python 包下载缓存，可重新下载",
    },
    Spec {
        slug: "go-build",
        source: "Go",
        category: Category::DevCache,
        base: Base::Local,
        container: "go-build",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "Go 编译缓存，可自动重建",
    },
    Spec {
        slug: "gradle-cache",
        source: "Gradle",
        category: Category::DevCache,
        base: Base::Home,
        container: ".gradle",
        subs: &["caches/tmp", "daemon"],
        accounts: false,
        risk: Risk::Review,
        age: Some(168),
        desc: "构建临时目录与守护进程日志；不触碰依赖缓存",
    },
    // ---- 编译工具链与包管理器的全局可再生缓存 ----
    Spec {
        slug: "cargo-registry-cache",
        source: "Rust Cargo",
        category: Category::DevCache,
        base: Base::Home,
        container: ".cargo/registry/cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "crates.io 包下载缓存，可重新下载；不含项目源码与凭据",
    },
    Spec {
        slug: "rustup-downloads",
        source: "Rustup",
        category: Category::DevCache,
        base: Base::Home,
        container: ".rustup/downloads",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "工具链安装包下载缓存，可重新下载",
    },
    Spec {
        slug: "go-mod-cache",
        source: "Go",
        category: Category::DevCache,
        base: Base::Home,
        container: "go/pkg/mod/cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Go 模块下载缓存，可重新下载；不触碰校验数据库与源码",
    },
    Spec {
        slug: "android-studio-cache",
        source: "Android Studio",
        category: Category::DevCache,
        base: Base::Local,
        container: "Google",
        subs: &["Cache"],
        accounts: true,
        risk: Risk::Low,
        age: Some(168),
        desc: "IDE 可再生缓存；不含项目、SDK 与模拟器镜像",
    },
    Spec {
        slug: "android-tool-cache",
        source: "Android Studio",
        category: Category::DevCache,
        base: Base::Home,
        container: ".android/cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "Android 开发工具缓存",
    },
    Spec {
        slug: "android-sdk-temp",
        source: "Android Studio",
        category: Category::DevCache,
        base: Base::Local,
        container: "Android/Sdk/.temp",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "SDK 安装与更新临时文件",
    },
    Spec {
        slug: "kotlin-daemon",
        source: "Kotlin",
        category: Category::DevCache,
        base: Base::Home,
        container: ".kotlin",
        subs: &["daemon"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "Kotlin 编译守护进程日志",
    },
    Spec {
        slug: "yarn-berry-cache",
        source: "Yarn",
        category: Category::DevCache,
        base: Base::Home,
        container: ".yarn/berry/cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Yarn Berry 压缩包缓存，可重新下载",
    },
    // ---- 通用缓存根：`~/.cache` 下每个子目录都是一款工具的可再生缓存 ----
    Spec {
        slug: "home-cache",
        source: "通用缓存",
        category: Category::DevCache,
        base: Base::Home,
        container: ".cache",
        subs: &[""],
        accounts: true,
        risk: Risk::Low,
        age: Some(168),
        desc: "XDG 风格通用缓存根（huggingface / puppeteer / selenium / opencode 等），可重新下载",
    },
    // ---- 更多的包管理器与语言工具链 ----
    Spec {
        slug: "pnpm-store",
        source: "pnpm",
        category: Category::DevCache,
        base: Base::Local,
        container: "pnpm",
        subs: &["store"],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "pnpm 内容寻址依赖仓库，删除后需重新下载；默认不勾选",
    },
    Spec {
        slug: "pnpm-cache",
        source: "pnpm",
        category: Category::DevCache,
        base: Base::Local,
        container: "pnpm-cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "pnpm 元数据缓存，可重新下载",
    },
    Spec {
        slug: "bun-cache",
        source: "Bun",
        category: Category::DevCache,
        base: Base::Home,
        container: ".bun/install/cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Bun 依赖下载缓存，可重新下载",
    },
    Spec {
        slug: "nuget-cache",
        source: "NuGet",
        category: Category::DevCache,
        base: Base::Home,
        container: ".nuget/packages",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: ".NET 依赖包本地仓库，删除后需重新还原；默认不勾选",
    },
    Spec {
        slug: "nuget-local",
        source: "NuGet",
        category: Category::DevCache,
        base: Base::Local,
        container: "NuGet",
        subs: &["v3-cache", "plugins-cache", "http-cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "NuGet 元数据与插件缓存，可重新下载",
    },
    Spec {
        slug: "maven-repo",
        source: "Maven",
        category: Category::DevCache,
        base: Base::Home,
        container: ".m2/repository",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: "Maven 本地仓库，删除后需重新下载依赖；默认不勾选",
    },
    Spec {
        slug: "gradle-full-caches",
        source: "Gradle",
        category: Category::DevCache,
        base: Base::Home,
        container: ".gradle",
        subs: &["caches", "daemon", "native", "notifications", "workers"],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "Gradle 构建缓存与守护进程目录，可完整重建；默认不勾选",
    },
    Spec {
        slug: "hvigor-cache",
        source: "HarmonyOS",
        category: Category::DevCache,
        base: Base::Home,
        container: ".hvigor",
        subs: &["caches", "daemon"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "HarmonyOS 构建工具缓存与守护进程日志",
    },
    Spec {
        slug: "ohpm-cache",
        source: "HarmonyOS",
        category: Category::DevCache,
        base: Base::Home,
        container: ".ohpm",
        subs: &["cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "OpenHarmony 包管理器缓存，可重新下载",
    },
    Spec {
        slug: "conda-pkgs",
        source: "Conda",
        category: Category::DevCache,
        base: Base::Home,
        container: ".conda",
        subs: &["pkgs"],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "Conda 已下载的包缓存，删除后需重新下载；默认不勾选",
    },
    Spec {
        slug: "anaconda-pkgs",
        source: "Anaconda",
        category: Category::DevCache,
        base: Base::Local,
        container: "conda",
        subs: &["pkgs", "conda-meta"],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "Anaconda 包缓存目录；删除后需重新下载，默认不勾选",
    },
    Spec {
        slug: "uv-cache",
        source: "uv",
        category: Category::DevCache,
        base: Base::Local,
        container: "uv",
        subs: &["cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "uv（Python 包管理器）下载缓存，可重新下载",
    },
    Spec {
        slug: "poetry-cache",
        source: "Poetry",
        category: Category::DevCache,
        base: Base::Local,
        container: "pypoetry",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Poetry 依赖与仓库缓存，可重新下载",
    },
    Spec {
        slug: "pypa-cache",
        source: "pip",
        category: Category::DevCache,
        base: Base::Local,
        container: "pypa",
        subs: &["cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "pip 仓库索引缓存，可重新下载",
    },
    Spec {
        slug: "cargo-git-db",
        source: "Rust Cargo",
        category: Category::DevCache,
        base: Base::Home,
        container: ".cargo",
        subs: &["registry/src", "git/db", "git/checkouts"],
        accounts: false,
        risk: Risk::Review,
        age: Some(720),
        desc: "Cargo 已解包的依赖源码与 git 仓库副本，删除后需重新拉取；默认不勾选",
    },
    Spec {
        slug: "rustup-tmp",
        source: "Rustup",
        category: Category::DevCache,
        base: Base::Home,
        container: ".rustup",
        subs: &["tmp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(24),
        desc: "工具链安装过程留下的临时文件",
    },
    Spec {
        slug: "dart-tool",
        source: "Dart / Flutter",
        category: Category::DevCache,
        base: Base::Roaming,
        container: ".dart-tool",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Dart 工具链缓存，可自动重建",
    },
    Spec {
        slug: "flutter-devtools",
        source: "Flutter",
        category: Category::DevCache,
        base: Base::Roaming,
        container: ".flutter-devtools",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Flutter DevTools 下载缓存，可重新下载",
    },
    Spec {
        slug: "npm-roaming-cache",
        source: "npm",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "npm",
        subs: &["cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "npm 缓存目录，可重新下载",
    },
    Spec {
        slug: "composer-cache",
        source: "Composer",
        category: Category::DevCache,
        base: Base::Local,
        container: "Composer",
        subs: &["cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "PHP Composer 依赖缓存，可重新下载",
    },
    Spec {
        slug: "chocolatey-cache",
        source: "Chocolatey",
        category: Category::DevCache,
        base: Base::ProgramData,
        container: "ChocolateyHttpCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Chocolatey 下载缓存，可重新下载",
    },
    Spec {
        slug: "chocolatey-logs",
        source: "Chocolatey",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "chocolatey",
        subs: &["logs", "lib-bad", "lib-bkp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Chocolatey 安装日志与升级残留",
    },
    Spec {
        slug: "electron-builder-cache",
        source: "electron-builder",
        category: Category::DevCache,
        base: Base::Local,
        container: "electron-builder",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Electron 打包工具下载缓存（NSIS / Wine 等），可重新下载",
    },
    Spec {
        slug: "electron-cache",
        source: "Electron",
        category: Category::DevCache,
        base: Base::Local,
        container: "electron",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Electron 运行时下载缓存，可重新下载",
    },
    Spec {
        slug: "playwright-browsers",
        source: "Playwright",
        category: Category::DevCache,
        base: Base::Local,
        container: "ms-playwright",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "Playwright 下载的浏览器二进制，删除后需重新下载；默认不勾选",
    },
    Spec {
        slug: "cypress-cache",
        source: "Cypress",
        category: Category::DevCache,
        base: Base::Local,
        container: "Cypress",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Cypress 浏览器二进制缓存，可重新下载",
    },
    Spec {
        slug: "node-gyp-cache",
        source: "node-gyp",
        category: Category::DevCache,
        base: Base::Local,
        container: "node-gyp",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "node-gyp 头文件下载缓存，可重新下载",
    },
    Spec {
        slug: "clang-modulecache",
        source: "Clang",
        category: Category::DevCache,
        base: Base::Local,
        container: "clang",
        subs: &["ModuleCache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Clang 模块缓存，可自动重建",
    },
    Spec {
        slug: "cmake-tools",
        source: "CMake",
        category: Category::DevCache,
        base: Base::Local,
        container: "CMakeTools",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "CMake 工具链缓存，可自动重建",
    },
    Spec {
        slug: "arduino-tmp",
        source: "Arduino",
        category: Category::DevCache,
        base: Base::Local,
        container: "Arduino15",
        subs: &["tmp", "staging"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Arduino 开发板索引与安装临时文件",
    },
    Spec {
        slug: "arduino-logs",
        source: "Arduino",
        category: Category::Logs,
        base: Base::Home,
        container: ".arduinoIDE",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Arduino IDE 运行日志",
    },
    Spec {
        slug: "espressif-dist",
        source: "ESP-IDF",
        category: Category::DevCache,
        base: Base::Home,
        container: ".espressif",
        subs: &["dist", "tools"],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "ESP-IDF 工具链下载目录，删除后需重新下载；默认不勾选",
    },
    Spec {
        slug: "javacpp-cache",
        source: "JavaCPP",
        category: Category::DevCache,
        base: Base::Home,
        container: ".javacpp",
        subs: &["cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "JavaCPP 平台库缓存，可重新下载",
    },
    Spec {
        slug: "ollama-logs",
        source: "Ollama",
        category: Category::Logs,
        base: Base::Local,
        container: "Ollama",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Ollama 运行日志；不含模型权重",
    },
    Spec {
        slug: "lmstudio-logs",
        source: "LM Studio",
        category: Category::Logs,
        base: Base::Local,
        container: "LM Studio",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "LM Studio 运行日志；不含模型权重",
    },
    Spec {
        slug: "docker-logs",
        source: "Docker",
        category: Category::Logs,
        base: Base::Local,
        container: "Docker",
        subs: &["log"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Docker Desktop 运行日志；不含镜像与容器数据",
    },
    Spec {
        slug: "docker-roaming-logs",
        source: "Docker",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Docker",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Docker Desktop 日志",
    },
    Spec {
        slug: "teamviewer-logs",
        source: "TeamViewer",
        category: Category::Logs,
        base: Base::Local,
        container: "TeamViewer",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "TeamViewer 连接日志",
    },
    Spec {
        slug: "rustdesk-logs",
        source: "RustDesk",
        category: Category::Logs,
        base: Base::Roaming,
        container: "RustDesk",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "RustDesk 远程桌面日志",
    },
    Spec {
        slug: "tailscale-logs",
        source: "Tailscale",
        category: Category::Logs,
        base: Base::Local,
        container: "Tailscale",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Tailscale 组网日志",
    },
    Spec {
        slug: "synology-logs",
        source: "群晖 Drive",
        category: Category::Logs,
        base: Base::Local,
        container: "SynologyDrive",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "群晖 Drive 同步日志",
    },
    Spec {
        slug: "everything-logs",
        source: "Everything",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Everything",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Everything 索引日志；不含索引数据库",
    },
    Spec {
        slug: "libreoffice-cache",
        source: "LibreOffice",
        category: Category::Temporary,
        base: Base::Roaming,
        container: "LibreOffice",
        subs: &["4/cache", "4/user/backup"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "LibreOffice 图形缓存与自动备份副本",
    },
    Spec {
        slug: "adobe-cache",
        source: "Adobe",
        category: Category::Temporary,
        base: Base::Local,
        container: "Adobe",
        subs: &[
            "Common/Media Cache Files",
            "Common/Media Cache",
            "Common/Peak Files",
        ],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Adobe 媒体缓存与峰值文件，可自动重建",
    },
    Spec {
        slug: "adobe-logs",
        source: "Adobe",
        category: Category::Logs,
        base: Base::Local,
        container: "Adobe",
        subs: &["Logs", "Common/Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Adobe 套件运行日志",
    },
    Spec {
        slug: "adobe-roaming-logs",
        source: "Adobe",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Adobe",
        subs: &["LogTransport2CC", "Common/Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Adobe 日志上传队列",
    },
    Spec {
        slug: "hp-logs",
        source: "HP",
        category: Category::Logs,
        base: Base::Local,
        container: "HP",
        subs: &["Logs", "Temp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "HP 打印机与驱动日志",
    },
    Spec {
        slug: "lenovo-logs",
        source: "联想电脑管家",
        category: Category::Logs,
        base: Base::Local,
        container: "Lenovo",
        subs: &["Logs", "LeAppStore_tempwork"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "联想电脑管家日志与应用商店临时目录",
    },
    Spec {
        slug: "huawei-logs",
        source: "华为电脑管家",
        category: Category::Logs,
        base: Base::Local,
        container: "Huawei",
        subs: &["Logs", "Temp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "华为电脑管家日志",
    },
    Spec {
        slug: "xiaomi-logs",
        source: "小米",
        category: Category::Logs,
        base: Base::Roaming,
        container: "Xiaomi",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "小米应用运行日志",
    },
    Spec {
        slug: "pc-manager-logs",
        source: "腾讯电脑管家",
        category: Category::Logs,
        base: Base::Local,
        container: "PC Manager",
        subs: &["Logs", "Temp", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "腾讯电脑管家日志与缓存",
    },
    Spec {
        slug: "pc-doctor-logs",
        source: "360 安全卫士",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "PCDoctor",
        subs: &["Logs", "Temp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "360 安全卫士诊断日志与临时文件",
    },
    Spec {
        slug: "sentinel-logs",
        source: "Sentinel",
        category: Category::Logs,
        base: Base::Local,
        container: "Sentinel",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "加密狗 / 授权组件日志",
    },
    Spec {
        slug: "nvidia-logs",
        source: "NVIDIA",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "NVIDIA Corporation",
        subs: &["NV_Cache", "umdlogs", "Downloader"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "NVIDIA 驱动缓存与日志，可自动重建",
    },
    Spec {
        slug: "nvidia-local-logs",
        source: "NVIDIA",
        category: Category::Logs,
        base: Base::Local,
        container: "NVIDIA Corporation",
        subs: &["NV_Cache", "Logs"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "NVIDIA 本地缓存与日志",
    },
    Spec {
        slug: "nvidia-installer",
        source: "NVIDIA",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "NVIDIA Corporation",
        subs: &["Downloader", "Installer2"],
        accounts: false,
        risk: Risk::Low,
        age: Some(336),
        desc: "NVIDIA 驱动安装包缓存，可重新下载",
    },
    Spec {
        slug: "apple-installer-cache",
        source: "Apple",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Apple",
        subs: &["Installer Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "iTunes / iCloud 安装包缓存，可重新下载",
    },
    Spec {
        slug: "mozilla-updates",
        source: "Mozilla",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38",
        subs: &["updates"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Firefox 更新包缓存，可重新下载",
    },
    Spec {
        slug: "usoshared-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "USOShared",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "更新编排服务日志",
    },
    Spec {
        slug: "usoprivate-logs",
        source: "Windows",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "USOPrivate",
        subs: &["UpdateStore", "Logs"],
        accounts: false,
        risk: Risk::Low,
        age: Some(336),
        desc: "更新会话状态与日志",
    },
    Spec {
        slug: "tencent-desk-update",
        source: "腾讯桌面整理",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Tencent",
        subs: &["DeskUpdate", "QQPCMgr"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "腾讯桌面整理与电脑管家更新包缓存",
    },
    Spec {
        slug: "timi-update",
        source: "腾讯游戏",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Timi Personal Computing",
        subs: &["Update", "Cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "腾讯游戏平台更新缓存",
    },
    Spec {
        slug: "zotero-updates",
        source: "Zotero",
        category: Category::UpdateCache,
        base: Base::ProgramData,
        container: "Zotero",
        subs: &["updates"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Zotero 更新包缓存",
    },
    Spec {
        slug: "claude-logs",
        source: "Claude",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "Claude",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Claude 桌面端日志",
    },
    Spec {
        slug: "lobster-logs",
        source: "LobsterAI",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "LobsterAI",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "LobsterAI 日志与缓存",
    },
    Spec {
        slug: "caphyon-logs",
        source: "Advanced Installer",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "Caphyon",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Advanced Installer 日志与缓存",
    },
    Spec {
        slug: "winzip-logs",
        source: "WinZip",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "winzips",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "WinZip 日志与缓存",
    },
    Spec {
        slug: "boost-interprocess",
        source: "Boost",
        category: Category::Temporary,
        base: Base::ProgramData,
        container: "boost_interprocess",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(72),
        desc: "Boost 进程间共享内存文件，进程退出后残留；默认不勾选",
    },
    Spec {
        slug: "apex-helper-cache",
        source: "Apex",
        category: Category::Temporary,
        base: Base::ProgramData,
        container: "ApexHelperCoreCache-v1",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Apex 辅助组件缓存",
    },
    // ---- 桌面端 AI 客户端 / Electron 应用的本地缓存 ----
    Spec {
        slug: "claude-3p",
        source: "Claude",
        category: Category::WebCache,
        base: Base::Local,
        container: "Claude-3p",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Claude 桌面端缓存；不含对话记录",
    },
    Spec {
        slug: "claude-data",
        source: "Claude",
        category: Category::WebCache,
        base: Base::Local,
        container: "Claude-Data",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Claude 数据目录缓存；不含对话记录",
    },
    Spec {
        slug: "codebuddy-ext",
        source: "CodeBuddy",
        category: Category::WebCache,
        base: Base::Local,
        container: "CodeBuddyExtension",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "CodeBuddy 扩展缓存；不含项目与对话数据",
    },
    Spec {
        slug: "codex-logs",
        source: "Codex",
        category: Category::Logs,
        base: Base::Home,
        container: ".codex",
        subs: &["log", "logs", "tmp", "cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Codex CLI 日志与缓存；不含会话记录",
    },
    Spec {
        slug: "gemini-logs",
        source: "Gemini",
        category: Category::Logs,
        base: Base::Home,
        container: ".gemini",
        subs: &["logs", "tmp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Gemini CLI 日志与临时文件",
    },
    Spec {
        slug: "copilot-logs",
        source: "GitHub Copilot",
        category: Category::Logs,
        base: Base::Home,
        container: ".copilot",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Copilot CLI 日志",
    },
    Spec {
        slug: "cursor-home-cache",
        source: "Cursor",
        category: Category::DevCache,
        base: Base::Home,
        container: ".cursor",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Cursor 用户级缓存与日志；不含已安装的扩展",
    },
    Spec {
        slug: "lingma-cache",
        source: "通义灵码",
        category: Category::DevCache,
        base: Base::Home,
        container: ".lingma",
        subs: &["cache", "logs", "tmp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "通义灵码缓存与日志",
    },
    Spec {
        slug: "marscode-logs",
        source: "豆包 MarsCode",
        category: Category::Logs,
        base: Base::Home,
        container: ".marscode",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "MarsCode 日志",
    },
    Spec {
        slug: "kimi-code-cache",
        source: "Kimi",
        category: Category::DevCache,
        base: Base::Home,
        container: ".kimi-code",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Kimi CLI 缓存与日志",
    },
    Spec {
        slug: "minimax-cache",
        source: "MiniMax",
        category: Category::DevCache,
        base: Base::Home,
        container: ".minimax",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "MiniMax 客户端缓存与日志",
    },
    Spec {
        slug: "mavis-cache",
        source: "Mavis",
        category: Category::DevCache,
        base: Base::Home,
        container: ".mavis",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Mavis 缓存与日志",
    },
    Spec {
        slug: "workbuddy-cache",
        source: "WorkBuddy",
        category: Category::DevCache,
        base: Base::Home,
        container: ".workbuddy",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "WorkBuddy 缓存与日志",
    },
    Spec {
        slug: "comate-logs",
        source: "百度 Comate",
        category: Category::Logs,
        base: Base::Home,
        container: ".comate-engine",
        subs: &["log", "logs", "store"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Comate 引擎日志与缓存仓库",
    },
    Spec {
        slug: "catpaw-logs",
        source: "CatPaw",
        category: Category::Logs,
        base: Base::Home,
        container: ".catpaw",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "CatPaw 日志",
    },
    Spec {
        slug: "meituan-catpaw-logs",
        source: "美团 CatPaw",
        category: Category::Logs,
        base: Base::Home,
        container: ".meituan-catpaw",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "美团 CatPaw 日志",
    },
    Spec {
        slug: "codebuddy-home-logs",
        source: "CodeBuddy",
        category: Category::Logs,
        base: Base::Home,
        container: ".codebuddy",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "CodeBuddy 日志",
    },
    Spec {
        slug: "hermes-logs",
        source: "Hermes",
        category: Category::Logs,
        base: Base::Home,
        container: ".hermes",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Hermes 日志",
    },
    Spec {
        slug: "grok-logs",
        source: "Grok",
        category: Category::Logs,
        base: Base::Home,
        container: ".grok",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Grok 日志",
    },
    Spec {
        slug: "happy-logs",
        source: "Happy",
        category: Category::Logs,
        base: Base::Home,
        container: ".happy",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Happy 日志",
    },
    Spec {
        slug: "cc-switch-logs",
        source: "CC Switch",
        category: Category::Logs,
        base: Base::Home,
        container: ".cc-switch",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "CC Switch 日志",
    },
    Spec {
        slug: "catdesk-logs",
        source: "CatDesk",
        category: Category::Logs,
        base: Base::Home,
        container: ".catdesk",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "CatDesk 日志",
    },
    Spec {
        slug: "whitzard-logs",
        source: "Whitzard",
        category: Category::Logs,
        base: Base::Home,
        container: ".whitzard",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Whitzard 日志",
    },
    Spec {
        slug: "sheetagent-logs",
        source: "SheetAgent",
        category: Category::Logs,
        base: Base::Home,
        container: ".sheetagent",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "SheetAgent 日志",
    },
    Spec {
        slug: "sourcekit-logs",
        source: "SourceKit-LSP",
        category: Category::Logs,
        base: Base::Home,
        container: ".sourcekit-lsp",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "SourceKit-LSP 日志",
    },
    Spec {
        slug: "openidea-cache",
        source: "OpenIDEA",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "ai.l0ng.openidea",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "OpenIDEA 客户端缓存；不含对话记录",
    },
    Spec {
        slug: "openidea-local",
        source: "OpenIDEA",
        category: Category::WebCache,
        base: Base::Local,
        container: "ai.l0ng.openidea",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "OpenIDEA 本地缓存",
    },
    Spec {
        slug: "openidea-updates",
        source: "OpenIDEA",
        category: Category::UpdateCache,
        base: Base::Local,
        container: "ai.l0ng.openidea",
        subs: &["updates"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "OpenIDEA 更新包缓存",
    },
    Spec {
        slug: "catpaw-ai-cache",
        source: "CatPaw AI",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "CatPawAI",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "CatPaw AI 客户端缓存；不含对话记录",
    },
    Spec {
        slug: "antigravity-ide",
        source: "Antigravity",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Antigravity IDE",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Antigravity IDE 缓存；不含项目与对话数据",
    },
    Spec {
        slug: "antigravity-home",
        source: "Antigravity",
        category: Category::DevCache,
        base: Base::Home,
        container: ".antigravity",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Antigravity 用户级缓存与日志",
    },
    Spec {
        slug: "qoder-cache",
        source: "Qoder",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Qoder",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Qoder 客户端缓存；不含项目数据",
    },
    Spec {
        slug: "zed-cache",
        source: "Zed",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Zed",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Zed 编辑器缓存",
    },
    Spec {
        slug: "trae-solo-cache",
        source: "TRAE SOLO",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "TRAE SOLO",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "TRAE SOLO 缓存",
    },
    Spec {
        slug: "lapce-cache",
        source: "Lapce",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "lapce",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Lapce 编辑器缓存",
    },
    Spec {
        slug: "lobster-ai-cache",
        source: "LobsterAI",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "LobsterAI",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "LobsterAI 客户端缓存",
    },
    Spec {
        slug: "paseo-cache",
        source: "Paseo",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Paseo",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Paseo 客户端缓存",
    },
    Spec {
        slug: "paseo-home-cache",
        source: "Paseo",
        category: Category::DevCache,
        base: Base::Home,
        container: ".paseo",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Paseo 用户级缓存与日志",
    },
    Spec {
        slug: "ai-desktop-pet",
        source: "AI 桌面宠物",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "ai-desktop-pet",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 桌面宠物缓存",
    },
    Spec {
        slug: "9router-logs",
        source: "9router",
        category: Category::Logs,
        base: Base::Roaming,
        container: "9router",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "9router 日志",
    },
    Spec {
        slug: "doubao-cli-logs",
        source: "豆包",
        category: Category::Logs,
        base: Base::Local,
        container: "doubao_cli",
        subs: &["logs", "crash-monitor"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "豆包 CLI 日志与崩溃监控数据",
    },
    Spec {
        slug: "hermes-setup",
        source: "Hermes",
        category: Category::UpdateCache,
        base: Base::Local,
        container: "com.nousresearch.hermes.setup",
        subs: &["Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Hermes 安装包缓存",
    },
    Spec {
        slug: "capacitor-logs",
        source: "Capacitor",
        category: Category::Logs,
        base: Base::Local,
        container: "capacitor",
        subs: &["Log"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Capacitor 运行日志",
    },
    Spec {
        slug: "macdock-cache",
        source: "MacDock",
        category: Category::Temporary,
        base: Base::Local,
        container: "MacDock",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "MacDock 缓存与日志",
    },
    Spec {
        slug: "gameviewer-cache",
        source: "GameViewer",
        category: Category::Temporary,
        base: Base::Local,
        container: "GameViewer",
        subs: &["cache", "webviewcache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "GameViewer 缓存与日志",
    },
    Spec {
        slug: "gameviewer-pd",
        source: "GameViewer",
        category: Category::Temporary,
        base: Base::ProgramData,
        container: "Netease/GameViewer",
        subs: &["Cache", "Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "GameViewer 全局缓存与日志",
    },
    Spec {
        slug: "bts-log",
        source: "字节跳动",
        category: Category::Logs,
        base: Base::Roaming,
        container: "BtLog",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "字节跳动 SDK 日志",
    },
    Spec {
        slug: "bytertc-log",
        source: "字节跳动",
        category: Category::Logs,
        base: Base::Roaming,
        container: "BytertcLog",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "字节 RTC 实时音视频日志",
    },
    Spec {
        slug: "plogs",
        source: "应用日志",
        category: Category::Logs,
        base: Base::Roaming,
        container: "PLogs",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "聚合应用日志",
    },
    Spec {
        slug: "baidu-yun-logs",
        source: "百度网盘",
        category: Category::Logs,
        base: Base::Roaming,
        container: "BaiduYunGuanjia",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "百度网盘管家日志",
    },
    Spec {
        slug: "baidunetdisk-dawn",
        source: "百度网盘",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "BaiduNetdisk",
        subs: &["DawnCache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "百度网盘图形加速缓存",
    },
    Spec {
        slug: "adb-drive-logs",
        source: "阿里云盘",
        category: Category::Logs,
        base: Base::Roaming,
        container: "aDrive",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "阿里云盘日志",
    },
    Spec {
        slug: "wxdrive-logs",
        source: "企业微信",
        category: Category::Logs,
        base: Base::Roaming,
        container: "WXDrive",
        subs: &["logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "企业微信微盘日志",
    },
    Spec {
        slug: "utools-cache",
        source: "uTools",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "uTools",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "uTools 插件缓存",
    },
    Spec {
        slug: "termius-cache",
        source: "Termius",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Termius",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Termius 客户端缓存；不含主机与凭据",
    },
    Spec {
        slug: "kiro-cache",
        source: "Kiro",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "Kiro",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Kiro IDE 缓存",
    },
    Spec {
        slug: "codex-plusplus-cache",
        source: "Codex++",
        category: Category::WebCache,
        base: Base::Local,
        container: "com.bigpizzav3.codexplusplus.manager",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Codex++ 管理器缓存",
    },
    Spec {
        slug: "ccswitch-desktop-cache",
        source: "CC Switch",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "com.ccswitch.desktop",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "CC Switch 桌面端缓存",
    },
    Spec {
        slug: "github-app-cache",
        source: "GitHub Desktop",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "com.github.githubapp",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "GitHub Desktop 缓存；不含仓库数据",
    },
    Spec {
        slug: "mermaidedit-cache",
        source: "MermaidEdit",
        category: Category::WebCache,
        base: Base::Local,
        container: "com.mermaidedit.app",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "MermaidEdit 客户端缓存",
    },
    Spec {
        slug: "formbuilder-cache",
        source: "FormBuilder",
        category: Category::WebCache,
        base: Base::Local,
        container: "com.formbuilder.app",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "FormBuilder 客户端缓存",
    },
    Spec {
        slug: "solo-pet-cache",
        source: "AI 桌面宠物",
        category: Category::WebCache,
        base: Base::Local,
        container: "com.solo.ai-desktop-pet",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "AI 桌面宠物本地缓存",
    },
    Spec {
        slug: "kdesk-logs",
        source: "KDesk",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "kdesk",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "KDesk 日志与缓存",
    },
    Spec {
        slug: "lpc-doctor-logs",
        source: "联想电脑管家",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "lpcdoctortool",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "联想电脑管家诊断工具日志",
    },
    Spec {
        slug: "tianxiang-cache",
        source: "天翼云",
        category: Category::Temporary,
        base: Base::ProgramData,
        container: "tianxiang",
        subs: &["Cache", "Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "天翼云缓存与日志",
    },
    Spec {
        slug: "cocos-cache",
        source: "Cocos",
        category: Category::DevCache,
        base: Base::ProgramData,
        container: "cocos",
        subs: &["Cache", "Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Cocos 引擎缓存与日志",
    },
    Spec {
        slug: "dbg-logs",
        source: "调试工具",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "dbg",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "调试工具日志",
    },
    Spec {
        slug: "shimgen-logs",
        source: "Scoop",
        category: Category::Logs,
        base: Base::ProgramData,
        container: "shimgen",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Scoop 垫片生成器日志",
    },
    Spec {
        slug: "scoop-cache",
        source: "Scoop",
        category: Category::DevCache,
        base: Base::Home,
        container: "scoop",
        subs: &["cache"],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "Scoop 安装包缓存，可重新下载",
    },
    Spec {
        slug: "nuget-roaming",
        source: "NuGet",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "NuGet",
        subs: &["v3-cache", "plugins-cache", "http-cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "NuGet 用户级元数据缓存，可重新下载",
    },
    Spec {
        slug: "dotnet-browser-logs",
        source: "DotNetBrowser",
        category: Category::Logs,
        base: Base::Roaming,
        container: "DotNetBrowser",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "DotNetBrowser 日志与缓存",
    },
    Spec {
        slug: "arduino-ide-roaming",
        source: "Arduino",
        category: Category::Temporary,
        base: Base::Roaming,
        container: "arduino-ide",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Arduino IDE 客户端缓存",
    },
    Spec {
        slug: "arduino-ide-local",
        source: "Arduino",
        category: Category::Temporary,
        base: Base::Local,
        container: "arduino-ide",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Arduino IDE 本地缓存",
    },
    Spec {
        slug: "cocos-creator",
        source: "Cocos Creator",
        category: Category::WebCache,
        base: Base::Roaming,
        container: "CocosCreator",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Cocos Creator 编辑器缓存",
    },
    Spec {
        slug: "freecad-logs",
        source: "FreeCAD",
        category: Category::Logs,
        base: Base::Roaming,
        container: "FreeCAD",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "FreeCAD 日志与缓存",
    },
    Spec {
        slug: "gitclient-logs",
        source: "GitClient",
        category: Category::Logs,
        base: Base::Roaming,
        container: "GitClient",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Git 客户端日志与缓存",
    },
    Spec {
        slug: "voip-logs",
        source: "VoIP",
        category: Category::Logs,
        base: Base::Roaming,
        container: "VoipNNModel",
        subs: &["Logs", "Cache"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "VoIP 组件日志与缓存",
    },
    Spec {
        slug: "ultralytics-cache",
        source: "Ultralytics",
        category: Category::DevCache,
        base: Base::Roaming,
        container: "Ultralytics",
        subs: &["Cache", "Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Ultralytics YOLO 权重与日志缓存",
    },
    Spec {
        slug: "jupyter-runtime",
        source: "Jupyter",
        category: Category::Temporary,
        base: Base::Roaming,
        container: "jupyter",
        subs: &["runtime", "nbconvert"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Jupyter 运行时与转换缓存",
    },
    Spec {
        slug: "skylot-cache",
        source: "skylot",
        category: Category::Temporary,
        base: Base::Local,
        container: "skylot",
        subs: &["cache", "logs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "skylot 组件缓存与日志",
    },
    Spec {
        slug: "thorium-cache",
        source: "Thorium",
        category: Category::Temporary,
        base: Base::Local,
        container: "Thorium",
        subs: ELECTRON_SUBS,
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Thorium 浏览器缓存",
    },
    Spec {
        slug: "chrome-devtools-mcp",
        source: "Chrome DevTools",
        category: Category::DevCache,
        base: Base::Home,
        container: ".cache",
        subs: &["chrome-devtools-mcp"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Chrome DevTools MCP 浏览器缓存",
    },
    Spec {
        slug: "ms-playwright-go",
        source: "Playwright",
        category: Category::DevCache,
        base: Base::Local,
        container: "ms-playwright-go",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: Some(336),
        desc: "Playwright Go 浏览器二进制，删除后需重新下载；默认不勾选",
    },
    Spec {
        slug: "temp-android-emulator",
        source: "Android Studio",
        category: Category::CrashDumps,
        base: Base::TempEnv,
        container: "AndroidEmulator",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "模拟器崩溃报告，删除后不影响使用",
    },
    Spec {
        slug: "temp-creative-cloud",
        source: "Adobe",
        category: Category::Logs,
        base: Base::TempEnv,
        container: "CreativeCloud",
        subs: &["ACPLocalLogs"],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Creative Cloud 安装日志",
    },
    Spec {
        slug: "temp-docker-updates",
        source: "Docker",
        category: Category::UpdateCache,
        base: Base::TempEnv,
        container: "DockerDesktopUpdates",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(168),
        desc: "Docker Desktop 更新包临时目录",
    },
    Spec {
        slug: "temp-cursor-sandbox",
        source: "Cursor",
        category: Category::Temporary,
        base: Base::TempEnv,
        container: "cursor-sandbox-cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Cursor 沙箱缓存",
    },
    Spec {
        slug: "temp-node-compile-cache",
        source: "Node.js",
        category: Category::DevCache,
        base: Base::TempEnv,
        container: "node-compile-cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: Some(72),
        desc: "Node.js 编译缓存，可自动重建",
    },
];

/// 文件型垃圾规则：按明确文件名 / 扩展名挑出散落垃圾
/// `root` 可以是「下载」「桌面」等宽泛目录，但 `pattern` 是硬约束，清理器会二次校验
/// 目录必须显式列在表里，禁止由环境变量或用户数据段拼接
struct FileSpec {
    slug: &'static str,
    source: &'static str,
    title: &'static str,
    category: Category,
    pattern: JunkPattern,
    base: Base,
    container: &'static str,
    risk: Risk,
    /// 最小静置时间（小时），比缓存更保守
    age: u64,
    /// 遍历深度上限，避免深入用户资料目录
    depth: usize,
    desc: &'static str,
}

static FILE_SPECS: &[FileSpec] = &[
    // ---- 系统垃圾 ----
    FileSpec {
        slug: "prefetch",
        source: "Windows",
        title: "预读取文件",
        category: Category::SystemJunk,
        pattern: JunkPattern::Prefetch,
        base: Base::Windir,
        container: "Prefetch",
        risk: Risk::Safe,
        age: 168,
        depth: 1,
        desc: "系统自动重建的预读取记录（*.pf），仅清理 7 天前的文件",
    },
    FileSpec {
        slug: "minidump",
        source: "Windows",
        title: "小型内存转储",
        category: Category::SystemJunk,
        pattern: JunkPattern::Dumps,
        base: Base::Windir,
        container: "Minidump",
        risk: Risk::Low,
        age: 168,
        depth: 1,
        desc: "蓝屏诊断转储，仅清理 7 天前的文件",
    },
    FileSpec {
        slug: "thumbnails",
        source: "Windows",
        title: "缩略图 / 图标缓存",
        category: Category::SystemJunk,
        pattern: JunkPattern::Thumbnails,
        base: Base::Local,
        container: "Microsoft/Windows/Explorer",
        risk: Risk::Low,
        age: 168,
        depth: 1,
        desc: "资源管理器缩略图与图标缓存，仅匹配 thumbcache_* / iconcache_*",
    },
    FileSpec {
        slug: "wer-report",
        source: "Windows",
        title: "错误报告文件",
        category: Category::SystemJunk,
        pattern: JunkPattern::LogFiles,
        base: Base::ProgramData,
        container: "Microsoft/Windows/WER/ReportQueue",
        risk: Risk::Low,
        age: 168,
        depth: 2,
        desc: "等待上传的错误报告（*.wer/*.log/*.etl），已归档部分单独处理",
    },
    // ---- 下载残留 ----
    FileSpec {
        slug: "dl-partial",
        source: "下载目录",
        title: "未完成的下载",
        category: Category::DownloadJunk,
        pattern: JunkPattern::PartialDownloads,
        base: Base::Downloads,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 3,
        desc: "浏览器 / 下载器中断留下的 .crdownload、.part、.!ut、.td 等半截文件",
    },
    FileSpec {
        slug: "dl-installers",
        source: "下载目录",
        title: "遗留安装包",
        category: Category::DownloadJunk,
        pattern: JunkPattern::Installers,
        base: Base::Downloads,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "30 天前的 .msi / .msu / .cab 与 setup 安装程序；默认不勾选，需人工复核",
    },
    FileSpec {
        slug: "dl-temp",
        source: "下载目录",
        title: "临时残留文件",
        category: Category::DownloadJunk,
        pattern: JunkPattern::TempFiles,
        base: Base::Downloads,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 2,
        desc: "下载目录里残留的 .tmp / .temp 与 Office 临时文件",
    },
    FileSpec {
        slug: "dl-logs",
        source: "下载目录",
        title: "残留日志与报告",
        category: Category::DownloadJunk,
        pattern: JunkPattern::LogFiles,
        base: Base::Downloads,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "30 天前的 .log / .etl / .wer 日志，默认不勾选",
    },
    // ---- 备份残留 ----
    FileSpec {
        slug: "doc-backups",
        source: "文档",
        title: "备份与旧版文件",
        category: Category::Backups,
        pattern: JunkPattern::Backups,
        base: Base::Documents,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 3,
        desc: "编辑器 / 升级遗留的 .bak、.old、.orig、.rej；默认不勾选，请确认不再需要",
    },
    FileSpec {
        slug: "desktop-backups",
        source: "桌面",
        title: "备份与旧版文件",
        category: Category::Backups,
        pattern: JunkPattern::Backups,
        base: Base::Desktop,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "桌面上的 .bak / .old 备份文件，默认不勾选",
    },
    FileSpec {
        slug: "doc-temp",
        source: "文档",
        title: "编辑临时文件",
        category: Category::Backups,
        pattern: JunkPattern::TempFiles,
        base: Base::Documents,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 3,
        desc: "Office / 编辑器遗留的 ~$ 开头临时文件与 .tmp",
    },
    FileSpec {
        slug: "desktop-temp",
        source: "桌面",
        title: "临时残留文件",
        category: Category::Backups,
        pattern: JunkPattern::TempFiles,
        base: Base::Desktop,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 2,
        desc: "桌面上的 .tmp / .temp 与 ~$ 临时文件",
    },
    FileSpec {
        slug: "desktop-partial",
        source: "桌面",
        title: "未完成的下载",
        category: Category::DownloadJunk,
        pattern: JunkPattern::PartialDownloads,
        base: Base::Desktop,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 2,
        desc: "保存到桌面时被中断的下载文件",
    },
    FileSpec {
        slug: "picture-backups",
        source: "图片",
        title: "图片备份残留",
        category: Category::Backups,
        pattern: JunkPattern::Backups,
        base: Base::Pictures,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "图片目录中的 .bak / .old 备份，默认不勾选",
    },
    FileSpec {
        slug: "video-partial",
        source: "视频",
        title: "未完成的下载",
        category: Category::DownloadJunk,
        pattern: JunkPattern::PartialDownloads,
        base: Base::Videos,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 2,
        desc: "视频目录中的半截下载文件",
    },
    // ---- 应用数据里的散落文件：名字不是 cache，但删掉不影响功能 ----
    FileSpec {
        slug: "appdata-logs",
        source: "AppData · Local",
        title: "应用日志文件",
        category: Category::Logs,
        pattern: JunkPattern::LogFiles,
        base: Base::Local,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 4,
        desc: "AppData\\Local 下各应用的 .log / .etl / .wer 日志，删除后应用会重新生成",
    },
    FileSpec {
        slug: "roaming-logs",
        source: "AppData · Roaming",
        title: "应用日志文件",
        category: Category::Logs,
        pattern: JunkPattern::LogFiles,
        base: Base::Roaming,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 4,
        desc: "AppData\\Roaming 下各应用的日志文件，不含配置与账号数据",
    },
    FileSpec {
        slug: "appdata-dumps",
        source: "AppData · Local",
        title: "应用崩溃转储",
        category: Category::CrashDumps,
        pattern: JunkPattern::Dumps,
        base: Base::Local,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 4,
        desc: "应用崩溃时写下的 .dmp / .mdmp 转储，仅用于诊断，可安全删除",
    },
    FileSpec {
        slug: "appdata-temp",
        source: "AppData · Local",
        title: "应用临时文件",
        category: Category::Temporary,
        pattern: JunkPattern::TempFiles,
        base: Base::Local,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 3,
        desc: "应用留在 AppData\\Local 的 .tmp / .temp / ~$ 临时文件",
    },
    // ---- 编辑器 / IDE 崩溃遗留：名字不是 tmp，但删掉不影响功能 ----
    FileSpec {
        slug: "appdata-editor",
        source: "AppData · Local",
        title: "编辑器交换文件",
        category: Category::Temporary,
        pattern: JunkPattern::EditorLeftovers,
        base: Base::Local,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 5,
        desc: "Vim / Emacs / LibreOffice 等编辑器留下的 .swp / .~lock 交换文件",
    },
    FileSpec {
        slug: "roaming-editor",
        source: "AppData · Roaming",
        title: "编辑器交换文件",
        category: Category::Temporary,
        pattern: JunkPattern::EditorLeftovers,
        base: Base::Roaming,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 5,
        desc: "编辑器留在 AppData\\Roaming 的交换与锁文件",
    },
    FileSpec {
        slug: "doc-editor",
        source: "文档",
        title: "编辑器交换文件",
        category: Category::Backups,
        pattern: JunkPattern::EditorLeftovers,
        base: Base::Documents,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 4,
        desc: "编辑文档时留下的 .swp / .~lock 交换文件，关闭编辑器后即可删除",
    },
    FileSpec {
        slug: "desktop-editor",
        source: "桌面",
        title: "编辑器交换文件",
        category: Category::Backups,
        pattern: JunkPattern::EditorLeftovers,
        base: Base::Desktop,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 3,
        desc: "桌面上编辑时留下的交换与锁文件",
    },
    // ---- 单文件缓存：扩展名即语义，与目录名无关 ----
    FileSpec {
        slug: "appdata-cache-blobs",
        source: "AppData · Local",
        title: "单文件缓存",
        category: Category::Temporary,
        pattern: JunkPattern::CacheBlobs,
        base: Base::Local,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 4,
        desc: "AppData\\Local 下扩展名为 .cache / .cached 的单文件缓存，可自动重建",
    },
    FileSpec {
        slug: "roaming-cache-blobs",
        source: "AppData · Roaming",
        title: "单文件缓存",
        category: Category::Temporary,
        pattern: JunkPattern::CacheBlobs,
        base: Base::Roaming,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 4,
        desc: "AppData\\Roaming 下扩展名为 .cache / .cached 的单文件缓存",
    },
    // ---- 依赖包遗留：可重新下载，默认不勾选 ----
    FileSpec {
        slug: "dl-packages",
        source: "下载目录",
        title: "依赖包遗留",
        category: Category::DownloadJunk,
        pattern: JunkPattern::PackageLeftovers,
        base: Base::Downloads,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "30 天前的 .nupkg / .whl / .crate / .gem / .vsix 离线包，可重新下载；默认不勾选",
    },
    FileSpec {
        slug: "appdata-packages",
        source: "AppData · Local",
        title: "依赖包遗留",
        category: Category::DevCache,
        pattern: JunkPattern::PackageLeftovers,
        base: Base::Local,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 4,
        desc: "工具链下载后遗留的离线包，可重新下载；默认不勾选",
    },
    // ---- 编译中间产物：仅在 AppData 下启用，避免误伤工程目录里的同名文件 ----
    FileSpec {
        slug: "appdata-build",
        source: "AppData · Local",
        title: "编译中间产物",
        category: Category::DevCache,
        pattern: JunkPattern::BuildLeftovers,
        base: Base::Local,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 4,
        desc: "工具链留在 AppData 的 .pch / .ilk / .tlog / .ipch 预编译产物，可重建；默认不勾选",
    },
];

/// 文件型垃圾规则禁止进入这些目录段，避免碰到聊天记录、工程源码与系统关键目录。
const JUNK_EXCLUDED_DIRS: [&str; 25] = [
    "appdata",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "$recycle.bin",
    "system volume information",
    ".git",
    "node_modules",
    "filestorage",
    "filerecv",
    "msg",
    "message",
    "messages",
    "database",
    "credentials",
    "wechat files",
    "聊天记录",
    // macOS：邮件 / 钥匙串 / iCloud / 废纸篓本身不是「按扩展名扫垃圾」该进的地方。
    ".trash",
    "keychains",
    "mail",
    "group containers",
    "mobile documents",
    "photos library.photoslibrary",
    "homekit",
];

pub fn junk_dir_excluded(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    JUNK_EXCLUDED_DIRS.contains(&name.as_str())
}

/// 供界面展示：除缓存规则外，还内置了多少类文件型垃圾规则。
pub fn junk_pattern_count() -> usize {
    JunkPattern::ALL.len()
}

struct RuleBuilder {
    rules: Vec<CacheRule>,
    seen: HashSet<String>,
}

impl RuleBuilder {
    fn new() -> Self {
        Self {
            rules: Vec::new(),
            seen: HashSet::new(),
        }
    }

    fn add(&mut self, spec: &Spec, root: PathBuf, suffix: &str) {
        if !root.is_dir() {
            return;
        }
        // 基目录本身就是规则根（container / subs 皆空）：末段往往没有可再生语义
        // （`.Trash`、`$TMPDIR` 末段 `T`），走末段白名单会被静默丢掉，规则成死规则。
        // 这类根已由规则表人工审计，只拦路径里的用户数据段。
        if is_audited_base_root(spec) {
            if path_has_blocked_segment(&root) {
                return;
            }
            self.push_rule(spec, root, suffix);
            return;
        }
        if !safe_cache_root(&root) {
            return;
        }
        self.push_rule(spec, root, suffix);
    }

    /// 添加 `accounts = true` 展开的子目录规则
    /// 不做末段白名单校验：子目录名是账号 / 设备标识（`iPhone14,3 26.2`），无可再生语义
    /// 父目录已人工审计，用户数据语义由 [`account_child_is_safe`] 拦截
    fn add_account_child(&mut self, spec: &Spec, root: PathBuf, suffix: &str) {
        if !root.is_dir() {
            return;
        }
        self.push_rule(spec, root, suffix);
    }

    /// 真正把规则推入清单：去重 + 生成 id / 标题 / 修正分类。
    fn push_rule(&mut self, spec: &Spec, root: PathBuf, suffix: &str) {
        let key = root.to_string_lossy().to_lowercase();
        if !self.seen.insert(key) {
            return;
        }
        let id = format!("{}-{:03}", spec.slug, self.rules.len() + 1);
        let title = if suffix.is_empty() {
            format!("{} {}", spec.source, category_suffix(spec.category))
        } else {
            format!("{} {}", spec.source, suffix)
        };
        // `ELECTRON_SUBS` 这类常量把「缓存」和「日志」混在同一个 Spec 里，
        // 这里按实际末段修正分类，避免「运行日志」被算进「网页缓存」。
        let category = refine_category(spec.category, &root);
        self.rules.push(CacheRule {
            id,
            title,
            source: spec.source.to_owned(),
            category,
            root,
            description: spec.desc.to_owned(),
            risk: spec.risk,
            min_age_hours: spec.age,
            pattern: None,
            max_depth: None,
        });
    }

    /// 添加「通用可再生产物」规则：目录名命中 [`safe_segment`] 即可清理，覆盖清单外的长尾软件
    /// 必须用严格白名单：父目录语义未知，`Download` / `Install` 等弱语义名一律不放行
    #[allow(clippy::too_many_arguments)]
    fn add_generic(
        &mut self,
        source: &str,
        category: Category,
        root: PathBuf,
        suffix: &str,
        desc: &str,
        risk: Risk,
        age: u64,
    ) {
        self.add_generic_with_prefix("generic", source, category, root, suffix, desc, risk, age);
    }

    /// 与 [`RuleBuilder::add_generic`] 相同，只是规则 ID 用不同前缀。
    /// 全盘扫描的规则用 `drive-` / `other-user-`，便于护栏测试精确挑出它们做审计。
    #[allow(clippy::too_many_arguments)]
    fn add_generic_with_prefix(
        &mut self,
        prefix: &str,
        source: &str,
        category: Category,
        root: PathBuf,
        suffix: &str,
        desc: &str,
        risk: Risk,
        age: u64,
    ) {
        if !root.is_dir() || !safe_generic_root(&root) {
            return;
        }
        let key = root.to_string_lossy().to_lowercase();
        if !self.seen.insert(key) {
            return;
        }
        let id = format!("{prefix}-{:03}", self.rules.len() + 1);
        self.rules.push(CacheRule {
            id,
            title: format!("{source} {suffix}"),
            source: source.to_owned(),
            category,
            root,
            description: desc.to_owned(),
            risk,
            min_age_hours: Some(age),
            pattern: None,
            max_depth: None,
        });
    }

    /// 添加文件型垃圾规则：root 必须来自 `FILE_SPECS`，基目录之后的相对路径不含用户数据段，且强制带模式与深度上限
    fn add_file(&mut self, spec: &FileSpec, base: &Path, root: PathBuf) {
        if !root.is_dir() {
            return;
        }
        // 声明路径来自静态表，只需拦用户数据段；遍历期的工程 / 系统目录剪枝由
        // scanner 的 `filter_entry` 负责（否则 Microsoft/Windows/Explorer 会被误拦）。
        let relative = root.strip_prefix(base).unwrap_or(&root);
        for component in relative.components() {
            let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
            if BLOCKED_SEGMENTS.contains(&segment.as_str()) {
                return;
            }
        }
        let key = format!("file:{}", spec.slug);
        if !self.seen.insert(key) {
            return;
        }
        self.rules.push(CacheRule {
            id: format!("file-{}-{:03}", spec.slug, self.rules.len() + 1),
            title: format!("{} {}", spec.source, spec.title),
            source: spec.source.to_owned(),
            category: spec.category,
            root,
            description: spec.desc.to_owned(),
            risk: spec.risk,
            min_age_hours: Some(spec.age),
            pattern: Some(spec.pattern),
            max_depth: Some(spec.depth),
        });
    }
}

/// macOS 浏览器缓存子目录。Chrome / Edge / Brave 的 Chromium 内核在 macOS 上
/// 同样使用这套布局，只是根目录从 `AppData\Local` 换成 `Application Support`。
const MAC_BROWSER_SUBS: &[&str] = &[
    "Cache/Cache_Data",
    "Code Cache",
    "GPUCache",
    "Service Worker/CacheStorage",
];

/// macOS Electron 应用缓存子目录
/// 比 Windows 版少 `logs`：macOS 日志写在 `~/Library/Logs/<App>`（实测）
const MAC_ELECTRON_SUBS: &[&str] = &["Cache", "Code Cache", "GPUCache"];

/// macOS 规则表
/// 与 Windows 的 `SPECS` 独立：两平台目录布局毫无共通，共用只会两边都错
/// 每条均对应 2026-12-05 在目标 Mac（macOS 26.6.2 / arm64）的实测目录
/// 只写缓存 / 临时 / 日志 / 转储 / 更新残留；`Application Support` 混有登录态与数据库，只取明确的 `Cache` / `Code Cache` / `GPUCache`
/// `Xcode/Archives` 是用户打包产物，绝不能进规则表
static MAC_SPECS: &[Spec] = &[
    // ---- 系统：临时与缓存 ----
    Spec {
        slug: "mac-var-folders",
        source: "macOS",
        category: Category::Temporary,
        base: Base::MacVarFolders,
        container: "",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "当前用户临时目录（$TMPDIR），应用产生的临时文件；不扫描其他用户的 /var/folders",
    },
    Spec {
        slug: "mac-user-cache-dir",
        source: "macOS",
        category: Category::Temporary,
        base: Base::MacUserCache,
        container: "",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "Darwin 用户缓存目录（/var/folders/.../C），系统与应用的可丢弃缓存",
    },
    Spec {
        slug: "mac-trash",
        source: "macOS",
        category: Category::SystemJunk,
        base: Base::MacTrash,
        container: "",
        subs: &[""],
        accounts: false,
        risk: Risk::Manual,
        age: None,
        desc: "废纸篓内容——清空前请确认里面没有还想恢复的文件",
    },
    Spec {
        slug: "mac-saved-app-state",
        source: "macOS",
        category: Category::SystemJunk,
        base: Base::MacAppSupport,
        container: "Saved Application State",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "应用窗口状态快照（关闭应用后清理），用于恢复上次退出时的窗口",
    },
    Spec {
        slug: "mac-webkit-cache",
        source: "macOS",
        category: Category::WebCache,
        base: Base::MacCaches,
        container: "WebKit",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "系统 WebKit 引擎的网页缓存",
    },
    Spec {
        slug: "mac-fontcache",
        source: "macOS",
        category: Category::SystemJunk,
        base: Base::MacCaches,
        container: "FontCache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "字体渲染缓存，系统会自动重建（不影响 ~/Library/Fonts 里的用户字体）",
    },
    Spec {
        slug: "mac-geoservices",
        source: "macOS",
        category: Category::SystemJunk,
        base: Base::MacCaches,
        container: "GeoServices",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "地图与定位缓存，系统会按需重新下载",
    },
    Spec {
        slug: "mac-helpd",
        source: "macOS",
        category: Category::SystemJunk,
        base: Base::MacCaches,
        container: "com.apple.helpd",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "帮助文档缓存，系统会自动重建",
    },
    // ---- 系统级（/Library）----
    // `/Library/Caches` 与 `/Library/Logs` 整树规则会和按应用拆开的子目录重复计数，
    // 改由 [`discover_mac_library_children`] 展开第一层。
    Spec {
        slug: "mac-diagnostic-reports",
        source: "macOS",
        category: Category::CrashDumps,
        base: Base::MacSystemLibrary,
        container: "Logs/DiagnosticReports",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "应用崩溃诊断报告（.crash / .ips），仅诊断用",
    },
    Spec {
        slug: "mac-user-diagnostic-reports",
        source: "macOS",
        category: Category::CrashDumps,
        base: Base::MacLogs,
        container: "DiagnosticReports",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "用户级崩溃诊断报告（.crash / .ips）",
    },
    Spec {
        slug: "mac-coresimulator-logs",
        source: "Xcode",
        category: Category::Logs,
        base: Base::MacLogs,
        container: "CoreSimulator",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "iOS 模拟器运行日志，仅诊断用",
    },
    // ---- 浏览器 ----
    Spec {
        slug: "mac-chrome",
        source: "Chrome",
        category: Category::WebCache,
        base: Base::MacAppSupport,
        container: "Google/Chrome",
        subs: MAC_BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "Chrome 网页与脚本缓存，不含书签、密码和历史记录",
    },
    Spec {
        slug: "mac-edge",
        source: "Edge",
        category: Category::WebCache,
        base: Base::MacAppSupport,
        container: "Microsoft Edge",
        subs: MAC_BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "Edge 网页与脚本缓存，不含书签、密码和历史记录",
    },
    Spec {
        slug: "mac-edge-crx",
        source: "Edge",
        category: Category::UpdateCache,
        base: Base::MacAppSupport,
        container: "Microsoft Edge",
        subs: &["component_crx_cache"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "Edge 组件更新包的下载暂存，浏览器会按需重新下载",
    },
    Spec {
        slug: "mac-edge-graphite",
        source: "Edge",
        category: Category::WebCache,
        base: Base::MacAppSupport,
        container: "Microsoft Edge",
        subs: &["GraphiteDawnCache"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "Edge 的 GPU 着色器缓存，浏览器会重新生成",
    },
    Spec {
        slug: "mac-brave",
        source: "Brave",
        category: Category::WebCache,
        base: Base::MacAppSupport,
        container: "BraveSoftware/Brave-Browser",
        subs: MAC_BROWSER_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "Brave 网页与脚本缓存，不含书签、密码和历史记录",
    },
    Spec {
        slug: "mac-firefox",
        source: "Firefox",
        category: Category::WebCache,
        base: Base::MacCaches,
        container: "Firefox/Profiles",
        subs: &["cache2"],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "Firefox 网页缓存（cache2），不含书签和密码",
    },
    Spec {
        slug: "mac-safari",
        source: "Safari",
        category: Category::WebCache,
        base: Base::MacContainers,
        container: "com.apple.Safari/Data/Library",
        // 只取 `Caches`：同级的 `WebKit/WebsiteData` 里混着 Cookie、登录态与
        // 网站本地存储（localStorage / IndexedDB），整目录清会让已登录的站点全部掉线。
        subs: &["Caches"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Safari 网页缓存，需先退出 Safari（不含 Cookie、登录态与网站本地存储）",
    },
    // ---- 开发工具链 ----
    Spec {
        slug: "mac-httpstorages",
        source: "macOS",
        category: Category::WebCache,
        base: Base::Home,
        container: "Library/HTTPStorages",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "应用的 HTTP 磁盘缓存，关闭相关应用后可清，系统会按需重建",
    },
    Spec {
        slug: "mac-dot-cache",
        source: "macOS",
        category: Category::DevCache,
        base: Base::Home,
        container: ".cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "用户主目录下的 XDG 缓存（~/.cache），工具链会按需重建",
    },
    Spec {
        slug: "mac-xcode-derived",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacDeveloper,
        container: "Xcode/DerivedData",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Xcode 构建中间产物（实测 7 GB），删除后下次编译会重新生成",
    },
    Spec {
        slug: "mac-xcode-devicelogs",
        source: "Xcode",
        category: Category::Logs,
        base: Base::MacDeveloper,
        container: "Xcode/DeviceLogs",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "真机调试日志，仅诊断用",
    },
    // Xcode 设备符号缓存：实测 12 GB；曾只写在注释里没进表，靠「实测扫描 vs 目录盘点」对照才发现
    // 标 `Manual` 而非 `Review`：`Review` 锁定不可勾选（见 `Risk::selectable`），用户永远清不掉；
    // 重建需连真机重下符号，该由用户自己决定，而不是工具替用户禁止
    Spec {
        slug: "mac-xcode-ios-devicesupport",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacDeveloper,
        container: "Xcode/iOS DeviceSupport",
        subs: &[""],
        accounts: true,
        risk: Risk::Manual,
        age: None,
        desc: "iOS 设备调试符号（实测 12 GB）——重建需连真机重新下载，确认不再调试该设备后再清",
    },
    Spec {
        slug: "mac-xcode-watchos-devicesupport",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacDeveloper,
        container: "Xcode/watchOS DeviceSupport",
        subs: &[""],
        accounts: true,
        risk: Risk::Manual,
        age: None,
        desc: "watchOS 设备调试符号——重建需连真机重新下载，确认不再调试该设备后再清",
    },
    Spec {
        slug: "mac-coresim-caches",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacDeveloper,
        container: "CoreSimulator/Caches",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "iOS 模拟器缓存，Xcode 会按需重建",
    },
    Spec {
        slug: "mac-coresim-temp",
        source: "Xcode",
        category: Category::Temporary,
        base: Base::MacDeveloper,
        container: "CoreSimulator/Temp",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "iOS 模拟器临时目录",
    },
    Spec {
        slug: "mac-coresim-devices",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacDeveloper,
        container: "CoreSimulator/Devices",
        subs: &[""],
        accounts: true,
        risk: Risk::Manual,
        age: None,
        desc: "单个模拟器的设备数据——清理会抹掉该模拟器里的 App 与设置，确认不用后再勾选",
    },
    Spec {
        slug: "mac-system-coresim-caches",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacSystemLibrary,
        container: "Developer/CoreSimulator/Caches",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "系统级模拟器缓存（实测可达数 GB），删除后 Xcode 会重建",
    },
    Spec {
        slug: "mac-swiftpm-cache",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "org.swift.swiftpm",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Swift Package Manager 缓存，可由 Xcode 重新下载",
    },
    Spec {
        slug: "mac-xcode-runtime",
        source: "Xcode",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "com.apple.dt.Xcode",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Xcode 运行时缓存",
    },
    Spec {
        slug: "mac-bazelisk",
        source: "Bazel",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "bazelisk",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Bazel 版本下载缓存（实测 47 MB），可按需重新下载",
    },
    Spec {
        slug: "mac-typescript-cache",
        source: "TypeScript",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "typescript",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "TypeScript 语言服务缓存",
    },
    Spec {
        slug: "mac-cursor-compile",
        source: "Cursor",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "cursor-compile-cache",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "Cursor 的编译缓存，会自动重建",
    },
    Spec {
        slug: "mac-pnpm-store",
        source: "pnpm",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "pnpm",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "pnpm 内容寻址缓存，可按需重新下载",
    },
    Spec {
        slug: "mac-npm-cache",
        source: "npm",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "npm",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "npm 下载缓存，可按需重新下载",
    },
    Spec {
        slug: "mac-yarn-cache",
        source: "Yarn",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "Yarn",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Yarn 下载缓存，可按需重新下载",
    },
    Spec {
        slug: "mac-pip-cache",
        source: "pip",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "pip",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "pip 轮子下载缓存，可按需重新下载",
    },
    Spec {
        slug: "mac-homebrew-cache",
        source: "Homebrew",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "Homebrew",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "Homebrew 下载的 bottle 缓存，可按需重新下载",
    },
    Spec {
        slug: "mac-playwright",
        source: "Playwright",
        category: Category::DevCache,
        base: Base::MacCaches,
        container: "ms-playwright",
        subs: &[""],
        accounts: false,
        risk: Risk::Review,
        age: None,
        desc: "Playwright 浏览器二进制——重新下载体积大且耗时，锁定不自动勾选",
    },
    // ---- 国内软件 ----
    Spec {
        slug: "mac-wechat-devtools",
        source: "微信开发者工具",
        category: Category::DevCache,
        base: Base::MacAppSupport,
        container: "微信开发者工具",
        subs: &[""],
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "微信开发者工具的项目缓存与编译产物（实测 370 MB）",
    },
    Spec {
        slug: "mac-wechat-devtools-crashpad",
        source: "微信开发者工具",
        category: Category::CrashDumps,
        base: Base::MacAppSupport,
        container: "微信开发者工具",
        subs: &["Crashpad"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "微信开发者工具的崩溃转储，仅诊断用",
    },
    Spec {
        slug: "mac-wetype",
        source: "WeType",
        category: Category::Temporary,
        base: Base::MacCaches,
        container: "WeType",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "WeType 输入法的缓存（实测 20 MB），应用会重新生成",
    },
    Spec {
        slug: "mac-uuremote-updater",
        source: "网易 UU",
        category: Category::UpdateCache,
        base: Base::MacAppSupport,
        container: "com.netease.uuremote.updater",
        subs: &["download"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "网易 UU 的更新包下载暂存（实测 767 MB），安装完成后即可删除",
    },
    Spec {
        slug: "mac-uuremote-logs",
        source: "网易 UU",
        category: Category::Logs,
        base: Base::MacAppSupport,
        container: "com.netease.uuremote.updater",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "网易 UU 更新器的运行日志，仅诊断用",
    },
    Spec {
        slug: "mac-uuremote-cache",
        source: "网易 UU",
        category: Category::Temporary,
        base: Base::MacCaches,
        container: "com.netease.uuremote",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "网易 UU 的运行缓存，应用会重新生成",
    },
    Spec {
        slug: "mac-rustdesk-logs",
        source: "RustDesk",
        category: Category::Logs,
        base: Base::MacLogs,
        container: "RustDesk",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "RustDesk 远程桌面的运行日志（实测 49 MB），仅诊断用",
    },
    Spec {
        slug: "mac-lemon-logs",
        source: "腾讯柠檬清理",
        category: Category::Logs,
        base: Base::MacLogs,
        container: "",
        subs: &["Tencent Lemon.log", "LemonUpdate.log", "LemonMonitor.log"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "腾讯柠檬清理的运行日志，仅诊断用",
    },
    Spec {
        slug: "mac-lemon-cache",
        source: "腾讯柠檬清理",
        category: Category::Temporary,
        base: Base::MacCaches,
        container: "com.tencent.LemonMonitor",
        subs: &[""],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "腾讯柠檬监控组件的缓存",
    },
    Spec {
        slug: "mac-wps-helper",
        source: "WPS",
        category: Category::Temporary,
        base: Base::MacContainers,
        container: "cn.wps.wpslaunchhelper/Data/Library",
        subs: &["Caches"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "WPS 启动助手的沙箱缓存",
    },
    Spec {
        slug: "mac-electron-generic",
        source: "Electron 应用",
        category: Category::Temporary,
        base: Base::MacAppSupport,
        container: "",
        subs: MAC_ELECTRON_SUBS,
        accounts: true,
        risk: Risk::Low,
        age: None,
        desc: "各 Electron 应用的缓存子目录（只取 Cache / Code Cache / GPUCache）",
    },
];

/// macOS 文件型垃圾规则
/// 与 `FILE_SPECS` 独立：无 Prefetch 与错误报告，但有 `.DS_Store`（Finder 元数据，删后自动重建）
/// 扫描根绝不设在 home：遍历整个用户目录既慢又危险；只扫语义明确的常用目录，深度限 4 层
static MAC_FILE_SPECS: &[FileSpec] = &[
    FileSpec {
        slug: "mac-ds-store-desktop",
        source: "macOS",
        title: "Finder 目录元数据（桌面）",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacDsStore,
        base: Base::Desktop,
        container: "",
        risk: Risk::Safe,
        age: 24,
        depth: 4,
        desc: "Finder 生成的 .DS_Store 目录元数据（删除后会自动重建，不影响文件本身）",
    },
    FileSpec {
        slug: "mac-ds-store-documents",
        source: "macOS",
        title: "Finder 目录元数据（文档）",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacDsStore,
        base: Base::Documents,
        container: "",
        risk: Risk::Safe,
        age: 24,
        depth: 4,
        desc: "Finder 生成的 .DS_Store 目录元数据（删除后会自动重建，不影响文件本身）",
    },
    FileSpec {
        slug: "mac-ds-store-downloads",
        source: "macOS",
        title: "Finder 目录元数据（下载）",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacDsStore,
        base: Base::Downloads,
        container: "",
        risk: Risk::Safe,
        age: 24,
        depth: 4,
        desc: "Finder 生成的 .DS_Store 目录元数据（删除后会自动重建，不影响文件本身）",
    },
    FileSpec {
        slug: "mac-apple-double-desktop",
        source: "macOS",
        title: "AppleDouble 资源分叉（桌面）",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacAppleDouble,
        base: Base::Desktop,
        container: "",
        risk: Risk::Safe,
        age: 24,
        depth: 4,
        desc: "从 Windows 拷贝来的 ._* 资源分叉残留（对 macOS 无用）",
    },
    FileSpec {
        slug: "mac-apple-double-downloads",
        source: "macOS",
        title: "AppleDouble 资源分叉（下载）",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacAppleDouble,
        base: Base::Downloads,
        container: "",
        risk: Risk::Safe,
        age: 24,
        depth: 4,
        desc: "从 Windows 拷贝来的 ._* 资源分叉残留（对 macOS 无用）",
    },
    FileSpec {
        slug: "mac-coredevice-cache",
        source: "macOS",
        title: "设备服务缓存",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacCacheBlobs,
        base: Base::MacContainers,
        container: "com.apple.CoreDevice.CoreDeviceService/Data/Library",
        risk: Risk::Low,
        age: 168,
        depth: 3,
        desc: "iOS 设备服务的大体积缓存（实测 484 MB），系统会按需重建",
    },
    FileSpec {
        slug: "mac-ds-store-pictures",
        source: "macOS",
        title: "Finder 目录元数据（图片）",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacDsStore,
        base: Base::Pictures,
        container: "",
        risk: Risk::Safe,
        age: 24,
        depth: 4,
        desc: "Finder 生成的 .DS_Store 目录元数据（删除后会自动重建，不影响文件本身）",
    },
    FileSpec {
        slug: "mac-apple-double-documents",
        source: "macOS",
        title: "AppleDouble 资源分叉（文档）",
        category: Category::SystemJunk,
        pattern: JunkPattern::MacAppleDouble,
        base: Base::Documents,
        container: "",
        risk: Risk::Safe,
        age: 24,
        depth: 4,
        desc: "从 Windows 拷贝来的 ._* 资源分叉残留（对 macOS 无用）",
    },
    FileSpec {
        slug: "mac-dl-partial",
        source: "下载目录",
        title: "未完成的下载",
        category: Category::DownloadJunk,
        pattern: JunkPattern::PartialDownloads,
        base: Base::Downloads,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 3,
        desc: "浏览器 / 下载器中断留下的 .crdownload、.download、.part 等半截文件",
    },
    FileSpec {
        slug: "mac-dl-temp",
        source: "下载目录",
        title: "临时残留文件",
        category: Category::DownloadJunk,
        pattern: JunkPattern::TempFiles,
        base: Base::Downloads,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 2,
        desc: "下载目录里残留的 .tmp / .temp 与 Office 临时文件",
    },
    FileSpec {
        slug: "mac-dl-installers",
        source: "下载目录",
        title: "遗留安装包",
        category: Category::DownloadJunk,
        pattern: JunkPattern::Installers,
        base: Base::Downloads,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "30 天前的 .dmg / .pkg 安装包；默认不勾选，需人工复核",
    },
    FileSpec {
        slug: "mac-dl-logs",
        source: "下载目录",
        title: "残留日志与报告",
        category: Category::DownloadJunk,
        pattern: JunkPattern::LogFiles,
        base: Base::Downloads,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "30 天前的 .log 日志，默认不勾选",
    },
    FileSpec {
        slug: "mac-desktop-temp",
        source: "桌面",
        title: "临时残留文件",
        category: Category::Backups,
        pattern: JunkPattern::TempFiles,
        base: Base::Desktop,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 2,
        desc: "桌面上的 .tmp / .temp 与 ~$ 临时文件",
    },
    FileSpec {
        slug: "mac-desktop-partial",
        source: "桌面",
        title: "未完成的下载",
        category: Category::DownloadJunk,
        pattern: JunkPattern::PartialDownloads,
        base: Base::Desktop,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 2,
        desc: "保存到桌面时被中断的下载文件",
    },
    FileSpec {
        slug: "mac-desktop-backups",
        source: "桌面",
        title: "备份与旧版文件",
        category: Category::Backups,
        pattern: JunkPattern::Backups,
        base: Base::Desktop,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 2,
        desc: "桌面上的 .bak / .old 备份文件，默认不勾选",
    },
    FileSpec {
        slug: "mac-doc-temp",
        source: "文档",
        title: "编辑临时文件",
        category: Category::Backups,
        pattern: JunkPattern::TempFiles,
        base: Base::Documents,
        container: "",
        risk: Risk::Safe,
        age: 72,
        depth: 3,
        desc: "Office / 编辑器遗留的 ~$ 开头临时文件与 .tmp",
    },
    FileSpec {
        slug: "mac-doc-backups",
        source: "文档",
        title: "备份与旧版文件",
        category: Category::Backups,
        pattern: JunkPattern::Backups,
        base: Base::Documents,
        container: "",
        risk: Risk::Review,
        age: 720,
        depth: 3,
        desc: "编辑器 / 升级遗留的 .bak、.old、.orig、.rej；默认不勾选，请确认不再需要",
    },
];

fn category_suffix(category: Category) -> &'static str {
    match category {
        Category::Temporary => "临时文件",
        Category::WebCache => "网页缓存",
        Category::MediaCache => "媒体缓存",
        Category::Logs => "运行日志",
        Category::CrashDumps => "崩溃转储",
        Category::UpdateCache => "更新缓存",
        Category::DevCache => "构建缓存",
        Category::SystemJunk => "系统垃圾",
        Category::Backups => "备份残留",
        Category::DownloadJunk => "下载残留",
    }
}

/// 按规则根末段修正分类
/// `ELECTRON_SUBS` / `BROWSER_SUBS` 把不同性质的子目录混在一个 `Spec`，不修正则 `logs` 被算进「网页缓存」，关闭该分类后日志不再扫描、统计也失真
/// 仅末段语义明确时改写，否则保留 `Spec` 声明的分类
fn refine_category(declared: Category, root: &Path) -> Category {
    let Some(name) = root.file_name().and_then(|name| name.to_str()) else {
        return declared;
    };
    let words = segment_words(name);
    let has = |token: &str| words.iter().any(|word| word == token);
    if has("log") || has("logs") || has("logging") || has("trace") || has("traces") {
        return Category::Logs;
    }
    if has("crash") || has("crashes") || has("crashpad") || has("dump") || has("dumps") {
        return Category::CrashDumps;
    }
    declared
}

/// 只接受末段带明确缓存语义、且不含用户数据段的目录。
/// 把目录名拆成小写单词：按 `_`、`-`、空格、`.` 与驼峰边界切分
/// `GPUCache` -> `["gpu", "cache"]`；按单词而非 `contains` 匹配，才能拒绝 `Template`（含 temp）、`Catalog`（含 log）
fn segment_words(segment: &str) -> Vec<String> {
    let chars: Vec<char> = segment.chars().collect();
    let mut words = Vec::new();
    let mut current = String::new();
    for (index, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        let prev = index.checked_sub(1).map(|i| chars[i]);
        let next = chars.get(index + 1).copied();
        // 驼峰边界：小写/数字后接大写，或连续大写的最后一个（GPUCache -> GPU|Cache）。
        let starts_word = ch.is_ascii_uppercase()
            && !current.is_empty()
            && (prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
                || (prev.is_some_and(|p| p.is_ascii_uppercase())
                    && next.is_some_and(|n| n.is_ascii_lowercase())));
        if starts_word {
            words.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// 单段目录名是否属于「删除后不影响功能」的可再生物。
///
/// `extra` 用于放宽判定：`SPECS` 显式规则表传 `EXPLICIT_SAFE_NAMES`，通用发现传空切片。
fn safe_segment_with(segment: &str, extra: &[&str]) -> bool {
    let lower = segment.to_ascii_lowercase();
    // 整段匹配先于分词：`segment_words` 跳过非 ASCII，中文目录名（如「微信开发者工具」）得空词表，
    // 若先判空会永远过不了白名单，规则成死规则
    if SAFE_NAMES.contains(&lower.as_str()) || extra.contains(&lower.as_str()) {
        return true;
    }
    let words = segment_words(segment);
    if words.is_empty() {
        return false;
    }
    words.iter().any(|word| SAFE_WORDS.contains(&word.as_str()))
}

/// 通用发现使用的严格判定：只凭目录名本身就能确定可再生。
fn safe_segment(segment: &str) -> bool {
    safe_segment_with(segment, &[])
}

/// 校验规则根目录：末段必须是可再生物，且整条路径不含任何用户数据段。
fn cache_root_ok(root: &Path, extra: &[&str]) -> bool {
    let Some(last) = root.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !safe_segment_with(last, extra) {
        return false;
    }
    for component in root.components() {
        let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        if BLOCKED_SEGMENTS.contains(&segment.as_str()) {
            return false;
        }
    }
    true
}

/// 显式规则表（`SPECS`）的根校验：允许 `Download` / `Install` 这类由人工审计确认的末段。
fn safe_cache_root(root: &Path) -> bool {
    cache_root_ok(root, EXPLICIT_SAFE_NAMES)
}

/// 规则根就是平台基目录本身（如 `~/Library/Caches`、`~/.Trash`、`$TMPDIR`）。
fn is_audited_base_root(spec: &Spec) -> bool {
    spec.container.is_empty() && spec.subs.iter().all(|sub| sub.is_empty())
}

fn path_has_blocked_segment(root: &Path) -> bool {
    root.components().any(|component| {
        let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        BLOCKED_SEGMENTS.contains(&segment.as_str())
    })
}

/// 发现结果里允许不过末段白名单的根：已审计基目录，以及 Library/Caches|Logs 下按应用拆开的第一层。
#[cfg(test)]
fn is_audited_discovered_root(root: &Path) -> bool {
    if is_macos_library_cache_or_log_child(root) {
        return true;
    }
    let dirs = Dirs::resolve();
    [
        dirs.mac_trash.as_ref(),
        dirs.mac_var_folders.as_ref(),
        dirs.mac_user_cache.as_ref(),
        dirs.temp_env.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|base| root == base)
}

#[cfg(test)]
fn is_macos_library_cache_or_log_child(root: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let Some(parent) = root.parent() else {
        return false;
    };
    let Some(leaf) = parent.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !leaf.eq_ignore_ascii_case("caches") && !leaf.eq_ignore_ascii_case("logs") {
        return false;
    }
    parent
        .parent()
        .and_then(|path| path.file_name())
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("library"))
}

/// 通用发现的根校验：只认目录名本身语义明确的情况。
fn safe_generic_root(root: &Path) -> bool {
    cache_root_ok(root, &[])
}

/// 盘根扫描专用的整段精确白名单
/// 不用 [`safe_segment`] 词边界匹配：盘根下 `logging` 等是软件安装目录里的功能模块，例如
/// `Python314\Lib\logging`（删了 Python 坏掉）、`commons-logging`（许可证）、`report-template`、`InjectLog`、`ohos-trace`
/// 盘根目录来历不明、无父目录语义可依，只接受整段即可再生的名字（`ShaderCache`、`Crashpad`、`Code Cache`），拒绝既可能是日志也可能是模块的单词
const DRIVE_SAFE_NAMES: &[&str] = &[
    // 整段就是缓存 / 临时目录
    "cache",
    "caches",
    "cache2",
    "cache_data",
    "cachestorage",
    "cacheddata",
    "cacache",
    "localcache",
    "local-cache",
    "temp",
    "tmp",
    "temporary",
    "tempfiles",
    "tempwork",
    // 整段就是日志 / 转储目录
    // 刻意不收单数 `log`：盘根下是语言标准库模块名（`D:\golang\src\log`），复数 `logs` 几乎不会是源码模块
    "logs",
    "crashpad",
    "crashdumps",
    "crash dumps",
    "dumps",
    "minidumps",
    // 浏览器 / 图形子系统的整段缓存名
    "code cache",
    "gpucache",
    "shadercache",
    "graphitecache",
    "graphitedawncache",
    "dawncache",
    "dawngraphitecache",
    "dawnwebgpucache",
    "grshadercache",
    "dxcache",
    "dxilcache",
    "gpupersistentcache",
    "component_crx_cache",
    "extensions_crx_cache",
    "webviewcache",
    "modulecache",
    "compilecache",
    "blobstorage",
    "serviceworker",
    "webstorage",
];

fn sub_label(sub: &str) -> String {
    let last = sub.rsplit('/').next().unwrap_or(sub);
    let lower = last.to_ascii_lowercase();
    let exact = match lower.as_str() {
        "" | "temp" | "tmp" => Some("临时文件"),
        "cache" | "caches" | "cache2" | "cache_data" | "cachestorage" => Some("缓存"),
        "code cache" => Some("代码缓存"),
        "gpucache" => Some("图形缓存"),
        "cacheddata" | "cacache" => Some("构建缓存"),
        "logs" | "log" => Some("运行日志"),
        "crashpad" | "dumps" | "dump" => Some("崩溃转储"),
        "daemon" => Some("守护日志"),
        "target" | "build" => Some("构建产物"),
        ".cache" => Some("依赖缓存"),
        _ => None,
    };
    if let Some(label) = exact {
        return label.to_owned();
    }
    // 词边界兜底：LocalCache / CrashDumps / TelemetryClient 这类长尾名字。
    for word in segment_words(last) {
        let label = match word.as_str() {
            "cache" | "caches" | "cached" | "cachestorage" => "缓存",
            "log" | "logs" | "logging" => "运行日志",
            "trace" | "traces" | "telemetry" | "diag" | "diagnostics" => "诊断日志",
            "crash" | "crashes" | "crashpad" | "crashdumps" | "dump" | "dumps" | "minidump"
            | "minidumps" => "崩溃转储",
            "report" | "reports" | "wer" => "诊断报告",
            "update" | "updates" | "updater" => "更新缓存",
            "thumb" | "thumbs" | "thumbnail" | "thumbnails" | "iconcache" => "缩略图缓存",
            "shader" | "shadercache" => "着色器缓存",
            "temp" | "tmp" | "temporary" => "临时文件",
            _ => continue,
        };
        return label.to_owned();
    }
    last.to_owned()
}

/// 通用发现：不依赖内置清单，按目录名是否可再生在用户级目录找长尾软件的缓存、日志、转储
/// 覆盖 `%LOCALAPPDATA%\Foo\logs`、`Packages\<包名>\LocalCache` 及主目录点目录（`~/.codex/logs`、`~/.npm/_cacache`），层级限 3 层，命中后不再深入
/// 安全边界：隐藏目录仅末段命中 [`safe_segment`] 才入表，`~/.cargo/bin`、`~/.ssh`、`.git/objects` 仍被拒
fn discover_regenerable(
    builder: &mut RuleBuilder,
    dirs: &Dirs,
    options: &ScanOptions,
    limit: usize,
) {
    let mut added = 0;
    let mut covered: Vec<PathBuf> = Vec::new();

    let mut bases: Vec<(PathBuf, bool)> = Vec::new();
    if cfg!(target_os = "macos") {
        // macOS 上 `data_local_dir()` 与 `config_dir()` 同指 `Application Support`，会重复遍历且混有登录态与聊天记录，不适合通用发现
        // 改用 `Caches`（纯缓存）与 `Logs`（纯日志）
        for base in [
            dirs.mac_caches.as_ref(),
            dirs.mac_logs.as_ref(),
            dirs.mac_containers.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            bases.push((base.clone(), false));
        }
    } else {
        for base in [dirs.local.as_ref(), dirs.roaming.as_ref()]
            .into_iter()
            .flatten()
        {
            bases.push((base.clone(), false));
        }
    }
    if let Some(home) = dirs.home.as_ref().filter(|home| home.is_dir()) {
        bases.push((home.clone(), true));
    }

    for (base, hidden_only) in bases {
        if added >= limit {
            break;
        }
        let walker = WalkDir::new(&base)
            .follow_links(false)
            .max_depth(if hidden_only { 2 } else { 3 })
            .max_open(32)
            .into_iter()
            .filter_entry(move |entry| {
                if entry.depth() == 0 || !entry.file_type().is_dir() {
                    return true;
                }
                let name = entry.file_name().to_string_lossy();
                if hidden_only {
                    // 主目录：第一层必须是点目录，其后才允许进入（深度 2 = `~/.foo/<sub>`）。
                    entry.depth() == 1 && name.starts_with('.')
                } else {
                    true
                }
            });

        for entry in walker {
            if added >= limit {
                break;
            }
            let Ok(entry) = entry else { continue };
            if entry.depth() == 0 || !entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            if covered.iter().any(|root| path.starts_with(root)) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            // 本工具自己的数据目录不进清单。
            if path.components().any(|component| {
                component
                    .as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("cleanpilot")
            }) {
                continue;
            }
            // 主目录里的普通目录（`Documents`、`Downloads`、`Desktop` 等）一律不碰；
            // 点目录本身（depth 1）也不入表，只有它下面的 `logs` / `caches` 才可能命中。
            if hidden_only && entry.depth() == 1 {
                continue;
            }
            if JUNK_EXCLUDED_DIRS.contains(&lower.as_str())
                || BLOCKED_SEGMENTS.contains(&lower.as_str())
                || !safe_segment(&name)
            {
                continue;
            }
            let Some((category, risk, age, desc)) = generic_traits(&name) else {
                continue;
            };
            // 空目录没有清理价值，只会让清单变长。
            if std::fs::read_dir(path)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true)
            {
                covered.push(path.to_path_buf());
                continue;
            }
            if !options.category_enabled(category) {
                // 分类被关闭时仍然记下这个目录，避免继续深入后发现子目录重复统计。
                covered.push(path.to_path_buf());
                continue;
            }
            let source = generic_source(&base, path);
            let before = builder.rules.len();
            builder.add_generic(
                &source,
                category,
                path.to_path_buf(),
                &sub_label(&name),
                desc,
                risk,
                age,
            );
            if builder.rules.len() > before {
                added += 1;
            }
            // 无论是否新增（可能已被显式规则覆盖），都不再深入这一层。
            covered.push(path.to_path_buf());
        }
    }
}

/// 盘根遍历时绝不进入的目录
/// 已由显式规则覆盖（`Users` / `Windows` / `ProgramData` / `Program Files`）、系统保留（`$Recycle.Bin` 等）或巨型依赖树 / 源码库
/// `Users` 下其他用户由 [`discover_other_users`] 单独处理
const DRIVE_PRUNE: &[&str] = &[
    // 已由显式规则表 / 用户级发现覆盖
    "users",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "perflogs",
    "msocache",
    "$recycle.bin",
    "recycler",
    "recovery",
    // 系统保留：卷影副本、还原点、索引，删除会破坏系统还原能力
    "system volume information",
    "$sysreset",
    "documents and settings",
    "config.msi",
    // 巨型依赖树 / 源码库：遍历极慢且几乎不会命中可再生目录
    "node_modules",
    ".git",
    ".svn",
    ".hg",
    "winsxs",
    "packages",
];

/// 盘根遍历时**不进入**、但允许作为候选入表的目录（由显式规则表另行审计）。
const DRIVE_ENTRY_SKIP: &[&str] = &["windows", "program files", "program files (x86)"];

/// 路径含这些词则盘根扫描直接拒绝：针对会破坏软件安装完整性的结构
/// `src` 源码树（`D:\golang\src\log`）；`bin` 如 `D:\flutter\bin\cache` 删了 SDK 失效；`lib` 如 `Python\Lib\logging`
/// `Application Data` 是指向自身的 junction，会产生无限递归的假路径
const DRIVE_BLOCKED_SEGMENTS: &[&str] = &[
    "src",
    "bin",
    "lib",
    "libs",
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

/// 盘根扫描的根校验：末段必须**整段**命中 [`DRIVE_SAFE_NAMES`]，
/// 且整条路径不含 [`BLOCKED_SEGMENTS`] 用户数据段与 [`DRIVE_BLOCKED_SEGMENTS`] 结构段。
fn safe_drive_root(root: &Path) -> bool {
    let Some(last) = root.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !DRIVE_SAFE_NAMES.contains(&last.to_ascii_lowercase().as_str()) {
        return false;
    }
    for component in root.components() {
        let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        if BLOCKED_SEGMENTS.contains(&segment.as_str())
            || DRIVE_BLOCKED_SEGMENTS.contains(&segment.as_str())
        {
            return false;
        }
    }
    true
}

/// 判断一个目录是否在显式规则表 / 用户级发现已覆盖的范围内，避免重复统计。
///
/// 只要祖先目录命中 `DRIVE_PRUNE`（`Users` / `Windows` / `ProgramData` 等），
/// 就说明这条路径已有专门规则负责，盘根扫描不再重复处理。
fn already_covered(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

/// 全盘扫描：从每个本地固定磁盘根出发，按目录名白名单找可再生目录
/// 遍历宽（能扫到 `D:\TEMP` 等用户目录外垃圾）、入表严（仅 [`safe_generic_root`] 且不含 [`BLOCKED_SEGMENTS`]）、
/// 剪枝狠（[`DRIVE_PRUNE`] 不进入，避免 `D:\工作总结`、`D:\wechatFile` 等用户数据被纳入）、深度浅（最多 3 层）
/// 分类、风险与静置阈值仍由 [`generic_traits`] 决定
fn discover_drive_roots(
    builder: &mut RuleBuilder,
    dirs: &Dirs,
    options: &ScanOptions,
    limit: usize,
) {
    // 已由显式规则表 / 用户级发现覆盖的根：盘根扫描跳过，避免重复统计。
    let mut covered_roots: Vec<PathBuf> = Vec::new();
    for base in [
        dirs.local.as_ref(),
        dirs.roaming.as_ref(),
        dirs.home.as_ref(),
        dirs.program_data.as_ref(),
        dirs.windir.as_ref(),
        dirs.temp_env.as_ref(),
        dirs.documents.as_ref(),
        dirs.downloads.as_ref(),
        dirs.desktop.as_ref(),
        // macOS：这些基目录已有 MAC_SPECS / 用户级发现负责，盘根扫描再进一遍只会重复。
        dirs.mac_caches.as_ref(),
        dirs.mac_logs.as_ref(),
        dirs.mac_containers.as_ref(),
        dirs.mac_app_support.as_ref(),
        dirs.mac_developer.as_ref(),
        dirs.mac_system_library.as_ref(),
        dirs.mac_var_folders.as_ref(),
        dirs.mac_user_cache.as_ref(),
        dirs.mac_trash.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        covered_roots.push(base.clone());
    }
    // 当前用户的 AppData 之外，`C:\Users\<别人>` 由 discover_other_users 负责。
    if let Some(home) = dirs.home.as_ref()
        && let Some(users) = home.parent()
        && users
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("Users"))
    {
        covered_roots.push(users.to_path_buf());
    }

    let added = AtomicUsize::new(0);
    let builder = Mutex::new(builder);
    let drives = crate::drives::fixed_drives();

    // 每个盘一个线程：C: 与 D: 各自遍历自己的树，互不等待。
    std::thread::scope(|scope| {
        let handles: Vec<_> = drives
            .iter()
            .map(|drive| {
                let builder = &builder;
                let added = &added;
                let covered_roots = &covered_roots;
                scope.spawn(move || {
                    scan_one_drive(drive, builder, options, covered_roots, added, limit);
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    });
}

/// 判断盘根下 `temp` / `tmp` / `cache` 是否位于源码仓库内
/// 如 `D:\codeRepo\sleep-eeg-manager\temp` 里是用户构建的发布包（`.apk` / `.ipa`），不可再生，一键清理会直接删掉
/// 祖先目录出现任一工程标志文件即视为项目工作目录，不入表；`C:\tmp` 等系统级临时目录照常入表
fn inside_source_repo(path: &Path) -> bool {
    const MARKERS: [&str; 14] = [
        ".git",
        "package.json",
        "Cargo.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "requirements.txt",
        "pyproject.toml",
        "CMakeLists.txt",
        "composer.json",
        "Gemfile",
        "pubspec.yaml",
        "Makefile",
    ];
    // 只看 4 层祖先：工程根通常就在 `temp` 上面一两层。
    path.ancestors()
        .skip(1)
        .take(4)
        .any(|ancestor| MARKERS.iter().any(|marker| ancestor.join(marker).exists()))
}

/// 单个盘根的遍历与入表
/// 目录一旦被接受为规则根就不再深入，否则 `C:\tmp` 下 20 个子目录会各成规则，重复统计并吃光配额；用 `filter_entry` 在遍历阶段剪掉
fn scan_one_drive(
    drive: &Path,
    builder: &Mutex<&mut RuleBuilder>,
    options: &ScanOptions,
    covered_roots: &[PathBuf],
    added: &AtomicUsize,
    limit: usize,
) {
    // 已被接受的规则根：它们的子树不再遍历，避免重复统计与配额浪费。
    let accepted: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    let walker = WalkDir::new(drive)
        .follow_links(false)
        .max_depth(3)
        .max_open(32)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_dir() {
                return true;
            }
            let path = entry.path();
            // 已被接受为规则根的目录不再深入。
            if accepted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|root| path.starts_with(root))
            {
                return false;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            // 系统 / 巨型目录一律不进入。
            if DRIVE_PRUNE.contains(&name.as_str()) {
                return false;
            }
            // 隐藏目录不深入：`.git` / `.svn` / `.idea` 这类含源码或配置。
            !name.starts_with('.')
        });

    for entry in walker.flatten() {
        if added.load(Ordering::Relaxed) >= limit {
            return;
        }
        if entry.depth() == 0 || !entry.file_type().is_dir() {
            continue;
        }
        let path = entry.path();
        // 已在显式规则表 / 用户级发现范围内：跳过，避免重复统计。
        if already_covered(path, covered_roots) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        // 本工具自己的数据目录不进清单。
        if path.components().any(|component| {
            component
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case("cleanpilot")
        }) {
            continue;
        }
        // 系统目录即使末段命中白名单也不入表：它们的可再生内容已由显式规则表
        // 按精确路径审计过，盘根扫描不再猜测。
        if DRIVE_ENTRY_SKIP.contains(&lower.as_str()) {
            continue;
        }
        if JUNK_EXCLUDED_DIRS.contains(&lower.as_str())
            || BLOCKED_SEGMENTS.contains(&lower.as_str())
            || !safe_drive_root(path)
        {
            continue;
        }
        // 源码仓库里的 `temp` / `cache` 是项目自己的构建输出，不可再生。
        if inside_source_repo(path) {
            continue;
        }
        let Some((category, risk, age, desc)) = generic_traits(&name) else {
            continue;
        };
        // 空目录没有清理价值，只会让清单变长。
        if std::fs::read_dir(path)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(true)
        {
            continue;
        }
        if !options.category_enabled(category) {
            continue;
        }
        let source = drive_source(drive, path);
        // 盘根目录只按名字匹配，无法验证内容可再生：`D:\TMP` 实测 76 GB 装的是安装包 / 压缩包（`PCMgr_Setup_*.exe`、`ffmpeg-*.zip`），删后无法重生
        // 故一律降级 `Risk::Manual`：默认不勾选，用户逐个确认；`generic_traits` 的 `Safe` 只对 AppData 下已审计目录成立
        let (risk, desc) = if risk == Risk::Safe || risk == Risk::Low {
            (
                Risk::Manual,
                "盘根下的同名目录，未验证内容是否可再生——可能含安装包或下载文件，删除前请逐个确认",
            )
        } else {
            (risk, desc)
        };
        let mut guard = builder
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guard.rules.len();
        guard.add_generic_with_prefix(
            "drive",
            &source,
            category,
            path.to_path_buf(),
            &sub_label(&name),
            desc,
            risk,
            age,
        );
        if guard.rules.len() > before {
            added.fetch_add(1, Ordering::Relaxed);
            // 接受为规则根后，它的子树不再遍历（见函数注释）。
            accepted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(path.to_path_buf());
        }
    }
}

/// 盘根规则的来源名：取盘符后第一段目录名
/// `D:\TEMP` → `D 盘 TEMP`；`temp` / `tmp` / `cache` 等通用名标注为「D 盘」
fn drive_source(drive: &Path, path: &Path) -> String {
    let mut parts = path
        .strip_prefix(drive)
        .unwrap_or(path)
        .components()
        .map(|component| component.as_os_str().to_string_lossy().to_string());
    let first = parts.next().unwrap_or_default();
    let letter = drive
        .to_string_lossy()
        .chars()
        .find(|ch| ch.is_ascii_alphabetic())
        .unwrap_or('?')
        .to_ascii_uppercase();
    const PLAIN: [&str; 9] = [
        "cache", "caches", "temp", "tmp", "log", "logs", "dump", "dumps", "crashpad",
    ];
    if first.is_empty() || PLAIN.contains(&first.to_ascii_lowercase().as_str()) {
        format!("{letter} 盘")
    } else {
        first
    }
}

/// 其他用户目录：只处理 `C:\Users\<别人>\AppData\{Local,Roaming}` 下严格白名单命中的可再生目录
/// 不复用盘根扫描：`C:\Users` 已被 [`DRIVE_PRUNE`] 剪掉；绝不触碰他人文档、桌面、下载
/// 权限不足时静默跳过
fn discover_other_users(
    builder: &mut RuleBuilder,
    dirs: &Dirs,
    options: &ScanOptions,
    limit: usize,
) {
    let Some(home) = dirs.home.as_ref() else {
        return;
    };
    let Some(users) = home.parent().filter(|parent| {
        parent
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("Users"))
    }) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(users) else {
        return;
    };

    let mut added = 0usize;
    for entry in entries.flatten() {
        if added >= limit {
            break;
        }
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let profile = entry.path();
        // 当前用户已由显式规则表 + 用户级发现完整覆盖。
        if profile == *home {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        // 系统内置的伪用户目录：不含任何可清理内容。
        if matches!(
            lower.as_str(),
            "all users"
                | "default"
                | "default user"
                | "defaultapppool"
                | "public"
                | "defaultaccount"
                | "localservice"
                | "networkservice"
                | "administrator"
        ) {
            continue;
        }
        for appdata in ["AppData\\Local", "AppData\\Roaming"] {
            if added >= limit {
                break;
            }
            let base = profile.join(appdata);
            if !base.is_dir() {
                continue;
            }
            // 已接受为规则根的目录：子树不再重复入表
            // 用 `RefCell`：`filter_entry` 闭包持有不可变借用，循环体需追加
            let accepted: RefCell<Vec<PathBuf>> = RefCell::new(Vec::new());
            // 只走 2 层：`<别人>\AppData\Local\<软件>\<缓存>`。
            let walker = WalkDir::new(&base)
                .follow_links(false)
                .max_depth(3)
                .max_open(16)
                .into_iter()
                .filter_entry(|entry| {
                    if entry.depth() == 0 || !entry.file_type().is_dir() {
                        return true;
                    }
                    if accepted
                        .borrow()
                        .iter()
                        .any(|root| entry.path().starts_with(root))
                    {
                        return false;
                    }
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    !name.starts_with('.')
                        && !DRIVE_PRUNE.contains(&name.as_str())
                        // `Application Data` / `Local Settings` 等是指向自身的 junction，
                        // 不进入就不会产生无限递归的假路径。
                        && !DRIVE_BLOCKED_SEGMENTS.contains(&name.as_str())
                });
            for found in walker.flatten() {
                if added >= limit {
                    break;
                }
                if found.depth() == 0 || !found.file_type().is_dir() {
                    continue;
                }
                let path = found.path();
                if accepted.borrow().iter().any(|root| path.starts_with(root)) {
                    continue;
                }
                let leaf = found.file_name().to_string_lossy().to_string();
                let leaf_lower = leaf.to_ascii_lowercase();
                if JUNK_EXCLUDED_DIRS.contains(&leaf_lower.as_str())
                    || BLOCKED_SEGMENTS.contains(&leaf_lower.as_str())
                    // `Application Data` 是指向自身的 junction，必须拒绝，否则会产生
                    // `AppData\Local\Application Data\Application Data\...` 这种无限递归假路径。
                    || DRIVE_BLOCKED_SEGMENTS.contains(&leaf_lower.as_str())
                    || !safe_segment(&leaf)
                {
                    continue;
                }
                let Some((category, risk, age, desc)) = generic_traits(&leaf) else {
                    continue;
                };
                if std::fs::read_dir(path)
                    .map(|mut entries| entries.next().is_none())
                    .unwrap_or(true)
                {
                    continue;
                }
                if !options.category_enabled(category) {
                    continue;
                }
                let source = format!("{}（其他用户）", generic_source(&base, path));
                let before = builder.rules.len();
                builder.add_generic_with_prefix(
                    "other-user",
                    &source,
                    category,
                    path.to_path_buf(),
                    &sub_label(&leaf),
                    desc,
                    risk,
                    age,
                );
                if builder.rules.len() > before {
                    added += 1;
                    accepted.borrow_mut().push(path.to_path_buf());
                }
            }
        }
    }
}

/// 通用规则的来源名：取基目录之后的第一段；`Packages\<包名>` 取包名。
fn generic_source(base: &Path, path: &Path) -> String {
    let mut parts = path
        .strip_prefix(base)
        .unwrap_or(path)
        .components()
        .map(|component| component.as_os_str().to_string_lossy().to_string());
    let first = parts
        .next()
        .unwrap_or_default()
        // `.codex` → `codex`，`@deepseek-...-updater` → `deepseek-...-updater`
        .trim_start_matches(['.', '@'])
        .to_owned();
    if first.eq_ignore_ascii_case("packages")
        && let Some(package) = parts.next()
    {
        let short = package.split('_').next().unwrap_or(&package);
        return short.to_owned();
    }
    // `%LOCALAPPDATA%\cache` 这类直接挂在基目录下的通用名，没有可读的来源。
    const PLAIN: [&str; 9] = [
        "cache", "caches", "temp", "tmp", "log", "logs", "dump", "dumps", "crashpad",
    ];
    if first.is_empty() || PLAIN.contains(&first.to_ascii_lowercase().as_str()) {
        "应用数据".to_owned()
    } else {
        first
    }
}

/// 按目录名推断通用规则的分类、风险、静置阈值与说明
/// 只接受语义明确的名字：`build` / `target` / `cbs` 会与工程源码、Android SDK（`Sdk\build-tools`）撞名，只能经带构建配置校验的显式规则进入
fn generic_traits(name: &str) -> Option<(Category, Risk, u64, &'static str)> {
    let words = segment_words(name);
    let has = |token: &str| words.iter().any(|word| word == token);
    if has("crash")
        || has("crashes")
        || has("crashpad")
        || has("crashdumps")
        || has("dump")
        || has("dumps")
        || has("minidump")
        || has("minidumps")
    {
        return Some((
            Category::CrashDumps,
            Risk::Safe,
            24,
            "崩溃转储文件，删除后不影响任何功能，仅在下一次崩溃时重新生成",
        ));
    }
    if has("log")
        || has("logs")
        || has("logging")
        || has("trace")
        || has("traces")
        || has("telemetry")
        || has("diag")
        || has("diagnostics")
        || has("report")
        || has("reports")
        || has("wer")
    {
        return Some((
            Category::Logs,
            Risk::Safe,
            24,
            "运行日志与诊断记录，删除后应用会自行重建，不影响功能",
        ));
    }
    if has("update") || has("updates") || has("updater") {
        return Some((
            Category::UpdateCache,
            Risk::Low,
            72,
            "更新过程残留的下载包与解包目录，需要时可重新下载",
        ));
    }
    if has("thumb")
        || has("thumbs")
        || has("thumbnail")
        || has("thumbnails")
        || has("iconcache")
        || has("shader")
        || has("shadercache")
    {
        return Some((
            Category::Temporary,
            Risk::Safe,
            24,
            "缩略图与着色器缓存，系统或应用会自动重建",
        ));
    }
    if has("cache")
        || has("caches")
        || has("cached")
        || has("cachestorage")
        || has("cacache")
        || has("localcache")
        || has("modulecache")
        || has("compilecache")
    {
        return Some((
            Category::Temporary,
            Risk::Safe,
            24,
            "应用自行管理的可再生缓存，删除后会在下次启动时重建",
        ));
    }
    // 临时目录：整目录可再生。有这一条，`C:\tmp` / `D:\TEMP` 就能作为**单个规则根**
    // 入表，由扫描器递归统计，而不是给下面每个子目录各建一条规则把配额吃光。
    if has("temp") || has("tmp") || has("temporary") {
        return Some((
            Category::Temporary,
            Risk::Safe,
            24,
            "临时文件目录，内容可由应用重新生成，不含用户数据",
        ));
    }
    // 构建守护进程日志：可由构建工具重新生成。
    // 刻意不收 `staging` / `intermediate` / `deriveddata`：它们会与工程源码目录撞名。
    if has("daemon") {
        return Some((
            Category::DevCache,
            Risk::Safe,
            24,
            "构建守护进程日志，删除后由构建工具重新生成",
        ));
    }
    None
}

fn dir_has_entries(path: &Path) -> bool {
    std::fs::read_dir(path)
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
}

/// `~/Library/Caches` 整树作为一条规则会把 Homebrew / pip / 浏览器缓存糊成一项，
/// 又会和子目录规则重复计数。按第一层子目录拆开，末段不必再过缓存名词白名单——父目录已审计。
fn discover_mac_library_children(builder: &mut RuleBuilder, dirs: &Dirs, options: &ScanOptions) {
    let jobs: [(Option<PathBuf>, Category, Risk, &str, &str); 4] = [
        (
            dirs.mac_caches.clone(),
            Category::Temporary,
            Risk::Safe,
            "macOS",
            "用户缓存",
        ),
        (
            dirs.mac_logs.clone(),
            Category::Logs,
            Risk::Safe,
            "macOS",
            "用户日志",
        ),
        (
            dirs.mac_system_library
                .as_ref()
                .map(|library| library.join("Caches")),
            Category::SystemJunk,
            Risk::Safe,
            "macOS",
            "系统缓存",
        ),
        (
            dirs.mac_system_library
                .as_ref()
                .map(|library| library.join("Logs")),
            Category::Logs,
            Risk::Safe,
            "macOS",
            "系统日志",
        ),
    ];
    for (root, category, risk, source, suffix) in jobs {
        let Some(root) = root.filter(|path| path.is_dir()) else {
            continue;
        };
        if !options.category_enabled(category) {
            continue;
        }
        let spec = Spec {
            slug: "mac-library-child",
            source,
            category,
            base: Base::Home,
            container: "",
            subs: &[""],
            accounts: false,
            risk,
            age: None,
            desc: "Library 下按应用拆开的缓存或日志目录，删除后应用或系统会重建",
        };
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            if path_has_blocked_segment(&path) || !dir_has_entries(&path) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            builder.add_account_child(&spec, path, &format!("{suffix} · {name}"));
        }
    }
}

/// 沙箱缓存位于 `Containers/<bundle>/Data/Library/Caches`，深度 4。
/// 通用发现只走到深度 3，永远碰不到这一层；这里按固定相对路径取，不遍历容器里的用户数据。
fn discover_mac_container_caches(builder: &mut RuleBuilder, dirs: &Dirs, options: &ScanOptions) {
    let Some(containers) = dirs.mac_containers.as_ref().filter(|path| path.is_dir()) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(containers) else {
        return;
    };
    let cache_spec = Spec {
        slug: "mac-container-cache",
        source: "macOS 沙箱",
        category: Category::Temporary,
        base: Base::MacContainers,
        container: "",
        subs: &["Caches"],
        accounts: false,
        risk: Risk::Low,
        age: None,
        desc: "沙箱应用的 Caches 目录，不含 Documents / Preferences 等用户数据",
    };
    let log_spec = Spec {
        slug: "mac-container-logs",
        source: "macOS 沙箱",
        category: Category::Logs,
        base: Base::MacContainers,
        container: "",
        subs: &["Logs"],
        accounts: false,
        risk: Risk::Safe,
        age: None,
        desc: "沙箱应用的 Logs 目录，仅诊断用",
    };
    for entry in entries.flatten().take(512) {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let bundle = entry.file_name().to_string_lossy().to_string();
        if options.category_enabled(Category::Temporary) {
            let caches = entry.path().join("Data/Library/Caches");
            if caches.is_dir() && dir_has_entries(&caches) {
                builder.add(&cache_spec, caches, &format!("缓存 · {bundle}"));
            }
        }
        if options.category_enabled(Category::Logs) {
            let logs = entry.path().join("Data/Library/Logs");
            if logs.is_dir() && dir_has_entries(&logs) {
                builder.add(&log_spec, logs, &format!("运行日志 · {bundle}"));
            }
        }
    }
}

/// 目录规则若互相包含，扫描会把同一批文件算两次。保留祖先，丢掉子孙。
fn drop_nested_directory_rules(rules: &mut Vec<CacheRule>) {
    let roots: Vec<PathBuf> = rules
        .iter()
        .filter(|rule| rule.pattern.is_none())
        .map(|rule| rule.root.clone())
        .collect();
    rules.retain(|rule| {
        if rule.pattern.is_some() {
            return true;
        }
        !roots
            .iter()
            .any(|parent| parent != &rule.root && rule.root.starts_with(parent))
    });
}

/// 当前平台所有 `accounts = true` 规则的容器目录
/// 供测试区分账号子项（信任来自已审计的父目录）与普通规则根（须自己过末段白名单）
#[cfg(test)]
fn account_container_paths() -> Vec<PathBuf> {
    let dirs = Dirs::resolve();
    let specs: &[Spec] = if cfg!(target_os = "macos") {
        MAC_SPECS
    } else {
        SPECS
    };
    specs
        .iter()
        .filter(|spec| spec.accounts)
        .filter_map(|spec| {
            let base = dirs.get(spec.base)?;
            Some(if spec.container.is_empty() {
                base.clone()
            } else {
                base.join(spec.container)
            })
        })
        .collect()
}

/// 展开 `accounts = true` 规则的每个一级子目录，每个账号 / 设备各生成一条规则
/// 独立成函数以便用真实临时目录测试；上限 64 个子目录，防止被当成缓存根的大目录瞬间生成上千条规则
/// 不走 [`safe_cache_root`]：展开后末段是账号 / 设备名（`iPhone14,3 26.2`），不可能「可再生」，走末段白名单会让展开形同虚设
/// 信任来自已人工审计的父目录（`Xcode/iOS DeviceSupport`），这里只用 [`BLOCKED_SEGMENTS`] 拦 `login` / `messages` 等用户数据语义
fn expand_accounts(
    builder: &mut RuleBuilder,
    spec: &Spec,
    container: &Path,
    sub: &str,
    suffix: &str,
    options: &ScanOptions,
) {
    let Ok(entries) = std::fs::read_dir(container) else {
        return;
    };
    for entry in entries.flatten().take(64) {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let path = if sub.is_empty() {
            entry.path()
        } else {
            entry.path().join(sub)
        };
        // 分类开关必须按**修正后**的分类判断，与 `discover_rules` 主循环保持一致。
        if !options.category_enabled(refine_category(spec.category, &path)) {
            continue;
        }
        // 子目录名由文件系统决定，规则表管不到；只能拦用户数据语义。
        if !account_child_is_safe(&path) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        builder.add_account_child(spec, path, &format!("{suffix} · {name}"));
    }
}

/// `accounts` 子目录准入：父目录已审计，只拦用户数据语义，不查末段（见 [`expand_accounts`]）
fn account_child_is_safe(path: &Path) -> bool {
    path.components().all(|component| {
        let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        !BLOCKED_SEGMENTS.contains(&segment.as_str())
    })
}

pub fn discover_rules(options: &ScanOptions) -> Vec<CacheRule> {
    let mut builder = RuleBuilder::new();
    let dirs = Dirs::resolve();

    // 规则表按平台分流：Windows 用 `SPECS`，macOS 用 `MAC_SPECS`，目录布局完全不同
    let specs: &[Spec] = if cfg!(target_os = "macos") {
        MAC_SPECS
    } else {
        SPECS
    };

    for spec in specs {
        if !options.category_enabled(spec.category) {
            continue;
        }
        let Some(base) = dirs.get(spec.base) else {
            continue;
        };
        let container = if spec.container.is_empty() {
            base.clone()
        } else {
            base.join(spec.container)
        };

        for sub in spec.subs {
            // 空的 sub 表示「容器目录本身就是规则根」，此时按容器名推断中文标签，
            // 否则 `go/pkg/mod/cache` 会被误标成「临时文件」。
            let suffix = if sub.is_empty() {
                sub_label(spec.container)
            } else {
                sub_label(sub)
            };
            let direct = if sub.is_empty() {
                container.clone()
            } else {
                container.join(sub)
            };
            // 分类开关必须按**修正后**的分类判断：`ELECTRON_SUBS` 里的 `logs` 实际属于
            // 「运行日志」，用户关掉「网页缓存」时不应该连带跳过它。
            if !options.category_enabled(refine_category(spec.category, &direct)) {
                continue;
            }

            // `accounts` + 空 `sub` 时不能先加父目录：父项会扫整个容器，子目录全被 `seen` 去重挡掉，`accounts` 形同虚设
            // 且 `Xcode/iOS DeviceSupport`（实测 12 GB）父项一锅端只能全删或全不删
            // 代价：容器顶层散落文件不再被覆盖；实测受影响的四条规则无实质损失（微信开发者工具顶层仅 2 个共 2 MB 的 `.pma`，且已有 crashpad 规则覆盖）
            // 非空 `sub` 不受影响：父项扫 `container/sub`，子项扫 `container/<账号>/sub`，路径不同可并存
            if !(spec.accounts && sub.is_empty()) {
                builder.add(spec, direct, &suffix);
            }

            if spec.accounts {
                expand_accounts(&mut builder, spec, &container, sub, &suffix, options);
            }
        }
    }

    if options.category_enabled(Category::DevCache) {
        let roots = project_roots(&dirs);
        discover_build_artifacts(&mut builder, &roots, 40);
    }

    // 长尾软件：清单之外的缓存、日志、崩溃转储，只要目录本身可再生就纳入。
    discover_regenerable(&mut builder, &dirs, options, 90);

    // 其他用户与全盘发现为 Windows 专属：盘符与 `C:\Users\<别人>\AppData` 在 macOS 不存在
    if cfg!(target_os = "macos") {
        discover_mac_library_children(&mut builder, &dirs, options);
        discover_mac_container_caches(&mut builder, &dirs, options);
        for spec in MAC_FILE_SPECS {
            if !options.category_enabled(spec.category) {
                continue;
            }
            let Some(base) = dirs.get(spec.base) else {
                continue;
            };
            let root = if spec.container.is_empty() {
                base.clone()
            } else {
                base.join(spec.container)
            };
            builder.add_file(spec, base, root);
        }
        drop_nested_directory_rules(&mut builder.rules);
        return builder.rules;
    }

    // 其他用户：只碰 `C:\Users\<别人>\AppData` 下的严格白名单命中。
    discover_other_users(&mut builder, &dirs, options, 60);

    // 全盘：从每个本地固定磁盘的根目录出发，按目录名白名单找可再生目录。
    // 排除网络盘 / 可移动盘（见 `crate::drives`），跳过系统目录与巨型依赖树。
    discover_drive_roots(&mut builder, &dirs, options, 120);

    for spec in FILE_SPECS {
        if !options.category_enabled(spec.category) {
            continue;
        }
        let Some(base) = dirs.get(spec.base) else {
            continue;
        };
        let root = if spec.container.is_empty() {
            base.clone()
        } else {
            base.join(spec.container)
        };
        builder.add_file(spec, base, root);
    }

    drop_nested_directory_rules(&mut builder.rules);
    builder.rules
}

/// 递归发现项目目录下的编译产物：`target/`、`build/`、`node_modules/.cache/`、`.next/cache/`
/// 仅父目录存在构建配置（Cargo.toml / build.gradle / pom.xml / package.json）才命中，深度、数量与扫描根均设上限，命中后不再深入
/// 产物可重建，标低风险并要求 7 天未修改；清理时还经 cleaner 白名单与文件级校验
fn discover_build_artifacts(builder: &mut RuleBuilder, roots: &[PathBuf], max: usize) {
    let spec = Spec {
        slug: "project-build",
        source: "项目构建产物",
        category: Category::DevCache,
        base: Base::Home,
        container: "",
        subs: &[""],
        accounts: false,
        risk: Risk::Low,
        age: Some(168),
        desc: "构建工具生成的目录，可完整重建；不含源码与配置",
    };

    let mut found = 0usize;
    for root in roots {
        let walker = WalkDir::new(root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if !entry.file_type().is_dir() {
                    return false;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                let parent_name = entry
                    .path()
                    .parent()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                // node_modules 只走进 .cache 一层，避免遍历整个依赖树。
                if parent_name == "node_modules" {
                    return name == ".cache";
                }
                // 隐藏目录不深入（.next/cache 需要命中）。
                if name.starts_with('.') && name != ".next" {
                    return false;
                }
                // 其余巨型目录不深入。target/build 必须作为条目出现才能被命中，
                // 深度上限会限制它们的遍历范围。
                !matches!(name.as_str(), ".git" | "dist" | "vendor" | "appdata")
            });

        for entry in walker.flatten() {
            if !entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            let Some(parent) = path.parent() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let parent_name = parent
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let suffix = match (name.as_str(), parent_name.as_str()) {
                ("target", _) if parent.join("Cargo.toml").is_file() => "Rust target 构建产物",
                ("build", _)
                    if parent.join("build.gradle").is_file()
                        || parent.join("build.gradle.kts").is_file()
                        || parent.join("pom.xml").is_file() =>
                {
                    "Gradle/Maven 构建产物"
                }
                (".cache", "node_modules") if parent.join("..").join("package.json").is_file() => {
                    "前端依赖构建缓存"
                }
                ("cache", ".next") => "Next.js 构建缓存",
                _ => continue,
            };
            builder.add(&spec, path.to_path_buf(), suffix);
            found += 1;
            if found >= max {
                return;
            }
        }
    }
}

/// 收集项目扫描根目录：用户目录下的常见项目位置，避免遍历 AppData 等巨型目录。
fn project_roots(dirs: &Dirs) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let Some(home) = dirs.home.as_ref() else {
        return roots;
    };
    for name in [
        "Projects",
        "Code",
        "Dev",
        "Workspace",
        "source",
        "repos",
        "Desktop",
    ] {
        let path = home.join(name);
        if path.is_dir() && path != *home {
            roots.push(path);
        }
    }
    if let Some(documents) = dirs.documents.as_ref() {
        if documents.is_dir() {
            roots.push(documents.clone());
        }
        for name in [
            "Projects",
            "Code",
            "Dev",
            "Workspace",
            "GitHub",
            "source",
            "repos",
        ] {
            let path = documents.join(name);
            if path.is_dir() {
                roots.push(path);
            }
        }
    }
    roots
}

/// 供界面展示的规则库覆盖统计：返回内置来源软件数量。
pub fn catalog_size() -> usize {
    let mut names = HashSet::new();
    let specs: &[Spec] = if cfg!(target_os = "macos") {
        MAC_SPECS
    } else {
        SPECS
    };
    for spec in specs {
        names.insert(spec.source);
    }
    names.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DeleteMode;

    #[test]
    fn disabled_categories_are_not_discovered() {
        let options = ScanOptions {
            enabled_categories: vec![Category::DevCache],
            ..ScanOptions::default()
        };
        assert!(
            discover_rules(&options)
                .iter()
                .all(|rule| rule.category == Category::DevCache)
        );
    }

    #[test]
    fn user_data_directories_are_never_rules() {
        let rules = discover_rules(&ScanOptions::default());
        let forbidden = [
            "filerecv",
            "FileStorage/File",
            "FileStorage/Video",
            "/Msg",
            "/Message",
            "收藏",
        ];
        for rule in &rules {
            let path = rule.root.to_string_lossy();
            for name in forbidden {
                assert!(!path.contains(name), "forbidden user data rule: {path}");
            }
        }
    }

    #[test]
    fn every_rule_root_passes_the_cache_whitelist() {
        let rules = discover_rules(&ScanOptions::default());

        // `accounts` 子项末段不可再生，信任来自已审计的父目录：父目录在审计集合用 `account_child_is_safe`，否则须过 `safe_cache_root`
        // 不能放宽成「父目录过白名单即可」，否则拆掉 `add_generic` 长尾规则的末段护栏
        let account_containers: Vec<PathBuf> = account_container_paths();

        for rule in &rules {
            if let Some(pattern) = rule.pattern {
                // 文件型垃圾规则允许宽泛目录，但必须带模式与深度上限，
                // 且模式绝不可能匹配文档、照片、聊天数据库。
                assert!(
                    rule.max_depth.is_some(),
                    "file rule without depth: {}",
                    rule.root.display()
                );
                for name in [
                    "家庭合影.jpg",
                    "工作总结.docx",
                    "聊天记录.db",
                    "account.json",
                ] {
                    assert!(
                        !pattern.matches(name),
                        "{:?} must never match {name}",
                        pattern
                    );
                }
            } else if rule
                .root
                .parent()
                .is_some_and(|parent| account_containers.iter().any(|known| known == parent))
            {
                assert!(
                    account_child_is_safe(&rule.root),
                    "账号子目录含用户数据语义：{}",
                    rule.root.display()
                );
            } else if is_audited_discovered_root(&rule.root) {
                assert!(
                    !path_has_blocked_segment(&rule.root),
                    "已审计基目录含用户数据段：{}",
                    rule.root.display()
                );
            } else {
                assert!(
                    safe_cache_root(&rule.root),
                    "unsafe cache root: {}",
                    rule.root.display()
                );
            }
        }
    }

    #[test]
    fn regenerable_names_include_logs_and_dumps() {
        // 「删除后不影响功能」的判定与目录名是否含 cache 无关。
        for name in [
            "logs",
            "Logs",
            "Crashpad",
            "CrashDumps",
            "Minidump",
            "Code Cache",
            "GPUCache",
            "LocalCache",
            "ShaderCache",
            "CacheStorage",
            "Downloaded Installations",
            "Telemetry",
            "WER",
            "D3DSCache",
        ] {
            assert!(safe_segment(name), "{name} 应被视为可再生目录");
        }
    }

    #[test]
    fn user_content_names_are_not_regenerable() {
        for name in [
            "Template",
            "Templates",
            "Catalog",
            "Documents",
            "Local Storage",
            "Session Storage",
            "IndexedDB",
            "WeChat Files",
            "Backup",
            "Photos",
        ] {
            assert!(!safe_segment(name), "{name} 绝不能被视为可再生目录");
        }
    }

    /// 护栏：`SPECS` 每条规则路径都必须能通过白名单
    /// 写错的路径只会在运行时被静默丢弃（装了却没扫出来），本测试解析 `BROWSER_SUBS` 等常量复现路径拼接
    /// 护栏：`ELECTRON_SUBS` 的 `logs` 必须归到「运行日志」，否则关闭「网页缓存」会连带丢掉日志，分类开关失真
    #[test]
    fn mixed_subs_are_reclassified_by_their_real_nature() {
        assert_eq!(
            refine_category(Category::WebCache, Path::new("SomeApp/logs")),
            Category::Logs
        );
        assert_eq!(
            refine_category(Category::WebCache, Path::new("SomeApp/Crashpad")),
            Category::CrashDumps
        );
        // 语义明确的缓存子目录保持原分类。
        assert_eq!(
            refine_category(Category::WebCache, Path::new("SomeApp/Code Cache")),
            Category::WebCache
        );
        assert_eq!(
            refine_category(Category::WebCache, Path::new("SomeApp/GPUCache")),
            Category::WebCache
        );
    }

    /// 护栏：删后需重新下载 / 编译的规则必须标 `Review`，不能默认勾选
    /// 依赖源码仓库、工具链二进制这类重建代价高的目录走此路径
    #[test]
    fn expensive_to_rebuild_rules_are_never_selected_by_default() {
        for spec in SPECS {
            let path = format!(
                "{}/{}",
                spec.container,
                spec.subs.first().copied().unwrap_or("")
            );
            let is_expensive = [
                ".cargo/registry/src",
                ".cargo/git/db",
                ".cargo/git/checkouts",
                ".m2/repository",
                ".nuget/packages",
                ".espressif/dist",
                ".espressif/tools",
                "ms-playwright",
                "ms-playwright-go",
                ".conda/pkgs",
                "conda/pkgs",
            ]
            .iter()
            .any(|expensive| path.contains(expensive));
            if is_expensive {
                assert_eq!(
                    spec.risk,
                    Risk::Review,
                    "{} 必须标为需要复核（默认不勾选）",
                    spec.slug
                );
            }
        }
    }

    #[test]
    fn every_spec_path_can_actually_pass_the_whitelist() {
        let mut dead = Vec::new();
        for spec in SPECS {
            for sub in spec.subs {
                // `accounts = true` 时真正被校验的是 `<container>/<账号>/<sub>`，
                // 账号段由白名单放行（它是数字 / Default 之类的配置档名），这里校验 `sub`。
                let candidate = if sub.is_empty() {
                    spec.container.to_owned()
                } else if spec.container.is_empty() {
                    (*sub).to_owned()
                } else {
                    format!("{}/{}", spec.container, sub)
                };
                if candidate.is_empty() {
                    continue; // env-temp 之类以基准目录本身为根，单独由基目录保证
                }
                let last = candidate.rsplit('/').next().unwrap_or(&candidate);
                if !safe_segment_with(last, EXPLICIT_SAFE_NAMES) {
                    dead.push(format!("{} -> {}", spec.slug, candidate));
                }
                // 整条路径不得含用户数据段（账号目录除外，它不在这条拼接里）。
                for segment in candidate.split('/') {
                    let lower = segment.to_ascii_lowercase();
                    if BLOCKED_SEGMENTS.contains(&lower.as_str()) {
                        dead.push(format!(
                            "{} -> {} (含受保护段 {segment})",
                            spec.slug, candidate
                        ));
                    }
                }
            }
        }
        assert!(
            dead.is_empty(),
            "以下规则路径永远无法通过白名单，会被静默丢弃：\n{}",
            dead.join("\n")
        );
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn generic_discovery_finds_non_cache_names() {
        let root = tempfile::tempdir().expect("temp dir");
        for name in ["logs", "Crashpad", "Cache", "Local Storage", "IndexedDB"] {
            let dir = root.path().join("SomeApp").join(name);
            std::fs::create_dir_all(&dir).expect("mkdir");
            // 空目录没有清理价值，会被跳过，所以放一个占位文件。
            std::fs::write(dir.join("placeholder.bin"), b"x").expect("write");
        }
        // `discover_regenerable` 的扫描基目录按平台分流：Windows 走 `local` / `roaming`，
        // macOS 走 `mac_caches` / `mac_logs` / `mac_containers`（见函数内的平台分支）。
        // 这个测试必须在两边都成立，所以两个字段都指向同一个临时目录。
        let dirs = Dirs {
            local: Some(root.path().to_path_buf()),
            roaming: None,
            documents: None,
            home: None,
            program_data: None,
            windir: None,
            temp_env: None,
            downloads: None,
            desktop: None,
            pictures: None,
            videos: None,
            mac_caches: Some(root.path().to_path_buf()),
            mac_logs: None,
            mac_containers: None,
            mac_app_support: None,
            mac_system_library: None,
            mac_var_folders: None,
            mac_trash: None,
            mac_developer: None,
            mac_user_cache: None,
        };
        let mut builder = RuleBuilder::new();
        discover_regenerable(&mut builder, &dirs, &ScanOptions::default(), 32);
        let titles: Vec<&str> = builder
            .rules
            .iter()
            .map(|rule| rule.title.as_str())
            .collect();
        assert!(
            titles.iter().any(|title| title.contains("运行日志")),
            "应发现 logs 目录：{titles:?}"
        );
        assert!(
            titles.iter().any(|title| title.contains("崩溃转储")),
            "应发现 Crashpad 目录：{titles:?}"
        );
        assert!(
            !titles
                .iter()
                .any(|title| title.contains("Local Storage") || title.contains("IndexedDB")),
            "用户数据目录不应被纳入：{titles:?}"
        );
    }

    /// macOS 规则表绝不能指向用户数据
    /// 实测高危目录必须排除：`Xcode/Archives`（用户打包版本）、`Library/Fonts`、`Library/Python`、`AddressBook` / `Contacts`、`Group Containers`（跨应用共享数据，含微信）
    #[test]
    fn mac_rules_never_target_user_data() {
        const FORBIDDEN: &[&str] = &[
            "Archives",
            "Fonts",
            "Python",
            "AddressBook",
            "Contacts",
            "Group Containers",
            "Messages",
            "Mail",
            "Photos",
            "iCloud",
            "Mobile Documents",
            "Keychains",
            "Preferences",
            "Cookies",
        ];
        for spec in MAC_SPECS {
            let path = format!("{}/{}", spec.container, spec.subs.join("/"));
            for forbidden in FORBIDDEN {
                assert!(
                    !path.split('/').any(|segment| segment == *forbidden),
                    "macOS 规则 {} 指向了用户数据目录 {forbidden}：{path}",
                    spec.slug
                );
            }
        }
        for spec in MAC_FILE_SPECS {
            for forbidden in FORBIDDEN {
                assert!(
                    !spec
                        .container
                        .split('/')
                        .any(|segment| segment == *forbidden),
                    "macOS 文件规则 {} 指向了用户数据目录 {forbidden}：{}",
                    spec.slug,
                    spec.container
                );
            }
        }
    }

    /// 基目录型 macOS 规则（废纸篓、临时目录、Caches 根）不得被末段白名单静默丢掉。
    #[test]
    #[allow(clippy::expect_used)]
    fn mac_audited_base_roots_are_accepted_without_leaf_whitelist() {
        let temp = tempfile::tempdir().expect("tempdir");
        let trash = temp.path().join(".Trash");
        std::fs::create_dir_all(&trash).expect("mkdir trash");
        let mut builder = RuleBuilder::new();
        let spec = Spec {
            slug: "test-trash",
            source: "macOS",
            category: Category::SystemJunk,
            base: Base::MacTrash,
            container: "",
            subs: &[""],
            accounts: false,
            risk: Risk::Manual,
            age: None,
            desc: "test",
        };
        assert!(is_audited_base_root(&spec));
        builder.add(&spec, trash, "");
        assert_eq!(builder.rules.len(), 1, "`.Trash` 基目录规则必须入表");

        // 路径里夹了用户数据段时仍然拒绝。
        let poisoned = temp.path().join("messages").join(".Trash");
        std::fs::create_dir_all(&poisoned).expect("mkdir poisoned");
        builder.add(&spec, poisoned, "poison");
        assert_eq!(builder.rules.len(), 1, "含 messages 段的路径不得入表");
    }

    /// macOS 规则表每条路径都必须通过语义白名单，同 Windows 表的 `every_spec_path_can_actually_pass_the_whitelist`
    #[test]
    fn every_mac_spec_path_can_actually_pass_the_whitelist() {
        for spec in MAC_SPECS {
            // 规则的末段是白名单判定依据：空 sub 时看 container，否则看 sub。
            for sub in spec.subs {
                // `accounts` + 空 sub 时父目录不会入表，实际扫的是子目录（设备 UUID 等），
                // 末段由 `account_child_is_safe` 把关，不能拿 `Devices` 这种容器名去卡白名单。
                if spec.accounts && sub.is_empty() {
                    continue;
                }
                let leaf = if sub.is_empty() {
                    spec.container.rsplit('/').next().unwrap_or("")
                } else {
                    sub.rsplit('/').next().unwrap_or("")
                };
                // `""` 表示规则根就是基目录本身（如 ~/Library/Caches），此时容器为空，
                // 没有末段可判——这类规则由调用方保证基目录安全。
                if leaf.is_empty() {
                    continue;
                }
                assert!(
                    safe_segment_with(leaf, EXPLICIT_SAFE_NAMES),
                    "macOS 规则 {} 的末段 {leaf:?} 过不了显式白名单（container={:?}, sub={sub:?}）",
                    spec.slug,
                    spec.container
                );
            }
        }
    }

    /// `accounts = true` 规则展开后的末段仍须能过白名单
    /// 补 `every_mac_spec_path_can_actually_pass_the_whitelist` 的盲区：它只校验声明路径，而实际扫的是 `<container>/<子目录>/<sub>`
    /// Android Studio 死规则即由此溜过：声明 `Google/AndroidStudio` 能过，实际目录 `AndroidStudio2025.1.4` 整段与分词均不匹配
    #[test]
    fn account_expansion_leaves_a_whitelisted_leaf() {
        for spec in MAC_SPECS {
            if !spec.accounts {
                continue;
            }
            for sub in spec.subs {
                if sub.is_empty() {
                    // 展开后末段就是子目录名本身，规则表无法预知——
                    // 只能靠 `add()` 里的 `safe_cache_root` 兜底（实测拦住过误放行）。
                    continue;
                }
                // 展开后的真实路径是 `<container>/<账号>/<sub>`，末段仍来自 sub，
                // 因此这里校验的是 sub 的末段——它必须过白名单。
                let leaf = sub.rsplit('/').next().unwrap_or("");
                assert!(
                    leaf.is_empty() || safe_segment_with(leaf, EXPLICIT_SAFE_NAMES),
                    "macOS 规则 {} 声明 accounts=true，实际扫 <container>/<账号>/{sub:?}，\
                     末段 {leaf:?} 过不了白名单——这条规则是死规则",
                    spec.slug
                );
            }
        }
    }

    /// 设备符号缓存必须列出但默认不勾选
    /// `Review` 是锁定不可勾选（见 `Risk::selectable`），等于替用户决定不能碰；它可回收、只是重建需连真机，所以必须 `Manual`
    #[test]
    fn device_support_is_listed_but_not_preselected() {
        for slug in [
            "mac-xcode-ios-devicesupport",
            "mac-xcode-watchos-devicesupport",
            "mac-coresim-devices",
        ] {
            let Some(spec) = MAC_SPECS.iter().find(|spec| spec.slug == slug) else {
                panic!("缺少规则 {slug}：设备 / 模拟器数据体积大，必须在清单里可见");
            };
            assert_eq!(
                spec.risk,
                Risk::Manual,
                "{slug} 必须是 Manual（列出但默认不勾选）：Review 会锁定不可勾选，Low 会进一键清理"
            );
            assert!(
                spec.risk.selectable(),
                "{slug} 必须允许用户手动勾选，否则确认不再调试真机后也清不掉"
            );
            assert!(
                !spec.risk.recommended(),
                "{slug} 清理代价高，绝不能进「全选安全项」"
            );
        }
    }

    /// Android Studio 目录里是已安装插件与用户配置，不是缓存
    /// 实测 `plugins/` 544 MB/版本、`options/` 与 `codestyles/` 均不可再生，规则与白名单都不得放行
    #[test]
    fn android_studio_is_never_a_cache_rule() {
        assert!(
            !MAC_SPECS
                .iter()
                .any(|spec| spec.slug == "mac-android-studio"),
            "Android Studio 目录含已安装插件与用户配置，不该有缓存规则"
        );
        assert!(
            !EXPLICIT_SAFE_NAMES.contains(&"androidstudio"),
            "androidstudio 不该在白名单里：放行会导致误删已安装插件"
        );
    }

    /// `accounts` 必须真的把每个子目录拆成独立规则
    /// 曾因 `accounts` + 空 `sub` 时父目录先入表、子目录被 `seen` 挡掉而形同虚设；`Xcode/iOS DeviceSupport`（12 GB）会变成只能全删或全不删
    #[test]
    #[allow(clippy::expect_used)] // 测试夹具：失败时需要清晰的断言信息
    fn accounts_split_every_child_into_its_own_rule() {
        let temp = tempfile::tempdir().expect("tempdir");
        let container = temp.path().join("DeviceSupport");
        std::fs::create_dir_all(container.join("iPhone14,3 26.2")).expect("mkdir");
        std::fs::create_dir_all(container.join("iPhone15,4 27.2")).expect("mkdir");
        // 顶层散落文件：展开时不该为它生成规则（`read_dir` 只取目录）。
        std::fs::write(container.join("stray.txt"), "x").expect("write");

        let spec = Spec {
            slug: "test-devicesupport",
            source: "Xcode",
            category: Category::DevCache,
            base: Base::MacDeveloper,
            container: "DeviceSupport",
            subs: &[""],
            accounts: true,
            risk: Risk::Manual,
            age: None,
            desc: "测试用",
        };

        let mut builder = RuleBuilder::new();
        expand_accounts(
            &mut builder,
            &spec,
            &container,
            "",
            "iOS 设备调试符号",
            &ScanOptions::default(),
        );

        let paths: Vec<String> = builder
            .rules
            .iter()
            .map(|rule| rule.root.to_string_lossy().to_string())
            .collect();

        assert_eq!(
            paths.len(),
            2,
            "两个设备目录应各生成一条规则，实际：{paths:?}"
        );
        assert!(
            paths.iter().all(|path| path.contains("iPhone")),
            "每条规则都应指向具体设备目录，实际：{paths:?}"
        );
        assert!(
            !paths.iter().any(|path| path.ends_with("DeviceSupport")),
            "父目录本身不该成为规则根——那会让 accounts 失效：{paths:?}"
        );
    }

    /// `accounts` 展开后的标题必须带上子目录名，否则用户看到两个同名项无从分辨。
    #[test]
    #[allow(clippy::expect_used)] // 测试夹具：失败时需要清晰的断言信息
    fn account_rules_are_titled_with_the_child_name() {
        let temp = tempfile::tempdir().expect("tempdir");
        let container = temp.path().join("DeviceSupport");
        std::fs::create_dir_all(container.join("iPhone14,3 26.2")).expect("mkdir");

        let spec = Spec {
            slug: "test-devicesupport",
            source: "Xcode",
            category: Category::DevCache,
            base: Base::MacDeveloper,
            container: "DeviceSupport",
            subs: &[""],
            accounts: true,
            risk: Risk::Manual,
            age: None,
            desc: "测试用",
        };

        let mut builder = RuleBuilder::new();
        expand_accounts(
            &mut builder,
            &spec,
            &container,
            "",
            "iOS 设备调试符号",
            &ScanOptions::default(),
        );

        let title = builder
            .rules
            .first()
            .map(|rule| rule.title.clone())
            .unwrap_or_default();
        assert!(
            title.contains("iPhone14,3 26.2"),
            "标题必须带设备名，否则多个设备项无法区分：{title:?}"
        );
    }

    /// 放行账号 / 设备名不等于放行一切：用户数据语义仍必须拦
    /// 跳过末段白名单后唯一防线是 [`BLOCKED_SEGMENTS`]，否则账号目录叫 `login` / `messages` 时会误删用户数据
    #[test]
    #[allow(clippy::expect_used)] // 测试夹具：失败时需要清晰的断言信息
    fn account_expansion_still_rejects_user_data_names() {
        let temp = tempfile::tempdir().expect("tempdir");
        let container = temp.path().join("SomeApp");
        for name in ["login", "messages", "IndexedDB", "leveldb"] {
            std::fs::create_dir_all(container.join(name)).expect("mkdir");
        }
        // 正常账号目录：应当放行。
        std::fs::create_dir_all(container.join("account-9f3a")).expect("mkdir");

        let spec = Spec {
            slug: "test-accounts",
            source: "SomeApp",
            category: Category::DevCache,
            base: Base::MacAppSupport,
            container: "SomeApp",
            subs: &[""],
            accounts: true,
            risk: Risk::Low,
            age: None,
            desc: "测试用",
        };

        let mut builder = RuleBuilder::new();
        expand_accounts(
            &mut builder,
            &spec,
            &container,
            "",
            "缓存",
            &ScanOptions::default(),
        );

        let paths: Vec<String> = builder
            .rules
            .iter()
            .map(|rule| rule.root.to_string_lossy().to_string())
            .collect();

        assert_eq!(paths.len(), 1, "只应放行正常账号目录，实际：{paths:?}");
        assert!(
            paths[0].contains("account-9f3a"),
            "正常账号目录必须放行：{paths:?}"
        );
    }

    /// macOS 专属模式必须在 macOS 表里被用到
    /// 只加枚举不写规则等于功能没接上
    #[test]
    fn mac_only_patterns_are_used_by_mac_specs() {
        for pattern in [
            JunkPattern::MacDsStore,
            JunkPattern::MacAppleDouble,
            JunkPattern::MacCacheBlobs,
        ] {
            assert!(
                MAC_FILE_SPECS.iter().any(|spec| spec.pattern == pattern),
                "macOS 专属模式 {pattern:?} 没有任何规则使用它"
            );
        }
    }

    /// `.DS_Store` 必须精确匹配整个文件名。
    ///
    /// 模糊匹配会误伤 `.DS_Store.bak`、`my.DS_Store` 这类用户自己的文件。
    #[test]
    fn ds_store_matching_is_exact() {
        assert!(JunkPattern::MacDsStore.matches(".DS_Store"));
        assert!(JunkPattern::MacDsStore.matches(".ds_store"));
        assert!(
            !JunkPattern::MacDsStore.matches(".DS_Store.bak"),
            "带扩展名的不是 Finder 产物"
        );
        assert!(
            !JunkPattern::MacDsStore.matches("my.DS_Store"),
            "前缀有内容的是用户文件"
        );
        assert!(!JunkPattern::MacDsStore.matches("DS_Store"));
    }

    /// AppleDouble 只认 `._` 前缀，单个 `.` 开头的普通隐藏文件一律不碰。
    #[test]
    fn apple_double_requires_double_dot_prefix() {
        assert!(JunkPattern::MacAppleDouble.matches("._preview.png"));
        assert!(JunkPattern::MacAppleDouble.matches("._"));
        // 单点开头是普通隐藏文件（`.zshrc`、`.gitignore`），绝不能碰。
        assert!(!JunkPattern::MacAppleDouble.matches(".zshrc"));
        assert!(!JunkPattern::MacAppleDouble.matches(".gitignore"));
        assert!(!JunkPattern::MacAppleDouble.matches("file._txt"));
    }

    /// 平台叫法必须真的不同，否则文案平台化就是白做。
    #[test]
    fn recycle_bin_label_follows_the_platform() {
        if cfg!(target_os = "macos") {
            assert_eq!(DeleteMode::bin_label(), "废纸篓");
            assert_eq!(DeleteMode::RecycleBin.label(), "放入废纸篓");
        } else {
            assert_eq!(DeleteMode::bin_label(), "回收站");
            assert_eq!(DeleteMode::RecycleBin.label(), "放入回收站");
        }
    }

    #[test]
    fn file_rules_cover_more_than_cache() {
        let options = ScanOptions::default();
        let rules = discover_rules(&options);
        let file_rules = rules.iter().filter(|rule| rule.pattern.is_some()).count();
        // 具体数量取决于本机是否存在下载 / 桌面 / 文档 / Prefetch 等目录，只做下限校验。
        assert!(
            file_rules >= 4,
            "expected file-type junk rules, got {file_rules}"
        );
        // 规则表本身必须覆盖全部文件型垃圾，不受本机目录存在性影响。
        // 两张表按平台分工：macOS 专属模式只在 `MAC_FILE_SPECS` 里，
        // 跨平台模式只在 `FILE_SPECS` 里——合并检查会让两边都误报。
        let specs: &[FileSpec] = if cfg!(target_os = "macos") {
            MAC_FILE_SPECS
        } else {
            FILE_SPECS
        };
        for pattern in JunkPattern::ALL {
            let covered = specs.iter().any(|spec| spec.pattern == pattern)
                || FILE_SPECS.iter().any(|spec| spec.pattern == pattern)
                || MAC_FILE_SPECS.iter().any(|spec| spec.pattern == pattern);
            assert!(covered, "missing file spec for {pattern:?}");
        }
    }

    #[test]
    fn file_rules_never_root_at_wide_user_dirs() {
        let rules = discover_rules(&ScanOptions::default());
        let home = dirs::home_dir().and_then(|path| path.canonicalize().ok());
        for rule in &rules {
            if rule.pattern.is_none() {
                continue;
            }
            let root = rule.root.canonicalize().ok();
            if let (Some(root), Some(home)) = (&root, &home) {
                assert_ne!(root, home, "file rule must not root at home");
            }
            for component in rule.root.components() {
                let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
                assert!(
                    !BLOCKED_SEGMENTS.contains(&segment.as_str()),
                    "file rule points at user data: {}",
                    rule.root.display()
                );
            }
        }
    }

    #[test]
    fn broad_user_directories_are_rejected() {
        assert!(!safe_cache_root(Path::new("C:/Users/example/Documents")));
        assert!(!safe_cache_root(Path::new(
            "C:/Users/example/AppData/Local"
        )));
        assert!(!safe_cache_root(Path::new(
            "C:/Users/example/Documents/WeChat Files"
        )));
        assert!(!safe_cache_root(Path::new(
            "C:/Users/example/Documents/WeChat Files/FileStorage/File"
        )));
    }

    #[test]
    fn catalog_covers_dev_toolchains() {
        let has = |name: &str| SPECS.iter().any(|spec| spec.source == name);
        for name in [
            "Rust Cargo",
            "Rustup",
            "Go",
            "Android Studio",
            "Kotlin",
            "npm",
            "Yarn",
        ] {
            assert!(has(name), "missing dev toolchain rule: {name}");
        }
    }

    #[test]
    #[allow(clippy::expect_used)] // 测试夹具：失败时需要清晰的断言信息
    fn build_artifacts_require_matching_build_config() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();

        let rust = root.join("rust-app");
        std::fs::create_dir_all(rust.join("target/debug")).expect("mkdir");
        std::fs::write(rust.join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("write");

        let stray = root.join("notes");
        std::fs::create_dir_all(stray.join("target")).expect("mkdir");

        let web = root.join("web-app");
        std::fs::create_dir_all(web.join("node_modules/.cache")).expect("mkdir");
        std::fs::write(web.join("package.json"), "{}").expect("write");

        let mut builder = RuleBuilder::new();
        discover_build_artifacts(&mut builder, &[root.to_path_buf()], 40);
        let paths: Vec<String> = builder
            .rules
            .iter()
            .map(|rule| rule.root.to_string_lossy().to_string())
            .collect();

        assert!(
            paths
                .iter()
                .any(|p| p.contains("rust-app") && p.ends_with("target")),
            "Rust target not discovered: {paths:?}"
        );
        assert!(
            paths
                .iter()
                .any(|p| p.contains("web-app") && p.contains(".cache")),
            "Node cache not discovered: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.contains("notes")),
            "stray target must be ignored: {paths:?}"
        );
    }

    #[test]
    fn catalog_covers_many_chinese_apps() {
        if cfg!(target_os = "macos") {
            assert!(
                catalog_size() >= 12,
                "macOS catalog too small: {}",
                catalog_size()
            );
            let has = |name: &str| MAC_SPECS.iter().any(|spec| spec.source == name);
            for name in ["Chrome", "Safari", "Xcode", "Homebrew", "微信开发者工具"] {
                assert!(has(name), "missing macOS catalog entry: {name}");
            }
            return;
        }
        assert!(
            catalog_size() >= 40,
            "catalog too small: {}",
            catalog_size()
        );
        let has = |name: &str| SPECS.iter().any(|spec| spec.source == name);
        for name in [
            "微信",
            "企业微信",
            "QQ",
            "钉钉",
            "飞书",
            "腾讯会议",
            "网易云音乐",
            "QQ 音乐",
            "抖音",
            "哔哩哔哩",
            "百度网盘",
            "阿里云盘",
            "WPS Office",
            "搜狗输入法",
            "夸克浏览器",
            "剪映专业版",
            "腾讯元宝",
            "豆包",
        ] {
            assert!(has(name), "missing catalog entry: {name}");
        }
    }

    /// 全盘 / 其他用户规则的只读审计：打印每条命中供人工核对是否误纳用户数据，交付前必跑
    #[test]
    #[ignore = "诊断用：cargo test -- --ignored rules::tests::report_drive_and_other_user_rules --nocapture"]
    fn report_drive_and_other_user_rules() {
        let rules = discover_rules(&ScanOptions::default());
        let mut drive_rules = Vec::new();
        let mut other_user_rules = Vec::new();
        for rule in &rules {
            if rule.id.starts_with("drive-") {
                drive_rules.push(rule);
            } else if rule.id.starts_with("other-user-") {
                other_user_rules.push(rule);
            }
        }
        println!("=== 全盘规则 {} 条 ===", drive_rules.len());
        for rule in &drive_rules {
            println!(
                "  [{:<10}] {:<40} {}",
                rule.category.label(),
                rule.title,
                rule.root.display()
            );
        }
        println!("=== 其他用户规则 {} 条 ===", other_user_rules.len());
        for rule in &other_user_rules {
            println!(
                "  [{:<10}] {:<40} {}",
                rule.category.label(),
                rule.title,
                rule.root.display()
            );
        }
    }

    /// 全盘规则的护栏：绝不能指向系统目录、用户数据目录或网络盘。
    #[test]
    fn drive_rules_never_target_system_or_user_data() {
        let rules = discover_rules(&ScanOptions::default());
        for rule in rules.iter().filter(|rule| rule.id.starts_with("drive-")) {
            let path = rule.root.to_string_lossy().to_ascii_lowercase();
            // 盘根规则的根必须落在本地固定磁盘上。
            let on_fixed = crate::drives::fixed_drives()
                .iter()
                .any(|drive| rule.root.starts_with(drive));
            assert!(
                on_fixed,
                "全盘规则不在本地固定磁盘上（可能是网络盘）：{}",
                rule.root.display()
            );
            // 系统目录：其可再生内容已由显式规则表按精确路径审计过。
            for system in [
                "\\windows\\",
                "\\program files\\",
                "\\program files (x86)\\",
                "\\programdata\\",
                "\\system volume information\\",
                "\\$recycle.bin\\",
                "\\recovery\\",
            ] {
                assert!(
                    !path.contains(system),
                    "全盘规则指向系统目录 {system}：{}",
                    rule.root.display()
                );
            }
            // 用户数据段：整条路径任何一段命中即拒绝。
            for component in rule.root.components() {
                let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
                assert!(
                    !BLOCKED_SEGMENTS.contains(&segment.as_str()),
                    "全盘规则经过用户数据段 {segment}：{}",
                    rule.root.display()
                );
                assert!(
                    !JUNK_EXCLUDED_DIRS.contains(&segment.as_str()),
                    "全盘规则经过受保护目录 {segment}：{}",
                    rule.root.display()
                );
            }
        }
    }

    /// 全盘规则必须全部通过整段精确白名单（`DRIVE_SAFE_NAMES`）
    /// 拒绝 `logging` / `trace` / `report` 等可能是功能模块的单词（`C:\Python314\Lib\logging`），`Download` / `Install` / `src` / `db` 只在显式表允许
    #[test]
    fn drive_rules_pass_the_strict_whitelist() {
        let rules = discover_rules(&ScanOptions::default());
        let mut checked = 0usize;
        for rule in rules.iter().filter(|rule| rule.id.starts_with("drive-")) {
            assert!(
                safe_drive_root(&rule.root),
                "全盘规则未通过整段精确白名单：{}",
                rule.root.display()
            );
            checked += 1;
        }
        println!("已校验 {checked} 条全盘规则");
    }

    /// 盘根规则一律不得是 `Safe` / `Low`
    /// 回归：`D:\TMP` 曾被标「安全」并默认勾选，实测 76 GB 装着 `PCMgr_Setup_*.exe`、`ffmpeg-*.zip` 等不可再生安装包
    /// `generic_traits` 的 `Safe` 只对 AppData 下已审计目录成立，盘根不能外推
    #[test]
    fn drive_rules_are_never_auto_selected() {
        let rules = discover_rules(&ScanOptions::default());
        let mut checked = 0usize;
        for rule in rules.iter().filter(|rule| rule.id.starts_with("drive-")) {
            assert!(
                !rule.risk.recommended(),
                "盘根规则不得默认勾选（{}）：{}",
                rule.risk.label(),
                rule.root.display()
            );
            assert!(
                rule.risk.selectable(),
                "盘根规则必须允许用户逐个确认后勾选：{}",
                rule.root.display()
            );
            checked += 1;
        }
        println!("已校验 {checked} 条盘根规则均非默认勾选");
    }

    /// 整段精确白名单不得收录盘根下会误伤功能模块的单词
    /// 审计中真实误伤：`logging`（Python 标准库）、`trace`（DevEco 插件）、`report`（JMeter 模板）、`InjectLog`
    #[test]
    fn drive_whitelist_rejects_ambiguous_module_names() {
        for ambiguous in [
            "logging",
            "trace",
            "traces",
            "report",
            "reports",
            "diagnostics",
            "telemetry",
            "target",
            "build",
            "src",
            "db",
            "download",
            "downloads",
            "install",
            "installer",
            "packages",
            "store",
            "backup",
            "dist",
            "tools",
            "native",
            "runtime",
        ] {
            assert!(
                !DRIVE_SAFE_NAMES.contains(&ambiguous),
                "整段白名单误收了功能模块名：{ambiguous}"
            );
        }
    }

    /// 整段精确白名单必须收录盘根下真正该扫的通用缓存 / 临时 / 日志目录。
    #[test]
    fn drive_whitelist_accepts_real_root_level_junk() {
        for expected in ["temp", "tmp", "cache", "logs", "crashpad", "shadercache"] {
            assert!(
                DRIVE_SAFE_NAMES.contains(&expected),
                "整段白名单漏收真实盘根垃圾：{expected}"
            );
        }
    }

    /// 结构保护段必须覆盖会破坏软件安装完整性的目录名
    /// 审计中真实误伤：`src`（Go 标准库源码）、`bin`（Flutter SDK）、`Application Data`（junction 循环）
    #[test]
    fn drive_blocked_segments_protect_install_integrity() {
        for required in ["src", "bin", "lib", "application data"] {
            assert!(
                DRIVE_BLOCKED_SEGMENTS.contains(&required),
                "结构保护段缺少：{required}"
            );
        }
        // 单数 `log` 会撞语言标准库模块名（`D:\golang\src\log`），不得入白名单。
        assert!(
            !DRIVE_SAFE_NAMES.contains(&"log"),
            "整段白名单误收了单数 log（会撞标准库模块名）"
        );
    }

    /// 盘根规则不得经过任何结构保护段——否则会破坏已安装的软件。
    #[test]
    fn drive_rules_never_pass_through_install_structure() {
        let rules = discover_rules(&ScanOptions::default());
        for rule in rules.iter().filter(|rule| rule.id.starts_with("drive-")) {
            for component in rule.root.components() {
                let segment = component.as_os_str().to_string_lossy().to_ascii_lowercase();
                assert!(
                    !DRIVE_BLOCKED_SEGMENTS.contains(&segment.as_str()),
                    "全盘规则经过结构保护段 {segment}（会破坏软件安装）：{}",
                    rule.root.display()
                );
            }
        }
    }

    /// 源码仓库里的 `temp` / `cache` 是项目构建输出，绝不能当垃圾
    /// `D:\codeRepo\sleep-eeg-manager\temp` 里是不可再生的 `app-release.apk` / `eegsleep.ipa`
    #[test]
    fn project_temp_directories_are_never_drive_rules() {
        let rules = discover_rules(&ScanOptions::default());
        for rule in rules.iter().filter(|rule| rule.id.starts_with("drive-")) {
            assert!(
                !inside_source_repo(&rule.root),
                "全盘规则落在源码仓库内（内容是项目构建输出，不可再生）：{}",
                rule.root.display()
            );
        }
    }

    /// `inside_source_repo` 必须能识别常见工程标志。
    #[test]
    #[allow(clippy::expect_used)]
    fn source_repo_detection_spots_project_markers() {
        let directory = tempfile::tempdir().expect("tempdir");
        let repo = directory.path().join("my-project");
        let temp = repo.join("temp");
        std::fs::create_dir_all(&temp).expect("mkdir");
        assert!(!inside_source_repo(&temp), "无工程标志时不应判为仓库");
        std::fs::write(repo.join("Cargo.toml"), b"[package]").expect("write");
        assert!(inside_source_repo(&temp), "有 Cargo.toml 时必须判为仓库");
        // 系统级临时目录（无任何工程标志）不能被误判。
        let plain = directory.path().join("plain-tmp");
        std::fs::create_dir_all(&plain).expect("mkdir");
        assert!(
            !inside_source_repo(&plain),
            "无工程标志的临时目录不应被误判为源码仓库"
        );
    }

    /// 其他用户规则不得经过 junction 循环目录。
    #[test]
    fn other_user_rules_avoid_junction_loops() {
        let rules = discover_rules(&ScanOptions::default());
        for rule in rules
            .iter()
            .filter(|rule| rule.id.starts_with("other-user-"))
        {
            let path = rule.root.to_string_lossy().to_ascii_lowercase();
            assert!(
                !path.contains("application data") && !path.contains("local settings"),
                "其他用户规则落入 junction 循环：{}",
                rule.root.display()
            );
        }
    }

    /// 其他用户规则只允许落在 `Users\<别人>\AppData` 下，绝不碰他人的文档与桌面。
    #[test]
    fn other_user_rules_stay_inside_other_profiles_appdata() {
        let rules = discover_rules(&ScanOptions::default());
        let home = dirs::home_dir();
        for rule in rules
            .iter()
            .filter(|rule| rule.id.starts_with("other-user-"))
        {
            let path = rule.root.to_string_lossy().to_ascii_lowercase();
            assert!(
                path.contains("\\appdata\\"),
                "其他用户规则越出 AppData：{}",
                rule.root.display()
            );
            // 绝不能落在当前用户自己的目录里（那已由显式规则表覆盖）。
            if let Some(home) = home.as_ref() {
                assert!(
                    !rule.root.starts_with(home),
                    "其他用户规则误指当前用户：{}",
                    rule.root.display()
                );
            }
            assert!(
                safe_generic_root(&rule.root),
                "其他用户规则未通过严格白名单：{}",
                rule.root.display()
            );
        }
    }

    /// 盘根剪枝表必须覆盖所有系统目录：漏剪任何一项都会导致重复统计或误入。
    #[test]
    fn drive_prune_list_covers_system_directories() {
        for required in [
            "users",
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
            assert!(
                DRIVE_PRUNE.contains(&required),
                "DRIVE_PRUNE 缺少系统目录：{required}"
            );
        }
    }

    /// 剪枝表里的名字不能与可再生白名单冲突，否则会漏扫真垃圾。
    #[test]
    fn drive_prune_list_never_prunes_regenerable_names() {
        for name in DRIVE_PRUNE {
            assert!(
                !safe_segment(name),
                "DRIVE_PRUNE 误剪了可再生目录名：{name}"
            );
        }
    }

    #[test]
    fn discovered_directory_rules_are_not_nested() {
        let rules = discover_rules(&ScanOptions::default());
        let dirs: Vec<_> = rules
            .iter()
            .filter(|rule| rule.pattern.is_none())
            .map(|rule| rule.root.clone())
            .collect();
        for rule in &dirs {
            for other in &dirs {
                if rule != other && rule.starts_with(other) {
                    panic!(
                        "目录规则互相包含，会重复计数：{} ⊂ {}",
                        rule.display(),
                        other.display()
                    );
                }
            }
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_scan_covers_tmp_and_darwin_cache() {
        let rules = discover_rules(&ScanOptions::default());
        let temp = std::env::temp_dir();
        assert!(
            rules.iter().any(|rule| rule.root == temp),
            "必须扫描 $TMPDIR：{}",
            temp.display()
        );
        if let Some(cache) = darwin_user_cache_dir() {
            assert!(
                rules.iter().any(|rule| rule.root == cache),
                "必须扫描 Darwin 用户缓存目录：{}",
                cache.display()
            );
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    #[allow(clippy::expect_used)]
    fn macos_container_caches_are_discovered_at_depth_four() {
        let temp = tempfile::tempdir().expect("tempdir");
        let caches = temp
            .path()
            .join("com.example.app")
            .join("Data/Library/Caches");
        std::fs::create_dir_all(&caches).expect("mkdir");
        std::fs::write(caches.join("blob.bin"), b"cache").expect("write");
        let dirs = Dirs {
            local: None,
            roaming: None,
            documents: None,
            home: None,
            program_data: None,
            windir: None,
            temp_env: None,
            downloads: None,
            desktop: None,
            pictures: None,
            videos: None,
            mac_caches: None,
            mac_logs: None,
            mac_containers: Some(temp.path().to_path_buf()),
            mac_app_support: None,
            mac_system_library: None,
            mac_var_folders: None,
            mac_trash: None,
            mac_developer: None,
            mac_user_cache: None,
        };
        let mut builder = RuleBuilder::new();
        discover_mac_container_caches(&mut builder, &dirs, &ScanOptions::default());
        assert!(
            builder.rules.iter().any(|rule| rule.root == caches),
            "应发现 Containers/<bundle>/Data/Library/Caches：{:?}",
            builder
                .rules
                .iter()
                .map(|rule| rule.root.display().to_string())
                .collect::<Vec<_>>()
        );
        assert!(
            builder
                .rules
                .iter()
                .all(|rule| !rule.root.ends_with("Documents")),
            "不得把沙箱 Documents 当缓存"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    #[allow(clippy::expect_used)]
    fn macos_download_installers_are_review_only() {
        let spec = MAC_FILE_SPECS
            .iter()
            .find(|spec| spec.slug == "mac-dl-installers")
            .expect("缺少下载目录安装包规则");
        assert_eq!(spec.risk, Risk::Review);
        assert!(!spec.risk.recommended());
        assert!(JunkPattern::Installers.matches("Installer.dmg"));
    }
}

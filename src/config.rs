use crate::ai::AiSettings;
use crate::model::{BigFileOptions, Category, DeleteMode, ScanOptions};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

// 新增扫描分类时递增，`load` 会把新分类补进旧配置，同时保留用户主动关闭的分类
// v3 加 delete_mode，v4 加 dynamic_glass，缺字段由 serde 默认值回落
const SCHEMA_VERSION: u32 = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub schema: u32,
    pub scan: ScanOptions,
    pub delete_mode: DeleteMode,
    /// 关闭后退回静态玻璃，空闲时不再重绘
    pub dynamic_glass: bool,
    pub ai: AiSettings,
    pub big: BigFileOptions,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            scan: ScanOptions::default(),
            delete_mode: DeleteMode::RecycleBin,
            dynamic_glass: true,
            ai: AiSettings::default(),
            big: BigFileOptions::default(),
        }
    }
}

pub fn data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("CleanPilot")
}

fn settings_path() -> PathBuf {
    data_dir().join("settings.json")
}

pub fn load() -> Settings {
    let path = settings_path();
    let Ok(bytes) = fs::read(path) else {
        return Settings::default();
    };
    let mut settings: Settings = serde_json::from_slice(&bytes).unwrap_or_default();
    if settings.schema < SCHEMA_VERSION {
        // 只有 v1 升级才补新分类，否则会把用户主动关闭的分类又打开
        if settings.schema < 2 {
            for category in [
                Category::SystemJunk,
                Category::Backups,
                Category::DownloadJunk,
            ] {
                if !settings.scan.enabled_categories.contains(&category) {
                    settings.scan.enabled_categories.push(category);
                }
            }
        }
        settings.schema = SCHEMA_VERSION;
        // 迁移只发生一次；写失败不影响本次扫描。
        let _ = save(&settings);
    }
    settings
}

pub fn save(settings: &Settings) -> Result<()> {
    let dir = data_dir();
    fs::create_dir_all(&dir).with_context(|| format!("无法创建配置目录 {}", dir.display()))?;
    let path = settings_path();
    let temporary = dir.join("settings.json.tmp");
    let bytes = serde_json::to_vec_pretty(settings)?;
    fs::write(&temporary, bytes).context("无法写入配置")?;
    fs::rename(temporary, &path).context("无法保存配置")?;
    Ok(())
}

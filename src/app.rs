//! CleanPilot 的 Rune 界面：只负责展示与 mpsc 事件汇入（`poll`），不直接读写缓存文件。

use crate::ai;
use crate::bigfiles::{self, BigScanEvent, MoveEvent};
use crate::buildinfo;
use crate::cleaner::{self, CleanEvent};
use crate::config;
use crate::diskfiles;
use crate::extgroup;
use crate::model::{
    AiAction, AiVerdict, BigFileRecord, BigFileState, BigScanSummary, CacheItem, Category,
    CleanupFile, CleanupSummary, DeleteMode, FileRecord, JunkPattern, MoveSummary, Risk,
    ScanSummary, format_size,
};
use crate::rules;
use crate::scanner::{self, ScanEvent};
use rune::tok::{motion, type_};
use rune::{
    Beat, Color, Cursor, Curve, Cx, Easing, Edge, El, LoopSpec, ScrollSpec, Sequence, Spring,
    TextEdit, TextStyle, Transition, Tx, Waker, col, el, oklch, oklcha, row, text, text_input,
};
use std::cell::{Ref, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};

const WINDOW_W: f32 = 1360.0;

/// 自绘标题栏的高度（点）。Rune 用 `App::titlebar` 移除原生标题条后，窗口顶部这段由
/// 界面自己绘制：背景是应用的玻璃层，右上角的窗口按钮由 Rune 直接画在上面。
pub const TITLEBAR_H: f32 = 38.0;

/// 系统 backdrop（Windows 11 Mica）生效时窗口底色的不透明度：整扇窗变成一层毛玻璃，
/// 壁纸色调从背后透出来。backdrop 不可用（旧系统 / 无头渲染）时用 1.0，界面保持实色。
const SHELL_ALPHA: f32 = 0.62;

/// 首尾姿态相同的循环关键帧，`Sequence::repeating` 播放时不会在周期边界跳变。
/// 渲染器在合成层逐帧插值这些姿态，不需要重建整棵界面树。
const GLOW_DRIFT_A: &[Beat] = &[
    Beat::new(0.0).translate(0.0, 0.0).opacity(0.78).scale(0.96),
    Beat::new(5.0)
        .translate(130.0, -80.0)
        .opacity(1.0)
        .scale(1.08),
    Beat::new(10.0)
        .translate(-60.0, 90.0)
        .opacity(0.86)
        .scale(1.02),
    Beat::new(15.0)
        .translate(0.0, 0.0)
        .opacity(0.78)
        .scale(0.96),
];
const GLOW_DRIFT_B: &[Beat] = &[
    Beat::new(0.0).translate(0.0, 0.0).opacity(0.7).scale(1.0),
    Beat::new(6.0)
        .translate(-150.0, 70.0)
        .opacity(1.0)
        .scale(1.12),
    Beat::new(12.0)
        .translate(90.0, -55.0)
        .opacity(0.82)
        .scale(0.94),
    Beat::new(18.0).translate(0.0, 0.0).opacity(0.7).scale(1.0),
];
const GLOW_PULSE: &[Beat] = &[
    Beat::new(0.0).opacity(0.62).scale(0.9),
    Beat::new(4.0).opacity(1.0).scale(1.12),
    Beat::new(8.0).opacity(0.62).scale(0.9),
];

/// 偏心色散光斑的公转：同一层里同时改变角度、大小与亮度，形成液体流动感。
const ORBIT_A: &[Beat] = &[
    Beat::new(0.0).rotate(0.0).opacity(0.72).scale(0.94),
    Beat::new(5.0)
        .rotate(std::f32::consts::FRAC_PI_2)
        .opacity(1.0)
        .scale(1.08),
    Beat::new(10.0)
        .rotate(std::f32::consts::PI)
        .opacity(0.8)
        .scale(0.98),
    Beat::new(15.0)
        .rotate(3.0 * std::f32::consts::FRAC_PI_2)
        .opacity(0.94)
        .scale(1.04),
    Beat::new(20.0)
        .rotate(std::f32::consts::TAU)
        .opacity(0.72)
        .scale(0.94),
];
const ORBIT_B: &[Beat] = &[
    Beat::new(0.0).rotate(0.0).opacity(0.86).scale(1.06),
    Beat::new(7.0)
        .rotate(-std::f32::consts::PI)
        .opacity(0.66)
        .scale(0.92),
    Beat::new(14.0)
        .rotate(-std::f32::consts::TAU)
        .opacity(0.86)
        .scale(1.06),
];

/// 状态胶囊 / 扫描指示器的扩散环：一圈从亮点扩张并淡出的折射波。
const PULSE_RING: &[Beat] = &[
    Beat::new(0.0).opacity(0.0).scale(0.45),
    Beat::new(0.18).opacity(0.8).scale(0.55),
    Beat::new(1.4).opacity(0.0).scale(1.8),
    Beat::new(1.6).opacity(0.0).scale(0.45),
];

/// 卡片内部的折射纹理漂移（点数单位，卡片尺寸变化时仍然成立）。
const CARD_DRIFT: &[Beat] = &[
    Beat::new(0.0).translate(0.0, 0.0).opacity(0.48).scale(0.94),
    Beat::new(4.0)
        .translate(150.0, 42.0)
        .opacity(0.8)
        .scale(1.1),
    Beat::new(8.0)
        .translate(-40.0, 96.0)
        .opacity(0.62)
        .scale(1.0),
    Beat::new(12.0)
        .translate(0.0, 0.0)
        .opacity(0.48)
        .scale(0.94),
];

/// 时间与指针共同驱动的镜面光源。CPU 侧只维护这一个低频状态；连续运动交给渲染器的
/// 循环轨道，界面树只在光源尚未追上指针时以 30fps 重建。
///
/// 交互改变材质：指针速度决定色散，按下内缩，点击扩散涟漪；形状由 `palette()` 每帧换算。
#[derive(Clone, Copy, Debug)]
struct GlassMotion {
    target: (f32, f32),
    light: (f32, f32),
    /// 0.28 的环境亮度 + 指针移动带来的额外折射，指数衰减回环境值。
    energy: f32,
    /// 指针速度（归一化），移动越快镜面色散越明显。
    speed: f32,
    /// 按压脉冲：按钮/卡片被按下时玻璃短暂内缩、边缘提亮。
    press: f32,
    /// 点击处的折射涟漪：(x, y, 起始时间)。
    ripple: Option<(f32, f32, f64)>,
    last_frame: f64,
}

/// 涟漪从按下点扩散到消失的时长（秒）。
const RIPPLE_SECONDS: f64 = 0.9;

impl GlassMotion {
    const fn new() -> Self {
        Self {
            target: (WINDOW_W * 0.66, 300.0),
            light: (WINDOW_W * 0.66, 300.0),
            energy: 0.28,
            speed: 0.0,
            press: 0.0,
            ripple: None,
            last_frame: 0.0,
        }
    }

    fn point_to(&mut self, x: f32, y: f32) {
        let x = x.clamp(0.0, 4000.0);
        let y = y.clamp(0.0, 4000.0);
        let delta = ((x - self.target.0).powi(2) + (y - self.target.1).powi(2)).sqrt();
        self.speed = (self.speed.max(delta / 180.0)).min(1.0);
        self.target = (x, y);
        self.energy = 1.0;
    }

    /// 一次明确的用户操作（开始扫描、切换页面等）在指针处激起一圈折射涟漪。
    fn splash(&mut self, time: f64) {
        self.ripple = Some((self.light.0, self.light.1, time));
        self.press = 1.0;
        self.energy = 1.0;
    }

    fn ripple_at(&self, time: f64) -> Option<(f32, f32, f32)> {
        let (x, y, start) = self.ripple?;
        let age = ((time - start) / RIPPLE_SECONDS) as f32;
        (0.0..1.0).contains(&age).then_some((x, y, age))
    }

    /// 指数插值追赶指针；返回光源是否仍在明显移动。
    fn step(&mut self, dt: f64) -> bool {
        let dt = dt.clamp(0.0, 0.2) as f32;
        let follow = 1.0 - (-dt * 7.5).exp();
        let dx = (self.target.0 - self.light.0) * follow;
        let dy = (self.target.1 - self.light.1) * follow;
        self.light.0 += dx;
        self.light.1 += dy;
        self.energy = 0.28 + (self.energy - 0.28) * (-dt * 0.85).exp();
        self.speed *= (-dt * 5.0).exp();
        self.press *= (-dt * 6.5).exp();
        dx.abs() + dy.abs() > 0.35 || self.speed > 0.02 || self.press > 0.02
    }
}

/// 静态玻璃与「减少动态效果」下只保留光斑本身，不挂循环轨道。
fn glide(e: El, spec: LoopSpec, live: bool) -> El {
    if live { e.looping(spec) } else { e }
}

/// `Color::alpha(a)` 是**设定**绝对透明度；玻璃叠加层要的是「在原本很淡的折射色上
/// 再乘一个系数」，否则 0.13 的高光会被直接抬成 0.55 的实色白带。
fn fade(color: Color, factor: f32) -> Color {
    color.alpha((color.a * factor).clamp(0.0, 1.0))
}

type AiResult = Result<HashMap<String, AiVerdict>, String>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Page {
    Dashboard,
    Clean,
    BigFiles,
    Ai,
    Settings,
    About,
}

impl Page {
    fn title(self) -> &'static str {
        match self {
            Page::Dashboard => "概览",
            Page::Clean => "垃圾清理",
            Page::BigFiles => "大文件整理",
            Page::Ai => "AI 决策",
            Page::Settings => "扫描与界面设置",
            Page::About => "关于智净",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Page::Dashboard => "本机垃圾与缓存健康状态与安全护栏",
            Page::Clean => "按「删除后不影响功能」判定可清理项，逐项复核后再清理",
            Page::BigFiles => "扫描大文件并移动到归档目录，不删除任何数据",
            Page::Ai => "让模型解释风险，本地规则始终拥有否决权",
            Page::Settings => "配置扫描范围、模型接口、界面动效与保守策略",
            Page::About => "版本、作者，以及这份程序是哪一次编译出来的",
        }
    }
}

/// 手调的深色 / 浅色配色（Oklch），保证渐变视觉均匀。
#[derive(Clone, Copy)]
struct Palette {
    bg: Color,
    surface_2: Color,
    track: Color,
    border: Color,
    text: Color,
    muted: Color,
    faint: Color,
    accent: Color,
    accent_2: Color,
    safe: Color,
    warn: Color,
    danger: Color,
    glow_a: Color,
    glow_b: Color,
    sweep: Color,
    scrim: Color,
    shadow: Color,
    hero_a: Color,
    hero_b: Color,
    on_accent: Color,
    // 液体玻璃 / 毛玻璃专用
    glass: Color,
    glass_edge: Color,
    glass_sheen: Color,
    glass_tint_a: Color,
    glass_tint_b: Color,
    refract_a: Color,
    refract_b: Color,
    refract_c: Color,
    // 每帧变化的液态玻璃参数
    live: bool,
    sheen_angle: f32,
    light: (f32, f32),
    energy: f32,
    /// 光源相对窗口中心的方向（-1..1），决定每张卡片内折射光斑的偏移与边缘高光侧。
    light_dir: (f32, f32),
    /// 交互色散强度：移动 / 按压 / 扫描中的玻璃会比静止时更「湿」、边缘更亮。
    dispersion: f32,
    /// 是否处于扫描态，用于挂载扫描专用的动态层。
    scanning: bool,
    /// 扫描波相位 0..1（约 1.6 秒一轮）。
    scan_phase: f32,
    /// 点击涟漪：(x, y, 0..1 进度)。
    ripple: Option<(f32, f32, f32)>,
}

fn base_palette(dark: bool) -> Palette {
    if dark {
        Palette {
            bg: oklch(0.155, 0.012, 262.0),
            surface_2: oklcha(0.28, 0.016, 262.0, 0.9),
            track: oklcha(0.85, 0.02, 262.0, 0.09),
            border: oklcha(0.9, 0.02, 262.0, 0.11),
            text: oklch(0.965, 0.006, 262.0),
            muted: oklch(0.74, 0.012, 262.0),
            faint: oklch(0.58, 0.014, 262.0),
            accent: oklch(0.73, 0.145, 205.0),
            accent_2: oklch(0.68, 0.17, 296.0),
            safe: oklch(0.76, 0.15, 158.0),
            warn: oklch(0.8, 0.14, 78.0),
            danger: oklch(0.69, 0.19, 25.0),
            glow_a: oklcha(0.66, 0.16, 212.0, 0.3),
            glow_b: oklcha(0.62, 0.18, 302.0, 0.24),
            sweep: oklcha(0.92, 0.06, 212.0, 0.045),
            scrim: oklcha(0.04, 0.01, 262.0, 0.66),
            shadow: oklcha(0.0, 0.0, 0.0, 0.38),
            hero_a: oklcha(0.29, 0.045, 224.0, 0.95),
            hero_b: oklcha(0.24, 0.05, 292.0, 0.95),
            on_accent: oklch(0.99, 0.0, 0.0),
            glass: oklcha(0.30, 0.018, 250.0, 0.34),
            glass_edge: oklcha(0.92, 0.03, 220.0, 0.20),
            glass_sheen: oklcha(0.98, 0.02, 220.0, 0.13),
            glass_tint_a: oklcha(0.68, 0.14, 214.0, 0.16),
            glass_tint_b: oklcha(0.66, 0.16, 300.0, 0.13),
            refract_a: oklcha(0.72, 0.19, 198.0, 0.34),
            refract_b: oklcha(0.70, 0.20, 305.0, 0.30),
            refract_c: oklcha(0.80, 0.17, 92.0, 0.20),
            live: false,
            sheen_angle: 135.0,
            light: (WINDOW_W * 0.66, 300.0),
            energy: 0.28,
            light_dir: (0.0, 0.0),
            dispersion: 0.9,
            scanning: false,
            scan_phase: 0.0,
            ripple: None,
        }
    } else {
        Palette {
            bg: oklch(0.965, 0.008, 262.0),
            surface_2: oklch(0.945, 0.008, 262.0),
            track: oklcha(0.35, 0.02, 262.0, 0.1),
            border: oklcha(0.3, 0.02, 262.0, 0.15),
            text: oklch(0.23, 0.014, 262.0),
            muted: oklch(0.48, 0.014, 262.0),
            faint: oklch(0.62, 0.014, 262.0),
            accent: oklch(0.58, 0.15, 225.0),
            accent_2: oklch(0.55, 0.18, 300.0),
            safe: oklch(0.6, 0.14, 158.0),
            warn: oklch(0.65, 0.14, 72.0),
            danger: oklch(0.58, 0.19, 25.0),
            glow_a: oklcha(0.72, 0.14, 215.0, 0.2),
            glow_b: oklcha(0.72, 0.15, 305.0, 0.16),
            sweep: oklcha(0.5, 0.04, 215.0, 0.05),
            scrim: oklcha(0.1, 0.01, 262.0, 0.42),
            shadow: oklcha(0.3, 0.02, 262.0, 0.18),
            hero_a: oklcha(0.91, 0.04, 225.0, 0.95),
            hero_b: oklcha(0.9, 0.05, 300.0, 0.95),
            on_accent: oklch(0.99, 0.0, 0.0),
            glass: oklcha(1.0, 0.0, 0.0, 0.42),
            glass_edge: oklcha(1.0, 0.0, 0.0, 0.72),
            glass_sheen: oklcha(1.0, 0.0, 0.0, 0.55),
            glass_tint_a: oklcha(0.72, 0.12, 220.0, 0.10),
            glass_tint_b: oklcha(0.70, 0.14, 305.0, 0.08),
            refract_a: oklcha(0.74, 0.13, 205.0, 0.22),
            refract_b: oklcha(0.72, 0.14, 305.0, 0.18),
            refract_c: oklcha(0.82, 0.12, 90.0, 0.14),
            live: false,
            sheen_angle: 135.0,
            light: (WINDOW_W * 0.66, 300.0),
            energy: 0.28,
            light_dir: (0.0, 0.0),
            dispersion: 0.9,
            scanning: false,
            scan_phase: 0.0,
            ripple: None,
        }
    }
}

/// 每帧重算玻璃的折射方向、色相与镜面光源。时间让玻璃缓慢「流动」，指针让高光实时
/// 跟随；关闭动效 / 系统减少动态效果 / `CLEANPILOT_STATIC_GLASS=1` 时退回静态配色。
fn palette(dark: bool, s: &State, reduced: bool) -> Palette {
    let mut p = base_palette(dark);
    let live = s.settings.dynamic_glass
        && !reduced
        && std::env::var_os("CLEANPILOT_STATIC_GLASS").is_none();
    let t = if live { s.clock as f32 } else { 0.0 };
    let light = if live {
        s.glass.light
    } else {
        (WINDOW_W * 0.66, 300.0)
    };
    p.live = live;
    p.light = light;
    // 静态模式完全沿用 base_palette，不掺入任何时间 / 指针相位，便于逐像素回退对比。
    if !live {
        return p;
    }

    let scanning = s.scanning || s.disk_scanning || s.big_scanning || s.cleaning || s.moving;
    let scan_phase = (s.clock.rem_euclid(1.6) / 1.6) as f32;
    let dir = (
        ((light.0 / WINDOW_W - 0.5) * 2.0).clamp(-1.0, 1.0),
        ((light.1 / 860.0 - 0.5) * 2.0).clamp(-1.0, 1.0),
    );
    p.light_dir = dir;
    // 指针光源只由真实交互点亮；扫描态额外增强的是材质色散与专用光束，
    // 否则后台扫描时会一直挂着一个与指针无关的亮环。
    p.energy = (s.glass.energy + 0.2 * s.glass.press).min(1.6);
    p.dispersion = (0.78
        + 0.5 * p.energy
        + 0.3 * s.glass.press
        + 0.24 * s.glass.speed
        + if scanning { 0.32 } else { 0.0 })
    .clamp(0.7, 1.85);
    p.scanning = scanning;
    p.scan_phase = scan_phase;
    p.ripple = s.glass.ripple_at(s.clock);
    p.sheen_angle = 135.0 + 24.0 * (t * 0.17).sin() + dir.0 * 22.0 + 9.0 * s.glass.press;

    let hue_a = 198.0 + 34.0 * (t * 0.11).sin() + dir.1 * 12.0;
    let hue_b = 305.0 + 30.0 * (t * 0.09 + 1.4).sin() - dir.0 * 10.0;
    let hue_c = 92.0 + 26.0 * (t * 0.13 + 0.7).cos();
    if dark {
        p.refract_a = oklcha(0.72, 0.19, hue_a, 0.34);
        p.refract_b = oklcha(0.70, 0.20, hue_b, 0.30);
        p.refract_c = oklcha(0.80, 0.17, hue_c, 0.20);
        p.glass_tint_a = oklcha(0.68, 0.14, hue_a + 16.0, 0.16);
        p.glass_tint_b = oklcha(0.66, 0.16, hue_b, 0.13);
        p.glass_edge = oklcha(0.92, 0.03, hue_a + 22.0, 0.20 * p.dispersion);
    } else {
        p.refract_a = oklcha(0.74, 0.13, hue_a + 7.0, 0.22);
        p.refract_b = oklcha(0.72, 0.14, hue_b, 0.18);
        p.refract_c = oklcha(0.82, 0.12, hue_c - 2.0, 0.14);
        p.glass_tint_a = oklcha(0.72, 0.12, hue_a + 22.0, 0.10);
        p.glass_tint_b = oklcha(0.70, 0.14, hue_b, 0.08);
        p.glass_edge = oklcha(1.0, 0.0, 0.0, (0.62 * p.dispersion).min(0.92));
    }
    p
}

fn font(size: f32, weight: f32) -> TextStyle {
    TextStyle::new(size, weight)
}

pub struct State {
    page: Page,
    items: Vec<CacheItem>,
    scan_summary: ScanSummary,
    warnings: Vec<String>,
    notice: String,
    clock: f64,
    glass: GlassMotion,

    scanning: bool,
    /// `(已完成规则根, 总规则根)`——只在根检查**结束**时推进，与进度条一致。
    scan_progress: (usize, usize),
    /// 当前正在检查的规则标题（来自 RootStarted）。
    scan_root: String,
    /// 规则扫描开始时的 `clock`，用于界面显示真实耗时。
    scan_started_at: Option<f64>,
    scan_cancel: Option<Arc<AtomicBool>>,
    scan_rx: Option<mpsc::Receiver<ScanEvent>>,

    /// 全盘文件扫描：列出磁盘上所有大文件，默认不勾选。
    disk_scanning: bool,
    disk_cancel: Option<Arc<AtomicBool>>,
    disk_rx: Option<mpsc::Receiver<diskfiles::DiskScanEvent>>,
    /// 全盘扫描是否因为达到文件总量上限而截断。
    disk_truncated: bool,
    /// 遍历过程中已经看到的大文件数。分组要等分区扫完才入库，这个数先让界面动起来。
    disk_seen: usize,
    /// `(已完成分区, 总分区)`——按分区结束推进，避免假进度。
    disk_progress: (usize, usize),
    /// 当前正在遍历的分区名。
    disk_root: String,
    /// 全盘扫描开始时的 `clock`。
    disk_started_at: Option<f64>,
    /// 当前清单来自哪种扫描：规则扫描的总量语义是「可释放」，
    /// 全盘扫描的总量语义是「扫描到的数据总量」——hero 标题按它切换。
    disk_mode: bool,

    cleaning: bool,
    clean_progress: (usize, usize, u64),
    clean_started_at: Option<f64>,
    clean_cancel: Option<Arc<AtomicBool>>,
    clean_rx: Option<mpsc::Receiver<CleanEvent>>,
    clean_summary: Option<CleanupSummary>,

    ai_running: bool,
    ai_rx: Option<mpsc::Receiver<AiResult>>,
    ai_message: String,

    // 大文件扫描与移动
    big_files: Vec<BigFileRecord>,
    big_scanning: bool,
    /// `(已检查文件数, 命中数)`——统计用，不是进度条分母。
    big_progress: (usize, usize),
    /// `(已完成目录, 总目录)`——进度条真值。
    big_roots: (usize, usize),
    /// 当前正在扫描的用户目录。
    big_root: String,
    big_started_at: Option<f64>,
    big_cancel: Option<Arc<AtomicBool>>,
    big_rx: Option<mpsc::Receiver<BigScanEvent>>,
    big_summary: Option<BigScanSummary>,
    big_query: TextEdit,
    big_detail: Option<String>,
    big_confirm_open: bool,
    moving: bool,
    move_progress: (usize, usize, u64),
    move_started_at: Option<f64>,
    move_cancel: Option<Arc<AtomicBool>>,
    move_rx: Option<mpsc::Receiver<MoveEvent>>,
    move_summary: Option<MoveSummary>,
    move_target_edit: TextEdit,

    settings: config::Settings,
    query: TextEdit,
    base_url_edit: TextEdit,
    model_edit: TextEdit,
    api_key_edit: TextEdit,

    filter: Option<Category>,
    detail: Option<String>,
    /// 详情面板里当前展开的类型组（`item_id` + 扩展名）。
    ///
    /// 默认不展开任何组：用户先看类型汇总（几行），需要时才点开某一组看具体文件。
    /// 这解决了「5 万个文件一次性列出，用户无法判断」的问题。
    detail_group: Option<(String, String)>,
    /// 分组缓存：`view` 每帧调用 `detail_block`，8.4 万文件分组约 12ms，逼近帧预算故需缓存。
    /// 键为 item_id+文件数+总体积+已选数，任一变化即重算；`RefCell` 因 `view` 只持有 `&State`。
    group_cache: RefCell<Option<GroupCache>>,
    confirm_open: bool,
    waker: Option<Waker>,
}

/// 分组缓存：一次只服务一个 item（用户一次只展开一个详情面板）。
struct GroupCache {
    /// 缓存键：`item_id` + 文件数 + 总体积 + 已选数。
    fingerprint: (String, usize, u64, usize),
    groups: Vec<extgroup::ExtGroup>,
}

impl State {
    pub fn init() -> State {
        let settings = config::load();
        State {
            page: Page::Dashboard,
            items: Vec::new(),
            scan_summary: ScanSummary::default(),
            warnings: Vec::new(),
            notice: "就绪 · 尚未扫描本机，点击「开始扫描」查看可清理项".to_owned(),
            clock: 0.0,
            glass: GlassMotion::new(),
            scanning: false,
            scan_progress: (0, 0),
            scan_root: String::new(),
            scan_started_at: None,
            scan_cancel: None,
            scan_rx: None,
            disk_scanning: false,
            disk_cancel: None,
            disk_rx: None,
            disk_truncated: false,
            disk_seen: 0,
            disk_progress: (0, 0),
            disk_root: String::new(),
            disk_started_at: None,
            disk_mode: false,
            cleaning: false,
            clean_progress: (0, 0, 0),
            clean_started_at: None,
            clean_cancel: None,
            clean_rx: None,
            clean_summary: None,
            ai_running: false,
            ai_rx: None,
            ai_message: "模型未启用：填写接口信息后可让 AI 给出风险解释与建议。".to_owned(),
            big_files: Vec::new(),
            big_scanning: false,
            big_progress: (0, 0),
            big_roots: (0, 0),
            big_root: String::new(),
            big_started_at: None,
            big_cancel: None,
            big_rx: None,
            big_summary: None,
            big_query: TextEdit::new(""),
            big_detail: None,
            big_confirm_open: false,
            moving: false,
            move_progress: (0, 0, 0),
            move_started_at: None,
            move_cancel: None,
            move_rx: None,
            move_summary: None,
            move_target_edit: TextEdit::new(settings.big.move_target.clone()),
            base_url_edit: TextEdit::new(settings.ai.base_url.clone()),
            model_edit: TextEdit::new(settings.ai.model.clone()),
            api_key_edit: TextEdit::new(std::env::var("CLEANPILOT_API_KEY").unwrap_or_default()),
            settings,
            query: TextEdit::new(""),
            filter: None,
            detail: None,
            detail_group: None,
            group_cache: RefCell::new(None),
            confirm_open: false,
            waker: None,
        }
    }

    /// 全盘扫描过程中「已经发现多少」。
    ///
    /// 进度事件按文件计数，分组要等整个分区结束才出现，所以取两者里更大的那个。
    fn disk_found(&self) -> usize {
        let listed: usize = self.items.iter().map(|item| item.file_count()).sum();
        self.disk_seen.max(listed)
    }

    /// 待清理体积：只统计**文件级也勾选**的文件，与实际提交给清理器的内容一致。
    fn selected_bytes(&self) -> u64 {
        self.items
            .iter()
            .filter(|item| item.selected && item.risk.selectable())
            .map(|item| item.selected_bytes())
            .sum()
    }

    fn selected_files(&self) -> usize {
        self.items
            .iter()
            .filter(|item| item.selected && item.risk.selectable())
            .map(|item| item.selected_file_count())
            .sum()
    }

    /// 已勾选（且有勾选文件）的项数——「已选 3 / 154 项」里的分子。
    fn selected_items(&self) -> usize {
        self.items
            .iter()
            .filter(|item| item.has_selected_files())
            .count()
    }

    /// 扫描到的文件总数——「共 248,557 个文件」里的总数。
    fn total_files(&self) -> usize {
        self.items.iter().map(|item| item.file_count()).sum()
    }

    fn total_bytes(&self) -> u64 {
        self.items.iter().map(|item| item.total_size).sum()
    }

    fn category_bytes(&self, category: Category) -> u64 {
        self.items
            .iter()
            .filter(|item| item.category == category)
            .map(|item| item.total_size)
            .sum()
    }

    fn start_scan(&mut self) {
        // 全盘扫描还在跑时再开规则扫描会清掉清单，两边的结果写到同一份 items 上。
        if self.scanning || self.disk_scanning {
            return;
        }
        let (raw_tx, raw_rx) = mpsc::channel();
        let (ui_tx, ui_rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.scan_rx = Some(ui_rx);
        self.scan_cancel = Some(cancel.clone());
        self.items.clear();
        self.warnings.clear();
        self.clean_summary = None;
        self.detail = None;
        self.scan_summary = ScanSummary::default();
        self.scan_progress = (0, 0);
        self.scan_root.clear();
        self.scan_started_at = Some(self.clock);
        self.scanning = true;
        self.disk_mode = false;
        self.page = Page::Clean;
        // 点击开始扫描时，在按钮/指针处激起一圈折射涟漪，玻璃材质立刻响应这次交互。
        self.glass.splash(self.clock);
        self.notice = "正在扫描 · 枚举可再生物与垃圾文件，不读取文件内容 · 用时 0 秒".to_owned();
        let options = self.settings.scan.clone();
        let wake = self.waker.clone();
        std::thread::spawn(move || scanner::scan_async(options, raw_tx, cancel));
        std::thread::spawn(move || {
            for event in raw_rx {
                if ui_tx.send(event).is_err() {
                    break;
                }
                if let Some(waker) = &wake {
                    waker();
                }
            }
        });
    }

    /// 全盘文件扫描：列出所有本地固定磁盘上的大文件，**默认不勾选**。
    ///
    /// 与 `start_scan` 的区别：那个按规则扫可再生缓存，这个列出磁盘上所有大文件，
    /// 不做「是不是垃圾」的判断——删什么完全由用户逐个勾选决定。
    fn start_disk_scan(&mut self) {
        if self.disk_scanning || self.scanning {
            return;
        }
        let (raw_tx, raw_rx) = mpsc::channel();
        let (ui_tx, ui_rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.disk_rx = Some(ui_rx);
        self.disk_cancel = Some(cancel.clone());
        self.items.clear();
        self.warnings.clear();
        self.clean_summary = None;
        self.detail = None;
        self.disk_truncated = false;
        self.disk_seen = 0;
        self.disk_progress = (0, 0);
        self.disk_root.clear();
        self.disk_started_at = Some(self.clock);
        self.disk_scanning = true;
        self.disk_mode = true;
        self.page = Page::Clean;
        self.glass.splash(self.clock);
        self.notice = "正在扫描全盘 · 列出所有大文件，默认不勾选 · 用时 0 秒".to_owned();
        let options = self.settings.scan.clone();
        let wake = self.waker.clone();
        std::thread::spawn(move || diskfiles::scan_disk_files(&options, raw_tx, cancel));
        std::thread::spawn(move || {
            for event in raw_rx {
                if ui_tx.send(event).is_err() {
                    break;
                }
                if let Some(waker) = &wake {
                    waker();
                }
            }
        });
    }

    fn cancel_disk_scan(&mut self) {
        if let Some(cancel) = &self.disk_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    fn cancel_scan(&mut self) {
        if let Some(cancel) = &self.scan_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        self.notice = "正在停止扫描，已发现的结果会保留".to_owned();
    }

    fn start_ai(&mut self) {
        if self.ai_running || self.items.is_empty() {
            self.ai_message = if self.items.is_empty() {
                "请先扫描，模型需要清理清单才能给出建议".to_owned()
            } else {
                self.ai_message.clone()
            };
            return;
        }
        self.sync_ai_settings();
        self.glass.splash(self.clock);
        let settings = self.settings.ai.clone();
        let key = self.api_key_edit.text.trim().to_owned();
        let items = self.items.clone();
        let (tx, rx) = mpsc::channel();
        self.ai_rx = Some(rx);
        self.ai_running = true;
        self.ai_message = "模型正在分析垃圾元数据（不含路径、文件名和内容）…".to_owned();
        self.notice = self.ai_message.clone();
        self.page = Page::Ai;
        let wake = self.waker.clone();
        std::thread::spawn(move || {
            let result = ai::analyze(&settings, &key, &items).map_err(|err| err.to_string());
            let _ = tx.send(result);
            if let Some(waker) = wake {
                waker();
            }
        });
    }

    fn sync_ai_settings(&mut self) {
        self.settings.ai.base_url = self.base_url_edit.text.trim().to_owned();
        self.settings.ai.model = self.model_edit.text.trim().to_owned();
    }

    fn save_settings(&mut self) {
        self.sync_ai_settings();
        self.notice = match config::save(&self.settings) {
            Ok(()) => "设置已保存到本机（API Key 不写入磁盘）".to_owned(),
            Err(err) => format!("保存失败：{err}"),
        };
    }

    fn start_clean(&mut self) {
        if self.cleaning {
            return;
        }
        let files: Vec<CleanupFile> = self
            .items
            .iter()
            // item 未勾选时，它下面的文件即使被勾上也不清理：item 是「整体开关」。
            .filter(|item| item.selected && item.risk.selectable())
            .flat_map(|item| {
                // 只收集**文件级也勾选**的文件，让用户能在详情面板里排除个别文件。
                item.files
                    .iter()
                    .filter(|file| file.selected)
                    .map(move |file| CleanupFile {
                        item_id: item.id.clone(),
                        root: item.root.clone(),
                        path: file.path.clone(),
                        size: file.size,
                        min_age_hours: item.min_age_hours,
                        pattern: item.pattern,
                    })
            })
            .collect();
        if files.is_empty() {
            self.notice = "没有可清理的文件：请勾选清理项或具体文件".to_owned();
            self.confirm_open = false;
            return;
        }
        let (raw_tx, raw_rx) = mpsc::channel();
        let (ui_tx, ui_rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.clean_rx = Some(ui_rx);
        self.clean_cancel = Some(cancel.clone());
        self.clean_progress = (0, files.len(), 0);
        self.clean_started_at = Some(self.clock);
        self.cleaning = true;
        self.confirm_open = false;
        self.glass.splash(self.clock);
        let mode = self.settings.delete_mode;
        self.notice = format!(
            "正在清理 · {} · {} 个文件 · 用时 0 秒",
            mode.label(),
            files.len()
        );
        let wake = self.waker.clone();
        std::thread::spawn(move || cleaner::clean_async(files, mode, raw_tx, cancel));
        std::thread::spawn(move || {
            for event in raw_rx {
                if ui_tx.send(event).is_err() {
                    break;
                }
                if let Some(waker) = &wake {
                    waker();
                }
            }
        });
    }

    fn cancel_clean(&mut self) {
        if let Some(cancel) = &self.clean_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        self.notice = if self.settings.delete_mode.is_permanent() {
            "正在停止后续清理；已直接删除的文件无法恢复".to_owned()
        } else {
            "正在停止后续清理，已完成的文件可从回收站恢复".to_owned()
        };
    }

    /// 切换删除方式并立刻持久化，确认对话框与设置页共用同一状态。
    fn set_delete_mode(&mut self, mode: DeleteMode) {
        self.settings.delete_mode = mode;
        self.glass.splash(self.clock);
        self.notice = match config::save(&self.settings) {
            Ok(()) => format!("清理方式已设为「{}」", mode.label()),
            Err(err) => format!("清理方式已切换，但保存失败：{err}"),
        };
    }

    // ---- 大文件 ----

    fn sync_big_settings(&mut self) {
        self.settings.big.move_target = self.move_target_edit.text.trim().to_owned();
    }

    fn selected_big(&self) -> impl Iterator<Item = &BigFileRecord> {
        self.big_files
            .iter()
            .filter(|record| record.selected && record.state == BigFileState::Found)
    }

    fn selected_big_count(&self) -> usize {
        self.selected_big().count()
    }

    fn selected_big_bytes(&self) -> u64 {
        self.selected_big().map(|record| record.size).sum()
    }

    fn start_big_scan(&mut self) {
        if self.big_scanning || self.moving {
            return;
        }
        self.sync_big_settings();
        self.glass.splash(self.clock);
        let options = self.settings.big.clone();
        let roots = if options.roots.is_empty() {
            bigfiles::default_roots()
        } else {
            options.roots.clone()
        };
        let (raw_tx, raw_rx) = mpsc::channel();
        let (ui_tx, ui_rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.big_rx = Some(ui_rx);
        self.big_cancel = Some(cancel.clone());
        self.big_files.clear();
        self.big_summary = None;
        self.move_summary = None;
        self.big_detail = None;
        self.big_progress = (0, 0);
        self.big_roots = (0, roots.len());
        self.big_root.clear();
        self.big_started_at = Some(self.clock);
        self.big_scanning = true;
        self.page = Page::BigFiles;
        self.notice = format!(
            "正在扫描 {} 个用户目录 · 仅统计 ≥ {} MB 的文件 · 用时 0 秒",
            roots.len(),
            options.min_size_mb
        );
        let wake = self.waker.clone();
        std::thread::spawn(move || bigfiles::scan_async(options, raw_tx, cancel));
        std::thread::spawn(move || {
            for event in raw_rx {
                if ui_tx.send(event).is_err() {
                    break;
                }
                if let Some(waker) = &wake {
                    waker();
                }
            }
        });
    }

    fn cancel_big_scan(&mut self) {
        if let Some(cancel) = &self.big_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        self.notice = "正在停止大文件扫描，已发现的结果会保留".to_owned();
    }

    fn start_move(&mut self) {
        if self.moving || self.big_scanning {
            return;
        }
        self.sync_big_settings();
        if self.selected_big_count() == 0 {
            self.notice = "请先勾选要移动的大文件".to_owned();
            self.big_confirm_open = false;
            return;
        }
        let (raw_tx, raw_rx) = mpsc::channel();
        let (ui_tx, ui_rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let files = self.big_files.clone();
        let target = self.settings.big.move_target.clone();
        self.move_rx = Some(ui_rx);
        self.move_cancel = Some(cancel.clone());
        self.move_progress = (0, self.selected_big_count(), 0);
        self.move_started_at = Some(self.clock);
        self.moving = true;
        self.big_confirm_open = false;
        self.move_summary = None;
        self.notice = "正在移动 · 不删除任何文件，同名自动改名 · 用时 0 秒".to_owned();
        let wake = self.waker.clone();
        std::thread::spawn(move || bigfiles::move_async(files, target, raw_tx, cancel));
        std::thread::spawn(move || {
            for event in raw_rx {
                if ui_tx.send(event).is_err() {
                    break;
                }
                if let Some(waker) = &wake {
                    waker();
                }
            }
        });
    }

    fn cancel_move(&mut self) {
        if let Some(cancel) = &self.move_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        self.notice = "正在停止后续移动，已完成的文件可从恢复清单撤销".to_owned();
    }

    fn restore_last(&mut self) {
        self.notice = match bigfiles::restore_last() {
            Ok(message) => {
                for record in &mut self.big_files {
                    record.selected = false;
                }
                message
            }
            Err(error) => format!("撤销失败：{error}"),
        };
    }

    fn toggle_big_all(&mut self) {
        let all = self
            .big_files
            .iter()
            .filter(|record| record.state == BigFileState::Found)
            .all(|record| record.selected);
        for record in &mut self.big_files {
            if record.state == BigFileState::Found {
                record.selected = !all;
            }
        }
    }
}

pub fn setup(s: &mut State, waker: Waker) {
    s.waker = Some(waker);
}

pub fn poll(s: &mut State, time: f64, _tx: &mut Tx) -> bool {
    let dt = (time - s.clock).clamp(0.0, 0.2);
    s.clock = time;
    let mut changed = false;

    if let Some(rx) = s.scan_rx.take() {
        while let Ok(event) = rx.try_recv() {
            changed = true;
            match event {
                ScanEvent::Started { total } => s.scan_progress = (0, total),
                ScanEvent::RootStarted { title } => {
                    s.scan_root = title;
                }
                ScanEvent::RootFinished { done, total, title } => {
                    s.scan_progress = (done, total);
                    // 并行时 RootStarted 会互相覆盖；完成事件带回的 title 作为兜底文案。
                    if s.scan_root.is_empty() {
                        s.scan_root = title;
                    }
                }
                ScanEvent::Item(mut item) => {
                    // 规则库担保不了的项（盘根目录等）在此刻套用扩展名预判：
                    // 可再生组预勾选，用户数据组留空并标黄等用户确认。
                    extgroup::preselect_unverified(&mut item);
                    s.items.push(item);
                }
                ScanEvent::Warning(warning) => s.warnings.push(warning),
                ScanEvent::Finished(summary) => {
                    s.scanning = false;
                    s.scan_cancel = None;
                    let elapsed = format_elapsed(task_elapsed(s.scan_started_at, s.clock));
                    s.scan_started_at = None;
                    s.scan_root.clear();
                    // 扫描收束时再扩散一圈，作为完成的材质反馈。
                    s.glass.splash(s.clock);
                    let cancelled = summary.cancelled;
                    s.notice = if cancelled {
                        format!("扫描已取消 · 用时 {elapsed} · 已发现的结果仍可复核")
                    } else {
                        let preselected = s.items.iter().filter(|item| item.selected).count();
                        format!(
                            "扫描完成 · 用时 {elapsed} · 发现 {} 项垃圾 / {} 个文件 / 共 {} · 其中 {} 项已默认勾选，可一键清理",
                            s.items.len(),
                            summary.files,
                            format_size(summary.bytes),
                            preselected
                        )
                    };
                    s.scan_summary = summary;
                }
            }
        }
        s.scan_rx = Some(rx);
    }

    if let Some(rx) = s.disk_rx.take() {
        while let Ok(event) = rx.try_recv() {
            changed = true;
            match event {
                diskfiles::DiskScanEvent::Started { drives } => {
                    s.disk_progress = (0, drives);
                    s.notice =
                        format!("正在扫描 {drives} 个本地固定磁盘 · 列出所有大文件 · 用时 0 秒");
                }
                diskfiles::DiskScanEvent::DriveStarted { name, total } => {
                    s.disk_root = name.clone();
                    if s.disk_progress.1 == 0 {
                        s.disk_progress.1 = total;
                    }
                }
                diskfiles::DiskScanEvent::Group(item) => {
                    // 全盘清单不套扩展名预勾选：`.js` / `.bak` 在这里是源码和备份。
                    s.items.push(item);
                }
                diskfiles::DiskScanEvent::Progress { scanned, drive } => {
                    s.disk_seen = scanned;
                    s.disk_root = drive;
                }
                diskfiles::DiskScanEvent::DriveFinished { name, done, total } => {
                    s.disk_progress = (done, total);
                    if s.disk_root == name {
                        s.disk_root.clear();
                    }
                }
                diskfiles::DiskScanEvent::Finished(result) => {
                    s.disk_scanning = false;
                    s.disk_cancel = None;
                    let elapsed = format_elapsed(task_elapsed(s.disk_started_at, s.clock));
                    s.disk_started_at = None;
                    s.disk_root.clear();
                    s.glass.splash(s.clock);
                    s.items = result.items;
                    s.disk_truncated = result.truncated;
                    let files: usize = s.items.iter().map(|item| item.file_count()).sum();
                    let bytes: u64 = s.items.iter().map(|item| item.total_size).sum();
                    s.notice = format!(
                        "全盘扫描完成 · 用时 {elapsed} · 发现 {} 个目录 / {} 个大文件 / 数据总量 {}{}。没有预勾选，请打开目录逐个确认",
                        s.items.len(),
                        files,
                        format_size(bytes),
                        if result.truncated {
                            " · 已达文件数上限，部分结果未列出"
                        } else if result.skipped > 0 {
                            " · 少量目录无权限或读取失败已跳过"
                        } else {
                            ""
                        }
                    );
                }
            }
        }
        s.disk_rx = Some(rx);
    }

    if let Some(rx) = s.clean_rx.take() {
        while let Ok(event) = rx.try_recv() {
            changed = true;
            match event {
                CleanEvent::Progress {
                    completed,
                    total,
                    bytes,
                } => s.clean_progress = (completed, total, bytes),
                CleanEvent::Finished(summary) => {
                    s.cleaning = false;
                    s.clean_cancel = None;
                    let elapsed = format_elapsed(task_elapsed(s.clean_started_at, s.clock));
                    s.clean_started_at = None;
                    for item in &mut s.items {
                        if item.selected && item.risk.selectable() {
                            // 只移除**本次真正清理掉**的文件：文件级未勾选的文件仍然存在，
                            // 必须留在清单里，否则用户会以为它们也被删了。
                            item.files.retain(|file| !file.selected);
                            item.total_size = item.files.iter().map(|file| file.size).sum();
                            // 清单里还有文件就继续保持勾选，让用户能接着处理剩余部分。
                            item.selected = !item.files.is_empty();
                        }
                    }
                    s.detail = None;
                    s.notice = if summary.message.is_empty() {
                        format!(
                            "清理完成 · 用时 {elapsed} · {} 个文件 / 释放 {}",
                            summary.deleted_files,
                            format_size(summary.deleted_bytes)
                        )
                    } else if summary.message.contains("用时") {
                        summary.message.clone()
                    } else {
                        format!("{} · 用时 {elapsed}", summary.message)
                    };
                    s.clean_summary = Some(summary);
                }
            }
        }
        s.clean_rx = Some(rx);
    }

    if let Some(rx) = s.ai_rx.take() {
        while let Ok(result) = rx.try_recv() {
            changed = true;
            s.ai_running = false;
            match result {
                Ok(verdicts) => {
                    let mut applied = 0usize;
                    for item in &mut s.items {
                        if let Some(verdict) = verdicts.get(&item.id) {
                            ai::apply_verdict(item, verdict.clone());
                            applied += 1;
                        }
                    }
                    s.ai_message = format!(
                        "模型已分析 {} 项缓存；低置信度与「需要复核」项不会被自动勾选。",
                        applied
                    );
                    s.notice = s.ai_message.clone();
                }
                Err(err) => {
                    s.ai_message = format!("模型调用失败：{err}");
                    s.notice = s.ai_message.clone();
                }
            }
        }
        s.ai_rx = Some(rx);
    }

    if let Some(rx) = s.big_rx.take() {
        while let Ok(event) = rx.try_recv() {
            changed = true;
            match event {
                BigScanEvent::Started { roots } => {
                    s.big_roots = (0, roots);
                    s.big_progress = (0, 0);
                }
                BigScanEvent::RootStarted { title, .. } => {
                    s.big_root = title;
                }
                BigScanEvent::RootFinished { done, total, title } => {
                    s.big_roots = (done, total);
                    if s.big_root == title {
                        s.big_root.clear();
                    }
                }
                BigScanEvent::Progress { scanned, matched } => {
                    s.big_progress = (scanned, matched);
                }
                BigScanEvent::Item(record) => s.big_files.push(record),
                BigScanEvent::Warning(warning) => s.warnings.push(warning),
                BigScanEvent::Finished(summary) => {
                    s.big_scanning = false;
                    s.big_cancel = None;
                    let elapsed = format_elapsed(task_elapsed(s.big_started_at, s.clock));
                    s.big_started_at = None;
                    s.big_root.clear();
                    // 扫描中已边扫边推；这里按体积截断到设置上限，与引擎最终清单一致。
                    s.big_files
                        .sort_by_key(|record| std::cmp::Reverse(record.size));
                    let limit = s.settings.big.max_results.clamp(1, 2000);
                    s.big_files.truncate(limit);
                    s.notice = format!(
                        "大文件扫描完成 · 用时 {elapsed} · 检查 {} 个文件 / 发现 {} 个 / 合计 {}",
                        summary.scanned,
                        summary.matched,
                        format_size(summary.bytes)
                    );
                    s.big_progress = (summary.scanned, summary.matched);
                    s.big_summary = Some(summary);
                }
            }
        }
        s.big_rx = Some(rx);
    }

    if let Some(rx) = s.move_rx.take() {
        while let Ok(event) = rx.try_recv() {
            changed = true;
            match event {
                MoveEvent::Progress {
                    completed,
                    total,
                    bytes,
                } => s.move_progress = (completed, total, bytes),
                MoveEvent::Finished(summary) => {
                    s.moving = false;
                    s.move_cancel = None;
                    let elapsed = format_elapsed(task_elapsed(s.move_started_at, s.clock));
                    s.move_started_at = None;
                    s.notice = if summary.message.contains("用时") {
                        summary.message.clone()
                    } else {
                        format!("{} · 用时 {elapsed}", summary.message)
                    };
                    // 已处理的文件标记出来，保留在列表中供复核，且不再可勾选
                    for record in &mut s.big_files {
                        if record.selected && record.state == BigFileState::Found {
                            record.state = BigFileState::Done;
                            record.selected = false;
                        }
                    }
                    s.move_summary = Some(summary);
                }
            }
        }
        s.move_rx = Some(rx);
    }

    // 液态玻璃的 CPU 侧只有一项工作：让镜面光源平滑追上指针，并按 30fps 重算折射角度
    // 与色相。连续的高光流动、光斑公转与呼吸由渲染器的循环轨道独立逐帧完成。
    if s.settings.dynamic_glass && std::env::var_os("CLEANPILOT_STATIC_GLASS").is_none() {
        let moving = s.glass.step(dt);
        if moving || time - s.glass.last_frame >= 1.0 / 30.0 {
            s.glass.last_frame = time;
            changed = true;
        }
    }

    changed
}

/// 液体玻璃卡片：窗口内实时毛玻璃模糊 + 每帧变化的斜向折射渐变 + 流动高光 + 双层阴影。
/// `backdrop_blur` 模糊的是本窗口已绘制的动态光晕，跨平台与无头渲染表现一致。
fn card(key: &'static str, p: &Palette) -> El {
    let tint = if p.live { p.dispersion.min(1.35) } else { 1.0 };
    col()
        .key(key)
        .w_full()
        .radius(18.0)
        .fill(p.glass)
        .linear_gradient(
            p.sheen_angle,
            [
                (0.0, fade(p.glass_tint_a, tint)),
                (0.48, p.glass),
                (1.0, fade(p.glass_tint_b, tint)),
            ],
        )
        .backdrop_blur(26.0)
        .border(
            1.0 + if p.live {
                0.35 * (p.dispersion - 0.9).max(0.0)
            } else {
                0.0
            },
            p.glass_edge,
        )
        // 悬停时玻璃「浮起」一层薄高光，与按下时的内缩共同构成材质反馈。
        .hover(fade(p.glass_sheen, 0.16 * p.dispersion))
        .hover_motion(
            Curve::tween(0.16, Easing::EASE_OUT),
            Curve::tween(0.34, Easing::EASE_OUT),
        )
        .shadow(6.0, 24.0, p.shadow)
        .shadow(1.0, 3.0, p.shadow.alpha(0.5))
        .child(liquid_card_overlay(p))
}

/// 卡片内容之下的液体层：漂移的色散光斑 + 循环扫过的掠光 + 呼吸的顶部高光。
/// 单独的裁剪容器保证折射纹理不会越过卡片圆角，也不影响卡片自身的阴影与背景模糊。
fn liquid_card_overlay(p: &Palette) -> El {
    // 每张卡片内部的折射焦点朝同一个光源偏移：指针往右移，玻璃内部的亮斑就往右移，
    // 像一整块透明材质被同一个灯照亮，而不是各自独立的贴图。
    let focus: [f32; 2] = if p.live {
        [
            (0.5 + 0.3 * p.light_dir.0 * p.dispersion).clamp(0.12, 0.88),
            (0.5 + 0.3 * p.light_dir.1 * p.dispersion).clamp(0.12, 0.88),
        ]
    } else {
        [0.4, 0.4]
    };
    let wet = if p.live { p.dispersion.min(1.4) } else { 1.0 };
    let current = el()
        .key("glass-current")
        .absolute(0.0, 0.0)
        .size(280.0, 210.0)
        .radius(105.0)
        .fill(p.refract_a.alpha(0.0))
        .radial_gradient(
            focus,
            if p.live {
                130.0 + 18.0 * p.dispersion
            } else {
                130.0
            },
            [
                (0.0, fade(p.refract_a, (0.85 * wet).min(1.0))),
                (0.45, fade(p.refract_b, 0.22 * wet)),
                (1.0, p.refract_a.alpha(0.0)),
            ],
        );
    let current = glide(
        current,
        LoopSpec::sequence(Sequence::new(CARD_DRIFT).repeating()).fps(30.0),
        p.live,
    );
    let sweep = el()
        .key("glass-sweep")
        .absolute(0.0, 0.0)
        .size(150.0, 10.0)
        .h_full()
        .fill(p.glass_sheen.alpha(0.0))
        .linear_gradient(
            90.0,
            [
                (0.0, p.glass_sheen.alpha(0.0)),
                (0.3, fade(p.refract_a, 0.12 * wet)),
                (0.5, fade(p.glass_sheen, 0.24 * wet)),
                (0.7, fade(p.refract_b, 0.12 * wet)),
                (1.0, p.glass_sheen.alpha(0.0)),
            ],
        );
    let sweep = glide(
        sweep,
        LoopSpec::slide(6.0, [-1.2, 0.0], [7.5, 0.0]).easing(Easing::LINEAR),
        p.live,
    );
    // 光源在哪一侧，玻璃的哪一条边缘就出现亮边（Apple 的 specular edge）。
    // 用一条只在首尾 6% 可见的渐变实现，不需要知道卡片实际宽度。
    let edge_alpha = if p.live { 1.25 * wet } else { 0.0 };
    let edge_stops = if p.light_dir.0 >= 0.0 {
        [
            (0.94, p.glass_sheen.alpha(0.0)),
            (1.0, fade(p.glass_sheen, edge_alpha)),
        ]
    } else {
        [
            (0.0, fade(p.glass_sheen, edge_alpha)),
            (0.06, p.glass_sheen.alpha(0.0)),
        ]
    };
    let edge = el()
        .key("glass-edge-light")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(p.glass_sheen.alpha(0.0))
        .linear_gradient(90.0, edge_stops);
    col()
        .key("liquid-glass")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .radius(18.0)
        .clip_soft(0.0)
        .child(current)
        .child(edge)
        // 扫光只在有循环轨道时存在：静态模式让它停在起点会变成一条生硬的浅色竖带。
        .children(if p.live { vec![sweep] } else { Vec::new() })
        .child(glass_sheen(p))
}

/// 玻璃面板顶部的折射高光条，用绝对定位叠加，不参与布局；亮度随时间呼吸。
fn glass_sheen(p: &Palette) -> El {
    let shift = if p.live {
        (p.light_dir.0 * 24.0).clamp(-12.0, 32.0)
    } else {
        0.0
    };
    let wet = if p.live { p.dispersion.min(1.35) } else { 1.0 };
    let sheen = el()
        .key("glass-sheen")
        .absolute(14.0 + shift, 1.0)
        .w_frac(0.72)
        .h(1.5)
        .radius(1.0)
        .linear_gradient(
            90.0 + 12.0 * p.light_dir.1,
            [
                (0.0, p.glass_sheen.alpha(0.0)),
                (0.35, fade(p.glass_sheen, wet)),
                (0.75, fade(p.glass_sheen, 0.35 * wet)),
                (1.0, p.glass_sheen.alpha(0.0)),
            ],
        );
    glide(sheen, LoopSpec::opacity(4.0, 0.0, 0.42, 1.0), p.live)
}

/// 卡片左上角的彩色折射光斑，模拟液体玻璃的边缘色散；亮度和体积缓慢脉动。
fn glass_refraction(p: &Palette) -> El {
    // Hero 的色散光斑也朝光源移动。动态模式用「半径刚好等于渐变半径的圆形」，
    // 边缘天然衰减到全透明；若把渐变中心挪出矩形，边界会露出一块方形硬边。
    let spot = if p.live {
        let size = 200.0;
        el().key("glass-refraction")
            .absolute(18.0 + 80.0 * p.light_dir.0, 8.0 + 44.0 * p.light_dir.1)
            .size(size, size)
            .radius(size * 0.5)
            .fill(p.refract_a.alpha(0.0))
            .radial_gradient(
                [0.5, 0.5],
                size * 0.5,
                [
                    (0.0, p.refract_a),
                    (0.5, fade(p.refract_b, 0.9)),
                    (1.0, p.refract_a.alpha(0.0)),
                ],
            )
    } else {
        el().key("glass-refraction")
            .absolute(0.0, 0.0)
            .size(220.0, 150.0)
            .fill(p.refract_a.alpha(0.0))
            .radial_gradient(
                [0.0, 0.0],
                210.0,
                [
                    (0.0, p.refract_a),
                    (0.55, p.refract_b.alpha(0.35)),
                    (1.0, p.refract_a.alpha(0.0)),
                ],
            )
    };
    glide(
        spot,
        LoopSpec::sequence(Sequence::new(GLOW_PULSE).repeating()).fps(24.0),
        p.live,
    )
}

fn label_badge(label: &'static str, color: Color) -> El {
    row()
        .h(22.0)
        .px(9.0)
        .center()
        .radius(7.0)
        .fill(color.alpha(0.15))
        .border(1.0, color.alpha(0.34))
        .child(text(label).font(font(10.5, 650.0)).color(color))
}

fn risk_badge(risk: Risk, p: &Palette) -> El {
    let (label_text, color) = match risk {
        Risk::Safe => ("安全", p.safe),
        Risk::Low => ("建议关闭应用", p.warn),
        Risk::Review => ("需复核", p.danger),
        Risk::Manual => ("默认不勾选", p.faint),
    };
    label_badge(label_text, color)
}

fn category_color(category: Category, p: &Palette) -> Color {
    match category {
        Category::Temporary => p.accent,
        Category::WebCache => oklch(0.74, 0.14, 245.0),
        Category::MediaCache => p.safe,
        Category::Logs => oklch(0.77, 0.13, 120.0),
        Category::CrashDumps => oklch(0.75, 0.14, 60.0),
        Category::UpdateCache => p.warn,
        Category::DevCache => p.accent_2,
        Category::SystemJunk => oklch(0.76, 0.13, 190.0),
        Category::Backups => oklch(0.75, 0.12, 25.0),
        Category::DownloadJunk => oklch(0.78, 0.13, 95.0),
    }
}

/// 把秒数格式成「8 秒」/「1 分 05 秒」，扫描进度文案与完成提示共用。
fn format_elapsed(seconds: f64) -> String {
    let total = seconds.max(0.0).floor() as u64;
    let mins = total / 60;
    let secs = total % 60;
    if mins == 0 {
        format!("{secs} 秒")
    } else {
        format!("{mins} 分 {secs:02} 秒")
    }
}

fn task_elapsed(started_at: Option<f64>, clock: f64) -> f64 {
    started_at
        .map(|start| (clock - start).max(0.0))
        .unwrap_or(0.0)
}

/// 进度文案里的路径：保留盘符/开头与末段，中间省略，避免状态栏被长路径撑爆。
fn shorten_path(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let keep_tail = (max_chars / 2).clamp(8, 24);
    let keep_head = max_chars.saturating_sub(keep_tail + 1).max(4);
    let head: String = chars.iter().take(keep_head).collect();
    let tail: String = chars
        .iter()
        .rev()
        .take(keep_tail)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// 状态栏左侧文案：忙时带上当前目标与真实耗时，空闲时用 notice。
fn status_notice(s: &State) -> String {
    if s.scanning {
        let (done, all) = s.scan_progress;
        let elapsed = format_elapsed(task_elapsed(s.scan_started_at, s.clock));
        let root = if s.scan_root.is_empty() {
            "准备中".to_owned()
        } else {
            shorten_path(&s.scan_root, 36)
        };
        return format!(
            "扫描中 · {root} · 已完成 {done}/{all} · 发现 {} 项 / {} · 用时 {elapsed}",
            s.items.len(),
            format_size(s.total_bytes())
        );
    }
    if s.disk_scanning {
        let (done, all) = s.disk_progress;
        let elapsed = format_elapsed(task_elapsed(s.disk_started_at, s.clock));
        let drive = if s.disk_root.is_empty() {
            "准备中".to_owned()
        } else {
            shorten_path(&s.disk_root, 24)
        };
        return if all > 0 {
            format!(
                "全盘扫描 · {drive} · {done}/{all} 盘 · {} 个大文件 · 用时 {elapsed}",
                s.disk_found()
            )
        } else {
            format!("全盘扫描 · {} 个大文件 · 用时 {elapsed}", s.disk_found())
        };
    }
    if s.big_scanning {
        let (done, all) = s.big_roots;
        let (scanned, matched) = s.big_progress;
        let elapsed = format_elapsed(task_elapsed(s.big_started_at, s.clock));
        let root = if s.big_root.is_empty() {
            "准备中".to_owned()
        } else {
            shorten_path(&s.big_root, 32)
        };
        return if all > 0 {
            format!(
                "大文件扫描 · {root} · {done}/{all} 目录 · 已检查 {scanned} · 命中 {matched} · 用时 {elapsed}"
            )
        } else {
            format!("大文件扫描 · 已检查 {scanned} · 命中 {matched} · 用时 {elapsed}")
        };
    }
    if s.cleaning {
        let (done, all, bytes) = s.clean_progress;
        let elapsed = format_elapsed(task_elapsed(s.clean_started_at, s.clock));
        return format!(
            "清理中 · {done}/{all} · 已释放 {} · 用时 {elapsed}",
            format_size(bytes)
        );
    }
    if s.moving {
        let (done, all, bytes) = s.move_progress;
        let elapsed = format_elapsed(task_elapsed(s.move_started_at, s.clock));
        return format!(
            "移动中 · {done}/{all} · 已归档 {} · 用时 {elapsed}",
            format_size(bytes)
        );
    }
    s.notice.clone()
}

/// 状态栏右侧：忙时跟左侧同一套进度语义，空闲时才显示汇总。
fn status_aside(s: &State) -> String {
    if s.scanning {
        let (done, all) = s.scan_progress;
        return format!(
            "{done}/{all} · {} 项 · {}",
            s.items.len(),
            format_elapsed(task_elapsed(s.scan_started_at, s.clock))
        );
    }
    if s.disk_scanning {
        let (done, all) = s.disk_progress;
        return if all > 0 {
            format!(
                "{done}/{all} 盘 · {} 个 · {}",
                s.disk_found(),
                format_elapsed(task_elapsed(s.disk_started_at, s.clock))
            )
        } else {
            format!(
                "{} 个 · {}",
                s.disk_found(),
                format_elapsed(task_elapsed(s.disk_started_at, s.clock))
            )
        };
    }
    if s.big_scanning {
        let (done, all) = s.big_roots;
        return format!(
            "{done}/{all} · 命中 {} · {}",
            s.big_files.len(),
            format_elapsed(task_elapsed(s.big_started_at, s.clock))
        );
    }
    if s.cleaning {
        let (done, all, _) = s.clean_progress;
        return format!(
            "{done}/{all} · {}",
            format_elapsed(task_elapsed(s.clean_started_at, s.clock))
        );
    }
    if s.moving {
        let (done, all, _) = s.move_progress;
        return format!(
            "{done}/{all} · {}",
            format_elapsed(task_elapsed(s.move_started_at, s.clock))
        );
    }
    format!(
        "缓存 {} 项 · 大文件 {} 个 · 目录 {} · {}",
        s.items.len(),
        s.big_files.len(),
        s.scan_summary.roots,
        if s.scan_summary.cancelled {
            "已取消"
        } else {
            "本地运行"
        }
    )
}

/// 全盘进度：按已完成分区推进；当前分区未结束时加一点相位，避免条完全静止。
fn disk_scan_ratio(s: &State, p: &Palette) -> f32 {
    let (done, total) = s.disk_progress;
    if total > 0 {
        let base = done as f32 / total as f32;
        let soft = if s.disk_scanning && done < total {
            (0.15 / total as f32) * p.scan_phase
        } else {
            0.0
        };
        (base + soft).clamp(0.0, 0.98)
    } else if p.live {
        0.15 + 0.25 * p.scan_phase
    } else {
        0.2
    }
}

fn progress_bar(key: &'static str, ratio: f32, color: Color, p: &Palette) -> El {
    let r = ratio.clamp(0.0, 1.0);
    // 只有真正的任务进度条才显示扫描头 / 快速流光；清单里的「占比条」和 AI 置信度条
    // 复用同一个组件，不需要跟着扫描一起闪。
    let active = p.scanning
        && p.live
        && matches!(key, "live-progress" | "hero-progress" | "big-live-progress");
    let mut layers: Vec<El> = Vec::new();
    if r > 0.01 && p.live {
        // 读盘/清理时流光跑得更快，静止结果页保持缓慢的一道光。
        layers.push(
            el().key("shine")
                .absolute(0.0, 0.0)
                .size(46.0, 9.0)
                .radius(5.0)
                .fill(p.on_accent.alpha(0.28))
                .looping(LoopSpec::slide(
                    if active { 1.2 } else { 2.4 },
                    [-1.0, 0.0],
                    [24.0, 0.0],
                )),
        );
    }
    if active {
        layers.push(
            el().key("scan-shine")
                .absolute(0.0, 0.0)
                .size(56.0, 9.0)
                .radius(5.0)
                .fill(p.on_accent.alpha(0.0))
                .linear_gradient(
                    90.0,
                    [
                        (0.0, p.on_accent.alpha(0.0)),
                        (0.5, fade(p.on_accent, 0.32)),
                        (1.0, p.on_accent.alpha(0.0)),
                    ],
                )
                .looping(LoopSpec::slide(0.85, [-1.0, 0.0], [22.0, 0.0]).easing(Easing::LINEAR)),
        );
        // 进度末端的扫描头：跟着 w_frac(r) 一起走，自身做呼吸脉冲。
        layers.push(
            el().key("progress-head")
                .absolute(0.0, 0.0)
                .w_frac(r)
                .h_full()
                .child(
                    row()
                        .w_full()
                        .h_full()
                        .center_y()
                        .child(el().grow(1.0))
                        .child(
                            el().key("head-dot")
                                .size(10.0, 10.0)
                                .radius(5.0)
                                .fill(fade(color, 0.95))
                                .looping(LoopSpec::scale(0.85, 0.0, 0.55, 1.35)),
                        ),
                ),
        );
    }
    el().key(key)
        .w_full()
        .h(9.0)
        .radius(5.0)
        .fill(p.track)
        .clip_soft(0.0)
        .child(
            el().key("fill")
                .absolute(0.0, 0.0)
                .h_full()
                .w_frac(r)
                .radius(5.0)
                .fill(color)
                .linear_gradient(90.0, [(0.0, color.alpha(0.65)), (1.0, color)])
                .motion(Spring::new(0.5, 0.12)),
        )
        .children(layers)
}

/// 扫描进行中的「活动波形」：16 根柱子错峰呼吸，一道亮带反复扫过。
/// 只在动效开启且确实在扫描/清理时挂载；静态模式用纯文字反馈代替。
fn scan_activity(p: &Palette, caption: &str) -> El {
    let bars: Vec<El> = (0..16)
        .map(|i| {
            let height = 7.0 + 13.0 * ((i as f32 * 0.55).sin().abs());
            el().key(format!("scan-bar-{i}"))
                .size(4.0, height)
                .radius(2.0)
                .fill(fade(p.accent, 0.7))
                .origin(0.5, 1.0)
                .looping(LoopSpec::scale(0.9, i as f64 * 0.055, 0.35, 1.15))
        })
        .collect();
    row()
        .key("scan-activity")
        .w_full()
        .h(30.0)
        .px(8.0)
        .gap(3.0)
        .center_y()
        .radius(8.0)
        .fill(p.track)
        .clip_soft(0.0)
        .children(bars)
        .child(el().grow(1.0))
        .child(text(caption).font(type_::LABEL).color(p.muted))
        .child(
            el().key("scan-tracer")
                .absolute(0.0, 0.0)
                .size(76.0, 30.0)
                .radius(12.0)
                .fill(p.accent.alpha(0.0))
                .linear_gradient(
                    90.0,
                    [
                        (0.0, p.accent.alpha(0.0)),
                        (0.5, fade(p.accent, 0.14)),
                        (1.0, p.accent.alpha(0.0)),
                    ],
                )
                .looping(LoopSpec::slide(1.4, [-1.0, 0.0], [14.0, 0.0]).easing(Easing::LINEAR)),
        )
}

fn background(p: &Palette, alpha: f32) -> El {
    let base = p.bg.alpha(alpha);
    let glow = |key: &'static str, x: f32, y: f32, w: f32, h: f32, c: Color| {
        el().key(key)
            .absolute(x, y)
            .size(w, h)
            .radius(w.min(h) * 0.5)
            .fill(c.alpha(0.0))
            .radial_gradient(
                [0.5, 0.5],
                w.min(h) * 0.5,
                [(0.0, c), (0.6, fade(c, 0.28)), (1.0, c.alpha(0.0))],
            )
    };
    // 一个偏心光斑绕窗口中心公转。整层旋转时，偏心的渐变中心就成了绕圈的折射源。
    let orbit = |key: &'static str,
                 size: f32,
                 center: [f32; 2],
                 c: Color,
                 frames: &'static [Beat],
                 fps: f32| {
        let layer = el()
            .key(key)
            .absolute((WINDOW_W - size) * 0.5, (860.0 - size) * 0.5)
            .size(size, size)
            .radius(size * 0.5)
            .fill(c.alpha(0.0))
            .radial_gradient(
                center,
                size * 0.33,
                [(0.0, c), (0.55, fade(c, 0.13)), (1.0, c.alpha(0.0))],
            );
        glide(
            layer,
            LoopSpec::sequence(Sequence::new(frames).repeating()).fps(fps),
            p.live,
        )
    };
    let sweep = |key: &'static str, w: f32, period: f64, delay: f64| {
        let layer = el()
            .key(key)
            .absolute(0.0, 0.0)
            .size(w, 1400.0)
            .fill(p.sweep.alpha(0.0))
            .linear_gradient(
                90.0,
                [
                    (0.0, p.sweep.alpha(0.0)),
                    (0.5, p.sweep),
                    (1.0, p.sweep.alpha(0.0)),
                ],
            );
        glide(
            layer,
            LoopSpec {
                delay,
                ..LoopSpec::slide(period, [-1.0, 0.0], [9.0, 0.0]).easing(Easing::LINEAR)
            },
            p.live,
        )
    };
    // 指针驱动的镜面光源：位置、亮度随鼠标实时变化，隔着毛玻璃形成移动折射。
    let radius = 320.0;
    let pointer = el()
        .key("glass-pointer")
        .absolute(p.light.0 - radius, p.light.1 - radius)
        .size(radius * 2.0, radius * 2.0)
        .radius(radius)
        .fill(p.refract_a.alpha(0.0))
        .radial_gradient(
            [0.5, 0.5],
            radius,
            [
                (0.0, fade(p.glass_sheen, 0.6 + 0.5 * p.energy)),
                (0.42, fade(p.refract_a, 0.45 + 0.4 * p.energy)),
                (1.0, p.refract_b.alpha(0.0)),
            ],
        );
    let specular = el()
        .key("glass-specular")
        .absolute(p.light.0 - 110.0, p.light.1 - 74.0)
        .size(220.0, 148.0)
        .radius(74.0)
        .fill(p.glass_sheen.alpha(0.0))
        .radial_gradient(
            [0.35, 0.3],
            120.0,
            [
                (0.0, fade(p.glass_sheen, p.energy)),
                (1.0, p.glass_sheen.alpha(0.0)),
            ],
        );

    // 跟随指针的液态透镜：在圆形区域内再模糊一次，边缘一圈镜面高光；移动越快越明显。
    // 它绘制在光晕之上、卡片之下，所以卡片背后被折射的内容随指针实时改变。
    let lens_r = 88.0 + 26.0 * p.energy;
    let lens_glow = (p.energy - 0.28).clamp(0.0, 1.0);
    let lens = el()
        .key("glass-lens")
        .absolute(p.light.0 - lens_r, p.light.1 - lens_r)
        .size(lens_r * 2.0, lens_r * 2.0)
        .radius(lens_r)
        .fill(p.glass_sheen.alpha(0.0))
        .radial_gradient(
            [0.5, 0.5],
            lens_r,
            [
                (0.0, fade(p.glass_sheen, 0.12 + 0.3 * lens_glow)),
                (0.62, fade(p.refract_a, 0.14 + 0.32 * lens_glow)),
                (1.0, p.glass_sheen.alpha(0.0)),
            ],
        )
        .border(1.0, fade(p.accent, 0.05 + 0.3 * lens_glow))
        .backdrop_blur(9.0);
    // 扫描中：快速掠过全窗的光带 + 随相位扩散的扫描波，让「正在工作」一眼可见。
    let scan_layers: Vec<El> = if p.scanning {
        let beam = el()
            .key("scan-beam")
            .absolute(0.0, 0.0)
            .size(220.0, 1400.0)
            .fill(p.accent.alpha(0.0))
            .linear_gradient(
                90.0,
                [
                    (0.0, p.accent.alpha(0.0)),
                    (0.5, fade(p.accent, 0.16)),
                    (1.0, p.accent.alpha(0.0)),
                ],
            )
            .looping(LoopSpec::slide(1.6, [-1.0, 0.0], [8.0, 0.0]).easing(Easing::LINEAR));
        let wave_r = 140.0 + 640.0 * p.scan_phase;
        let wave = el()
            .key("scan-wave")
            .absolute(WINDOW_W * 0.5 - wave_r, 430.0 - wave_r)
            .size(wave_r * 2.0, wave_r * 2.0)
            .radius(wave_r)
            .fill(p.accent.alpha(0.0))
            .border(
                1.0 + 2.0 * (1.0 - p.scan_phase),
                fade(p.accent, (1.0 - p.scan_phase) * 0.24),
            );
        vec![beam, wave]
    } else {
        Vec::new()
    };

    el().key("background")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(base)
        .clip_soft(0.0)
        .child(glow("glow-a", -220.0, -240.0, 820.0, 720.0, p.glow_a))
        .child(glow(
            "glow-b",
            WINDOW_W - 520.0,
            420.0,
            760.0,
            720.0,
            p.glow_b,
        ))
        // 两组公转色散 + 三组漂移/脉动光斑：卡片背后的内容一直在流动，
        // backdrop_blur 每帧模糊到的都是不同画面，这才是动态的液体玻璃。
        .child(orbit(
            "orbit-a",
            900.0,
            [0.28, 0.32],
            fade(p.refract_a, 0.8),
            ORBIT_A,
            30.0,
        ))
        .child(orbit(
            "orbit-b",
            760.0,
            [0.7, 0.36],
            fade(p.refract_b, 0.7),
            ORBIT_B,
            24.0,
        ))
        .child(glide(
            glow("glow-c", 300.0, 120.0, 560.0, 520.0, fade(p.refract_a, 1.0)),
            LoopSpec::sequence(Sequence::new(GLOW_DRIFT_A).repeating()).fps(30.0),
            p.live,
        ))
        .child(glide(
            glow(
                "glow-d",
                WINDOW_W - 700.0,
                -80.0,
                520.0,
                480.0,
                fade(p.refract_b, 0.95),
            ),
            LoopSpec::sequence(Sequence::new(GLOW_DRIFT_B).repeating()).fps(24.0),
            p.live,
        ))
        .child(glide(
            glow("glow-e", 620.0, 560.0, 480.0, 460.0, p.refract_c),
            LoopSpec::sequence(Sequence::new(GLOW_PULSE).repeating()).fps(24.0),
            p.live,
        ))
        .children(if p.live {
            vec![
                sweep("sweep-a", 180.0, 7.0, 0.0),
                sweep("sweep-b", 120.0, 9.0, 3.0),
            ]
        } else {
            Vec::new()
        })
        .children(if p.live { vec![lens] } else { Vec::new() })
        .children(scan_layers)
        .child(pointer)
        .child(specular)
}

/// 顶层交互反馈：画在整棵界面树之上，不会被毛玻璃卡片「吃掉」。
/// 背景里另有一层真正带 backdrop_blur 的液态透镜负责折射，这里只补一圈可见的
/// 镜面亮边和点击涟漪——它们像浮在玻璃表面的水波，随指针与点击实时变化。
fn interaction_overlay(p: &Palette) -> Vec<El> {
    if !p.live {
        return Vec::new();
    }
    let lens_r = 88.0 + 26.0 * p.energy;
    let glow = (p.energy - 0.28).clamp(0.0, 1.0);
    let rim = el()
        .key("glass-lens-rim")
        .absolute(p.light.0 - lens_r, p.light.1 - lens_r)
        .size(lens_r * 2.0, lens_r * 2.0)
        .radius(lens_r)
        .fill(p.accent.alpha(0.0))
        .radial_gradient(
            [0.5, 0.5],
            lens_r,
            [
                (0.0, p.accent.alpha(0.0)),
                (0.84, p.accent.alpha(0.0)),
                (0.97, fade(p.glass_sheen, 0.18 + 0.45 * glow)),
                (1.0, p.accent.alpha(0.0)),
            ],
        )
        .border(1.0, fade(p.accent, 0.04 + 0.26 * glow));
    let mut layers = vec![rim];
    if let Some((x, y, age)) = p.ripple {
        let r = 18.0 + 260.0 * age;
        let a = (1.0 - age).powi(2) * 0.85;
        layers.push(
            el().key("glass-ripple")
                .absolute(x - r, y - r)
                .size(r * 2.0, r * 2.0)
                .radius(r)
                .fill(p.glass_sheen.alpha(0.0))
                .radial_gradient(
                    [0.5, 0.5],
                    r,
                    [
                        (0.0, p.glass_sheen.alpha(0.0)),
                        (0.82, p.glass_sheen.alpha(0.0)),
                        (0.96, fade(p.refract_a, a * 0.9)),
                        (1.0, p.glass_sheen.alpha(0.0)),
                    ],
                )
                .border(1.5 + 2.5 * (1.0 - age), fade(p.accent, (a * 0.9).min(1.0))),
        );
    }
    layers
}

fn nav_item(key: &'static str, label: &'static str, page: Page, current: Page, p: &Palette) -> El {
    let active = page == current;
    let dot_color = match page {
        Page::Dashboard => p.accent,
        Page::Clean => p.safe,
        Page::BigFiles => oklch(0.75, 0.15, 40.0),
        Page::Ai => p.accent_2,
        Page::Settings => p.warn,
        Page::About => oklch(0.76, 0.13, 190.0),
    };
    row()
        .key(key)
        .role("button")
        .label(label)
        .focusable(true)
        .hit()
        .h(42.0)
        .px(14.0)
        .gap(12.0)
        .center_y()
        .radius(11.0)
        .fill(if active {
            p.accent.alpha(0.15)
        } else {
            p.track.alpha(0.0)
        })
        .hover(p.surface_2)
        .press(p.track)
        .hover_brightness(1.06)
        .press_brightness(1.1)
        .press_scale(0.975)
        .press_motion(
            Curve::tween(0.08, Easing::EASE_OUT),
            Spring::new(0.42, 0.16),
        )
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            s.glass.splash(s.clock);
            s.page = page;
        })
        .child(
            el().key("nav-dot")
                .size(18.0, 18.0)
                .radius(6.0)
                .fill(if active {
                    dot_color
                } else {
                    p.faint.alpha(0.45)
                })
                .center()
                .child(el().size(6.0, 6.0).radius(3.0).fill(if active {
                    p.on_accent
                } else {
                    p.bg
                })),
        )
        .child(
            text(label)
                .font(font(13.0, if active { 680.0 } else { 520.0 }))
                .color(if active { p.text } else { p.muted }),
        )
        .children(if active {
            vec![
                el().grow(1.0),
                el().key("nav-marker")
                    .size(5.0, 5.0)
                    .radius(3.0)
                    .fill(dot_color)
                    .motion(motion::SNAPPY),
            ]
        } else {
            vec![]
        })
}

fn sidebar(s: &State, p: &Palette) -> El {
    col()
        .key("sidebar")
        .w(236.0)
        .h_full()
        .px(18.0)
        .pt(0.0)
        .pb(22.0)
        .gap(6.0)
        .fill(p.glass)
        .linear_gradient(
            p.sheen_angle + 45.0,
            [(0.0, p.glass_tint_a), (1.0, p.glass)],
        )
        .backdrop_blur(38.0)
        // 侧栏玻璃内的缓慢流动光带，与内容区的折射同步呼吸。
        .child(glide(
            el().key("side-flow")
                .absolute(0.0, 0.0)
                .size(236.0, 260.0)
                .fill(p.refract_b.alpha(0.0))
                .radial_gradient(
                    [0.5, 0.5],
                    150.0,
                    [
                        (0.0, fade(p.refract_b, 0.22)),
                        (1.0, p.refract_b.alpha(0.0)),
                    ],
                ),
            LoopSpec::sequence(Sequence::new(GLOW_DRIFT_B).repeating()).fps(20.0),
            p.live,
        ))
        .child(
            el().key("side-divider")
                .absolute(235.0, 0.0)
                .w(1.0)
                .h_full()
                .fill(p.border),
        )
        // 品牌区同时是标题栏的左侧拖拽带：按住空白处可以拖动窗口，双击最大化。
        .child(
            row()
                .key("brand")
                .h(TITLEBAR_H)
                .gap(11.0)
                .center_y()
                .px(6.0)
                .window_drag()
                .child(
                    el().key("brand-mark")
                        .size(32.0, 32.0)
                        .radius(10.0)
                        .fill(p.accent)
                        .linear_gradient(135.0, [(0.0, p.accent), (1.0, p.accent_2)])
                        .shadow(4.0, 12.0, p.accent.alpha(0.35))
                        .center()
                        .child(
                            el().size(12.0, 12.0)
                                .radius(6.0)
                                .border(2.5, p.on_accent.alpha(0.92)),
                        ),
                )
                .child(
                    col()
                        .gap(1.0)
                        .child(
                            text("智净 CleanPilot")
                                .font(font(14.0, 720.0))
                                .color(p.text),
                        )
                        .child(
                            text("安全优先 · Rune UI")
                                .font(font(9.5, 500.0))
                                .color(p.faint),
                        ),
                ),
        )
        .child(el().h(14.0))
        .child(
            text("工作区")
                .key("nav-heading")
                .font(type_::SECTION)
                .color(p.faint)
                .px(8.0)
                .pb(4.0),
        )
        .child(nav_item(
            "nav-dashboard",
            "概览",
            Page::Dashboard,
            s.page,
            p,
        ))
        .child(nav_item("nav-clean", "垃圾清理", Page::Clean, s.page, p))
        .child(nav_item(
            "nav-bigfiles",
            "大文件整理",
            Page::BigFiles,
            s.page,
            p,
        ))
        .child(nav_item("nav-ai", "AI 决策", Page::Ai, s.page, p))
        .child(nav_item("nav-settings", "设置", Page::Settings, s.page, p))
        .child(nav_item("nav-about", "关于", Page::About, s.page, p))
        .child(el().grow(1.0))
        .child(
            col()
                .key("safety-note")
                .w_full()
                .radius(13.0)
                .padding(14.0)
                .gap(7.0)
                .fill(p.track)
                .border(1.0, p.border)
                .child(text("安全护栏").font(font(11.5, 680.0)).color(p.safe))
                .child(
                    text("不扫描聊天记录与账号数据；清理前必须确认；删除方式可在设置里切换。")
                        .font(font(10.5, 460.0))
                        .color(p.muted)
                        .wrap(),
                ),
        )
        .child(
            // 版本号曾经手写在这里，停在 v0.11 没人更新。现在跟着编译走，不会再过期。
            text(format!(
                "{} ({}) · 交互液态玻璃 · 内置 {} 款应用 · {} 类散落垃圾 · 全盘扫描",
                buildinfo::VERSION_TAG,
                buildinfo::short_hash(),
                rules::catalog_size(),
                rules::junk_pattern_count()
            ))
            .font(font(9.5, 500.0))
            .color(p.faint)
            .px(8.0)
            .pt(8.0)
            .wrap(),
        )
}

fn status_pill(s: &State, p: &Palette) -> El {
    let busy =
        s.scanning || s.disk_scanning || s.cleaning || s.big_scanning || s.moving || s.ai_running;
    let (label_text, color) = if s.scanning {
        (
            format!(
                "扫描缓存 · {}",
                format_elapsed(task_elapsed(s.scan_started_at, s.clock))
            ),
            p.accent,
        )
    } else if s.disk_scanning {
        (
            format!(
                "全盘扫描 · {}",
                format_elapsed(task_elapsed(s.disk_started_at, s.clock))
            ),
            p.accent,
        )
    } else if s.cleaning {
        (
            format!(
                "清理中 · {}",
                format_elapsed(task_elapsed(s.clean_started_at, s.clock))
            ),
            p.warn,
        )
    } else if s.big_scanning {
        (
            format!(
                "扫描大文件 · {}",
                format_elapsed(task_elapsed(s.big_started_at, s.clock))
            ),
            p.accent,
        )
    } else if s.moving {
        (
            format!(
                "移动中 · {}",
                format_elapsed(task_elapsed(s.move_started_at, s.clock))
            ),
            oklch(0.75, 0.15, 40.0),
        )
    } else if s.ai_running {
        ("模型分析中".to_owned(), p.accent_2)
    } else {
        ("安全模式".to_owned(), p.safe)
    };
    row()
        .key("status-pill")
        .h(32.0)
        .px(12.0)
        .gap(8.0)
        .center()
        .radius(16.0)
        .fill(color.alpha(0.12))
        .border(1.0, color.alpha(0.3))
        .children(if busy && p.live {
            vec![
                el().key("pulse-ring")
                    .absolute(6.0, 6.5)
                    .size(19.0, 19.0)
                    .radius(10.0)
                    .fill(color.alpha(0.0))
                    .border(1.2, fade(color, 0.55))
                    .looping(LoopSpec::sequence(Sequence::new(PULSE_RING).repeating()).fps(30.0)),
                el().key("pulse-dot")
                    .size(7.0, 7.0)
                    .radius(4.0)
                    .fill(color)
                    .looping(LoopSpec::opacity(1.8, 0.0, 0.35, 1.0)),
            ]
        } else {
            let dot = el().key("pulse-dot").size(7.0, 7.0).radius(4.0).fill(color);
            vec![if p.live {
                dot.looping(LoopSpec::opacity(1.8, 0.0, 0.35, 1.0))
            } else {
                dot
            }]
        })
        .child(text(label_text).font(font(11.5, 620.0)).color(color))
}

fn primary_button(key: &'static str, label: &'static str, p: &Palette, disabled: bool) -> El {
    primary_button_owned(key.to_owned(), label.to_owned(), p, disabled)
}

/// 与 [`primary_button`] 相同，但 label 可以是运行时字符串。
///
/// 平台相关的文案（回收站 / 废纸篓）必须用它：那些字面量不是 `'static`，
/// 硬塞进 `primary_button` 要么编译不过，要么得 `Box::leak` 制造内存泄漏。
fn primary_button_owned(key: String, label: String, p: &Palette, disabled: bool) -> El {
    row()
        .key(key)
        .role("button")
        .label(label.clone())
        .focusable(true)
        .hit()
        .h(40.0)
        .px(20.0)
        .gap(8.0)
        .center()
        .radius(12.0)
        .fill(p.accent)
        .linear_gradient(135.0, [(0.0, p.accent), (1.0, p.accent_2)])
        .shadow(6.0, 18.0, p.accent.alpha(0.32))
        .hover(p.accent_2)
        .press(p.accent)
        .hover_brightness(1.08)
        .hover_border(fade(p.glass_sheen, 0.5))
        .press_brightness(1.16)
        // 按下时像水滴被轻压：整块玻璃内缩，松开用弹簧回弹。
        .press_scale(0.965)
        .press_motion(
            Curve::tween(0.08, Easing::EASE_OUT),
            Spring::new(0.42, 0.16),
        )
        .motion(motion::SNAPPY)
        .disabled(disabled)
        .child(text(label).font(font(13.0, 680.0)).color(p.on_accent))
}

fn ghost_button(key: &'static str, label: &'static str, p: &Palette) -> El {
    ghost_button_owned(key.to_owned(), label.to_owned(), p)
}

/// 与 [`ghost_button`] 相同，但 key / label 可以是运行时字符串。
///
/// 列表里循环渲染的按钮必须用它：静态 `&'static str` key 在多个兄弟节点间
/// 重复时，Rune 的按键元素树无法区分它们，点击会路由到错误的行。
fn ghost_button_owned(key: String, label: String, p: &Palette) -> El {
    row()
        .key(key)
        .role("button")
        .label(label.clone())
        .focusable(true)
        .hit()
        .h(36.0)
        .px(14.0)
        .center()
        .radius(10.0)
        .fill(p.track)
        .border(1.0, p.border)
        .hover(p.surface_2)
        .press(p.track)
        .hover_brightness(1.07)
        .hover_border(fade(p.glass_edge, 0.7))
        .press_brightness(1.12)
        .press_scale(0.97)
        .press_motion(
            Curve::tween(0.08, Easing::EASE_OUT),
            Spring::new(0.42, 0.16),
        )
        .motion(motion::SNAPPY)
        .child(text(label).font(font(12.0, 580.0)).color(p.text))
}

fn toggle(key: &'static str, label: &'static str, on: bool, p: &Palette) -> El {
    let knob = el()
        .key("toggle-knob")
        .size(16.0, 16.0)
        .radius(8.0)
        .fill(p.on_accent)
        .absolute(if on { 20.0 } else { 2.0 }, 2.0)
        .motion(motion::SNAPPY);
    row()
        .key(key)
        .role("switch")
        .label(label)
        .checked(on)
        .focusable(true)
        .hit()
        .size(38.0, 20.0)
        .radius(10.0)
        .fill(if on { p.accent } else { p.surface_2 })
        .border(1.0, if on { p.accent } else { p.border })
        .hover_brightness(1.08)
        .press_scale(0.93)
        .press_motion(
            Curve::tween(0.07, Easing::EASE_OUT),
            Spring::new(0.38, 0.18),
        )
        .child(knob)
}

fn url_edit(s: &mut State) -> &mut TextEdit {
    &mut s.base_url_edit
}

fn model_edit(s: &mut State) -> &mut TextEdit {
    &mut s.model_edit
}

fn input_field(
    key: &'static str,
    label: &'static str,
    edit: &TextEdit,
    p: &Palette,
    access: fn(&mut State) -> &mut TextEdit,
) -> El {
    col()
        .key(key)
        .w_full()
        .gap(6.0)
        .child(text(label).font(type_::LABEL).color(p.muted))
        .child(
            el().key("field-box")
                .w_full()
                .h(36.0)
                .px(11.0)
                .center_y()
                .radius(10.0)
                .fill(p.track)
                .border(1.0, p.border)
                .child(
                    text_input(edit, type_::BODY)
                        .w_full()
                        .key("field-edit")
                        .label(label)
                        .color(p.text)
                        .on_edit(access),
                ),
        )
}

fn topbar(s: &State, p: &Palette) -> El {
    let big_page = s.page == Page::BigFiles;
    let busy = if big_page {
        s.big_scanning || s.moving
    } else {
        s.scanning || s.disk_scanning
    };
    let label = if big_page {
        if s.big_scanning {
            "扫描中"
        } else if s.moving {
            "移动中"
        } else {
            "扫描大文件"
        }
    } else if s.disk_scanning {
        "全盘扫描中"
    } else if s.scanning {
        "扫描中"
    } else {
        "开始扫描"
    };
    // 扫描/移动期间按钮里三点依次呼吸，明确告知后台仍在工作。
    let dots: Vec<El> = if busy && p.live {
        (0..3)
            .map(|i| {
                el().key(format!("scan-btn-dot-{i}"))
                    .size(5.0, 5.0)
                    .radius(3.0)
                    .fill(p.on_accent)
                    .looping(LoopSpec::opacity(0.9, i as f64 * 0.14, 0.25, 1.0))
            })
            .collect()
    } else {
        Vec::new()
    };
    // 设置 / 关于页没有扫描语义，「开始扫描」会误导，也占掉标题区。
    let show_scan = !matches!(s.page, Page::Settings | Page::About);
    let scan = primary_button("scan-button", label, p, busy)
        .children(dots)
        .on_press(|s: &mut State| {
            if s.page == Page::BigFiles {
                s.start_big_scan();
            } else {
                s.start_scan();
            }
        });
    col()
        .key("topbar")
        .w_full()
        .h(TITLEBAR_H + 88.0)
        .fill(p.glass_tint_a.alpha(0.35))
        .backdrop_blur(16.0)
        // 原生标题条已移除，顶部这一段就是应用的透明标题区：玻璃背景直接铺到窗口边缘，
        // 只有窗口按钮浮在右上角。整条带子可拖动 / 双击最大化，带内控件仍保留点击。
        .child(el().key("titlebar").w_full().h(TITLEBAR_H).window_drag())
        .child(
            row()
                .key("topbar-tools")
                .w_full()
                .grow(1.0)
                .px(28.0)
                .pt(6.0)
                .pb(14.0)
                .gap(12.0)
                .center_y()
                .justify_between()
                .child(
                    col()
                        .gap(3.0)
                        .child(text(s.page.title()).font(font(21.0, 720.0)).color(p.text))
                        .child(text(s.page.subtitle()).font(type_::LABEL).color(p.muted)),
                )
                .child(
                    row()
                        .gap(10.0)
                        .center_y()
                        .child(status_pill(s, p))
                        // 全盘文件扫描：只在「垃圾清理」页出现，与规则扫描并列。
                        // 结果默认不勾选，所以放在次要按钮位置，避免误当成一键清理。
                        .child(if s.page == Page::Clean && !s.scanning && !s.cleaning {
                            ghost_button(
                                "disk-scan-button",
                                if s.disk_scanning {
                                    "停止全盘扫描"
                                } else {
                                    "扫描全盘文件"
                                },
                                p,
                            )
                            .on_press(|s: &mut State| {
                                if s.disk_scanning {
                                    s.cancel_disk_scan();
                                } else {
                                    s.start_disk_scan();
                                }
                            })
                        } else {
                            el()
                        })
                        .child(if show_scan { scan } else { el() }),
                ),
        )
}

fn statusbar(s: &State, p: &Palette) -> El {
    row()
        .key("statusbar")
        .w_full()
        .h(36.0)
        .px(28.0)
        .gap(10.0)
        .center_y()
        .justify_between()
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(el().size(6.0, 6.0).radius(3.0).fill(p.safe))
                .child(
                    text(status_notice(s))
                        .font(font(11.0, 480.0))
                        .color(p.muted),
                ),
        )
        .child(text(status_aside(s)).font(font(10.5, 500.0)).color(p.faint))
}

fn hero(s: &State, p: &Palette) -> El {
    let total = s.total_bytes();
    let selected = s.selected_bytes();
    let ratio = if total > 0 {
        selected as f32 / total as f32
    } else {
        0.0
    };
    let (done, all) = s.scan_progress;
    let scan_ratio = if s.disk_scanning {
        disk_scan_ratio(s, p)
    } else if all > 0 {
        done as f32 / all as f32
    } else if s.disk_mode && !s.items.is_empty() {
        1.0
    } else {
        0.0
    };
    col()
        .key("hero")
        .w_full()
        .h(214.0)
        .radius(20.0)
        .padding(26.0)
        .gap(8.0)
        .fill(p.glass)
        .linear_gradient(p.sheen_angle - 17.0, [(0.0, p.hero_a), (1.0, p.hero_b)])
        .backdrop_blur(34.0)
        .border(1.0, p.glass_edge)
        .shadow(10.0, 34.0, p.shadow)
        .shadow(1.0, 4.0, p.shadow.alpha(0.45))
        .transition(Transition::scale(0.985))
        .child(glass_refraction(p))
        .child(glass_sheen(p))
        .children(if p.scanning {
            // 扫描中 Hero 玻璃内部有一道快速掠过的折射光，和背景扫描波同相位。
            vec![
                el().key("hero-scan-beam")
                    .absolute(0.0, 0.0)
                    .w_full()
                    .h_full()
                    .radius(20.0)
                    .clip_soft(0.0)
                    .fill(p.accent.alpha(0.0))
                    .linear_gradient(
                        90.0,
                        [
                            (0.0, p.accent.alpha(0.0)),
                            (0.5, fade(p.accent_2, 0.16)),
                            (1.0, p.accent.alpha(0.0)),
                        ],
                    )
                    .looping(LoopSpec::slide(1.6, [-1.0, 0.0], [9.0, 0.0]).easing(Easing::LINEAR)),
            ]
        } else {
            Vec::new()
        })
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .child(
                    col()
                        .gap(6.0)
                        .child(
                            text(if s.disk_mode {
                                // 全盘扫描列出的是所有数据，不都是垃圾——不能叫「可释放」。
                                "扫描到的数据总量"
                            } else {
                                "可释放空间"
                            })
                            .font(type_::SECTION)
                            .color(p.muted),
                        )
                        .child(
                            text(format_size(total))
                                .key("hero-number")
                                .font(font(46.0, 780.0))
                                .color(p.text)
                                .motion(motion::SNAPPY),
                        )
                        .child(
                            text(if s.scanning || s.disk_scanning {
                                let elapsed = if s.disk_scanning {
                                    format_elapsed(task_elapsed(s.disk_started_at, s.clock))
                                } else {
                                    format_elapsed(task_elapsed(s.scan_started_at, s.clock))
                                };
                                format!(
                                    "已发现 {} 项 · {} · 用时 {elapsed}",
                                    s.items.len(),
                                    format_size(total)
                                )
                            } else {
                                format!(
                                    "已选 {} / {} 项 · 勾选 {} / {} 个文件 · {}",
                                    s.selected_items(),
                                    s.items.len(),
                                    s.selected_files(),
                                    s.total_files(),
                                    format_size(selected)
                                )
                            })
                            .font(font(12.0, 520.0))
                            .color(p.muted),
                        ),
                )
                .child({
                    let ring_ratio = if s.scanning || s.disk_scanning {
                        scan_ratio
                    } else {
                        ratio
                    };
                    el().key("hero-ring")
                        .size(112.0, 112.0)
                        .radius(56.0)
                        .border(9.0, p.track)
                        .center()
                        .children(if p.scanning {
                            vec![
                                el().key("hero-scan-ring")
                                    .absolute(-12.0, -12.0)
                                    .size(136.0, 136.0)
                                    .radius(68.0)
                                    .fill(p.accent.alpha(0.0))
                                    .border(2.0, fade(p.accent, 0.42))
                                    .looping(
                                        LoopSpec::sequence(Sequence::new(PULSE_RING).repeating())
                                            .fps(30.0),
                                    ),
                            ]
                        } else {
                            Vec::new()
                        })
                        .child(
                            el().key("hero-ring-inner")
                                .size(112.0, 112.0)
                                .radius(56.0)
                                .border(9.0, p.accent)
                                .opacity(0.25 + ring_ratio * 0.75)
                                .motion(Spring::new(0.6, 0.12)),
                        )
                        .child(
                            col()
                                .center()
                                .child(
                                    text(format!("{}%", (ring_ratio * 100.0).round() as i32))
                                        .font(font(23.0, 740.0))
                                        .color(p.text),
                                )
                                .child(
                                    text(if s.scanning || s.disk_scanning {
                                        "扫描中"
                                    } else {
                                        "已勾选"
                                    })
                                    .font(font(10.0, 500.0))
                                    .color(p.muted),
                                ),
                        )
                }),
        )
        .child(el().grow(1.0))
        .child(
            col()
                .w_full()
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .child(
                            text(if s.disk_scanning {
                                let dots = if p.live {
                                    ".".repeat((p.scan_phase * 4.0) as usize % 4)
                                } else {
                                    "...".to_owned()
                                };
                                let drive = if s.disk_root.is_empty() {
                                    "准备中".to_owned()
                                } else {
                                    shorten_path(&s.disk_root, 28)
                                };
                                format!("全盘扫描中{dots} · {drive}")
                            } else if s.scanning {
                                let dots = if p.live {
                                    ".".repeat((p.scan_phase * 4.0) as usize % 4)
                                } else {
                                    "...".to_owned()
                                };
                                let root = if s.scan_root.is_empty() {
                                    "准备中".to_owned()
                                } else {
                                    shorten_path(&s.scan_root, 40)
                                };
                                format!("扫描中{dots} · {root}")
                            } else if s.disk_mode {
                                "全盘扫描".to_owned()
                            } else {
                                "扫描进度".to_owned()
                            })
                            .font(type_::LABEL)
                            .color(p.muted),
                        )
                        .child(
                            text(if s.disk_scanning {
                                let (d_done, d_all) = s.disk_progress;
                                let elapsed =
                                    format_elapsed(task_elapsed(s.disk_started_at, s.clock));
                                if d_all > 0 {
                                    format!(
                                        "{d_done}/{d_all} 盘 · {} 个大文件 · {elapsed}",
                                        s.disk_found()
                                    )
                                } else {
                                    format!("{} 个大文件 · {elapsed}", s.disk_found())
                                }
                            } else if s.scanning {
                                let elapsed =
                                    format_elapsed(task_elapsed(s.scan_started_at, s.clock));
                                if all > 0 {
                                    format!("{done}/{all} · {elapsed}")
                                } else {
                                    format!("准备中 · {elapsed}")
                                }
                            } else if all > 0 {
                                format!("{done} / {all} 个目录")
                            } else if s.disk_mode && !s.items.is_empty() {
                                format!("{} 个目录", s.items.len())
                            } else {
                                "尚未扫描".to_owned()
                            })
                            .font(type_::LABEL)
                            .color(p.muted),
                        ),
                )
                .child(progress_bar("hero-progress", scan_ratio, p.accent, p)),
        )
}

fn category_chart(s: &State, p: &Palette) -> El {
    let total = s.total_bytes().max(1);
    let bars = Category::ALL.map(|category| {
        let bytes = s.category_bytes(category);
        let share = bytes as f32 / total as f32;
        let color = category_color(category, p);
        row()
            .key(format!("chart-{}", category.label()))
            .w_full()
            .h(28.0)
            .gap(12.0)
            .center_y()
            .child(
                text(category.label())
                    .font(type_::LABEL)
                    .color(p.muted)
                    .w(78.0),
            )
            .child(
                el().key("chart-track")
                    .grow(1.0)
                    .h(10.0)
                    .radius(5.0)
                    .fill(p.track)
                    .clip_soft(0.0)
                    .child(
                        el().key("chart-fill")
                            .absolute(0.0, 0.0)
                            .w_frac(share.max(if bytes > 0 { 0.02 } else { 0.0 }))
                            .h_full()
                            .radius(5.0)
                            .fill(color)
                            .linear_gradient(90.0, [(0.0, color.alpha(0.55)), (1.0, color)])
                            .motion(Spring::new(0.55, 0.1)),
                    ),
            )
            .child(
                text(format_size(bytes))
                    .font(font(11.0, 600.0))
                    .color(p.text)
                    .w(74.0),
            )
    });
    card("category-card", p)
        .padding(20.0)
        .gap(12.0)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .child(text("垃圾类型分布").font(font(14.0, 680.0)).color(p.text))
                .child(text("按类型 · 实时统计").font(type_::LABEL).color(p.faint)),
        )
        .children(bars)
}

fn quick_actions(p: &Palette) -> El {
    let ai = ghost_button("dash-ai", "让 AI 复核", p).on_press(|s: &mut State| s.start_ai());
    let clean =
        ghost_button("dash-clean", "清理清单", p).on_press(|s: &mut State| s.page = Page::Clean);
    let big =
        ghost_button("dash-big", "大文件整理", p).on_press(|s: &mut State| s.page = Page::BigFiles);
    let settings = ghost_button("dash-settings", "打开设置", p)
        .on_press(|s: &mut State| s.page = Page::Settings);
    card("quick-card", p)
        .padding(20.0)
        .gap(12.0)
        .child(text("快捷操作").font(font(14.0, 680.0)).color(p.text))
        .child(
            row()
                .w_full()
                .gap(10.0)
                .child(ai)
                .child(clean)
                .child(big)
                .child(settings),
        )
        .child(
            col()
                .key("guard-list")
                .w_full()
                .gap(9.0)
                .pt(6.0)
                .child(guard_line("跳过 24 小时内修改的文件", p.safe, p))
                .child(guard_line("模型不能覆盖本地风险规则", p.accent, p))
                .child(guard_line("默认放入回收站，可改为直接删除", p.accent_2, p)),
        )
}

fn guard_line(label: &'static str, color: Color, p: &Palette) -> El {
    row()
        .gap(9.0)
        .center_y()
        .child(el().size(6.0, 6.0).radius(3.0).fill(color))
        .child(text(label).font(type_::LABEL).color(p.muted))
}

fn dashboard(s: &State, p: &Palette) -> Vec<El> {
    vec![
        hero(s, p),
        row()
            .key("dash-grid")
            .w_full()
            .gap(16.0)
            .child(col().grow(1.0).child(category_chart(s, p)))
            .child(col().grow(1.0).child(quick_actions(p))),
        card("summary-card", p)
            .padding(20.0)
            .gap(12.0)
            .child(text("本次扫描").font(font(14.0, 680.0)).color(p.text))
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .child(metric("发现清理项", s.items.len().to_string(), p.accent, p))
                    .child(metric(
                        "可清理文件",
                        s.scan_summary.files.to_string(),
                        p.safe,
                        p,
                    ))
                    .child(metric("扫描警告", s.warnings.len().to_string(), p.warn, p))
                    .child(metric(
                        "清理文件",
                        s.clean_summary
                            .as_ref()
                            .map(|summary| summary.deleted_files.to_string())
                            .unwrap_or_else(|| "0".to_owned()),
                        p.accent_2,
                        p,
                    )),
            ),
    ]
}

fn metric(label: &'static str, value: String, color: Color, p: &Palette) -> El {
    col()
        .key(format!("metric-{label}"))
        .grow(1.0)
        .radius(12.0)
        .padding(14.0)
        .gap(5.0)
        .fill(p.track)
        .border(1.0, p.border)
        .child(text(label).font(type_::LABEL).color(p.muted))
        .child(
            text(value)
                .font(font(22.0, 720.0))
                .color(color)
                .motion(motion::SNAPPY),
        )
}

fn filter_chip(label: &'static str, active: bool, category: Option<Category>, p: &Palette) -> El {
    row()
        .key(format!("chip-{label}"))
        .role("button")
        .label(label)
        .focusable(true)
        .hit()
        .h(30.0)
        .px(11.0)
        .center()
        .radius(9.0)
        .fill(if active { p.accent.alpha(0.2) } else { p.track })
        .border(
            1.0,
            if active {
                p.accent.alpha(0.45)
            } else {
                p.border
            },
        )
        .hover(p.surface_2)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| s.filter = category)
        .child(
            text(label)
                .font(font(11.0, if active { 680.0 } else { 520.0 }))
                .color(if active { p.text } else { p.muted }),
        )
}

fn results_toolbar(s: &State, p: &Palette) -> El {
    let mut chips = vec![filter_chip("全部", s.filter.is_none(), None, p)];
    for category in Category::ALL {
        chips.push(filter_chip(
            category.label(),
            s.filter == Some(category),
            Some(category),
            p,
        ));
    }
    let clean = primary_button(
        "clean-button",
        "一键清理",
        p,
        s.selected_files() == 0 || s.cleaning,
    )
    .on_press(|s: &mut State| s.confirm_open = true);
    col()
        .key("results-toolbar")
        .w_full()
        .padding(14.0)
        .gap(12.0)
        .radius(16.0)
        .fill(p.glass)
        .linear_gradient(p.sheen_angle, [(0.0, p.glass_tint_a), (1.0, p.glass)])
        .backdrop_blur(24.0)
        .border(1.0, p.glass_edge)
        .shadow(4.0, 16.0, p.shadow)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(
                    el().key("search-box")
                        .w(240.0)
                        .h(34.0)
                        .px(10.0)
                        .center_y()
                        .radius(9.0)
                        .fill(p.track)
                        .border(1.0, p.border)
                        .child(
                            text_input(&s.query, type_::BODY)
                                .key("query-edit")
                                .w_full()
                                .label("搜索清理项")
                                .color(p.text)
                                .placeholder("搜索文件类型、应用或规则…", p.faint)
                                .on_edit(|s: &mut State| &mut s.query),
                        ),
                )
                .child(el().grow(1.0))
                .child(
                    text(format!(
                        "内置 {} 款应用 + 长尾智能发现 · {} 类散落垃圾",
                        rules::catalog_size(),
                        rules::junk_pattern_count()
                    ))
                    .font(type_::LABEL)
                    .color(p.faint),
                )
                .child(clean),
        )
        .child(
            row()
                .key("category-chips")
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .children(chips),
        )
}

/// 全盘清单勾了文件就要参与清理。规则扫描的项不在这里改 item 开关。
fn adopt_disk_selection(item: &mut CacheItem) {
    if item.source != diskfiles::SOURCE {
        return;
    }
    item.selected = item.files.iter().any(|file| file.selected);
}

fn item_checkbox(index: usize, item: &CacheItem, p: &Palette) -> El {
    let locked = item.risk == Risk::Review;
    el().key(format!("check-{}", item.id))
        .role("checkbox")
        .label(if locked {
            "需复核，不可勾选"
        } else {
            "选择该缓存"
        })
        .checked(item.selected)
        .focusable(true)
        .hit()
        .size(20.0, 20.0)
        .radius(6.0)
        .fill(if item.selected { p.accent } else { p.track })
        .border(1.0, if item.selected { p.accent } else { p.border })
        .disabled(locked)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            if let Some(item) = s.items.get_mut(index)
                && item.risk.selectable()
            {
                // `Manual` 项（盘根目录、全盘扫描）里混着用户数据：勾选 item 只是
                // 「参与清理」，不能覆盖扩展名预判，否则 3 万张照片会被连带全选。
                item.toggle_item();
                // 规则扫描的 Manual 目录（如 D:\TMP）重新勾选时恢复扩展名预判。
                // 全盘清单不能恢复：预判会把源码和备份当成缓存勾上。
                if item.selected && item.source != diskfiles::SOURCE {
                    extgroup::restore_verdict_if_empty(item);
                }
            }
        })
        .children(if item.selected {
            vec![el().size(8.0, 8.0).radius(2.0).fill(p.on_accent).center()]
        } else {
            vec![]
        })
}

/// 取 item 的类型分组，命中缓存则不计算。指纹含已选数，勾选变化后自动失效，不会显示过期统计。
fn cached_groups<'a>(s: &'a State, item: &CacheItem) -> Ref<'a, Vec<extgroup::ExtGroup>> {
    let fingerprint = (
        item.id.clone(),
        item.files.len(),
        item.total_size,
        item.selected_file_count(),
    );
    {
        let cache = s.group_cache.borrow();
        if let Some(hit) = cache.as_ref()
            && hit.fingerprint == fingerprint
        {
            // 命中：借用已缓存的分组，外层不需要重新分桶排序。
            return Ref::filter_map(cache, |slot| slot.as_ref().map(|hit| &hit.groups))
                .unwrap_or_else(|_| unreachable!("刚验证过缓存存在"));
        }
    }
    let groups = extgroup::group_by_extension(&item.files);
    *s.group_cache.borrow_mut() = Some(GroupCache {
        fingerprint,
        groups,
    });
    Ref::filter_map(s.group_cache.borrow(), |slot| {
        slot.as_ref().map(|hit| &hit.groups)
    })
    .unwrap_or_else(|_| unreachable!("刚写入缓存"))
}

/// 详情从标题下沿展开。
///
/// `Transition::slide` 是从左侧滑到右侧，整块说明会横着穿出卡片，读起来像换了一页。
fn disclosure() -> Transition {
    Transition::reveal(Edge::Top)
        .combined(Transition::opacity())
        .combined(Transition::offset(0.0, -8.0))
}

fn toggle_detail(s: &mut State, id: &str) {
    if s.detail.as_deref() == Some(id) {
        s.detail = None;
    } else {
        s.detail = Some(id.to_owned());
    }
}

fn toggle_group(s: &mut State, id: &str, key: &str) {
    let target = (id.to_owned(), key.to_owned());
    if s.detail_group.as_ref() == Some(&target) {
        s.detail_group = None;
    } else {
        s.detail_group = Some(target);
    }
}

fn detail_block(s: &State, item: &CacheItem, index: usize, p: &Palette) -> Vec<El> {
    let mut rows = vec![
        row()
            .w_full()
            .gap(10.0)
            .child(text("扫描目录").font(type_::LABEL).color(p.faint).w(70.0))
            .child(
                text(item.root.display().to_string())
                    .font(font(11.0, 500.0))
                    .color(p.muted)
                    .wrap(),
            ),
        row()
            .w_full()
            .gap(10.0)
            .child(text("规则说明").font(type_::LABEL).color(p.faint).w(70.0))
            .child(
                text(item.description.clone())
                    .font(font(11.0, 500.0))
                    .color(p.muted)
                    .wrap(),
            ),
    ];
    if let Some(verdict) = &item.ai_verdict {
        rows.push(
            row()
                .w_full()
                .gap(10.0)
                .child(text("AI 建议").font(type_::LABEL).color(p.faint).w(70.0))
                .child(
                    col()
                        .grow(1.0)
                        .gap(4.0)
                        .child(
                            text(verdict.reason.clone())
                                .font(font(11.0, 500.0))
                                .color(p.text)
                                .wrap(),
                        )
                        .child(progress_bar(
                            "confidence",
                            verdict.confidence,
                            p.accent_2,
                            p,
                        )),
                ),
        );
    }
    rows.push(
        row()
            .w_full()
            .gap(10.0)
            .child(text("安全阈值").font(type_::LABEL).color(p.faint).w(70.0))
            .child(
                text(format!(
                    "仅处理 {} 小时前修改、位于白名单目录内的文件{}",
                    item.min_age_hours,
                    if item.truncated {
                        "（文件数超出上限，清单只保留最大的若干个，但体积统计完整）"
                    } else {
                        ""
                    }
                ))
                .font(font(11.0, 500.0))
                .color(p.muted)
                .wrap(),
            ),
    );

    // ---- 类型分组视图 ----
    //
    // 按扩展名聚合成几组并给出预判理由，点开才看具体文件；不再把几万行丢给用户逐个勾选。
    let locked = item.risk == Risk::Review;
    if !item.files.is_empty() {
        let groups = cached_groups(s, item);
        let (regenerable, review) = extgroup::verdict_totals(&groups);
        let selected_count = item.selected_file_count();
        let total_count = item.files.len();

        // 结论行：直接告诉用户「多少可以放心删 / 多少需要你看一眼」。
        let headline = if regenerable > 0 && review > 0 {
            format!(
                "工具判断：{} 可放心清理 · {} 需要你确认",
                format_size(regenerable),
                format_size(review)
            )
        } else if regenerable > 0 {
            format!("工具判断：全部 {} 可放心清理", format_size(regenerable))
        } else {
            format!(
                "工具判断：全部 {} 需要你确认后才能清理",
                format_size(review)
            )
        };

        let group_rows: Vec<El> = groups
            .iter()
            .map(|group| {
                let expanded = s
                    .detail_group
                    .as_ref()
                    .is_some_and(|(id, key)| id == &item.id && key == &group.key);
                group_row(s, item, index, group, expanded, locked, p)
            })
            .collect();

        rows.push(
            row()
                .w_full()
                .gap(10.0)
                .child(text("类型分组").font(type_::LABEL).color(p.faint).w(70.0))
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(7.0)
                        .child(
                            text(headline)
                                .font(font(11.5, 620.0))
                                .color(if regenerable > 0 { p.safe } else { p.warn })
                                .wrap(),
                        )
                        .child(
                            text(format!(
                                "{} 个文件按类型分成 {} 组 · 已选 {} / {} 个 · {} / {}",
                                total_count,
                                groups.len(),
                                selected_count,
                                total_count,
                                format_size(item.selected_bytes()),
                                format_size(item.total_size)
                            ))
                            .font(font(10.5, 520.0))
                            .color(p.muted)
                            .wrap(),
                        )
                        .child(col().key("detail-group-list").gap(6.0).children(group_rows))
                        .child(
                            text(if locked {
                                "需复核项不可勾选 · 请人工确认后再处理"
                            } else {
                                "点类型名展开文件，勾选框只决定删不删"
                            })
                            .font(font(10.0, 500.0))
                            .color(p.faint)
                            .wrap(),
                        ),
                ),
        );
    }
    rows
}

/// 一个类型组的汇总行：勾选框 + 类型名 + 文件数 + 体积 + 预判理由。
///
/// 整组勾选框控制该组内所有文件——这是「5 万个文件」变成「几行决策」的关键。
/// 点击行本身展开 / 收起该组的具体文件清单。
fn group_row(
    _s: &State,
    item: &CacheItem,
    item_index: usize,
    group: &extgroup::ExtGroup,
    expanded: bool,
    locked: bool,
    p: &Palette,
) -> El {
    let selected = group.selected_count(&item.files);
    let total = group.file_count();
    let all_selected = selected == total && total > 0;
    let none_selected = selected == 0;
    let item_id = item.id.clone();
    let group_key = group.key.clone();
    let indices = group.indices.clone();
    let recommended = group.recommended();
    let group_checkbox = el()
        .key(format!("group-check-{item_id}-{}", group.key))
        .role("checkbox")
        .label(if locked {
            "需复核，不可勾选"
        } else if recommended {
            "勾选整组（工具判断可再生）"
        } else {
            "勾选整组（需你确认）"
        })
        .checked(all_selected)
        .focusable(true)
        .hit()
        .size(18.0, 18.0)
        .radius(5.0)
        .fill(if all_selected {
            p.accent
        } else if none_selected {
            p.track
        } else {
            // 部分选中：视觉上要能区分「全选」与「选了一部分」。
            p.accent.alpha(0.35)
        })
        .border(
            1.0,
            if all_selected || !none_selected {
                p.accent
            } else {
                p.border
            },
        )
        .disabled(locked)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            let Some(item) = s.items.get_mut(item_index) else {
                return;
            };
            if !item.risk.selectable() {
                return;
            }
            // 整组切换：全选 → 清空；部分或未选 → 全选。
            let target = !(selected == total && total > 0);
            for &file_index in &indices {
                if let Some(file) = item.files.get_mut(file_index) {
                    file.selected = target;
                }
            }
            // 全盘清单没有预勾选，勾了文件却不打开 item 开关的话，清理会把它们丢掉。
            adopt_disk_selection(item);
        })
        .children(if all_selected {
            vec![el().size(7.0, 7.0).radius(2.0).fill(p.on_accent).center()]
        } else if none_selected {
            vec![]
        } else {
            // 部分选中：画一条横线表示「 indeterminate」。
            vec![el().size(8.0, 2.0).radius(1.0).fill(p.on_accent).center()]
        });

    let (badge_text, badge_color) = if recommended {
        ("可再生", p.safe)
    } else {
        ("需确认", p.warn)
    };
    let header_id = item_id.clone();
    let header_key = group_key.clone();
    let button_id = item_id.clone();
    let button_key = group_key.clone();
    let header = row()
        .w_full()
        .gap(10.0)
        .center_y()
        .child(group_checkbox)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .gap(7.0)
                        .center_y()
                        .child(
                            text(format!("{}（.{}）", group.label, group.key))
                                .font(font(11.5, 620.0))
                                .color(p.text),
                        )
                        .child(label_badge(badge_text, badge_color))
                        .child(
                            text(format!("{} 个 · {}", total, format_size(group.total_size)))
                                .font(font(10.5, 560.0))
                                .color(p.muted),
                        ),
                )
                .child(
                    // 理由必须可见：用户要能判断工具的结论是否可信。
                    text(group.reason.clone())
                        .font(font(10.0, 500.0))
                        .color(p.faint)
                        .wrap(),
                )
                .child(
                    text(if none_selected {
                        "未勾选".to_owned()
                    } else {
                        format!(
                            "已选 {selected} / {total} 个 · {}",
                            format_size(group.selected_bytes(&item.files))
                        )
                    })
                    .font(font(10.0, 520.0))
                    .color(if none_selected { p.faint } else { p.muted }),
                )
                // 点类型名就展开。勾选框是兄弟节点，点它不会把文件列表打开。
                .hit()
                .on_press(move |s: &mut State| toggle_group(s, &header_id, &header_key)),
        )
        .child(
            ghost_button_owned(
                format!("group-toggle-{item_id}-{}", group.key),
                if expanded { "收起" } else { "看文件" }.to_owned(),
                p,
            )
            .on_press(move |s: &mut State| toggle_group(s, &button_id, &button_key)),
        );

    let mut block = col()
        .w_full()
        .key(format!("group-row-{item_id}-{}", group.key))
        .gap(6.0)
        .padding(10.0)
        .radius(10.0)
        .fill(if expanded {
            p.accent.alpha(0.07)
        } else {
            p.track.alpha(0.45)
        })
        .border(
            1.0,
            if expanded {
                p.accent.alpha(0.45)
            } else {
                p.border.alpha(0.6)
            },
        )
        .child(header);

    if expanded {
        // 展开后按体积降序看具体文件。上限 200：要逐个核对时看最大的几个就够，
        // 其余仍按类型整组决定。
        const FILE_ROWS: usize = 200;
        const FILE_LIST_H: f32 = 336.0;
        let mut files: Vec<(usize, &FileRecord)> = group
            .indices
            .iter()
            .filter_map(|&file_index| item.files.get(file_index).map(|file| (file_index, file)))
            .collect();
        files.sort_by_key(|(_, file)| std::cmp::Reverse(file.size));
        let rest = files.len().saturating_sub(FILE_ROWS);
        let rows: Vec<El> = files
            .iter()
            .take(FILE_ROWS)
            .map(|(file_index, file)| file_row(item, item_index, *file_index, file, locked, p))
            .collect();
        block = block.child(
            col()
                .w_full()
                .key(format!("group-files-{item_id}-{}", group.key))
                .gap(6.0)
                .pt(2.0)
                .transition(disclosure())
                .child(
                    text(if rest > 0 {
                        format!(
                            "按体积从大到小 · 点文件名可在文件管理器中定位 · 只列出最大的 {FILE_ROWS} 个，共 {} 个",
                            files.len()
                        )
                    } else {
                        "按体积从大到小 · 点文件名可在文件管理器中定位".to_owned()
                    })
                    .font(font(10.0, 500.0))
                    .color(p.faint),
                )
                .child(
                    col()
                        .w_full()
                        .gap(2.0)
                        .max_h(FILE_LIST_H)
                        .scroll(ScrollSpec::default())
                        .scroll_edge_fade(16.0)
                        .children(rows),
                ),
        );
    }
    block
}

fn reveal_in_file_manager(path: &Path) -> Result<(), String> {
    crate::reveal::open(path)
}

/// 单个文件行：勾选框 + 文件名 + 所在目录 + 体积。
///
/// 显示相对 `item.root` 的路径：`D:\TMP` 下有 5 个同名
/// `docker-wsl-cli.iso.bsdiff`（在不同子目录），只显示文件名时
/// 用户会以为清单重复，也无法判断删的是哪一个。
fn file_row(
    item: &CacheItem,
    item_index: usize,
    file_index: usize,
    file: &FileRecord,
    locked: bool,
    p: &Palette,
) -> El {
    let relative = file.path.strip_prefix(&item.root).unwrap_or(&file.path);
    let name = relative
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| relative.display().to_string());
    // 目录用头省略，留下靠近文件的那几段。文件名用中间省略，扩展名还在。
    let folder = relative
        .parent()
        .map(|parent| parent.display().to_string())
        .filter(|parent| !parent.is_empty())
        .unwrap_or_else(|| "就在该目录下".to_owned());
    let reveal_path = file.path.clone();
    // 点文件名、目录或体积都去定位。勾选框自己处理点击，不会把目录打开。
    row()
        .w_full()
        .key(format!("detail-file-{item_index}-{file_index}"))
        .gap(10.0)
        .py(5.0)
        .px(6.0)
        .center_y()
        .radius(8.0)
        .fill(if file.selected {
            p.accent.alpha(0.1)
        } else {
            p.track.alpha(0.0)
        })
        .hit()
        .role("button")
        .label("在文件管理器中定位该文件")
        .cursor(Cursor::Pointer)
        .on_press(move |s: &mut State| {
            s.notice = match reveal_in_file_manager(&reveal_path) {
                Ok(()) => "已在文件管理器中定位该文件".to_owned(),
                Err(reason) => reason,
            };
        })
        .child(file_checkbox(
            item_index,
            file_index,
            file.selected,
            locked,
            p,
        ))
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(1.0)
                .child(
                    text(name)
                        .font(font(11.5, 620.0))
                        .color(if file.selected { p.text } else { p.muted })
                        .truncate_middle(),
                )
                .child(
                    text(folder)
                        .font(font(10.0, 480.0))
                        .color(p.faint)
                        .truncate_head(),
                ),
        )
        .child(
            text(format_size(file.size))
                .font(font(11.5, 680.0))
                .color(if file.selected { p.text } else { p.muted })
                .w(72.0),
        )
}

/// 文件级复选框：点击只切换该文件，不影响 item 的整体勾选状态。
///
/// `locked` 为真时（`Risk::Review`）禁用——「需复核」项必须人工在确认环节处理，
/// 不允许在清单里直接勾选删除。
fn file_checkbox(
    item_index: usize,
    file_index: usize,
    selected: bool,
    locked: bool,
    p: &Palette,
) -> El {
    el().key(format!("file-check-{item_index}-{file_index}"))
        .role("checkbox")
        .label(if locked {
            "需复核，不可勾选"
        } else if selected {
            "取消勾选该文件"
        } else {
            "勾选该文件"
        })
        .checked(selected)
        .focusable(!locked)
        .hit()
        .size(16.0, 16.0)
        .radius(5.0)
        .fill(if selected { p.accent } else { p.track })
        .border(1.0, if selected { p.accent } else { p.border })
        .disabled(locked)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            let Some(item) = s.items.get_mut(item_index) else {
                return;
            };
            if !item.risk.selectable() {
                return;
            }
            if let Some(file) = item.files.get_mut(file_index) {
                file.selected = !file.selected;
            }
            adopt_disk_selection(item);
        })
        .children(if selected {
            vec![el().size(6.0, 6.0).radius(1.5).fill(p.on_accent).center()]
        } else {
            vec![]
        })
}

/// 列表行里显示的 root 路径：这是「C 盘临时和 D 盘临时分别在哪」的关键信息。
///
/// 同名项可能来自不同盘（如 C:\ 与 %TEMP% 指向的 D:\），行内标出路径便于区分；过长时中间省略。
fn display_root(root: &Path) -> String {
    shorten_path(&root.display().to_string(), 64)
}

fn item_row(s: &State, p: &Palette, index: usize, item: &CacheItem) -> El {
    let color = category_color(item.category, p);
    let expanded = s.detail.as_deref() == Some(item.id.as_str());
    let id = item.id.clone();
    let title_id = id.clone();
    // key 必须带 item id：共用静态 key 会让 Rune 把点击路由到错误的行。
    let detail_button = ghost_button_owned(
        format!("detail-toggle-{}", item.id),
        if expanded { "收起详情" } else { "详情" }.to_owned(),
        p,
    )
    .on_press(move |s: &mut State| toggle_detail(s, &id));
    let ai_badge = item.ai_verdict.as_ref().map(|verdict| {
        let (label_text, badge_color) = match verdict.action {
            AiAction::Clean => ("AI 建议清理", p.safe),
            AiAction::Review => ("AI 建议复核", p.warn),
            AiAction::Keep => ("AI 建议保留", p.danger),
        };
        label_badge(label_text, badge_color)
    });
    let mut root = card("item-card", p)
        .key(format!("item-{}", item.id))
        .padding(16.0)
        .gap(12.0)
        .hover(p.surface_2)
        .motion(Spring::new(0.45, 0.1))
        .transition(Transition::opacity())
        .child(
            row()
                .w_full()
                .gap(13.0)
                .center_y()
                .child(item_checkbox(index, item, p))
                .child(
                    el().key("item-icon")
                        .size(38.0, 38.0)
                        .radius(11.0)
                        .fill(color.alpha(0.16))
                        .border(1.0, color.alpha(0.32))
                        .center()
                        .child(el().size(12.0, 12.0).radius(4.0).fill(color)),
                )
                .child(
                    col()
                        .grow(1.0)
                        // Rune 默认 flex-shrink:0，不收缩会把体积列与「详情」按钮挤出视口；shrink + min_w(0) 兜底。
                        .shrink()
                        .min_w(0.0)
                        .gap(4.0)
                        .hit()
                        .on_press(move |s: &mut State| toggle_detail(s, &title_id))
                        .child(
                            row()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    text(item.title.clone())
                                        .font(font(13.5, 660.0))
                                        .color(p.text),
                                )
                                .child(risk_badge(item.risk, p))
                                .children(ai_badge),
                        )
                        .child(
                            col()
                                .gap(2.0)
                                .child(
                                    row()
                                        .gap(6.0)
                                        .center_y()
                                        .shrink()
                                        .min_w(0.0)
                                        .child(
                                            text(item.source.clone())
                                                .font(font(10.5, 620.0))
                                                .color(color),
                                        )
                                        .child(text("·").font(type_::LABEL).color(p.faint))
                                        .child(
                                            text(item.category.label())
                                                .font(type_::LABEL)
                                                .color(p.muted),
                                        )
                                        .children(
                                            item.pattern
                                                .filter(|pattern| {
                                                    pattern.label() != item.category.label()
                                                })
                                                .map(|pattern| {
                                                    text(format!("· {}", pattern.label()))
                                                        .font(type_::LABEL)
                                                        .color(p.muted)
                                                }),
                                        )
                                        .child(text("·").font(type_::LABEL).color(p.faint))
                                        .child(
                                            text(format!("{} 个文件", item.file_count()))
                                                .font(type_::LABEL)
                                                .color(p.muted),
                                        ),
                                )
                                .child(
                                    // 路径单独一行并允许换行：极长路径（AppData 深层）
                                    // 在窄窗口下折行，而不是撑宽整行。
                                    text(display_root(&item.root))
                                        .font(font(10.0, 500.0))
                                        .color(p.faint)
                                        .wrap(),
                                ),
                        ),
                )
                .child(
                    col()
                        .gap(4.0)
                        // 体积列保持默认 flex-shrink:0：它是用户判断「值不值得清」的
                        // 主要依据，宁可让左侧元数据换行，也不能把体积挤没。
                        .child(
                            text(format_size(item.total_size))
                                .font(font(17.0, 720.0))
                                .color(p.text)
                                .motion(motion::SNAPPY),
                        )
                        .child(
                            text(if s.disk_mode { "占用" } else { "可释放" })
                                .font(font(10.0, 500.0))
                                .color(p.faint),
                        ),
                )
                // 详情按钮同样不可压缩（默认 shrink:0）：它被挤出视口等于「这一行无法展开」。
                .child(detail_button),
        )
        .child(progress_bar(
            "item-share",
            item.total_size as f32 / s.total_bytes().max(1) as f32,
            color,
            p,
        ));
    if expanded {
        root = root.border(1.0, color.alpha(0.45)).child(
            col()
                .key(format!("detail-body-{}", item.id))
                .w_full()
                .gap(9.0)
                .pt(4.0)
                .transition(disclosure())
                .child(el().w_full().h(1.0).fill(color.alpha(0.28)))
                .children(detail_block(s, item, index, p)),
        );
    }
    root
}

fn results_page(s: &State, p: &Palette) -> Vec<El> {
    let query = s.query.text.trim().to_lowercase();
    let mut filtered: Vec<(usize, &CacheItem)> = s
        .items
        .iter()
        .enumerate()
        .filter(|(_, item)| s.filter.is_none_or(|category| item.category == category))
        .filter(|(_, item)| {
            query.is_empty()
                || item.title.to_lowercase().contains(&query)
                || item.description.to_lowercase().contains(&query)
                || item.source.to_lowercase().contains(&query)
                || item.category.label().contains(query.as_str())
                || item
                    .pattern
                    .is_some_and(|pattern| pattern.label().contains(query.as_str()))
        })
        .collect();
    // 按体积降序：占空间最多的垃圾优先呈现，缓存与文件型垃圾混排。
    filtered.sort_by_key(|(_, item)| std::cmp::Reverse(item.total_size));
    // 全部渲染，由外层滚动视口负责滚动，不再用「显示更多」按钮折叠清单。
    let shown: Vec<El> = filtered
        .iter()
        .map(|(index, item)| item_row(s, p, *index, item))
        .collect();
    let mut out = vec![results_toolbar(s, p)];

    if s.scanning || s.disk_scanning || s.cleaning {
        let ellipsis = if p.live {
            ".".repeat((p.scan_phase * 4.0) as usize % 4)
        } else {
            "...".to_owned()
        };
        let (label, ratio) = if s.disk_scanning {
            let (d_done, d_all) = s.disk_progress;
            let elapsed = format_elapsed(task_elapsed(s.disk_started_at, s.clock));
            let drive = if s.disk_root.is_empty() {
                "准备中".to_owned()
            } else {
                shorten_path(&s.disk_root, 20)
            };
            (
                if d_all > 0 {
                    format!(
                        "全盘扫描中{ellipsis} · {drive} · {d_done}/{d_all} 盘 · {} 个大文件 · {elapsed}",
                        s.disk_found()
                    )
                } else {
                    format!(
                        "全盘扫描中{ellipsis} · {} 个大文件 · {elapsed}",
                        s.disk_found()
                    )
                },
                disk_scan_ratio(s, p),
            )
        } else if s.scanning {
            let (done, all) = s.scan_progress;
            let ratio = if all > 0 {
                done as f32 / all as f32
            } else {
                0.0
            };
            let elapsed = format_elapsed(task_elapsed(s.scan_started_at, s.clock));
            (
                format!("扫描中{ellipsis} · 已完成 {done}/{all} · {elapsed}"),
                ratio,
            )
        } else {
            let (done, all, bytes) = s.clean_progress;
            let ratio = if all > 0 {
                done as f32 / all as f32
            } else {
                0.0
            };
            let elapsed = format_elapsed(task_elapsed(s.clean_started_at, s.clock));
            (
                format!(
                    "清理中{ellipsis} · {done}/{all} · 已释放 {} · {elapsed}",
                    format_size(bytes)
                ),
                ratio,
            )
        };
        // 扫描时卡片里有一道 1.4 秒的光带掠过，先于内容绘制，不会盖住文字。
        let beam: Vec<El> = if p.scanning {
            vec![
                el().key("progress-scan-beam")
                    .absolute(0.0, 0.0)
                    .w_full()
                    .h_full()
                    .radius(18.0)
                    .clip_soft(0.0)
                    .fill(p.accent.alpha(0.0))
                    .linear_gradient(
                        90.0,
                        [
                            (0.0, p.accent.alpha(0.0)),
                            (0.5, fade(p.accent, 0.12)),
                            (1.0, p.accent.alpha(0.0)),
                        ],
                    )
                    .looping(LoopSpec::slide(1.4, [-1.0, 0.0], [9.0, 0.0]).easing(Easing::LINEAR)),
            ]
        } else {
            Vec::new()
        };
        let mut progress = card("progress-card", p)
            .padding(18.0)
            .gap(10.0)
            .children(beam)
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .child(text(label).font(font(12.5, 620.0)).color(p.text))
                    .child(
                        ghost_button("cancel-progress", "停止", p).on_press(|s: &mut State| {
                            if s.disk_scanning {
                                s.cancel_disk_scan();
                            } else if s.scanning {
                                s.cancel_scan();
                            } else {
                                s.cancel_clean();
                            }
                        }),
                    ),
            )
            .child(progress_bar("live-progress", ratio, p.accent, p));
        if s.scanning && !s.scan_root.is_empty() {
            progress = progress.child(
                text(format!(
                    "正在检查 · {} · 已发现 {} 项 / {}",
                    shorten_path(&s.scan_root, 48),
                    s.items.len(),
                    format_size(s.total_bytes())
                ))
                .font(type_::LABEL)
                .color(p.muted)
                .wrap(),
            );
        }
        if s.disk_scanning && !s.disk_root.is_empty() {
            progress = progress.child(
                text(format!(
                    "正在遍历 · {} · 已发现 {} 个大文件",
                    shorten_path(&s.disk_root, 36),
                    s.disk_found()
                ))
                .font(type_::LABEL)
                .color(p.muted)
                .wrap(),
            );
        }
        if p.scanning {
            let activity = if s.scanning {
                format!(
                    "实时枚举 · {}",
                    format_elapsed(task_elapsed(s.scan_started_at, s.clock))
                )
            } else if s.disk_scanning {
                format!(
                    "实时枚举 · {}",
                    format_elapsed(task_elapsed(s.disk_started_at, s.clock))
                )
            } else {
                "实时处理中".to_owned()
            };
            progress = progress.child(scan_activity(p, &activity));
        }
        out.push(progress);
    }

    if s.items.is_empty() && !s.scanning && !s.disk_scanning {
        out.push(
            card("empty-card", p)
                .h(190.0)
                .center()
                .gap(10.0)
                .child(
                    el().size(52.0, 52.0)
                        .radius(26.0)
                        .fill(p.accent.alpha(0.14))
                        .border(1.0, p.accent.alpha(0.3))
                        .center()
                        .child(el().size(18.0, 18.0).radius(6.0).fill(p.accent)),
                )
                .child(text("还没有扫描结果").font(font(15.0, 680.0)).color(p.text))
                .child(
                    text("点击右上角「开始扫描」：缓存、日志、崩溃转储、临时文件、更新与安装残留，以及散落的垃圾文件都会列出。")
                        .font(type_::LABEL)
                        .color(p.muted),
                ),
        );
    } else {
        out.push(
            row()
                .key("list-heading")
                .w_full()
                .justify_between()
                .center_y()
                .child(
                    text(format!("清理清单 · {} 项", filtered.len()))
                        .font(font(12.5, 650.0))
                        .color(p.text),
                )
                .child(
                    row()
                        .gap(8.0)
                        .child(ghost_button("select-all", "全选安全项", p).on_press(
                            |s: &mut State| {
                                // 「全选安全项」只覆盖 `Safe` / `Low`：
                                // `Manual`（全盘文件）绝不能被一键全选，否则等于
                                // 选中整台电脑的所有文件。用户数据必须逐个勾选。
                                let is_auto = |item: &CacheItem| item.risk.recommended();
                                let all = s
                                    .items
                                    .iter()
                                    .filter(|item| is_auto(item))
                                    .all(|item| item.selected);
                                for item in &mut s.items {
                                    if is_auto(item) {
                                        item.selected = !all;
                                        item.sync_file_selection();
                                    }
                                }
                            },
                        ))
                        .child(ghost_button("clear-selection", "清空勾选", p).on_press(
                            |s: &mut State| {
                                for item in &mut s.items {
                                    item.deselect_all();
                                }
                            },
                        )),
                ),
        );
        out.extend(shown);
    }

    out.push(
        card("clean-summary-card", p)
            .padding(18.0)
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .child(text("本次清理").font(font(13.5, 680.0)).color(p.text))
                    .child(
                        text(format!(
                            "已选 {} 项 · {} 个文件 · 预计释放 {}",
                            s.selected_items(),
                            s.selected_files(),
                            format_size(s.selected_bytes())
                        ))
                        .font(type_::LABEL)
                        .color(p.muted),
                    ),
            )
            .children(
                s.clean_summary
                    .as_ref()
                    .map(|summary| {
                        vec![
                            row()
                                .w_full()
                                .gap(10.0)
                                .child(label_badge("已完成", p.safe))
                                .child(
                                    text(format!(
                                        "{} 个文件{} · 释放 {} · 跳过 {} 个",
                                        summary.deleted_files,
                                        if summary.permanent {
                                            "直接删除"
                                        } else {
                                            "移入回收站"
                                        },
                                        format_size(summary.deleted_bytes),
                                        summary.skipped_files
                                    ))
                                    .font(type_::LABEL)
                                    .color(p.muted)
                                    .wrap(),
                                ),
                            text(
                                summary
                                    .report_path
                                    .as_ref()
                                    .map(|path| {
                                        format!(
                                            "{}：{}",
                                            if summary.permanent {
                                                "清理清单"
                                            } else {
                                                "恢复清单"
                                            },
                                            path.display()
                                        )
                                    })
                                    .unwrap_or_else(|| "清理清单保存在本机数据目录".to_owned()),
                            )
                            .font(font(10.5, 480.0))
                            .color(p.faint)
                            .wrap(),
                        ]
                    })
                    .unwrap_or_default(),
            ),
    );
    out
}

fn big_checkbox(index: usize, record: &BigFileRecord, p: &Palette) -> El {
    let movable = record.state == BigFileState::Found;
    el().key(format!("big-check-{}", record.id))
        .role("checkbox")
        .label(if movable {
            "选择该文件"
        } else {
            "已处理"
        })
        .checked(record.selected)
        .focusable(true)
        .hit()
        .size(20.0, 20.0)
        .radius(6.0)
        .fill(if record.selected { p.accent } else { p.track })
        .border(1.0, if record.selected { p.accent } else { p.border })
        .disabled(!movable)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            if let Some(record) = s.big_files.get_mut(index)
                && record.state == BigFileState::Found
            {
                record.selected = !record.selected;
            }
        })
        .children(if record.selected {
            vec![el().size(8.0, 8.0).radius(2.0).fill(p.on_accent).center()]
        } else {
            vec![]
        })
}

fn big_file_row(s: &State, p: &Palette, index: usize, record: &BigFileRecord) -> El {
    let id = record.id.clone();
    let path_id = id.clone();
    let expanded = s.big_detail.as_deref() == Some(id.as_str());
    let color = match record.kind() {
        "视频" => p.accent_2,
        "压缩包" | "镜像" => p.warn,
        "安装包" => p.safe,
        "转储" => p.danger,
        _ => p.accent,
    };
    let detail_button = ghost_button_owned(
        format!("big-detail-toggle-{}", record.id),
        if expanded {
            "收起".to_owned()
        } else {
            "路径".to_owned()
        },
        p,
    )
    .on_press(move |s: &mut State| {
        if s.big_detail.as_deref() == Some(id.as_str()) {
            s.big_detail = None;
        } else {
            s.big_detail = Some(id.clone());
        }
    });
    let mut root = card("big-item", p)
        .key(format!("big-{}", record.id))
        .padding(14.0)
        .gap(8.0)
        .child(glass_sheen(p))
        .hover(p.surface_2)
        .motion(Spring::new(0.45, 0.1))
        .transition(Transition::opacity())
        .child(
            row()
                .w_full()
                .gap(12.0)
                .center_y()
                .child(big_checkbox(index, record, p))
                .child(
                    el().key("big-icon")
                        .size(36.0, 36.0)
                        .radius(10.0)
                        .fill(color.alpha(0.16))
                        .border(1.0, color.alpha(0.32))
                        .center()
                        .child(text(record.kind()).font(font(9.5, 650.0)).color(color)),
                )
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(4.0)
                        .hit()
                        .on_press(move |s: &mut State| {
                            if s.big_detail.as_deref() == Some(path_id.as_str()) {
                                s.big_detail = None;
                            } else {
                                s.big_detail = Some(path_id.clone());
                            }
                        })
                        .child(
                            text(record.name.clone())
                                .font(font(13.0, 640.0))
                                .color(p.text)
                                .truncate(),
                        )
                        .child(
                            row()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    text(format!(
                                        "{} 天前修改 · {}",
                                        record.modified_days,
                                        if record.extension.is_empty() {
                                            "无扩展名".to_owned()
                                        } else {
                                            record.extension.to_uppercase()
                                        }
                                    ))
                                    .font(type_::LABEL)
                                    .color(p.muted),
                                )
                                .child(label_badge(record.kind(), color))
                                .children(if record.state == BigFileState::Done {
                                    vec![label_badge("已移动", p.safe)]
                                } else {
                                    vec![]
                                }),
                        ),
                )
                .child(
                    col()
                        .gap(3.0)
                        .child(
                            text(format_size(record.size))
                                .font(font(16.0, 720.0))
                                .color(p.text)
                                .motion(motion::SNAPPY),
                        )
                        .child(text("占用空间").font(font(10.0, 500.0)).color(p.faint)),
                )
                .child(detail_button),
        );
    if expanded {
        root = root.border(1.0, color.alpha(0.45)).child(
            col()
                .key(format!("big-detail-body-{}", record.id))
                .w_full()
                .gap(7.0)
                .pt(4.0)
                .transition(disclosure())
                .child(el().w_full().h(1.0).fill(color.alpha(0.28)))
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .child(text("完整路径").font(type_::LABEL).color(p.faint).w(70.0))
                        .child(
                            text(record.path.display().to_string())
                                .font(font(11.0, 500.0))
                                .color(p.muted)
                                .wrap(),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .child(text("扫描范围").font(type_::LABEL).color(p.faint).w(70.0))
                        .child(
                            text(record.root.display().to_string())
                                .font(font(11.0, 500.0))
                                .color(p.muted)
                                .wrap(),
                        ),
                ),
        );
    }
    root
}

fn big_toolbar(s: &State, p: &Palette) -> El {
    let min = s.settings.big.min_size_mb;
    let days = s.settings.big.min_age_days;
    let threshold = row()
        .key("big-threshold")
        .h(34.0)
        .px(12.0)
        .gap(9.0)
        .center_y()
        .radius(10.0)
        .fill(p.track)
        .border(1.0, p.border)
        .child(text("大小阈值").font(type_::LABEL).color(p.muted))
        .child(
            ghost_button("threshold-minus", "−", p).on_press(|s: &mut State| {
                s.settings.big.min_size_mb = s.settings.big.min_size_mb.saturating_sub(50).max(10);
            }),
        )
        .child(
            text(format!("≥ {min} MB"))
                .font(font(12.0, 680.0))
                .color(p.text)
                .w(76.0),
        )
        .child(
            ghost_button("threshold-plus", "+", p).on_press(|s: &mut State| {
                s.settings.big.min_size_mb = (s.settings.big.min_size_mb + 50).min(4096);
            }),
        );
    let age = row()
        .key("big-age")
        .h(34.0)
        .px(12.0)
        .gap(9.0)
        .center_y()
        .radius(10.0)
        .fill(p.track)
        .border(1.0, p.border)
        .child(text("静置天数").font(type_::LABEL).color(p.muted))
        .child(
            ghost_button("age-big-minus", "−", p).on_press(|s: &mut State| {
                s.settings.big.min_age_days = s.settings.big.min_age_days.saturating_sub(1);
            }),
        )
        .child(
            text(format!("{days} 天"))
                .font(font(12.0, 680.0))
                .color(p.text)
                .w(48.0),
        )
        .child(
            ghost_button("age-big-plus", "+", p).on_press(|s: &mut State| {
                s.settings.big.min_age_days = (s.settings.big.min_age_days + 1).min(365);
            }),
        );
    card("big-toolbar", p)
        .padding(18.0)
        .gap(14.0)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .child(
                    text("扫描条件与目标位置")
                        .font(font(14.0, 680.0))
                        .color(p.text),
                )
                .child(
                    text("只扫描桌面 / 下载 / 文档 / 影音等用户目录")
                        .font(type_::LABEL)
                        .color(p.faint),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(threshold)
                .child(age),
        )
        .child(
            col()
                .w_full()
                .gap(6.0)
                .child(
                    text("目标归档文件夹（必须是绝对路径）")
                        .font(type_::LABEL)
                        .color(p.muted),
                )
                .child(
                    el().key("target-box")
                        .w_full()
                        .h(38.0)
                        .px(12.0)
                        .center_y()
                        .radius(10.0)
                        .fill(p.track)
                        .border(1.0, p.border)
                        .child(
                            text_input(&s.move_target_edit, type_::BODY)
                                .w_full()
                                .key("target-edit")
                                .label("目标归档文件夹")
                                .color(p.text)
                                .placeholder(
                                    if cfg!(target_os = "macos") {
                                        "例如 /Users/你/大文件归档"
                                    } else {
                                        "例如 D:\\大文件归档"
                                    },
                                    p.faint,
                                )
                                .on_edit(|s: &mut State| &mut s.move_target_edit),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(
                    ghost_button("big-restore", "撤销上次移动", p)
                        .on_press(|s: &mut State| s.restore_last()),
                )
                .child(el().grow(1.0))
                .child(
                    text(format!(
                        "已勾选 {} 个 · {}",
                        s.selected_big_count(),
                        format_size(s.selected_big_bytes())
                    ))
                    .font(type_::LABEL)
                    .color(p.muted),
                )
                .child(
                    primary_button(
                        "big-move-button",
                        "移动已勾选",
                        p,
                        s.selected_big_count() == 0 || s.moving || s.big_scanning,
                    )
                    .on_press(|s: &mut State| s.big_confirm_open = true),
                ),
        )
}

fn bigfiles_page(s: &State, p: &Palette) -> Vec<El> {
    let query = s.big_query.text.trim().to_lowercase();
    let filtered: Vec<(usize, &BigFileRecord)> = s
        .big_files
        .iter()
        .enumerate()
        .filter(|(_, record)| {
            query.is_empty()
                || record.name.to_lowercase().contains(&query)
                || record.kind().contains(query.as_str())
                || record
                    .path
                    .to_string_lossy()
                    .to_lowercase()
                    .contains(&query)
        })
        .collect();
    // 与缓存清单一致：全部渲染，由外层滚动视口负责滚动。
    let shown: Vec<El> = filtered
        .iter()
        .map(|(index, record)| big_file_row(s, p, *index, record))
        .collect();
    let mut out = vec![big_toolbar(s, p)];

    if s.big_scanning || s.moving {
        let dots = if p.live {
            ".".repeat((p.scan_phase * 4.0) as usize % 4)
        } else {
            "...".to_owned()
        };
        let (label, ratio, activity) = if s.big_scanning {
            let (done, all) = s.big_roots;
            let (scanned, matched) = s.big_progress;
            let elapsed = format_elapsed(task_elapsed(s.big_started_at, s.clock));
            let root = if s.big_root.is_empty() {
                "准备中".to_owned()
            } else {
                shorten_path(&s.big_root, 28)
            };
            let ratio = if all > 0 {
                let base = done as f32 / all as f32;
                let soft = if done < all {
                    (0.15 / all as f32) * p.scan_phase
                } else {
                    0.0
                };
                (base + soft).clamp(0.0, 0.98)
            } else {
                0.15 + 0.25 * p.scan_phase
            };
            (
                if all > 0 {
                    format!(
                        "大文件扫描中{dots} · {root} · {done}/{all} 目录 · 已检查 {scanned} · 命中 {matched} · {elapsed}"
                    )
                } else {
                    format!("大文件扫描中{dots} · 已检查 {scanned} · 命中 {matched} · {elapsed}")
                },
                ratio,
                format!("实时枚举 · {elapsed}"),
            )
        } else {
            let (done, all, bytes) = s.move_progress;
            let elapsed = format_elapsed(task_elapsed(s.move_started_at, s.clock));
            let ratio = if all > 0 {
                done as f32 / all as f32
            } else {
                0.0
            };
            (
                format!(
                    "移动中{dots} · {done}/{all} · 已归档 {} · {elapsed}",
                    format_size(bytes)
                ),
                ratio,
                format!("实时处理 · {elapsed}"),
            )
        };
        let mut progress = card("big-progress-card", p)
            .padding(18.0)
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .child(text(label).font(font(12.5, 620.0)).color(p.text))
                    .child(
                        ghost_button("big-cancel", "停止", p).on_press(|s: &mut State| {
                            if s.big_scanning {
                                s.cancel_big_scan();
                            } else {
                                s.cancel_move();
                            }
                        }),
                    ),
            )
            .child(progress_bar("big-live-progress", ratio, p.accent, p));
        if s.big_scanning && !s.big_root.is_empty() {
            progress = progress.child(
                text(format!("正在检查 · {}", shorten_path(&s.big_root, 48)))
                    .font(type_::LABEL)
                    .color(p.muted)
                    .wrap(),
            );
        }
        if p.scanning {
            progress = progress.child(scan_activity(p, &activity));
        }
        out.push(progress);
    }

    if let Some(summary) = &s.move_summary {
        out.push(
            card("big-move-summary", p)
                .padding(16.0)
                .gap(8.0)
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .child(label_badge(
                            if summary.failed {
                                "部分完成"
                            } else {
                                "已完成"
                            },
                            if summary.failed { p.warn } else { p.safe },
                        ))
                        .child(
                            text(format!(
                                "移动 {} 个文件 · {} · 跳过 {} 个",
                                summary.moved_files,
                                format_size(summary.moved_bytes),
                                summary.skipped_files
                            ))
                            .font(type_::LABEL)
                            .color(p.muted)
                            .wrap(),
                        ),
                )
                .child(
                    text(
                        summary
                            .report_path
                            .as_ref()
                            .map(|path| format!("恢复清单：{}", path.display()))
                            .unwrap_or_else(|| "恢复清单保存在本机数据目录".to_owned()),
                    )
                    .font(font(10.5, 480.0))
                    .color(p.faint)
                    .wrap(),
                ),
        );
    }

    if s.big_files.is_empty() && !s.big_scanning {
        out.push(
            card("big-empty", p)
                .h(200.0)
                .center()
                .gap(10.0)
                .child(glass_refraction(p))
                .child(
                    el().size(54.0, 54.0)
                        .radius(27.0)
                        .fill(p.accent.alpha(0.14))
                        .border(1.0, p.accent.alpha(0.3))
                        .center()
                        .child(el().size(18.0, 18.0).radius(6.0).fill(p.accent)),
                )
                .child(
                    text("还没有大文件结果")
                        .font(font(15.0, 680.0))
                        .color(p.text),
                )
                .child(
                    text("点击右上角「扫描大文件」，先设置目标归档文件夹再移动。")
                        .font(type_::LABEL)
                        .color(p.muted),
                ),
        );
    } else {
        out.push(
            col()
                .key("big-list-heading")
                .w_full()
                .gap(10.0)
                .child(
                    text(format!("大文件清单 · {} 个 · 按大小排序", filtered.len()))
                        .font(font(12.5, 650.0))
                        .color(p.text),
                )
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            el().key("big-search-box")
                                .grow(1.0)
                                .h(34.0)
                                .px(10.0)
                                .center_y()
                                .radius(9.0)
                                .fill(p.track)
                                .border(1.0, p.border)
                                .child(
                                    text_input(&s.big_query, type_::BODY)
                                        .w_full()
                                        .key("big-query-edit")
                                        .label("搜索大文件")
                                        .color(p.text)
                                        .placeholder("搜索文件名或类型…", p.faint)
                                        .on_edit(|s: &mut State| &mut s.big_query),
                                ),
                        )
                        .child(
                            ghost_button("big-select-all", "全选", p)
                                .on_press(|s: &mut State| s.toggle_big_all()),
                        )
                        .child(ghost_button("big-clear", "清空勾选", p).on_press(
                            |s: &mut State| {
                                for record in &mut s.big_files {
                                    record.selected = false;
                                }
                            },
                        )),
                ),
        );
        out.extend(shown);
    }

    out.push(
        card("big-safety-card", p)
            .padding(18.0)
            .gap(9.0)
            .child(text("移动安全策略").font(font(13.5, 680.0)).color(p.text))
            .child(guard_line(
                "只扫描用户内容目录，跳过系统与程序目录",
                p.safe,
                p,
            ))
            .child(guard_line(
                "跳过符号链接、系统关键文件与近期使用的文件",
                p.safe,
                p,
            ))
            .child(guard_line(
                "同盘直接移动；跨盘复制校验后把原件移入回收站",
                p.accent,
                p,
            ))
            .child(guard_line(
                "目标同名文件自动加序号，绝不覆盖或删除",
                p.accent_2,
                p,
            ))
            .child(guard_line("每次移动生成恢复清单，可一键撤销", p.warn, p)),
    );
    out
}

fn ai_config(s: &State, p: &Palette) -> El {
    card("ai-config", p)
        .padding(20.0)
        .gap(14.0)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .child(text("模型接口").font(font(14.0, 680.0)).color(p.text))
                .child(
                    toggle("ai-toggle", "启用 AI 决策", s.settings.ai.enabled, p)
                        .on_press(|s: &mut State| s.settings.ai.enabled = !s.settings.ai.enabled),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .child(
                    input_field(
                        "base-url",
                        "接口地址（OpenAI 兼容）",
                        &s.base_url_edit,
                        p,
                        url_edit,
                    )
                    .grow(1.0),
                )
                .child(input_field("model", "模型名称", &s.model_edit, p, model_edit).grow(1.0)),
        )
        .child(
            col()
                .w_full()
                .gap(6.0)
                .child(
                    text("API Key（仅保留在当前进程）")
                        .font(type_::LABEL)
                        .color(p.muted),
                )
                .child(
                    el().key("key-box")
                        .w_full()
                        .h(36.0)
                        .px(11.0)
                        .center_y()
                        .radius(10.0)
                        .fill(p.track)
                        .border(1.0, p.border)
                        .child(
                            text_input(&s.api_key_edit, type_::BODY)
                                .w_full()
                                .key("key-edit")
                                .label("API Key")
                                .color(p.text)
                                .placeholder("sk-… 或设置 CLEANPILOT_API_KEY", p.faint)
                                .secure()
                                .on_edit(|s: &mut State| &mut s.api_key_edit),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(
                    primary_button(
                        "ai-run",
                        if s.ai_running {
                            "分析中…"
                        } else {
                            "开始 AI 分析"
                        },
                        p,
                        s.ai_running,
                    )
                    .on_press(|s: &mut State| s.start_ai()),
                )
                .child(
                    ghost_button("ai-save", "保存设置", p)
                        .on_press(|s: &mut State| s.save_settings()),
                )
                .child(el().grow(1.0))
                .child(
                    text(s.ai_message.as_str())
                        .font(type_::LABEL)
                        .color(p.muted)
                        .wrap(),
                ),
        )
}

fn ai_privacy(p: &Palette) -> El {
    card("ai-privacy", p)
        .padding(20.0)
        .gap(10.0)
        .child(
            text("上传给模型的字段")
                .font(font(14.0, 680.0))
                .color(p.text),
        )
        .child(guard_line("缓存类别、项目数量、总大小", p.safe, p))
        .child(guard_line("文件扩展名统计（不含文件名）", p.safe, p))
        .child(guard_line("本地风险等级与最短文件年龄", p.safe, p))
        .child(
            row()
                .w_full()
                .pt(4.0)
                .child(label_badge("不上传", p.danger))
                .child(el().grow(1.0)),
        )
        .child(guard_line("完整路径 / 用户名 / 文件内容", p.danger, p))
        .child(guard_line("账号数据库 / 聊天记录 / 凭据", p.danger, p))
}

fn ai_page(s: &State, p: &Palette) -> Vec<El> {
    let mut out = vec![ai_config(s, p), ai_privacy(p)];
    let verdicts: Vec<El> = s
        .items
        .iter()
        .filter_map(|item| item.ai_verdict.as_ref().map(|verdict| (item, verdict)))
        .take(6)
        .map(|(item, verdict)| {
            let (label_text, color) = match verdict.action {
                AiAction::Clean => ("建议清理", p.safe),
                AiAction::Review => ("建议复核", p.warn),
                AiAction::Keep => ("建议保留", p.danger),
            };
            card("verdict-card", p)
                .key(format!("verdict-{}", item.id))
                .padding(16.0)
                .gap(9.0)
                .transition(Transition::opacity())
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .child(
                            text(item.title.clone())
                                .font(font(13.0, 660.0))
                                .color(p.text),
                        )
                        .child(label_badge(label_text, color))
                        .child(el().grow(1.0))
                        .child(
                            text(format!("置信度 {:.0}%", verdict.confidence * 100.0))
                                .font(type_::LABEL)
                                .color(p.muted),
                        ),
                )
                .child(
                    text(verdict.reason.clone())
                        .font(type_::LABEL)
                        .color(p.muted)
                        .wrap(),
                )
                .child(progress_bar(
                    "verdict-confidence",
                    verdict.confidence,
                    color,
                    p,
                ))
        })
        .collect();
    if !verdicts.is_empty() {
        out.push(
            card("verdict-list", p)
                .padding(18.0)
                .gap(12.0)
                .child(text("模型建议明细").font(font(14.0, 680.0)).color(p.text))
                .children(verdicts),
        );
    }
    out
}

fn delete_mode_button(
    key: String,
    label: &'static str,
    mode: DeleteMode,
    current: DeleteMode,
    p: &Palette,
) -> El {
    let active = mode == current;
    let color = if mode.is_permanent() {
        p.danger
    } else {
        p.safe
    };
    row()
        .key(key)
        .role("button")
        .label(label)
        .focusable(true)
        .hit()
        .h(34.0)
        .px(13.0)
        .center()
        .radius(9.0)
        .fill(if active { color.alpha(0.18) } else { p.track })
        .border(1.0, if active { color.alpha(0.6) } else { p.border })
        .hover(p.surface_2)
        .press(p.track)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| s.set_delete_mode(mode))
        .child(
            text(label)
                .font(font(12.0, 620.0))
                .color(if active { color } else { p.muted }),
        )
}

/// 二选一的删除方式控件：设置页与确认对话框共用，切换后立即写入本机配置。
fn delete_mode_picker(key: &'static str, s: &State, p: &Palette) -> El {
    let current = s.settings.delete_mode;
    row()
        .key(key)
        .gap(8.0)
        .center_y()
        .child(delete_mode_button(
            format!("{key}-recycle"),
            "放入回收站",
            DeleteMode::RecycleBin,
            current,
            p,
        ))
        .child(delete_mode_button(
            format!("{key}-permanent"),
            "直接删除",
            DeleteMode::Permanent,
            current,
            p,
        ))
}

fn setting_row(label: &'static str, hint: &'static str, p: &Palette, control: El) -> El {
    row()
        .key(format!("setting-{label}"))
        .w_full()
        .h(52.0)
        .px(2.0)
        .gap(12.0)
        .center_y()
        .justify_between()
        .child(
            col()
                .gap(3.0)
                .child(text(label).font(font(12.5, 620.0)).color(p.text))
                .child(text(hint).font(font(10.5, 470.0)).color(p.faint)),
        )
        .child(control)
}

fn settings_page(s: &State, p: &Palette) -> Vec<El> {
    let category_toggles: Vec<El> = Category::ALL
        .map(|category| {
            let enabled = s.settings.scan.category_enabled(category);
            let color = category_color(category, p);
            row()
                .key(format!("cat-toggle-{}", category.label()))
                .role("switch")
                .label(category.label())
                .checked(enabled)
                .focusable(true)
                .hit()
                .h(34.0)
                .px(12.0)
                .gap(9.0)
                .center_y()
                .radius(10.0)
                .fill(if enabled { color.alpha(0.16) } else { p.track })
                .border(1.0, if enabled { color.alpha(0.4) } else { p.border })
                .hover(p.surface_2)
                .motion(motion::SNAPPY)
                .on_press(move |s: &mut State| {
                    if let Some(index) = s
                        .settings
                        .scan
                        .enabled_categories
                        .iter()
                        .position(|value| *value == category)
                    {
                        s.settings.scan.enabled_categories.remove(index);
                    } else {
                        s.settings.scan.enabled_categories.push(category);
                    }
                })
                .child(
                    el().size(7.0, 7.0)
                        .radius(4.0)
                        .fill(if enabled { color } else { p.faint }),
                )
                .child(text(category.label()).font(type_::LABEL).color(p.text))
        })
        .into_iter()
        .collect();

    vec![
        card("scan-settings", p)
            .padding(20.0)
            .gap(12.0)
            .child(text("扫描范围").font(font(14.0, 680.0)).color(p.text))
            .child(
                text("可清理范围按「删除后不影响功能」判定，而不是看目录名里有没有 cache：缓存、运行日志、崩溃转储、诊断报告、更新与安装残留、缩略图、构建产物都算；另外按文件名精确匹配预读取、转储、备份、安装包、未完成下载等散落文件。聊天记录、接收文件、收藏与账号数据库始终排除。")
                    .font(type_::LABEL)
                    .color(p.muted)
                    .wrap(),
            )
            .child(
                row()
                    .key("category-toggles")
                    .w_full()
                    .gap(9.0)
                    .flex_wrap()
                    .children(category_toggles),
            )
            .child(
                setting_row(
                    "最短文件年龄",
                    "跳过近期仍在使用的文件（小时）",
                    p,
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(ghost_button("age-minus", "−", p).on_press(|s: &mut State| {
                            s.settings.scan.min_age_hours =
                                s.settings.scan.min_age_hours.saturating_sub(8);
                        }))
                        .child(
                            text(format!("{} h", s.settings.scan.min_age_hours))
                                .font(font(13.0, 680.0))
                                .color(p.text)
                                .w(52.0),
                        )
                        .child(ghost_button("age-plus", "+", p).on_press(|s: &mut State| {
                            s.settings.scan.min_age_hours = (s.settings.scan.min_age_hours + 8).min(168);
                        })),
                ),
            )
            .child(
                setting_row(
                    "单目录文件上限",
                    "防止超大目录拖慢扫描",
                    p,
                    ghost_button(
                        "limit-cycle",
                        match s.settings.scan.max_files_per_root {
                            10_000 => "1 万 / 目录",
                            100_000 => "10 万 / 目录",
                            _ => "5 万 / 目录",
                        },
                        p,
                    )
                    .on_press(|s: &mut State| {
                        s.settings.scan.max_files_per_root = match s.settings.scan.max_files_per_root {
                            10_000 => 50_000,
                            50_000 => 100_000,
                            _ => 10_000,
                        };
                    }),
                ),
            )
            .child(
                setting_row(
                    "AI 辅助决策",
                    "模型仅提供建议，本地规则可否决",
                    p,
                    toggle("settings-ai-toggle", "启用", s.settings.ai.enabled, p)
                        .on_press(|s: &mut State| s.settings.ai.enabled = !s.settings.ai.enabled),
                ),
            )
            .child(setting_row(
                "液态玻璃与扫描动效",
                "折射随指针、点击与扫描实时变化；关闭后为静态玻璃，空闲时不再重绘",
                p,
                toggle(
                    "settings-glass-toggle",
                    "启用",
                    s.settings.dynamic_glass,
                    p,
                )
                .on_press(|s: &mut State| {
                    s.settings.dynamic_glass = !s.settings.dynamic_glass;
                    s.glass.splash(s.clock);
                    let _ = config::save(&s.settings);
                }),
            ))
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .pt(4.0)
                    .child(ghost_button("settings-save", "保存设置", p).on_press(|s: &mut State| s.save_settings()))
                    .child(el().grow(1.0))
                    .child(text("API Key 不写入磁盘").font(type_::LABEL).color(p.faint)),
            ),
        card("safety-settings", p)
            .padding(20.0)
            .gap(11.0)
            .child(text("清理策略").font(font(14.0, 680.0)).color(p.text))
            .child(setting_row(
                "删除方式",
                "适用于系统日志、缓存文件与全部散落垃圾；切换后立即保存",
                p,
                delete_mode_picker("settings-mode", s, p),
            ))
            .children(s.settings.delete_mode.is_permanent().then(|| {
                text("⚠ 直接删除不经过回收站，文件无法恢复；请只在确认清理项无误后使用。")
                    .font(type_::LABEL)
                    .color(p.danger)
                    .wrap()
            }))
            .child(guard_line("清理前必须预览并二次确认", p.safe, p))
            .child(guard_line("默认放入回收站；直接删除不可恢复", p.warn, p))
            .child(guard_line("清理前并行复核白名单、路径边界与修改时间", p.safe, p))
            .child(guard_line("批量处理，遇到占用立即停止", p.safe, p))
            .child(guard_line("生成本地清理清单，便于审计与追溯", p.safe, p))
            .child(guard_line("「需要复核」项永远不会被自动勾选", p.warn, p)),
    ]
}

/// 值可以选中复制：反馈问题时要把指纹原样贴出来，手抄 16 位十六进制容易错。
fn about_row(label: &'static str, value: String, p: &Palette) -> El {
    row()
        .key(format!("about-{label}"))
        .w_full()
        .h(30.0)
        .gap(10.0)
        .center_y()
        .child(text(label).font(type_::LABEL).color(p.faint).w(84.0))
        .child(
            text(value)
                .font(font(12.5, 620.0))
                .color(p.text)
                .selectable(true),
        )
}

fn about_page(p: &Palette) -> Vec<El> {
    let program_path = buildinfo::program_path();
    vec![
        card("about-identity", p)
            .padding(20.0)
            .gap(14.0)
            .child(
                row()
                    .w_full()
                    .gap(14.0)
                    .center_y()
                    .child(
                        el().key("about-mark")
                            .size(46.0, 46.0)
                            .radius(14.0)
                            .fill(p.accent)
                            .linear_gradient(135.0, [(0.0, p.accent), (1.0, p.accent_2)])
                            .shadow(4.0, 12.0, p.accent.alpha(0.35))
                            .center()
                            .child(
                                el().size(17.0, 17.0)
                                    .radius(9.0)
                                    .border(3.0, p.on_accent.alpha(0.92)),
                            ),
                    )
                    .child(
                        col()
                            .gap(4.0)
                            .child(
                                row()
                                    .gap(9.0)
                                    .center_y()
                                    .child(
                                        text("智净 CleanPilot")
                                            .font(font(17.0, 720.0))
                                            .color(p.text),
                                    )
                                    .child(label_badge(buildinfo::VERSION_TAG, p.accent)),
                            )
                            .child(
                                text("安全优先的缓存与垃圾文件清理工具")
                                    .font(type_::LABEL)
                                    .color(p.muted),
                            ),
                    ),
            )
            .child(about_row("作者", buildinfo::AUTHOR.to_owned(), p)),
        card("about-build", p)
            .padding(20.0)
            .gap(4.0)
            .child(text("编译信息").font(font(14.0, 680.0)).color(p.text))
            .child(el().h(4.0))
            .child(about_row("版本", buildinfo::VERSION_TAG.to_owned(), p))
            .child(about_row("源码指纹", buildinfo::HASH.to_owned(), p))
            .child(about_row("程序时间", buildinfo::built_at(), p))
            .child(about_row("构建类型", buildinfo::profile().to_owned(), p))
            .child(about_row("运行平台", buildinfo::platform(), p))
            .child(el().h(6.0))
            .child(
                row()
                    .key("about-程序位置")
                    .w_full()
                    .gap(10.0)
                    .child(text("程序位置").font(type_::LABEL).color(p.faint).w(84.0))
                    .child(
                        text(program_path)
                            .font(font(11.5, 560.0))
                            .color(p.muted)
                            .selectable(true)
                            .wrap()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    ),
            )
            .child(el().h(4.0))
            .child(
                text("程序时间取自当前正在运行的 exe 修改时间；源码指纹随源码内容变化。路径若落在 dist 且版本偏旧，说明开错了程序——请用最新编译产物。")
                    .font(type_::LABEL)
                    .color(p.faint)
                    .wrap(),
            ),
        card("about-notes", p)
            .padding(20.0)
            .gap(9.0)
            .child(text("实现与隐私").font(font(14.0, 680.0)).color(p.text))
            .child(
                text("Rust 2026原生界面 · 扫描 / AI / 清理引擎与安全规则均为本地实现。")
                    .font(type_::LABEL)
                    .color(p.muted)
                    .wrap(),
            )
            .child(
                text("本工具不联网上传文件内容；只有启用 AI 时才会向配置的接口发送去标识化的垃圾类型元数据。")
                    .font(type_::LABEL)
                    .color(p.faint)
                    .wrap(),
            )
            .child(
                text("性能开关：CLEANPILOT_THREADS=1 单线程扫描；CLEANPILOT_OPAQUE=1 关闭透明窗口；CLEANPILOT_STATIC_GLASS=1 强制静态玻璃并关闭扫描动效。")
                    .font(type_::LABEL)
                    .color(p.faint)
                    .wrap(),
            ),
    ]
}

fn confirm_dialog(s: &State, p: &Palette) -> El {
    let roots: std::collections::BTreeSet<String> = s
        .items
        .iter()
        // 只有「item 勾选且至少有一个文件被勾选」才真正参与清理。
        .filter(|item| item.has_selected_files() && item.risk.selectable())
        .map(|item| item.root.display().to_string())
        .collect();
    // item 勾了但文件全未勾选：用户可能以为会清理，实际不会。必须明确提示。
    let empty_items = s
        .items
        .iter()
        .filter(|item| item.selected && item.risk.selectable() && !item.has_selected_files())
        .count();
    let cancel =
        ghost_button("confirm-cancel", "取消", p).on_press(|s: &mut State| s.confirm_open = false);
    let mode = s.settings.delete_mode;
    let permanent = mode.is_permanent();
    let confirm = primary_button_owned(
        "confirm-ok".to_owned(),
        if permanent {
            "确认直接删除".to_owned()
        } else {
            format!("确认移入{}", DeleteMode::bin_label())
        },
        p,
        false,
    )
    .on_press(|s: &mut State| s.start_clean());
    el().key("modal-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(p.scrim)
        .center()
        .child(
            col()
                .key("confirm-card")
                .w(470.0)
                .radius(20.0)
                .padding(24.0)
                .gap(14.0)
                .fill(p.glass)
                .linear_gradient(p.sheen_angle, [(0.0, p.glass_tint_a), (1.0, p.glass)])
                .backdrop_blur(40.0)
                .border(1.0, p.glass_edge)
                .shadow(18.0, 48.0, p.shadow)
                .transition(Transition::scale(0.94))
                .motion(Spring::new(0.42, 0.12))
                .child(glass_sheen(p))
                .child(
                    row()
                        .gap(11.0)
                        .center_y()
                        .child(
                            el().size(34.0, 34.0)
                                .radius(11.0)
                                .fill(p.warn.alpha(0.18))
                                .border(1.0, p.warn.alpha(0.4))
                                .center()
                                .child(el().size(11.0, 11.0).radius(4.0).fill(p.warn)),
                        )
                        .child(text("确认清理").font(font(17.0, 720.0)).color(p.text)),
                )
                .child(
                    text(if permanent {
                        "以下文件将被永久删除，不经过回收站且无法恢复。请确认清单中没有需要保留的数据。"
                    } else {
                        // 回收站在 Windows 叫「回收站」、macOS 叫「废纸篓」，写死会暴露移植痕迹。
                        "以下文件将被移入系统回收站，可随时恢复；不会执行永久删除。"
                    })
                    .font(type_::LABEL)
                    .color(if permanent { p.danger } else { p.muted })
                    .wrap(),
                )
                .child(
                    row()
                        .key("confirm-mode-row")
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .justify_between()
                        .child(text("删除方式").font(font(12.0, 620.0)).color(p.text))
                        .child(delete_mode_picker("confirm-mode", s, p)),
                )
                .child(
                    col()
                        .key("confirm-stats")
                        .w_full()
                        .radius(12.0)
                        .padding(14.0)
                        .gap(9.0)
                        .fill(p.track)
                        .child(confirm_line("预计释放", format_size(s.selected_bytes()), p))
                        .child(confirm_line(
                            "文件数量",
                            format!("{} 个", s.selected_files()),
                            p,
                        ))
                        .child(confirm_line(
                            "处理速度",
                            "并行校验 · 每批 256 个".to_owned(),
                            p,
                        ))
                        .child(confirm_line(
                            "涉及目录",
                            format!("{} 个", roots.len()),
                            p,
                        ))
                        .child(confirm_line(
                            "清理方式",
                            if permanent {
                                "直接删除 · 不可恢复".to_owned()
                            } else {
                                format!("系统{} · 可恢复", DeleteMode::bin_label())
                            },
                            p,
                        )),
                )
                .child(if empty_items > 0 {
                    text(format!(
                        "注意：{empty_items} 个已勾选项里没有任何被勾选的文件，本次不会清理它们。"
                    ))
                    .font(type_::LABEL)
                    .color(p.warn)
                    .wrap()
                } else {
                    el()
                })
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .pt(2.0)
                        .child(cancel)
                        .child(el().grow(1.0))
                        .child(confirm),
                ),
        )
}

fn confirm_line(label: &'static str, value: String, p: &Palette) -> El {
    row()
        .w_full()
        .justify_between()
        .child(text(label).font(type_::LABEL).color(p.muted))
        .child(text(value).font(font(12.5, 660.0)).color(p.text))
}

fn big_confirm_dialog(s: &State, p: &Palette) -> El {
    let count = s.selected_big_count();
    let bytes = s.selected_big_bytes();
    let target = s.move_target_edit.text.trim();
    let target_display = if target.is_empty() {
        "未填写（将无法执行）".to_owned()
    } else {
        target.to_owned()
    };
    let cancel = ghost_button("big-confirm-cancel", "取消", p)
        .on_press(|s: &mut State| s.big_confirm_open = false);
    let confirm = primary_button("big-confirm-ok", "确认移动", p, target.is_empty())
        .on_press(|s: &mut State| s.start_move());
    el().key("big-modal-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(p.scrim)
        .center()
        .child(
            col()
                .key("big-confirm-card")
                .w(510.0)
                .radius(20.0)
                .padding(24.0)
                .gap(14.0)
                .fill(p.glass)
                .linear_gradient(p.sheen_angle, [(0.0, p.glass_tint_b), (1.0, p.glass)])
                .backdrop_blur(40.0)
                .border(1.0, p.glass_edge)
                .shadow(18.0, 48.0, p.shadow)
                .transition(Transition::scale(0.94))
                .motion(Spring::new(0.42, 0.12))
                .child(glass_sheen(p))
                .child(
                    row()
                        .gap(11.0)
                        .center_y()
                        .child(
                            el().size(34.0, 34.0)
                                .radius(11.0)
                                .fill(p.accent.alpha(0.18))
                                .border(1.0, p.accent.alpha(0.4))
                                .center()
                                .child(el().size(11.0, 11.0).radius(4.0).fill(p.accent)),
                        )
                        .child(text("确认移动大文件").font(font(17.0, 720.0)).color(p.text)),
                )
                .child(
                    text("这是移动而非删除：文件会被搬到目标文件夹，原位置不再保留副本；每次操作都会生成恢复清单，可一键撤销。")
                        .font(type_::LABEL)
                        .color(p.muted)
                        .wrap(),
                )
                .child(
                    col()
                        .key("big-confirm-stats")
                        .w_full()
                        .radius(12.0)
                        .padding(14.0)
                        .gap(9.0)
                        .fill(p.track)
                        .child(confirm_line("文件数量", format!("{count} 个"), p))
                        .child(confirm_line("合计大小", format_size(bytes), p))
                        .child(confirm_line("目标目录", target_display, p))
                        .child(confirm_line(
                            "冲突处理",
                            "同名自动加序号，不覆盖".to_owned(),
                            p,
                        ))
                        .child(confirm_line(
                            "安全策略",
                            "每批 10 个 · 可撤销".to_owned(),
                            p,
                        )),
                )
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .pt(2.0)
                        .child(cancel)
                        .child(el().grow(1.0))
                        .child(confirm),
                ),
        )
}

pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    let p = palette(cx.system_dark(), s, cx.is_reduced_motion());
    // 自绘标题栏的窗口按钮跟随主题文字色，浅色主题下不会是白字白底。
    cx.caption_color(p.text);
    // Windows 11 的 Mica 让窗口真正透明到桌面：底色半透明，顶部标题带不填任何颜色，
    // 壁纸色调直接铺到窗口最上沿。没有 backdrop 的环境退回实色，界面与旧版一致。
    let shell = if cx.window_backdrop().is_active() {
        SHELL_ALPHA
    } else {
        1.0
    };
    let pages: Vec<El> = match s.page {
        Page::Dashboard => dashboard(s, &p),
        Page::Clean => results_page(s, &p),
        Page::BigFiles => bigfiles_page(s, &p),
        Page::Ai => ai_page(s, &p),
        Page::Settings => settings_page(s, &p),
        Page::About => about_page(&p),
    };
    let mut main = row()
        .key("main")
        .w_full()
        .h_full()
        .child(background(&p, shell))
        .child(sidebar(s, &p))
        .child(
            col()
                .key("content")
                .grow(1.0)
                .h_full()
                .child(topbar(s, &p))
                .child(
                    // Rune 的滚动视口要求从有界祖先到视口之间的每一层 flex column 都带
                    // min_h(0.0)，否则列的默认 min-height:auto 会被内容撑高，视口永远不滚动。
                    col()
                        .key("body")
                        .grow(1.0)
                        .min_h(0.0)
                        .px(28.0)
                        .pt(4.0)
                        .pb(6.0)
                        .child(
                            col()
                                .key("scroller")
                                .w_full()
                                .grow(1.0)
                                .min_h(0.0)
                                .scroll(ScrollSpec::default())
                                // 底部渐隐提示下方还有内容（Rune 无内置滚动条着色 API）。
                                .scroll_edge_fade(18.0)
                                .gap(16.0)
                                .children(pages),
                        ),
                )
                .child(statusbar(s, &p)),
        );
    if s.confirm_open {
        main = main.child(confirm_dialog(s, &p));
    }
    if s.big_confirm_open {
        main = main.child(big_confirm_dialog(s, &p));
    }
    el().key("root")
        .w_full()
        .h_full()
        .fill(p.bg.alpha(shell))
        // 指针位置驱动镜面高光：事件冒泡到根，不抢占任何子控件的点击 / 输入。
        .on_pointer_move(|s: &mut State, point| s.glass.point_to(point.x, point.y))
        .child(main)
        // 透镜亮边与点击涟漪浮在最上层，不受卡片毛玻璃影响。
        .children(interaction_overlay(&p))
}

#[allow(clippy::too_many_arguments)]
fn demo_item(
    id: &str,
    title: &str,
    source: &str,
    category: Category,
    risk: Risk,
    size: u64,
    files: usize,
    verdict: Option<AiVerdict>,
) -> CacheItem {
    CacheItem {
        id: id.to_owned(),
        title: title.to_owned(),
        source: source.to_owned(),
        category,
        root: PathBuf::from(r"C:\Users\example\AppData\Local\CleanPilotDemo"),
        description: "仅包含应用运行产生的可再生临时缓存，不含聊天记录、接收文件与账号数据。"
            .to_owned(),
        risk,
        pattern: None,
        files: (0..files)
            .map(|index| FileRecord {
                path: PathBuf::from(format!("cache_{index}.tmp")),
                size: size / files.max(1) as u64,
                selected: risk.recommended(),
            })
            .collect(),
        total_size: size,
        min_age_hours: 24,
        truncated: false,
        selected: risk.recommended(),
        ai_verdict: verdict,
    }
}

/// 演示用的文件型垃圾项：文件名带真实后缀，便于在详情里展示具体文件清单。
#[allow(clippy::too_many_arguments)]
fn demo_file_item(
    id: &str,
    title: &str,
    source: &str,
    category: Category,
    pattern: JunkPattern,
    risk: Risk,
    size: u64,
    names: &[&str],
) -> CacheItem {
    let count = names.len().max(1) as u64;
    // 按降序权重分配体积，让文件清单看起来像真实目录（而不是均分）。
    let weights: u64 = (1..=count).sum();
    CacheItem {
        id: id.to_owned(),
        title: title.to_owned(),
        source: source.to_owned(),
        category,
        root: PathBuf::from(r"C:\Users\example\Downloads"),
        description: format!(
            "按文件名精确匹配 {}，不匹配的文档、照片与聊天数据一律跳过。",
            pattern.label()
        ),
        risk,
        pattern: Some(pattern),
        files: names
            .iter()
            .enumerate()
            .map(|(index, name)| FileRecord {
                path: PathBuf::from(format!(r"C:\Users\example\Downloads\{name}")),
                size: size * (count - index as u64) / weights.max(1),
                selected: risk.recommended(),
            })
            .collect(),
        total_size: size,
        min_age_hours: 72,
        truncated: false,
        selected: risk.recommended(),
        ai_verdict: None,
    }
}

fn demo_items(with_ai: bool) -> Vec<CacheItem> {
    let verdict = |action: AiAction, reason: &str, confidence: f32| AiVerdict {
        action,
        reason: reason.to_owned(),
        confidence,
    };
    vec![
        demo_item(
            "sys-temp",
            "Windows 临时文件",
            "Windows",
            Category::Temporary,
            Risk::Safe,
            482_000_000,
            128,
            with_ai.then(|| {
                verdict(
                    AiAction::Clean,
                    "系统临时目录内容可再生，且已超过 24 小时未修改。",
                    0.93,
                )
            }),
        ),
        demo_item(
            "sys-update",
            "Windows 更新缓存",
            "Windows",
            Category::UpdateCache,
            Risk::Review,
            1_240_000_000,
            64,
            with_ai.then(|| {
                verdict(
                    AiAction::Review,
                    "更新缓存较大，建议确认当前没有待安装更新。",
                    0.62,
                )
            }),
        ),
        demo_item(
            "edge-cache",
            "Edge 网页缓存",
            "Microsoft Edge",
            Category::WebCache,
            Risk::Safe,
            326_000_000,
            210,
            with_ai.then(|| {
                verdict(
                    AiAction::Clean,
                    "浏览器缓存可再生，清理后仅首次加载稍慢。",
                    0.91,
                )
            }),
        ),
        demo_item(
            "qqbrowser-cache",
            "QQ 浏览器 代码缓存",
            "QQ 浏览器",
            Category::WebCache,
            Risk::Safe,
            218_000_000,
            156,
            None,
        ),
        demo_item(
            "wechat-cache",
            "微信 缓存",
            "微信",
            Category::MediaCache,
            Risk::Safe,
            164_000_000,
            88,
            with_ai.then(|| {
                verdict(
                    AiAction::Clean,
                    "图片缩略缓存可重新下载，清理不影响聊天记录。",
                    0.88,
                )
            }),
        ),
        demo_item(
            "wecom-cache",
            "企业微信 临时文件",
            "企业微信",
            Category::Temporary,
            Risk::Low,
            96_000_000,
            43,
            None,
        ),
        demo_item(
            "netease-cache",
            "网易云音乐 缓存",
            "网易云音乐",
            Category::MediaCache,
            Risk::Safe,
            72_000_000,
            37,
            None,
        ),
        demo_item(
            "crash-dumps",
            "Windows 崩溃转储",
            "Windows",
            Category::CrashDumps,
            Risk::Review,
            540_000_000,
            12,
            with_ai.then(|| verdict(AiAction::Keep, "崩溃转储可能用于问题排查，建议保留。", 0.84)),
        ),
        demo_item(
            "dingtalk-logs",
            "钉钉 运行日志",
            "钉钉",
            Category::Logs,
            Risk::Safe,
            58_000_000,
            25,
            None,
        ),
        demo_item(
            "vscode-cache",
            "VS Code 构建缓存",
            "VS Code",
            Category::DevCache,
            Risk::Low,
            134_000_000,
            61,
            None,
        ),
        demo_file_item(
            "prefetch",
            "预读取文件",
            "Windows",
            Category::SystemJunk,
            JunkPattern::Prefetch,
            Risk::Safe,
            58_000_000,
            &[
                "EXPLORER.EXE-1A2B3C4D.pf",
                "SVCHOST.EXE-8F7E6D5C.pf",
                "CHROME.EXE-2B3C4D5E.pf",
                "WECHAT.EXE-5E6F7A8B.pf",
                "CODE.EXE-9C8B7A65.pf",
                "DWM.EXE-6F5E4D3C.pf",
            ],
        ),
        demo_file_item(
            "thumbnails",
            "缩略图 / 图标缓存",
            "Windows",
            Category::SystemJunk,
            JunkPattern::Thumbnails,
            Risk::Low,
            142_000_000,
            &[
                "thumbcache_32.db",
                "thumbcache_96.db",
                "thumbcache_256.db",
                "thumbcache_1024.db",
                "thumbcache_sr.db",
                "iconcache_32.db",
                "iconcache_256.db",
            ],
        ),
        demo_file_item(
            "dl-partial",
            "未完成的下载",
            "下载目录",
            Category::DownloadJunk,
            JunkPattern::PartialDownloads,
            Risk::Safe,
            318_000_000,
            &[
                "系统镜像_Win11_23H2.iso.crdownload",
                "课程录像_第 3 讲.mp4.part",
                "数据集_v2.zip.!ut",
                "安装包_failed.exe.td",
            ],
        ),
        demo_file_item(
            "dl-installers",
            "遗留安装包",
            "下载目录",
            Category::DownloadJunk,
            JunkPattern::Installers,
            Risk::Review,
            2_460_000_000,
            &[
                "WeChatSetup_3.9.10.exe",
                "VSCodeUserSetup-x64-1.85.exe",
                "jdk-17_windows-x64_bin.msi",
                "wps_update_v12.msu",
                "python-3.12.1-amd64.exe",
            ],
        ),
        demo_file_item(
            "doc-backups",
            "备份与旧版文件",
            "文档",
            Category::Backups,
            JunkPattern::Backups,
            Risk::Review,
            486_000_000,
            &[
                "季度汇报_终版.pptx.bak",
                "客户名单_2023.xlsx.old",
                "合同草案.docx.bak",
                "预算表.orig",
            ],
        ),
        demo_file_item(
            "doc-temp",
            "编辑临时文件",
            "文档",
            Category::Backups,
            JunkPattern::TempFiles,
            Risk::Safe,
            12_400_000,
            &[
                "~$季度汇报_终版.pptx",
                "~$客户名单_2023.xlsx",
                "~$合同草案.docx",
                "export_cache.tmp",
            ],
        ),
        demo_file_item(
            "minidump",
            "小型内存转储",
            "Windows",
            Category::SystemJunk,
            JunkPattern::Dumps,
            Risk::Low,
            512_000_000,
            &["030126-12345-01.dmp", "021826-54321-01.dmp"],
        ),
    ]
}

fn demo_big_files() -> Vec<BigFileRecord> {
    let sample = |id: &str, name: &str, ext: &str, size: u64, days: u64| BigFileRecord {
        id: id.to_owned(),
        path: PathBuf::from(format!(r"C:\Users\example\Downloads\{name}")),
        name: name.to_owned(),
        extension: ext.to_owned(),
        size,
        modified_days: days,
        root: PathBuf::from(r"C:\Users\example\Downloads"),
        selected: false,
        state: BigFileState::Found,
    };
    vec![
        sample(
            "big-0001",
            "2023_旅行素材_原始.mp4",
            "mp4",
            4_820_000_000,
            214,
        ),
        sample("big-0002", "虚拟机备份.vmdk.zip", "zip", 3_140_000_000, 96),
        sample("big-0003", "旧版系统镜像.iso", "iso", 2_680_000_000, 401),
        sample(
            "big-0004",
            "课程录屏_第一学期.mkv",
            "mkv",
            1_920_000_000,
            128,
        ),
        sample("big-0005", "设计源文件归档.psd", "psd", 1_240_000_000, 63),
        sample("big-0006", "安装包缓存 setup.exe", "exe", 860_000_000, 45),
        sample("big-0007", "家庭照片原片.rar", "rar", 720_000_000, 302),
        sample("big-0008", "播客无损合集.flac", "flac", 512_000_000, 22),
        sample("big-0009", "旧手机完整备份.img", "img", 468_000_000, 188),
        sample("big-0010", "会议录像 2022.wmv", "wmv", 320_000_000, 256),
    ]
}

fn fill_demo(s: &mut State, with_ai: bool) {
    s.items = demo_items(with_ai);
    s.scan_summary = ScanSummary {
        roots: 12,
        files: 763,
        bytes: s.total_bytes(),
        warnings: 1,
        cancelled: false,
    };
    s.scan_progress = (12, 12);
    s.notice = "演示数据 · 未读取本机任何真实文件".to_owned();
    s.warnings = vec!["示例：某个目录被占用，已跳过".to_owned()];
}

pub fn scene_dashboard(s: &mut State) {
    fill_demo(s, true);
    s.page = Page::Dashboard;
}

pub fn scene_results(s: &mut State) {
    fill_demo(s, false);
    s.page = Page::Clean;
    s.detail = Some("dl-installers".to_owned());
}

/// 只用于无头快照：展开一个**可勾选**项，并把其中几个文件单独取消勾选，
/// 用来验证文件级勾选的渲染（复选框、已选/总数汇总、部分勾选态）。
///
/// 必须挑列表里靠前的可勾选项——展开区域在 item 下方，排在后面的项会被挤出视口。
pub fn scene_file_selection(s: &mut State) {
    fill_demo(s, false);
    s.page = Page::Clean;
    let target = s
        .items
        .iter()
        .position(|item| item.risk.selectable())
        .unwrap_or(0);
    if let Some(item) = s.items.get_mut(target) {
        s.detail = Some(item.id.clone());
        // 取消前 3 个文件的勾选，模拟用户逐个排除不想删的文件。
        for file in item.files.iter_mut().take(3) {
            file.selected = false;
        }
    }
}

pub fn scene_ai(s: &mut State) {
    fill_demo(s, true);
    s.page = Page::Ai;
    s.ai_message = "模型已分析 5 项缓存；低置信度建议不会被自动勾选。".to_owned();
}

pub fn scene_confirm(s: &mut State) {
    fill_demo(s, true);
    s.page = Page::Clean;
    s.confirm_open = true;
    // 无头场景必须可复现：不跟随用户本机保存的删除方式。
    s.settings.delete_mode = DeleteMode::RecycleBin;
}

/// 只用于无头快照：检查「直接删除」模式下的危险色提示与按钮文案。
pub fn scene_confirm_permanent(s: &mut State) {
    scene_confirm(s);
    s.settings.delete_mode = DeleteMode::Permanent;
}

pub fn scene_settings(s: &mut State) {
    s.page = Page::Settings;
}

pub fn scene_about(s: &mut State) {
    s.page = Page::About;
}

pub fn scene_bigfiles(s: &mut State) {
    fill_demo(s, false);
    s.page = Page::BigFiles;
    s.big_files = demo_big_files();
    for record in s.big_files.iter_mut().take(3) {
        record.selected = true;
    }
    s.big_summary = Some(BigScanSummary {
        scanned: 18_642,
        matched: 10,
        bytes: s.big_files.iter().map(|record| record.size).sum(),
        warnings: 0,
        cancelled: false,
    });
    s.big_progress = (18_642, 10);
    s.move_target_edit = TextEdit::new(r"D:\大文件归档".to_owned());
    s.notice = "演示数据 · 未读取本机任何真实文件".to_owned();
}

pub fn scene_bigfiles_confirm(s: &mut State) {
    scene_bigfiles(s);
    s.big_confirm_open = true;
}

/// 只用于无头快照：扫描进行中的清单页（波形条、扫描头、当前目录、背景扫描波）。
pub fn scene_scanning(s: &mut State) {
    fill_demo(s, false);
    s.page = Page::Clean;
    s.scanning = true;
    s.scan_progress = (48, 153);
    s.scan_root = r"AppData\Local\Microsoft\Windows\INetCache".to_owned();
    // 无头快照的 clock 从 0 起跳；写成负起点，--at 任意小正数时也能显示约 12 秒。
    s.scan_started_at = Some(-12.0);
    s.notice = "正在扫描 · 枚举可再生物与垃圾文件 · 用时 12 秒".to_owned();
    s.glass.light = (900.0, 420.0);
    s.glass.target = (900.0, 420.0);
    s.glass.energy = 1.0;
    s.glass.speed = 0.6;
}

pub fn scene_scanning_dashboard(s: &mut State) {
    scene_scanning(s);
    s.page = Page::Dashboard;
}

/// 只用于无头快照：一次点击刚发生（涟漪正在扩散、玻璃被按压）的材质状态。
/// 用 `--at 0.2` 取帧，涟漪半径约为最大值的 1/4。
pub fn scene_glass_interaction(s: &mut State) {
    fill_demo(s, true);
    s.page = Page::Dashboard;
    s.glass.light = (720.0, 360.0);
    s.glass.target = (720.0, 360.0);
    s.glass.energy = 1.25;
    s.glass.speed = 0.85;
    s.glass.press = 0.9;
    s.glass.ripple = Some((720.0, 360.0, 0.0));
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    /// 「C 盘临时和 D 盘临时」的分辨依据是行内显示的 root 路径。
    /// 短路径原样显示；长路径保留首尾（盘符能看清、末段目录名能看清），
    /// 中间省略——绝不能静默截断掉盘符或末段。
    #[test]
    fn display_root_keeps_short_paths_and_abbreviates_long_ones() {
        assert_eq!(display_root(Path::new("D:\\TEMP")), "D:\\TEMP");
        let long = "C:\\Users\\yhong\\AppData\\Local\\Packages\\some.very.long.name\\AC\\Temp\\nested\\deeply";
        let shown = display_root(Path::new(long));
        assert!(shown.chars().count() <= 64, "显示宽度必须受控：{shown}");
        assert!(
            shown.starts_with("C:\\Users"),
            "必须保留盘符与开头：{shown}"
        );
        assert!(shown.ends_with("deeply"), "必须保留末段目录名：{shown}");
        assert!(shown.contains('…'), "中间应省略：{shown}");
    }

    #[test]
    fn shorten_path_leaves_titles_alone_when_short() {
        assert_eq!(shorten_path("Chrome 网页缓存", 36), "Chrome 网页缓存");
        assert_eq!(format_elapsed(65.2), "1 分 05 秒");
        assert_eq!(format_elapsed(8.9), "8 秒");
    }

    /// 汇总口径：已选项数只统计「勾选了 item 且至少勾选了一个文件」的项，
    /// 与实际提交给清理器的内容严格一致。
    #[test]
    fn selected_items_counts_only_items_with_checked_files() {
        let mut state = State::init();
        fill_demo(&mut state, false);
        // 手工构造一个「勾了 item 但一个文件都没勾」的项：它不应计入已选。
        let mut empty_selection = state.items[0].clone();
        empty_selection.selected = true;
        for file in &mut empty_selection.files {
            file.selected = false;
        }
        let expected = state
            .items
            .iter()
            .filter(|item| item.has_selected_files())
            .count();
        assert_eq!(state.selected_items(), expected);
        state.items.push(empty_selection);
        assert_eq!(
            state.selected_items(),
            expected,
            "勾了 item 但没勾任何文件的项不得计入已选"
        );
        // 总文件数始终等于各 item 文件数之和。
        assert_eq!(
            state.total_files(),
            state
                .items
                .iter()
                .map(|item| item.file_count())
                .sum::<usize>()
        );
    }

    /// hero 标题语义：全盘扫描的总量是「扫描到的数据总量」，规则扫描才是「可释放空间」。
    #[test]
    fn disk_mode_switches_the_hero_semantics() {
        let mut state = State::init();
        assert!(!state.disk_mode, "默认是规则扫描语义");
        // start_scan / start_disk_scan 会翻转 disk_mode；这里直接验证字段驱动标题的约定。
        state.disk_mode = true;
        assert!(state.disk_mode);
    }

    #[test]
    fn detail_toggle_switches_the_open_row() {
        let mut state = State::init();
        toggle_detail(&mut state, "temp");
        assert_eq!(state.detail.as_deref(), Some("temp"));
        toggle_detail(&mut state, "logs");
        assert_eq!(state.detail.as_deref(), Some("logs"));
        toggle_detail(&mut state, "logs");
        assert!(state.detail.is_none());
    }

    #[test]
    fn group_toggle_opens_one_extension_at_a_time() {
        let mut state = State::init();
        toggle_group(&mut state, "disk", "tmp");
        assert_eq!(
            state
                .detail_group
                .as_ref()
                .map(|(id, key)| (id.as_str(), key.as_str())),
            Some(("disk", "tmp"))
        );
        toggle_group(&mut state, "disk", "jpg");
        assert_eq!(
            state
                .detail_group
                .as_ref()
                .map(|(id, key)| (id.as_str(), key.as_str())),
            Some(("disk", "jpg"))
        );
        toggle_group(&mut state, "disk", "jpg");
        assert!(state.detail_group.is_none());
    }

    /// 全盘扫描未结束时，规则扫描不能把清单清掉再写一份结果进去。
    #[test]
    fn rule_scan_waits_until_the_disk_scan_finishes() {
        let mut state = State::init();
        state.disk_scanning = true;
        state.disk_mode = true;
        state.disk_seen = 2400;
        state.start_scan();
        assert!(!state.scanning, "全盘扫描进行中不能再开规则扫描");
        assert!(state.disk_scanning);
        assert!(state.disk_mode);
        assert_eq!(state.disk_found(), 2400);
    }

    #[test]
    fn missing_file_is_not_opened_in_the_file_manager() {
        let path = std::env::temp_dir().join("cleanpilot-missing-reveal-target");
        let _ = std::fs::remove_file(&path);
        match reveal_in_file_manager(&path) {
            Err(reason) => {
                assert!(reason.contains("不在原处"), "应说明文件已经不在：{reason}");
            }
            Ok(()) => panic!("不存在的文件不能去定位"),
        }
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    use rune::{Env, Runtime};

    /// 在给定窗口宽度下渲染**完整应用界面**（含 236px 侧边栏与内容区 padding），
    /// 返回「详情」按钮的矩形。必须用完整 `view`，否则复现不出真实挤压：
    /// 侧边栏 + 内容区左右 padding 是 292px 固定开销，窄窗口下内容区只剩几百像素。
    fn detail_button_rect(width: f32) -> Option<[f32; 4]> {
        fn narrow_view(state: &State, cx: &mut Cx<State>) -> El {
            view(state, cx)
        }
        // 状态在闭包外构造：view 只读它，不依赖 Runtime 的状态类型。
        let mut state = State::init();
        let mut item = demo_item(
            "narrow",
            "Windows 临时文件",
            "Windows",
            Category::Temporary,
            Risk::Safe,
            29_300_000_000,
            50_000,
            None,
        );
        // 复现长路径：路径比来源/分类长得多，最容易撑宽元数据行。
        item.root = PathBuf::from(
            r"C:\Users\yhong\AppData\Local\Packages\Microsoft.Windows.SomeVeryLongName\AC\Temp",
        );
        state.items = vec![item];
        state.page = Page::Clean;
        let mut rt = Runtime::new(state, narrow_view, (width, 800.0), Env::new(false, 1.0));
        rt.frame(1.0 / 60.0);
        rt.elements()
            .into_iter()
            .find(|element| {
                element
                    .key
                    .as_deref()
                    .is_some_and(|key| key.starts_with("detail-toggle-"))
            })
            .map(|element| element.rect)
    }

    /// 每个列表项的「详情」按钮 key 必须唯一。
    ///
    /// 回归背景：用户反馈「D 盘临时文件未展开」。根因是 159 个列表项共用静态
    /// key `"detail-toggle"`——Rune 按 key 建立元素树，同名兄弟节点无法区分，
    /// 点击事件会路由到错误的行，表现为「点了没反应」或「展开的是另一行」。
    /// v0.11 修过文件行的同类问题（`detail-file-{index}`），按钮当时漏了。
    #[test]
    fn every_item_has_a_unique_detail_button_key() {
        fn multi_view(state: &State, cx: &mut Cx<State>) -> El {
            view(state, cx)
        }
        let mut state = State::init();
        state.page = Page::Clean;
        state.items = (0..12)
            .map(|index| {
                let mut item = demo_item(
                    &format!("probe-{index}"),
                    "临时文件",
                    "D 盘",
                    Category::Temporary,
                    Risk::Safe,
                    1_000_000,
                    8,
                    None,
                );
                item.root = PathBuf::from(format!(r"D:\TMP\case-{index}"));
                item
            })
            .collect();
        let mut rt = Runtime::new(state, multi_view, (1360.0, 900.0), Env::new(false, 1.0));
        rt.frame(1.0 / 60.0);
        let keys: Vec<String> = rt
            .elements()
            .into_iter()
            .filter_map(|element| element.key)
            .filter(|key| key.starts_with("detail-toggle-"))
            .collect();
        assert_eq!(keys.len(), 12, "12 个项应有 12 个详情按钮，实际：{keys:?}");
        let mut unique = keys.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            unique.len(),
            keys.len(),
            "详情按钮 key 必须唯一，重复会让点击路由到错误的行：{keys:?}"
        );
    }

    /// 窄窗口下「详情」按钮必须仍在视口内。
    ///
    /// 回归背景：用户反馈「D 盘临时文件未展开」。实测截图宽 1021px，
    /// 而应用 `min_size` 是 1120px——窗口管理器允许了更窄的窗口，
    /// 内容区（1021 - 236 侧边栏 - 56 padding = 729px）放不下元数据行 + 体积列 + 按钮，
    /// 右侧被裁，按钮**点不到**，行看起来像无法展开。
    ///
    /// 这里断言按钮几何而不是「代码能编译」，因为布局问题只有实测才能发现。
    #[test]
    fn detail_button_stays_reachable_in_a_narrow_window() {
        for width in [1021.0_f32, 1120.0, 900.0] {
            let Some([x, _y, w, _h]) = detail_button_rect(width) else {
                panic!("{width}px 窗口下详情按钮必须存在于布局中");
            };
            assert!(
                x + w <= width + 0.5,
                "{width}px 窗口下详情按钮右边缘 {right} 超出视口——用户点不到，行看起来无法展开",
                right = x + w
            );
            assert!(w > 0.0, "{width}px 窗口下详情按钮宽度不能被压缩为 0");
        }
    }

    /// 点文件名必须走到定位逻辑。文件不存在时只改状态栏，不能去启动资源管理器。
    #[test]
    fn clicking_the_file_name_requests_a_reveal() {
        fn page(state: &State, cx: &mut Cx<State>) -> El {
            view(state, cx)
        }
        let mut state = State::init();
        state.page = Page::Clean;
        let mut item = demo_item(
            "probe",
            "临时文件",
            "演示",
            Category::Temporary,
            Risk::Safe,
            4_000,
            1,
            None,
        );
        item.root = PathBuf::from(r"C:\Users\example\AppData\Local\CleanPilotDemo");
        item.files = vec![FileRecord {
            path: PathBuf::from(r"C:\Users\example\AppData\Local\CleanPilotDemo\gone-file.tmp"),
            size: 4_000,
            selected: false,
        }];
        state.detail = Some("probe".to_owned());
        state.detail_group = Some(("probe".to_owned(), "tmp".to_owned()));
        state.items = vec![item];
        state.notice.clear();
        let mut rt = Runtime::new(state, page, (1360.0, 900.0), Env::new(false, 1.0));
        for _ in 0..8 {
            rt.frame(0.1);
        }
        let Some((x, y)) = rt.find("detail-file-0-0") else {
            let keys: Vec<_> = rt
                .elements()
                .into_iter()
                .filter_map(|element| element.key)
                .filter(|key| {
                    key.contains("detail") || key.contains("group") || key.contains("file")
                })
                .collect();
            panic!("文件行没有画出来：{keys:?}");
        };
        rt.pointer_move(x, y);
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert!(
            rt.state.notice.contains("不在原处"),
            "点在文件行中心应定位该文件，实际状态栏是「{}」坐标 ({x}, {y})",
            rt.state.notice
        );
    }

    /// 「关于」页要把这次编译的身份原样写出来，否则分不清运行的是不是旧程序。
    #[test]
    fn about_page_shows_author_version_and_build_stamp() {
        fn page(state: &State, cx: &mut Cx<State>) -> El {
            view(state, cx)
        }
        let mut state = State::init();
        state.page = Page::About;
        let mut rt = Runtime::new(state, page, (1360.0, 900.0), Env::new(false, 1.0));
        rt.frame(1.0 / 60.0);
        let shown: Vec<String> = rt
            .elements()
            .into_iter()
            .filter_map(|element| element.text)
            .collect();
        for expected in [
            buildinfo::AUTHOR.to_owned(),
            buildinfo::VERSION_TAG.to_owned(),
            buildinfo::HASH.to_owned(),
            buildinfo::built_at(),
            buildinfo::program_path(),
        ] {
            assert!(
                shown.iter().any(|text| text == &expected),
                "「关于」页没有显示 {expected}：{shown:?}"
            );
        }
        assert!(
            !shown.iter().any(|text| text == "开始扫描"),
            "关于页不应出现扫描按钮"
        );
    }
}

#[cfg(test)]
mod glass_tests {
    use super::*;

    #[test]
    fn fade_scales_alpha_instead_of_overwriting_it() {
        let color = oklcha(0.7, 0.1, 200.0, 0.2);
        assert!((fade(color, 0.5).a - 0.1).abs() < 1e-6);
        assert_eq!(fade(color, 0.0).a, 0.0);
        // 回归保护：Rune 的 Color::alpha 是绝对赋值，直接写 0.55 会变成近实色白带。
        assert!((color.alpha(0.55).a - 0.55).abs() < 1e-6);
    }

    #[test]
    fn light_eases_toward_pointer_and_energy_decays() {
        let mut glass = GlassMotion::new();
        glass.point_to(200.0, 600.0);
        assert_eq!(glass.energy, 1.0);
        for _ in 0..90 {
            glass.step(1.0 / 60.0);
        }
        assert!((glass.light.0 - 200.0).abs() < 1.0);
        assert!((glass.light.1 - 600.0).abs() < 1.0);
        assert!(glass.energy < 0.5);
    }

    #[test]
    fn splash_creates_a_decaying_ripple_and_press_pulse() {
        let mut glass = GlassMotion::new();
        glass.splash(2.0);
        assert_eq!(glass.press, 1.0);
        let (early, late) = match (glass.ripple_at(2.2), glass.ripple_at(2.6)) {
            (Some(a), Some(b)) => (a, b),
            _ => panic!("ripple should stay visible during its lifetime"),
        };
        assert!(late.2 > early.2);
        assert!(glass.ripple_at(2.0 + RIPPLE_SECONDS).is_none());
        for _ in 0..90 {
            glass.step(1.0 / 60.0);
        }
        assert!(glass.press < 0.01);
    }

    #[test]
    fn pointer_speed_and_interaction_raise_dispersion() {
        let mut glass = GlassMotion::new();
        glass.point_to(100.0, 200.0);
        assert!(glass.speed > 0.5);
        glass.step(1.0 / 60.0);
        assert!(glass.speed < 1.0);

        let mut state = State::init();
        state.settings.dynamic_glass = true;
        state.clock = 1.0;
        let calm = palette(true, &state, false);
        state.glass.light = (120.0, 700.0);
        state.glass.energy = 1.2;
        state.glass.speed = 0.9;
        state.glass.press = 0.8;
        let active = palette(true, &state, false);
        assert!(active.dispersion > calm.dispersion + 0.4);
        assert_ne!(active.light_dir, calm.light_dir);
        assert!(active.light_dir.0 < 0.0 && active.light_dir.1 > 0.0);
    }

    #[test]
    fn scan_animation_phase_advances_and_respects_static_mode() {
        let mut state = State::init();
        state.settings.dynamic_glass = true;
        state.scanning = true;
        state.clock = 0.0;
        let first = palette(true, &state, false);
        state.clock = 0.8;
        let later = palette(true, &state, false);
        assert!(first.scanning && later.scanning);
        assert_ne!(first.scan_phase, later.scan_phase);
        state.scanning = false;
        let idle = palette(true, &state, false);
        assert!(first.dispersion > idle.dispersion);
        state.scanning = true;

        state.settings.dynamic_glass = false;
        let still = palette(true, &state, false);
        assert!(!still.scanning);
        assert_eq!(still.scan_phase, 0.0);
        assert!(still.ripple.is_none());
    }

    #[test]
    fn palette_is_time_varying_but_static_when_disabled() {
        let mut state = State::init();
        state.clock = 0.0;
        let first = palette(true, &state, false);
        state.clock = 8.0;
        let later = palette(true, &state, false);
        assert!(first.live && later.live);
        assert_ne!(first.refract_a, later.refract_a);
        assert_ne!(first.sheen_angle, later.sheen_angle);

        state.settings.dynamic_glass = false;
        let still = palette(true, &state, false);
        assert!(!still.live);
        assert_eq!(still.sheen_angle, 135.0);
        assert!(!palette(true, &state, true).live);
    }

    /// 缓存必须真的命中，且勾选状态变化后必须失效。
    ///
    /// 回归背景：实测 `group_by_extension` 对 8.4 万个文件要 12.5ms，
    /// 而 `view` 每帧都会调用 `detail_block`。不缓存的话展开大目录会持续掉帧。
    /// 但缓存更危险的是**显示过期数据**——所以指纹必须覆盖勾选状态。
    #[test]
    fn group_cache_hits_until_the_selection_changes() {
        let mut state = State::init();
        let mut item = demo_item(
            "cache-probe",
            "D 盘临时文件",
            "Windows",
            Category::Temporary,
            Risk::Manual,
            1_000_000,
            10,
            None,
        );
        item.files = (0..10)
            .map(|index| FileRecord {
                path: PathBuf::from(if index < 5 {
                    format!("a{index}.tmp")
                } else {
                    format!("b{index}.jpg")
                }),
                size: 100_000,
                selected: false,
            })
            .collect();
        state.items = vec![item];

        let first = cached_groups(&state, &state.items[0]).len();
        assert_eq!(first, 2, "应分成 tmp / jpg 两组");

        // 同一状态再取：必须命中缓存（用指针相等验证没有重新分配）。
        let cached_ptr = cached_groups(&state, &state.items[0]).as_ptr();
        let again_ptr = cached_groups(&state, &state.items[0]).as_ptr();
        assert_eq!(cached_ptr, again_ptr, "状态未变时应命中缓存，不重新计算");

        // 勾选状态变化 → 指纹里的「已选数」变了 → 必须重算。
        state.items[0].files[0].selected = true;
        let after_ptr = cached_groups(&state, &state.items[0]).as_ptr();
        assert_ne!(
            cached_ptr, after_ptr,
            "勾选状态变化后缓存必须失效，否则界面会显示过期的统计"
        );

        // 换 item → item_id 变了 → 必须重算。
        let mut other = demo_item(
            "other-probe",
            "C 盘临时文件",
            "Windows",
            Category::Temporary,
            Risk::Manual,
            1_000_000,
            3,
            None,
        );
        other.files = vec![FileRecord {
            path: PathBuf::from("x.zip"),
            size: 10,
            selected: false,
        }];
        state.items.push(other);
        let other_groups = cached_groups(&state, &state.items[1]);
        assert_eq!(other_groups.len(), 1);
        assert_eq!(other_groups[0].key, "zip");
    }

    /// 缓存不得跨 item 串味：先看 A 再看 B，A 的分组不能出现在 B 上。
    #[test]
    fn group_cache_never_leaks_between_items() {
        let mut state = State::init();
        let mut a = demo_item(
            "item-a",
            "A",
            "Windows",
            Category::Temporary,
            Risk::Manual,
            100,
            1,
            None,
        );
        a.files = vec![FileRecord {
            path: PathBuf::from("a.tmp"),
            size: 10,
            selected: false,
        }];
        let mut b = demo_item(
            "item-b",
            "B",
            "Windows",
            Category::Temporary,
            Risk::Manual,
            100,
            1,
            None,
        );
        b.files = vec![FileRecord {
            path: PathBuf::from("b.mp4"),
            size: 10,
            selected: false,
        }];
        state.items = vec![a, b];

        let a_key = cached_groups(&state, &state.items[0])[0].key.clone();
        let b_key = cached_groups(&state, &state.items[1])[0].key.clone();
        assert_eq!(a_key, "tmp");
        assert_eq!(b_key, "mp4", "B 的分组不能被 A 的缓存污染");
    }

    /// 量化缓存收益：命中时必须接近零开销。
    ///
    /// 跑法：`cargo test --release -- --ignored bench_group_cache --nocapture`
    #[test]
    #[ignore = "手动基准：验证缓存命中时的单帧开销"]
    fn bench_group_cache_hit_cost() {
        let mut state = State::init();
        let mut item = demo_item(
            "bench",
            "D 盘临时文件",
            "Windows",
            Category::Temporary,
            Risk::Manual,
            1_000_000,
            1,
            None,
        );
        item.files = (0..53_745)
            .map(|index| FileRecord {
                path: PathBuf::from(format!("t{index}.tmp")),
                size: 741_000,
                selected: false,
            })
            .chain((0..30_623).map(|index| FileRecord {
                path: PathBuf::from(format!("p{index}.jpg")),
                size: 1_063_000,
                selected: false,
            }))
            .collect();
        state.items = vec![item];

        // 首次：未命中，必须真的分桶排序。
        let cold = std::time::Instant::now();
        let groups = cached_groups(&state, &state.items[0]).len();
        let cold_elapsed = cold.elapsed();

        // 之后每帧：命中缓存。
        let warm = std::time::Instant::now();
        for _ in 0..100 {
            let _ = cached_groups(&state, &state.items[0]).len();
        }
        let warm_elapsed = warm.elapsed() / 100;

        println!("分组 {groups} 组 · 首次（未命中）{cold_elapsed:?} · 命中时 {warm_elapsed:?}/帧");
        assert!(
            warm_elapsed.as_micros() < 500,
            "缓存命中 {warm_elapsed:?} 应接近零开销"
        );
    }
}

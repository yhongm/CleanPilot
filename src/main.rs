#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use cleanpilot::app;
use rune::{App, AppSpec, Titlebar, WindowBackdrop, WindowOptions};

fn main() {
    // 资源 ID 1 由 build.rs 嵌入 icon.ico
    #[cfg(target_os = "windows")]
    rune::set_app_icon_resource(1);

    let app = App::new(AppSpec::<app::State> {
        // 最小宽度 960：侧栏与边距固定占 292px，再窄右侧按钮会被裁
        min_size: Some((960.0, 720.0)),
        // 中文字体按平台区分；写死 Windows 字体名会让 Mac 回退到不可控字体，字重行高走样
        families: if cfg!(target_os = "macos") {
            (
                "PingFang SC, Hiragino Sans GB, SF Pro Text, Inter",
                "SF Mono, Menlo, ui-monospace",
            )
        } else {
            (
                "Microsoft YaHei UI, Microsoft YaHei, Segoe UI, Inter",
                "Consolas, ui-monospace",
            )
        },
        // 仅供无头快照 / 测试，使用合成数据，不碰真实文件系统与网络
        scenes: &[
            ("dashboard", app::scene_dashboard),
            ("results", app::scene_results),
            ("file-selection", app::scene_file_selection),
            ("ai", app::scene_ai),
            ("confirm", app::scene_confirm),
            ("confirm-permanent", app::scene_confirm_permanent),
            ("settings", app::scene_settings),
            ("about", app::scene_about),
            ("bigfiles", app::scene_bigfiles),
            ("bigfiles-confirm", app::scene_bigfiles_confirm),
            ("scanning", app::scene_scanning),
            ("scanning-dashboard", app::scene_scanning_dashboard),
            ("glass-interaction", app::scene_glass_interaction),
        ],
        setup: Some(app::setup),
        poll: Some(app::poll),
        ..AppSpec::new(
            "智净 CleanPilot",
            (1360.0, 860.0),
            app::State::init,
            app::view,
        )
    })
    // 去掉系统标题条，由界面自绘；窗口按钮仍由 Rune 绘制并保留 Aero Snap
    .titlebar(Titlebar::new(app::TITLEBAR_H));

    // 整窗透明 + Mica 底板；显卡 / 驱动不兼容时设 CLEANPILOT_OPAQUE=1 回到不透明窗口
    // Mica 在 macOS 无效，只在 Windows 设置
    let translucent = std::env::var_os("CLEANPILOT_OPAQUE").is_none();
    let app = if translucent {
        let app = app.window_options(WindowOptions {
            transparent: true,
            ..Default::default()
        });
        if cfg!(target_os = "windows") {
            app.window_backdrop(WindowBackdrop::Mica)
        } else {
            app
        }
    } else {
        app
    };
    app.run();
}

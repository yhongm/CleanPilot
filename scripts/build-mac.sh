#!/usr/bin/env bash
#
# 在 macOS 上构建 CleanPilot.app。
#
# 用法：
#   ./scripts/build-mac.sh            # 构建并打包到 dist/
#   ./scripts/build-mac.sh --run      # 构建后立即启动
#   ./scripts/build-mac.sh --dmg      # 额外打一个 DMG（需要 hdiutil）
#
# 产物：dist/CleanPilot.app（可直接双击运行）
#
# 依赖：Rust 工具链、Xcode Command Line Tools（提供 sips / iconutil / codesign）。

set -euo pipefail

cd "$(dirname "$0")/.."

APP_NAME="CleanPilot"
BUNDLE_ID="dev.cleanpilot.app"
VERSION="$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"(.*)".*/\1/')"
DIST="dist"
APP="$DIST/$APP_NAME.app"

RUN_AFTER=0
MAKE_DMG=0
for arg in "$@"; do
  case "$arg" in
    --run) RUN_AFTER=1 ;;
    --dmg) MAKE_DMG=1 ;;
    *) echo "未知参数：$arg" >&2; exit 1 ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "这个脚本只能在 macOS 上运行（当前：$(uname -s)）。" >&2
  echo "macOS 二进制无法从其他平台交叉编译：链接需要 Apple SDK。" >&2
  exit 1
fi

echo "==> CleanPilot v$VERSION · macOS $(sw_vers -productVersion) · $(uname -m)"

# ---------------------------------------------------------------------------
# 0. 工具链
#
# `rust-toolchain.toml` 钉的是 1.99.1（Rune dev 分支用了 match guard 里的
# `if let`，1.91 编不过）。但这个 channel 未必装在目标机器上，而 rustup 一旦
# 发现缺 channel 就会去联网下载——在受限网络下会卡住不动，看起来像脚本死了。
#
# **不要用 `rustup toolchain list` 做探测**：它在仓库根目录下同样会解析
# `rust-toolchain.toml`，遇到缺失的 channel 就开始联网同步，于是在"探测"这一步
# 就卡死（实测踩过）。直接看 rustup 的工具链目录，那是纯文件判断。
#
# 回退策略：钉住的 channel 已装就用它，否则用已安装的 stable（实测 1.97.1
# 能编过 Rune）。已显式设置 `RUSTUP_TOOLCHAIN` 时完全尊重用户选择，不干预。
# ---------------------------------------------------------------------------
if [[ -z "${RUSTUP_TOOLCHAIN:-}" ]]; then
  TOOLCHAIN_DIR="${RUSTUP_HOME:-$HOME/.rustup}/toolchains"
  # 去掉可能从 Windows 检出带来的 CR，避免 set -u 下变量名带 \r
  PINNED="$(grep -m1 '^channel' rust-toolchain.toml 2>/dev/null | sed -E 's/.*"(.*)".*/\1/' | tr -d '\r')"
  if [[ -n "$PINNED" ]] && [[ ! -d "$TOOLCHAIN_DIR/$PINNED" ]]; then
    # stable 的实际目录名带主机三元组后缀，且可能并存多个版本，取第一个。
    FALLBACK="$(find "$TOOLCHAIN_DIR" -maxdepth 1 -type d -name 'stable-*' 2>/dev/null \
      | head -1 | xargs -I{} basename {} | tr -d '\r')"
    if [[ -z "$FALLBACK" ]]; then
      echo "!! 没有可用工具链：既没有 $PINNED，也没有 stable。" >&2
      echo "   请先 rustup install stable，或用 RUSTUP_TOOLCHAIN=<名字> 指定。" >&2
      exit 1
    fi
    echo "!! 未安装 $PINNED（联网下载可能不可用），回退到 $FALLBACK"
    export RUSTUP_TOOLCHAIN="$FALLBACK"
  fi
fi
echo "==> 工具链：$(rustc --version)"

# ---------------------------------------------------------------------------
# 1. 编译
# ---------------------------------------------------------------------------
# GUI 不带 mcp，避免把 tokio/rmcp 拖进主程序体积。
echo "==> cargo build --release --bin cleanpilot"
cargo build --release --bin cleanpilot
echo "==> cargo build --release --features mcp --bin cleanpilot-mcp"
cargo build --release --features mcp --bin cleanpilot-mcp

BIN="target/release/cleanpilot"
MCP_BIN="target/release/cleanpilot-mcp"
if [[ ! -f "$BIN" ]]; then
  echo "找不到 $BIN，编译可能失败了。" >&2
  exit 1
fi
if [[ ! -f "$MCP_BIN" ]]; then
  echo "找不到 $MCP_BIN，MCP 二进制编译失败。" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. 搭 .app 骨架
# ---------------------------------------------------------------------------
echo "==> 打包 $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
mkdir -p "$APP/Contents/Resources"

cp "$BIN" "$APP/Contents/MacOS/$APP_NAME"
chmod +x "$APP/Contents/MacOS/$APP_NAME"

# ---------------------------------------------------------------------------
# 3. 图标：PNG -> 各尺寸 -> .icns
#
# macOS 的图标必须是 .icns；直接塞 PNG 不会生效（Finder 显示默认图标）。
# iconutil 要求一个 iconset 目录，文件名必须是 icon_<N>x<N>.png 格式。
# ---------------------------------------------------------------------------
if [[ -f assets/icon.png ]]; then
  echo "==> 生成图标"
  ICONSET="$DIST/$APP_NAME.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"
  for size in 16 32 128 256 512; do
    sips -z "$size" "$size" assets/icon.png \
      --out "$ICONSET/icon_${size}x${size}.png" >/dev/null 2>&1
    # Retina 版本：同一逻辑尺寸的 2 倍像素。
    double=$((size * 2))
    sips -z "$double" "$double" assets/icon.png \
      --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null 2>&1
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/$APP_NAME.icns"
  rm -rf "$ICONSET"
else
  echo "!! assets/icon.png 不存在，跳过图标（Finder 会显示默认图标）"
fi

# ---------------------------------------------------------------------------
# 4. Info.plist
#
# LSMinimumSystemVersion 设 11.0：Rune 的 GPU 路径依赖 Metal，Big Sur 起可用。
# NSHighResolutionCapable 必须为 true，否则 Retina 屏上界面会发虚。
# NSRequiresAquaSystemAppearance 配合整窗透明：强制走深色外观，避免浅色下
# 毛玻璃与深色配色对不上。
# ---------------------------------------------------------------------------
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>$APP_NAME</string>
    <key>CFBundleDisplayName</key>
    <string>智净 CleanPilot</string>
    <key>CFBundleIdentifier</key>
    <string>$BUNDLE_ID</string>
    <key>CFBundleVersion</key>
    <string>$VERSION</string>
    <key>CFBundleShortVersionString</key>
    <string>$VERSION</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>$APP_NAME</string>
    <key>CFBundleIconFile</key>
    <string>$APP_NAME</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSRequiresAquaSystemAppearance</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST

# ---------------------------------------------------------------------------
# 5. 签名
#
# ad-hoc 签名（`-s -`）足够本机运行：macOS 要求所有可执行文件都有签名，
# 未签名的二进制会被 Gatekeeper 直接拦下。
#
# 注意：ad-hoc 签名**不能**分发给别人——对方首次打开会被 Gatekeeper 拦截，
# 需要手动「系统设置 > 隐私与安全性 > 仍要打开」。要正式分发得用 Developer ID
# 签名并做公证（notarization）。
# ---------------------------------------------------------------------------
echo "==> ad-hoc 签名"
codesign --force --deep --sign - "$APP" 2>&1 | sed 's/^/    /' || {
  echo "!! 签名失败；未签名的 app 可能无法启动" >&2
}

echo "==> 校验"
codesign --verify --deep --strict "$APP" && echo "    签名有效"

# ---------------------------------------------------------------------------
# 6. DMG（可选）
# ---------------------------------------------------------------------------
if [[ $MAKE_DMG -eq 1 ]]; then
  DMG="$DIST/CleanPilot-$VERSION-macOS.dmg"
  echo "==> 打包 $DMG"
  rm -f "$DMG"
  hdiutil create -volname "$APP_NAME" -srcfolder "$APP" -ov -format UDZO "$DMG" \
    >/dev/null 2>&1
  echo "    $(du -h "$DMG" | cut -f1)"
fi

# ---------------------------------------------------------------------------
# 7. 报告
# ---------------------------------------------------------------------------
cp "$MCP_BIN" "$DIST/CleanPilot-MCP"
chmod +x "$DIST/CleanPilot-MCP"
cp "$MCP_BIN" "$DIST/CleanPilot-MCP-v$VERSION"
chmod +x "$DIST/CleanPilot-MCP-v$VERSION"

echo ""
echo "==> 完成"
echo "    $APP"
echo "    MCP：$DIST/CleanPilot-MCP-v$VERSION"
echo "    体积：$(du -sh "$APP" | cut -f1)"
echo "    SHA256：$(shasum -a 256 "$APP/Contents/MacOS/$APP_NAME" | cut -d' ' -f1)"

if [[ $RUN_AFTER -eq 1 ]]; then
  echo ""
  echo "==> 启动"
  open "$APP"
fi

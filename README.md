<p align="center">
  <img src="crates/lycoris/assets/lyrune.svg" width="96" alt="Lycoris icon">
</p>

<h1 align="center">Lycoris</h1>

<p align="center">
  <strong>纯 Rust + GPUI 构建的 Linux 原生 Apple Music 桌面客户端</strong><br>
  融合 <a href="https://github.com/amtoaer/lyrune">Lyrune</a> 的高性能 GPUI 桌面界面与 <a href="https://github.com/PiliPili-Team/amdc">amdc</a> 的纯 Rust Apple Music 协议栈
</p>

---

## 特性一览

- **100% 纯 Rust 链路**：无 Electron、无 WebView、无 `libmpv`、无外部 Apple `.so` / 容器 / Anisette 服务。
- **双模式 Apple Music 登录**：
  - **Apple ID 完整登录**：内置纯 Rust GrandSlam SRP-6a、原生 ADI/Anisette 预配、受信任设备 6 位 2FA 验证与 Store 会话登录，支持 FairPlay 无损 / Hi-Res 与逐字歌词。
  - **Token 快捷登录**：支持直接粘贴来自 `music.apple.com` 的 `media-user-token` 免密登录（自动走 Widevine L3 CENC AAC 播放）。
  - 自动兼容读取已有的 `$XDG_DATA_HOME/amdc/auth-state.json` 会话。
- **原生 ALAC 无损 / Hi-Res / 空间音频解码**：
  - 支持 `AAC 256kbps`、`空间音频 (AAC Binaural)`、`ALAC 无损 (≤ 24-bit/48 kHz)` 与 `Hi-Res 无损 (最高 24-bit/192 kHz，自动触发 subPlaybackDispatch + SBSync)`。
  - 基于 `rodio` + `symphonia`（开启 `alac`/`aac`/`isomp4`/`opt-simd`）边下边解、本地 `.m4a` 磁盘 LRU 缓存，FairPlay 不可用时自动无缝回退至 Widevine L3 CENC AAC。
- **原生 Apple Music 逐字 TTML 歌词**：
  - 优先获取 `syllable-lyrics` 逐字定时 TTML（回退至 `lyrics` 逐行 TTML），支持翻译与日语假名注音，接入 Lyrune 60fps 逐字平滑高亮歌词页。
- **完整桌面体验**：
  - 主页推荐、排行榜、全分类搜索（支持直接粘贴 Apple Music 网页链接）、艺人/专辑/歌单浏览、播放队列、系统托盘、MPRIS2 媒体控制、防休眠抑制与高度可定制的主题/字体/快捷键。

> 详细的融合过程、架构设计与工程取舍请阅读 [docs/fusion-notes.md](docs/fusion-notes.md)。

---

## 构建与运行（Linux）

### 系统依赖

**Arch Linux：**
```bash
sudo pacman -S alsa-lib fontconfig libxcb libxkbcommon libxkbcommon-x11 vulkan-icd-loader wayland clang cmake pkgconf
```

**Debian / Ubuntu：**
```bash
sudo apt-get install build-essential clang cmake libasound2-dev libfontconfig1-dev \
  libglib2.0-dev libwayland-dev libx11-xcb-dev libxkbcommon-x11-dev libzstd-dev libvulkan1 pkg-config
```

### 编译与测试

```bash
# 运行整个工作区单元测试（含 Apple Music 协议、TTML 歌词、音频缓存与 GPUI 回归测试）
cargo test --workspace

# 构建发布版可执行文件
cargo build --release -p lycoris

# 运行
./target/release/lycoris
```

---

## 致谢与来源

本项目由以下两个优秀的开源项目深度融合而来：

- [amtoaer/lyrune](https://github.com/amtoaer/lyrune) — GPUI 桌面架构、UI 组件、逐字歌词排版与渲染、音频播放时钟、托盘与 MPRIS（GPL-3.0-only）
- [PiliPili-Team/amdc](https://github.com/PiliPili-Team/amdc) — 纯 Rust Apple Music GrandSlam SRP / ADI / SAP / FairPlay / Widevine L3 / HLS 解密协议栈

## 免责声明

Lycoris 为非官方第三方客户端，与 Apple Inc. 及 Apple Music 无任何隶属或认可关系。请遵守当地法律法规与 Apple Music 服务条款，仅在拥有合法订阅权限的账号下使用。本项目沿用 GPL-3.0-only 开源协议。

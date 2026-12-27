# Lycoris — 从 Lyrune × amdc 缝合的完整过程与架构说明

本文记录将 [amtoaer/lyrune](https://github.com/amtoaer/lyrune)（基于 Rust + GPUI 的 Linux 原生桌面音乐播放器）与 [PiliPili-Team/amdc](https://github.com/PiliPili-Team/amdc)（纯 Rust Apple Music 认证、DRM 与流媒体协议栈）融合为 **Lycoris** 的整体设计、工程决策与改动清单。

---

## 1. 为什么可以深度缝合？

两个项目均为纯 Rust Workspace，职责天然互补：

| 维度 | `lyrune`（原有能力） | `amdc`（原有能力） | `lycoris`（融合结果） |
| --- | --- | --- | --- |
| 界面与交互 | GPUI 0.3 + Damage Tracking 局部重绘、逐字歌词动画、主页/榜单/搜索/艺人/专辑/歌单、托盘、MPRIS、快捷键 | 仅命令行 `amdc` | 保留完整 GPUI 桌面交互，替换登录页与音质体系 |
| 认证协议 | QQ 音乐 / 微信扫码 + MQTT | 纯 Rust GrandSlam SRP-6a + 2FA + 原生 ADI/Anisette + Store 会话 + SAP 签名 | 完整移植 `am-auth`，并在 GPUI 中实现 Apple ID + 6 位 2FA + Store 凭据 + `media-user-token` 双登录模式 |
| 媒体与 DRM | QMC RC4/Map 解密（`lyrune-decrypt`） | FairPlay `cbcs`（Kotone SPC/CKC）+ Widevine L3 `cenc` + HLS/fMP4 重写（`am-fp`/`am-wv`/`am-media`） | 移除 `lyrune-decrypt` 与 `libmpv`，纯 Rust 流式解密为标准 `.m4a` |
| 音频解码与缓存 | `rodio` + `symphonia` + `stream-download` 磁盘缓存 | 依赖系统 `libmpv` 管道流播 | 开启 `symphonia` 的 `alac`/`aac`/`isomp4`/`opt-simd`，**零 `libmpv` 依赖**原生解码 ALAC 无损、Hi-Res 无损与 AAC |
| 歌词系统 | LRC / QRC 逐字解析、翻译与日语假名注音 | TTML → 粗粒度 LRC 文本转换 | 扩展 `lycoris-lyrics` 原生解析 Apple Music 逐字/逐行 **TTML**（含 `<span begin/end>`、`<iTunesMetadata>` 翻译与注音），直连 60fps 逐字歌词渲染 |

---

## 2. 融合后的 Workspace 结构

```text
lycoris/
├── crates/
│   ├── am-auth/          # 来自 amdc：GrandSlam SRP-6a、2FA、原生 ADI/Anisette、Store 会话、SAP 签名
│   ├── am-fp/            # 来自 amdc：FairPlay SPC/CKC/Kotone/SBSync
│   ├── am-wv/            # 来自 amdc：Widevine L3 CDM（CENC AES-CTR 回退链路）
│   ├── am-media/         # 来自 amdc：HLS 主/分片清单解析、fMP4 init 重写、cbcs/cenc 分片解密
│   ├── lycoris-api/      # 新建融合层：Apple Music 目录/资料库/搜索/榜单/推荐/歌词/播放分发 API
│   ├── lycoris-lyrics/   # 扩展自 lyrune-lyrics：新增原生 Apple Music 逐字/逐行 TTML 解析器
│   ├── lycoris-audio/    # 改造自 lyrune-audio：HLS 边下边解 + 磁盘缓存 + FairPlay→CENC 自动回退 + rodio/symphonia ALAC/AAC 解码
│   └── lycoris/          # 改造自 lyrune：GPUI 桌面端、Apple ID/2FA/Token 登录页、MPRIS、托盘与设置
├── docs/
│   └── fusion-notes.md   # 本融合过程文档
└── packaging/            # Linux .desktop / SVG / nFPM 打包配置
```

---

## 3. 关键工程取舍与踩坑解决

### 3.1 移除 `libmpv`，全链路纯 Rust 解码 ALAC / AAC
- `amdc` 原本通过 `am-player` 调用 `libmpv2` 播放流，而 `lyrune` 使用 `rodio 0.23` + `symphonia 0.5.5` 并维护了精确的平滑时钟（`SmoothClock`）与歌词帧同步。
- 在 `Cargo.toml` 中为 `symphonia` 启用 `features = ["aac", "alac", "isomp4", "opt-simd"]` 后，`rodio` 无需任何外部 C 解码库即可原生解码 Apple Music 的 **AAC 256kbps**、**AAC 空间音频（双耳渲染）**、**ALAC 无损（最高 24-bit/48 kHz）** 与 **Hi-Res 无损（最高 24-bit/192 kHz）**。
- **刻意剔除 Dolby Atmos `ec-3` / `ac-3` 档位**：`symphonia 0.5.5` 不含 E-AC-3 解码器，将其暴露在音质菜单会导致播放解码失败；需要空间音频体验时，使用可原生解码的 `aac-binaural` 档位。

### 3.2 FairPlay → Widevine L3 CENC 自动回退与边下边解缓存
- 当账号持有完整 Apple Store 会话（通过 Apple ID + 2FA 登录）时，`lycoris-api` 解析 `enhancedHls` 主清单；若曲目含 `hi-res-lossless` 特性且目录清单上限 ≤ 48 kHz，自动发起 `subPlaybackDispatch`（带 FairPlay `sbsync` 与 SAP 签名）以获取更高采样率 ALAC。
- 在 `lycoris-audio` 中，后台阻塞线程按顺序拉取并解密 init 段与各 HLS 字节范围分片，通过 `StreamDownload` 边流式供 `rodio` 解码、边写入临时 `.part` 文件，全部完成后原子重命名为 `<cache_key>.m4a`；后续播放与拖拽 seek 直接命中本地清晰 fMP4 缓存。
- 若 FairPlay 密钥获取失败，或用户使用 `media-user-token` 快捷登录，自动回退至 `webPlayback` Widevine L3 CENC（`ctrp256` AAC）。

### 3.3 原生 Apple Music 逐字 TTML 歌词接入
- `lycoris-api` 的 `lyrics()` 接口优先请求 `/v1/catalog/{sf}/songs/{id}/syllable-lyrics`，缺失时回退至 `/v1/catalog/{sf}/songs/{id}/lyrics`。
- `lycoris-lyrics/src/ttml.rs` 使用 `quick-xml` 完整解析：
  - `<p begin="..." end="..." itunes:key="L1">` 逐行时间轴；
  - 嵌套 `<span begin="..." end="...">` 逐字时间轴与词间空格保留；
  - 跳过 `ttm:role="x-bg"` 背景和声避免干扰主唱高亮；
  - 解析内嵌与 `<head><metadata><iTunesMetadata>` 中的 `<translations>` 译文及 `<transliterations>` 罗马音注音（自动对接日语汉字假名注音对齐）。

### 3.4 GPUI 原生交互式 GrandSlam SRP + 2FA 登录
- `am-auth` 的 `Session::login_with_store_password` 是同步回调模型（在需要 2FA 验证码或独立媒体与购买项目密码时回调阻塞）。
- `lycoris-api/src/account.rs` 将其放入 Tokio `spawn_blocking` 线程，通过 `mpsc` 事件流通知 GPUI 切换登录阶段（输入账密 → 输入 6 位受信任设备验证码 → 可选 Store 凭据），并由 `LoginPromptChannel` 把用户输入回传给阻塞认证线程。
- 会话默认存储于 `$XDG_DATA_HOME/lycoris/auth-state.json`（权限 `0600`），且首次启动时自动只读导入已存在的 `$XDG_DATA_HOME/amdc/auth-state.json`。

### 3.5 模型与类型适配
- `UserPlaylistId` 由 QQ 音乐数字 ID（`tid`/`dir_id`/`diss_id`/`top_id`）统一迁移为 Apple Music 字符串 ID（`p.*`、`pl.*`、`l.*`、`r.*`、目录数字 adamId）。
- 搜索框支持直接粘贴 `https://music.apple.com/...` 单曲/专辑/艺人/歌单链接并精准定位。
- 移除了 QQ 音乐专用的 QMC 解密、CDN 节点维护和听歌上报逻辑。

---

## 4. 本地验证记录

以下命令均已在 Arch Linux (`x86_64`) 本地完整执行并通过：

- `cargo check --offline -p lycoris --bin lycoris`：通过（零错误）
- `cargo clippy --offline -p lycoris-api -p lycoris-lyrics -p lycoris-audio --all-targets`：通过（零警告）
- `cargo test --offline --workspace`：**426 passed, 0 failed**（8 个需真实账号/网络的 `am-auth` 探测测试按默认忽略）
  - `am-auth`: 69 passed
  - `am-fp`: 154 + 3 passed
  - `am-media`: 32 passed
  - `am-wv`: 7 passed
  - `lycoris-api`: 5 passed
  - `lycoris-audio`: 5 passed
  - `lycoris-lyrics`: 14 passed（含 Apple Music 逐字 TTML + 译文 + QRC/LRC 回归）
  - `lycoris` (GPUI 客户端与交互回归): 137 passed

## 5. 已知限制与后续可改进方向

1. **真实账号联调**：本仓库已完成离线单元测试、GPUI 视图回归测试与完整构建检查；真实 Apple ID 登录、FairPlay `/music/fps` 密钥交换、设备分发 Hi-Res 播放以及 ALSA/PipeWire 真机声音输出需在带桌面环境与 Apple Music 订阅账号的机器上实测验证。
2. **Dolby Atmos (`ec-3`)**：因纯 Rust `symphonia` 暂不支持 E-AC-3 解码，目前空间音频走 `aac-binaural` 变体。
3. **搜索与资料库分页细节**：部分 Apple Music 个人资料库端点（如 `recently-added` / `recommendations`）返回结构在不同商店区可能存在差异，后续可结合真机抓包继续微调。

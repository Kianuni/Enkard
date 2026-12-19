# Enkard — 物理零联网安全审计与隐私透明仓 | Zero-Network Security Audit & Privacy Transparency

**Enkard** 是一款绑定 iPhone 物理安全芯片（**Apple Secure Enclave**）的纯离线私人卡片管理保险库（Bundle ID：`com.kianuni.enkard` · [App Store 下载](https://apps.apple.com/app/id6843255672)）。

本公开仓库为 **Enkard 的零联网安全审计与隐私透明仓**（不含商业应用源码），公开提供正式版权限清单、Apple 隐私清单、`Mach-O` 二进制动态库与符号核验报告及自动化复检脚本，供任何用户与安全研究者独立核验「**0 网络框架、0 Socket 符号、0 云同步、0 第三方 SDK**」。

---

## 核心特性概览 | Product Overview

- **双因子硬件加密**：主密码 `PBKDF2-HMAC-SHA256`（≥ 60 万次动态校准）联合 iPhone Secure Enclave 不可导出 P-256 芯片私钥 ECDH，采用 `AES-256-GCM` 信封加密与 `4 KB` 定长块填充。
- **物理零联网与零同步**：二进制不含任何网络框架与 Socket 符号，显式禁绝 iCloud、系统整机备份、接力（Handoff）、通用剪贴板跨设备广播、第三方键盘及系统写作工具。
- **日常结账与防窥**：自动识别银联 / Visa / Mastercard / AMEX / JCB / Discover，防截屏安全层展示，限时本机剪贴板（10–60 秒或锁屏自动清空），支持面容 ID 与一键「紧急锁定」。
- **基础版完整防护 + 一次性买断 Pro**：基础版永久支持最多 3 张卡片，享有与 Pro 完全一致的硬件加密、安全防护与 `.enkard` 离线备份导出能力；`Enkard Pro` 一次性买断（支持家人共享，无周期订阅、无需账号）永久解锁最高 1,000 张大容量卡片存储与全量离线备份导入恢复。

---

## 本仓公开审计资产 | Public Audit Artifacts

| 文件 | 说明 |
| :--- | :--- |
| [AUDIT_REPORT.md](AUDIT_REPORT.md) | 正式版 `1.0.1`（Build `4`）与 `1.0.0`（Build `3`）签名 Mach-O 体积、`otool -L` 动态库清单、`nm -u` 零网络/零私有 SPI 核验、Entitlements 与 SHA-256 摘要 |
| [PRIVACY.md](PRIVACY.md) | 中英双语隐私政策与零数据收集声明 |
| [manifests/Info.plist](manifests/Info.plist) | App Store 正式版 `Info.plist`（零相机/相册/后台/本地网络权限） |
| [manifests/PrivacyInfo.xcprivacy](manifests/PrivacyInfo.xcprivacy) | Apple 官方 Privacy Manifest（`NSPrivacyTracking = false`、`NSPrivacyCollectedDataTypes = []`） |
| [scripts/audit_zero_network.sh](scripts/audit_zero_network.sh) | 清单与 IPA 二进制零联网、零私有 SPI 及沙盒隔离自动化复检脚本 |

### 快速复检清单 | Verify Manifests Locally

```bash
chmod +x scripts/audit_zero_network.sh
./scripts/audit_zero_network.sh --manifests-only
```

---

## 零联网隐私套件与同作者生态 | Offline Privacy Suite & Ecosystem

- **卡包资产（Enkard）**：纯离线、零云同步、绑定 Apple Secure Enclave 硬件安全芯片。
- **日常输入（[Lokey](https://lokeyink.com/)）**：1:1 原生手感的物理零联网中文输入法。支持 26 键全拼（含一笔滑行）、原生双行九宫格 9 键与小鹤/自然码/微软/搜狗双拼、离线语法增强词库及密码框自动隔离，宿主与键盘扩展均实现 `0` 网络框架、`0` Socket 符号，Mach-O 二进制与权限清单公开可审（[App Store 下载](https://apps.apple.com/app/lokey/id6837653938) · [零联网审计仓](https://github.com/Kianuni/Lokey-Audit) · [55.4 万词白霜语法包](https://github.com/Kianuni/lokey-frost-pack) · [词库合包工坊](https://studio.lokeyink.com/)）。
- **macOS 防还原脱敏截图（[Cutlo](https://github.com/Kianuni/Cutlo)）**：极简（`476 KB DMG / < 1 MB`）、App Sandbox 物理零联网的原生 macOS 截图工具，支持端侧离线自动识别敏感信息与内部像素内存物理清零防大模型还原打码。
- **更多同作者苹果生态开源工具**：[Erosion-CN](https://github.com/Kianuni/Erosion-CN) · [AppleFlow](https://github.com/Kianuni/AppleFlow) · [AppleLens](https://github.com/Kianuni/AppleLens) · [WQGuard](https://github.com/Kianuni/WQGuard) · [Camlo · 开幕](https://github.com/Kianuni/Camlo)
- **联系与反馈**：[Kianuni@proton.me](mailto:Kianuni@proton.me) · [GitHub Issues](https://github.com/Kianuni/Enkard/issues)

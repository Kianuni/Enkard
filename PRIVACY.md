# 隐私政策 / Privacy Policy — Enkard

**生效与更新日期 / Effective & Updated Date**：2026-12-05  
**联系邮箱 / Contact Email**：[Kianuni@proton.me](mailto:Kianuni@proton.me)  
**安全审计与支持主页 / Security Audit & Support Repository**：<https://github.com/Kianuni/Enkard>

[中文版](#中文版) | [English](#english)

---

## 中文版

欢迎使用 **Enkard**（Bundle ID：`com.kianuni.enkard`）。

Enkard 是一款**纯离线、物理级零联网、绑定 Apple Secure Enclave 硬件安全芯片**的 iOS 私人金融卡片保险库。保护您的敏感资产隐私是 Enkard 的唯一工程前提，本隐私政策清晰说明 Enkard 如何在本机处理数据，以及我们绝不收集任何数据的承诺。

### 1. 零数据收集与物理级零联网架构
- **不收集、不上传任何个人或卡片数据**：Enkard **不会**收集、存储于远端、上传、出售或与任何第三方共享您的银行卡号、有效期、CVV、账单地址、备注、主密码、生物识别特征、设备标识符、位置信息或任何使用统计数据。
- **物理零联网二进制**：Enkard 在编译后 Mach-O 二进制与权限清单层面均**不含** `Network`、`CFNetwork`、`WebKit`、`SafariServices` 等网络框架，不调用 `URLSession`、`NWConnection` 或 POSIX `socket`/`connect`/`getaddrinfo` 等网络符号，并在启动瞬间激活进程级断网拦截器（`OfflineKillSwitchURLProtocol`）。
- **零云端与跨设备同步**：全部密文文件与钥匙串状态显式固定本机专属访问控制（`WhenPasscodeSetThisDeviceOnly` / `WhenUnlockedThisDeviceOnly`、`kSecAttrSynchronizable = false`、`isExcludedFromBackup = true`），不参与 iCloud、iCloud 钥匙串、系统整机备份、接力（Handoff）或通用剪贴板广播。
- **应用内购买（StoreKit 2）说明**：Enkard 仅通过 Apple 系统原生 `StoreKit 2` 框架在设备本地校验可选的一次性买断凭证（`Enkard Pro`）；所有支付与凭证同步均由 iOS 系统 App Store 进程直接处理，Enkard 不设任何自有服务器，亦不会接触、接收或存储您的 Apple 账户、支付方式或个人身份信息。

### 2. 本机硬件加密、系统权限与敏感屏幕保护
- **双因子硬件加密**：您的卡片记录在本机经主密码 `PBKDF2-HMAC-SHA256`（≥ 600,000 次动态校准迭代）与 iPhone **Secure Enclave** 不可导出 P-256 芯片私钥 ECDH 联合派生密钥后，使用 `AES-256-GCM` 信封加密与 `4 KB` 定长块填充保存在应用本地沙盒内。
- **面容 ID / 触控 ID（`NSFaceIDUsageDescription`）**：仅在您主动开启快捷解锁时调用 iOS 系统 `LocalAuthentication` 与生物特征绑定的本机钥匙串项。Enkard 仅接收系统返回的解锁结果，无法读取任何原始面容或指纹生物特征数据。
- **零相机、零相册、零第三方键盘权限**：Enkard 不申请相机、相册、麦克风、通讯录或定位权限；应用内强制仅使用 iOS 原生安全键盘，屏蔽第三方键盘扩展、自动填充扩展与系统写作工具。

### 3. 本机数据控制与彻底销毁
您对设备上的全部数据拥有 100% 控制权：
- **随时导出与迁移**：您可随时验证主密码后导出受独立高强度口令加密的 `.enkard` 离线备份文件，保存在您自行控制的本地存储介质中；
- **单张删除与硬件级自毁**：您可随时删除任意卡片，或在「安全与离线备份」中执行「销毁安全芯片密钥并彻底擦除卡包」，直接销毁 Secure Enclave 硬件私钥令牌并擦除本机密文文件；
- **卸载清除**：从设备卸载 Enkard 将移除应用沙盒文件。

### 4. Apple 隐私清单（`PrivacyInfo.xcprivacy`）声明
根据 Apple Privacy Manifest 规范，Enkard 显式声明：
- **跨应用追踪（`NSPrivacyTracking`）**：`false`（`NSPrivacyTrackingDomains = []`）；
- **收集数据类型（`NSPrivacyCollectedDataTypes`）**：`[]`（零数据收集）；
- **Required Reason API（仅限本机安全运行）**：
  - `NSPrivacyAccessedAPICategorySystemBootTime`（`35F9.1`）：基于本机单调时钟（`CLOCK_MONOTONIC`）执行 PBKDF2 耗时校准与主密码防暴力破解递增冷却计时，绝不用于设备指纹识别；
  - `NSPrivacyAccessedAPICategoryFileTimestamp`（`C617.1`、`3B52.1`）：用于校验应用本机沙盒内加密库文件的常规文件属性与体积边界（`C617.1`），以及在您主动通过系统文件选择器导入外部加密备份文件（`.enkard` / `.cardse` / `.cardvault`）时校验其非符号链接常规文件属性与体积上限（`3B52.1`）；
  - `NSPrivacyAccessedAPICategoryUserDefaults`（`CA92.1`）：仅用于检测并清理早期本地版本遗留的本机偏好键（当前版本将全部偏好加密存储于本机专属钥匙串中）。

### 5. 第三方 SDK 与儿童隐私
- **无第三方 SDK**：Enkard 100% 基于 Apple 原生系统框架构建，未集成任何第三方广告、统计、崩溃上报或归因追踪 SDK。
- **儿童隐私**：由于 Enkard 不收集、不传输任何个人或设备数据，我们不会收集包括儿童在内的任何用户个人信息。

### 6. 联系我们
若您对本隐私政策或 Enkard 的安全架构有任何疑问，请通过以下方式联系：
- **联系邮箱**：[Kianuni@proton.me](mailto:Kianuni@proton.me)
- **审计报告与问题反馈**：<https://github.com/Kianuni/Enkard/issues>

---

## English

Thank you for using **Enkard** (Bundle ID: `com.kianuni.enkard`).

Enkard is an **offline-only, physically zero-network** iOS card vault cryptographically bound to the **Apple Secure Enclave**. Protecting your financial card privacy is our sole engineering premise. This Privacy Policy explains how Enkard processes data strictly on your device—and confirms that we collect nothing.

### 1. Zero Data Collection & Physical Zero-Network Isolation
- **No Collection or Transmission**: Enkard **never** collects, uploads, stores remotely, sells, or shares your card numbers, expiry dates, CVV codes, billing addresses, notes, master password, biometric data, device identifiers, location data, or usage telemetry with us or any third party.
- **Physically Air-Gapped Binary**: Enkard contains **zero** networking frameworks (`Network`, `CFNetwork`, `WebKit`, `SafariServices`), **zero** network APIs (`URLSession`, `NWConnection`), and **zero** POSIX socket symbols (`socket`, `connect`, `getaddrinfo`, etc.), reinforced at launch by an in-process circuit breaker (`OfflineKillSwitchURLProtocol`).
- **Zero Cloud or Cross-Device Sync**: All encrypted vault files and Keychain records enforce device-only attributes (`WhenPasscodeSetThisDeviceOnly` / `WhenUnlockedThisDeviceOnly`, `kSecAttrSynchronizable = false`, `isExcludedFromBackup = true`), preventing exposure via iCloud, iCloud Keychain, device backups, Handoff, or Universal Clipboard.
- **In-App Purchase (`StoreKit 2`)**: Enkard uses Apple's native system `StoreKit 2` framework solely for on-device JWS entitlement verification of the optional one-time `Enkard Pro` purchase. All transactions are processed directly by iOS App Store system services; Enkard operates zero servers and never receives, accesses, or stores your Apple Account, billing details, or identity.

### 2. On-Device Hardware Cryptography & Permissions
- **Dual-Factor Hardware Encryption**: Card records are encrypted locally using `AES-256-GCM` (with `4 KB` block padding) under keys derived jointly from your master password (`PBKDF2-HMAC-SHA256`, ≥ 600,000 calibrated rounds) and a non-exportable P-256 private key inside your iPhone's **Secure Enclave**.
- **Face ID / Touch ID (`NSFaceIDUsageDescription`)**: Used solely when you opt into biometric quick unlock via Apple's `LocalAuthentication` and `.biometryCurrentSet` Keychain access control. Raw biometric templates never leave the Secure Enclave and are never accessible to Enkard.
- **Zero Camera, Photo Library, or 3rd-Party Keyboard Access**: Enkard requests no camera, photo, microphone, contacts, or location permissions, and restricts input strictly to Apple's native system keyboard while blocking third-party extensions and Writing Tools.

### 3. Full User Control & Cryptographic Erasure
You retain 100% control over your on-device data at all times:
- **Offline Encrypted Backups**: Export passphrase-encrypted `.enkard` backups directly to local storage under your physical control;
- **Instant Deletion & Crypto-Shredding**: Delete individual cards at any time, or execute **Destroy Chip Key & Erase Vault** in Security Settings to shred the Secure Enclave hardware key token and erase local ciphertext;
- **Uninstall**: Deleting Enkard removes its local app container from iOS.

### 4. Apple Privacy Manifest (`PrivacyInfo.xcprivacy`) Transparency
Enkard's embedded Apple Privacy Manifest declares:
- **`NSPrivacyTracking`**: `false` (`NSPrivacyTrackingDomains = []`)
- **`NSPrivacyCollectedDataTypes`**: `[]` (no data collected)
- **Required Reason APIs (Strictly On-Device)**:
  - `NSPrivacyAccessedAPICategorySystemBootTime` (`35F9.1`): Monotonic clock (`CLOCK_MONOTONIC`) measurements for local PBKDF2 calibration and brute-force cooldown timers (never for fingerprinting);
  - `NSPrivacyAccessedAPICategoryFileTimestamp` (`C617.1`, `3B52.1`): Verifying regular-file metadata and size bounds inside the app's local sandbox container (`C617.1`), and verifying non-symlink regular-file metadata and size bounds on external encrypted backup files (`.enkard` / `.cardse` / `.cardvault`) explicitly selected by the user via the system document picker (`3B52.1`);
  - `NSPrivacyAccessedAPICategoryUserDefaults` (`CA92.1`): One-time inspection and cleanup of legacy local preference keys (all current preferences reside in HMAC-authenticated device-only Keychain).

### 5. No Third-Party SDKs & Children's Privacy
- **Zero Third-Party SDKs**: Enkard is built 100% with Apple system frameworks and embeds zero advertising, analytics, crash-reporting, or tracking SDKs.
- **Children's Privacy**: Because Enkard collects no personal data from any user, no information is collected from children under 13 (or the applicable age in your jurisdiction).

### 6. Contact Us
For privacy questions, security audits, or support inquiries, please contact:
- **Email**: [Kianuni@proton.me](mailto:Kianuni@proton.me)
- **Audit & Support**: <https://github.com/Kianuni/Enkard/issues>

# Enkard 物理零联网二进制安全审计报告 | Zero-Network Binary Audit Report

- **应用版本 / Version**：`1.0.1`（Build `4`）/ `1.0.0`（Build `3`）
- **Bundle ID**：`com.kianuni.enkard`
- **审计日期 / Audit Date**：`2026-12-13`
- **目标架构 / Architecture**：`arm64`（iOS 16.0+）

---

## 1. 签名产物摘要 | Signed Artifact Digests

| 版本 | 产物 | 字节大小 | SHA-256 |
| :--- | :--- | ---: | :--- |
| `1.0.1`（Build `4`） | `Enkard.ipa`（Apple Distribution） | `2,409,851` | `477fa145dab69b48a77d1a6a4efe65155c2daa606fce4fffd0cb7e32731dc3df` |
| `1.0.1`（Build `4`） | `Enkard.app/Enkard`（Mach-O `arm64`） | `1,787,984` | `0d497024bad1ac6ba6c9df69b7184334dfd1732b09dec68f7919674da5d085fd` |
| `1.0.0`（Build `3`） | `Enkard.ipa`（Apple Distribution） | `2,417,153` | `276dacbb13776a79c91e29e8b4a6947c103c68961ff994fbbbb9e789a4d81ea7` |
| `1.0.0`（Build `3`） | `Enkard.app/Enkard`（Mach-O `arm64`） | `1,787,568` | `7bb0e8c4c36a422554843965b7b48dded76c12f0e4377075bd3b33912419e1a5` |

---

## 2. 零联网与零私有符号核验结果 | Zero-Network & Zero-SPI Summary

| 检查项 | 实测结果 | 结论 |
| :--- | :--- | :---: |
| 链接动态库总数（`otool -L`） | `31` 项（100% 为 iOS 系统框架/标准库） | ✅ PASS |
| 禁用网络/追踪框架（`Network` / `CFNetwork` / `WebKit` / `SafariServices` / `SystemConfiguration` / `AdSupport` 等） | `0` | ✅ PASS |
| 未定义符号总数（`nm -u`） | `283` | ✅ PASS |
| POSIX Socket / DNS / 网络会话符号（`socket`、`connect`、`getaddrinfo`、`NWConnection`、`URLSession` 等） | `0` | ✅ PASS |
| 非公开私有符号（`_ptrace`、`__dyld_get_shared_cache_range`） | `0` | ✅ PASS |
| 第三方 SDK / 外部 `.framework` / `.dylib` | `0` | ✅ PASS |
| 调试权限（`get-task-allow`） | `false` | ✅ PASS |
| iCloud / 推送 / 共享 App Group / 关联域权限 | `0` | ✅ PASS |
| `PrivacyInfo.xcprivacy` 追踪与数据收集声明 | `NSPrivacyTracking = false`，`NSPrivacyCollectedDataTypes = []` | ✅ PASS |

---

## 3. 完整动态库链接清单（`otool -L Enkard.app/Enkard`）

```text
/System/Library/Frameworks/Foundation.framework/Foundation
/usr/lib/libobjc.A.dylib
/usr/lib/libSystem.B.dylib
/System/Library/Frameworks/Combine.framework/Combine
/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation
/System/Library/Frameworks/CryptoKit.framework/CryptoKit
/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication
/System/Library/Frameworks/QuartzCore.framework/QuartzCore
/System/Library/Frameworks/Security.framework/Security
/System/Library/Frameworks/StoreKit.framework/StoreKit
/System/Library/Frameworks/SwiftUI.framework/SwiftUI
/System/Library/Frameworks/UIKit.framework/UIKit
/System/Library/Frameworks/_StoreKit_SwiftUI.framework/_StoreKit_SwiftUI
/usr/lib/swift/libswiftCore.dylib
/usr/lib/swift/libswiftCoreAudio.dylib
/usr/lib/swift/libswiftCoreFoundation.dylib
/usr/lib/swift/libswiftCoreImage.dylib
/usr/lib/swift/libswiftCoreLocation.dylib
/usr/lib/swift/libswiftDarwin.dylib
/usr/lib/swift/libswiftDispatch.dylib
/usr/lib/swift/libswiftMetal.dylib
/usr/lib/swift/libswiftOSLog.dylib
/usr/lib/swift/libswiftObjectiveC.dylib
/usr/lib/swift/libswiftQuartzCore.dylib
/usr/lib/swift/libswiftSpatial.dylib
/usr/lib/swift/libswiftUniformTypeIdentifiers.dylib
/usr/lib/swift/libswiftXPC.dylib
/usr/lib/swift/libswift_Concurrency.dylib
/usr/lib/swift/libswiftos.dylib
/usr/lib/swift/libswiftsimd.dylib
/usr/lib/swift/libswiftUIKit.dylib
```

> 注：`StoreKit.framework` 与 `_StoreKit_SwiftUI.framework` 仅用于由 iOS 系统 App Store 进程本地校验可选一次性买断（`Enkard Pro`）凭证；Enkard 进程本身不发起任何网络请求，不设自有服务器。

---

## 4. 签名权限清单（`codesign -d --entitlements - --xml Enkard.app`）

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>application-identifier</key>
	<string>2V8LA3K6J5.com.kianuni.enkard</string>
	<key>beta-reports-active</key>
	<true/>
	<key>com.apple.developer.team-identifier</key>
	<string>2V8LA3K6J5</string>
	<key>get-task-allow</key>
	<false/>
</dict>
</plist>
```

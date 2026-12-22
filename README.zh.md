# 甜瓜防格 / TianguaFangge

**对抗 Android 恶意格机脚本的防护工具。**
**项目主负责人已经跑路!!本项目将无限期停止维护!!**

针对的是那种会把手机恢复出厂、擦掉 `/data`、破坏 GPT、或者把 bootloader 刷死的脚本——主要在改机包和"免费解锁"圈子里流传。本地规则加云端深度解码双重检测，屏幕已经卡死时还有一个物理逃生口。

[English](README.md)

---

## 功能

- **执行前检查**：本应用通过特权通道运行脚本前，先按本地规则检查脚本体。
- **运行时监控**：授权 Shizuku / Stellar / root 后，监测其他应用拉起的解释器进程（`sh`、`toybox`、`busybox`），命中危险特征立即终止。
- **本地规则引擎**：100 条规则 + SHA-256 黑名单，可联网更新。检测在本地完成，不需要上传。
- **云端深度解码**：未命中本地黑名单、且不超过 20 MiB 的文件，可提交做多层解码（XOR、gzip、base64、Bash/PowerShell 混淆）加静态分析。服务器不执行任何内容。
- **紧急救机控制台**：1.5 秒内连按音量下键 7 次调出，界面卡死时也可用。
- **证据分级**：单条弱特征不报警，按组合判风险（短信监控外传、无障碍+装包、悬浮窗+装包）。

## 环境要求

| | |
|---|---|
| Android | 8.0（API 26）及以上 |
| Target SDK | 31 |
| 特权 | Shizuku、Stellar 或 root —— 可选，但运行时防护需要其一 |
| 网络 | 可选，仅用于规则更新与云端查杀 |

## 安装

1. 从 Releases 下载最新 APK。
2. 按提示授予权限，每一处权限都会说明用途。
3. 要启用运行时监控，先安装并启动 **Shizuku** 或 **Stellar**，再从特权面板授权甜瓜防格。

应用内置了一份未经修改的 Stellar v1.1（`assets/stellar-v1.1-release.apk`）方便使用。它是独立应用，必须由你确认安装并启动。

## 构建

### 环境要求

| | |
|---|---|
| JDK | **17**（Gradle 7.6.4 支持 8–19） |
| Gradle | 7.6.4（`gradle/wrapper` 已锁定） |
| Android SDK | Build Tools 35、Platform 33 |

JDK 必须固定，否则 `:app:dexBuilderRelease` 会崩：

```
D8: java.lang.NullPointerException
Caused by: DexArchiveBuilderException
Execution failed for task ':app:dexBuilderRelease'
```

原配置用的 Gradle 7.0.2 只支持 JDK 8–16，在 JDK 21 及以上会炸。
在 `~/.gradle/gradle.properties` 里指定：

```properties
org.gradle.java.home=/path/to/jdk-17
```

或每次构建传入：

```bash
./gradlew assembleRelease -Dorg.gradle.java.home=/path/to/jdk-17
```

### 命令

```bash
git clone https://github.com/<org>/tianguafangge.git
cd tianguafangge
./gradlew assembleRelease
```

产物：

```
app/build/outputs/apk/release/app-release.apk          主包
app/build/outputs/apk/release/app-release.apk.idsig    v4 签名
randomclone/build/outputs/apk/release/
    tianguafangge-random-release.apk                   随机包名副本
```

发布签名需要 `TGFG_SIGNING_PROPERTIES` 指向一个 properties 文件，内含 `storeFile`、`storePassword`、`keyAlias`、`keyPassword`。没有该文件时构建产出未签名 APK。

### 签名方案

```
v1  关闭    minSdk 26，无需 v1
v2  开启    基线
v3  开启    支持密钥轮换（proof-of-rotation）
v4  开启    增量安装，产出 .idsig
```

校验：

```bash
$ANDROID_HOME/build-tools/35.0.0/apksigner verify --print-certs -v app-release.apk
```

## 隐私

- 不需要账号，无统计，无广告 SDK。
- 只有你主动发起云端扫描时才上传文件，且必须同时满足：不超过 20 MiB、未命中本地黑名单。
- 服务器只在内存中做静态分析，不执行、不安装、不解压运行。
- 请求经 HTTPS 和 Cloudflare Tunnel 传输。连接元数据（IP、时间、大小、状态）用于传输、限速和防滥用。

完整说明见 `res/values/user_content.xml` 的 `cloud_privacy_statement`。

## 第三方组件

| 组件 | 版本 | 许可 |
|---|---|---|
| [Shizuku](https://github.com/RikkaApps/Shizuku) | 13.1.5 | Apache-2.0 |
| [Stellar](https://github.com/roro2239/Stellar) | 1.1 | MPL-2.0 |
| Kotlin Standard Library | 1.9.0 | Apache-2.0 |
| AndroidX Annotation | 1.9.1 | Apache-2.0 |

详见 [NOTICE](NOTICE)，含内置 APK 的校验值。

## 许可

Mozilla Public License 2.0 —— 见 [LICENSE](LICENSE)。

修改过的文件必须以 MPL-2.0 公开；未修改的文件不受约束。"甜瓜防格"、"TianguaFangge" 为项目名称，按 MPL-2.0 §2.3 不授予商标使用许可。

## 免责

本软件按"原样"提供，不附带任何担保。它降低风险，不等于免疫。请勿用不可信脚本测试它。

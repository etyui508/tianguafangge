# 开源方案（MPL-2.0）

## 一、许可

本项目采用 **Mozilla Public License 2.0**。

- 全文：`LICENSE`
- 第三方说明：`NOTICE`
- 每个源文件头部已按 MPL 官方建议加三行声明

### 为什么是 MPL-2.0 而不是 MIT

| | MIT | MPL-2.0 |
|---|---|---|
| 保留版权声明 | 要 | 要 |
| 修改后的**文件**必须开源 | ❌ 不要求 | ✅ 要求 |
| 未经修改的文件 | 无约束 | 无约束 |
| 可与闭源模块共存 | ✅ | ✅ |
| 专利授权 | ❌ | ✅ |
| 商标授权 | 未提及 | 明确不授权 |

关键差别只有一条：**别人改过的文件必须公开**。
防的是"fork 后改个名字闭源分发"，这正是本项目要防的场景。

---

## 二、开源界线

```
公开仓库 tianguafangge-client
├── app/src/main/java/com/tianguafangge/    35 个类，全部公开
├── app/src/main/res/                       UI 资源
├── app/src/main/assets/                     Stellar 捆绑包 + 许可
├── app/build.gradle                        构建脚本
├── LICENSE / NOTICE / README.md
└── 不含：local.properties、settings.json、random-package-suffix.txt

私有仓库 tianguafangge-cloud（不开源）
├── scriptguard-api/        云端解码引擎（advanced_decoders.py 等）
├── rules/                  规则库内容（100 条规则 + 14 条黑名单）
├── api-gateway/            网关
├── 设备指纹 / HWID 绑定逻辑
└── 风控（IP 信誉、Turnstile、human-check）
```

**分界线：客户端全开，服务端全闭。**

理由：本项目的价值不在客户端那 35 个类，而在规则库与解码引擎。
客户端开源换来审计与信任；服务端闭源保住核心竞争力。

---

## 三、发布前检查清单

```bash
# 1. 确认没有本地路径泄漏
grep -r "storage/emulated\|/home/\|C:\\\\\|D:\\\\" app/src/ && echo "有路径残留" || echo "干净"

# 2. 确认没有密钥硬编码（移动端 Key 是设计如此，但不得有服务端密钥）
grep -rn "admin\|secret\|private_key\|BEGIN PRIVATE" app/src/main/java/ | grep -v "CloudApiCredentials"

# 3. 确认许可文件齐全
test -f LICENSE && test -f NOTICE && test -f app/src/main/assets/licenses/Stellar-MPL-2.0.txt

# 4. 确认每个源文件有头
grep -L "Mozilla Public" app/src/main/java/com/tianguafangge/*.java

# 5. 构建一次，确保没被 gitignore 误伤
./gradlew assembleRelease
```

---

## 四、已知的公开义务

按 MPL-2.0 第 3.2 条，分发二进制时必须告知接收者如何获取源码。
建议在应用内"关于"页加一行：

> 本应用基于 MPL-2.0 发布，源码见 github.com/<org>/tianguafangge-client

以及 `AboutDialog` 或 README 里指向仓库地址。

---

## 五、不做的事

- 不加壳（当前未加，保持）
- 不在客户端内嵌服务端密钥
- 不使用 "甜瓜防格" 商标授权给第三方（MPL 2.3 不授予商标权）
- 不把规则库塞进 APK（规则从云端下发，公开的只有匹配引擎）

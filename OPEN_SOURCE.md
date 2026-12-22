# 开源方案（MIT）

## 一、许可

本项目自身的代码采用 **MIT 许可证**。

- 全文：`LICENSE`
- 第三方说明：`NOTICE`
- Stellar 等第三方组件仍按各自许可证发布，详见 `NOTICE`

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
grep -L "SPDX-License-Identifier: MIT" app/src/main/java/com/tianguafangge/*.java

# 5. 构建一次，确保没被 gitignore 误伤
./gradlew assembleRelease
```

---

## 四、注意事项

- 不加壳（当前未加，保持）
- 不在客户端内嵌服务端密钥
- 项目名称和标识不随 MIT 许可证授予商标权
- 不把规则库塞进 APK（规则从云端下发，公开的只有匹配引擎）

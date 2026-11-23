# Authenticode 发行者固定名：信任策略与配置契约

产品**不**内置、编造或猜测官方 Wintun 的 Authenticode 主体 CN、颁发者或证书指纹。许可证里的版权人「WireGuard LLC」只说明官方再发行包的权利来源，**不等于**已核验的代码签名主体，不能当作 pin。

本文件不要求、不接收、不上传私钥、PFX 或口令。实现不得自动下载证书或秘密。

## 要固定什么（在有真实来源之后）

就绪条件仍是：官方 DLL 字节 pin 通过，**并且** Windows `WinVerifyTrust` 核验签名，**并且**签名者与操作员提供的、有出处的固定名/指纹一致。缺任一条件，`ready` 保持 false，native 默认关。

操作员可在配置中写入（全部为公开材料，没有私钥字段）：

```json
"windows": {
  "authenticodePublisherPin": {
    "evidenceSource": "官方已发布材料的 URI 或本地摘录说明（由操作员提供，产品不自动下载）",
    "subjectCommonName": "仅当来源明确写出的主体 CN",
    "issuerCommonName": "可选，来源中的颁发者",
    "sha256Thumbprint": "可选，64 位十六进制证书 SHA-256 指纹，来源必须可核对"
  }
}
```

`describePublisherPinPolicy` 只检查形状并拒绝私钥字段。配置齐全也只表示「操作员 pin 已记录」，**不会**把 `authenticodePublisherPin` 评估为已验证，也不得因此把 `ready` 设为 true。

`matchPublisherPin` / `evaluatePublisherPin` 是 fail-closed 匹配：必须在 **win32** 上对**同一已哈希文件**先 `WinVerifyTrust` 成功，再从该路径提取签名者，并与操作员 pin（CN 和/或 SHA-256 指纹）精确一致。未配置、未验证、提取失败、不匹配、不可信或不支持的平台一律拒绝。产品不编造 CN，不索要私钥。合成夹具只能测比较逻辑，不能当作 Windows 验证，也不能让本机产品 `ready` 变为 true。

Windows 提取/匹配已编译进绑定与 helper，本环境未运行。状态：`CALLABLE_COMPILED_UNVERIFIED_NOT_RUN`。

## 明确状态（不是安全验收）

- 发行者固定名匹配契约（JS fail-closed + 比较）：已实现，Linux host-test 已跑。
- Windows `WinVerifyTrust` + 同一文件签名者提取：`CALLABLE_COMPILED_UNVERIFIED_NOT_RUN`。
- 不得把「仅官方字节 hash」、mock 或交叉编译当成 Windows 签名验证。
- 无已核证的官方 CN 被写入产品；缺真实策略来源时只保持 fail-closed，不伪造 ready。

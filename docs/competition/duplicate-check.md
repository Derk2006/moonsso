# MoonSSO 查重说明

- 检查日期：2026-12-03
- 候选项目：MoonSSO（`Derk2006/moonsso`），NTLMv2 / SPNEGO / HTTP 认证的 MoonBit 实现。
- 结论：在 MoonCakes 注册表和 GitHub 上均未发现 NTLM、SPNEGO 或 HTTP NTLM 认证的 MoonBit 实现；相邻项目在协议层、认证方式或代码范围上均不构成重复。

## 检索方法

注册表（MoonCakes API，`https://mooncakes.io/api/v0/search?kw=`），关键词：

```
spnego, ntlm, kerberos, negotiate, smb, authentication,
"http auth", asn1, der, sso, windows, session-negotiation
```

GitHub 仓库检索（`api.github.com/search/repositories`）：

```
ntlm moonbit      → 1 个结果，即本项目
spnego moonbit    → 0
negotiate moonbit → 0
```

## 结果

| 关键词 | 命中 | 是否重合 |
|---|---|---|
| `ntlm` | 仅 `Derk2006/moonsso` | — |
| `spnego` | 仅 `Derk2006/moonsso` | — |
| `kerberos` | 仅 `Derk2006/moonsso`（描述中的关键词，非实现） | — |
| `negotiate` | 20 个，全部为 HTTP 内容协商、QUIC、TLS 等无关项目 | 否 |
| `http auth` | Digest、token 中间件、Web 框架 | 否 |
| `asn1` / `der` | 通用 ASN.1/DER 编解码库 | 否 |

## 相邻项目逐个说明

**`CYang-dep/moonsmb`（SMB2/SMB3 消息编解码）**
最接近的一个：SMB 会话建立同样使用 NTLMSSP 令牌，容易被误判为重叠。核对其 README 与实现范围表：项目明确写「首版不实现完整 server、Kerberos/NTLM」，`NEGOTIATE` 响应只解码固定字段、「不返回安全令牌」，`SESSION_SETUP` 只做请求编码、不处理令牌内容。即它把认证留给上层，正好是本项目所在的位置。两者是上下游关系，不是重复：MoonSSO 可以直接被 SMB 客户端用作 `SESSION_SETUP` 的令牌来源。

**`gaato/mttp_digest`（HTTP Digest 认证）**
同属「HTTP 认证头」这一层，但方案不同：Digest 是 RFC 7616 的摘要认证，NTLM 是 Windows 挑战—应答，二者不共享报文、不共享算法、不共享状态机。它绑定 `gaato/mttp_core`，本项目不依赖任何 HTTP 框架。

**`justinwongcn/moonauthn`（第三方登录 / WebAuthn / TOTP）**
身份联邦与会话层，输入是 OAuth/OIDC 回调或 WebAuthn 断言；本项目输入是 `WWW-Authenticate` 里的一个二进制令牌。没有交集。

**`moonbitstack/moontls`、`moonbitstack/mooncrypt`**
TLS 与企业级密码学原语集合。本项目的 MD4/MD5/HMAC-MD5/RC4 是内部实现（`src/crypto`），不作为密码学库发布，也不导出为公共 API 之外的用途；NTLM 的哈希构造与 TLS 的密钥派生没有共用代码路径。

**`oilleelssq-wq/MoonBit-PKI`、`lindividual/der`、`hbYlj/moonldap`**
通用 ASN.1 DER 编解码。本项目的 DER 编解码只有约 140 行，服务于两个 SPNEGO 结构（`NegTokenInit`、`NegTokenTarg`），只支持定长编码，明确拒绝不定长 BER；没有、也不打算发布成通用 DER 包。之所以不依赖现成 DER 库：SPNEGO 只需要读取 `[2] OCTET STRING` 里的令牌，引一个通用编解码器会把依赖面扩大到整个 X.509 生态。

## 差异化边界

1. **协议层**：NTLMv2 挑战—应答（MS-NLMP 3.3.1/3.3.2），含 blob 构造、LMv2、会话基密钥。
2. **包装层**：RFC 4178 SPNEGO，`NegTokenInit` 与 `NegTokenTarg` 双向编解码，同时接受裸 NTLM 令牌。
3. **HTTP 层**：`Authorization` / `WWW-Authenticate` 解析（多方案、引号内逗号、大小写不敏感），以及 401 → type 1 → type 2 → type 3 → 200 的客户端/服务端状态机。
4. **无 FFI**：全部用 MoonBit 写，沙箱后端（wasm / wasm-gc / js）都能跑，这对需要在浏览器或边缘运行时里对接内网服务的场景是硬要求。

## 上游与实现方式

- 规范：MS-NLMP、RFC 4178、RFC 4559、RFC 1320/1321/2202。
- 测试向量来自规范本身；互操作样本来自两个独立实现：`node-ntlm-client` 生成的一条 type 3，以及 `pyspnego` 0.13 生成的两条（一条带 MIC 的 type 3、一条对 `request-mic` 挑战的 SPNEGO 应答），均已固化为 fixture 并在测试注释中注明来源。
- 实现方式：按规范独立重写，未复制任何现有实现源码。

## 决策

不构成重复，可以继续。若后续 MoonCakes 出现 NTLM 或 SPNEGO 实现，优先考虑合并或复用，而不是并行维护第二份。

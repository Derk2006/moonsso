# 验收记录 — MoonSSO 0.3.1

本文件把报名材料里的每一句可验证的话，对应到一条能复跑的命令和它的实际输出。
日期：2026-12-03。

## 环境

| 组件 | 版本 |
|---|---|
| MoonBit（本地） | `moon 0.1.20260904 (94521db)` / `moonc v0.10.12+1634b282e` |
| MoonBit（CI） | 安装脚本拉取的最新工具链 |
| Node.js | v22.22.2 |
| Python | 3.13.14 |
| OpenSSL | 3.5.7 |

CI 用的工具链比本地新，这一点是有意的：0.1.0 时期本地看不见的
`test_unqualified_package` 诊断，正是首跑 CI 才暴露出来的。

## 逐条结果

| # | 声明 | 命令 | 结果 |
|---|---|---|---|
| 1 | 类型检查零警告 | `moon check --deny-warn` | 无输出，退出码 0 |
| 2 | 单元测试全过 | `moon test` | `Total tests: 56, passed: 56, failed: 0` |
| 3 | wasm 后端可构建 | `moon build --target wasm` | 成功 |
| 4 | wasm-gc 后端可构建 | `moon build --target wasm-gc` | 成功 |
| 5 | js 后端可构建 | `moon build --target js` | 成功 |
| 6 | CLI 能读懂挑战 | `moonsso type2 <type2-base64>` | 打印标志位、挑战、目标名与 AV 对 |
| 7 | 自己应答、自己校验 | `moonsso respond ...` 后 `moonsso verify ...` | `result   : ok`（错密码为 `fail`） |
| 8 | SPNEGO 可被独立解析器读懂 | `openssl asn1parse` 解析 `moonsso spnego` 的输出 | 见下方结构 |
| 9 | HTTP 会话走到 200 | `moonsso negotiate` | 2 条 `Authorization`、1 条 `WWW-Authenticate`、`200 OK` |
| 10 | 会话里的 proof 可独立复算 | `python3 scripts/verify_ntlmv2.py <negotiate-output>` | `result         : ok` |
| 11 | 发布物在空工程可用 | 新建工程 + `moon add Derk2006/moonsso` + `moon test` | `Total tests: 7, passed: 7, failed: 0` |
| 12 | 要求 MIC 的挑战能签名并校验 | `moonsso negotiate --mic` | 打印 16 字节 MIC，`200 OK` |
| 13 | 本库的应答被独立实现接受 | `python3 scripts/interop_pyspnego.py` | `acceptor : accepted` |
| 14 | 独立实现生成的 MIC 被本库校验 | `moon test`（`src/ntlm/interop_mic_test.mbt`） | 通过；篡改 type 1 即失败 |
| 15 | 本库的签名应答被独立实现接受 | `moonsso answer`（pyspnego 发挑战） | `signed answer : accepted` |
| 16 | 服务端首个 `NegTokenTarg` 带 `supportedMech` | `openssl asn1parse` 解析挑战 | `cont [1]` 内是 `1.3.6.1.4.1.311.2.2.10` |
| 17 | 持续集成 | GitHub Actions（仓库 Actions 页最新一次运行） | 18 个步骤全部 success |

## 0.3.1 复核修正

第二轮审查逐条对照 MS-NLMP 与 RFC 4178 后改了若干处，均有测试或断言固定：

| 问题 | 修正 |
|---|---|
| 置 `NEGOTIATE_VERSION` 时，Version 八字节仍是全零，不符合 MS-NLMP 2.2.1.1 的 major 0x0A / revision 0x0F | `encode_type1/2/3` 写入合法 Version，并补版本布局测试 |
| 只带 `MsvAvTimestamp`、不带 `MsvAvFlags` 的挑战不会触发 MIC | `Type2::has_timestamp`；`requires_mic` 两个信号都读 |
| 服务端首个 `NegTokenTarg` 缺 RFC 4178 要求的 `supportedMech` | `wrap_challenge` 带 1.3.6.1.4.1.311.2.2.10；`parse_neg_targ` 解析 `[1]` |
| 模块根只导出 NTLM/SPNEGO，README 的 HTTP 示例实际需要额外导入 `src/http` | 根包导出 `Client`、`Server` 与头解析函数 |
| `.bare()` 客户端收到 `Negotiate` 挑战时仍用 SPNEGO 回应 | 应答同时看客户端模式，补测试 |
| CI 里的 type 2 样例 TargetInfo 少一个字节，EOL 不完整 | 换成 36 字节的合规样例，并断言 `av pairs : 32 bytes` |

## 关键证据

### SPNEGO 的结构不由本项目自证

```
    0:d=0  hl=2 l=  64 cons: appl [ 0 ]
    2:d=1  hl=2 l=   6 prim: OBJECT            :1.3.6.1.5.5.2
   10:d=1  hl=2 l=  54 cons: cont [ 0 ]
   12:d=2  hl=2 l=  52 cons: SEQUENCE
   14:d=3  hl=2 l=  14 cons: cont [ 0 ]
   16:d=4  hl=2 l=  12 cons: SEQUENCE
   18:d=5  hl=2 l=  10 prim: OBJECT            :1.3.6.1.4.1.311.2.2.10
   30:d=3  hl=2 l=  34 cons: cont [ 2 ]
   32:d=4  hl=2 l=  32 prim: OCTET STRING      [HEX DUMP]:4E544C4D53535000...
```

`1.3.6.1.5.5.2` 是 SPNEGO 的机制 OID，出现在 `[APPLICATION 0]` 之后；
`1.3.6.1.4.1.311.2.2.10` 是 NTLMSSP 的机制 OID，出现在 `NegTokenInit` 的
`mechTypes` 里；`[2] OCTET STRING` 里是完整的 type 1 报文。

服务端发回的 `NegTokenTarg` 用 `openssl asn1parse` 解析则是：

```
    0:d=0  hl=2 l= 121 cons: cont [ 1 ]
    2:d=1  hl=2 l= 119 cons: SEQUENCE
    4:d=2  hl=2 l=   3 cons: cont [ 0 ]
    6:d=3  hl=2 l=   1 prim: ENUMERATED        :01
    9:d=2  hl=2 l=  12 cons: cont [ 1 ]
   11:d=3  hl=2 l=  10 prim: OBJECT            :1.3.6.1.4.1.311.2.2.10
   23:d=2  hl=2 l=  98 cons: cont [ 2 ]
   25:d=3  hl=2 l=  96 prim: OCTET STRING      [HEX DUMP]:4E544C4D53535000...
```

`ENUMERATED :01` 是 `accept-incomplete`；`cont [1]` 是 RFC 4178 要求 acceptor
首个令牌携带的 `supportedMech`；`cont [2]` 里是 type 2。CI 对这三个字段都有
断言。

### NTLMv2 响应与 blob 的独立复算

`scripts/verify_ntlmv2.py` 不调用本项目的任何代码：它自带按 RFC 1320 写的
MD4，用 `hashlib.md5` 与 `hmac` 拼 HMAC-MD5，从 `moonsso negotiate` 打印的
`Authorization` 里取出 type 3，再按 MS-NLMP 3.3.2 走一遍 blob。

```
nt_response    : 3a69d9ba21bf1d81062a1cad76190bb60101000000000000000000000000000000000000000000000000000002000c0044006f006d00610069006e0001000c005300450052005600450052000000000000000000
blob layout    : 28-byte header + 32 AV bytes + EOL + Reserved4
timestamp      : 0
client_chall.  : 0000000000000000
recomputed     : 3a69d9ba21bf1d81062a1cad76190bb6...
result         : ok
```

脚本不只比对 HMAC，还逐对走 AV 对，要求结构正好是「28 字节头 + AV 对 +
EOL + Reserved4」。0.2.0 的 blob 少写了 EOL，脚本会直接报结构错误；这是
0.2.1 修复该缺陷的原因。

### 与另一份实现的互操作

`src/ntlm/interop_test.mbt` 里那条 type 3 由 `node-ntlm-client` 生成。
测试断言用户名、域、工作站、标志位与 `verify_response` 的结果；这条报文
也证明解析器不是只跟自己的编码器和解。

### MIC 不由本项目自证

这里有三处外部字节，方向覆盖了生成与校验两端：

- `src/ntlm/interop_mic_test.mbt`：pyspnego 0.13 针对带 `MsvAvFlags = 0x2`
  与 `MsvAvTimestamp` 的挑战生成的 type 3。测试要求 `verify_mic` 通过，并把
  type 1 改一个字节后必须失败。它的 MIC 落在 64 而不是 72，因为该实现没有
  置 `NEGOTIATE_VERSION`——这条同时锁住了「MIC 跟随可选 Version 字段」的
  规则。它也是 0.3.0 开发中先写错、后被这条夹具纠正的地方。
- `scripts/interop_pyspnego.py` 的第一段：本库生成 type 1 与 type 3，由
  pyspnego 的纯 Python acceptor 校验。
- `scripts/interop_pyspnego.py` 的第二段：pyspnego 发挑战（带
  `MsvAvTimestamp`），`moonsso answer` 自动签名后交回 pyspnego，由它完成
  会话。CI 每次提交都跑这两段。

```
type1 bytes      : 32
type2 bytes      : 188
server challenge : 75487dc437b8cffb        (每次运行随机)
target name      : LAPTOP-8QLRM4PG
av pairs         : 110 bytes
type3 bytes      : 274
acceptor         : accepted
signed answer    : accepted
result           : ok
```

第一段是「本库 type 3 → pyspnego acceptor」；第二段是「pyspnego 发挑战（带
`MsvAvTimestamp`）→ `moonsso answer` 自动签名 → pyspnego acceptor 完成」。
两者的 type 1 都来自 `moonsso type1`，与该客户端实际发送的字节一致。

### 发布物在干净工程里

```
$ moon add Derk2006/moonsso
Registry index updated successfully
Symbols updated successfully

$ grep moonsso moon.mod
  "Derk2006/moonsso@0.3.1",

$ moon test
Total tests: 7, passed: 7, failed: 0.

$ moon check
Finished. moon: ran 3 tasks, now up to date
```

那个工程只通过注册表安装，测试里用了根包导入、HTTP 完整会话、`require_mic`
的签名应答、`supportedMech`、Version 布局、`wrap_init`/`unwrap`，以及一条
对 blob 长度的断言。0.3.1 在该工程里 `moon test` 7 个测试通过、`moon check`
无警告。

## 没有覆盖的范围

- **没有真实域控。** 没有 Windows AD 环境，验证是规范向量 + 独立实现报文
  + 独立复算，不声称做过域内互通。
- **服务端挑战由调用方给。** `Server::new` 接收 8 字节挑战，库内不取随机数。
- **HTTP 层不建连接。** 只处理头值，`negotiate` 打印的是报文序列，不是抓包。
- **SIGN/SEAL、Kerberos 未实现。**
- **`mechListMIC` 只承载不计算**，见 README 与报名材料第三节。

## 复现

```sh
moon check --deny-warn
moon test
moon build --target wasm && moon build --target wasm-gc && moon build --target js
node _build/js/debug/build/cmd/moonsso/moonsso.js negotiate > /tmp/negotiate.txt
python3 scripts/verify_ntlmv2.py /tmp/negotiate.txt
node _build/js/debug/build/cmd/moonsso/moonsso.js negotiate --mic
python3 -m pip install pyspnego==0.13.0 && python3 scripts/interop_pyspnego.py
```

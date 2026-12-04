# 验收记录 — MoonSSO 0.4.0

本文件把报名材料里的每一句可验证的话，对应到一条能复跑的命令和它的实际输出。
日期：2026-12-04。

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
| 2 | 单元测试全过 | `moon test` | `Total tests: 68, passed: 68, failed: 0` |
| 3 | wasm 后端可构建 | `moon build --target wasm` | 成功 |
| 4 | wasm-gc 后端可构建 | `moon build --target wasm-gc` | 成功 |
| 5 | js 后端可构建 | `moon build --target js` | 成功 |
| 6 | CLI 能读懂挑战 | `moonsso type2 <type2-base64>` | 打印标志位、挑战、目标名与 AV 对 |
| 7 | 自己应答、自己校验 | `moonsso respond ...` 后 `moonsso verify ...` | `result   : ok`（错密码为 `fail`） |
| 8 | SPNEGO 可被独立解析器读懂 | `openssl asn1parse` 解析 `moonsso spnego` 的输出 | 见下方结构 |
| 9 | HTTP 会话走到 200 | `moonsso negotiate` | 2 条 `Authorization`、1 条 `WWW-Authenticate`、`200 OK` |
| 10 | 会话里的 proof 可独立复算 | `python3 scripts/verify_ntlmv2.py <negotiate-output>` | `result         : ok` |
| 11 | 发布物在空工程可用 | 新建工程 + `moon update` + `moon test` | `Total tests: 4, passed: 4, failed: 0` |
| 12 | 要求 MIC 的挑战能签名并校验 | `moonsso negotiate --mic` | 打印 16 字节 MIC，`200 OK` |
| 13 | 本库的应答被独立实现接受 | `python3 scripts/interop_pyspnego.py` | `acceptor : accepted` |
| 14 | 独立实现生成的 MIC 被本库校验 | `moon test`（`src/ntlm/interop_mic_test.mbt`） | 通过；篡改 type 1 即失败 |
| 15 | 本库的签名应答被独立实现接受 | `moonsso answer`（pyspnego 发挑战） | `signed answer : accepted` |
| 16 | 服务端首个 `NegTokenTarg` 带 `supportedMech` | `openssl asn1parse` 解析挑战 | `cont [1]` 内是 `1.3.6.1.4.1.311.2.2.10` |
| 17 | 持续集成 | GitHub Actions（仓库 Actions 页最新一次运行） | 全部步骤 success |
| 18 | `mechListMIC` 的值与独立实现逐字节一致 | `moon test`（`src/ntlm/sign_test.mbt`） | 客户端/服务端两个方向的 16 字节值均与 pyspnego 相同 |
| 19 | 服务端要求机制列表 MIC 时会话能走完 | `moonsso negotiate --mechlist-mic` | 4 次请求，`request-mic` → 应答 → `accept-completed` → `200 OK` |
| 20 | 独立实现的 `mechListMIC` 被本库接受 | `moon test`（`src/http/interop_mechlist_test.mbt`） | pyspnego 客户端的应答通过 `Server::accept` |
| 21 | 服务端回程 MIC 能被客户端校验 | `moonsso negotiate --mechlist-mic` | `acceptor MIC: verified` |

## 0.4.0 补充：机制列表 MIC

第三轮驳回意见指出「申报的 SPNEGO 范围排除了机制列表 MIC 计算」。这一项在
0.4.0 里不再是「只承载」：

| 问题 | 修正 |
|---|---|
| `mechListMIC` 只解析、不计算 | 按 MS-NLMP 3.4.5 实现签名函数（`SIGNKEY` + `MAC`），对 `MechTypeList` 的 DER 计算 16 字节值 |
| 服务端无法提出这个要求 | `Server::require_mech_list_mic` 让挑战带 `negState = request-mic`（RFC 4178 4.2.2） |
| 客户端收到 `request-mic` 不回应 | `Client::answer` 识别状态并在 `[3]` 附上 MIC |
| `accept` 不检查该字段 | 缺字段、值不符、列表不符都拒绝 |
| 服务端没有回程 MIC | `finish_token` 发 `accept-completed` 与自己的 MIC，`Client::verify_acceptor_mic` 校验 |
| 校验时用的是自己重编码的列表 | `offered_mech_list` 取对端实际发送的 DER，支持多机制列表 |
| 未协商 `NEGOTIATE_SIGN`，签名会退化成 `01 00 …` 占位 | 客户端与服务端标志位加入 SIGN（0x10） |
| `NEGOTIATE_VERSION` 置位但对端不写该字段时 MIC 偏移读错 | 改由 payload 起始偏移判定：88 → 72，80 → 64 |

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

要求机制列表 MIC 时，第一个字段变成 `ENUMERATED :03`（`request-mic`），
结束时服务端发的是：

```
    0:d=0  hl=2 l=  27 cons: cont [ 1 ]
    2:d=1  hl=2 l=  25 cons: SEQUENCE
    4:d=2  hl=2 l=   3 cons: cont [ 0 ]
    6:d=3  hl=2 l=   1 prim: ENUMERATED        :00
    9:d=2  hl=2 l=  18 cons: cont [ 3 ]
   11:d=3  hl=2 l=  16 prim: OCTET STRING      [HEX DUMP]:01000000C619E27B088ACA0100000000
```

`ENUMERATED :00` 是 `accept-completed`；`cont [3]` 是服务端的 `mechListMIC`：
版本 `0x00000001`、8 字节摘要、4 字节序号 0。这一条没有 `cont [2]`——协商
已经结束，没有令牌要带了。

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
mechListMIC      : matches pyspnego
acceptor MIC     : matches pyspnego
result           : ok
```

第一段是「本库 type 3 → pyspnego acceptor」；第二段是「pyspnego 发挑战（带
`MsvAvTimestamp`）→ `moonsso answer` 自动签名 → pyspnego acceptor 完成」。
第三段跑 `moonsso negotiate --mechlist-mic`，从 `Authorization` 里取出三条
NTLM 报文，用 pyspnego 的 `ntowfv1` / `ntowfv2` / `signkey` / `sign` 从口令
重算两个方向的 `mechListMIC`，与线上字节逐字节比较。这一段不引用本项目的
任何一行代码。
两者的 type 1 都来自 `moonsso type1`，与该客户端实际发送的字节一致。

### 发布物在干净工程里

```
$ moon update
Registry index updated successfully
Symbols updated successfully

$ grep moonsso moon.mod
  "Derk2006/moonsso@0.4.0",

$ moon test
Total tests: 4, passed: 4, failed: 0.

$ moon check
Finished. moon: ran 8 tasks, now up to date
```

那个工程只通过注册表安装，测试里用了根包导入、HTTP 完整会话、
`require_mech_list_mic` 的四步往返（含 `request-mic` 状态、客户端 MIC、
服务端回程 MIC 与「缺字段即拒绝」），以及一条对固定 `mechListMIC` 向量的
断言。0.4.0 在该工程里 `moon test` 4 个测试通过、`moon check` 无警告。

## 没有覆盖的范围

- **没有真实域控。** 没有 Windows AD 环境，验证是规范向量 + 独立实现报文
  + 独立复算，不声称做过域内互通。
- **服务端挑战由调用方给。** `Server::new` 接收 8 字节挑战，库内不取随机数。
- **HTTP 层不建连接。** 只处理头值，`negotiate` 打印的是报文序列，不是抓包。
- **SIGN/SEAL、Kerberos 未实现。**
- **只实现 NTLM 的 `mechListMIC`。** RFC 4178 把它交给 GSS 机制；本库只有
  NTLM，所以只做 NTLM 的签名密钥与 `MAC`，不为其他机制编造值。
- **`NEGOTIATE_KEY_EXCH` 未实现。** 未协商时导出会话密钥就是 SessionBaseKey，
  这是本库驱动的模式；协商了密钥交换的会话会明确报错而不是算错。

## 复现

```sh
moon check --deny-warn
moon test
moon build --target wasm && moon build --target wasm-gc && moon build --target js
node _build/js/debug/build/cmd/moonsso/moonsso.js negotiate > /tmp/negotiate.txt
python3 scripts/verify_ntlmv2.py /tmp/negotiate.txt
node _build/js/debug/build/cmd/moonsso/moonsso.js negotiate --mic
node _build/js/debug/build/cmd/moonsso/moonsso.js negotiate --mechlist-mic
python3 -m pip install pyspnego==0.13.0 && python3 scripts/interop_pyspnego.py
```

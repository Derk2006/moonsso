# 验收记录 — MoonSSO 0.4.4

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
| 1 | 类型检查零警告 | `moon check --deny-warn` | 只有 `Finished` 进度行，无任何 warning，退出码 0 |
| 2 | 单元测试全过 | `moon test` | `Total tests: 89, passed: 89, failed: 0` |
| 3 | wasm 后端可构建 | `moon build --target wasm` | 成功 |
| 4 | wasm-gc 后端可构建 | `moon build --target wasm-gc` | 成功 |
| 5 | js 后端可构建 | `moon build --target js` | 成功 |
| 6 | CLI 能读懂挑战 | `moonsso type2 <type2-base64>` | 打印标志位、挑战、目标名与 AV 对 |
| 7 | 自己应答、自己校验 | `moonsso respond ...` 后 `moonsso verify ...` | `result   : ok`（错密码为 `fail`） |
| 8 | SPNEGO 可被独立解析器读懂 | `openssl asn1parse` 解析 `moonsso spnego` 的输出 | 见下方结构 |
| 9 | HTTP 会话走到 200 | `moonsso negotiate` | 2 条 `Authorization`、2 条 `WWW-Authenticate`（首条不带令牌）、`200 OK` |
| 10 | 会话里的 proof 可独立复算 | `python3 scripts/verify_ntlmv2.py <negotiate-output>` | `result         : ok` |
| 11 | 发布物在空工程可用 | 新建工程 + `moon update` + `moon test` | 见「发布物在干净工程里」 |
| 12 | 要求 MIC 的挑战能签名并校验 | `moonsso negotiate --mic` | 打印 16 字节 MIC，`200 OK` |
| 13 | 本库的应答被独立实现接受 | `python3 scripts/interop_pyspnego.py` | `acceptor : accepted` |
| 14 | 独立实现生成的 MIC 被本库校验 | `moon test`（`src/ntlm/interop_mic_test.mbt`） | 通过；篡改 type 1 即失败 |
| 15 | 本库的签名应答被独立实现接受 | `moonsso answer`（pyspnego 发挑战） | `signed answer : accepted` |
| 16 | 服务端首个 `NegTokenTarg` 带 `supportedMech` | `openssl asn1parse` 解析挑战 | `cont [1]` 内是 `1.3.6.1.4.1.311.2.2.10` |
| 17 | 持续集成 | GitHub Actions，提交 `2bd7cb6`（run `47287266726`） | 22 个步骤全部 success |
| 18 | `mechListMIC` 的值与独立实现逐字节一致 | `moon test`（`src/ntlm/sign_test.mbt`） | 客户端/服务端两个方向的 16 字节值均与 pyspnego 相同 |
| 19 | 服务端要求机制列表 MIC 时会话能走完 | `moonsso negotiate --mechlist-mic` | 4 次请求，`request-mic` → 应答 → `accept-completed` → `200 OK` |
| 20 | 独立实现的 `mechListMIC` 被本库接受 | `moon test`（`src/http/interop_mechlist_test.mbt`） | pyspnego 客户端的应答通过 `Server::accept` |
| 21 | 服务端回程 MIC 能被客户端校验 | `moonsso negotiate --mechlist-mic` | `acceptor MIC: verified` |
| 22 | blob 的时间取挑战的 `MsvAvTimestamp` | `moon test` + `scripts/interop_pyspnego.py` | 向量 `0x01D31E2C1B2A3C00` 逐字节相同；互操作一次运行的值为 `134408688250534810`（随运行时刻变化） |
| 23 | 带 MIC 的应答在 blob 里置 `MsvAvFlags` 的 `0x2` 位 | `python3 scripts/check_blob_fields.py <negotiate --mic 输出>` | `MsvAvFlags : 0x00000002`，`result : ok` |
| 24 | 消息自称带 MIC 时服务端就校验 | `moon test`（`src/http/conversation_wbtest.mbt`） | 把 MIC 清零后 `accept` 返回 false |
| 25 | 不能签名的标志位被拒绝而不是断言 | 同上 | 去掉 `0x00080000` 后 `accept` 返回 false，进程不 panic |
| 26 | CLI 遇非 BMP 字符报错而不 trap | CI 步骤「Malformed CLI input is reported, not a panic」 | 打印 `moonsso: invalid hex digit`，无 `PanicError` |
| 27 | `--timestamp` 与挑战的 AV 7 不一致时拒绝 | 同上 | 打印 `disagrees with the challenge's MsvAvTimestamp` |
| 28 | 不可签名的 flags 在签名校验里返回 false | `moon test`（`src/ntlm/sign_test.mbt`） | `verify_mac` 与两个 `mechListMIC` 校验均为 false |
| 29 | `negState = rejected` 之后不再应答 | `moon test`（`src/http/http_test.mbt`） | `Client::answer` 抛出 `Malformed` |
| 30 | 非 ASCII 用户名按 Unicode 简单大写计算 | `moon test` + `python3 scripts/check_unicode_hash.py` | `josé` 与 `JOSÉ` 的哈希相同；`straße` 保持 `STRAßE`；脚本逐字节比对后输出 `result : ok` |
| 31 | 没有 `TargetInfo` 的 40 字节挑战可解析 | `moon test`（`src/ntlm/message_test.mbt`） | 40 字节报文解析成功，`av_pairs()` 为空 |
| 32 | Version 的 build 是 19041 而不是字节交换后的 24906 | `moon test`（`message_test.mbt`） | 偏移 34/35 为 `61 4A` |
| 33 | 客户端核对 `supportedMech` | `moon test`（`src/http/http_test.mbt`） | 把 OID 换成 Kerberos 后 `answer` 抛 `Malformed` |
| 34 | 没有发过挑战的 `Server` 不接受应答 | 同上 | 新建实例上 `accept` 返回 false |
| 35 | 非 8 字节的 client challenge 是错误，不是 panic | 同上 | `answer` 抛 `Malformed` |
| 36 | 选项缺值时报错 | `moonsso respond --challenge … --password` | `moonsso: missing value for --password` |
| 37 | 未协商 `UNICODE` 的挑战被拒绝 | `moon test`（`src/http/http_test.mbt`） | `answer` 抛 `Malformed`；不会发出会被当作 OEM 读的 UTF-16 名字 |
| 38 | 32 位边界的安全缓冲区偏移被拒绝而不 panic | `moon test`（`message_test.mbt`） | 5 个偏移值 × 6 个缓冲区全部抛 `BadField`；40 字节报文即可触发，测试进程不中止 |
| 39 | 超出 16 位的 AV 对被拒绝而不截断 | `Server::challenge_for` 传入超长域名 | abort，不发出一个后续偏移全错的挑战（panic 不可捕获，故无单元测试） |

## 0.4.4 复核修正

第六轮的 fuzz 没有撞出 panic，但它的变异方式是「翻 1–5 个字节」，很难正好凑出
`0x7F FF FF F8` 这样的值。针对长度与偏移做定点探测后，发现一处真实的越界，
以及一处同一类的静默截断。两处都已复现、修掉，并用遍历全部安全缓冲区的测试
固定住。

| 问题 | 修正 |
|---|---|
| `slice` 的边界判断写作 `offset + length > len`，而 Int 是 32 位：线上偏移 `0x7FFFFFF8` 加 12 会回绕成负数，判断失效，随后按下标拷贝越界。一个 40 字节的 type 2（合法挑战的最小长度）就能让 `parse_type2` 直接 abort | 改为先判 `offset > len`，再用不会回绕的 `length > len - offset`；`message_test.mbt` 对 5 个边界值 × 6 个缓冲区逐一断言被拒绝 |
| `av_pair` 把 id 与值长度直接写进 2 字节字段，超过 65535 时静默截断，后续 AV 对的偏移全部错位 | id 或长度超出 16 位即 abort，与 `write_sec_buffer` 一致 |

## 0.4.3 复核修正

第六轮把密码学原语、NTLMv2 的计算路径、type 2 的可选字段和 DER 边界逐行读了
一遍，并对解析器做了 400 组随机字节与 1500 组结构变异的 fuzz。下面七处都已
复现、修掉并用测试或独立脚本固定；fuzz 没有发现新的 panic。

| 问题 | 修正 |
|---|---|
| `ntlmv2_hash` 用 `String::to_upper`，它只处理 ASCII：`josé` 变成 `JOSé`，而 Windows 会把账号名大写后再算哈希 | 按 MS-NLMP 3.1.5.1.3 使用 Unicode 简单大写表（`upper.mbt` + `upper_table.mbt`，由 `scripts/gen_upper_table.py` 生成）；`scripts/check_unicode_hash.py` 用自带 MD4 独立复算 |
| 大写表必须是「一进一出」：Python 的 `str.upper()` 把 `ß` 变成 `SS`，Windows 不做这个全量映射 | 生成器只收单码点映射，`straße` 保持 `STRAßE`；测试向量固定了这一点 |
| `parse_type2` 要求 48 字节，MS-NLMP 2.2.1.2 里 `TargetInfoFields` 是可选的，合法的 40 字节挑战被当成截断 | 最低长度改 40；由 `NEGOTIATE_TARGET_INFO` 位决定是否读该字段，避免把紧随其后的 Version 读成安全缓冲区 |
| Version 的 build 字段字节序反了：19041（0x4A61）写成 `4A 61`，即 build 24906 | 改为 `61 4A`，测试固定 32/33/34/35/39 五个偏移的字节 |
| 客户端不核对 `supportedMech`；`answer` 在 client challenge 长度不对时于 `make_blob` 里 abort；失败后仍留着上一次的会话密钥 | 核对 OID（RFC 4178 4.2.2）；长度不对抛 `Malformed`；`answer` 开头清状态、报文构造完成后才发布密钥与 flags；未协商 `UNICODE` 的挑战直接拒绝，因为本库只编码 UTF-16 |
| 未调用 `challenge_for` 的 `Server` 也能校验 proof 并接受，等于跳过挑战步骤 | `accept` 在 `last_type2` 为空时直接返回 false |
| `encode_type3_with_mic` 对非 16 字节的 MIC 静默产出无 MIC 报文；`write_sec_buffer` 对超过 65535 的字段只写低 16 位 | MIC 长度非法即 abort；安全缓冲区长度超出 16 位即 abort，不再截断 |
| `Rc4::new(b"")` 的注释说返回恒等变换，实际仍跑了一遍置换 | 空密钥直接返回零状态，`apply` 原样返回输入 |

## 0.4.2 复核修正

第五轮审查把 CLI 的输入路径和三个公开的「校验」谓词单独走了一遍。四条都是
「输入不该让进程崩溃或静默变形」这一类，另有 README 的报文样例过期：

| 问题 | 修正 |
|---|---|
| `parse_hex` 对非 BMP 字符 `unwrap`，`respond --challenge "😀"` 直接 panic | 用 `U+FFFD` 兜底，转成 `invalid hex digit at N`；这是 0.4.1 修 `char_at` 时漏掉的第二处 |
| `parse_u64` 对非数字静默跳过，`--timestamp abc` 变成 0；超出 64 位会回绕 | 严格十进制并在溢出前报错 |
| `respond` 同时接受 `--timestamp` 与含 AV 7 的 `--target-info`，两者不一致时照样出报文 | 不一致即拒绝：MS-NLMP 3.1.5.2.1 要求 blob 的 `Time` 与 AV 7 相同 |
| `verify_mac` 对对端可控的 flags 直接断言，公开的 `verify_mech_list_mic` 也会先调 `signing_key` 而 abort | 三个校验函数先判 `can_sign`，不可签名即返回 false；生成侧仍保持 abort |
| 客户端收到 `negState = rejected` 仍继续应答 | RFC 4178 4.2.2 规定此后不得再发令牌；`Client::answer` 抛 `Malformed` |
| README 的 `negotiate` 样例仍是 0.4.0 的 `0x00888207` 字节 | 用当前输出重新生成三个令牌，并同步 `verify` 示例 |

## 0.4.1 复核修正

第四轮审查对照 MS-NLMP 3.1.5.2.1（客户端收到挑战）与 3.2.5.1.2（服务端收到应答）
逐字段走了一遍，改了七处协议行为，外加 CLI 三处；每一条都有测试或断言固定，
没有只改注释的项。

| 问题 | 修正 |
|---|---|
| blob 的 `Time` 固定写 `Client.timestamp`（默认 0，即 1601/1970），不读挑战里的 `MsvAvTimestamp` | `Client::answer` 改为「挑战有就取挑战的值」；`MsvAvTimestamp` 同时写进 blob 的 `Time` 与 AV 7，两处必须一致 |
| 签名时不在 blob 里置 `MsvAvFlags` 的 `0x2`，对端无从知道消息自称带 MIC | `with_av_flags` 替换（而不是追加）AV 6 并置位；`blob_claims_mic` 供服务端读这个自称 |
| 服务端只看 `mic_required`，不看消息自称 | `accept` 在 `claims_mic || mic_required` 时都校验 MIC；声称了却对不上即拒绝 |
| `encode_type3` 用客户端提议的全集 `0x00888217` | 改用协商结果 `client & (server \| target-type)` 再加 UNICODE，实测 `0x00888211`；`last_flags` 与报文一致 |
| `accept` 失败后 `last_session_key` 仍留着，`finish_token` 会给未通过的会话发 `accept-completed` | 进入检查前清零，全部检查通过后才写入 |
| 对端可控的 flags 能触发 `mac` 里的断言 → panic | 新增 `can_sign`；三处签名路径先判后拒，畸形报文只能得到 `false` 或 `Malformed` |
| `char_at` 对非 BMP 字符 `unwrap`，HTTP 头里一个 emoji 就让进程 trap | `to_char()` 返回 `None` 时用 `U+FFFD` 兜底 |
| CLI：缺位置参数 panic、错误打印两遍、`respond` 的标志位漏了 SIGN | `positional()` 报 `missing argument`；`fail` 只打印一次；标志位改 `0x00888217` |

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
| 置 `NEGOTIATE_VERSION` 时，Version 八字节仍是全零，不符合 MS-NLMP 2.2.1.1 的 major 0x0A / revision 0x0F | `encode_type1/2/3` 写入 Version，并补版本布局测试（build 字段的字节序直到 0.4.3 才修正） |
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

服务端发回的 `NegTokenTarg`（`negotiate --mic`）用 `openssl asn1parse` 解析则是：

```
    0:d=0  hl=3 l= 142 cons: cont [ 1 ]
    3:d=1  hl=3 l= 139 cons: SEQUENCE
    6:d=2  hl=2 l=   3 cons: cont [ 0 ]
    8:d=3  hl=2 l=   1 prim: ENUMERATED        :01
   11:d=2  hl=2 l=  12 cons: cont [ 1 ]
   13:d=3  hl=2 l=  10 prim: OBJECT            :1.3.6.1.4.1.311.2.2.10
   25:d=2  hl=2 l= 118 cons: cont [ 2 ]
   27:d=3  hl=2 l= 116 prim: OCTET STRING      [HEX DUMP]:4E544C4D53535000...
```

`ENUMERATED :01` 是 `accept-incomplete`；`cont [1]` 是 RFC 4178 要求 acceptor
首个令牌携带的 `supportedMech`；`cont [2]` 里是 type 2。CI 对这三个字段都有
断言。

要求机制列表 MIC 时，第一个字段变成 `ENUMERATED :03`（`request-mic`），结束时
服务端发的是：

```
    0:d=0  hl=2 l=  27 cons: cont [ 1 ]
    2:d=1  hl=2 l=  25 cons: SEQUENCE
    4:d=2  hl=2 l=   3 cons: cont [ 0 ]
    6:d=3  hl=2 l=   1 prim: ENUMERATED        :00
    9:d=2  hl=2 l=  18 cons: cont [ 3 ]
   11:d=3  hl=2 l=  16 prim: OCTET STRING      [HEX DUMP]:010000001471DA1443CF8B0D00000000
```

`ENUMERATED :00` 是 `accept-completed`；`cont [3]` 是服务端的 `mechListMIC`：
版本 `0x00000001`、8 字节摘要、4 字节序号 0。这一条没有 `cont [2]`——协商
已经结束，没有令牌要带了。客户端发的那一条则是同一个结构里同时有 `[2]`
（type 3）与 `[3]`（`010000001E7B4DAB71B0E82A00000000`）。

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

这一条会话里的 `timestamp : 0` 是正确结果而不是缺陷：`negotiate` 的合成挑战
本身把 AV 7 写成了 0，客户端照抄挑战的值。非零的回抄由另外两处固定——
`moon test` 里的向量 `0x01D31E2C1B2A3C00`（blob 第 8 至 15 字节为
`00 3c 2a 1b 2c 1e d3 01`），以及下一节互操作输出里的
`blob timestamp : 134408688250534810`。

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
- `scripts/interop_pyspnego.py` 的第二段：pyspnego 发挑战（带非零
  `MsvAvTimestamp`），`moonsso answer` 自动把该时间写进 blob 并签名，交回
  pyspnego；脚本再用 `av_value` 从 blob 里读 AV 7 与挑战比对，读 AV 6 确认
  自称位。CI 每次提交都跑这两段。

```
type1 bytes      : 32
type2 bytes      : 188
server challenge : 3955baf4d1bedb37        (每次运行随机)
target name      : LAPTOP-8QLRM4PG
av pairs         : 110 bytes
type3 bytes      : 274
blob timestamp   : 134408688250534810 (echoes the challenge; 随运行时刻变化)
acceptor         : accepted
blob MIC flag    : present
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

### 三个案例的报文尺寸

| 案例 | 命令 | type 3（NTLM） | 负载起点 | 16 字节 MIC 位置 |
|---|---|---|---|---|
| 普通挑战 | `negotiate` | 168 | 64 | 无 |
| 要求消息 MIC | `negotiate --mic` | 204 | 80 | `64..80` |
| 要求机制列表 MIC | `negotiate --mechlist-mic` | 204 | 80 | `64..80` |

机制列表案例的整条 SPNEGO 令牌是 236 字节：12 字节头 + 204 字节 type 3 +
20 字节 `[3]` 的 TLV；`openssl asn1parse` 里 `A2` 内的 `OCTET STRING` 长度是
`0xCC`，即 204，与表里的数字一致。

三个案例的 `NegotiateFlags` 都是 `0x00888211`，由 `UNICODE`、`SIGN`、
`ALWAYS_SIGN`、`NTLM`、`ESS`、`TARGET_INFO` 六个位组成，也就是双方各自
支持的标志位取交集的结果；`0x00888217` 是 0.4.0 材料里客户端单方面提议的
集合，0.4.1 起不再原样回送。

`scripts/check_blob_fields.py` 对第二个案例断言：

```
flags          : 0x00888211
MsvAvFlags     : 0x00000002
blob timestamp : 0000000000000000
result         : ok
```

### 发布物在干净工程里

```
$ moon update
Registry index updated successfully
Symbols updated successfully

$ grep moonsso moon.mod
  "Derk2006/moonsso@0.4.4",

$ moon test
Total tests: 7, passed: 7, failed: 0.

$ moon check
Finished. moon: ran 8 tasks, now up to date
```

那个工程只通过注册表安装，`src/moon.pkg` 里只有一条 `Derk2006/moonsso`，
测试从模块根导入。七条测试分别是：完整会话、`require_mic` 与
`require_mech_list_mic` 同时打开时的四步往返（断言报文标志位是 `0x00888211`、
MIC 为 16 字节、`can_sign` 为真、客户端 `mechListMIC` 为 16 字节、服务端回程
MIC 可校验）、固定 `mechListMIC` 向量的逐字节比对、抽掉 `[3]` 后必须被拒绝、
不可签名的 flags 在 `verify_mac` 里返回 false、`josé` 与 `JOSÉ` 的 NTLMv2
哈希逐字节等于独立复算值、以及 40 字节的无 `TargetInfo` 挑战可解析。
0.4.4 在该工程里 7 个测试通过、`moon check` 无警告。

这个工程在 0.4.1 时还纠正了一处测试写法：只开 `require_mech_list_mic` 时挑战
不要求 NTLM 消息 MIC，`type3.mic()` 本来就是空的；要断言消息 MIC 必须同时
`require_mic()`。库的行为是对的，是验收测试一开始把两件事混成了一件。

## 没有覆盖的范围

- **没有真实域控。** 没有 Windows AD 环境，验证是规范向量 + 独立实现报文
  + 独立复算，不声称做过域内互通。
- **服务端挑战由调用方给。** `Server::new` 接收 8 字节挑战，库内不取随机数。
- **不校验时间偏差。** blob 会照抄挑战的 `MsvAvTimestamp`，但 `Server` 不
  判断这个时间离现在多远。重放防护需要调用方保存已用过的挑战或时间窗口，
  库内不做——这是有意的：时钟与缓存策略属于部署环境。
- **不做通道绑定，也不校验目标 SPN。** 客户端会透传挑战里的 AV 对，但不会
  根据 TLS 通道生成 `MsvAvChannelBindings`；`Server` 也不校验该 AV 对或
  服务主体名。需要 Extended Protection 的部署要在库外补上这两项。
- **HTTP 层不建连接。** 只处理头值，`negotiate` 打印的是报文序列，不是抓包。
- **用户名大写是 Unicode 简单映射。** 与 Windows 的 `RtlUpcaseUnicodeString`
  一致：`josé` → `JOSÉ`，`ß` 保持 `ß`。对端若用 Python 的 `str.upper()`，
  含 `ß` 的名字会得到不同的哈希；这是两种大写定义的差异，本库与 Windows 对齐。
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
node _build/js/debug/build/cmd/moonsso/moonsso.js negotiate --mic > /tmp/mic.txt
python3 scripts/check_blob_fields.py /tmp/mic.txt
node _build/js/debug/build/cmd/moonsso/moonsso.js negotiate --mechlist-mic
python3 scripts/check_unicode_hash.py
python3 -m pip install pyspnego==0.13.0 && python3 scripts/interop_pyspnego.py
```

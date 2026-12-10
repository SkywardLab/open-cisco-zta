# Cisco Secure Client ZTA：ACME Challenge 处理逻辑逆向

> 分析对象：`csc_zta_agent.exe`（Cisco Secure Client 5.1.20）
> 工具：zword 0.2.0（静态反编译）+ 自研 OLE2/MSCF 解析器
> 日期：2026-12-10

## 0. 结论摘要

官方客户端处理 ACME challenge 时，**`ztna-jwt` 与 `ztna-renew` 走两条不同的举证路径**：

| | `ztna-jwt`（首次签发） | `ztna-renew`（续期） |
|---|---|---|
| 核心凭证 | **DPoP**（`Authorization: DPoP <jwt>`） | **自签 JWT**（`generateRenewalJwt`，ES256） |
| 私钥来源 | DPoP keypair（`this` 上的内存对象） | **`CertKeyStore`**（现有证书私钥） |
| 请求主体 | 空 payload，身份全在 DPoP header/claims 里 | `{"token": "<renewal-jwt>"}` |
| 前置校验 | identifier 值必须等于 order 期望值 | 同左 |
| 失败点 | CA 按 identifier 的**资格策略**裁决 → `rejectedIdentifier` | CA 校验续期 JWT → 同族错误 |

**对本项目的直接意义**：续期路径用的是**已经在证书库里的私钥**，不需要服务端新登记设备。这条路径与我们 `acme-renew` 的实现目标一致，值得逐字段对齐。

---

## 1. 二进制与提取

### 1.1 提取链路

环境限制与绕行方案（完整记录，便于复现）：

| 尝试 | 结果 |
|---|---|
| `msiexec /a <msi> TARGETDIR=...` | **exit 103**（`ERROR_INSTALL_SUSPEND`），`msiserver` 服务 Stopped，无日志生成 |
| PowerShell `New-Object -ComObject WindowsInstaller.Installer` | 被安全策略拦截（COM 实例化禁止） |
| `7zr x <msi>` | `Cannot open the file as archive` |
| **自研 `cfb.py` + `cab2.py`** | **成功，11 文件字节级匹配** |

自研解析器的三个关键点：

1. MSI 是标准 OLE2 复合文档（magic `d0cf11e0a1b11ae1`）。
2. `_Streams` 的流名是**压缩编码**（0x3800+ 的 6-bit 打包），不能直接反解成文件名；但**流内容就是未压缩的原始字节**，用 `MZ`（PE）/`MSCF`（CAB）魔术字扫描即可直接定位。
3. CAB 需要 MSZIP 跨块共享 32 KiB 历史窗口：每块前 2 字节是 `CK`，用 `zlib.decompressobj(-15, zdict=hist)` 解。

### 1.2 产物

`cisco-secure-client-win-5.1.20.7023-zta-predeploy-k9.msi` 内含 11 个文件：

| 大小 | 文件 |
|---|---|
| 12,788,784 | **`csc_zta_agent.exe`** ← 运行时主体 |
| 3,934,256 | `csc_zta_presentation_plugin.dll` |
| 1,770,544 | `fips.dll` |
| 1,415,216 | `csc_zta_api.dll` |
| 541,232 | `acsock_ztna_api.dll` |
| 95,792 | `csc_zta_events.dll` |
| 2,534 | `zta_manifest.json` |
| 684 | `CiscoSecureClientZTA.xml` |
| 413 | `openssl_fips.cnf` |
| 310 | `ACManifestZTA.xml` |
| 139 | `pluginreg_zta_presentation_plugin.json` |

> 注意：`csc_zta_customaction.dll`（6.5 MB）虽然也在这个 MSI 里，但它**只导入 `msi.dll`**，是安装器自定义动作，不参与完成 enroll。真正的运行时是 `csc_zta_agent.exe`。

### 1.3 目标镜像

| 属性 | 值 |
|---|---|
| 格式 | PE32 (i386) |
| PDB | `csc_zta_agent.pdb` |
| 节区 | `.text` 9,695,628 / `.rdata` 1,994,414 / `.data` 119,808 |
| 函数数 | 10,260+ |
| 引用数 | 420,805 |

构建机路径泄漏，等于免费获得源码结构：

```
src/common2/crypto/acme/AcmeEnroller.cpp          ← ACME 全部逻辑
src/common2/crypto/acme/                          ← acme 目录
src/agent/enrollment/SSEZtnaEnroller.cpp          ← 设备侧 enroll 编排
src/agent/enrollment/SSEZtnaEnrollerSm.h          ← 状态机
src/agent/ZtnaClientManager.cpp
src/common2/network/HttpClientFactory.h
src/agent/config/ConfigSyncFactory.h
```

---

## 2. Challenge 类型

客户端识别三种，按顺序匹配：

| 类型 | 字符串地址 | 长度 | 语义 |
|---|---|---|---|
| `ztna-jwt` | `0xe876d8` | 8 | 设备身份举证（首次签发） |
| `ztna-renew` | `0xe876e4` | 10 | 证书续期 |
| `ztna-c-renew` | `0xe876b0` | 12 | 另一种续期变体 |

都不匹配 → 记 `Ignoring unrecognized challenge: `（`0xe87aec`）并跳过，**不报错**。

---

## 3. 核心函数

```
AcmeEnroller::HandleChallenge   @ 0x7aafe0
  1693 行；zword 自动还原出类名
  analysis_status: partial（unmodeled_insn 141，abi_assumed_calls 309）
```

### 3.1 三个阶段

```
┌─ 阶段 A：前置校验（行 41 ─ 188）───────────────────────┐
│  A1  读 order 对象的 identifier 列表                   │
│      ├ 不含 "ZtnaUriList" → err "Unsupported identifier type " │
│  A2  读 this+0xdc / this+0xec 作为期望值               │
│      与调用方传入的 identifier 比较（sub_47ff90）      │
│      └ 不等 → err "Identifier value does not match the expected value" │
└────────────────────────────────────────────────────────┘
                        ↓
┌─ 阶段 B：类型分发（行 189 ─ 271）──────────────────────┐
│  B1  "ztna-jwt"     (len 8)  → 分支 ENROLL             │
│  B2  "ztna-renew"   (len 10) → 分支 RENEW              │
│  B3  "ztna-c-renew" (len 12) → 分支 RENEW（变体）      │
│  B4  其他                    → "Ignoring unrecognized challenge: " │
└────────────────────────────────────────────────────────┘
                        ↓
┌─ 阶段 C：凭证生成（两条路径在此分叉）──────────────────┐
│  ENROLL: DpopProof::Builder → DPoP header              │
│  RENEW : generateRenewalJwt → {"token": ...}           │
└────────────────────────────────────────────────────────┘
```

### 3.2 全部相关字符串（按出现顺序）

| 地址 | 文本 | 含义 |
|---|---|---|
| `0xe876f0` | `ZtnaUriList` | order identifier 类型名 |
| `0xe87ab8` | `Identifier value does not match the expected value` | A2 失败 |
| `0xe87a70` | `HandleChallenge received challenge type ` | B 阶段入口日志 |
| `0xe87aec` | `Ignoring unrecognized challenge: ` | 未知类型 |
| `0xe8779c` | `Unable to parse enrollment/renewal jwt:` | JWT 解析失败 |
| `0xe876fc` | `Unable to compare jwt iat values: ` | iat 比较失败 |
| `0xe87720` | `Timestamp in DPoP JWT is inconsistent, your device time or time zone may be incorrect` | **时钟偏移检查** |
| `0xe87808` | `No DPoP keypair present` | DPoP 私钥缺失 |
| `0xe87820` | `No enrollment/renewal JWT was received` | 没有可用 JWT |
| `0xe87778` | `DpopProof::Builder::Build error:` | DPoP 构建失败 |
| `0xe877e4` | `DpopProof::Builder::Builder error:` | DPoP 初始化失败 |
| `0xe877c4` | `Generating DPoP for response` | 两条路径共用 |
| `0xe878c0` | `Responding to enrollment challenge ` | ENROLL 分支 |
| `0xe87904` | `Responding to renewal challenge ` | RENEW 分支 |
| `0xe87a00` | `Generating the renewal challenge response` | RENEW 分支 |
| `0xe87a2c` | `Unable to generate renewal challenge response` | RENEW 失败 |
| `0xe87a68` | `renewal` | 日志后缀标记 |
| `0xe87a9c` | `Ignoring challenge type ` | 类型被忽略 |
| `0xe87928` | `AcmeEnroller::HandleChallenge` | 函数名（日志） |
| `0xe87530` | `...\src\common2\crypto\acme\AcmeEnroller.cpp` | 源文件路径 |

---

## 4. 两条路径的实质差异

### 4.1 ENROLL 路径（`ztna-jwt`）

**凭证形态：DPoP。**

```
Authorization: DPoP <dpop-jwt>
Content-Type: application/jose+json
```

从字符串 `DpopProof::Builder::Build` 与 `No DPoP keypair present` 可确定：

- 私钥来自 `this` 持有一个 **DPoP keypair 对象**（内存态，非证书库）。
- 构建失败会分别报 Build / Builder 两级错误，说明是 builder 链。
- **payload 本身是空的** —— 设备身份全部编码在 DPoP JWT 的 header（`jwk`）和 claims 里。

这正是 CA 能做 `rejectedIdentifier` 裁决的位置：CA 从这个 identifier 出发判断“当前账户是否有资格为它签发证书”。裁决在 identifier 上，不在公钥上 —— `jwk` 只是签名者身份的载体，它本身不进入这个判断。

> **早期版本此处写的是“CA 拿 `jwk` 比对设备登记表，发现公钥未登记就拒绝”。这个说法是错的，不要再据此做实现。** 实测见 §5.1：CA 比对的是 identifier 集合，与公钥无关，与 jwk 也无关。

### 4.2 RENEW 路径（`ztna-renew` / `ztna-c-renew`）

**凭证形态：自签 JWT，走请求体。**

从 `sub_7b3550` @ `0x7b3550`（618 行）解析出的字符串直接给出了实现：

| 地址 | 文本 | 说明 |
|---|---|---|
| `0xe88098` | `AcmeEnroller::generateRenewalJwt` | **函数名** |
| `0xe880bc` | `CertKeyStore is not available` | **私钥来源** |
| `0xe6dbc0` | `Failed to locate identity, error: ` | 身份定位失败 |
| `0xe6dbe4` | `Failed to access keypair` | 密钥访问失败 |
| `0xe86a58` | `ES256` | **签名算法** |
| `0xe87440` | `token` | **payload 字段名** |
| `0xe880f4` | `2019-01-01` | 时间基准常量 |

请求体结构：

```json
{"token": "<base64url(ES256-signed JWT)>"}
```

### 4.3 关键对比

| 维度 | `ztna-jwt` | `ztna-renew` |
|---|---|---|
| **凭证放哪** | HTTP header (`Authorization: DPoP`) | JSON body (`{"token": ...}`) |
| **私钥来源** | DPoP keypair（内存） | **`CertKeyStore`（现有证书）** |
| **签名算法** | 由 builder 决定 | **ES256** 固定 |
| **是否需服务端预登记** | **是**（否则 rejectedIdentifier） | **否**（证书本身就是资格证明） |
| **客户端的自救能力** | 无（只能上报错误） | 有（可用现有证书生成） |
| **失败模式** | CA 侧裁决 | 本地 `CertKeyStore` 不可用 / identity 定位失败 |

### 4.4 JWT 解析与时钟校验

行 1173 报 `Unable to parse enrollment/renewal jwt:`（`0xe8779c`）—— 文案本身明确写了 **enrollment/renewal**，说明这条解析路径是两条分支**共用**的。紧邻的 1020 / 1103 两处是 iat 一致性检查：

| 行 | 地址 | 文本 |
|---|---|---|
| 1020 | `0xe876fc` | `Unable to compare jwt iat values: ` |
| 1103 | `0xe87720` | `Timestamp in DPoP JWT is inconsistent, your device time or time zone may be incorrect` |

`0xe87720` 的文案写的是 **DPoP JWT**，所以这条检查至少确定作用于 ENROLL 路径。它是否同样作用于 RENEW，从字符串上看不出来 —— RENEW 生成的是自签 JWT 而非 DPoP，可能是另一处独立检查。

> 实践含义（两路径都值得做）：客户端会在提交前比对本地时间与 JWT 的 `iat`，偏差过大直接中止。若本机时钟漂移，会表现为客户端侧失败而非服务端拒绝，容易把排查方向带偏。

---

## 5. 对本项目的推论

### 5.1 `rejectedIdentifier` 的机理（实测确认）

官方客户端在 ACME 层与我们**完全同构**：同样的三种 challenge、同样的 `ZtnaUriList` identifier、同样只是被动接收服务端错误码。**它没有任何额外的客户端侧证明。**

**2026-12-10 实测（命令与输出可复现）：**

```
$ open-cisco-zta acme-renew --output-dir /tmp/renew-test
  [auto] leaf device id : 1000000028d817dd
  [ACME 3/5] Submitting certificate order (ZtnaUriList)...
  [order response] {"status":"pending", ...}          ← order 与 authz 都建成
  [authz FULL] challenges: ztna-jwt(pending), ztna-renew(pending)
  answering challenge type: ztna-renew
💥 400 rejectedIdentifier
   "The server will not issue certificates for the identifier"
```

三个判别实验，逐一排除可能原因：

| 实验 | 结果 | 排除了 |
|---|---|---|
| 同一 JWT 打 `ztna-renew` | 400 rejectedIdentifier | — |
| 同一 JWT 打 `ztna-jwt` | **400，完全相同的错误** | 「ztna-renew 分支特有逻辑拒绝」 |
| 看 order 提交阶段 | **成功**（pending，authz 已建） | 「identifier 在订单层就非法」 |

所以拒绝发生在 **challenge 响应**，且与 challenge 类型无关 → 问题在**提交的 identifier 集合**本身。

**真正的机理：CA 按自己对设备的记录裁决，而不是按证书里的 SAN。**

实测对照（`done_jwt.txt` 的权威 `identifiers` vs 证书 SAN）：

| 字段 | 证书 SAN | 服务端记录 |
|---|---|---|
| `dhaid` | `c14b1bea…` | `bfc85f28…` |
| `ztna:deviceid` | `1000000028d817dd` | `1000000028e96861` |
| `ztna:originid` | `685250525` | `686385249` |

三项全不符。`ztna:originid` 由服务端在注册时分配，客户端无权决定——**证书是设备被重新注册之前签发的，它编码的是过期视图**。CA 比较后拒绝，`detail` 的字面意思就是对的。

> **更正记录**：早期版本称“CA 拿 `jwk` 比对公钥登记表”，错；随后一版又称“错误码被复用、detail 文案误导”，**同样错**——order 阶段通过只是因为 identifier 的资格检查在 challenge 阶段才做，不是措辞问题。两次误判的共同根源都是没有把证书 SAN 和服务端记录放在一起对比。
>
> 运行时判据已固化为 `acme-renew` 的 `warn_on_identifier_drift`：不一致时在发请求之前就打印差异，不要再靠人肉比对。

**结论**：`rejectedIdentifier` 是终端状态。证书侧无法修复，只能重新注册设备并重新签发。不要试图通过改 payload 字段绕过。

### 5.2 续期路径值得对齐的点

`docs/uninstall-identity-sop.md` 里"真实续期从未成功验证"这个遗留缺口，排查方向如下。注意前两条已经落地，保留在此是为了记录**为什么**当初要改。

1. **私钥来源必须是 `CertKeyStore`** ✅ 已改
   我们的 `acme-renew` 原先用 `ZTA_ACME_ACCOUNT_CNG` / PEM account key 签名；官方用的是**当前设备证书的私钥**。已按此改为设备证书私钥签名。

2. **payload 是 `{"token": ...}` 而非裸 JWT** ✅ 已确认
   如果我们的实现把 JWT 直接当 body 发，服务端会解析失败。

3. **算法固定 ES256**
   官方固定 ES256。若用了 ES384/PS256，签名校验会先失败 —— 但错误会表现为签名不合法，而不是 `rejectedIdentifier`。不要把这两类错误混为一谈。

4. **先做本地 iat 校验**
   官方客户端在提交前比对本地时间与 JWT 的 `iat`，不一致直接中止。我们目前没有这条检查，时钟漂移会表现为服务端错误，排查方向被误导。

5. **`ztna-c-renew` 要一并处理**
   它是 `ztna-renew` 的变体（长度 12 vs 10），官方对两者走同一个 RENEW 分支。若服务端只 offer `ztna-c-renew` 而我们只认 `ztna-renew`，会静默走到"忽略未知类型"。

> 第 5 点尤其值得注意：客户端对未知 challenge 类型的处理是**静默忽略**（`Ignoring unrecognized challenge:`），不报错。错误现象会是"ACME 卡住没有反应"，而不是明确的失败信息。

> **一条跨路径的通用教训**：续期和 posture 上报都是多副本后端。同一个请求、同样的字节，短时间内连续发送会得到不一致的结果（posture 端点实测 8 次中 5 次 200、3 次 400）。遇到间歇性失败，先确认是不是副本状态不一致，再去怀疑请求内容。详见 `docs/posture-keepalive.md` §5。

---

## 6. 复现步骤

```bash
# 1. 提取
python cfb.py  <zta.msi>                    # 列出流
python cab2.py <cab71.cab> zta-runtime/     # 解出 11 文件

# 2. 建索引（12.7MB / 42 万引用，约 2.4 秒）
zword prepare zta-runtime/csc_zta_agent.exe

# 3. 定位
zword find-string  csc_zta_agent.exe "dhaEnrollDone"
zword find-string  csc_zta_agent.exe "ztna-jwt"
zword decompile    csc_zta_agent.exe 0x7aafe0    # HandleChallenge
zword decompile    csc_zta_agent.exe 0x7b3550    # generateRenewalJwt
```

### zword 使用注意

- `find-string` 返回 `status: partial` + `function_index_partial` 表示索引未建完，先跑 `prepare`。
- `pe-imports` 只接受 64 位 binary_id，不接受路径。
- `decompile <target> <addr>` 地址需 `0x` 前缀。
- 对多用户可写目录（如 `C:\work`）会告警，可用 `--strict-path-trust` 消除。

---

## 7. 证据可信度声明

| 结论 | 依据 | 可信度 |
|---|---|---|
| 三种 challenge 类型 | 字符串 + 长度比较指令 | **高**（直接可见） |
| `ZtnaUriList` 是必需 identifier | 行 41 的分支 + 错误串 | **高** |
| identifier 值相等校验 | 行 112-119 + `0xe87ab8` | **高** |
| RENEW 用 `CertKeyStore` | 函数内字符串 `0xe880bc` | **高** |
| RENEW payload 是 `{"token":...}` | 字段名 `0xe87440` + JSON 构造 | **中高** |
| ENROLL 用 DPoP header | `DpopProof::Builder` 系列串 | **中高** |
| iat 校验作用于 ENROLL | `0xe87720` 文案明写 "DPoP JWT" | **中高** |
| iat 校验是否作用于 RENEW | 无直接证据 | **未确定** |
| 具体 JWT claims 字段名 | — | **未取得** |
| iat 校验的容差阈值 | 只有错误文案 | **未取得** |

`HandleChallenge` 的 `analysis_status` 是 **partial**：1693 行中有 141 条指令未建模，335 个值未解析。所以上表标"中高"的项属于**语义可从字符串与调用结构推断，但未经动态验证**。

**未做动态验证**（未在真实机器上运行官方客户端抓包）。若要确认 claims 字段与 payload 精确结构，需要在已安装官方客户端的机器上抓一次续期请求的完整报文。

---

## 8. 与仓库现有文档的关系

| 文档 | 关系 |
|---|---|
| `docs/tpm-computer-key.md` | `rejectedIdentifier` 是服务端准入策略的结论 — **本文 §5.1 实测确认**：CA 按自己的设备记录裁决 identifier 集合 |
| `docs/dha-staged-enrollment.md` | DHA 两阶段流程 — 本文补充 ACME 层的 challenge 分支 |
| `docs/uninstall-identity-sop.md` | "真实续期从未成功验证" — **本文 §5.2 给出 5 个排查方向**（第 1、2 条已落地） |

---

## 附：分析产物

本次分析在本地临时目录完成，未纳入仓库（属于一次性的逆向工作区，不构成可复用资产）。可复现的部分是：

| 产物 | 说明 | 是否入库 |
|---|---|---|
| OLE2 解析器 | 约 160 行，标准库，读取 CFB 目录与流 | 否（见 §6 说明） |
| MSCF 解析器 | 约 110 行，标准库，MSZIP 跨块共享字典 | 否（见 §6 说明） |
| 提取出的 11 个文件 | Cisco 版权二进制，**不随仓库分发** | 否 |
| `HandleChallenge` 反编译 | 1693 行伪代码 | 否（可由 §6 命令重新生成） |
| `generateRenewalJwt` 反编译 | 618 行伪代码 | 否（同上） |

> 提取出的二进制属于 Cisco 的版权文件。本仓库只记录**分析结论与复现方法**，不分发原始二进制。
>
> 两个解析器没有入库的理由是它们与项目主线无关（项目本身不处理 MSI）。如果需要再次提取，按 §6 的描述重写即可 —— 核心逻辑只有三点：OLE2 目录遍历、用 `MZ`/`MSCF` 魔术字定位未压缩流、MSZIP 的 `CK` 前缀与 32 KiB 共享字典。

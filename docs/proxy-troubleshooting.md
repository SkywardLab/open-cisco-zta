# 数据面故障排查：CONNECT 返回 407 / 403 时先分哪几层

这份文档来自一次真实的排查：用户问「为什么 `https://10.51.115.22:25000/portal/` 打不开」。
结论是**四个互相独立的原因叠在一起**，其中只有一个出在我们的代码里。记下来是因为
最容易犯的错，是把这四个当成一个问题，然后按顺序把每个都当成根因「修」一遍。

## 0. 先看结论：一次「打不开」可能有四层，必须按层排除

| 层 | 现象 | 判定方法 | 结论 |
| :-- | :-- | :-- | :-- |
| 网络可达性 | TCP 建连成功与否 | `curl --noproxy '*'` 直连 | 本机直连 TCP 通（`Test-NetConnection:25000 = True`），**但 TLS 握手超时** |
| 系统代理 | 浏览器/curl 是否走我们的 SOCKS | `netsh winhttp show proxy`、`NO_PROXY` | 系统未配代理，`curl -x socks5h://` 才是必经之路 |
| 控制面令牌 | 代理 SSO 令牌是否仍然有效 | 观察 CONNECT 返回 `407` 还是 `403` | 返回 `407` = 令牌问题，`403` = 令牌没问题而是策略问题 |
| 策略/合规 | 代理是否**允许**这个目标 | `proxy-status: error="..."` | `403 compliance_issue` 与 `403 destination_port_prohibited` 都是策略判决，不是 bug |

**关键判别器只有一条：407 还是 403。**

- `407 Proxy Authentication Required` → 我们发出的 `Proxy-Authorization: Bearer <token>` 没被接受。
  要么令牌过期/被吊销，要么**根本没发出去**（见 §2）。
- `403 Forbidden` + `proxy-status: error="..."` → 令牌**已被接受**，是 Cisco 那边在判策略。
  此时无论客户端怎么改都不会变成 200，`error=` 的具体值才是答案：
  - `compliance_issue`：设备合规状态不满足该目标的要求（posture 报告被接受，但策略没通过）
  - `destination_port_prohibited`：这个「目标:端口」组合本身在策略里被禁止

## 1. 实测记录：`10.51.115.22:25000/portal/`

排查时拿到的事实（都是命令输出，不是推测）：

```
# 直连，不经任何代理
$ curl -sv -k --noproxy '*' --max-time 15 https://10.51.115.22:25000/portal/
*   Trying 10.51.115.22:25000...
* Connection timed out after 15003 milliseconds
```

```
# 原始 TCP connect
$ exec 3<>/dev/tcp/10.51.115.22/25000
TCP OPEN                     # 三次握手成功，说明路由和防火墙都放行
```

TCP 能通、TLS 不能通 —— 说明这个地址**只对 ZTNA 隧道内的请求有意义**，公网路径上
它在 TCP 之后就不响应了。所以「直连打不开」是**预期行为**，不是故障。必须经我们的
SOCKS5h 代理。

## 2. 真正踩到的坑：请求被当成「挂起」，而不是秒回 407

第一次经代理访问，`curl` 等到超时（`exit 28`），而代理日志里显示

```
SOCKS5 request for 10.51.115.22:25000 (corporate: true)
CONNECT response status: 407 Proxy Authentication Required
WARN proxy_auth: proxy requires SSO re-authentication (407)
WARN mux: HTTP/2 CONNECT ... got 407; holding the request up to 90s for a refreshed token, then replaying
```

机制是：拿到 `407` 后，数据面**不会立刻失败**，而是把请求按住最多 90 秒
（`ZTA_REPLAY_HOLD_SECS`），等 supervisor 换上新的代理令牌后自动重放。设计是对的——
用户看不到失败。但它带来一个排查陷阱：

> **SSO 令牌过期时，`curl` 的表现是「超时」而不是「407」。**

所以看到 `curl: (28) Connection timed out` 时，第一反应不该是「DNS/网络/TLS 有问题」，
而应该**先去看代理日志里那条 407**。`407` 永远不会直接送到客户端手里。

### 2.1 令牌是活的但被判过期，先比时间戳

```powershell
$t = [IO.File]::ReadAllText('C:\ProgramData\open-cisco-zta\config\proxy_auth_token').Trim()
$p = $t.Split('.')[1].Replace('-','+').Replace('_','/'); while ($p.Length % 4) { $p += '=' }
[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p))
```

依次核对 epoch 与 `exp`（这三者必须一致，否则 407 是必然的）：

- `iat` 解码出的 UTC 时间
- 文件 mtime
- `[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()`

本机实测这三者是吻合的，所以时间偏移被排除，问题在别处。

### 2.2 自动重认证在 session 2 + 非 LocalSystem 下退化

排查时日志出现过

```
WARN auto_reauth: 407 detected: handing SSO re-auth to the interactive user session (attempt 1)
WARN auto_reauth: auto re-auth attempt 1 failed: no interactive user session with a user token is available
```

这条信息**有误导性**：本机确实有交互会话（`qwinsta` 显示 `rdp-tcp#0 / Administrator / 运行中`，
`explorer.exe` 也确实跑在 session 2），当前进程也就在 session 2。

原因是 `WTSQueryUserToken(session_id)` 要求调用方持有 `SeTcbPrivilege`——即
**LocalSystem**。进程以 Administrator 身份在会话内运行时，这个调用会失败，
`candidate_sessions()` 里那一圈枚举全部落空，最终报出「没有交互式用户会话」。
这不是「没人登录」，而是「当前身份没权限拿别人的用户令牌」。

结论：**手动 `reauth` 永远是对的兜底**，不要因为看到这条日志就去抓用户登录状态。

```bash
open-cisco-zta -c "C:\ProgramData\open-cisco-zta\config" reauth --timeout 240
```

它会拉起专用 Chromium profile 走完 SSO、捕获 `AUTHCODE_SSO_JWT`、用 mTLS 换成
access token 并写入 `proxy_auth_token`。实测这一步成功后，同一个 URL 立刻从 407
变成 200。

## 3. 那个真正的代码 bug：表单编码用错了字母表

修掉 §2 之后 portal 能开了，但排查过程中发现两处真实缺陷——它们**不是**这个
URL 打不开的原因，但都是真的会咬人的 bug。

### 3.1 `grant_body` 用了 RFC 3986 编码去拼 `application/x-www-form-urlencoded`

表单请求体不是 RFC 3986 的那套规则：

| 字符 | 表单正确编码 | RFC 3986 编码 | 后果 |
| :-- | :-- | :-- | :-- |
| 空格 | `+` | `%20` | 多数服务端都接受，所以错误长期没被发现 |
| `+` | `%2B` | `%2B` | 正确 |
| `}` | `%7D` | `%7D` | 正确 |

真正的差别在于**空格和 `+` 的互转**：用 RFC 3986 规则时，值里一个真实的 `+` 不会被
转义成 `%2B` 而是原样输出，服务端解码后把它读成空格，值就变了。

最阴的地方是失败模式：token 端点对这种 body 回 `400`，而 `400` 到数据面这里会统一
呈现成 `407`——也就是「你的 SSO 令牌过期了」。**一个编码 bug 伪装成了一个认证问题**，
于是排查方向被带偏。

修法是给表单单独一个编码器（`urlencode_form`：空格→`+`，其余非 unreserved 全部 `%XX`），
`grant_body` 和 `exchange_auth_code` 都改用它；`reauth_url_from_challenge` 里的查询串
仍然用 RFC 3986 版本，因为那是 URL query 不是表单。

### 3.2 407 提示把真实用户名写进了日志和磁盘

```
WARN proxy_auth:   1) open : https://login.ztna.sse.cisco.com/oauth2/v1/authorize?...&upn=li.shaojia%40iwhalecloud.com&...
```

同一个值还会被写进 `proxy_auth_challenge.txt` 和 `proxy_reauth_url.txt`。这两个文件
在会话结束后仍然躺在磁盘上。

`redact_secrets` 只认得 JWT 和 `Bearer`，认不得 `upn`，所以这条没有被盖掉。
现在 `redact_user_in_text` 会保留域名、屏蔽本地部分（`upn=***%40iwhalecloud.com`），
日志和两个落盘文件都走它。域名保留是有意的：它标识租户，排障时有用；本地部分没有
任何下游需要——浏览器那一段的 `upn` 是由真正登录的人决定的。

同一个脱敏缺口顺着扫了一遍：`x-zta-enrollment-id` / `x-zta-device-id` 也进了
`SENSITIVE_HEADERS`，因为它们标识租户和设备记录。

## 4. 照抄的排查顺序

```bash
# 1) 直连能不能通？（预期：TCP 通、TLS 不通——说明必须走隧道）
curl -sv -k --noproxy '*' --max-time 10 https://<host>:<port>/

# 2) 经代理访问，同时盯日志（407 不会到达 curl，只会出现在日志里）
curl -sS -k --max-time 30 -x socks5h://127.0.0.1:11080 https://<host>:<port>/ &
tail -f /path/to/run.log | grep -E 'CONNECT response status|407|403|proxy-status'

# 3) 见到 407 → 先看 challenge 里的 authorizeurl，再手动 reauth
open-cisco-zta -c "C:\ProgramData\open-cisco-zta\config" reauth --timeout 240

# 4) 见到 403 → 读 proxy-status: error="..."，那是策略判决，客户端改不动
```

## 5. 这次没能解决的部分

`acsfwa-dev.intra.excelcom.co.id:443` 始终返回 `403 Forbidden`，
`proxy-status: error="compliance_issue"`。同一时刻：

- ConfigSync 走 mTLS over TPM：`HTTP/1.1 304 Not Modified`
- posture 上报：`posture: report accepted (200) via tpm`

也就是说**设备身份、证书、posture 上报链路都是通的**，posture 报告被服务端接收了，
但这个具体目标仍然被判为不合规。这已经不是客户端能修的范围：要么设备合规状态在
Cisco 控制台上没有真正达标，要么这条策略对该设备的判定条件与我们的 posture 报告
字段不一致。需要控制台侧的证据才能继续。

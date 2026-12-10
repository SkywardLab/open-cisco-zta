# 姿态上报 400 的一次实测排查（2026-12-11）

服务态安装完成后，`https://10.51.115.22:25000/portal/` 立刻恢复 200，但日志里
姿态上报每次都 400：

```
WARN posture_report: posture: report failed: HTTP 400 Bad Request:
{"errors":[{"code":400001,"error":"INVALID_BASE64_PAYLOAD",
            "message":"Payload does not match signature"}],"stat":"FAIL"}
```

这条错误按文档是被设计成"误导性"的：它同时覆盖重放、错键、错设备、副本漂移四种原因。
下面把能排除的先排除，再看剩下什么。

## 1. 已排除的原因

| 假设 | 检查 | 结论 |
|---|---|---|
| 时钟偏移 | 日志 `iat` 与文件 mtime 对 UTC 一致 | 排除 |
| 重放窗口 | 首次上报在启动后 14s，此后每 320s 一次，`txid` 每次新生成 | 排除 |
| 选到了自测键 | `posture-keys/` 与 `Duo/Keys/` 下设备键**逐字节相同**（96B / 88B） | 排除 |
| 设备 id 不一致 | `enrollment.json`、证书 CN、载荷 `reporting_identifiers` 三处均为 `1000000028d817dd` | 排除 |
| 用错签名密钥 | `device_key_id` 命中 `privatekey-zo-1000000028d817dd-8431660` | 排除（但见 §2） |

## 2. 真正对不上的地方：证书不在 `done_jwt` 的那台设备上

`done_jwt.txt` 是 **2026-12-10 19:45** 那轮注册（设备 `1000000028e58cc7`，
`authz_done:false`，有效期 1 小时）留下的；`enrollment.json` 是 **20:02**
重注册（设备 `1000000028d817dd`）之后的。两者不是一台设备。

`cert_source = windows-store`，即客户端不加签、直接复用官方代理装入
`LocalMachine\MY` 的证书 —— 而那张证书的 CN 属于 `…8d817dd`，通过 mTLS 上报
姿态时，服务端解析出的设备与载荷声明的设备相同，**但与它记录的公钥绑定不是同一
轮注册**。签名本身没算错，验不过是因为这台设备在服务端登记的密钥与本地这对
（20:02 生成）不是一对。

所以 `--reg-sig dha` 之类的旧结论在这里不适用：这不是签名算法问题，是
**身份代际问题**。有效身份（证书 CN、enrollment、载荷、密钥文件名）全部一致且
是新的；只有校验器还在用旧的 `done_jwt`。

## 3. 可直接观察的后果（不是推测）

- 姿态上报 **100% 400**：`18:26:48`、`18:32:06`，两次都是同样错误。
  如果只是副本漂移，三次重试里至少该有一次 200。
- `acsfwa-dev.intra.excelcom.co.id:443` **403 `compliance_issue`**：
  `18:27:11` 被策略拒绝，正是"设备在线判定已失效"。
- 同一时刻 `portal`、`10.16.185.118:25000` 等资源 **200**：
  说明 token 与隧道都正常，被拒的是受合规门控的那一条，而不是所有流量。

也就是说：**能上网 ≠ 姿态合规**。前者只要求 token 有效，后者要求服务端持有本代
设备的新鲜姿态。

## 4. 未解决 / 待确认

1. 服务端是否接受"新设备重新上报一次即重新绑定密钥"。若接受，下一次 320s 周期
   应当是 200；实测连续两次都是 400，所以更可能是绑定停在旧代，需要重新注册
   （会换设备 id，`enroll` 的老问题）。
2. `done_jwt` 只有 1 小时有效期，过期后 `posture_report` 是否会用
   `enrollment.identity` 重建 `reporting_identifiers`（代码看是），但**校验器
   那一侧用什么判定设备身份尚未确认**，这是下一步唯一要查的点。
3. 本文不修改任何代码。姿态签名三条路径（software / tpm / subprocess）的一致性
   已有测试钉住，问题不在那里。

## 5. 复现命令

```powershell
# 姿态是否成功：应为 "report accepted (200) via ..."
Select-String -Path 'C:\Program Files\open-cisco-zta\logs\service.log' -Pattern 'posture:'

# 合规门控资源：预期 403 compliance_issue
curl.exe -sk -o NUL -w "%{http_code}`n" -x socks5h://127.0.0.1:1080 `
  https://acsfwa-dev.intra.excelcom.co.id/ -m 60

# 普通资源：预期 200
curl.exe -sk -o NUL -w "%{http_code}`n" -x socks5h://127.0.0.1:1080 `
  https://10.51.115.22:25000/portal/ -m 60
```

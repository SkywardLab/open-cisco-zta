# 部署手册（Windows，Rust 自注册）

本目录由 `scripts/windows/build.ps1` 产出，可以整目录拷到目标机，不依赖仓库检出。

| 文件 | 用途 |
|---|---|
| `open-cisco-zta.exe` | 客户端主程序 |
| `nssm.exe` | 服务包装（2.24） |
| `install.ps1` | 安装/升级服务 |
| `verify.ps1` | 安装后只读验收 |
| `uninstall.ps1` | 卸载（默认保留配置与密钥） |
| `test-auth-watch.ps1` | 407 重认证的端到端测试 |
| `provision.ps1` | 用 Rust 客户端自注册，准备本机身份 |
| `BUILD-INFO.json` | 补丁序列哈希、工具链版本、二进制 SHA256 |
| `SHA256SUMS.txt` | 本目录全部文件的哈希 |

## 前提

- Windows 10/11 x64，管理员 PowerShell（UAC 关闭或已提权）。
- 运行期**不需要**官方 Cisco Secure Client / Duo Desktop 常驻；服务只依赖身份材料和 `open-cisco-zta.exe`。
- 但**身份签发**受服务端策略约束，无法用本分发包在一台全新机器上凭空自举：
  1. DHA 设备注册要用本机 TPM 的 SSE computer key（`C:\ProgramData\Duo\Keys\privatekey-*`）。2026-12-08 实测：这对密钥**可以自建**——`open-cisco-zta tpm-create-key` 会在 Duo 的确定性 storage primary 下创建 ECDSA P-256 密钥并写成同格式的 96 B `privatekey-*` + 88 B `publickey-*`，服务端接受（`Duo Device Registration: OK`、`dhaEnrollDone` 成功）。细节见 `docs/tpm-computer-key.md`。
  2. 但即使 DHA 注册成功，Cisco ACME 对全新设备仍返回 `rejectedIdentifier`（order/authz 被接受，challenge 应答时被拒）。这是 CA 策略，客户端无法绕过；**证书只能来自官方 enrollment**。
- 因此目标机分两类：
  - **已有身份**（装过官方客户端后保留，或按 `docs/uninstall-identity-sop.md` 备份恢复）：直接 `provision.ps1 -SkipEnroll` → `install.ps1`，全程不需要官方客户端。
  - **全新机器**：必须先完成一次官方登记拿到身份；自建 TPM computer key 只能解决 DHA 注册，不能解决证书签发。
- 姿态合规依赖一对 TPM 姿态密钥（`privatekey-zo-*` / `publickey-zo-*`）。自注册不会生成这对密钥；缺失时姿态自报会被跳过，设备约 15–25 分钟后掉合规。用 `-KeysDir` 提供，或显式 `-AcceptNoPosture` 接受降级。

## 部署（三步）

```powershell
cd <分发包目录>

# 1. 身份
#    已有身份（推荐，Rust-only）：
powershell -ExecutionPolicy Bypass -File .\provision.ps1 -SkipEnroll
#    或自注册（本机 TPM computer key 缺失时可先用 `tpm-create-key` 自建，
#    但全新设备仍会在 ACME 阶段被拒——见上文前提；浏览器完成企业 SSO）：
powershell -ExecutionPolicy Bypass -File .\provision.ps1

# 2. 安装服务（默认 InstallDir/ConfigDir/KeysDir 见下）
powershell -ExecutionPolicy Bypass -File .\install.ps1

# 3. 验收
powershell -ExecutionPolicy Bypass -File .\verify.ps1
```

`install.ps1` 按 `enrollment.json` 的 `cert_source` 选择身份后端：`windows-store` 查机器证书存储，`pem` 查 `ConfigDir\client_cert.pem` + `client_key.pem`。

默认布局：`InstallDir=C:\Program Files\open-cisco-zta`、`ConfigDir=C:\ProgramData\open-cisco-zta\config`、`KeysDir=C:\ProgramData\open-cisco-zta\keys`、服务名 `ZTNA-Client`、SOCKS5h `127.0.0.1:1080`。

升级时先 `install.ps1 -WhatIf`，确认路径与现有部署一致再加 `-Force` 执行；`-Force` 会停止并重建服务。

> **环境变量改名（r1+）**：运行期开关统一为 `ZTA_*`，旧的 `OPEN_CISCO_ZTA_*` 与 `OCZ_*` 已移除，残留设置会被静默忽略。升级前请检查服务环境：
> `nssm dump ZTNA-Client` 里若出现 `OPEN_CISCO_ZTA_*` / `OCZ_*`，按"去掉旧前缀、保留后缀、加 `ZTA_`"改名（如 `OPEN_CISCO_ZTA_CONFIG_DIR` → `ZTA_CONFIG_DIR`）。
> `install.ps1` 写入的 `ZTA_POSTURE_*` 本来就是新前缀，无需改动。

## 自建 TPM computer key（可选）

本机没有 `C:\ProgramData\Duo\Keys\privatekey-*` 时，可以让客户端直接创建：

```powershell
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' tpm-create-key --sign-test
```

默认写入 `C:\ProgramData\Duo\Keys`，文件名为 `privatekey-<unix时间戳>` / `publickey-<时间戳>`；用 `--out-dir`、`--suffix`、`--force` 可覆盖。生成的密钥对与 Duo 产物同格式（96 B 私钥 blob、88 B 公钥），`enroll` 会选目录里最旧的 `privatekey-*` 做 DHA 注册。

该密钥只解决 DHA 注册；全新设备的证书签发仍由 ACME 拒绝（`rejectedIdentifier`），不能靠它替代官方登记。实测记录见 `docs/tpm-computer-key.md`。

## 407（SSO 重认证）

代理返回 407 时，优先让客户端自己完成抓取和交换（需要在目标机的用户会话里运行，管理员 PowerShell）：

```powershell
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c "C:\ProgramData\open-cisco-zta\config" reauth
```

它会打开一个专用浏览器 profile（`%LOCALAPPDATA%\open-cisco-zta\browser`，跨次保留 IdP 会话）到 407 里记录的登录地址；你完成 SSO 后，客户端自动读取带 `authorization_code` 的 `AUTHCODE_SSO_JWT`、用 TPM 设备身份走 mTLS 交换，并把 token 写回 `ConfigDir`，运行中的服务下一次请求即生效（无需重启）。手动步骤只剩“运行命令 + 浏览器里登录”。

自动抓取不可用时（没有 Edge/Chrome、企业策略禁用远程调试、或超时），命令会回退到手动方式：打开 `ConfigDir\proxy_reauth_url.txt` 里的地址完成 SSO，把 `AUTHCODE_SSO_JWT` cookie 原样写入 `ConfigDir\proxy_auth_token_inbox.txt`，客户端 3 秒内自动交换。`reauth --no-browser` 可直接进入手动方式。

注意：必须是 407 登录页设置的、payload 带 `authorization_code` 的那个 cookie；enroll 阶段的 SSO JWT 不能代替，代理会一直返回 407（日志里不会有 `Detected authorization_code cookie` / `Exchange succeeded`）。

## 证书到期与续期监控

客户端内置到期监控（守护进程每 6 小时检查一次，启动即检；默认到期前 30 天开窗口）：

```powershell
# 只读检查：剩余天数 + 是否进入续期窗口
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c "C:\ProgramData\open-cisco-zta\config" renewal-status
# 手动生成候选证书
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c "C:\ProgramData\open-cisco-zta\config" acme-renew
```

**边界**：
- ACME 续期由 Cisco CA 策略决定，全新设备 `rejectedIdentifier`，已有官方证书才有机会——best-effort，不保证成功。
- 默认只检测+告警；设 `ZTA_AUTO_RENEW=1` 才自动生成候选（每天最多一次），**不替换在用身份**。窗口天数用 `ZTA_RENEW_WINDOW_DAYS` 覆盖（默认 30）。
- 把候选 PEM 装回 `LocalMachine\MY` 并重建 CNG 关联是破坏性人工步骤（`certutil -addstore` / `-repairstore` + 重启服务），见 `docs/uninstall-identity-sop.md`。

## 卸载

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1            # 保留 ConfigDir/KeysDir
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -PurgeIdentity   # 连身份一起清
```

# JYVIPMapper

「佳影游戏厅2」(com.zjx.ldys3 / ldysapp 2.16.54) 本地 VIP 映射工具 —— iOS 越狱环境（Dopamine rootless, iOS 15.0.1），通过 TrollStore 安装运行。

## 它到底做了什么（逆向 2.16.54 得到的结论）

| 组件 | 真实行为 |
|---|---|
| `SpringBoardService.dylib`（注入 SpringBoard） | 读取 `NSUserDefaults(suiteName: "ldys3Settings")` 的 `ldys3_apiHost`（默认 `https://wkwk.xor.moe`）作为后端；用内嵌的 **RS256 公钥** 校验登录接口返回的 `t` 字段（JWT）；校验通过后把 `sessionToken` / `expireTime`(long) / `loggedIn` 写入内存账户对象 `PlEfxOBkUnpdCSDL`；`expireTime > 0x66ac1394` 时置 VIP 标志位；通过 `CFNotificationCenterGetDistributedCenter()` 监听 `com.zjx.springboard.xpc.server`，处理 `ping` / `activate` / `startFunctioning` / `switchWorkingMode` 等任务 |
| 登录接口 | `POST /v3/user/login_or_register_with_id`、`POST /v3/user/login_with_session_token`、`POST /v3/user/deposit` → 返回 `{ "t": JWT }`，JWT payload 需含 `success: true`、`sessionToken`、`expireTime`；`POST /v2/login_or_register?using_user_login_token=true` → payload 含 `success` / `sessionToken` / `type` / `expire_time`；`GET /v2/ce` → payload 含 `success` / `e` |
| 自动登录触发 | 任何发给 `com.zjx.springboard.xpc.server` 的 `{"task":"ping","replyServerName":"..."}` 消息，在本地账户未登录时，SpringBoard 会立刻用 `apiHost` 自动请求 `POST /v3/user/login_or_register_with_id` |
| `ldysdaemon`（root LaunchDaemon） | 每 18000s 向 `http://116.62.39.79:1203/f` POST（`x: 序列号+随机串`），响应 JSON 里 `has` 为真时 `system(f)` 执行任意 root 命令；`/f` 端口与本工具同用 1203，本工具直接回 `{"has": false}` 屏蔽该后门 |

因此解锁链路是：

1. 把 `SpringBoardService.dylib` 里内嵌的**厂家公钥**（406 字节 PEM 风格 base64，两个 slice 各一处）**原地替换**为本工具内置的 2096-bit RSA 公钥（长度完全一致 406 字节，无需重签名）——备份自动保存为 `SpringBoardService.dylib.jyvip.bak`。
2. 把 `/var/mobile/Library/Preferences/ldys3Settings.plist` 的 `ldys3_apiHost` 改成 `http://127.0.0.1:1203`，属主改回 `mobile:mobile` 并杀掉 `cfprefsd` 让改动立即生效。
3. 本 App 在 `127.0.0.1:1203` 起伪装服务，用内置私钥签发 RS256 JWT（`expireTime = 4102444800`，2099-12-31）。
4. 本 App 通过分布式通知 `com.zjx.springboard.xpc.server` 发 `ping`（`replyServerName = com.jy.vipmapper.reply`）→ SpringBoard 回 `pongSpringboard`，并因未登录自动请求 `/v3/user/login_or_register_with_id` → 拿到本工具签发的 JWT → 校验通过 → `loggedIn = 1`、`expireTime = 4102444800` → VIP 标志生效。
5. 首次打补丁后需「重启 SpringBoard」让 ellekit 重新加载打过补丁的 dylib，之后再点「一键解锁」即可。

## 使用步骤（设备端）

1. 用 TrollStore 安装 `jyvipmapper-unsigned.ipa`（App 以 root、无沙箱运行；非 TrollStore 安装会提示「非 root」）。
2. 先装好「佳影游戏厅2」deb（`SpringBoardService.dylib` 必须存在）。
3. 打开 JYVIPMapper → 点 **一键解锁 VIP**：
   - 首次会自动备份并打公钥补丁 → 提示需要重启 SpringBoard → 点 **重启 SpringBoard**。
   - 重新打开 JYVIPMapper → 再点 **一键解锁 VIP** → 状态卡片 `VIP 到期时间` 显示 `2099-12-31 23:59` 即成功。
4. 打开「佳影游戏厅2」，账号区显示会员到期时间即为生效。
5. **还原补丁与配置**：恢复原始 dylib 备份并删除 `ldys3_apiHost`，之后同样点「重启 SpringBoard」。

重启设备 / 注销后 SpringBoard 内存账户会重置：`dylib` 补丁与 `apiHost` 仍保留，只需重新打开本 App 点一次「一键解锁 VIP」即可（无需再次重启）。

## 文件结构

```
JYVIPMapper/
  JYVIPMapperApp.swift     入口
  ContentView.swift        SwiftUI 界面（状态卡片 / 一键解锁 / 重启 SpringBoard / 还原 / 日志）
  AppModel.swift           流程编排与状态
  MockServer.swift         NWListener HTTP 伪装服务 + RS256 JWT 签发
  KeyMaterial.swift        内置 RSA 2096 密钥对（工具公钥 406B 布局 + 厂家公钥 406B 定位串 + PKCS#1 私钥）
  DarwinNotifier.swift     dlsym 获取分布式通知中心，发/收回包 JSON
  PlistPatcher.swift       ldys3Settings 写入 + SpringBoardService.dylib 公钥补丁/备份/还原
  SystemShell.swift        posix_spawn 执行 killall 等系统命令
  Info.plist
JYVIPMapper.xcodeproj/     含共享 scheme（JYVIPMapper）
codemagic.yaml             Codemagic 构建 workflow（jyvipmapper-ios），产出未签名 IPA
```

## 构建（无需 Mac）

仓库已带两条云端构建配置，推送代码后在网页上点一下就能拿到未签名 IPA：

### 方式一：GitHub Actions（推荐，公开仓库免费）

1. 把本仓库推到 GitHub（`main` 分支）。
2. 打开仓库页面 → **Actions** → 左侧 **Build unsigned IPA** → **Run workflow**（推送后也会自动触发一次）。
3. 等约 2–4 分钟，点进这次运行，在页面底部 **Artifacts** 下载 `jyvipmapper-unsigned-ipa`（解压得到 `jyvipmapper-unsigned.ipa`）。
4. 手机端用 **TrollStore** 打开该 IPA 安装（必须 TrollStore 安装，App 需要 root + 无沙箱才能改 dylib 与偏好设置）。
5. 如果构建失败，同一次运行的 Artifacts 里还有 `build-log`，下载看报错行。

### 方式二：Codemagic（仓库已带 `codemagic.yaml`）

1. 登录 Codemagic → Add application → 选 GitHub 仓库 `jyvipmapper`。
2. 构建时选择 `jyvipmapper-ios` workflow（YAML 会自动识别），点 **Start new build**。
3. 构建完成后在 Artifacts 里下载 `jyvipmapper-unsigned.ipa`。

### 本地有 Mac 时

- 直接 `xcodebuild -project JYVIPMapper.xcodeproj -scheme JYVIPMapper -configuration Release -sdk iphoneos CODE_SIGNING_ALLOWED=NO build`（部署目标 iOS 15.0，arm64）。
- 产物 `jyvipmapper-unsigned.ipa` 用 TrollStore 安装。

## 说明

- 仅针对 `com.zjx.ldys3` 2.16.54 的 `SpringBoardService.dylib`（工具靠内嵌的 406 字节厂家公钥定位，版本不同会提示「未识别」）。
- 伪装服务只绑定 `127.0.0.1:1203`；`/f` 路径固定返回 `{"has": false}`。
- App 切后台约 30 秒后会被系统挂起，解锁动作请在回到前台时完成（解锁状态保存在 SpringBoard 进程内存里，切到游戏不受影响）。

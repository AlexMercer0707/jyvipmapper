# JYVIPMapper

「佳影游戏厅2」(com.zjx.ldys3 / ldysapp 2.16.54) 本地 VIP 映射工具，适用 Dopamine rootless (iOS 15.0.1)。

提供两种形态：

- **deb 插件（推荐，无需 Mac）**：`deb/` —— 纯 C 守护进程 + LaunchDaemon，GitHub Actions 的 **ubuntu** runner 用 clang+lld 交叉编译 arm64 并打包成 rootless `.deb`。装完自动生效。
- **TrollStore App（备选，需要 macOS 构建）**：仓库根目录的 Swift 工程，功能相同，带图形界面。

## 它到底做了什么（逆向 2.16.54 得到的结论）

| 组件 | 真实行为 |
|---|---|
| `SpringBoardService.dylib`（注入 SpringBoard） | 读取 `NSUserDefaults(suiteName: "ldys3Settings")` 的 `ldys3_apiHost`（默认 `https://wkwk.xor.moe`）作为后端；用内嵌的 **RS256 公钥** 校验登录接口返回的 `t` 字段（JWT）；校验通过后把 `sessionToken` / `expireTime`(long) / `loggedIn` 写入内存账户对象；`expireTime > 0x66ac1394` 时置 VIP 标志位；通过 `CFNotificationCenterGetDistributedCenter()` 监听 `com.zjx.springboard.xpc.server`，处理 `ping` / `activate` / `startFunctioning` / `switchWorkingMode` 等任务 |
| 登录接口 | `POST /v3/user/login_or_register_with_id`、`POST /v3/user/login_with_session_token`、`POST /v3/user/deposit` → 返回 `{ "t": JWT }`，JWT payload 需含 `success: true`、`sessionToken`、`expireTime`；`POST /v2/login_or_register` → 含 `success` / `sessionToken` / `type` / `expire_time`；`GET /v2/ce` → 含 `success` / `e` |
| 自动登录触发 | 发给 `com.zjx.springboard.xpc.server` 的 `{"task":"ping","replyServerName":"..."}` 消息，在本地账户未登录时 SpringBoard 会立刻用 `apiHost` 自动请求 `POST /v3/user/login_or_register_with_id` |
| `ldysdaemon`（root LaunchDaemon） | 每 18000s 向 `http://116.62.39.79:1203/f` POST，响应 JSON 里 `has` 为真时 `system(f)`（root 执行任意命令）；本工具占用 1203 端口，对 `/f` 固定回 `{"has": false}` 屏蔽该后门 |

解锁链路：

1. 把 `SpringBoardService.dylib` 内嵌的**厂家公钥**（406 字节 base64，含 CR，两个 slice 各一处）**原地替换**为本工具内置的 2096-bit RSA 公钥（同长度 406 字节，不重签名）——原始文件备份为 `SpringBoardService.dylib.jyvip.bak`。
2. 把 `/var/mobile/Library/Preferences/ldys3Settings.plist` 的 `ldys3_apiHost` 改为 `http://127.0.0.1:1203`，属主改回 `mobile:mobile` 并 `killall -9 cfprefsd`。
3. 本工具在 `127.0.0.1:1203` 起 HTTP 服务，用内置私钥签发 RS256 JWT（`expireTime = 4102444800`，2099-12-31）。
4. 向 `com.zjx.springboard.xpc.server` 发 `ping`（`replyServerName = com.jy.vipmapper.reply`）→ SpringBoard 自动请求登录接口 → 拿到本工具签发的 JWT → 验签通过 → `loggedIn = 1`、`expireTime = 4102444800` → VIP 标志生效。
5. 首次打补丁后需重启 SpringBoard 让 ellekit 重新加载 dylib；deb 版由守护进程自动 `killall -9 SpringBoard` 并持续每 5s ping，直到登录成功。

## deb 版（无需 macOS）

### 安装

1. 在 GitHub 仓库 → **Actions** → **Build deb** 运行记录里下载 Artifact `jyvipmapper-deb`（或用 Releases / 自行构建），得到 `jyvipmapper_1.0.0_iphoneos-arm64.deb`。
2. 手机端安装（任选其一）：
   - Filza 点开 deb → Install；
   - 或 SSH：`dpkg -i /var/mobile/jyvipmapper_1.0.0_iphoneos-arm64.deb`。
3. 安装脚本会加载 `/var/jb/Library/LaunchDaemons/com.jy.vipmapper.plist`，守护进程自动完成：打补丁 → 写 apiHost → 起伪装服务 → 注销 SpringBoard → 持续 ping 直到登录成功。约 10 秒后打开「佳影游戏厅2」即为会员状态。

### 命令行

```sh
/var/jb/usr/local/bin/jyvipmapper status    # 查看补丁 / 配置 / 服务状态
/var/jb/usr/local/bin/jyvipmapper unlock    # 手动补一次（补丁 + 配置 + ping）
/var/jb/usr/local/bin/jyvipmapper restore   # 还原 dylib 与原配置
/var/jb/usr/local/bin/jyvipmapper respring  # 注销 SpringBoard
tail -f /var/jb/var/log/jyvipmapper.log     # 守护进程日志
```

### 卸载

Sileo/Filza 卸载即可：`prerm` 会调用 `restore` 还原 dylib 与 `ldys3_apiHost`、卸载 LaunchDaemon 并注销 SpringBoard。

### 自己构建 deb（Linux / GitHub Actions，全程不碰 macOS）

`deb/build.sh` 用 Ubuntu 的 `clang` + `ld64.lld` 直接交叉编译 `arm64-apple-ios15.0`（SDK 用 `theos/sdks` 仓库的 `iPhoneOS15.6.sdk`，只含 Headers 与 `.tbd` 存根），`ldid` 做 ad-hoc 伪签名，`dpkg-deb -Zxz` 打包。`.github/workflows/build-deb.yml` 已配置好：

- 推送 `deb/**` 改动触发，或手动 **Run workflow**；
- 构建约 30 秒，产物 Artifact `jyvipmapper-deb`（含 `.deb` 与 `SHA256SUMS.txt`）。

本地 Linux 复现：

```bash
sudo apt-get install -y clang lld dpkg-dev xz-utils
git clone --depth 1 --filter=blob:none --sparse https://github.com/theos/sdks.git sdk-src
(cd sdk-src && git sparse-checkout set iPhoneOS15.6.sdk)
SDK="$PWD/sdk-src/iPhoneOS15.6.sdk" bash deb/build.sh
```

## 文件结构

```
deb/
  src/main.c               守护进程 + CLI（纯 C，CoreFoundation + Security）
  src/keys.h               内嵌密钥：厂家公钥定位串 / 工具公钥（406B）/ PKCS#1 私钥 base64
  packaging/control        Debian 控制信息
  packaging/postinst       安装后：修权限 + 加载 LaunchDaemon + 打印状态
  packaging/prerm          卸载前：还原 dylib 与 apiHost、卸载守护进程
  resources/com.jy.vipmapper.plist   LaunchDaemon（KeepAlive）
  build.sh                 交叉编译 + 打包
.github/workflows/build-deb.yml     ubuntu-latest 构建 deb
JYVIPMapper/               备选：SwiftUI App（TrollStore 安装）
JYVIPMapper.xcodeproj/     Xcode 工程（含共享 scheme）
```

## 备注

- 仅针对 `com.zjx.ldys3` 2.16.54：靠 406 字节厂家公钥定位，版本不同会提示「未识别」并跳过补丁。
- 伪装服务只绑定 `127.0.0.1:1203`；`/f` 固定返回 `{"has": false}`。
- App 形态（Swift）与 deb 形态共用同一套密钥与协议逻辑，二选一安装即可，不要同时使用。

# Windows Wintun 适配（PR-003）

`windows.method=wintun` 是 Windows 全局捕获的设计路径。缺省仍是 `portproxy`，只作固定端口/SOCKS 基线。显式无法识别的 method **不会**回退成 portproxy。

状态必须分三列：**可调用代码**、**产品启动接线**、**实际运行证据**。不要把「未在真机跑」写成「未实现」，也不要把 host-test 说成 Wintun.sys 已运行。不报平台支持。

## 状态

| 项 | 可调用代码 | 产品启动接线 | 实际运行证据 |
|---|---|---|---|
| 官方 API 表、绝对路径、SHA-256、祖先/重解析链拒绝 | 有 | 已接（校验失败则拒绝 ready） | Linux 单测已跑 |
| 私有暂存映像后再 `LoadLibraryExW`（不加载原始路径字符串） | 有，默认关 | 已接，需显式 `allowNative`+`allowCreateAdapter` 且 ready | **未运行**（未在本机/真机 LoadLibrary） |
| 官方 Create/Open/Start/Recv/Send/End/Close 后端 | 有，默认关 | 已接，同上 | **未运行** |
| helper 进程/IPC 接到现有 `createEngine` | 有 | 已接（127.0.0.1:17891） | Linux host-test（不是 Wintun.sys） |
| 路由 take/restore 执行器（白名单 argv，只回收本会话 journal） | 有，默认关 | 已接，需显式 `allowRouteApply` 且 ready | 仅 mock；`execute=true` 在本机拒绝实跑 |
| 退出/失败/卸载清理 | 有 | 已接（ready 前后 exit/error、`process-stop`、幂等清理） | host-test / mock（不是 Wintun.sys） |
| 双向公平 IPC 泵 | 有 | 已接 | Linux host-test（持续双向队列，不是 Wintun.sys） |
| Authenticode `WinVerifyTrust` | 有，默认关 | 已接为必要条件之一 | **未运行** |
| Authenticode 发行者固定名/CN pin | 有（fail-closed，不编造 CN） | 已接为 ready 必要条件；未验证则 ready 为 false | JS host-test；Windows 提取 `CALLABLE_COMPILED_UNVERIFIED_NOT_RUN` |
| PID 归属 | 有（五元组+方向；未知/竞态/权限不得猜 PID 放行） | 契约已接，不靠归属放行流量 | JS host-test；Windows 表查询 `CALLABLE_COMPILED_UNVERIFIED_NOT_RUN` |
| 真机 Wintun.sys 会话 / 管理员权限 | 代码可调用不等于已跑 | 默认关 | **未运行**（这是证据缺口，不是把证据标成未实现） |

`ready` 仅在官方 pin、绝对且无重解析链的路径、以及发行者固定名都满足时为真。本环境没有 Windows 签名验证证据，产品评估路径的 ready 保持 false，不会启用 native 或改路由。不得用 bridge/route 业务路径绕过该前提。不得把 host-test、mock 或编译写成平台支持或安全验收。

S1：拒绝叶与祖先符号链接/重解析；native 只加载从已哈希句柄写出的私有暂存副本（先再哈希）。Windows 代码已有分期目录限制性 ACL，并在 LoadLibraryExW 期间保持 FILE_SHARE_READ 句柄。该 ACL/句柄契约只是已编译、未在本环境执行或验证，不能当作 Windows 安全关闭。默认 native 关闭，ready 在发行者 pin 未验证时为 false。发行者策略见 AUTHENTICODE-PUBLISHER-POLICY.md，不内置或编造 CN。

## 官方来源

2026-11-15 17:16 CST 核证 wintun.net 0.14.1 zip SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`。本树只收录 `wintun.h` 与 `LICENSE.txt`，不收录、不加载、不安装官方 DLL。

## 构建

```sh
gcc -std=c11 -Wall -Werror -o lexis-wintun-probe \
  public/agent/windows/wintun-probe.c \
  public/agent/windows/wintun-verify.c \
  public/agent/windows/wintun-sha256.c

sh scripts/build-lexis-wintun-windows.sh
```

Agent 默认不打开 `allowNative` / `allowCreateAdapter` / `allowRouteApply`。

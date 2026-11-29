# User SSHD（QNAP 多用户 SSH 套件）

QTS 自带的 SSH 服务只允许管理员登录。User SSHD 是一个独立的 SSH / SFTP 服务（默认端口 **2222**），
让**普通 NAS 用户**也能用公钥登录。管理员在 QTS 里打开本应用，决定哪些用户可以登录、各自是完整
Shell 还是仅 SFTP，并直接在页面里为他们添加或删除公钥。

它不修改、也不依赖 QTS 自带的 sshd，两者可以同时运行。

## 功能

- 按用户开启/关闭 SSH 登录；未开启的用户一律拒绝
- 两种权限：**完整 Shell**（终端、远程命令、SFTP/scp/rsync）或 **仅 SFTP**
- 在页面里粘贴公钥（可一次多行），显示类型与 SHA256 指纹，逐个删除
- 会话以该用户自己的 UID/GID/附属组、家目录和 Shell 运行，权限与 File Station 一致
- 改动即时生效，不用重启：删除公钥、关闭用户或改权限会**立即断开**相关在线会话；改端口会热切换监听
- 在线会话列表，可手动断开
- 可选：TCP 端口转发（`ssh -L`，VS Code Remote-SSH 需要）、接受用户自己的 `~/.ssh/authorized_keys`、登录写入 QTS 系统日志
- QTS 中已停用（或已过期）的账户无法登录
- 只接受公钥认证，不接受密码

## 权限模型

- **只有 QTS 管理员能用管理页面。** 每个 API 请求都会把浏览器的 QTS 会话（`NAS_SID`）交给本机
  `authLogin.cgi` 校验，并要求 `isAdmin=1`。App Center 的“可见性”只影响图标显示，后端校验不依赖它。
- 所有 API 请求必须带自定义请求头 `X-UserSSHD: 1`，其他网站无法借管理员的 Cookie 发起请求（CSRF）。
- 默认没有任何用户可以登录。
- 守护进程以 root 运行（需要切换到各用户身份），会话进程在启动前降权到目标用户。
- 不提供远程端口转发和 Unix socket 转发（后者会让用户以 root 身份访问 `docker.sock` 之类的套接字）。
- 公钥行中的选项（`from=`、`command=` 等）和 SSH 证书会被拒绝，而不是静默忽略，避免误以为有限制。
  RSA 公钥至少 2048 位。

## 安装

1. 下载与 NAS 架构对应的包：`x86_64`（Intel/AMD）、`arm_64`（ARM 64 位）、`arm-x41`（Annapurna Alpine ARMv7）。
2. 包未签名：App Center → 设置 → 勾选“允许安装没有有效数字签名的应用程序”。
3. App Center → “手动安装” → 选择 `.qpkg`。
4. 从 QTS 主菜单打开 **User SSHD**，在“用户”页开启用户并添加公钥。
5. 如启用了 QuFirewall，放行 TCP 2222（或你设置的端口）。

客户端连接：

```
ssh -p 2222 alice@<NAS 地址>
sftp -P 2222 alice@<NAS 地址>
```

首次连接时可将客户端显示的指纹与“设置”页里的主机密钥指纹比对。

## 文件位置

```
<安装目录>/bin/usersshd           单一二进制：守护进程、CGI 后端、内置 sftp-server
<安装目录>/web/                    管理页面，链接到 /home/httpd/cgi-bin/qpkg/UserSSHD
<安装目录>/data/config.json        设置、用户与公钥（0600）
<安装目录>/data/hostkeys/          主机密钥（首次启动生成）
<安装目录>/data/logs/usersshd.log  服务日志（2 MB 轮转）
```

`data/` 不在安装包内，升级会保留；卸载会一并删除。

## 构建

需要 Go 1.26+，不需要 QDK 或 Docker（使用自带的 Go 打包器）。

```powershell
.\scripts\build.ps1                    # 三个架构
.\scripts\build.ps1 -Archs x86_64      # 只构建一个
```

Linux/macOS：`./scripts/build.sh [arch...]`。产物在 `build/UserSSHD_<版本>_<架构>.qpkg`，版本号取自 `VERSION`。

部署到测试 NAS（需要该 NAS 上的免密 sudo）：

```powershell
.\scripts\deploy.ps1 -NasHost hf-qts -Arch x86_64
```

### 自动构建与发布

GitHub Actions（`.github/workflows/build.yml`）：

- 每次推送到 `main` 或提交 PR：检查格式、`go vet`、带竞态检测的测试，并在 QEMU 下跑 arm64 / armv7 测试；
  然后构建三个 `.qpkg`，可在该次运行的 Artifacts（`UserSSHD-qpkg`）中下载。
- 推送 `v*` 标签：额外创建 GitHub Release，附上三个安装包和 `SHA256SUMS`。标签必须与 `VERSION` 一致，
  带 `-` 的标签（如 `v0.2.0-rc1`）发布为预发布版本。

发布新版本：

```powershell
# 1. 修改 VERSION（例如 0.2.0）并提交、推送
git tag v0.2.0
git push origin v0.2.0
```

### 本地开发

`.claude/launch.json` 里的 `usersshd-devweb` 会在本机跑一个开发用守护进程（端口 2222）和不鉴权的管理页面
（http://127.0.0.1:8090），使用 `scripts/devdata/` 里的假账户。Windows 上只能验证认证与界面，会话需要 Linux。

```
usersshd serve  --root DIR             守护进程
usersshd cgi    --root DIR             处理一次 Web API 请求（由 api.cgi 调用）
usersshd ctl    --root DIR status      查看运行状态（reload 重新加载配置）
usersshd sftp-server                   内置 SFTP（系统没有 /usr/libexec/sftp-server 时使用）
usersshd devweb --root DIR --web web   本地开发用页面，无鉴权，不要在 NAS 上使用
```

## 已知限制

- 只支持公钥登录，不支持密码 / 键盘交互认证。
- 不支持 SSH agent 转发、X11 转发、远程端口转发。
- 重启服务（或升级）会断开所有在线会话；日常的用户、公钥、端口修改都不需要重启。
- 域账户（AD/LDAP）需要通过“添加其他账户”手动添加，依赖系统的 `getent`/`id` 解析，未在域环境中测试。
- `arm_64` 与 `arm-x41` 包只做了交叉编译，尚未在真机上测试。

## 许可

MIT。`packaging/qinstall.sh` 是 QNAP QDK 的安装脚本模板（GPL-2.0），按 QDK 的方式原样打入安装包；
`tools/qpkg-pack` 改编自 beszel-qnap。

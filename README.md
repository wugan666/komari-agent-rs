# komari-agent-rs

Komari 的 Rust 版 Agent，只支持 Linux。和 Go 版 [komari-agent](https://github.com/wugan666/komari-agent) 用同一套 v2 协议、同样的参数，功能一致，内存占用更小。

| | Rust 版 | Go 版 |
| --- | --- | --- |
| 常驻内存 | 约 4–6 MB | 约 12–17 MB |
| 程序体积 | 1.8–2.2 MB（静态 musl） | 约 8.5 MB |
| 指标上报、基础信息、Ping（ICMP/TCP/HTTP） | ✅ | ✅ |
| 远程终端（会话保留与重连、Shell 集成）、远程命令、文件管理与分块传输 | ✅ | ✅ |
| 三网回程（走远程命令） | ✅ | ✅ |
| 终端里的 tmux 指令（手机客户端的 tmux 可视化面板） | ✅（0.2.2 起） | ✅（2.0.10 起） |
| 终端里启动的 tmux、nohup 任务不随被控端重启或升级结束（systemd 下每个终端一个独立 scope） | ✅（0.2.3 起） | ✅（2.0.11 起） |
| GPU、ZFS、btrfs 配额、磁盘总量覆盖、月度流量重置、自定义 DNS、cgroup CPU | ✅ | ✅ |
| 面板「升级 Agent」、从面板下载更新 | ✅（0.2.0 起） | ✅ |
| 平台 | Linux amd64 / arm64 / 386 / arm / riscv64 / loong64 | Linux、Windows、macOS、FreeBSD |

## 安装

面板「一键部署指令」里勾选「Rust 版 Agent」即可。手动安装时在 Go 版的安装命令末尾加 `--install-variant rust`：

```sh
wget -qO- https://面板地址/download/agent/install.sh | \
  sudo KOMARI_DL_BASE=https://面板地址/download/agent bash -s -- \
  -e https://面板地址 -t 节点TOKEN --install-variant rust
```

安装脚本、服务名、安装目录与 Go 版相同，所以两者可以直接互换：去掉 `--install-variant rust` 再执行一次就换回 Go 版。和 Go 版一样，首次以 root 运行时会把命令行里的 token 移到仅 root 可读的 `agent-secrets.json`。

## 参数

命令行参数、`AGENT_*` 环境变量和 `--config` JSON 键名都与 Go 版一致，未知参数会被忽略。`komari-agent-rs --help` 列出全部参数；`list-disk`、`check-mem` 两个诊断子命令也与 Go 版相同。

`--month-rotate` 的流量记录写在工作目录的 `net_static.json`，格式与 Go 版相同，两者互换后历史数据可以继续用。收到 SIGINT/SIGTERM 时会先保存再退出。

## 更新

上报给面板的版本号形如 `rs-0.2.0`。

- 面板是 https 且没有 `--disable-web-ssh` 时，从面板的 `/download/agent` 取 `VERSION-rs` 和程序；否则从本仓库的 GitHub Release 取。都会校验 SHA-256。
- 每 6 小时自动检查一次，只在当前 x.y 版本线内升级；`--disable-auto-update` 可关闭。
- 面板的「升级 Agent」会下发 `agent.switchVersion`，可以跨版本线升级或回退。
- 替换程序后以退出码 42 退出，由 systemd/OpenRC 拉起新版本。

## 构建

```sh
cargo zigbuild --release --target x86_64-unknown-linux-musl   # amd64
# aarch64-unknown-linux-musl  i686-unknown-linux-musl  arm-unknown-linux-musleabihf
# riscv64gc-unknown-linux-musl  loongarch64-unknown-linux-musl
```

发布由 Komari 主控的 `tools/release.sh` 统一完成：同时构建 Go 版与 Rust 版、放进主控的 `/download/agent`，并发布本仓库的 GitHub Release。

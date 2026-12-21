# komari-agent-rs

Komari 的 Rust 精简版 Agent，只支持 Linux。和 Go 版 [komari-agent](https://github.com/wugan666/komari-agent) 用同一套 v2 协议，适合小内存机器。

| | Rust 精简版 | Go 完整版 |
| --- | --- | --- |
| 常驻内存 | 约 4 MB | 约 12–17 MB |
| 程序体积 | 1.6–2.1 MB（静态 musl） | 约 8.5 MB |
| 指标上报、基础信息、Ping（ICMP/TCP/HTTP） | ✅ | ✅ |
| 远程终端、远程命令、文件管理 | ❌（面板发来时直接回复不支持） | ✅ |
| 三网回程（依赖远程命令） | ❌ | ✅ |
| GPU、ZFS、月度流量重置、自定义 DNS、cgroup CPU | ❌（参数会被接受并忽略） | ✅ |
| 平台 | Linux amd64 / arm64 / 386 / arm / riscv64 / loong64 | Linux、Windows、macOS、FreeBSD |

## 安装

面板「一键部署指令」里勾选「Rust 精简版 Agent」即可。手动安装时在 Go 版的安装命令末尾加 `--install-variant rust`：

```sh
wget -qO- https://面板地址/download/agent/install.sh | \
  sudo KOMARI_DL_BASE=https://面板地址/download/agent bash -s -- \
  -e https://面板地址 -t 节点TOKEN --install-variant rust
```

安装脚本、服务名、安装目录与 Go 版相同，所以两者可以直接互换：去掉 `--install-variant rust` 再执行一次就换回 Go 版。和 Go 版一样，首次以 root 运行时会把命令行里的 token 移到仅 root 可读的 `agent-secrets.json`。

## 参数

命令行参数、`AGENT_*` 环境变量和 `--config` JSON 键名都与 Go 版一致，未知参数会被忽略。`komari-agent-rs --help` 列出全部参数。

## 更新

每 6 小时检查一次本仓库的 GitHub Release，校验 SHA-256 后原地替换并以退出码 42 交给 systemd/OpenRC 重启；`--disable-auto-update` 可关闭。精简版不接受面板远程控制，所以面板也不能替换它的程序（不从面板下载更新，面板的「升级 Agent」按钮对它不生效）。上报给面板的版本号形如 `rs-0.1.0`。

## 构建

```sh
cargo zigbuild --release --target x86_64-unknown-linux-musl   # amd64
# aarch64-unknown-linux-musl  i686-unknown-linux-musl  arm-unknown-linux-musleabihf
# riscv64gc-unknown-linux-musl  loongarch64-unknown-linux-musl
```

发布由 Komari 主控的 `tools/release.sh` 统一完成：同时构建 Go 版与 Rust 版、放进主控的 `/download/agent`，并发布本仓库的 GitHub Release。

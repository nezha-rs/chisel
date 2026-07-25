# chisel-rs

client一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/nezha-rs/chisel/main/install-chisel-client.sh -o /tmp/install-chisel-client.sh && chmod +x /tmp/install-chisel-client.sh && HOST='你的服务域名' SERVER_PORT='你的服务端口' AUTH='账号:密码' REVERSE_PORT='random' CHISEL_SCHEME='http' TG_BOT_TOKEN='你的tgbot的token' TG_CHAT_ID='你的id' sh /tmp/install-chisel-client.sh --assume-defaults
```


`chisel-rs` 是一个用 Rust 重构的 Chisel 实现：通过 HTTP/WebSocket 承载 SSH 连接，在 SSH 通道里转发 TCP、UDP 和 SOCKS5 流量。它提供两个独立二进制：

- `chisel-server`：服务端入口，负责监听公网端口、认证客户端、创建正向/反向转发监听。
- `chisel-client`：客户端入口，连接服务端并按 remote 规则建立转发。

这个仓库适合直接发布到 GitHub：源码、必要的 vendored SSH 依赖、CI、示例配置和通用部署脚本都已经整理好；`target/`、`dist/`、本地 VPS 排障脚本、私有 IP/密码等内容不应进入仓库。

## 当前能力

- TCP 正向转发：本地监听端口，通过服务端访问目标地址。
- TCP 反向转发：服务端监听端口，通过客户端访问客户端侧网络。
- UDP 正向和反向转发。
- SOCKS5 转发，包含 TCP CONNECT 和 UDP ASSOCIATE。
- 反向 SOCKS：常用于让公网 VPS 暴露一个 SOCKS5 入口，流量从客户端所在网络出站。
- HTTP/WebSocket 传输，`wss://` TLS 传输。
- 账号密码认证、JSON `authfile` 访问控制和热重载。
- 服务端静态 TLS、客户端自定义 CA、双向 TLS，以及服务端 ACME/Let's Encrypt 模式。
- 可裁剪客户端 feature，支持体积敏感的 `client-minimal` 构建。

## 目录结构

```text
.
├── Cargo.toml                 # Rust crate 配置、feature 和二进制入口
├── Cargo.lock                 # 锁定依赖版本，应用仓库建议提交
├── LICENSE                    # 主项目 MIT License
├── README.md                  # 中文使用文档
├── docs/
│   └── THIRD_PARTY.md         # vendored russh 说明
├── examples/
│   └── authfile.json          # authfile 示例
├── src/                       # chisel-rs 主实现
├── tools/
│   ├── build-linux-amd64.sh   # Linux amd64 通用构建脚本
│   └── install-systemd.sh     # systemd 安装模板
└── vendor/
    └── russh-chisel/          # 当前项目需要的本地 russh 依赖
```

## 环境要求

- Rust 1.85 或更高版本。
- Cargo。
- Linux/macOS/Windows 均可编译；生产部署建议 Linux。
- 如果需要交叉编译，请额外安装对应 target、linker 或 Zig/交叉工具链。

检查 Rust 版本：

```bash
rustc --version
cargo --version
```

## 快速开始

### 1. 启动服务端

开发测试时可以直接运行：

```bash
cargo run --bin chisel-server --no-default-features --features server -- \
  --host 0.0.0.0 \
  --port 8080 \
  --reverse \
  --socks5 \
  --auth admin:change-me \
  --key fixed-server-seed
```

参数含义：

- `--host 0.0.0.0`：监听所有网卡。
- `--port 8080`：监听端口。
- `--reverse`：允许客户端创建反向转发。
- `--socks5`：允许普通 SOCKS5 转发。
- `--auth admin:change-me`：启用账号密码认证。
- `--key fixed-server-seed`：使用稳定种子生成服务端 SSH 主机密钥，方便客户端使用 `--fingerprint` 固定指纹。

### 2. 启动客户端反向 SOCKS

在客户端机器运行：

```bash
cargo run --bin chisel-client --no-default-features --features client-full -- \
  --auth admin:change-me \
  http://SERVER_IP:8080 \
  R:0.0.0.0:1080:socks
```

这条规则会让服务端监听 `0.0.0.0:1080`，外部用户连到服务端的 `1080` 后，SOCKS5 流量从客户端所在网络出站。

测试：

```bash
curl --socks5-hostname SERVER_IP:1080 https://ifconfig.me
```

输出的公网 IP 应该是客户端所在网络的出口 IP，而不是服务端 IP。

## 构建

### 构建服务端

```bash
cargo build --release --bin chisel-server --no-default-features --features server
```

产物位置：

```text
target/release/chisel-server
```

Windows 上为：

```text
target/release/chisel-server.exe
```

### 构建完整客户端

完整客户端包含本地监听、stdio、代理、自定义 header、fingerprint、UDP 和 TLS/WSS：

```bash
cargo build --release --bin chisel-client --no-default-features --features client-full
```

### 构建最小客户端

最小客户端面向体积敏感部署，保留反向 TCP 和反向 SOCKS UDP，适合这类场景：

```text
http://SERVER:PORT R:0.0.0.0:1080:socks
```

构建命令：

```bash
cargo build --release --bin chisel-client --no-default-features --features client-minimal
```

注意：`client-minimal` 不包含本地监听、stdio、代理、自定义 header、fingerprint 验证和 TLS/WSS。如果你需要 `wss://`、`--proxy`、`--fingerprint` 或普通正向转发，请使用 `client-full`。

### 使用体积优化 profile

```bash
cargo build --profile release-size --bin chisel-client --no-default-features --features client-minimal
```

### 使用脚本构建 Linux amd64

```bash
chmod +x tools/build-linux-amd64.sh
tools/build-linux-amd64.sh
```

产物会复制到 `dist/`。`dist/` 被 `.gitignore` 忽略，适合本地打包发布。

## Feature 说明

| Feature | 用途 |
| --- | --- |
| `server` | 构建 `chisel-server`。 |
| `client` | 客户端基础能力。 |
| `client-minimal` | 最小反向 SOCKS 客户端，包含 `client-reverse-tcp` 和 `client-reverse-socks-udp`。 |
| `client-full` | 完整客户端功能集合。 |
| `client-fingerprint` | 支持 `--fingerprint` 验证服务端 SSH 主机指纹。 |
| `client-headers` | 支持 `--header` 和 `--hostname`。 |
| `client-listen` | 支持正向本地 TCP/UDP/SOCKS 监听。 |
| `client-proxy` | 支持通过 HTTP 或 SOCKS5 代理连接服务端。 |
| `client-reverse-tcp` | 支持反向 TCP。 |
| `client-stdio` | 支持 `stdio` remote。 |
| `client-udp` | 支持 UDP 转发。 |
| `client-tls` | 支持 `wss://`、自定义 CA 和客户端证书。 |

## 命令行参数

### chisel-server

```bash
chisel-server [OPTIONS]
```

常用参数：

| 参数 | 说明 |
| --- | --- |
| `--host <HOST>` | 监听地址，默认读取 `HOST` 环境变量，否则为 `0.0.0.0`。 |
| `-p, --port <PORT>` | 监听端口，默认读取 `PORT` 环境变量，否则为 `8080`。 |
| `--reverse` | 允许客户端申请反向监听。 |
| `--socks5` | 允许客户端使用正向 SOCKS remote。 |
| `--auth <USER:PASS>` | 启用单用户认证，也可用 `AUTH` 环境变量。 |
| `--authfile <PATH>` | 从 JSON 文件加载多用户和访问控制，也可用 `AUTH_FILE`。 |
| `--key <SEED>` | 使用固定 seed 派生服务端 SSH 主机密钥，也可用 `KEY` 或 `CHISEL_KEY`。 |
| `--keyfile <PATH>` | 从 key 文件读取服务端 SSH 主机密钥，也可用 `KEY_FILE` 或 `CHISEL_KEY_FILE`。 |
| `--keygen <PATH>` | 生成 chisel key 文件后退出，可配合 `--key <SEED>`。 |
| `--proxy <URL>` | 未匹配 chisel 协议时代理到后端，别名 `--backend`。 |
| `--tls-cert <PATH>` | 静态 TLS 证书。 |
| `--tls-key <PATH>` | 静态 TLS 私钥。 |
| `--tls-ca <PATH>` | 启用客户端证书认证，指定客户端 CA 文件或目录。 |
| `--tls-domain <DOMAIN>` | 启用 ACME/Let's Encrypt 自动证书，可重复指定。 |
| `--keepalive <DURATION>` | SSH keepalive 间隔，默认 `25s`。 |
| `--pid` | 写入 `chisel.pid`。 |
| `-v` | 保留兼容参数。 |

查看完整帮助：

```bash
chisel-server --help
```

### chisel-client

```bash
chisel-client [OPTIONS] <SERVER> [REMOTES]...
```

常用参数：

| 参数 | 说明 |
| --- | --- |
| `<SERVER>` | 服务端 URL，例如 `http://1.2.3.4:8080` 或 `wss://example.com`。 |
| `[REMOTES]...` | 一个或多个 remote 规则。 |
| `--auth <USER:PASS>` | 登录服务端，也可用 `AUTH` 环境变量。 |
| `--fingerprint <VALUE>` | 验证服务端 SSH 主机指纹，需要 `client-fingerprint`。 |
| `--keepalive <DURATION>` | keepalive 间隔，默认 `25s`。 |
| `--max-retry-count <N>` | 首次连接阶段最大重试次数，默认 `-1` 表示无限重试。 |
| `--max-retry-interval <DURATION>` | 重连退避最大间隔，小于 `1s` 时按 `5m` 处理。 |
| `--proxy <URL>` | 通过代理连接服务端，需要 `client-proxy`。支持 HTTP 和 SOCKS5。 |
| `--header <NAME: VALUE>` | 添加自定义 HTTP header，需要 `client-headers`。 |
| `--hostname <HOST>` | 覆盖 WebSocket 请求 Host header，需要 `client-headers`。 |
| `--sni <NAME>` | 覆盖 TLS SNI，需要 `client-tls`。 |
| `--tls-ca <PATH>` | 使用自定义服务端 CA，需要 `client-tls`。 |
| `--tls-skip-verify` | 跳过 TLS 证书校验，需要 `client-tls`。 |
| `--tls-cert <PATH>` | 客户端证书，需要 `client-tls`。 |
| `--tls-key <PATH>` | 客户端私钥，需要 `client-tls`。 |
| `--pid` | 写入 `chisel.pid`。 |
| `-v` | 保留兼容参数。 |

查看帮助：

```bash
chisel-client --help
```

## Remote 规则详解

Remote 是客户端最后的转发规则参数。基本形式：

```text
[LOCAL_HOST:]LOCAL_PORT:REMOTE_HOST:REMOTE_PORT
```

未指定 `LOCAL_HOST` 时，正向 TCP/UDP 默认监听 `0.0.0.0`。未指定 `REMOTE_HOST` 时，目标默认是 `127.0.0.1`。

### 正向 TCP

```bash
chisel-client http://SERVER:8080 9000:127.0.0.1:80
```

客户端监听 `0.0.0.0:9000`，连接会穿过隧道到服务端侧的 `127.0.0.1:80`。

指定本地监听地址：

```bash
chisel-client http://SERVER:8080 127.0.0.1:9000:127.0.0.1:80
```

### 反向 TCP

服务端必须启用 `--reverse`：

```bash
chisel-server --port 8080 --reverse --auth admin:change-me
```

客户端：

```bash
chisel-client --auth admin:change-me http://SERVER:8080 R:0.0.0.0:9000:127.0.0.1:22
```

服务端监听 `0.0.0.0:9000`，访问该端口会转发到客户端侧的 `127.0.0.1:22`。

### 正向 SOCKS5

服务端必须启用 `--socks5`：

```bash
chisel-server --port 8080 --socks5 --auth admin:change-me
```

客户端：

```bash
chisel-client --auth admin:change-me http://SERVER:8080 127.0.0.1:1080:socks
```

客户端监听 `127.0.0.1:1080`，SOCKS5 流量从服务端侧出站。

### 反向 SOCKS5

服务端必须启用 `--reverse`：

```bash
chisel-server --port 8080 --reverse --auth admin:change-me
```

客户端：

```bash
chisel-client --auth admin:change-me http://SERVER:8080 R:0.0.0.0:1080:socks
```

服务端监听 `0.0.0.0:1080`，SOCKS5 流量从客户端侧出站。这也是 `client-minimal` 的主要目标场景。

### UDP 转发

UDP 使用 `/udp` 后缀：

```bash
chisel-client http://SERVER:8080 5353:8.8.8.8:53/udp
```

反向 UDP：

```bash
chisel-client http://SERVER:8080 R:0.0.0.0:5353:127.0.0.1:53/udp
```

SOCKS5 UDP ASSOCIATE 在完整客户端和最小反向 SOCKS 客户端中可用，但调用方程序也必须正确支持 SOCKS5 UDP。

### stdio

完整客户端支持 stdio remote：

```bash
chisel-client http://SERVER:8080 stdio:127.0.0.1:22
```

限制：

- `stdio` 不能反向使用。
- 单次运行只能配置一个 stdio remote。
- `stdio` 不能和监听型 remote 混用。

### IPv6 写法

主机包含冒号时需要使用方括号：

```bash
chisel-client http://[2001:db8::1]:8080 9000:[2001:db8::2]:80
```

## 认证和访问控制

### 单用户认证

服务端：

```bash
chisel-server --port 8080 --auth admin:change-me
```

客户端：

```bash
chisel-client --auth admin:change-me http://SERVER:8080 R:0.0.0.0:1080:socks
```

也可以使用环境变量：

```bash
export AUTH='admin:change-me'
```

### 多用户 authfile

`authfile` 是 JSON 对象，key 为 `user:pass`，value 为允许访问的地址正则列表：

```json
{
  "admin:change-me": ["*"],
  "web:web-pass": ["^127\\.0\\.0\\.1:80$", "^R:0\\.0\\.0\\.0:1080$"]
}
```

启动服务端：

```bash
chisel-server --port 8080 --reverse --socks5 --authfile examples/authfile.json
```

说明：

- `*` 或空字符串表示允许全部。
- 正则匹配的是用户申请的目标地址。
- 正向访问通常类似 `127.0.0.1:80`。
- 反向访问通常类似 `R:0.0.0.0:1080`。
- 文件修改后服务端会自动热重载，默认每 500ms 检查一次修改时间。

安全建议：

- 不要在公开仓库提交真实账号密码。
- 生产环境优先使用 `authfile`，并按用户限制可访问端口。
- 反向 SOCKS 暴露到公网时务必启用认证和防火墙。

## 主机密钥和 fingerprint

服务端如果没有 `--key` 或 `--keyfile`，每次启动都会生成新的临时 SSH 主机密钥。这样客户端使用 `--fingerprint` 时，服务端重启后会校验失败。

推荐生成稳定 keyfile：

```bash
chisel-server --key my-stable-seed --keygen /opt/chisel/server.key
```

之后启动：

```bash
chisel-server --port 8080 --reverse --auth admin:change-me --keyfile /opt/chisel/server.key
```

客户端固定 fingerprint：

```bash
chisel-client --fingerprint <FINGERPRINT> --auth admin:change-me http://SERVER:8080 R:0.0.0.0:1080:socks
```

`--fingerprint` 需要构建时启用 `client-fingerprint`，`client-full` 已包含该能力。

## TLS 和 WSS

### 静态证书

服务端：

```bash
chisel-server \
  --host 0.0.0.0 \
  --port 443 \
  --reverse \
  --auth admin:change-me \
  --tls-cert /etc/chisel/server.crt \
  --tls-key /etc/chisel/server.key
```

客户端：

```bash
chisel-client --auth admin:change-me wss://example.com R:0.0.0.0:1080:socks
```

自签证书可指定 CA：

```bash
chisel-client --tls-ca /etc/chisel/ca.crt --auth admin:change-me wss://example.com R:0.0.0.0:1080:socks
```

测试环境临时跳过证书校验：

```bash
chisel-client --tls-skip-verify --auth admin:change-me wss://example.com R:0.0.0.0:1080:socks
```

生产环境不建议使用 `--tls-skip-verify`。

### 双向 TLS

服务端指定客户端 CA：

```bash
chisel-server \
  --port 443 \
  --reverse \
  --auth admin:change-me \
  --tls-cert /etc/chisel/server.crt \
  --tls-key /etc/chisel/server.key \
  --tls-ca /etc/chisel/client-ca.crt
```

客户端提供证书和私钥：

```bash
chisel-client \
  --tls-cert /etc/chisel/client.crt \
  --tls-key /etc/chisel/client.key \
  --auth admin:change-me \
  wss://example.com \
  R:0.0.0.0:1080:socks
```

### ACME/Let's Encrypt

服务端可以用 `--tls-domain` 自动申请证书：

```bash
CHISEL_LE_EMAIL=admin@example.com \
chisel-server --port 443 --reverse --auth admin:change-me --tls-domain example.com
```

相关环境变量：

- `CHISEL_LE_EMAIL`：ACME 联系邮箱，会转成 `mailto:`。
- `CHISEL_ACME_CONTACT`：自定义 contact，多个值用逗号分隔。
- `CHISEL_LE_CACHE` 或 `CHISEL_ACME_CACHE`：证书缓存目录。设为 `-` 表示不缓存。
- `CHISEL_ACME_STAGING=1`：使用 Let's Encrypt staging 环境，适合测试。

限制：

- `--tls-domain` 不能和 `--tls-cert/--tls-key` 混用。
- `--tls-domain` 不能和 `--tls-ca` 客户端证书认证混用。
- ACME 通常要求公网 443 可达，并且域名解析正确。

## 代理和反向代理

### 客户端通过代理连接服务端

完整客户端支持 `--proxy`：

```bash
chisel-client \
  --proxy http://127.0.0.1:7890 \
  --auth admin:change-me \
  http://SERVER:8080 \
  R:0.0.0.0:1080:socks
```

SOCKS5 代理：

```bash
chisel-client --proxy socks5h://127.0.0.1:1080 http://SERVER:8080 R:0.0.0.0:1080:socks
```

### 服务端后端代理

`chisel-server --proxy <URL>` 可在请求不是 chisel WebSocket 协议时转发到后端服务，适合和普通 Web 服务共用入口。

```bash
chisel-server --port 8080 --reverse --proxy http://127.0.0.1:3000
```

## systemd 部署

构建好二进制后，复制到服务器，例如：

```bash
scp target/release/chisel-server root@SERVER:/root/
```

安装服务：

```bash
sudo tools/install-systemd.sh server /root/chisel-server
```

脚本会创建：

- `/opt/chisel/chisel-server`
- `/etc/default/chisel-server`
- `/etc/systemd/system/chisel-server.service`

第一次安装后请编辑环境文件：

```bash
sudo editor /etc/default/chisel-server
```

示例服务端：

```bash
CHISEL_ARGS="--host 0.0.0.0 --port 8080 --reverse --socks5 --auth admin:change-me --keyfile /opt/chisel/server.key"
```

客户端安装：

```bash
sudo tools/install-systemd.sh client /root/chisel-client
sudo editor /etc/default/chisel-client
```

示例客户端：

```bash
CHISEL_ARGS="--auth admin:change-me --keepalive 25s --max-retry-interval 5s http://SERVER:8080 R:0.0.0.0:1080:socks"
```

常用管理命令：

```bash
sudo systemctl status chisel-server
sudo systemctl restart chisel-server
sudo journalctl -u chisel-server -f
```

## 调优环境变量

以下环境变量可用于性能和稳定性调优：

| 环境变量 | 默认/示例 | 说明 |
| --- | --- | --- |
| `CHISEL_TCP_NODELAY` | `1` | 启用低延迟 TCP。设为 `0/false/no/off` 可关闭。 |
| `CHISEL_SSH_WINDOW_SIZE` | `8388608` | SSH channel window size。 |
| `CHISEL_SSH_MAX_PACKET_SIZE` | `65535` | SSH 单包上限。 |
| `CHISEL_SSH_CHANNEL_BUFFER_SIZE` | `512` | SSH channel buffer。 |
| `CHISEL_SSH_EVENT_BUFFER_SIZE` | `64` | 服务端事件队列大小。 |
| `CHISEL_SSH_REKEY_WRITE_LIMIT` | `1073741824` | SSH 写入 rekey 阈值。 |
| `CHISEL_SSH_REKEY_TIME_LIMIT` | `3600s` | SSH 定时 rekey 阈值。 |
| `CHISEL_WS_BUFF_SIZE` | `0` | WebSocket read/write buffer size；`0` 使用默认值。 |
| `CHISEL_UDP_TIMEOUT` | `30s` | UDP flow 空闲超时。 |
| `CHISEL_UDP_MAX_SIZE` | `65535` | UDP buffer 最大尺寸。 |
| `CHISEL_CONNECT_TIMEOUT` | `10s` | 客户端 TCP/TLS/SSH 连接阶段超时。 |
| `CHISEL_WS_TIMEOUT` | `10s` | WebSocket 握手超时。 |
| `CHISEL_CONFIG_TIMEOUT` | `10s` | 客户端发送配置请求超时。 |
| `CHISEL_SSH_TIMEOUT` | `10s` | SSH 连接总超时。 |
| `CHISEL_BACKEND_TLS_CA` | path | 服务端代理 HTTPS 后端时使用的 CA。 |

时长格式支持 `ns`、`us`、`ms`、`s`、`m`、`h`，例如 `500ms`、`5s`、`2m`。

## 常见场景

### 暴露内网 SSH 到公网 VPS

服务端：

```bash
chisel-server --port 8080 --reverse --auth admin:change-me --key fixed-server-seed
```

客户端：

```bash
chisel-client --auth admin:change-me http://VPS_IP:8080 R:0.0.0.0:2222:127.0.0.1:22
```

连接：

```bash
ssh -p 2222 user@VPS_IP
```

### 公网 VPS 提供反向 SOCKS

服务端：

```bash
chisel-server --port 8080 --reverse --auth admin:change-me --key fixed-server-seed
```

客户端：

```bash
chisel-client --auth admin:change-me --keepalive 5s --max-retry-interval 5s http://VPS_IP:8080 R:0.0.0.0:1080:socks
```

测试：

```bash
curl --socks5-hostname VPS_IP:1080 https://ifconfig.me
```

### 本地访问服务端内网 Web

服务端：

```bash
chisel-server --port 8080 --auth admin:change-me
```

客户端：

```bash
chisel-client --auth admin:change-me http://SERVER:8080 127.0.0.1:9000:127.0.0.1:80
```

访问：

```bash
curl http://127.0.0.1:9000
```

### DNS UDP 转发

```bash
chisel-client --auth admin:change-me http://SERVER:8080 127.0.0.1:5353:8.8.8.8:53/udp
```

测试：

```bash
dig @127.0.0.1 -p 5353 example.com
```

## 故障排查

### `Authentication failed`

- 检查服务端 `--auth` 或 `--authfile`。
- 检查客户端 `--auth` 或 `AUTH` 环境变量。
- 注意 `authfile` 的 key 必须是 `user:pass`。

### `server URL missing scheme`

服务端地址必须带 scheme：

```bash
http://SERVER:8080
wss://example.com
```

不要只写 `SERVER:8080`。

### `this chisel-client was built without ...`

当前客户端二进制裁剪掉了你正在使用的功能。解决方式：

- 需要 `wss://`：构建 `client-full` 或启用 `client-tls`。
- 需要正向监听：构建 `client-full` 或启用 `client-listen`。
- 需要 `--proxy`：构建 `client-full` 或启用 `client-proxy`。
- 需要 `--fingerprint`：构建 `client-full` 或启用 `client-fingerprint`。

### 反向 remote 被拒绝

服务端必须启用：

```bash
--reverse
```

并确认服务端对应端口没有被占用。

### 正向 SOCKS 被拒绝

服务端必须启用：

```bash
--socks5
```

### fingerprint 重启后不匹配

服务端未使用稳定 key。请使用 `--key` 或 `--keyfile`。

### TLS 证书校验失败

- 公网证书：确认域名和 SNI 正确。
- 自签证书：使用 `--tls-ca` 指定 CA。
- 临时测试：可用 `--tls-skip-verify`，生产环境不要这样做。

### UDP 不通

- 确认客户端构建启用了 `client-udp`。
- 确认防火墙放行 UDP 监听端口。
- SOCKS5 UDP 需要客户端程序支持 UDP ASSOCIATE。
- NAT 环境下 UDP 回包路径更敏感，可先用 TCP 场景确认隧道本身正常。

## 发布 GitHub 建议

首次发布：

```bash
git init
git add .
git commit -m "Initial chisel-rs release"
git branch -M main
git remote add origin git@github.com:YOUR_NAME/chisel-rs.git
git push -u origin main
```

建议发布前检查：

```bash
cargo fmt --all -- --check
cargo check --no-default-features --features server --bin chisel-server
cargo check --no-default-features --features client-full --bin chisel-client
cargo check --no-default-features --features client-minimal --bin chisel-client
```

不要提交：

- `target/`
- `dist/`
- 真实服务器 IP、密码、token、私钥
- 本地日志和临时测试文件

## 许可

主项目使用 MIT License，详见 `LICENSE`。

`vendor/russh-chisel/` 中的 vendored `russh` 代码来自上游 `russh`，许可为 Apache-2.0。详见 `docs/THIRD_PARTY.md`。

> [!WARNING]
> **本仓库已停止更新（已归档）。** 本项目仅作为历史记录保留，不再接受功能更新、缺陷修复或安全维护。
>
> **免责声明：** 本项目按“现状”提供，不作任何明示或暗示的担保；作者不对使用、复制、修改或分发本项目及其衍生内容所导致的任何直接或间接损失承担责任。使用者应自行评估风险，并遵守所在地法律法规。
>
> **This repository is no longer maintained and has been archived.** It is retained for historical reference only; no further features, bug fixes, or maintenance will be provided.
>
> **Disclaimer:** This project is provided “as is,” without warranty of any kind. The author is not liable for any direct or indirect damages arising from the use, copying, modification, or distribution of this project or its derivative contents. Users are responsible for assessing the risks and complying with applicable laws.

# openrung2vless

从 [OpenRung](https://github.com/openrung) broker 的 **Ed25519 签名节点目录**实时提取 VLESS+Reality 节点，生成 Clash.Meta（mihomo）配置文件或 `vless://` 分享链接。

- 节点数据**实时从上游获取**，不做任何硬编码
- 所有响应都经过固定公钥 Ed25519 验签 + 信封校验（channel / limit / not_after），拒绝篡改和重放
- 节点自动按「国旗 emoji + 国家/地区名」命名，同地区自动编号

## 使用流程（Windows，三步）

### 第一步：双击 `clash-saver.exe` 获取配置文件

从 [Releases](https://github.com/SakurakaiCat/openrung2vless/releases/latest) 下载 `clash-saver.exe`，双击运行。它会自动从 OpenRung broker 实时拉取节点、验签，并把新的 `clash.yaml` 保存到桌面，弹窗提示完成后即可。

![桌面上生成的 clash.yaml](docs/clash-yaml.webp)

### 第二步：在 Clash 系客户端中选择文件导入

打开 FlClash（或其他 Clash 系客户端），进入 **添加配置**，选择 **文件**，然后选中桌面上的 `clash.yaml`。

![FlClash 添加配置](docs/add-config.png)

### 第三步：享受

选中刚导入的配置，在 PROXY 分组里挑选节点即可。

## 命令行工具

`openrung2vless` 是跨平台命令行版本，功能相同，适合脚本调用：

```
openrung2vless [-broker URL] [-limit N] [-file PATH] [-format clash|vless] [-include-expired]
```

| 参数 | 说明 |
|---|---|
| `-broker` | broker 地址；留空则自动竞速内置的三个 HTTPS front |
| `-limit` | 向 broker 请求的候选节点数（默认 10） |
| `-file` | 从本地 JSON 文件读取节点（`-` 为 stdin），跳过网络请求 |
| `-format` | `clash` 输出 mihomo YAML 配置（默认）；`vless` 输出 `vless://` 分享链接 |
| `-include-expired` | 包含已过期的节点 |

示例：

```bash
# 输出 Clash 配置到文件
openrung2vless > clash.yaml

# 输出 vless:// 分享链接
openrung2vless -format vless

# 从本地 JSON 读取
openrung2vless -file relays.json
```

## clash-saver 工作原理

`clash-saver.exe`（单文件 C++ / WinAPI，静态链接，约 400KB）：

1. 依次尝试三个 broker HTTPS front（Cloudflare → CloudFront → Azure）
2. `GET /api/v1/relays?limit=10`，解析 `X-OpenRung-Relays-Signature: ed25519;<key_id>;<base64>` 响应头
3. 用内置的两个生产固定公钥对**响应体原始字节**做 Ed25519 验签
4. 校验签名信封：`channel == "api"`、`limit` 回显、`not_after` 新鲜度（5 分钟时钟容差）
5. 过滤出可用的 VLESS+Reality 节点后渲染为 Clash.Meta YAML 写入桌面


## 从源码构建

Go 工具（需要 Go 1.25+）：

```bash
go build -trimpath -ldflags="-s -w" -o openrung2vless .
```

clash-saver（需要 MinGW-w64）：

```bash
x86_64-w64-mingw32-g++ -std=c++17 -O2 -s -mwindows -municode \
    -static -static-libgcc -static-libstdc++ \
    -o clash-saver.exe clash-saver/clash-saver.cpp \
    clash-saver/ed25519/fe.c clash-saver/ed25519/ge.c \
    clash-saver/ed25519/sc.c clash-saver/ed25519/sha512.c \
    clash-saver/ed25519/verify.c \
    -lole32 -lshell32 -luuid -lwinhttp -lcrypt32
```

## 免责声明

本项目仅用于从 OpenRung broker 提取个人可用的代理节点信息，请遵守当地法律法规。节点由 OpenRung 网络提供，可用性不作任何保证。

## License

GPL-3.0-or-later

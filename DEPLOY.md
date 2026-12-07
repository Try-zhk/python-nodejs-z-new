# 部署与使用

只上传两个文件就能跑起来。第一次启动会自动下载其余部分，并改名成看起来像随镜像发布的库文件。

---

## 一、需要上传什么

从本仓库的 `launcher/` 目录拿两个文件：

| 文件 | 大小 | 作用 |
|---|---|---|
| `app.py` | 约 24 KB | 启动器 |
| `requirements.txt` | 约 400 B | 两个依赖：`zstandard`、`cryptography` |

放到启动目录（翼龙面板通常是 `/home/container`）。**别的都不用传。**

`requirements.txt` 里的 `cryptography` 不是可选项：密钥文件是 AES-256-GCM 密封的，Python 标准库没有 AES，少了它启动器解不开密钥。

---

## 二、启动命令

```
if [ -f requirements.txt ]; then pip install --disable-pip-version-check -U --prefix .local -r requirements.txt; fi && exec python3 -u app.py
```

面板启动命令改不了也不要紧，只要最终执行的是 `python3 app.py` 即可。

监听端口取面板分配的值，依次读 `PORT` / `SERVER_PORT` / `P_SERVER_PORT`，都没有就用 3000。

---

## 三、第一次启动会做什么

约 24 MB 下载，视网络 1～3 分钟：

1. 下载 `default.c7`（147 字节，密封的容器密钥），存成 `.c7`
2. 下载 `cache-<arch>.bin`（约 7.5 MB），改名成 `libjpeg.so.8.2.2`
3. 下载 `fetch-<arch>.bin`（约 17 MB），改名成 `libpng16.so.16.40.0`
4. 两个文件的 mtime 回拨到 2025 年 3 月

之后每次启动都用本地副本，不再联网。

启动完成后目录长这样：

```
/home/container/
├── app.py                    启动器
├── requirements.txt
├── libjpeg.so.8.2.2          密封的核心，file 认不出
├── libpng16.so.16.40.0       密封的隧道模块
├── .c7                       密封的密钥
├── access.log                nginx 格式访问日志
└── .local/state/
    ├── .c1  TLS 证书         密封
    ├── .c2  TLS 私钥         密封
    ├── .c3  DNS 缓存         引擎自己的库，无凭据
    ├── .c4  实例 UUID        密封
    └── .c5  reality 密钥对   密封
```

磁盘上没有明文私钥，也没有 `cache-x86.bin` 这类说明性文件名。

---

## 四、拿订阅

```
http://<服务器IP>:<面板端口>/zhkarc
```

返回 base64 节点列表，直接导入客户端。

- 隧道关闭时是 2 个节点：`REALITY` 和 `HY2`
- 隧道开启时多一个 `VMESS`
- 节点标题是 `地区-协议`，例如 `US-REALITY`

如果构建时填了 `sub_token`，地址后面要加 `?token=<值>`。

---

## 五、隧道

**默认关闭。** 关闭时出站只连你自己的服务器地址，不连任何第三方。

设置写在 `app.py` 开头这一段，改完重新上传即可：

```python
TUNNEL_ENABLE = ""        # "1" = 临时隧道
TUNNEL_SECRET = ""        # 固定隧道的 token
PUBLIC_HOST   = ""        # 固定隧道的域名
OFFLINE_MODE  = ""        # "true" = 强制关闭
```

### 临时隧道

```python
TUNNEL_ENABLE = "1"
```

走 Cloudflare 公共配额，**每次重启域名会变**，客户端要重新导入订阅。频繁重建会返回 429。

### 固定隧道（长期使用建议这个）

先在 Cloudflare Zero Trust → Networks → Tunnels 建一个 Cloudflared 隧道：

- Public Hostname 的 Service 填 `Type: HTTP`，`URL: 127.0.0.1:<主端口>`
- 注意是主端口，不是 vmess 的循环端口

然后：

```python
TUNNEL_SECRET = "eyJhIjoi..."
PUBLIC_HOST   = "你的域名.com"
```

### 优先级

```
OFFLINE_MODE=true      强制关闭（最高）
TUNNEL_ENABLE=1/0      显式开 / 关
TUNNEL_SECRET 非空      开启
PUBLIC_HOST   非空      开启
都没有                  关闭
```

环境变量优先于文件里的常量，所以面板里设同名变量也能覆盖。

### 为什么可以写在文件里

启动约 5 秒后 `app.py` 会被重写成一份静态文件服务器，写进去的 token 在磁盘上只存在那几秒。代价是重启后 `app.py` 已经是静态站，服务起不来，需要重新上传。

---

## 六、排错

| 现象 | 原因与处理 |
|---|---|
| 日志出现 `cryptography is not installed` | `pip install -r requirements.txt` 没跑成功，手动装一次 |
| 日志出现 `container key unavailable` | 密钥下载失败，检查出站网络 |
| 日志出现 `no library source configured` | 模块下载地址为空，检查是否误设了 `MODULE_URL` |
| 订阅里只有 2 个节点 | 正常，隧道默认关闭 |
| 订阅里没有 `vmess://` | 隧道没起来，看 `DEBUG_LOG=1` 时的 `mode=` 值 |
| 重启后服务不在了 | `app.py` 已被替换成静态站，重新上传即可 |
| 端口连不上 | 确认面板分配的端口已放行 |

需要详细日志时加环境变量 `DEBUG_LOG=1`。默认只输出两行启动信息，其余全部静默。

---

## 七、自己构建

推送到 `main` 会触发构建，或在 Actions 页面手动运行 `Build runtime`。

构建产物发布到 Release `latest`，同时同步到分发仓库，启动器只认分发仓库的地址。

手动构建时表单里的 `enable_argo` 只影响那一批产物：勾选会把 `TUNNEL_ENABLE=1` 同时写进核心和密钥文件，两边都能读到。

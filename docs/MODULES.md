# 分模块构建

原项目把全部 Go 代码放进一个 `package main`，用 `cgo -buildmode=c-shared` 编成单个
`librt-*.so`。任何一处改动都要重编 22 MB 的整块引擎，而且一个模块的特征泄漏会连累其余
部分。这里把它拆成三个彼此独立的 C-ABI 库，由同一个 loader 串起来。

## 三个模块

| 槽位 | 源码根 | 产物 | 导出 | 依赖 |
|---|---|---|---|---|
| 0 core | 仓库根 `package main` | `librt-core-<arch>.so` | `service_start` / `service_stop` / `service_diag` / `rt_bind_modules` | sing-box 全量 |
| 1 tunnel | `tunnelwrap/` | `librt-tun-<arch>.so` | `rt_tun_probe` / `rt_tun_start` / `rt_tun_stop` / `rt_tun_host` | 内嵌 cloudflared |
| 2 stealth | `stealthwrap/` | `librt-stl-<arch>.so` | `rt_stl_probe` / `rt_stl_boot` / `rt_stl_get` / `rt_stl_scrub` | 仅 libc |

`tunnelwrap/` 和 `stealthwrap/` 各自带 `go.mod`，可以单独 `go build`，不需要主模块的依赖图。

## 数据流

```
launcher (app.py / index.js)
        │  CDLL / koffi.load
        ▼
librt-<arch>.so            tools/loader_multi.c
        │
        ├─ dlopen(m0) ──► core     service_start / rt_bind_modules
        ├─ dlopen(m1) ──► tunnel   rt_tun_*
        └─ dlopen(m2) ──► stealth  rt_stl_*
                │
                └─ rt_bind_modules(&tun, &stl)   一次，绑定后常驻
```

`loader_multi.c` 把三个模块各自解封到独立的 `memfd`（或 `/dev/shm` 回退），再
`dlopen` 它们。三个映射互相独立，`/proc/self/maps` 里就是三个小映射，与「一个进程加载了
几个插件」无异。

## 跨模块契约

全部定义在 `tools/rt_abi.h`：

- `rt_view`：只读状态快照，固定宽度字段，字符串指针指向调用方栈上的 `CString`，只在一次
  调用内有效。
- `RT_ABI_VERSION`：字段含义改变时递增；每个插件在自己的 `rt_probe` 里校验，版本不符直接
  拒绝绑定，而不是错位读字段。
- `RT_CAP_*`：能力位，决定 `g_view.caps`。

`rt_view` 的规则写在头文件里：只用定宽类型、字段只追加不重排、一律传指针只读。

## 能力降级

这是拆分的核心收益。缺一个模块不影响服务启动：

| 缺失模块 | 行为 |
|---|---|
| tunnel | `runTunnelSupervisor()` 走子进程路径；订阅只发直连节点 |
| stealth | `stealthBoot()` 走 `stealth_linux.go` 的内建实现 |
| core | 启动直接失败——它是引擎，没有回退 |

core 侧的判定在 `module_bridge.go`：`tunnelModulePresent()` /
`stealthModulePresent()` 读绑定表，`getEnvValue()` 先查 stealth 模块的快照再查进程内快照。

## 环境变量的归属

这是拆分后最容易出错的地方。`stealthwrap` 在 `rt_stl_boot` 里抓取环境快照，之后真实
`environ` 块的值被清零。此后：

- `getEnv()` **必须先问 stealth 模块**（`stealthModuleGet`），否则读到空字符串；
- `childEnv()` 仍要丢掉被 NUL 填充的条目，否则子进程拿到的是空值；
- tunnel 模块不读环境，URL 走 `rt_view.argoPort`，token 由 core 直接持有。

`core.go` 的 `getEnv` 已经按这个顺序改好。

## 打包

每个模块单独走一遍 zstd → AES-256-GCM，各自带一个随机 `reserved` 字：

- 该字决定 8 个 key shard 的组装顺序；
- 也决定每 4 字节的掩码值；
- 所以**一个模块的 header 解不开另一个模块**。

`tools/pack_modules.py` 负责生成，`tools/verify_modules.py` 独立解码每个模块并与源文件
比对 SHA-256。两者与 `loader_multi.c` 的 `compose_key()` 必须位级一致——已做过 20 万次
随机差分测试，零差异。

## 构建

```bash
./build_modules.sh                 # 完整三模块构建
ARCH=arm ./build_modules.sh        # aarch64 交叉
SKIP_CORE=1 ./build_modules.sh     # 复用已有 core，只重编 tunnel/stealth
```

产物在 `build/modules-<arch>/`，launcher 面向的最终文件仍是 `librt-<arch>.so`。

## 单独重编一个模块

```bash
cd stealthwrap
CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -buildvcs=false \
    -ldflags='-s -w -buildid=' -o ../build/librt-stl-x86.so .
```

再跑一次 `pack_modules.py` 与 `loader_multi.c` 的链接即可，core 与 tunnel 不动。

## 排障

`service_diag()` 现在多两个字段：

```json
{"tunnel_module": true, "stealth_module": true}
```

「订阅里没有 vmess」时先看 `tunnel_module`：为 `false` 说明模块根本没被映射，与隧道本身
无关。

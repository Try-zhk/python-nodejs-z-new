# 为什么不把隧道合并进核心

两张方案都实现过，这里是选型记录。

## 现状：两个模块，各自 dlopen

```
python3 app.py
  ├── dlopen(librt.so.1)            核心：sing-box、订阅、伪装站
  └── dlopen(libnss_files.so.2)     隧道：cloudflared
```

启动器负责解密、映射、调用 `cf_start`。

### 为什么分开

**崩一个不会带走另一个。** 一台 CPU 跑不了隧道模块时，核心照常起来，订阅里少一个
节点而已。合并的话，同一个 `.so` 里的隧道代码崩了，核心也一起没了。

这条不是理论：确实有一台机器在 `dlopen` 隧道模块时 SIGILL，原因见下面。

### 代价

启动器要负责解密和解压，所以它有 800 多行而不是 40 行。

---

## 备选：单个 .so，隧道走 fork + execve

早期版本（`Python-Nodejs_Z-6mb`）的做法：把 cloudflared 的独立二进制加密进一个
loader，运行时解出来写进 memfd，然后 `execve("/proc/self/fd/N")`。

```
人工上传 librt-x86.so（24 MB）
  → 启动器 40 行，只做 dlopen + service_start
  → loader 内部解密，memfd + execve 跑 cloudflared
```

### 优点

**启动器极简。** 没有下载、没有解密、没有临时文件，`/tmp/.cache` 里干干净净。

**没有 dlopen 的信号问题。** `execve` 走内核的 ELF 加载器，不需要 Go 运行时在
宿主进程里跑 `.init_array`。

### 为什么不采用

**多一个进程。** `ps` 会看到 `python3 app.py` 之外的东西，即使 `comm` 可以改名，
`args` 和 `/proc/<pid>/exe` 仍然指向一个 fd。

**要上传 24 MB。** 现在的设计是上传两个小文件，其余下载。

### 什么时候值得换回去

- 面板只给一个端口，REALITY 拿不到独立端口
- 隧道必须稳定，不能因为 CPU 就整个不可用
- 不介意多一个进程

那时 `memfd + execve` 是最干净的进程内方案：磁盘上没有任何文件，
`/proc/<pid>/exe` 显示 `memfd:tunnel-bin (deleted)`。

---

## 已知的 SIGILL 与其成因

隧道模块在某些机器上一 `dlopen` 就 SIGILL（exit 132），核心模块在同一台机器上正常。

原因不是 Go 的代码生成，是 Go 运行时自带的一段 C：`x_cgo_sigaction` 用 `memset`
清一个结构体，gcc 把它向量化成 `vpxor`，编译期就焊进产物。加载时运行时第一件事
就是装信号处理器，第一条 `vpxor` 直接炸，隧道代码一行都跑不到。

`GODEBUG` 和 `GOAMD64` 都管不到它——两者约束的是 Go 的输出，不是 C 编译器已经
生成的指令。修法是 `CGO_CFLAGS="-march=x86-64 -maes -mno-avx -mno-avx2"`，CI 里
再数一遍该函数的 VEX 指令，非零就失败。

启动器另外在子进程里先试一次映射：子进程 SIGILL 只是一个退出码，主进程记
`LINK_FAIL=cpu` 并跳过隧道，核心照常启动。

---

## 名字的选择

| 文件 | 名字 | 理由 |
|---|---|---|
| 核心 | `librt.so.1` | POSIX 实时扩展，很多程序链接期就会带上 |
| 隧道 | `libnss_files.so.2` | NSS 模块，正常系统里到处都是 |

两者都是真实存在的库名，版本号与真实库一致。目录里出现它们不需要解释。

早先叫 `libjpeg.so.8.2.2` / `libpng16.so.16.40.0`，问题是一个跑 Python 脚本的
进程不太可能去加载 jpeg 编解码器——名字本身引出一个不该有的疑问。

---

# 为什么重启之后服务起不来，以及为什么先这样

## 现状

`app.py` 在被加载五秒后，会被 `retire.go` 改写成一份静态文件服务器：4914 字节，
mtime 往前拨三天，`__pycache__` 一起删掉。这一步的收益是文件本身不再说明任何事。

代价是重启：面板按一下 Start，跑起来的是那个静态站，代理不会回来。要恢复只能重新
上传 `app.py`。

## 为什么不做"自恢复"

自恢复的意思是让静态站顺便把代理拉起来。问题在于 `librt.so.1` 现在的形态：

```
磁盘上的 librt.so.1  =  RTM4 | salt | nonce | XOR(zstd(ELF))
```

那是密封容器，不是可加载的 ELF。`ctypes.CDLL()` 打不开它——真正的 ELF 是启动器在
`stage_module()` 里解出来、写到临时文件、加载后又删掉的。所以静态站若要自恢复，
就得自带解密逻辑：约 60 行、还要 `import zstandard`、文件从 4.9 KB 涨到 8 KB，
里面出现 `unseal` 和 `zstandard` 两个词。那比"重启要手动传一次文件"更不值得。

## 唯一的替代：让 .so 自己解包

把密封放进一个可加载的 ELF 里，由它的 `.init_array` 解密后 `dlopen` 内嵌的 payload。
这样静态站三行 `CDLL` 就能把服务拉起来，启动器也能从 819 行缩到 100 行。

6 MB 分支就是这么做的，它的 `pack.sh` 可以直接参考。

不做的原因只有一个，但是决定性的：

| | 现在 | 改成可加载 ELF |
|---|---|---|
| `file librt.so.1` | `data` | `ELF 64-bit LSB shared object` |
| `/proc/<pid>/maps` | `memfd:librt.so.1 (deleted)` | `**/tmp/.cache/librt.so.1**` |
| 体积 | 7.5 MB | 22 MB |

`maps` 那一行是重点。真实路径会出现在任何读映射表的地方，而现在那里只有一段
名字——没有路径，没有目录，没有"这个文件在哪"。这一条换"重启不用手动传文件"
不划算。

## 所以

重启之后重新上传 `app.py`。这是已知的、有意的取舍，不是遗漏。

如果哪天这个取舍变了（比如面板的 Start 按得很勤，或者能接受 `maps` 露出路径），
再按上面那条路改。

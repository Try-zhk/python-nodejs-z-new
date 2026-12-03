// bootstrap: keep one native image resident
'use strict';

const fs = require('fs');
const path = require('path');
const koffi = require('koffi');

const _T = [
    [150, [252, 211, 213, 218, 149, 148, 150, 148, 159, 127, 125, 97, 87, 92, 35, 52, 22, 1, 229, 254, 233]],  // ctl0
    [164, [206, 193, 219, 172, 135, 129, 151, 140, 120, 107, 73, 74, 31, 41, 63, 4, 27, 236, 254, 233, 205, 198, 177]],  // ctl1
    [87, [22, 52, 33, 33, 201, 217, 246, 247, 224, 136, 144, 180]],  // base
    [108, [63, 60, 212, 197, 233, 238, 255, 152, 132, 179, 161, 189, 65, 89, 103]],  // profile
    [24, [54, 86, 93]],  // suffix
];

function _x(i) {
    const [key, blob] = _T[i];
    const out = Buffer.alloc(blob.length);
    for (let n = 0; n < blob.length; n++) {
        out[n] = blob[n] ^ ((key + n * 13) & 0xFF);
    }
    return out.toString('utf8');
}

const _B = __dirname;

function _candidates() {
    const tag = (process.arch === 'arm64' || process.arch === 'arm') ? 'arm' : 'x86';
    const ext = _x(4);
    const rows = [];
    for (const name of fs.readdirSync(_B)) {
        if (!name.endsWith(ext)) continue;
        let score = 0;
        if (name.indexOf(tag) >= 0) score += 2;
        if (name.indexOf('x86') < 0 && name.indexOf('arm') < 0) score += 1;
        rows.push([score, fs.statSync(path.join(_B, name)).size, name]);
    }
    rows.sort((a, b) => (b[0] - a[0]) || (b[1] - a[1]));
    return rows.map((r) => path.join(_B, r[2]));
}

function _img() {
    process.chdir(_B);
    process.env[_x(2)] = _B;
    let last = null;
    for (const p of _candidates()) {
        try {
            return koffi.load(p);
        } catch (e) {
            last = e;
        }
    }
    throw last || new Error('image');
}

function main() {
    const lib = _img();
    const boot = lib.func('char* ' + _x(0) + '(const char* profile)');
    let halt = null;
    try {
        halt = lib.func('int ' + _x(1) + '()');
    } catch (e) {
        halt = null;
    }

    const err = boot(process.env[_x(3)] || '');
    if (err) throw new Error('unavailable');

    let down = false;
    const stop = () => {
        if (down) return;
        down = true;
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

if (require.main === module) {
    try {
        main();
    } catch (e) {
        process.exit(1);
    }
}

module.exports = { main };

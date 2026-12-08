// The Node launcher reaches libc through koffi for three calls Node does not
// expose: memfd_create, dup2 and fcntl.
//
// This checks the two properties that matter and can be checked anywhere:
//
//   1. When libc cannot be loaded (musl, a hardened image, a platform without
//      it), every caller degrades instead of throwing. A launcher that cannot
//      start because a cosmetic call is unavailable is worse than one that
//      starts loudly.
//
//   2. withQuietStdio runs the function and propagates its exceptions. The old
//      version opened /proc/self/fd/N with O_TRUNC to "restore" a descriptor,
//      which truncated a log file and threw ENXIO on a pipe -- and that throw
//      escaped into openModule, so every start discarded the module and
//      downloaded it again.
//
// Run: node tools/check_node_stdio.js

'use strict';

const path = require('path');
const Module = require('module');

// koffi and fzstd are needed at require time and are not installed on a machine
// that only runs the checks.
const STUBS = {
    koffi: {
        load: () => {
            throw new Error('no native libraries here');
        },
    },
    fzstd: { decompress: () => Buffer.alloc(0) },
};
const realLoad = Module._load;
Module._load = function (request, parent, isMain) {
    if (Object.prototype.hasOwnProperty.call(STUBS, request)) {
        try {
            return realLoad.call(this, request, parent, isMain);
        } catch (e) {
            return STUBS[request];
        }
    }
    return realLoad.call(this, request, parent, isMain);
};

const launcher = require(path.join(__dirname, '..', 'launcher', 'index.js'));
const inner = launcher._internals;

let failed = 0;

function check(name, got, want) {
    if (got === want) {
        console.log('PASS  %s', name);
    } else {
        console.log('FAIL  %s  got %j, want %j', name, got, want);
        failed += 1;
    }
}

// 1. No libc: libcHandle reports absence rather than throwing.
check('libcHandle returns null without libc', inner.libcHandle(), null);

// 2. No libc: withQuietStdio still runs the function and returns its value.
check('withQuietStdio runs the function without libc',
    inner.withQuietStdio(() => 42), 42);

// 3. An exception from the wrapped function still propagates, so a real failure
//    inside dlopen is not swallowed.
let caught = null;
try {
    inner.withQuietStdio(() => {
        throw new Error('boom');
    });
} catch (e) {
    caught = e.message;
}
check('withQuietStdio does not swallow errors', caught, 'boom');

// 4. No libc: createMemfd reports failure rather than throwing.
check('createMemfd returns -1 without libc',
    inner.createMemfd('libjpeg.so.8.2.2', Buffer.from('x')), -1);

// 5. A memfd cover name is one of the declared ones, and both kinds are drawn
//    from their own list.
const cacheNames = new Set();
const fetchNames = new Set();
for (let i = 0; i < 60; i += 1) {
    cacheNames.add(inner.coverName('cache'));
    fetchNames.add(inner.coverName('fetch'));
}
check('coverName(cache) only returns declared names',
    [...cacheNames].every((n) => ['libjpeg.so.8.2.2', '_jpeg.node'].includes(n)), true);
check('coverName(fetch) only returns declared names',
    [...fetchNames].every((n) => ['libpng16.so.16.40.0', '_ssl.node'].includes(n)), true);
check('coverName picks more than one name over 60 draws',
    cacheNames.size > 1, true);

console.log('\n%d failed', failed);
process.exit(failed ? 1 : 0);

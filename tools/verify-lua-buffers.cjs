#!/usr/bin/env node
'use strict';

// tools/verify-lua-buffers.cjs — Byte-for-byte verification harness comparing
// reference Node.js builders (ipc.cjs, domain.cjs, seed-rop-chain.cjs,
// signed-cache-plan.cjs, lower-window.cjs, start-hen.cjs / bootstrap.mjs)
// against our Lua 5.1 modules in lua/.

const assert = require('node:assert/strict');
const {isUtf8} = require('node:buffer');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const LUA_DIR = path.join(ROOT, 'lua');

function resolveRefEngine() {
  const candidates = [
    process.env.REF_ENGINE,
    path.resolve(ROOT, 'ns2jb-main', 'ns2jb-main', 'engine'),
    path.resolve(ROOT, '..', 'seedsow-fs-kaihen', 'ns2jb-main', 'ns2jb-main', 'engine'),
  ].filter(Boolean);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'shared', 'ipc.cjs'))) return dir;
  }
  return null;
}

function resolveLua51Bin() {
  const candidates = [
    process.env.LUA_BIN,
    'lua5.1',
    'lua',
    '/opt/homebrew/bin/lua5.1',
    '/usr/local/bin/lua5.1',
    '/usr/bin/lua5.1',
    path.join(process.env.HOME || '', '.local', 'bin', 'lua5.1'),
  ].filter(Boolean);
  for (const bin of candidates) {
    try {
      const ver = execFileSync(bin, ['-e', 'print(_VERSION)'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']}).trim();
      if (ver === 'Lua 5.1') return bin;
    } catch { /* try next */ }
  }
  throw Error('Could not find a Lua 5.1 interpreter. Install lua5.1 or set LUA_BIN=/path/to/lua5.1');
}

// Inline fallback implementations of the 5 reference builders so this test suite
// runs identically whether inside seedsow-fs-kaihen or in a standalone clone.
const fallbackIpc = {
  descriptor({address, size, mode = 0}) {
    const a = BigInt(address), n = BigInt(size);
    if (a < 0n || a >= 1n << 39n || n < 0n || n >= 1n << 36n || ![0, 1, 3].includes(mode))
      throw Error('Invalid map-alias descriptor');
    const bytes = Buffer.alloc(12);
    bytes.writeUInt32LE(Number(n & 0xffffffffn));
    bytes.writeUInt32LE(Number(a & 0xffffffffn), 4);
    bytes.writeUInt32LE(Number(BigInt(mode) | (a >> 36n) << 2n |
      (n >> 32n) << 24n | ((a >> 32n) & 15n) << 28n), 8);
    return bytes;
  },
  pointerDescriptor({address, size, index = 0}) {
    const a = BigInt(address), n = BigInt(size), id = BigInt(index);
    if (a < 0n || a >= 1n << 42n || n < 0n || n > 0xffffn || id < 0n || id > 0x3fn)
      throw Error('Invalid pointer descriptor');
    const bytes = Buffer.alloc(8);
    bytes.writeUInt32LE(Number(id | (a >> 36n) << 6n | ((a >> 32n) & 15n) << 12n | n << 16n));
    bytes.writeUInt32LE(Number(a & 0xffffffffn), 4);
    return bytes;
  },
  receiveDescriptor({address, size}) {
    const a = BigInt(address), n = BigInt(size);
    if (a < 0n || a >= 1n << 48n || n < 0n || n > 0xffffn)
      throw Error('Invalid receive pointer descriptor');
    const bytes = Buffer.alloc(8);
    bytes.writeUInt32LE(Number(a & 0xffffffffn));
    bytes.writeUInt32LE(Number(((a >> 32n) & 0xffffn) | n << 16n), 4);
    return bytes;
  },
  packet(command, input = Buffer.alloc(0), {pid = false, copies = [], send = [], receive = [], pointers = {}} = {}) {
    const sendPointers = pointers.send ?? [];
    const receivePointers = pointers.receive ?? [];
    const unfixed = receivePointers.filter(buffer => !buffer.fixed);
    const special = pid || copies.length > 0;
    const numDataWords = Math.ceil((32 + input.length + 2 * unfixed.length) / 4);
    const recvMode = receivePointers.length ? 2 + receivePointers.length : 0;
    const bytes = Buffer.alloc(256);
    bytes.writeUInt32LE((4 | sendPointers.length << 16 | send.length << 20 | receive.length << 24) >>> 0);
    bytes.writeUInt32LE((numDataWords | recvMode << 10 | (special ? 0x80000000 : 0)) >>> 0, 4);
    let at = 8;
    if (special) {
      bytes.writeUInt32LE((pid ? 1 : 0) | copies.length << 1, at);
      at += 4;
      if (pid) at += 8;
      for (const handle of copies) { bytes.writeUInt32LE(handle >>> 0, at); at += 4; }
    }
    sendPointers.forEach((buffer, index) => {
      fallbackIpc.pointerDescriptor({...buffer, index}).copy(bytes, at); at += 8;
    });
    const dataWords = at;
    for (const buffer of [...send, ...receive]) { fallbackIpc.descriptor(buffer).copy(bytes, at); at += 12; }
    const header = (at + 15) & ~15;
    const recvList = dataWords + numDataWords * 4;
    const table = dataWords + 32 + input.length;
    unfixed.forEach((buffer, index) => {
      bytes.writeUInt16LE(Number(BigInt(buffer.size) & 0xffffn), table + 2 * index);
    });
    bytes.write('SFCI', header);
    bytes.writeUInt32LE(command, header + 8);
    input.copy(bytes, header + 16);
    receivePointers.forEach((buffer, index) => {
      fallbackIpc.receiveDescriptor(buffer).copy(bytes, recvList + 8 * index);
    });
    return bytes;
  },
  response(bytes) {
    const first = bytes.readUInt32LE(), second = bytes.readUInt32LE(4);
    let at = 8, pid = null;
    const copies = [], moves = [];
    if (second >>> 31) {
      const special = bytes.readUInt32LE(at); at += 4;
      if (special & 1) { pid = bytes.readBigUInt64LE(at); at += 8; }
      for (let i = 0; i < (special >>> 1 & 15); i++, at += 4) copies.push(bytes.readUInt32LE(at));
      for (let i = 0; i < (special >>> 5 & 15); i++, at += 4) moves.push(bytes.readUInt32LE(at));
    }
    at += (first >>> 16 & 15) * 8;
    at += ((first >>> 20 & 15) + (first >>> 24 & 15) + (first >>> 28 & 15)) * 12;
    at = (at + 15) & ~15;
    if (bytes.toString('ascii', at, at + 4) !== 'SFCO') throw Error('Missing SFCO reply');
    const result = bytes.readUInt32LE(at + 8);
    return {result, canonicalResult: result & 0x3fffff, copies, moves, pid, data: bytes.subarray(at + 16)};
  },
};

const fallbackDomain = {
  dataStart(bytes) {
    const first = bytes.readUInt32LE(), second = bytes.readUInt32LE(4);
    let at = 8;
    if (second >>> 31) {
      const special = bytes.readUInt32LE(at);
      at += 4 + (special & 1 ? 8 : 0) + 4 * ((special >>> 1 & 15) + (special >>> 5 & 15));
    }
    at += (first >>> 16 & 15) * 8 + ((first >>> 20 & 15) + (first >>> 24 & 15) + (first >>> 28 & 15)) * 12;
    return (at + 15) & ~15;
  },
  control(command, input = Buffer.alloc(0), context = 0) {
    const bytes = fallbackIpc.packet(command, input);
    bytes.writeUInt32LE(context ? 7 : 5);
    const at = fallbackDomain.dataStart(bytes);
    bytes.writeUInt32LE(context ? 1 : 0, at + 4);
    bytes.writeUInt32LE(context, at + 12);
    return bytes;
  },
  domain(objectId, command, input = Buffer.alloc(0), options = {}) {
    const {context = 0, ...buffers} = options;
    const bytes = fallbackIpc.packet(command, input, buffers);
    const at = fallbackDomain.dataStart(bytes);
    bytes.copy(bytes, at + 16, at, at + 16 + input.length);
    bytes.fill(0, at, at + 16);
    bytes[at] = 1;
    bytes.writeUInt16LE(16 + input.length, at + 2);
    bytes.writeUInt32LE(objectId, at + 4);
    bytes.writeUInt32LE(context, at + 12);
    bytes.writeUInt32LE(context ? 1 : 0, at + 20);
    bytes.writeUInt32LE((bytes.readUInt32LE() & 0xffff0000 | (context ? 6 : 4)) >>> 0);
    bytes.writeUInt32LE((bytes.readUInt32LE(4) + 4) >>> 0, 4);
    return bytes;
  },
  closeObject(objectId, context = 0) {
    const bytes = Buffer.alloc(256);
    bytes.writeUInt32LE(context ? 6 : 4);
    bytes.writeUInt32LE(8, 4);
    bytes[16] = 2;
    bytes.writeUInt32LE(objectId, 20);
    bytes.writeUInt32LE(context, 28);
    return bytes;
  },
};

const fallbackRop = {
  build(base, limit, calls, sdk, main) {
    const PAGE = 4096, SENTINEL = 0xfedcba9876543210n;
    const MEMCPY = 0x5224e0, PTHREAD_EXIT = 0x142410, VCALL8_RESTORE = 0x3d9e54;
    const G_CALL2 = 0xc27d8, G_STORE_X0_X19 = 0x173db4;
    const JMPBUF = 0x0000, STACK = 0x8000, V = 0x00, B = 0x50, S = 0x70, REGION = 0x90, JOB = 0x60;
    const align = value => Math.ceil(value / PAGE) * PAGE;
    const put = (frame, offset, value) => frame.writeBigUInt64LE(BigInt(value), offset);
    const jobs = [], logicalResultIndices = [];
    for (const call of calls) {
      const args = call.args || [], dynamic = [];
      args.forEach((arg, index) => {
        if (typeof arg === 'object' && arg) {
          if ('u32' in arg) dynamic.push({index, u32: arg.u32});
          else if ('result' in arg) dynamic.push({index, result: arg.result});
        }
      });
      const callJobIndex = jobs.length + dynamic.length;
      for (const entry of dynamic) {
        jobs.push({target: sdk + MEMCPY, args: [0, entry.u32 || 0, 4, 0],
          dynamic: {callJobIndex, index: entry.index, result: entry.result}});
      }
      jobs.push({target: call.function,
        args: [0, 1, 2, 3].map(i => typeof args[i] === 'object' ? 0 : (args[i] || 0))});
      logicalResultIndices.push(jobs.length - 1);
    }
    const count = jobs.length, chainStart = STACK, chainEnd = chainStart + count * REGION;
    const results = align(chainEnd), jobsBase = align(results + (count + 2) * 8);
    const size = align(jobsBase + count * JOB);
    for (const job of jobs) {
      if (!job.dynamic) continue;
      const {callJobIndex, index, result} = job.dynamic;
      const at = chainStart + callJobIndex * REGION, jt = jobsBase + callJobIndex * JOB;
      job.args[0] = base + (index < 2 ? jt + (index === 0 ? 0x50 : 0x38) : at + V + (index === 2 ? 0x10 : 0x18));
      if (result !== undefined) job.args[1] = base + results + logicalResultIndices[result] * 8;
    }
    const frame = Buffer.alloc(size);
    put(frame, JMPBUF + 0x00, base + jobsBase);
    put(frame, JMPBUF + 0x50, 0);
    put(frame, JMPBUF + 0x58, sdk + VCALL8_RESTORE);
    put(frame, JMPBUF + 0x68, base + chainStart);
    for (let i = 0; i < count; i++) {
      const job = jobs[i], at = chainStart + i * REGION, jt = jobsBase + i * JOB, result = results + i * 8;
      put(frame, at + V + 0x00, job.args[0]);
      put(frame, at + V + 0x08, job.args[1]);
      put(frame, at + V + 0x10, job.args[2]);
      put(frame, at + V + 0x18, job.args[3]);
      put(frame, at + V + 0x40, 0);
      put(frame, at + V + 0x48, main + G_CALL2);
      put(frame, at + B + 0x00, 0);
      put(frame, at + B + 0x08, main + G_STORE_X0_X19);
      put(frame, at + B + 0x10, SENTINEL);
      put(frame, at + B + 0x18, base + result);
      put(frame, at + S + 0x00, 0);
      put(frame, at + S + 0x08, i + 1 < count ? sdk + VCALL8_RESTORE : sdk + PTHREAD_EXIT);
      put(frame, at + S + 0x10, 0);
      put(frame, at + S + 0x18, i + 1 < count ? base + jobsBase + (i + 1) * JOB : 0);
      put(frame, jt + 0x38, job.args[1]);
      put(frame, jt + 0x48, job.target);
      put(frame, jt + 0x50, job.args[0]);
      put(frame, result, SENTINEL);
    }
    put(frame, results + count * 8, SENTINEL);
    put(frame, results + (count + 1) * 8, SENTINEL);
    const resultOffsets = jobs.map((_, index) => results + index * 8);
    const cancelJob = logicalResultIndices[Math.min(1, logicalResultIndices.length - 1)];
    const cancelCell = base + jobsBase + cancelJob * JOB + 0x48;
    return {frame, proof: {resultOffset: resultOffsets[count - 1], cancelCell}};
  },
};

const fallbackSignedCachePlan = (() => {
  const BLOCK = 0x4000, RANGE = 0x7e7e7e7e7e7e7e7en;
  const forbidden = b => b === 0 || b === 0x2f || b === 0x5c;
  function utf8Step([rem, lo, hi], b) {
    if (rem) return b < lo || b > hi ? null : rem > 1 ? [rem - 1, 0x80, 0xbf] : [0, 0, 0];
    if (b >= 1 && b <= 0x7f) return [0, 0, 0];
    if (b >= 0xc2 && b <= 0xdf) return [1, 0x80, 0xbf];
    if (b === 0xe0) return [2, 0xa0, 0xbf];
    if (b >= 0xe1 && b <= 0xef) return [2, 0x80, b === 0xed ? 0x9f : 0xbf];
    if (b === 0xf0) return [3, 0x90, 0xbf];
    if (b >= 0xf1 && b <= 0xf4) return [3, 0x80, b === 0xf4 ? 0x8f : 0xbf];
    return null;
  }
  function encodeOffset(bias, bucketCount) {
    let odd = bucketCount, power = 0;
    while (odd % 2 === 0) { odd /= 2; power++; }
    const zeroBits = (2 ** power - 1) * BLOCK;
    const disp = Buffer.alloc(8); disp.writeBigUInt64LE(BigInt(bias));
    const wanted = Number((1n << 50n) % BigInt(odd));
    const misses = new Set();
    function choose(pos, lState, rState, carry, rem) {
      if (pos === 8) return !lState[0] && !rState[0] && rem === wanted ? [] : null;
      const key = [pos, ...lState, ...rState, carry, rem].join(',');
      if (misses.has(key)) return null;
      const first = pos === 6 ? 0xc2 : pos === 7 ? 0x81 : 1;
      const last = pos >= 6 ? first : 0xf4;
      const mask = Math.floor(zeroBits / 2 ** (pos * 8)) & 0xff;
      for (let left = first; left <= last; left++) {
        if (forbidden(left) || (left & mask)) continue;
        const total = left + disp[pos] + carry, right = total & 0xff;
        if (forbidden(right)) continue;
        const nL = utf8Step(lState, left), nR = utf8Step(rState, right);
        if (!nL || !nR) continue;
        const contrib = pos === 1 ? left >> 6 : pos >= 2 ? left * (2 ** (pos * 8 - 14) % odd) : 0;
        const suffix = choose(pos + 1, nL, nR, total >> 8, (rem + contrib) % odd);
        if (suffix) return [left, ...suffix];
      }
      misses.add(key);
      return null;
    }
    const bytes = choose(0, [0, 0, 0], [0, 0, 0], 0, 0);
    if (!bytes) return null;
    const offset = Buffer.from(bytes).readBigInt64LE();
    return {offset, base: BigInt.asUintN(64, offset + BigInt(bias))};
  }
  function plan(target, storageSize, cycle = 0x28000) {
    for (let start = 0; start + BLOCK <= storageSize; start += cycle) {
      for (const within of [0, 0x40, 0x140, 0x200]) {
        const readOffset = start + within;
        if (readOffset + BLOCK > storageSize) continue;
        const encoded = encodeOffset(target - readOffset, cycle / BLOCK);
        if (!encoded) continue;
        const bytes = Buffer.alloc(0x28, 0x41);
        bytes.writeBigInt64LE(encoded.offset);
        bytes.writeBigUInt64LE(RANGE, 8);
        bytes.fill(1, 0x10, 0x14);
        bytes.writeBigUInt64LE(encoded.base, 0x20);
        assert.ok(isUtf8(bytes));
        return {target, base: '0x' + encoded.base.toString(16), entryOffset: encoded.offset.toString(),
          readOffset, addressBias: target - readOffset, block: BLOCK, cycle, bytes};
      }
    }
    throw Error('No signed cache encoding fits the measured storage');
  }
  return {plan};
})();

function fallbackLowerWindow(target, storageSize, cycle, pointers) {
  const low = Math.min(...pointers);
  const maximumPrefix = Math.min(0x4000000, storageSize - 0x8000, target - 2 ** 32);
  const prefix = Math.floor(maximumPrefix / cycle) * cycle;
  const result = fallbackSignedCachePlan.plan(target - prefix, storageSize, cycle);
  result.target = target;
  result.readOffset += prefix;
  result.lowerWindow = {lowestObservedPointer: low, proposedStart: target - prefix, prefix, addressBias: result.addressBias};
  return result;
}

const REF_ENGINE = resolveRefEngine();
const ipc = REF_ENGINE ? require(path.join(REF_ENGINE, 'shared', 'ipc.cjs')) : fallbackIpc;
const domain = REF_ENGINE ? require(path.join(REF_ENGINE, 'shared', 'domain.cjs')) : fallbackDomain;
const rop = REF_ENGINE ? require(path.join(REF_ENGINE, 'switch2', 'app', 'seed-rop-chain.cjs')) : fallbackRop;
const signedCachePlan = REF_ENGINE ? require(path.join(REF_ENGINE, 'switch2', 'memory', 'signed-cache-plan.cjs')) : fallbackSignedCachePlan;
const {lowerWindow} = REF_ENGINE ? require(path.join(REF_ENGINE, 'switch2', 'retained', 'lower-window.cjs')) : {lowerWindow: fallbackLowerWindow};

function applyContextJs(buf, value = 9) {
  const bytes = Buffer.from(buf);
  const at = domain.dataStart(bytes);
  bytes.writeUInt32LE(((bytes.readUInt32LE(0) & 0xffff0000) | 6) >>> 0, 0);
  bytes.writeUInt32LE(1, at + 4);
  bytes.writeUInt32LE(value >>> 0, at + 12);
  return bytes;
}

function buildContextPacketJs(options) {
  const xList = options.x || [];
  const bList = options.b || [];
  const input = Buffer.from(options.input || []);
  const buf = Buffer.alloc(512);
  const w0 = (6 | (xList.length << 16) | (bList.length << 24)) >>> 0;
  const payloadWords = 16 + Math.ceil(input.length / 4) + (options.pid ? 3 : 0);
  const w1 = (payloadWords | (options.pid ? 0x80000000 : 0)) >>> 0;
  buf.writeUInt32LE(w0, 0);
  buf.writeUInt32LE(w1, 4);
  let at = 8;
  if (options.pid) {
    buf.writeUInt32LE(1, at);
    at += 12;
  }
  for (const d of xList) {
    ipc.pointerDescriptor({address: d.addr ?? d.address, size: d.size, index: 0}).copy(buf, at);
    at += 8;
  }
  for (const d of bList) {
    ipc.descriptor({address: d.addr ?? d.address, size: d.size, mode: d.attr ?? d.mode ?? 0}).copy(buf, at);
    at += 12;
  }
  const ctxAt = (at + 15) & ~15;
  buf.writeUInt32LE((options.token ?? 0x00200001) >>> 0, ctxAt);
  buf.writeUInt32LE((options.object ?? 0) >>> 0, ctxAt + 4);
  const sfci = ctxAt + 16;
  buf.write('SFCI', sfci, 'ascii');
  buf.writeUInt32LE(1, sfci + 4);
  buf.writeUInt32LE((options.cmd ?? 0) >>> 0, sfci + 8);
  input.copy(buf, sfci + 16);
  return buf;
}

function tryWaitAdapterJs(tryWaitAddr) {
  const words = [0x927df000, 0x58000070, 0xd61f0200, 0xd503201f];
  const bytes = Buffer.alloc(24);
  words.forEach((w, i) => bytes.writeUInt32LE(w >>> 0, i * 4));
  bytes.writeBigUInt64LE(BigInt(tryWaitAddr), 16);
  return bytes;
}

function makeBootstrapImageJs(text) {
  const image = Buffer.alloc(0x12000);
  image.writeUInt32LE(0x14000020, 0x00);
  image.writeUInt32LE(0xf0, 0x04);
  image.write('HOMEBREW', 0x08);
  image.write('NRO0', 0x10);
  image.writeUInt32LE(image.length, 0x18);
  image.writeUInt32LE(0x10000, 0x24);
  image.writeUInt32LE(0x10000, 0x28);
  image.writeUInt32LE(0x1000, 0x2c);
  image.writeUInt32LE(0x11000, 0x30);
  image.writeUInt32LE(0x1000, 0x34);
  image.writeUInt32LE(0x1000, 0x38);
  text.copy(image, 0x80);
  return image;
}

function buildBootstrapArgsJs(spec) {
  const args = Buffer.alloc(432);
  args.writeUInt32LE(spec.candidateHandle >>> 0, 0);
  args.writeBigInt64LE(BigInt(spec.dataOffset), 8);
  args.writeBigInt64LE(BigInt(spec.dataEntryOffset + 0x20), 16);
  const gate = [
    spec.row.address,
    spec.rowVptr,
    spec.row.domain,
    spec.row.metadata,
    spec.row.request,
    ...spec.waiters,
  ];
  gate.forEach((v, i) => args.writeBigUInt64LE(BigInt(v), 24 + i * 8));
  spec.apiWorkers.forEach((w, i) => args.writeUInt32LE(w >>> 0, 120 + i * 4));
  [
    spec.row.receive,
    spec.row.wait,
    spec.event.sourceHandle,
    spec.exportedHandle,
    spec.event.read,
    spec.event.write,
  ].forEach((v, i) => args.writeUInt32LE(v >>> 0, 148 + i * 4));
  const mount = [
    spec.table,
    spec.loaderDomain,
    spec.loaderEntryIndex,
    spec.donor.entry,
    spec.donor.object,
    spec.donor.metadata,
    spec.donor.vptr,
    0x040000000000003an,
  ];
  mount.forEach((v, i) => args.writeBigUInt64LE(BigInt(v), 176 + i * 8));
  args.writeUInt32LE(spec.pm.shell >>> 0, 240);
  args.writeUInt32LE(spec.pm.monitor >>> 0, 244);
  args.writeBigUInt64LE(0x040000000000003an, 248);
  args.writeUInt32LE(spec.flags >>> 0, 256);
  args.writeUInt8(spec.storageId & 0xff, 260);
  args.writeBigUInt64LE(BigInt(spec.pthreadCreate), 264);
  args.writeBigUInt64LE(BigInt(spec.pthreadTryWait), 272);
  args.writeBigUInt64LE(BigInt(spec.pthreadJoin), 280);
  args.writeUInt32LE(spec.pm.sm >>> 0, 288);
  args.writeUInt32LE(spec.roHandle >>> 0, 292);
  args.writeUInt32LE(spec.fsRoot >>> 0, 296);
  args.write(spec.packagePath, 300, 'utf8');
  args.writeUInt32LE(spec.fsProcessHandle >>> 0, 396);
  args.writeUInt32LE(spec.notifierHandle >>> 0, 400);
  args.writeUInt32LE(spec.loaderCopyHandle >>> 0, 404);
  return args;
}

function nulWritesJs(desired) {
  const bytes = Array.from(desired);
  let last = -1;
  for (let i = bytes.length - 1; i >= 0; i--) {
    if (bytes[i] !== 0) {
      last = i;
      break;
    }
  }
  const ends = [last + 1];
  for (let e = last; e >= 0; e--) {
    if (bytes[e] === 0) ends.push(e);
  }
  return ends.map(end => {
    const step = [];
    for (let i = 0; i < end; i++) step.push(bytes[i] ? bytes[i] : 0x42);
    return {end, hex: Buffer.from(step).toString('hex')};
  });
}

// Run Lua 5.1 script to emit key=value lines for all test vectors
const luaScript = `
package.path = "${LUA_DIR.replace(/\\/g, '/')}/?.lua;" .. package.path
local P = require("s2_prim")
local FS = require("s2_fs")
local KH = require("s2_kaihen")

local out = {}
local function emit(key, val)
    out[#out + 1] = key .. "=" .. tostring(val)
end

-- 1. Descriptors
emit("desc_a", P.hex(P.descriptor({address = 0x1571cb4000, size = 0x800000, mode = 1})))
emit("desc_b", P.hex(P.descriptor({address = 0x2410008000, size = 0x200000, mode = 3})))
emit("desc_x0", P.hex(P.pointer_descriptor({address = 0x1980045000, size = 0x301, index = 0})))
emit("desc_x1", P.hex(P.pointer_descriptor({address = 0x1980046000, size = 0x7f0, index = 1})))
emit("desc_c", P.hex(P.receive_descriptor({address = 0x1980050000, size = 0x1a4})))

-- 2. Non-domain CMIF packets
local p_setproc = P.packet(1, P.u64s(0), {pid = true})
emit("pkt_setproc", P.hex(p_setproc))

local p_createfile = P.packet(0, P.u64s(0) .. P.u64s(0x800000), {
    x = {{addr = 0x123456000, size = 18}}
})
emit("pkt_createfile", P.hex(p_createfile))

local p_rename = P.packet(5, "", {
    x = {
        {addr = 0x190045000, size = 16, index = 0},
        {addr = 0x190046000, size = 0x7f0, index = 1}
    }
})
emit("pkt_rename", P.hex(p_rename))
emit("pkt_rename_ctx9", P.hex(P.apply_context(p_rename, 9)))

local p_commit_ctx3 = P.apply_context(P.packet(10, ""), 3)
emit("pkt_commit_ctx3", P.hex(p_commit_ctx3))

local p_read = P.apply_context(P.packet(0, P.u64s(0x1400000) .. P.u64s(0x200000), {
    b = {{addr = 0x180a00000, size = 0x200000, mode = 1}}
}), 9)
emit("pkt_read_ctx9", P.hex(p_read))

local p_ro_init = P.packet(4, P.u64s(0), {pid = true, copies = {0xffff8001}})
emit("pkt_ro_init", P.hex(p_ro_init))

-- 3. Domain & Control packets
emit("ctrl_0", P.hex(P.domain_control(0, "")))
emit("ctrl_1", P.hex(P.domain_control(1, P.u32s(0x2a))))
emit("ctrl_2", P.hex(P.domain_control(2, "")))
emit("dom_1200", P.hex(P.domain_packet(1, 1200, "")))
emit("dom_110", P.hex(P.domain_packet(3, 110, P.u32s(1))))
emit("dom_close", P.hex(P.domain_close_object(0x3c)))

-- 4. WithContext packet
local ctx_pkt = P.build_context_packet({
    cmd = 0,
    object = 7,
    token = 0x00200001,
    input = P.u32s(0x0301) .. P.u32s(0) .. KH.RO_TITLE_STR,
    b = {{addr = 0x190080000, size = 0x1a4, attr = 0}}
})
emit("ctx_pkt", P.hex(ctx_pkt))

-- 5. Worker ROP frame builder
local sdk = 0x1100000000
local main = 0x1000000000
local fbase = 0x1800100000
local flimit = 0x10000
local calls = {
    {fn = sdk + 0x132680, args = {0x1800003000, 0, 0, 0}},
    {fn = sdk + 0x168b54, args = {184320, 0, 0, 0}},
    {fn = sdk + 0x5224e0, args = {0x1800030000, 0x1800002900, {u32 = 0x1800002700}, 0}},
    {fn = sdk + 0x137240, args = {0, 0, 0, 0}},
    {fn = sdk + 0x168c54, args = {0x1800010000, 0x1000, {u32 = 0x1800002c00}, 0}},
    {fn = sdk + 0x5224e0, args = {0x1800040000, {result = 3}, 4, 0}},
}
local built = P.build_worker_frame(fbase, flimit, calls, sdk, main)
local raw_frame = P.materialize_worker_frame(built)
emit("rop_frame_hex", P.hex(raw_frame))
emit("rop_cancel_cell", string.format("0x%x", built.proof.cancelCell))
emit("rop_result_offset", string.format("0x%x", built.proof.resultOffset))

-- 6. nul_writes & signed cache plan & lower window plan
local alias_prefix = P.u64s(0x1400000) .. "AAAAAAAA\\1\\0"
local nw = FS.nul_writes(alias_prefix)
local nw_parts = {}
for i = 1, #nw do
    nw_parts[i] = nw[i]["end"] .. ":" .. P.hex(nw[i].str)
end
emit("nul_writes", table.concat(nw_parts, ","))

local target_addr = 0x1571cb4000
local storage_sz = 1704516260
local splan = FS.build_signed_cache_plan(target_addr, storage_sz, 0x28000)
emit("splan_read_offset", tostring(splan.readOffset))
emit("splan_bias", tostring(splan.addressBias))
emit("splan_hex", P.hex(splan.str))

local lplan = FS.build_lower_window_plan(target_addr, storage_sz, 0x28000, {target_addr, 0x1571cc0000})
emit("lplan_read_offset", tostring(lplan.readOffset))
emit("lplan_bias", tostring(lplan.addressBias))
emit("lplan_prefix", tostring(lplan.lowerWindow.prefix))
emit("lplan_hex", P.hex(lplan.str))

-- 7. kaiHEN tryWaitAdapter, NRO0 image header & 432-byte BootstrapArgs
local twa = KH.try_wait_adapter_bytes(sdk + 0x137110)
emit("twa_hex", P.hex(twa))

local fake_bs = string.rep("X", 256) .. twa
local nro_img = KH.build_nro_image(fake_bs)
emit("nro_head_hex", P.hex(nro_img:sub(1, 0x200)))
emit("nro_len", tostring(#nro_img))

local bs_args = KH.build_bootstrap_args({
    candidateHandle = 0x00050011,
    dataOffset = 0x4000,
    dataEntryOffset = 0x90,
    row = {
        address = 0x1572001000,
        domain = 0x1572002000,
        metadata = 0x1572003000,
        request = 0x1572004000,
        receive = 0x00020001,
        wait = 0x00020002,
    },
    rowVptr = 0x1234567890,
    waiters = {
        0x1572010410, 0x1572010520, 0x1572010630, 0x1572010740,
        0x1572010850, 0x1572010960, 0x1572010a70
    },
    apiWorkers = {0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107},
    event = {sourceHandle = 0x201, read = 0x202, write = 0x203},
    exportedHandle = 0x204,
    table = 0x1572020000,
    loaderDomain = 0x1572002000,
    loaderEntryIndex = 17,
    donor = {
        entry = 0x1572020300,
        object = 0x1572030000,
        metadata = 0x123456d000,
        vptr = 0x123456e000,
    },
    pm = {shell = 0x301, monitor = 0x302, sm = 0x303},
    flags = 0x14,
    storageId = 3,
    pthreadCreate = sdk + 0x142180,
    pthreadTryWait = 0x1900000080 + 0x6d30,
    pthreadJoin = sdk + 0x142480,
    roHandle = 0x304,
    fsRoot = 0x305,
    packagePath = "@Sdcard:/kaihen/bin/hen/exefs.nsp",
    fsProcessHandle = 0x306,
    notifierHandle = 0x307,
    loaderCopyHandle = 0x308,
})
emit("bs_args_hex", P.hex(bs_args))

-- 8. Module wiring & attached sub-module verification
_G.S2_AUTORUN_MAIN = false
local RACE = require("s2_race")
local PROMOTE = require("s2_promote")
local MAIN = require("s2_main")
local KH_RO = require("s2_kh_ro")

assert(type(P.bind_n2h) == "function", "P.bind_n2h missing")
assert(type(FS.bind_fs) == "function", "FS.bind_fs missing")
assert(type(RACE.create_config) == "function", "RACE.create_config missing")
assert(type(RACE.setup_attempt) == "function", "RACE.setup_attempt missing")
assert(type(RACE.configure_profile) == "function", "RACE.configure_profile missing")
assert(type(RACE.configure_payload) == "function", "RACE.configure_payload missing")
assert(type(RACE.analyze_wave) == "function", "RACE.analyze_wave missing")
assert(type(RACE.run_control_wave_loop) == "function", "RACE.run_control_wave_loop missing")
assert(type(RACE.prepare_and_install_alias) == "function", "RACE.prepare_and_install_alias missing")
assert(type(RACE.install_address_header) == "function", "RACE.install_address_header missing")
assert(type(PROMOTE.prepare_release_neighbors) == "function", "PROMOTE.prepare_release_neighbors missing")
assert(type(PROMOTE.release_neighbors_and_find_pointers) == "function", "PROMOTE.release_neighbors_and_find_pointers missing")
assert(type(PROMOTE.discover_metadata_anchors) == "function", "PROMOTE.discover_metadata_anchors missing")
assert(type(PROMOTE.inspect_fsp_identity_targets) == "function", "PROMOTE.inspect_fsp_identity_targets missing")
assert(type(PROMOTE.qualify_and_promote) == "function", "PROMOTE.qualify_and_promote missing")
assert(type(PROMOTE.retire_and_cleanup_attempt) == "function", "PROMOTE.retire_and_cleanup_attempt missing")
assert(type(KH.run_kaihen) == "function", "KH.run_kaihen missing")
assert(type(KH_RO.run_ro_and_bootstrap) == "function", "KH_RO.run_ro_and_bootstrap missing")
assert(type(MAIN.run) == "function", "MAIN.run missing")

-- Verify unaligned alloc_page -> free_raw frees the underlying raw malloc pointer
local freed_ptrs = {}
local mock_n2h = {
    sdk_base = 0x100000000,
    main_base = 0x200000000,
    str_addr = function() return 0x300000000 end,
    call_deep = function(fn, a0)
        if fn == 0x200000000 + P.OFFSETS.MAIN.MALLOC then return 0x400000120 end
        if fn == 0x200000000 + P.OFFSETS.MAIN.FREE then freed_ptrs[#freed_ptrs + 1] = a0 end
        return 0
    end
}
local mock_rt = P.bind_n2h(mock_n2h)
local al_ptr, raw_ptr = mock_rt.alloc_page(0x1000, false)
assert(raw_ptr == 0x400000120 and al_ptr == 0x400001000, "alloc_page alignment mismatch")
mock_rt.free_raw(al_ptr)
assert(#freed_ptrs == 1 and freed_ptrs[1] == 0x400000120, "free_raw did not free raw pointer")

-- Verify adaptive wave timing retuning
local cfg_rt = RACE.create_config(1)
local state_rt = {
    positiveRecords = {
        {window = false, rejections = {"margin>=300"}, marginUs = 200},
        {window = false, rejections = {"margin>=300"}, marginUs = 220},
    },
    positiveWindows = 0,
    waveRecords = {},
}
FS.retune_wave_schedule(state_rt, cfg_rt)
assert(state_rt.timingAdjustments and #state_rt.timingAdjustments == 1, "retune_wave_schedule failed")
emit("wiring_ok", "1")

-- 9. CMIF & Domain response parsing
local rep_buf = string.rep("\\0", 256)
rep_buf = P.put_u32(rep_buf, 0, 4)
rep_buf = P.put_u32(rep_buf, 4, 0x80000008)
rep_buf = P.put_u32(rep_buf, 8, (1 * 2) + (2 * 32)) -- 1 copy, 2 moves
rep_buf = P.put_u32(rep_buf, 12, 0x1111)
rep_buf = P.put_u32(rep_buf, 16, 0x2222)
rep_buf = P.put_u32(rep_buf, 20, 0x3333)
rep_buf = P.put_u32(rep_buf, 32, P.SFCO_MAGIC)
rep_buf = P.put_u32(rep_buf, 40, 0x002eea02)
rep_buf = P.put_u64(rep_buf, 48, 0x12345678)
local parsed_rep = P.parse_response(rep_buf)
emit("rep_parse", string.format("%s:%x:%x:%d:%d:%x:%x:%x:%x",
    tostring(parsed_rep.sfco), parsed_rep.result, parsed_rep.canonical_result,
    #parsed_rep.copies, #parsed_rep.moves,
    parsed_rep.copies[1], parsed_rep.moves[1], parsed_rep.moves[2],
    P.u64(parsed_rep.data, 0)))

print(table.concat(out, "\\n"))
`;

const luaBin = resolveLua51Bin();
const rawOut = execFileSync(luaBin, ['-e', luaScript], {encoding: 'utf8'});
const luaMap = {};
for (const line of rawOut.trim().split('\n')) {
  const eq = line.indexOf('=');
  if (eq > 0) luaMap[line.slice(0, eq)] = line.slice(eq + 1);
}

let passed = 0;
function checkHex(name, luaHex, jsBuf) {
  const jsHex = Buffer.from(jsBuf).toString('hex');
  assert.equal(luaHex, jsHex, `Mismatch on ${name}:\n  Lua: ${luaHex}\n   JS: ${jsHex}`);
  passed++;
}

// 1. Descriptors
checkHex('desc_a', luaMap.desc_a, ipc.descriptor({address: 0x1571cb4000, size: 0x800000, mode: 1}));
checkHex('desc_b', luaMap.desc_b, ipc.descriptor({address: 0x2410008000, size: 0x200000, mode: 3}));
checkHex('desc_x0', luaMap.desc_x0, ipc.pointerDescriptor({address: 0x1980045000, size: 0x301, index: 0}));
checkHex('desc_x1', luaMap.desc_x1, ipc.pointerDescriptor({address: 0x1980046000, size: 0x7f0, index: 1}));
checkHex('desc_c', luaMap.desc_c, ipc.receiveDescriptor({address: 0x1980050000, size: 0x1a4}));

// 2. Non-domain CMIF packets
checkHex('pkt_setproc', luaMap.pkt_setproc, ipc.packet(1, Buffer.alloc(8), {pid: true}));
{
  const in16 = Buffer.alloc(16);
  in16.writeBigUInt64LE(0x800000n, 8);
  checkHex('pkt_createfile', luaMap.pkt_createfile, ipc.packet(0, in16, {
    pointers: {send: [{address: 0x123456000, size: 18}]},
  }));
}
{
  const pRename = ipc.packet(5, Buffer.alloc(0), {
    pointers: {
      send: [
        {address: 0x190045000, size: 16},
        {address: 0x190046000, size: 0x7f0},
      ],
    },
  });
  checkHex('pkt_rename', luaMap.pkt_rename, pRename);
  checkHex('pkt_rename_ctx9', luaMap.pkt_rename_ctx9, applyContextJs(pRename, 9));
}
checkHex('pkt_commit_ctx3', luaMap.pkt_commit_ctx3, applyContextJs(ipc.packet(10), 3));
{
  const in16 = Buffer.alloc(16);
  in16.writeBigUInt64LE(0x1400000n, 0);
  in16.writeBigUInt64LE(0x200000n, 8);
  const pRead = applyContextJs(ipc.packet(0, in16, {
    receive: [{address: 0x180a00000, size: 0x200000, mode: 1}],
  }), 9);
  checkHex('pkt_read_ctx9', luaMap.pkt_read_ctx9, pRead);
}
checkHex('pkt_ro_init', luaMap.pkt_ro_init, ipc.packet(4, Buffer.alloc(8), {
  pid: true,
  copies: [0xffff8001],
}));

// 3. Domain & Control packets
checkHex('ctrl_0', luaMap.ctrl_0, domain.control(0));
{
  const in4 = Buffer.alloc(4);
  in4.writeUInt32LE(0x2a, 0);
  checkHex('ctrl_1', luaMap.ctrl_1, domain.control(1, in4));
}
checkHex('ctrl_2', luaMap.ctrl_2, domain.control(2));
checkHex('dom_1200', luaMap.dom_1200, domain.domain(1, 1200));
{
  const in4 = Buffer.alloc(4);
  in4.writeUInt32LE(1, 0);
  checkHex('dom_110', luaMap.dom_110, domain.domain(3, 110, in4));
}
checkHex('dom_close', luaMap.dom_close, domain.closeObject(0x3c));

// 4. WithContext packet
{
  const in16 = Buffer.alloc(16);
  in16.writeUInt32LE(0x0301, 0);
  in16.writeUInt32LE(0, 4);
  in16.writeBigUInt64LE(0x0400000000000037n, 8);
  checkHex('ctx_pkt', luaMap.ctx_pkt, buildContextPacketJs({
    cmd: 0,
    object: 7,
    token: 0x00200001,
    input: in16,
    b: [{addr: 0x190080000, size: 0x1a4, attr: 0}],
  }));
}

// 5. Worker ROP frame builder
{
  const sdk = 0x1100000000;
  const main = 0x1000000000;
  const fbase = 0x1800100000;
  const flimit = 0x10000;
  const calls = [
    {function: sdk + 0x132680, args: [0x1800003000, 0, 0, 0]},
    {function: sdk + 0x168b54, args: [184320, 0, 0, 0]},
    {function: sdk + 0x5224e0, args: [0x1800030000, 0x1800002900, {u32: 0x1800002700}, 0]},
    {function: sdk + 0x137240, args: [0, 0, 0, 0]},
    {function: sdk + 0x168c54, args: [0x1800010000, 0x1000, {u32: 0x1800002c00}, 0]},
    {function: sdk + 0x5224e0, args: [0x1800040000, {result: 3}, 4, 0]},
  ];
  const jsBuilt = rop.build(fbase, flimit, calls, sdk, main);
  checkHex('rop_frame_hex', luaMap.rop_frame_hex, jsBuilt.frame);
  assert.equal(luaMap.rop_cancel_cell, '0x' + jsBuilt.proof.cancelCell.toString(16));
  assert.equal(luaMap.rop_result_offset, '0x' + jsBuilt.proof.resultOffset.toString(16));
  passed += 2;
}

// 6. nul_writes, signed cache plan, lowerWindow plan
{
  const prefix = Buffer.alloc(18);
  prefix.writeBigUInt64LE(0x1400000n, 0);
  prefix.write('AAAAAAAA', 8, 'ascii');
  prefix[16] = 1;
  prefix[17] = 0;
  const jsNw = nulWritesJs(prefix).map(s => `${s.end}:${s.hex}`).join(',');
  assert.equal(luaMap.nul_writes, jsNw, 'Mismatch on nul_writes');
  passed++;

  const targetAddr = 0x1571cb4000;
  const storageSz = 1704516260;
  const jsSplan = signedCachePlan.plan(targetAddr, storageSz, 0x28000);
  assert.equal(Number(luaMap.splan_read_offset), jsSplan.readOffset);
  assert.equal(Number(luaMap.splan_bias), jsSplan.addressBias);
  checkHex('splan_hex', luaMap.splan_hex, jsSplan.bytes);

  const jsLplan = lowerWindow(targetAddr, storageSz, 0x28000, [targetAddr, 0x1571cc0000]);
  assert.equal(Number(luaMap.lplan_read_offset), jsLplan.readOffset);
  assert.equal(Number(luaMap.lplan_bias), jsLplan.addressBias);
  assert.equal(Number(luaMap.lplan_prefix), jsLplan.lowerWindow.prefix);
  checkHex('lplan_hex', luaMap.lplan_hex, jsLplan.bytes);
  passed += 5;
}

// 7. kaiHEN tryWaitAdapter, NRO0 image & 432-byte BootstrapArgs
{
  const sdk = 0x1100000000;
  const jsTwa = tryWaitAdapterJs(sdk + 0x137110);
  checkHex('twa_hex', luaMap.twa_hex, jsTwa);

  const fakeBs = Buffer.concat([Buffer.alloc(256, 'X'), jsTwa]);
  const jsNro = makeBootstrapImageJs(fakeBs);
  checkHex('nro_head_hex', luaMap.nro_head_hex, jsNro.subarray(0, 0x200));
  assert.equal(Number(luaMap.nro_len), jsNro.length);
  passed++;

  const jsBsArgs = buildBootstrapArgsJs({
    candidateHandle: 0x00050011,
    dataOffset: 0x4000,
    dataEntryOffset: 0x90,
    row: {
      address: 0x1572001000,
      domain: 0x1572002000,
      metadata: 0x1572003000,
      request: 0x1572004000,
      receive: 0x00020001,
      wait: 0x00020002,
    },
    rowVptr: 0x1234567890,
    waiters: [
      0x1572010410, 0x1572010520, 0x1572010630, 0x1572010740,
      0x1572010850, 0x1572010960, 0x1572010a70,
    ],
    apiWorkers: [0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107],
    event: {sourceHandle: 0x201, read: 0x202, write: 0x203},
    exportedHandle: 0x204,
    table: 0x1572020000,
    loaderDomain: 0x1572002000,
    loaderEntryIndex: 17,
    donor: {
      entry: 0x1572020300,
      object: 0x1572030000,
      metadata: 0x123456d000,
      vptr: 0x123456e000,
    },
    pm: {shell: 0x301, monitor: 0x302, sm: 0x303},
    flags: 0x14,
    storageId: 3,
    pthreadCreate: sdk + 0x142180,
    pthreadTryWait: 0x1900000080 + 0x6d30,
    pthreadJoin: sdk + 0x142480,
    roHandle: 0x304,
    fsRoot: 0x305,
    packagePath: '@Sdcard:/kaihen/bin/hen/exefs.nsp',
    fsProcessHandle: 0x306,
    notifierHandle: 0x307,
    loaderCopyHandle: 0x308,
  });
  checkHex('bs_args_hex', luaMap.bs_args_hex, jsBsArgs);
}

// 8 & 9. Module wiring & CMIF response parser
assert.equal(luaMap.wiring_ok, '1', 'Module wiring check failed');
passed++;
{
  const repBuf = Buffer.alloc(256);
  repBuf.writeUInt32LE(4, 0);
  repBuf.writeUInt32LE(0x80000008, 4);
  repBuf.writeUInt32LE((1 << 1) | (2 << 5), 8);
  repBuf.writeUInt32LE(0x1111, 12);
  repBuf.writeUInt32LE(0x2222, 16);
  repBuf.writeUInt32LE(0x3333, 20);
  repBuf.write('SFCO', 32, 'ascii');
  repBuf.writeUInt32LE(0x002eea02, 40);
  repBuf.writeBigUInt64LE(0x12345678n, 48);
  const jsRep = ipc.response(repBuf);
  const expectedStr = [
    'true',
    jsRep.result.toString(16),
    jsRep.canonicalResult.toString(16),
    jsRep.copies.length,
    jsRep.moves.length,
    jsRep.copies[0].toString(16),
    jsRep.moves[0].toString(16),
    jsRep.moves[1].toString(16),
    jsRep.data.readBigUInt64LE(0).toString(16),
  ].join(':');
  assert.equal(luaMap.rep_parse, expectedStr, 'Mismatch on parse_response');
  passed++;
}

console.log(`ALL ${passed} BYTE-FOR-BYTE VERIFICATION CHECKS PASSED!`);

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic RFC 8949 CBOR Encoder & Decoder (Self-Contained Node.js Built-In Codec)
 * Supports RFC 9171 BPv7 definite & indefinite-length arrays (0x9F ... 0xFF),
 * unsigned/negative integers (including BigInt up to 64-bit), byte strings,
 * UTF-8 text strings, canonical sorted maps, booleans, null, and float64.
 */

const MAX_CBOR_DEPTH = 32;

function encodeHead(majorType, value) {
  const mt = (majorType & 0x07) << 5;
  if (typeof value === 'bigint') {
    if (value < 0n || value > 0xffffffffffffffffn) {
      throw new RangeError('CBOR BigInt argument out of uint64 range');
    }
    if (value < 24n) return Buffer.from([mt | Number(value)]);
    if (value <= 0xffn) return Buffer.from([mt | 24, Number(value)]);
    if (value <= 0xffffn) {
      const b = Buffer.alloc(3);
      b[0] = mt | 25;
      b.writeUInt16BE(Number(value), 1);
      return b;
    }
    if (value <= 0xffffffffn) {
      const b = Buffer.alloc(5);
      b[0] = mt | 26;
      b.writeUInt32BE(Number(value), 1);
      return b;
    }
    const b = Buffer.alloc(9);
    b[0] = mt | 27;
    b.writeBigUInt64BE(value, 1);
    return b;
  }
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`CBOR head value must be non-negative integer, got ${value}`);
  }
  if (value < 24) return Buffer.from([mt | value]);
  if (value <= 0xff) return Buffer.from([mt | 24, value]);
  if (value <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = mt | 25;
    b.writeUInt16BE(value, 1);
    return b;
  }
  if (value <= 0xffffffff) {
    const b = Buffer.alloc(5);
    b[0] = mt | 26;
    b.writeUInt32BE(value, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = mt | 27;
  b.writeBigUInt64BE(BigInt(value), 1);
  return b;
}

/**
 * Deterministically encode any supported JS value into RFC 8949 CBOR bytes.
 */
export function encodeCbor(value, depth = 0) {
  if (depth > MAX_CBOR_DEPTH) {
    throw new RangeError('CBOR max encoding nesting depth exceeded');
  }
  if (value === null) return Buffer.from([0xf6]);
  if (value === undefined) return Buffer.from([0xf7]);
  if (value === false) return Buffer.from([0xf4]);
  if (value === true) return Buffer.from([0xf5]);

  if (typeof value === 'bigint') {
    if (value >= 0n) return encodeHead(0, value);
    return encodeHead(1, -1n - value);
  }

  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new RangeError(`Non-finite CBOR number rejected: ${value}`);
    }
    if (Number.isInteger(value) && Number.isSafeInteger(value)) {
      if (value >= 0) return encodeHead(0, value);
      return encodeHead(1, -1 - value);
    }
    const b = Buffer.alloc(9);
    b[0] = 0xfb;
    b.writeDoubleBE(value, 1);
    return b;
  }

  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const bytes = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    return Buffer.concat([encodeHead(2, bytes.length), bytes]);
  }

  if (typeof value === 'string') {
    const utf8 = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeHead(3, utf8.length), utf8]);
  }

  if (Array.isArray(value)) {
    const parts = [encodeHead(4, value.length)];
    for (const item of value) {
      parts.push(encodeCbor(item, depth + 1));
    }
    return Buffer.concat(parts);
  }

  if (value instanceof Map || typeof value === 'object') {
    const entries =
      value instanceof Map
        ? [...value.entries()]
        : Object.entries(value).filter(([, v]) => v !== undefined);
    // RFC 8949 Section 4.2.1 bytewise lexicographic sorting of encoded keys
    const encodedEntries = entries.map(([k, v]) => ({
      kBuf: encodeCbor(k, depth + 1),
      vBuf: encodeCbor(v, depth + 1),
    }));
    encodedEntries.sort((a, b) => Buffer.compare(a.kBuf, b.kBuf));
    const parts = [encodeHead(5, encodedEntries.length)];
    for (const e of encodedEntries) {
      parts.push(e.kBuf, e.vBuf);
    }
    return Buffer.concat(parts);
  }

  throw new TypeError(`Unsupported CBOR value type: ${typeof value}`);
}

/**
 * Encode an RFC 9171 Section 4.2.1 indefinite-length CBOR array (`0x9F ... 0xFF`).
 */
export function encodeCborIndefiniteArray(items) {
  if (!Array.isArray(items)) {
    throw new TypeError('encodeCborIndefiniteArray expects an array');
  }
  const parts = [Buffer.from([0x9f])];
  for (const item of items) {
    parts.push(encodeCbor(item, 1));
  }
  parts.push(Buffer.from([0xff]));
  return Buffer.concat(parts);
}

/**
 * Strictly decode RFC 8949 CBOR bytes. Rejects truncated buffers, trailing bytes,
 * malformed additional-info markers, and excessive recursion depth.
 */
export function decodeCbor(input) {
  const buf = Buffer.isBuffer(input)
    ? input
    : input instanceof Uint8Array
      ? Buffer.from(input.buffer, input.byteOffset, input.byteLength)
      : null;
  if (!buf || buf.length === 0) {
    throw new Error('CBOR input must be a non-empty Buffer or Uint8Array');
  }

  let offset = 0;

  function ensure(n) {
    if (offset + n > buf.length) {
      throw new Error(`CBOR truncated: needed ${n} bytes at offset ${offset}, length=${buf.length}`);
    }
  }

  function readArg(ai) {
    if (ai < 24) return ai;
    if (ai === 24) {
      ensure(1);
      const v = buf[offset];
      offset += 1;
      return v;
    }
    if (ai === 25) {
      ensure(2);
      const v = buf.readUInt16BE(offset);
      offset += 2;
      return v;
    }
    if (ai === 26) {
      ensure(4);
      const v = buf.readUInt32BE(offset);
      offset += 4;
      return v;
    }
    if (ai === 27) {
      ensure(8);
      const v = buf.readBigUInt64BE(offset);
      offset += 8;
      return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
    }
    throw new Error(`Unsupported CBOR additional info ${ai} at offset ${offset}`);
  }

  function readItem(depth) {
    if (depth > MAX_CBOR_DEPTH) {
      throw new Error('CBOR max decoding nesting depth exceeded');
    }
    ensure(1);
    const initial = buf[offset];
    offset += 1;
    const major = initial >> 5;
    const ai = initial & 0x1f;

    if (major === 0) {
      return readArg(ai);
    }
    if (major === 1) {
      const arg = readArg(ai);
      return typeof arg === 'bigint' ? -1n - arg : -1 - arg;
    }
    if (major === 2) {
      if (ai === 31) throw new Error('Indefinite byte strings are not permitted in canonical BPv7 CBOR');
      const len = Number(readArg(ai));
      ensure(len);
      const out = Buffer.from(buf.subarray(offset, offset + len));
      offset += len;
      return out;
    }
    if (major === 3) {
      if (ai === 31) throw new Error('Indefinite text strings are not permitted in canonical BPv7 CBOR');
      const len = Number(readArg(ai));
      ensure(len);
      const slice = buf.subarray(offset, offset + len);
      offset += len;
      return new TextDecoder('utf-8', { fatal: true }).decode(slice);
    }
    if (major === 4) {
      if (ai === 31) {
        const arr = [];
        while (true) {
          ensure(1);
          if (buf[offset] === 0xff) {
            offset += 1;
            return arr;
          }
          arr.push(readItem(depth + 1));
        }
      }
      const len = Number(readArg(ai));
      const arr = [];
      for (let i = 0; i < len; i += 1) {
        arr.push(readItem(depth + 1));
      }
      return arr;
    }
    if (major === 5) {
      if (ai === 31) throw new Error('Indefinite maps are not permitted in canonical BPv7 CBOR');
      const len = Number(readArg(ai));
      const obj = {};
      for (let i = 0; i < len; i += 1) {
        const k = readItem(depth + 1);
        const v = readItem(depth + 1);
        obj[String(k)] = v;
      }
      return obj;
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      if (ai === 23) return undefined;
      if (ai === 27) {
        ensure(8);
        const d = buf.readDoubleBE(offset);
        offset += 8;
        return d;
      }
      throw new Error(`Unsupported CBOR simple/float value ai=${ai} at offset ${offset}`);
    }
    throw new Error(`Unsupported CBOR major type ${major} at offset ${offset}`);
  }

  const value = readItem(0);
  if (offset !== buf.length) {
    throw new Error(`CBOR trailing garbage detected: decoded ${offset} of ${buf.length} bytes`);
  }
  return value;
}

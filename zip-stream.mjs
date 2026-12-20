// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { Readable } from 'node:stream'
import { promisify } from 'node:util'
import { createHash } from 'node:crypto'
import { createInflateRaw, crc32 } from 'node:zlib'
import { located } from 'unitflow-core/validation'
const readAsync = promisify(fs.read)

export const maxArchiveBytes = 32 * 1024 * 1024
export const maxExpandedBytes = 128 * 1024 * 1024

function registerZipMemberPath(name, filePaths, dirPaths, bad) {
  if (!name || name.includes('\\') || name.includes('\0') || path.posix.isAbsolute(name) || /^[a-z]:/i.test(name)) {
    bad('ZIP member path must be normalized, relative, and contain no traversal.')
  }
  const isDirectory = name.endsWith('/')
  const trimmed = isDirectory ? name.slice(0, -1) : name
  const parts = trimmed.split('/')
  if (!trimmed || parts.some(part => !part || part === '.' || part === '..')) {
    bad('ZIP member path must be normalized, relative, and contain no traversal.')
  }
  if (isDirectory) {
    let prefix = ''
    for (let i = 0; i < parts.length; i++) {
      prefix = prefix ? `${prefix}/${parts[i]}` : parts[i]
      if (filePaths.has(prefix)) {
        bad('ZIP contains incompatible file and directory path collisions.')
      }
      dirPaths.add(prefix)
    }
    return
  }
  if (dirPaths.has(trimmed)) {
    bad('ZIP contains incompatible file and directory path collisions.')
  }
  let prefix = ''
  for (let i = 0; i < parts.length - 1; i++) {
    prefix = prefix ? `${prefix}/${parts[i]}` : parts[i]
    if (filePaths.has(prefix)) {
      bad('ZIP contains incompatible file and directory path collisions.')
    }
    dirPaths.add(prefix)
  }
  filePaths.add(trimmed)
}

/** Detect ZIP magic (PK\x03\x04 local header, PK\x05\x06 empty EOCD, PK\x07\x08 spanned)
 * at buffer start or a valid EOCD record at tail. */
export function isZipBuffer(inputBytes) {
  if (!inputBytes || inputBytes.byteLength < 4) return false
  const buf = Buffer.isBuffer(inputBytes)
    ? inputBytes
    : Buffer.from(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength)
  const sig = buf.readUInt32LE(0)
  if (sig === 0x04034b50 || sig === 0x06054b50 || sig === 0x08074b50) return true
  if (buf.length >= 22) {
    const tailStart = Math.max(0, buf.length - 65557)
    for (let i = buf.length - 22; i >= tailStart; i--) {
      if (buf.readUInt32LE(i) === 0x06054b50 && i + 22 + buf.readUInt16LE(i + 20) === buf.length) {
        return true
      }
    }
  }
  return false
}

/** Inspect a single already-read in-memory ZIP32 Buffer without re-reading disk. */
export async function zipInventoryBuffer(inputBytes, signal) {
  const buf = Buffer.isBuffer(inputBytes)
    ? inputBytes
    : Buffer.from(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength)
  const size = buf.byteLength
  const bad = reason => { throw located('DELIVERY_EVIDENCE_INVALID', { path: '/archive', reason }) }
  if (!Number.isSafeInteger(size) || size < 0 || size > maxArchiveBytes) bad('ZIP exceeds the archive byte limit.')
  let remainingExpanded = maxExpandedBytes
  const read = (start, count) => {
    signal?.throwIfAborted()
    if (start < 0 || count < 0 || start + count > size) bad('ZIP record is truncated.')
    return buf.subarray(start, start + count)
  }
  const tailStart = Math.max(0, size - 65557), tail = read(tailStart, size - tailStart)
  let end = -1
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === 0x06054b50 && i + 22 + tail.readUInt16LE(i + 20) === tail.length) {
      end = i
      break
    }
  }
  if (end < 0) bad('ZIP end record is missing or truncated.')
  const count = tail.readUInt16LE(end + 10), centralSize = tail.readUInt32LE(end + 12), centralStart = tail.readUInt32LE(end + 16)
  if (tail.readUInt16LE(end + 4) || tail.readUInt16LE(end + 6) || tail.readUInt16LE(end + 8) !== count
    || count === 65535 || centralSize === 0xffffffff || centralStart === 0xffffffff) {
    bad('Only single-disk ZIP32 is supported; this is a format limitation, not a file-size budget.')
  }
  const centralEnd = tailStart + end
  if (centralStart + centralSize !== centralEnd) bad('ZIP central directory boundaries do not match.')
  let cursor = centralStart
  const entries = []
  const names = new Set()
  const filePaths = new Set()
  const dirPaths = new Set()
  for (let i = 0; i < count; i++) {
    const header = read(cursor, 46)
    if (header.readUInt32LE(0) !== 0x02014b50) bad('ZIP central entry is malformed.')
    const flags = header.readUInt16LE(8), method = header.readUInt16LE(10), expectedCRC = header.readUInt32LE(16)
    const compressed = header.readUInt32LE(20), expanded = header.readUInt32LE(24)
    const nameLength = header.readUInt16LE(28), extra = header.readUInt16LE(30), comment = header.readUInt16LE(32)
    const local = header.readUInt32LE(42), mode = header.readUInt32LE(38) >>> 16
    if (cursor + 46 + nameLength + extra + comment > centralEnd) bad('ZIP central entry is truncated.')
    const nameBytes = read(cursor + 46, nameLength)
    if (!(flags & 2048) && nameBytes.some(byte => byte > 127)) bad('Non-ASCII ZIP member names require UTF-8 encoding.')
    let name
    try { name = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(nameBytes) } catch { bad('ZIP member name is invalid UTF-8.') }
    if (names.has(name) || flags & 1 || ![0, 8].includes(method) || (mode & 0xf000) === 0xa000 || header.readUInt16LE(34)
        || [compressed, expanded, local].includes(0xffffffff)) {
      bad('Duplicate, encrypted, linked, split, ZIP64 or unsupported ZIP entry.')
    }
    registerZipMemberPath(name, filePaths, dirPaths, bad)
    // Actual output is checked against each declaration while streaming.
    if (expanded > remainingExpanded) bad('ZIP exceeds the aggregate expanded byte limit.')
    remainingExpanded -= expanded
    names.add(name)
    if (local + 30 > centralStart) bad('ZIP local header is outside the member region.')
    const localHeader = read(local, 30), localName = localHeader.readUInt16LE(26), localExtra = localHeader.readUInt16LE(28)
    const dataStart = local + 30 + localName + localExtra
    if (localHeader.readUInt32LE(0) !== 0x04034b50 || localHeader.readUInt16LE(6) !== flags || localHeader.readUInt16LE(8) !== method
        || !read(local + 30, localName).equals(nameBytes) || dataStart + compressed > centralStart) {
      bad('ZIP local and central entry identities disagree.')
    }
    if (!(flags & 8) && (localHeader.readUInt32LE(14) !== expectedCRC || localHeader.readUInt32LE(18) !== compressed || localHeader.readUInt32LE(22) !== expanded)) {
      bad('ZIP local and central sizes or CRC disagree.')
    }
    if (method === 8 && !compressed) bad('A deflated ZIP member is missing its compressed stream.')
    const hash = createHash('sha256')
    let crc = 0
    let total = 0
    if (compressed) {
      if (method === 0) {
        const slice = read(dataStart, compressed)
        total = slice.length
        if (total > expanded) bad('ZIP member expands beyond its declared size.')
        hash.update(slice)
        crc = crc32(slice, crc)
      } else {
        const source = Readable.from((function* () {
          let offset = 0
          while (offset < compressed) {
            signal?.throwIfAborted()
            const len = Math.min(65536, compressed - offset)
            yield read(dataStart + offset, len)
            offset += len
          }
        })(), { objectMode: false, highWaterMark: 65536 })
        const inflate = createInflateRaw({ chunkSize: 65536 })
        const stream = source.pipe(inflate)
        const forwardError = error => inflate.destroy(error)
        source.on('error', forwardError)
        const abort = () => { source.destroy(signal.reason); inflate.destroy(signal.reason) }
        signal?.addEventListener('abort', abort, { once: true })
        try {
          for await (const chunk of stream) {
            signal?.throwIfAborted()
            total += chunk.length
            if (total > expanded) bad('ZIP member expands beyond its declared size.')
            hash.update(chunk)
            crc = crc32(chunk, crc)
          }
          if (inflate.bytesWritten !== compressed) bad('ZIP compressed member has trailing unaccounted bytes.')
        } catch (error) {
          signal?.throwIfAborted()
          if (error.code === 'DELIVERY_EVIDENCE_INVALID') throw error
          bad('ZIP member decompression failed.')
        } finally {
          signal?.removeEventListener('abort', abort)
          source.destroy()
          inflate.destroy()
        }
      }
    }
    if (total !== expanded || crc !== expectedCRC) bad('ZIP member size or CRC mismatch.')
    entries.push({ path: name, kind: name.endsWith('/') ? 'directory' : 'file', sha256: hash.digest('hex') })
    cursor += 46 + nameLength + extra + comment
  }
  if (cursor !== centralEnd) bad('ZIP central directory contains unaccounted entries.')
  return entries
}

/** Inspect a caller-owned, pinned fd without loading the archive or expanded
 * members into memory. Both archive and aggregate expanded-byte limits apply. */
export async function zipInventoryFile(fd, size, signal) {
  const bad = reason => { throw located('DELIVERY_EVIDENCE_INVALID', { path: '/archive', reason }) }
  if (!Number.isSafeInteger(size) || size < 0 || size > maxArchiveBytes) bad('ZIP exceeds the archive byte limit.')
  let remainingExpanded = maxExpandedBytes
  const read = (start, count) => {
    signal?.throwIfAborted()
    if (start < 0 || count < 0 || start + count > size) bad('ZIP record is truncated.')
    const bytes = Buffer.alloc(count); let done = 0
    while (done < count) { const n = fs.readSync(fd, bytes, done, count - done, start + done); if (!n) bad('ZIP record is truncated.'); done += n }
    return bytes
  }
  const tailStart = Math.max(0, size - 65557), tail = read(tailStart, size - tailStart)
  let end = -1
  for (let i = tail.length - 22; i >= 0; i--) if (tail.readUInt32LE(i) === 0x06054b50 && i + 22 + tail.readUInt16LE(i + 20) === tail.length) { end = i; break }
  if (end < 0) bad('ZIP end record is missing or truncated.')
  const count = tail.readUInt16LE(end + 10), centralSize = tail.readUInt32LE(end + 12), centralStart = tail.readUInt32LE(end + 16)
  if (tail.readUInt16LE(end + 4) || tail.readUInt16LE(end + 6) || tail.readUInt16LE(end + 8) !== count
    || count === 65535 || centralSize === 0xffffffff || centralStart === 0xffffffff) bad('Only single-disk ZIP32 is supported; this is a format limitation, not a file-size budget.')
  const centralEnd = tailStart + end
  if (centralStart + centralSize !== centralEnd) bad('ZIP central directory boundaries do not match.')
  let cursor = centralStart; const entries = [], names = new Set(), filePaths = new Set(), dirPaths = new Set()
  for (let i = 0; i < count; i++) {
    const header = read(cursor, 46)
    if (header.readUInt32LE(0) !== 0x02014b50) bad('ZIP central entry is malformed.')
    const flags = header.readUInt16LE(8), method = header.readUInt16LE(10), expectedCRC = header.readUInt32LE(16), compressed = header.readUInt32LE(20), expanded = header.readUInt32LE(24)
    const nameLength = header.readUInt16LE(28), extra = header.readUInt16LE(30), comment = header.readUInt16LE(32), local = header.readUInt32LE(42), mode = header.readUInt32LE(38) >>> 16
    if (cursor + 46 + nameLength + extra + comment > centralEnd) bad('ZIP central entry is truncated.')
    const nameBytes = read(cursor + 46, nameLength)
    if (!(flags & 2048) && nameBytes.some(byte => byte > 127)) bad('Non-ASCII ZIP member names require UTF-8 encoding.')
    let name; try { name = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(nameBytes) } catch { bad('ZIP member name is invalid UTF-8.') }
    if (names.has(name) || flags & 1 || ![0, 8].includes(method) || (mode & 0xf000) === 0xa000 || header.readUInt16LE(34)
        || [compressed, expanded, local].includes(0xffffffff)) bad('Duplicate, encrypted, linked, split, ZIP64 or unsupported ZIP entry.')
    registerZipMemberPath(name, filePaths, dirPaths, bad)
    // Actual output is checked against each declaration while streaming.
    if (expanded > remainingExpanded) bad('ZIP exceeds the aggregate expanded byte limit.')
    remainingExpanded -= expanded
    names.add(name)
    if (local + 30 > centralStart) bad('ZIP local header is outside the member region.')
    const localHeader = read(local, 30), localName = localHeader.readUInt16LE(26), localExtra = localHeader.readUInt16LE(28), dataStart = local + 30 + localName + localExtra
    if (localHeader.readUInt32LE(0) !== 0x04034b50 || localHeader.readUInt16LE(6) !== flags || localHeader.readUInt16LE(8) !== method
        || !read(local + 30, localName).equals(nameBytes) || dataStart + compressed > centralStart) bad('ZIP local and central entry identities disagree.')
    if (!(flags & 8) && (localHeader.readUInt32LE(14) !== expectedCRC || localHeader.readUInt32LE(18) !== compressed || localHeader.readUInt32LE(22) !== expanded)) bad('ZIP local and central sizes or CRC disagree.')
    if (method === 8 && !compressed) bad('A deflated ZIP member is missing its compressed stream.')
    const hash = createHash('sha256'); let crc = 0, total = 0
    if (compressed) {
      // Own the stream, never the caller's fd. ReadStream.destroy() can close a
      // supplied descriptor even with autoClose:false; multiple members and
      // post-read identity checks must keep this same pinned descriptor alive.
      const source = Readable.from((async function* () {
        let offset = 0
        while (offset < compressed) {
          signal?.throwIfAborted()
          const buffer = Buffer.allocUnsafe(Math.min(65536, compressed - offset))
          const { bytesRead } = await readAsync(fd, buffer, 0, buffer.length, dataStart + offset)
          if (!bytesRead) bad('ZIP member is truncated.')
          offset += bytesRead; yield buffer.subarray(0, bytesRead)
        }
      })(), { objectMode: false, highWaterMark: 65536 })
      const inflate = method === 8 ? createInflateRaw({ chunkSize: 65536 }) : null
      const stream = inflate ? source.pipe(inflate) : source
      const forwardError = error => inflate?.destroy(error); source.on('error', forwardError)
      const abort = () => { source.destroy(signal.reason); inflate?.destroy(signal.reason) }; signal?.addEventListener('abort', abort, { once: true })
      try {
        for await (const chunk of stream) {
          signal?.throwIfAborted(); total += chunk.length
          if (total > expanded) bad('ZIP member expands beyond its declared size.')
          hash.update(chunk); crc = crc32(chunk, crc)
        }
        if (inflate && inflate.bytesWritten !== compressed) bad('ZIP compressed member has trailing unaccounted bytes.')
      } catch (error) { signal?.throwIfAborted(); if (error.code === 'DELIVERY_EVIDENCE_INVALID') throw error; bad('ZIP member decompression failed.') }
      finally { signal?.removeEventListener('abort', abort); source.destroy(); inflate?.destroy() }
    }
    if (total !== expanded || crc !== expectedCRC) bad('ZIP member size or CRC mismatch.')
    entries.push({ path: name, kind: name.endsWith('/') ? 'directory' : 'file', sha256: hash.digest('hex') })
    cursor += 46 + nameLength + extra + comment
  }
  if (cursor !== centralEnd) bad('ZIP central directory contains unaccounted entries.')
  return entries
}

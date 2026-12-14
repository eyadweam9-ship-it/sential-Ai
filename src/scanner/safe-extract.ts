import AdmZip from 'adm-zip';
import fs from 'fs';
import path from 'path';

/**
 * Safe ZIP extraction — defends against Zip-Slip (path traversal) and Zip-Bomb
 * (decompression resource exhaustion). This replaces every direct
 * `zip.extractAllTo(dir, true)` call, which the project's own knowledge base
 * (CWE-22 / CWE-409) flags as insecure.
 *
 * Guarantees:
 *  - No entry can be written outside `destDir` (rejects `../` and absolute paths).
 *  - Symlink entries are skipped (never materialised on disk).
 *  - Total and per-file uncompressed size are capped before and during writing.
 *  - Entry count is capped.
 */
export interface SafeExtractOptions {
  /** Maximum number of entries allowed in the archive. Default 20,000. */
  maxEntries?: number;
  /** Maximum total uncompressed bytes. Default 500 MB. */
  maxTotalBytes?: number;
  /** Maximum uncompressed bytes for a single entry. Default 100 MB. */
  maxFileBytes?: number;
}

export interface SafeExtractResult {
  extracted: number;
  /** Entry names that were rejected (zip-slip, symlink, or oversized). */
  skipped: string[];
  totalBytes: number;
}

const S_IFMT = 0xf000;
const S_IFLNK = 0xa000;

/**
 * Extract a ZIP archive safely into destDir. Throws if the archive looks like a
 * zip bomb (too many entries or too large); skips individual unsafe entries.
 */
export function safeExtractZip(
  zip: AdmZip,
  destDir: string,
  opts: SafeExtractOptions = {}
): SafeExtractResult {
  const maxEntries = opts.maxEntries ?? 20_000;
  const maxTotalBytes = opts.maxTotalBytes ?? 500 * 1024 * 1024;
  const maxFileBytes = opts.maxFileBytes ?? 100 * 1024 * 1024;

  const resolvedDest = path.resolve(destDir);
  const entries = zip.getEntries();

  if (entries.length > maxEntries) {
    throw new Error(
      `Archive rejected: ${entries.length} entries exceed the ${maxEntries} limit (possible zip bomb).`
    );
  }

  // Pre-flight: refuse before writing anything if the declared uncompressed
  // size already looks like a bomb.
  let declaredTotal = 0;
  for (const e of entries) {
    if (e.isDirectory) continue;
    const size = e.header.size;
    if (size > maxFileBytes) {
      throw new Error(
        `Archive rejected: entry "${e.entryName}" is ${size} bytes uncompressed, over the ${maxFileBytes}-byte per-file limit.`
      );
    }
    declaredTotal += size;
    if (declaredTotal > maxTotalBytes) {
      throw new Error(
        `Archive rejected: total uncompressed size exceeds ${maxTotalBytes} bytes (possible zip bomb).`
      );
    }
  }

  const result: SafeExtractResult = { extracted: 0, skipped: [], totalBytes: 0 };
  fs.mkdirSync(resolvedDest, { recursive: true });

  for (const entry of entries) {
    const name = entry.entryName;

    // Zip-Slip guard: the resolved target must stay inside destDir.
    const targetPath = path.resolve(resolvedDest, name);
    const rel = path.relative(resolvedDest, targetPath);
    if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
      result.skipped.push(name);
      continue;
    }

    // Symlink guard: never create links (they can point outside the sandbox).
    const attr = (entry.header as unknown as { attr?: number }).attr ?? 0;
    const unixMode = (attr >>> 16) & 0xffff;
    if ((unixMode & S_IFMT) === S_IFLNK) {
      result.skipped.push(name);
      continue;
    }

    if (entry.isDirectory) {
      fs.mkdirSync(targetPath, { recursive: true });
      continue;
    }

    const data = entry.getData();
    if (data.length > maxFileBytes) {
      result.skipped.push(name);
      continue;
    }
    result.totalBytes += data.length;
    if (result.totalBytes > maxTotalBytes) {
      throw new Error(
        `Archive rejected mid-extraction: total size exceeded ${maxTotalBytes} bytes (possible zip bomb).`
      );
    }

    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, data);
    result.extracted++;
  }

  return result;
}

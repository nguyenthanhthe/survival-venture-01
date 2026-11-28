const TEXT_DECODER_FATAL = new TextDecoder('utf-8', { fatal: true });

const BINARY_EXTENSIONS: ReadonlySet<string> = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.bmp',
  '.avif',
  '.pdf',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.mp3',
  '.mp4',
  '.mov',
  '.avi',
  '.webm',
  '.ogg',
  '.wav',
  '.zip',
  '.gz',
  '.tar',
  '.tgz',
  '.bz2',
  '.xz',
  '.7z',
  '.rar',
  '.wasm',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.pyc',
  '.class',
  '.jar',
  '.sqlite',
  '.db',
]);

function startsWithMagic(bytes: Uint8Array, sig: readonly number[]): boolean {
  if (bytes.length < sig.length) return false;
  for (let i = 0; i < sig.length; i += 1) {
    if (bytes[i] !== sig[i]) return false;
  }
  return true;
}

function isBinaryMimeOrExtension(pathOrMime?: string): boolean {
  if (!pathOrMime) return false;
  const lower = pathOrMime.trim().toLowerCase();
  if (
    lower.startsWith('image/') ||
    lower.startsWith('audio/') ||
    lower.startsWith('video/') ||
    lower.startsWith('font/') ||
    lower.includes('application/pdf') ||
    lower.includes('application/octet-stream') ||
    lower.includes('application/zip') ||
    lower.includes('application/gzip') ||
    lower.includes('application/wasm')
  ) {
    // Allow image/svg+xml as text
    if (lower.includes('svg')) return false;
    return true;
  }

  const base = lower.replace(/\\/g, '/').split('/').pop() ?? '';
  const dot = base.lastIndexOf('.');
  if (dot >= 0) {
    const ext = base.slice(dot);
    if (BINARY_EXTENSIONS.has(ext)) return true;
  }
  return false;
}

/**
 * Classifies whether a byte buffer is binary (PNG/JPEG/GIF/PDF/ZIP/GZIP/WASM/ELF/WOFF/SQLite,
 * known binary extension/MIME, NUL bytes, invalid UTF-8, or >5% C0 control bytes).
 * Preserves empty buffers and valid multi-byte UTF-8 (CJK, emojis, accented text) as text.
 */
export function isBinaryContent(bytes: Uint8Array, pathOrMime?: string): boolean {
  if (bytes.byteLength === 0) return false;
  if (isBinaryMimeOrExtension(pathOrMime)) return true;

  // Magic-byte signatures
  if (
    startsWithMagic(bytes, [0x89, 0x50, 0x4e, 0x47]) || // PNG
    startsWithMagic(bytes, [0xff, 0xd8, 0xff]) || // JPEG
    startsWithMagic(bytes, [0x47, 0x49, 0x46, 0x38]) || // GIF8
    startsWithMagic(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d]) || // %PDF-
    startsWithMagic(bytes, [0x50, 0x4b, 0x03, 0x04]) || // ZIP
    startsWithMagic(bytes, [0x1f, 0x8b]) || // GZIP
    startsWithMagic(bytes, [0x00, 0x61, 0x73, 0x6d]) || // WASM
    startsWithMagic(bytes, [0x7f, 0x45, 0x4c, 0x46]) || // ELF
    startsWithMagic(bytes, [0x77, 0x4f, 0x46, 0x46]) || // wOFF
    startsWithMagic(bytes, [0x77, 0x4f, 0x46, 0x32]) || // wOF2
    startsWithMagic(bytes, [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00]) // SQLite
  ) {
    return true;
  }

  const probeLen = Math.min(bytes.byteLength, 8192);
  let controlCount = 0;
  for (let i = 0; i < probeLen; i += 1) {
    const b = bytes[i] ?? 0;
    if (b === 0x00) return true; // NUL byte
    if ((b >= 0x01 && b <= 0x08) || (b >= 0x0e && b <= 0x1a) || (b >= 0x1c && b <= 0x1f)) {
      controlCount += 1;
    }
  }

  if (controlCount / probeLen > 0.05) {
    return true;
  }

  // Strict UTF-8 check
  try {
    TEXT_DECODER_FATAL.decode(bytes);
  } catch {
    return true;
  }

  return false;
}

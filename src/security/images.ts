export type RasterContentType = "image/png" | "image/jpeg" | "image/gif" | "image/webp";

export type RasterImageInfo = {
  contentType: RasterContentType;
  width: number;
  height: number;
};

export type NormalizeRasterPictureResult =
  | { ok: true; data: Buffer; contentType: RasterContentType }
  | { ok: false; reason: string };

export const RASTER_CONTENT_TYPES: ReadonlySet<string> = new Set<RasterContentType>([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
]);

export function isRasterContentType(value: string): value is RasterContentType {
  return RASTER_CONTENT_TYPES.has(value);
}

const MAX_ENCODED_BYTES = 5 * 1024 * 1024;
const MAX_DIMENSION = 4096;
const MAX_PIXELS = 16_000_000;

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const JPEG_SOF_MARKERS = new Set([0xc0, 0xc1, 0xc2]);

export function detectRasterImage(data: Uint8Array): RasterImageInfo | undefined {
  if (!(data instanceof Uint8Array)) return undefined;
  if (matchesBytes(data, 0, PNG_SIGNATURE)) return parsePng(data);
  if (matchesAscii(data, 0, "GIF87a") || matchesAscii(data, 0, "GIF89a")) return parseGif(data);
  if (matchesAscii(data, 0, "RIFF") && matchesAscii(data, 8, "WEBP")) return parseWebp(data);
  if (data.byteLength >= 2 && data[0] === 0xff && data[1] === 0xd8) return parseJpeg(data);
  return undefined;
}

export function normalizeRasterPicture(input: {
  data: Uint8Array | Buffer;
  contentType?: string;
}): NormalizeRasterPictureResult {
  if (!input || !(input.data instanceof Uint8Array)) {
    return { ok: false, reason: "Image data must be a Uint8Array or Buffer" };
  }

  let declared: string | undefined;
  if (input.contentType !== undefined) {
    if (typeof input.contentType !== "string") {
      return { ok: false, reason: "Content type must be a string" };
    }
    declared = normalizeContentType(input.contentType);
    if (declared === "image/svg+xml" || declared.startsWith("image/svg")) {
      return { ok: false, reason: "SVG images are not allowed; only raster images are supported" };
    }
    if (!declared.startsWith("image/")) {
      return { ok: false, reason: "Content type must start with image/" };
    }
  }

  const data = input.data;
  if (data.byteLength === 0) {
    return { ok: false, reason: "Image data is empty" };
  }
  if (data.byteLength > MAX_ENCODED_BYTES) {
    return { ok: false, reason: "Image exceeds the 5 MiB size limit" };
  }

  const detected = detectRasterImage(data);
  if (!detected) {
    return {
      ok: false,
      reason: "Unsupported, invalid, or truncated image; only PNG, JPEG, GIF, and WebP raster images are allowed",
    };
  }
  if (declared !== undefined && declared !== detected.contentType) {
    return {
      ok: false,
      reason: `Content type ${declared} does not match detected ${detected.contentType}`,
    };
  }
  if (detected.width <= 0 || detected.height <= 0) {
    return { ok: false, reason: "Image dimensions must be positive" };
  }
  if (detected.width > MAX_DIMENSION || detected.height > MAX_DIMENSION) {
    return { ok: false, reason: "Image dimensions exceed the 4096 pixel limit" };
  }
  if (detected.width * detected.height > MAX_PIXELS) {
    return { ok: false, reason: "Image exceeds the 16,000,000 pixel limit" };
  }

  const copy = Buffer.allocUnsafeSlow(data.byteLength);
  copy.set(data);
  return { ok: true, data: copy, contentType: detected.contentType };
}

function normalizeContentType(contentType: string): string {
  return (contentType.split(";", 1)[0] ?? "").trim().toLowerCase();
}

function parsePng(data: Uint8Array): RasterImageInfo | undefined {
  if (data.byteLength < 24) return undefined;
  if (readU32BE(data, 8) !== 13 || !matchesAscii(data, 12, "IHDR")) return undefined;
  const width = readU32BE(data, 16);
  const height = readU32BE(data, 20);
  if (width === 0 || height === 0) return undefined;
  return { contentType: "image/png", width, height };
}

function parseGif(data: Uint8Array): RasterImageInfo | undefined {
  if (data.byteLength < 13) return undefined;
  const width = readU16LE(data, 6);
  const height = readU16LE(data, 8);
  if (width === 0 || height === 0) return undefined;
  return { contentType: "image/gif", width, height };
}

function parseJpeg(data: Uint8Array): RasterImageInfo | undefined {
  if (data.byteLength < 4 || data[0] !== 0xff || data[1] !== 0xd8) return undefined;
  let offset = 2;

  while (offset < data.byteLength) {
    if (data[offset] !== 0xff) return undefined;
    while (offset < data.byteLength && data[offset] === 0xff) offset++;
    if (offset >= data.byteLength) return undefined;

    const marker = data[offset]!;
    offset++;
    if (marker === 0x00) return undefined;
    if (marker === 0xd9 || marker === 0xda) return undefined;
    if (marker === 0x01 || marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7)) continue;

    if (offset + 2 > data.byteLength) return undefined;
    const segmentLength = readU16BE(data, offset);
    if (segmentLength < 2 || offset + segmentLength > data.byteLength) return undefined;

    if (JPEG_SOF_MARKERS.has(marker)) {
      if (segmentLength < 8) return undefined;
      const height = readU16BE(data, offset + 3);
      const width = readU16BE(data, offset + 5);
      if (width === 0 || height === 0) return undefined;
      return { contentType: "image/jpeg", width, height };
    }

    offset += segmentLength;
  }

  return undefined;
}

function parseWebp(data: Uint8Array): RasterImageInfo | undefined {
  if (data.byteLength < 20) return undefined;
  const chunkSize = readU32LE(data, 16);
  const payloadStart = 20;
  if (chunkSize > data.byteLength - payloadStart) return undefined;

  if (matchesAscii(data, 12, "VP8 ")) {
    if (chunkSize < 10) return undefined;
    if (data[23] !== 0x9d || data[24] !== 0x01 || data[25] !== 0x2a) return undefined;
    const width = readU16LE(data, 26) & 0x3fff;
    const height = readU16LE(data, 28) & 0x3fff;
    if (width === 0 || height === 0) return undefined;
    return { contentType: "image/webp", width, height };
  }

  if (matchesAscii(data, 12, "VP8L")) {
    if (chunkSize < 5 || data[20] !== 0x2f) return undefined;
    const bits = readU32LE(data, 21);
    if (bits >>> 29 !== 0) return undefined;
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >>> 14) & 0x3fff) + 1;
    return { contentType: "image/webp", width, height };
  }

  if (matchesAscii(data, 12, "VP8X")) {
    if (chunkSize < 10) return undefined;
    const width = readU24LE(data, 24) + 1;
    const height = readU24LE(data, 27) + 1;
    return { contentType: "image/webp", width, height };
  }

  return undefined;
}

function matchesAscii(data: Uint8Array, offset: number, text: string): boolean {
  if (offset < 0 || offset + text.length > data.byteLength) return false;
  for (let index = 0; index < text.length; index++) {
    if (data[offset + index] !== text.charCodeAt(index)) return false;
  }
  return true;
}

function matchesBytes(data: Uint8Array, offset: number, bytes: readonly number[]): boolean {
  if (offset < 0 || offset + bytes.length > data.byteLength) return false;
  for (let index = 0; index < bytes.length; index++) {
    if (data[offset + index] !== bytes[index]) return false;
  }
  return true;
}

function readU16BE(data: Uint8Array, offset: number): number {
  return (data[offset]! << 8) | data[offset + 1]!;
}

function readU16LE(data: Uint8Array, offset: number): number {
  return data[offset]! | (data[offset + 1]! << 8);
}

function readU24LE(data: Uint8Array, offset: number): number {
  return data[offset]! | (data[offset + 1]! << 8) | (data[offset + 2]! << 16);
}

function readU32BE(data: Uint8Array, offset: number): number {
  return (
    ((data[offset]! << 24) |
      (data[offset + 1]! << 16) |
      (data[offset + 2]! << 8) |
      data[offset + 3]!) >>>
    0
  );
}

function readU32LE(data: Uint8Array, offset: number): number {
  return (
    (data[offset]! |
      (data[offset + 1]! << 8) |
      (data[offset + 2]! << 16) |
      (data[offset + 3]! << 24)) >>>
    0
  );
}

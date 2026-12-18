import { describe, expect, it } from "vitest";
import {
  RASTER_CONTENT_TYPES,
  detectRasterImage,
  isRasterContentType,
  normalizeRasterPicture,
  type RasterContentType,
} from "./images.js";

function writeAscii(target: Uint8Array, offset: number, text: string): void {
  for (let index = 0; index < text.length; index++) {
    target[offset + index] = text.charCodeAt(index);
  }
}

function writeU16BE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = (value >>> 8) & 0xff;
  target[offset + 1] = value & 0xff;
}

function writeU16LE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
}

function writeU24LE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
  target[offset + 2] = (value >>> 16) & 0xff;
}

function writeU32BE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = (value >>> 24) & 0xff;
  target[offset + 1] = (value >>> 16) & 0xff;
  target[offset + 2] = (value >>> 8) & 0xff;
  target[offset + 3] = value & 0xff;
}

function writeU32LE(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
  target[offset + 2] = (value >>> 16) & 0xff;
  target[offset + 3] = (value >>> 24) & 0xff;
}

function makePng(width: number, height: number): Uint8Array {
  const bytes = new Uint8Array(33);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  writeU32BE(bytes, 8, 13);
  writeAscii(bytes, 12, "IHDR");
  writeU32BE(bytes, 16, width);
  writeU32BE(bytes, 20, height);
  bytes.set([8, 6, 0, 0, 0], 24);
  return bytes;
}

function makeGif(width: number, height: number, version: "87a" | "89a" = "89a"): Uint8Array {
  const bytes = new Uint8Array(13);
  writeAscii(bytes, 0, `GIF${version}`);
  writeU16LE(bytes, 6, width);
  writeU16LE(bytes, 8, height);
  return bytes;
}

function makeJpeg(
  width: number,
  height: number,
  sofMarker = 0xc0,
  includeApp0 = false,
): Uint8Array {
  const app0 = includeApp0
    ? [
        0xff, 0xe0, 0x00, 0x10,
        0x4a, 0x46, 0x49, 0x46, 0x00,
        0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
      ]
    : [];
  const sof = [
    0xff, sofMarker,
    0x00, 0x0b,
    0x08,
    (height >>> 8) & 0xff, height & 0xff,
    (width >>> 8) & 0xff, width & 0xff,
    0x01,
    0x01, 0x11, 0x00,
  ];
  return Uint8Array.from([0xff, 0xd8, ...app0, ...sof]);
}

function makeRiffWebp(chunkId: string, payload: Uint8Array): Uint8Array {
  const paddedSize = payload.length + (payload.length % 2);
  const bytes = new Uint8Array(20 + paddedSize);
  writeAscii(bytes, 0, "RIFF");
  writeU32LE(bytes, 4, bytes.length - 8);
  writeAscii(bytes, 8, "WEBP");
  writeAscii(bytes, 12, chunkId);
  writeU32LE(bytes, 16, payload.length);
  bytes.set(payload, 20);
  return bytes;
}

function makeVp8(width: number, height: number): Uint8Array {
  const payload = new Uint8Array(10);
  payload.set([0x10, 0x00, 0x00, 0x9d, 0x01, 0x2a], 0);
  writeU16LE(payload, 6, width & 0x3fff);
  writeU16LE(payload, 8, height & 0x3fff);
  return makeRiffWebp("VP8 ", payload);
}

function makeVp8l(width: number, height: number): Uint8Array {
  const payload = new Uint8Array(5);
  payload[0] = 0x2f;
  const bits = ((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14);
  writeU32LE(payload, 1, bits >>> 0);
  return makeRiffWebp("VP8L", payload);
}

function makeVp8x(width: number, height: number): Uint8Array {
  const payload = new Uint8Array(10);
  writeU24LE(payload, 4, width - 1);
  writeU24LE(payload, 7, height - 1);
  return makeRiffWebp("VP8X", payload);
}

describe("detectRasterImage", () => {
  it("detects PNG dimensions from the IHDR chunk", () => {
    expect(detectRasterImage(makePng(640, 480))).toEqual({
      contentType: "image/png",
      width: 640,
      height: 480,
    });
  });

  it("detects GIF87a and GIF89a logical screen dimensions", () => {
    expect(detectRasterImage(makeGif(32, 24, "87a"))).toEqual({
      contentType: "image/gif",
      width: 32,
      height: 24,
    });
    expect(detectRasterImage(makeGif(120, 90, "89a"))).toEqual({
      contentType: "image/gif",
      width: 120,
      height: 90,
    });
  });

  it("detects JPEG dimensions from SOF0, SOF1, and SOF2 markers", () => {
    for (const marker of [0xc0, 0xc1, 0xc2]) {
      expect(detectRasterImage(makeJpeg(300, 200, marker))).toEqual({
        contentType: "image/jpeg",
        width: 300,
        height: 200,
      });
    }
  });

  it("walks JPEG segments safely before finding SOF", () => {
    expect(detectRasterImage(makeJpeg(321, 123, 0xc0, true))).toEqual({
      contentType: "image/jpeg",
      width: 321,
      height: 123,
    });

    const withFillBytes = makeJpeg(10, 20);
    const prefixed = Uint8Array.from([
      0xff, 0xd8,
      0xff, 0xff, 0xd8,
      0xff, 0xff, 0xc0,
      ...withFillBytes.slice(4),
    ]);
    expect(detectRasterImage(prefixed)).toEqual({
      contentType: "image/jpeg",
      width: 10,
      height: 20,
    });
  });

  it("detects WebP dimensions from VP8, VP8L, and VP8X chunks", () => {
    expect(detectRasterImage(makeVp8(320, 240))).toEqual({
      contentType: "image/webp",
      width: 320,
      height: 240,
    });
    expect(detectRasterImage(makeVp8l(400, 300))).toEqual({
      contentType: "image/webp",
      width: 400,
      height: 300,
    });
    expect(detectRasterImage(makeVp8x(1920, 1080))).toEqual({
      contentType: "image/webp",
      width: 1920,
      height: 1080,
    });
  });

  it("returns undefined for zero dimensions and malformed headers", () => {
    expect(detectRasterImage(new Uint8Array())).toBeUndefined();
    expect(detectRasterImage(makePng(0, 1))).toBeUndefined();
    expect(detectRasterImage(makePng(1, 0))).toBeUndefined();
    expect(detectRasterImage(makeGif(0, 1))).toBeUndefined();
    expect(detectRasterImage(makeGif(1, 0))).toBeUndefined();
    expect(detectRasterImage(makeJpeg(0, 1))).toBeUndefined();
    expect(detectRasterImage(makeJpeg(1, 0))).toBeUndefined();
    expect(detectRasterImage(makeVp8(0, 1))).toBeUndefined();

    const badPngType = makePng(1, 1);
    badPngType[12] = 0x58;
    expect(detectRasterImage(badPngType)).toBeUndefined();

    expect(detectRasterImage(Uint8Array.from([0xff, 0xd8, 0xff, 0xc0, 0x00, 0x00]))).toBeUndefined();
    expect(detectRasterImage(Uint8Array.from([0xff, 0xd8, 0xff, 0xc0, 0xff, 0xff]))).toBeUndefined();
    expect(detectRasterImage(Uint8Array.from([0xff, 0xd8, 0xff, 0xda, 0x00, 0x02]))).toBeUndefined();

    const badVp8Start = makeVp8(1, 1);
    badVp8Start[23] = 0x00;
    expect(detectRasterImage(badVp8Start)).toBeUndefined();

    const badVp8lSignature = makeVp8l(1, 1);
    badVp8lSignature[20] = 0x00;
    expect(detectRasterImage(badVp8lSignature)).toBeUndefined();
  });

  it("returns undefined for truncated headers", () => {
    const cases: Array<[string, Uint8Array]> = [
      ["PNG", makePng(1, 1).slice(0, 20)],
      ["GIF", makeGif(1, 1).slice(0, 10)],
      ["JPEG", makeJpeg(1, 1).slice(0, 8)],
      ["WebP VP8", makeVp8(1, 1).slice(0, 24)],
      ["WebP VP8L", makeVp8l(1, 1).slice(0, 22)],
      ["WebP VP8X", makeVp8x(1, 1).slice(0, 26)],
    ];

    for (const [label, data] of cases) {
      expect(detectRasterImage(data), label).toBeUndefined();
    }
  });
});

describe("normalizeRasterPicture", () => {
  it("returns canonical copies of supported raster images", () => {
    const cases: Array<[RasterContentType, Uint8Array]> = [
      ["image/png", makePng(2, 2)],
      ["image/jpeg", makeJpeg(2, 2)],
      ["image/gif", makeGif(2, 2)],
      ["image/webp", makeVp8(2, 2)],
    ];

    for (const [contentType, data] of cases) {
      const result = normalizeRasterPicture({ data, contentType });
      if (!result.ok) throw new Error(result.reason);
      expect(result.contentType).toBe(contentType);
      expect(Buffer.isBuffer(result.data)).toBe(true);
      expect(result.data.equals(Buffer.from(data))).toBe(true);
      expect(result.data).not.toBe(data);
      expect(result.data.buffer).not.toBe(data.buffer);
    }
  });

  it("derives the content type from magic bytes when it is omitted", () => {
    const data = makeVp8l(3, 4);
    const result = normalizeRasterPicture({ data });
    if (!result.ok) throw new Error(result.reason);
    expect(result.contentType).toBe("image/webp");
    expect(result.data.equals(Buffer.from(data))).toBe(true);
  });

  it("accepts Buffer input without sharing or mutating the source bytes", () => {
    const source = Buffer.from(makePng(2, 2));
    const result = normalizeRasterPicture({ data: source, contentType: "image/png" });
    if (!result.ok) throw new Error(result.reason);
    expect(result.data).not.toBe(source);
    expect(result.data.buffer).not.toBe(source.buffer);
    source[0] = 0;
    expect(result.data[0]).toBe(0x89);
  });

  it("normalizes declared content type case and parameters", () => {
    const result = normalizeRasterPicture({
      data: makeGif(2, 3),
      contentType: " IMAGE/GIF; charset=binary ",
    });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.contentType).toBe("image/gif");
  });

  it("rejects a declared image type that does not match the detected format", () => {
    const result = normalizeRasterPicture({
      data: makePng(1, 1),
      contentType: "image/jpeg",
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/match/i);
  });

  it("rejects non-image content types even when the bytes are a raster image", () => {
    const result = normalizeRasterPicture({
      data: makePng(1, 1),
      contentType: "application/octet-stream",
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/content type/i);
  });

  it("rejects SVG with a clear reason", () => {
    const svg = new TextEncoder().encode(
      '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"></svg>',
    );
    const result = normalizeRasterPicture({
      data: svg,
      contentType: "image/svg+xml; charset=utf-8",
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/svg/i);

    const declaredSvg = normalizeRasterPicture({
      data: makePng(1, 1),
      contentType: "IMAGE/SVG+XML",
    });
    expect(declaredSvg.ok).toBe(false);
    if (declaredSvg.ok) return;
    expect(declaredSvg.reason).toMatch(/svg/i);
  });

  it("rejects SVG, HTML, XML, and random data disguised with an image MIME type", () => {
    const cases: Array<[string, Uint8Array]> = [
      ["SVG", new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>')],
      ["HTML", new TextEncoder().encode("<!doctype html><html><body>hello</body></html>")],
      ["XML", new TextEncoder().encode('<?xml version="1.0"?><root><item /></root>')],
      ["random", Uint8Array.from([0x00, 0x01, 0x02, 0x03, 0xde, 0xad, 0xbe, 0xef])],
    ];

    for (const [label, data] of cases) {
      expect(detectRasterImage(data), label).toBeUndefined();
      const result = normalizeRasterPicture({ data, contentType: "image/png" });
      expect(result.ok, label).toBe(false);
    }
  });

  it("rejects truncated headers", () => {
    const cases: Array<[string, Uint8Array, RasterContentType]> = [
      ["PNG", makePng(1, 1).slice(0, 20), "image/png"],
      ["GIF", makeGif(1, 1).slice(0, 10), "image/gif"],
      ["JPEG", makeJpeg(1, 1).slice(0, 8), "image/jpeg"],
      ["WebP VP8", makeVp8(1, 1).slice(0, 24), "image/webp"],
      ["WebP VP8L", makeVp8l(1, 1).slice(0, 22), "image/webp"],
      ["WebP VP8X", makeVp8x(1, 1).slice(0, 26), "image/webp"],
    ];

    for (const [label, data, contentType] of cases) {
      const result = normalizeRasterPicture({ data, contentType });
      expect(result.ok, label).toBe(false);
      if (result.ok) continue;
      expect(result.reason, label).toMatch(/unsupported|invalid|truncated/i);
    }
  });

  it("rejects empty data", () => {
    const result = normalizeRasterPicture({ data: new Uint8Array(), contentType: "image/png" });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/empty/i);
  });

  it("rejects dimensions above 4096 pixels on either axis", () => {
    const cases: Array<[string, Uint8Array, RasterContentType]> = [
      ["PNG width", makePng(4097, 1), "image/png"],
      ["PNG height", makePng(1, 4097), "image/png"],
      ["GIF", makeGif(1, 4097), "image/gif"],
      ["JPEG", makeJpeg(4097, 1), "image/jpeg"],
      ["WebP VP8", makeVp8(4097, 1), "image/webp"],
      ["WebP VP8X", makeVp8x(1, 4097), "image/webp"],
    ];

    for (const [label, data, contentType] of cases) {
      const result = normalizeRasterPicture({ data, contentType });
      expect(result.ok, label).toBe(false);
      if (result.ok) continue;
      expect(result.reason, label).toMatch(/dimension/i);
    }
  });

  it("accepts the 4096 pixel dimension limit and the 16,000,000 pixel cap", () => {
    const cases: Array<[Uint8Array, RasterContentType]> = [
      [makePng(4096, 1), "image/png"],
      [makeJpeg(1, 4096), "image/jpeg"],
      [makeVp8x(4096, 1), "image/webp"],
      [makePng(4000, 4000), "image/png"],
    ];

    for (const [data, contentType] of cases) {
      expect(normalizeRasterPicture({ data, contentType }).ok).toBe(true);
    }
  });

  it("rejects images whose total pixels exceed 16,000,000", () => {
    const result = normalizeRasterPicture({
      data: makePng(4001, 4000),
      contentType: "image/png",
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/pixel/i);
  });

  it("enforces the 5 MiB encoded size limit", () => {
    const limit = 5 * 1024 * 1024;
    const atLimit = new Uint8Array(limit);
    atLimit.set(makePng(1, 1));
    expect(normalizeRasterPicture({ data: atLimit, contentType: "image/png" }).ok).toBe(true);

    const overLimit = new Uint8Array(limit + 1);
    overLimit.set(makePng(1, 1));
    const result = normalizeRasterPicture({ data: overLimit, contentType: "image/png" });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/size|5 MiB/i);
  });

  it("exposes canonical raster content type helpers", () => {
    expect([...RASTER_CONTENT_TYPES]).toEqual([
      "image/png",
      "image/jpeg",
      "image/gif",
      "image/webp",
    ]);
    expect(isRasterContentType("image/png")).toBe(true);
    expect(isRasterContentType("image/webp")).toBe(true);
    expect(isRasterContentType("image/svg+xml")).toBe(false);
    expect(isRasterContentType("image/jpg")).toBe(false);
  });
});

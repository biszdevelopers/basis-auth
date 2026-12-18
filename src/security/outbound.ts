import { lookup } from "node:dns/promises";
import type { LookupFunction } from "node:net";
import { Agent, fetch as undiciFetch, type RequestInit as UndiciRequestInit } from "undici";

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;

export interface OutboundPolicy {
  allowedPrivateHosts?: readonly string[];
  allowedPrivateCidrs?: readonly string[];
  timeoutMs?: number;
  maxBytes?: number;
}

export class OutboundError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "OutboundError";
  }
}

export class OutboundBlockedError extends OutboundError {
  constructor(message: string) {
    super(message);
    this.name = "OutboundBlockedError";
  }
}

export class OutboundPolicyError extends OutboundError {
  constructor(message: string) {
    super(message);
    this.name = "OutboundPolicyError";
  }
}

export class OutboundResponseTooLargeError extends OutboundError {
  readonly maxBytes: number;

  constructor(maxBytes: number) {
    super(`Response exceeds the maximum allowed size of ${maxBytes} bytes`);
    this.name = "OutboundResponseTooLargeError";
    this.maxBytes = maxBytes;
  }
}

type ParsedAddress =
  | { version: 4; value: number }
  | { version: 6; groups: number[]; mappedV4?: number };

interface ParsedCidr {
  version: 4 | 6;
  prefix: number;
  v4Base?: number;
  v6Groups?: number[];
}

interface ResolvedAddress {
  address: string;
  family: number;
}

function stripBrackets(address: string): string {
  const trimmed = address.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) return trimmed.slice(1, -1);
  return trimmed;
}

function parseIpv4(address: string): number | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = value * 256 + octet;
  }
  return value >>> 0;
}

function parseIpv6(address: string): number[] | null {
  let input = stripBrackets(address);
  const zoneIndex = input.indexOf("%");
  if (zoneIndex !== -1) input = input.slice(0, zoneIndex);
  if (input.length === 0) return null;

  const compressionParts = input.split("::");
  if (compressionParts.length > 2) return null;
  const hasCompression = compressionParts.length === 2;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (side === "") return [];
    const pieces = side.split(":");
    const groups: number[] = [];
    for (let index = 0; index < pieces.length; index++) {
      const piece = pieces[index]!;
      if (piece === "") return null;
      if (piece.includes(".")) {
        if (!allowIpv4Tail || index !== pieces.length - 1) return null;
        const ipv4 = parseIpv4(piece);
        if (ipv4 === null) return null;
        groups.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/i.test(piece)) return null;
      groups.push(Number.parseInt(piece, 16));
    }
    return groups;
  };

  if (!hasCompression) {
    const groups = parseSide(input, true);
    return groups && groups.length === 8 ? groups : null;
  }

  const [left, right] = compressionParts;
  const leftGroups = parseSide(left ?? "", false);
  const rightGroups = parseSide(right ?? "", true);
  if (!leftGroups || !rightGroups) return null;
  const explicit = leftGroups.length + rightGroups.length;
  if (explicit >= 8) return null;
  return [
    ...leftGroups,
    ...new Array<number>(8 - explicit).fill(0),
    ...rightGroups,
  ];
}

function parseAddress(address: string): ParsedAddress | null {
  const withoutBrackets = stripBrackets(address);
  const ipv4 = parseIpv4(withoutBrackets);
  if (ipv4 !== null) return { version: 4, value: ipv4 };

  const groups = parseIpv6(withoutBrackets);
  if (!groups) return null;

  const mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (mapped) {
    return {
      version: 6,
      groups,
      mappedV4: ((groups[6]! << 16) | groups[7]!) >>> 0,
    };
  }
  return { version: 6, groups };
}

function ipv4Cidr(base: string, prefix: number): { base: number; mask: number } {
  const value = parseIpv4(base);
  if (value === null) throw new Error("Invalid IPv4 network constant");
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return { base: ((value & mask) >>> 0), mask };
}

const PRIVATE_IPV4_RANGES = [
  ipv4Cidr("0.0.0.0", 8),
  ipv4Cidr("10.0.0.0", 8),
  ipv4Cidr("100.64.0.0", 10),
  ipv4Cidr("127.0.0.0", 8),
  ipv4Cidr("169.254.0.0", 16),
  ipv4Cidr("172.16.0.0", 12),
  ipv4Cidr("192.0.0.0", 24),
  ipv4Cidr("192.0.2.0", 24),
  ipv4Cidr("192.88.99.0", 24),
  ipv4Cidr("192.168.0.0", 16),
  ipv4Cidr("198.18.0.0", 15),
  ipv4Cidr("198.51.100.0", 24),
  ipv4Cidr("203.0.113.0", 24),
  ipv4Cidr("224.0.0.0", 4),
  ipv4Cidr("240.0.0.0", 4),
] as const;

function isPrivateIpv4(value: number): boolean {
  return PRIVATE_IPV4_RANGES.some(
    (range) => ((value & range.mask) >>> 0) === range.base,
  );
}

function isPrivateIpv6(groups: readonly number[], mappedV4?: number): boolean {
  if (mappedV4 !== undefined) return isPrivateIpv4(mappedV4);

  const first = groups[0]!;
  const second = groups[1]!;

  if (groups.slice(0, 6).every((group) => group === 0)) return true;
  if ((first & 0xe000) !== 0x2000) return true;
  if (first === 0x2001 && (second & 0xfe00) === 0) return true;
  if (first === 0x2001 && second === 0x0db8) return true;
  if (first === 0x2002) return true;
  if (first === 0x3fff && (second & 0xf000) === 0) return true;
  return false;
}

function isParsedPrivateAddress(address: ParsedAddress): boolean {
  if (address.version === 4) return isPrivateIpv4(address.value);
  return isPrivateIpv6(address.groups, address.mappedV4);
}

export function isPrivateAddress(address: string): boolean {
  const parsed = parseAddress(address);
  return parsed === null ? false : isParsedPrivateAddress(parsed);
}

function parseCidr(value: string): ParsedCidr | null {
  const parts = value.trim().split("/");
  if (parts.length !== 2) return null;
  const [rawAddress, rawPrefix] = parts;
  if (!rawAddress || !rawPrefix || !/^\d{1,3}$/.test(rawPrefix)) return null;
  const prefix = Number(rawPrefix);
  const parsed = parseAddress(rawAddress);
  if (!parsed) return null;

  if (parsed.version === 4) {
    if (prefix > 32) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return {
      version: 4,
      prefix,
      v4Base: ((parsed.value & mask) >>> 0),
    };
  }

  if (prefix > 128) return null;
  const groups = parsed.groups.slice();
  const fullGroups = prefix >> 4;
  const remainingBits = prefix & 15;
  for (let index = fullGroups; index < 8; index++) {
    if (index === fullGroups && remainingBits > 0) {
      const mask = (0xffff << (16 - remainingBits)) & 0xffff;
      groups[index] = groups[index]! & mask;
    } else {
      groups[index] = 0;
    }
  }
  return { version: 6, prefix, v6Groups: groups };
}

function matchesIpv4Cidr(value: number, cidr: ParsedCidr): boolean {
  const mask = cidr.prefix === 0 ? 0 : (0xffffffff << (32 - cidr.prefix)) >>> 0;
  return ((value & mask) >>> 0) === cidr.v4Base;
}

function matchesIpv6Cidr(groups: readonly number[], cidr: ParsedCidr): boolean {
  const cidrGroups = cidr.v6Groups!;
  const fullGroups = cidr.prefix >> 4;
  const remainingBits = cidr.prefix & 15;
  for (let index = 0; index < fullGroups; index++) {
    if (groups[index] !== cidrGroups[index]) return false;
  }
  if (remainingBits > 0) {
    const mask = (0xffff << (16 - remainingBits)) & 0xffff;
    if (((groups[fullGroups]! ^ cidrGroups[fullGroups]!) & mask) !== 0) return false;
  }
  return true;
}

function matchesCidr(address: ParsedAddress, cidr: ParsedCidr): boolean {
  if (cidr.version === 4) {
    if (address.version === 4) return matchesIpv4Cidr(address.value, cidr);
    return address.mappedV4 !== undefined && matchesIpv4Cidr(address.mappedV4, cidr);
  }
  if (address.version !== 6) return false;
  return matchesIpv6Cidr(address.groups, cidr);
}

function normalizeHost(host: string): string {
  let normalized = host.trim().toLowerCase();
  if (normalized.startsWith("[") && normalized.endsWith("]")) {
    normalized = normalized.slice(1, -1);
  }
  while (normalized.endsWith(".")) normalized = normalized.slice(0, -1);
  return normalized;
}

function isValidHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  if (parseAddress(host)) return false;
  const labels = host.split(".");
  if (labels.every((label) => /^\d+$/.test(label))) return false;
  return labels.every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
  );
}

function normalizeAllowlistHost(entry: string): string | null {
  const normalized = normalizeHost(entry);
  if (!normalized) return null;
  if (normalized.startsWith("*.")) {
    const suffix = normalized.slice(2);
    return isValidHostname(suffix) ? `*.${suffix}` : null;
  }
  if (normalized.includes("*")) return null;
  return isValidHostname(normalized) ? normalized : null;
}

export function parseOutboundPrivateAllowlist(value: string | undefined): {
  hosts: string[];
  cidrs: string[];
} {
  const hosts: string[] = [];
  const cidrs: string[] = [];
  if (value === undefined) return { hosts, cidrs };

  for (const rawEntry of value.split(",")) {
    const entry = rawEntry.trim();
    if (!entry) continue;
    if (entry.includes("/")) {
      if (!parseCidr(entry)) {
        throw new OutboundPolicyError("Invalid CIDR in outbound private allowlist");
      }
      cidrs.push(entry.toLowerCase());
    } else {
      const host = normalizeAllowlistHost(entry);
      if (!host) {
        throw new OutboundPolicyError("Invalid host in outbound private allowlist");
      }
      hosts.push(host);
    }
  }
  return { hosts, cidrs };
}

function normalizePolicyHosts(hosts: readonly string[] | undefined): string[] {
  return (hosts ?? []).map((host) => normalizeHost(host)).filter((host) => host.length > 0);
}

function hostMatchesPattern(hostname: string, pattern: string): boolean {
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    return suffix.length > 0 && hostname.endsWith(`.${suffix}`);
  }
  return hostname === pattern;
}

function hostIsAllowed(hostname: string, patterns: readonly string[]): boolean {
  return patterns.some((pattern) => hostMatchesPattern(hostname, pattern));
}

function isAddressAllowed(
  hostname: string,
  address: ParsedAddress,
  allowedHosts: readonly string[],
  allowedCidrs: readonly ParsedCidr[],
): boolean {
  if (!isParsedPrivateAddress(address)) return true;
  if (hostIsAllowed(hostname, allowedHosts)) return true;
  return allowedCidrs.some((cidr) => matchesCidr(address, cidr));
}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
}

function createSignal(callerSignal: AbortSignal | null | undefined, timeoutMs: number): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!callerSignal) return timeoutSignal;

  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([callerSignal, timeoutSignal]);
  }

  const controller = new AbortController();
  for (const source of [callerSignal, timeoutSignal]) {
    if (source.aborted) {
      controller.abort(source.reason);
      return controller.signal;
    }
    source.addEventListener("abort", () => controller.abort(source.reason), { once: true });
  }
  return controller.signal;
}

async function resolveHostname(hostname: string, signal: AbortSignal): Promise<ResolvedAddress[]> {
  if (signal.aborted) throw abortReason(signal);

  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(abortReason(signal));
    signal.addEventListener("abort", onAbort, { once: true });
  });

  try {
    return await Promise.race([
      lookup(hostname, { all: true }),
      aborted,
    ]);
  } finally {
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

function createPinnedLookup(addresses: readonly ResolvedAddress[]): LookupFunction {
  return (hostname, options, callback) => {
    if (options.all) {
      callback(
        null,
        addresses.map(({ address, family }) => ({ address, family })),
      );
      return;
    }

    const requestedFamily =
      options.family === "IPv4" ? 4 : options.family === "IPv6" ? 6 : options.family;
    const selected =
      (requestedFamily !== undefined && requestedFamily !== 0
        ? addresses.find((entry) => entry.family === requestedFamily)
        : undefined) ?? addresses[0];
    if (!selected) {
      callback(new Error(`No validated address available for ${hostname}`), "");
      return;
    }
    callback(null, selected.address, selected.family);
  };
}

type FetchResponse = Awaited<ReturnType<typeof undiciFetch>>;

function readBody(response: FetchResponse, maxBytes: number): Promise<Uint8Array | null> {
  if (!response.body) return Promise.resolve(null);
  const reader = response.body.getReader();
  return (async () => {
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) throw new OutboundResponseTooLargeError(maxBytes);
        if (value.byteLength > 0) chunks.push(value);
      }
    } catch (error) {
      await reader.cancel().catch(() => undefined);
      throw error;
    } finally {
      reader.releaseLock();
    }
    return chunks.length === 0 ? null : Buffer.concat(chunks, total);
  })();
}

export async function safeFetch(
  input: string | URL,
  init?: RequestInit,
  policy?: OutboundPolicy,
): Promise<Response> {
  let url: URL;
  try {
    url = new URL(typeof input === "string" ? input : input.href);
  } catch {
    throw new OutboundBlockedError("Invalid URL");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new OutboundBlockedError("Only http and https URLs are allowed");
  }
  if (url.username !== "" || url.password !== "") {
    throw new OutboundBlockedError("URLs with embedded credentials are not allowed");
  }
  if (url.hash !== "" || url.href.includes("#")) {
    throw new OutboundBlockedError("URLs with fragments are not allowed");
  }
  const redirect = init?.redirect ?? "manual";
  if (redirect !== "manual" && redirect !== "error") {
    throw new OutboundBlockedError("Following redirects is not allowed");
  }

  const timeoutMs = policy?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = policy?.maxBytes ?? DEFAULT_MAX_BYTES;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new OutboundPolicyError("timeoutMs must be a positive finite number");
  }
  if (!Number.isFinite(maxBytes) || maxBytes < 0) {
    throw new OutboundPolicyError("maxBytes must be a non-negative finite number");
  }

  const allowedHosts = normalizePolicyHosts(policy?.allowedPrivateHosts);
  const allowedCidrs: ParsedCidr[] = [];
  for (const value of policy?.allowedPrivateCidrs ?? []) {
    const cidr = parseCidr(value);
    if (!cidr) throw new OutboundPolicyError("Invalid private CIDR in outbound policy");
    allowedCidrs.push(cidr);
  }

  const hostname = url.hostname;
  const matchHost = normalizeHost(hostname);
  const signal = createSignal(init?.signal, timeoutMs);
  const literalAddress = parseAddress(hostname);

  let resolved: ResolvedAddress[];
  if (literalAddress) {
    resolved = [{ address: stripBrackets(hostname), family: literalAddress.version }];
  } else {
    let lookupResults: ResolvedAddress[];
    try {
      lookupResults = await resolveHostname(hostname, signal);
    } catch (error) {
      if (signal.aborted) throw error;
      throw new OutboundBlockedError("Hostname could not be resolved");
    }
    if (lookupResults.length === 0) {
      throw new OutboundBlockedError("Hostname did not resolve to any address");
    }
    resolved = lookupResults;
  }

  const validated: ResolvedAddress[] = [];
  let sawPrivate = false;
  let sawPublic = false;
  for (const entry of resolved) {
    const parsed = parseAddress(entry.address);
    if (!parsed) throw new OutboundBlockedError("Resolved address is invalid");
    if (isParsedPrivateAddress(parsed)) sawPrivate = true;
    else sawPublic = true;
    if (!isAddressAllowed(matchHost, parsed, allowedHosts, allowedCidrs)) {
      throw new OutboundBlockedError("Blocked private or reserved address");
    }
    const family = parsed.version;
    const address = stripBrackets(entry.address);
    if (!validated.some((item) => item.address === address && item.family === family)) {
      validated.push({ address, family });
    }
  }
  if (sawPrivate && sawPublic) {
    throw new OutboundBlockedError("Mixed public and private DNS answers are not allowed");
  }

  const agent = new Agent({
    connect: {
      lookup: createPinnedLookup(validated),
    },
  });

  try {
    const requestInit: UndiciRequestInit = {
      ...(init as UndiciRequestInit | undefined),
      redirect,
      signal,
      dispatcher: agent,
    };
    const response = await undiciFetch(url, requestInit);
    const body = await readBody(response, maxBytes);
    const headers = new Headers();
    response.headers.forEach((value, key) => headers.append(key, value));
    return new Response(body ? new Uint8Array(body) : null, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  } finally {
    await Promise.resolve(agent.close()).catch(() => undefined);
  }
}

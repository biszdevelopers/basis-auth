import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  isPrivateAddress,
  OutboundBlockedError,
  OutboundPolicyError,
  OutboundResponseTooLargeError,
  parseOutboundPrivateAllowlist,
  safeFetch,
} from "./outbound.js";

const lookupMock = vi.hoisted(() => vi.fn());
vi.mock("node:dns/promises", () => ({ lookup: lookupMock }));

const openServers: Server[] = [];

async function startServer(handler: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  openServers.push(server);
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected a TCP address");
  return {
    url: `http://127.0.0.1:${address.port}`,
    port: address.port,
  };
}

async function rejectionOf(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("Expected promise to reject");
}

beforeEach(() => {
  lookupMock.mockReset();
});

afterEach(async () => {
  await Promise.all(
    openServers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.closeAllConnections();
          server.close(() => resolve());
        }),
    ),
  );
});

describe("isPrivateAddress", () => {
  it.each([
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.1",
    "100.64.0.1",
    "100.127.255.255",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.1",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "239.255.255.255",
    "240.0.0.1",
    "255.255.255.255",
  ])("detects private/reserved IPv4 %s", (address) => {
    expect(isPrivateAddress(address)).toBe(true);
  });

  it.each([
    "1.1.1.1",
    "8.8.8.8",
    "93.184.216.34",
    "100.63.255.255",
    "100.128.0.0",
    "172.15.255.255",
    "172.32.0.0",
    "192.0.1.1",
    "198.17.255.255",
    "198.20.0.0",
    "223.255.255.255",
  ])("allows global IPv4 %s", (address) => {
    expect(isPrivateAddress(address)).toBe(false);
  });

  it.each([
    "::",
    "::1",
    "[::1]",
    "fc00::1",
    "fd12:3456:789a::1",
    "fe80::1",
    "fe80::1%eth0",
    "fec0::1",
    "ff02::1",
    "100::1",
    "2001::1",
    "2001:2::1",
    "2001:db8::1",
    "2001:db8:ffff::1",
    "2002:7f00:1::",
    "3fff::1",
    "64:ff9b::7f00:1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:10.0.0.1",
    "::ffff:192.168.1.1",
    "[::ffff:127.0.0.1]",
  ])("detects private/reserved IPv6 %s", (address) => {
    expect(isPrivateAddress(address)).toBe(true);
  });

  it.each([
    "2606:4700:4700::1111",
    "[2606:4700:4700::1111]",
    "2001:4860:4860::8888",
    "2a00:1450:4001:81b::200e",
    "::ffff:8.8.8.8",
    "::ffff:808:808",
  ])("allows global IPv6 %s", (address) => {
    expect(isPrivateAddress(address)).toBe(false);
  });

  it.each(["", "not-an-ip", "999.1.1.1", "127.0.0.1.1", ":::", "gggg::1", "[::1"])(
    "returns false for malformed address %s",
    (address) => {
      expect(isPrivateAddress(address)).toBe(false);
    },
  );
});

describe("parseOutboundPrivateAllowlist", () => {
  it("returns empty lists for missing or empty input", () => {
    expect(parseOutboundPrivateAllowlist(undefined)).toEqual({ hosts: [], cidrs: [] });
    expect(parseOutboundPrivateAllowlist("")).toEqual({ hosts: [], cidrs: [] });
    expect(parseOutboundPrivateAllowlist(" , ")).toEqual({ hosts: [], cidrs: [] });
  });

  it("parses and normalizes hosts and CIDRs", () => {
    expect(
      parseOutboundPrivateAllowlist(
        " LocalHost , *.Internal.Example , 10.0.0.0/8 , fd00::/8 , 2001:DB8::/32 ",
      ),
    ).toEqual({
      hosts: ["localhost", "*.internal.example"],
      cidrs: ["10.0.0.0/8", "fd00::/8", "2001:db8::/32"],
    });
  });

  it("accepts edge prefix lengths", () => {
    expect(
      parseOutboundPrivateAllowlist("0.0.0.0/0, ::/0, 127.0.0.1/32, ::1/128"),
    ).toEqual({
      hosts: [],
      cidrs: ["0.0.0.0/0", "::/0", "127.0.0.1/32", "::1/128"],
    });
  });

  it.each([
    "10.0.0.0/33",
    "fd00::/129",
    "10.0.0.0/abc",
    "::1",
    "127.0.0.1",
    "not a host",
    "https://example.com",
    "*.internal.example/24",
    "*.",
    "*",
    "localhost:3000",
    "foo_bar.example",
  ])("throws for invalid entry %s", (entry) => {
    expect(() => parseOutboundPrivateAllowlist(entry)).toThrow(OutboundPolicyError);
  });
});

describe("safeFetch URL validation", () => {
  it.each([
    "ftp://example.com/file",
    "file:///etc/passwd",
    "data:text/plain,hello",
    "not a url",
  ])("rejects unsupported URL %s", async (value) => {
    const error = await rejectionOf(safeFetch(value));
    expect(error).toBeInstanceOf(OutboundBlockedError);
    expect(lookupMock).not.toHaveBeenCalled();
  });

  it("rejects embedded credentials without leaking them", async () => {
    const error = await rejectionOf(safeFetch("http://admin:super-secret@example.com/"));
    expect(error).toBeInstanceOf(OutboundBlockedError);
    expect((error as Error).message).not.toContain("super-secret");
    expect((error as Error).message).not.toContain("admin");
    expect(lookupMock).not.toHaveBeenCalled();
  });

  it("rejects URL fragments", async () => {
    const withFragment = await rejectionOf(safeFetch("http://example.com/path#section"));
    expect(withFragment).toBeInstanceOf(OutboundBlockedError);
    const emptyFragment = await rejectionOf(safeFetch("http://example.com/#"));
    expect(emptyFragment).toBeInstanceOf(OutboundBlockedError);
    expect(lookupMock).not.toHaveBeenCalled();
  });

  it("rejects explicit redirect following", async () => {
    const error = await rejectionOf(
      safeFetch("http://example.com/", { redirect: "follow" }),
    );
    expect(error).toBeInstanceOf(OutboundBlockedError);
    expect(lookupMock).not.toHaveBeenCalled();
  });
});

describe("safeFetch network policy", () => {
  it("pins the validated DNS address for an allowlisted private host", async () => {
    let requests = 0;
    const server = await startServer((req, res) => {
      requests += 1;
      res.writeHead(201, "Created", {
        "content-type": "text/plain",
        "x-outbound-test": "yes",
      });
      res.end("pong");
    });

    lookupMock
      .mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }])
      .mockResolvedValue([{ address: "203.0.114.10", family: 4 }]);

    const response = await safeFetch(
      `http://pinned.internal.test:${server.port}/ok`,
      undefined,
      { allowedPrivateHosts: ["*.internal.test"] },
    );

    expect(response.status).toBe(201);
    expect(response.statusText).toBe("Created");
    expect(response.headers.get("x-outbound-test")).toBe("yes");
    expect(await response.text()).toBe("pong");
    expect(requests).toBe(1);
    expect(lookupMock).toHaveBeenCalledTimes(1);
    expect(lookupMock).toHaveBeenCalledWith(
      "pinned.internal.test",
      expect.objectContaining({ all: true }),
    );
  });

  it("blocks private DNS resolutions by default", async () => {
    lookupMock.mockResolvedValue([{ address: "127.0.0.1", family: 4 }]);

    const error = await rejectionOf(safeFetch("http://internal.test/"));
    expect(error).toBeInstanceOf(OutboundBlockedError);
    expect(lookupMock).toHaveBeenCalledTimes(1);
  });

  it("rejects mixed public and private DNS answers", async () => {
    lookupMock.mockResolvedValue([
      { address: "93.184.216.34", family: 4 },
      { address: "10.0.0.5", family: 4 },
    ]);

    const error = await rejectionOf(safeFetch("http://mixed.test/"));
    expect(error).toBeInstanceOf(OutboundBlockedError);
  });

  it("rejects mixed answers even when the private address is allowlisted", async () => {
    lookupMock.mockResolvedValue([
      { address: "127.0.0.1", family: 4 },
      { address: "93.184.216.34", family: 4 },
    ]);

    const error = await rejectionOf(
      safeFetch("http://mixed.test/", undefined, {
        allowedPrivateHosts: ["mixed.test"],
      }),
    );
    expect(error).toBeInstanceOf(OutboundBlockedError);
  });

  it("allows private DNS resolutions matching an allowed CIDR", async () => {
    let requests = 0;
    const server = await startServer((_req, res) => {
      requests += 1;
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("cidr-ok");
    });
    lookupMock.mockResolvedValue([{ address: "127.0.0.1", family: 4 }]);

    const response = await safeFetch(
      `http://cidr.internal.test:${server.port}/ok`,
      undefined,
      { allowedPrivateCidrs: ["127.0.0.0/8"] },
    );

    expect(response.status).toBe(200);
    expect(await response.text()).toBe("cidr-ok");
    expect(requests).toBe(1);
  });

  it("rejects private DNS resolutions outside the allowed CIDR", async () => {
    lookupMock.mockResolvedValue([{ address: "127.0.0.1", family: 4 }]);

    const error = await rejectionOf(
      safeFetch("http://cidr.internal.test/", undefined, {
        allowedPrivateCidrs: ["10.0.0.0/8"],
      }),
    );
    expect(error).toBeInstanceOf(OutboundBlockedError);
  });

  it("does not match an apex host against a wildcard allowlist", async () => {
    lookupMock.mockResolvedValue([{ address: "127.0.0.1", family: 4 }]);

    const error = await rejectionOf(
      safeFetch("http://internal.test/", undefined, {
        allowedPrivateHosts: ["*.internal.test"],
      }),
    );
    expect(error).toBeInstanceOf(OutboundBlockedError);
  });

  it("forwards request options such as method, headers, and body", async () => {
    const server = await startServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({
          method: req.method,
          header: req.headers["x-outbound-init"],
          body: Buffer.concat(chunks).toString("utf8"),
        }));
      });
    });

    const response = await safeFetch(`${server.url}/echo`, {
      method: "POST",
      headers: { "x-outbound-init": "present", "content-type": "text/plain" },
      body: "payload",
    }, {
      allowedPrivateCidrs: ["127.0.0.0/8"],
    });

    expect(await response.json()).toEqual({
      method: "POST",
      header: "present",
      body: "payload",
    });
  });

  it("times out DNS resolution", async () => {
    lookupMock.mockImplementation(() => new Promise(() => undefined));

    const started = Date.now();
    const error = await rejectionOf(
      safeFetch("http://never-resolves.test/", undefined, { timeoutMs: 60 }),
    );

    expect(error).toBeInstanceOf(DOMException);
    expect((error as DOMException).name).toBe("TimeoutError");
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("blocks literal private IPs by default and allows CIDR-allowlisted literals", async () => {
    let requests = 0;
    const server = await startServer((_req, res) => {
      requests += 1;
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("literal-ok");
    });

    const blocked = await rejectionOf(safeFetch(`${server.url}/ok`));
    expect(blocked).toBeInstanceOf(OutboundBlockedError);
    expect(requests).toBe(0);

    const response = await safeFetch(`${server.url}/ok`, undefined, {
      allowedPrivateCidrs: ["127.0.0.1/32"],
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("literal-ok");
    expect(requests).toBe(1);
    expect(lookupMock).not.toHaveBeenCalled();
  });

  it.each([
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://169.254.169.254/latest/meta-data/",
  ])("blocks literal private target %s", async (target) => {
    const error = await rejectionOf(safeFetch(target));
    expect(error).toBeInstanceOf(OutboundBlockedError);
    expect(lookupMock).not.toHaveBeenCalled();
  });
});

describe("safeFetch response handling", () => {
  it("returns redirect responses without following them", async () => {
    let requests = 0;
    const server = await startServer((_req, res) => {
      requests += 1;
      res.writeHead(302, { location: "/other" });
      res.end();
    });

    const response = await safeFetch(`${server.url}/redirect`, undefined, {
      allowedPrivateCidrs: ["127.0.0.0/8"],
    });

    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/other");
    expect(requests).toBe(1);
  });

  it("preserves redirect: error", async () => {
    let requests = 0;
    const server = await startServer((_req, res) => {
      requests += 1;
      res.writeHead(302, { location: "/other" });
      res.end();
    });

    await expect(
      safeFetch(`${server.url}/redirect`, { redirect: "error" }, {
        allowedPrivateCidrs: ["127.0.0.0/8"],
      }),
    ).rejects.toThrow();
    expect(requests).toBe(1);
  });

  it("buffers the body and allows exactly maxBytes", async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("12345");
    });

    const response = await safeFetch(`${server.url}/exact`, undefined, {
      allowedPrivateCidrs: ["127.0.0.0/8"],
      maxBytes: 5,
    });
    expect(await response.text()).toBe("12345");
  });

  it("throws and cancels when a streamed body exceeds maxBytes", async () => {
    let writesClosed = false;
    const server = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("1234");
      res.write("567890");
      res.end();
      res.on("close", () => {
        writesClosed = true;
      });
    });

    const error = await rejectionOf(
      safeFetch(`${server.url}/large`, undefined, {
        allowedPrivateCidrs: ["127.0.0.0/8"],
        maxBytes: 5,
      }),
    );

    expect(error).toBeInstanceOf(OutboundResponseTooLargeError);
    expect((error as OutboundResponseTooLargeError).maxBytes).toBe(5);
    expect(writesClosed).toBe(true);
  });

  it("times out a stalled response", async () => {
    const server = await startServer(() => {
      // Leave the response pending until the client aborts.
    });

    const started = Date.now();
    const error = await rejectionOf(
      safeFetch(`${server.url}/slow`, undefined, {
        allowedPrivateCidrs: ["127.0.0.0/8"],
        timeoutMs: 60,
      }),
    );

    expect(error).toBeInstanceOf(DOMException);
    expect((error as DOMException).name).toBe("TimeoutError");
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("times out a stalled body stream", async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("partial");
      const timer = setTimeout(() => {
        if (!res.destroyed) res.end("late");
      }, 1000);
      res.on("close", () => clearTimeout(timer));
    });

    const started = Date.now();
    const error = await rejectionOf(
      safeFetch(`${server.url}/slow-body`, undefined, {
        allowedPrivateCidrs: ["127.0.0.0/8"],
        timeoutMs: 60,
      }),
    );

    expect(error).toBeInstanceOf(DOMException);
    expect((error as DOMException).name).toBe("TimeoutError");
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("honors a caller abort signal alongside the timeout", async () => {
    const server = await startServer(() => {
      // Leave the response pending until the caller aborts.
    });
    const controller = new AbortController();
    const pending = safeFetch(
      `${server.url}/abort`,
      { signal: controller.signal },
      {
        allowedPrivateCidrs: ["127.0.0.0/8"],
        timeoutMs: 5000,
      },
    );
    setTimeout(() => controller.abort(), 20);

    const error = await rejectionOf(pending);
    expect(error).toBeInstanceOf(DOMException);
    expect((error as DOMException).name).toBe("AbortError");
  });
});

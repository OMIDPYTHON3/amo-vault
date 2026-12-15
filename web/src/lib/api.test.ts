import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, auth, files, setCsrfToken } from "./api";

type FetchMock = ReturnType<typeof vi.fn>;

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function mockFetch(impl: FetchMock): FetchMock {
  vi.stubGlobal("fetch", impl);
  return impl;
}

function callOf(mock: FetchMock, index = 0): [string, RequestInit] {
  const call = mock.mock.calls[index];
  if (!call) throw new Error(`no fetch call at index ${index}`);
  return call as [string, RequestInit];
}

describe("api client", () => {
  beforeEach(() => {
    setCsrfToken(null);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends same-origin credentialed GET requests without a CSRF header", async () => {
    const mock = mockFetch(
      vi.fn(async () => jsonResponse({ status: "ok" })) as unknown as FetchMock,
    );
    await auth.status();
    const [url, init] = callOf(mock);
    expect(url).toBe("/api/auth/status");
    expect(init.method ?? "GET").toBe("GET");
    expect(init.credentials).toBe("same-origin");
    expect(init.redirect).toBe("error");
    const headers = init.headers as Record<string, string>;
    expect(headers.accept).toBe("application/json");
    expect(headers["x-csrf-token"]).toBeUndefined();
    expect(init.body).toBeUndefined();
  });

  it("attaches JSON content type and the CSRF token for unsafe methods", async () => {
    setCsrfToken("csrf-123");
    const mock = mockFetch(
      vi.fn(async () => jsonResponse({ ok: true })) as unknown as FetchMock,
    );
    await auth.login("hunter2");
    const [, init] = callOf(mock);
    expect(init.method).toBe("POST");
    const headers = init.headers as Record<string, string>;
    expect(headers["x-csrf-token"]).toBe("csrf-123");
    expect(headers["content-type"]).toBe("application/json");
    expect(JSON.parse(init.body as string)).toEqual({ password: "hunter2" });
  });

  it("drops the CSRF header again when the token is cleared", async () => {
    setCsrfToken("csrf-123");
    setCsrfToken(null);
    const mock = mockFetch(
      vi.fn(async () => jsonResponse({ items: [] })) as unknown as FetchMock,
    );
    await files.list();
    const [, init] = callOf(mock);
    expect((init.headers as Record<string, string>)["x-csrf-token"]).toBeUndefined();
  });

  it("throws ApiError with the server's public message", async () => {
    mockFetch(
      vi.fn(async () =>
        jsonResponse(
          { error: { code: "conflict", message: "Name already exists." } },
          409,
        ),
      ) as unknown as FetchMock,
    );
    await expect(files.list()).rejects.toMatchObject({
      name: "ApiError",
      status: 409,
      code: "conflict",
      message: "Name already exists.",
    });
    await expect(files.list()).rejects.toBeInstanceOf(ApiError);
  });

  it("falls back to a generic message for non-JSON errors", async () => {
    mockFetch(
      vi.fn(async () => new Response("upstream exploded", { status: 502 })) as unknown as FetchMock,
    );
    await expect(auth.status()).rejects.toMatchObject({
      status: 502,
      code: "http_502",
      message: "Request failed (502).",
    });
  });

  it("broadcasts an unauthorized event for 401 responses", async () => {
    const listener = vi.fn();
    window.addEventListener("amo:unauthorized", listener);
    mockFetch(
      vi.fn(async () =>
        jsonResponse({ error: { code: "unauthorized", message: "Sign in." } }, 401),
      ) as unknown as FetchMock,
    );
    await expect(auth.me()).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener("amo:unauthorized", listener);
  });

  it("does not broadcast unauthorized when the caller opts out", async () => {
    const listener = vi.fn();
    window.addEventListener("amo:unauthorized", listener);
    mockFetch(
      vi.fn(async () =>
        jsonResponse({ error: { code: "locked", message: "Locked." } }, 401),
      ) as unknown as FetchMock,
    );
    await expect(auth.status({ allowUnauthorized: true } as never)).rejects.toBeInstanceOf(
      ApiError,
    );
    expect(listener).not.toHaveBeenCalled();
    window.removeEventListener("amo:unauthorized", listener);
  });

  it("treats 204 as an empty success", async () => {
    mockFetch(
      vi.fn(async () => new Response(null, { status: 204 })) as unknown as FetchMock,
    );
    await expect(files.list()).resolves.toBeUndefined();
  });

  it("encodes query parameters and omits empty ones", async () => {
    const mock = mockFetch(
      vi.fn(async () =>
        jsonResponse({ items: [], total: 0, limit: 10, offset: 0 }),
      ) as unknown as FetchMock,
    );
    await files.list({ kind: "video", q: "a b&c", limit: 10, offset: 0 });
    const [url] = callOf(mock);
    expect(url).toContain("kind=video");
    expect(url).toContain("q=a+b%26c");
    expect(url).toContain("limit=10");
    expect(url).toContain("offset=0");
    expect(url).not.toContain("favorite=");
  });

  it("survives an empty 200 body", async () => {
    mockFetch(
      vi.fn(async () => new Response("", { status: 200 })) as unknown as FetchMock,
    );
    await expect(auth.status()).resolves.toBeNull();
  });
});

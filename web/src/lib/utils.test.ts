import { describe, expect, it } from "vitest";
import {
  extensionOf,
  formatBytes,
  formatClock,
  formatDuration,
  formatPercent,
  formatRelative,
  isImageName,
  stemOf,
} from "./utils";

describe("formatBytes", () => {
  it("returns a dash for missing or invalid values", () => {
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(undefined)).toBe("—");
    expect(formatBytes(Number.NaN)).toBe("—");
    expect(formatBytes(Infinity)).toBe("—");
    expect(formatBytes(-1)).toBe("—");
  });

  it("formats byte counts without decimals", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(1536)).toBe("1.5 KB");
  });

  it("scales through units", () => {
    expect(formatBytes(1024 ** 2)).toBe("1.0 MB");
    expect(formatBytes(1024 ** 3)).toBe("1.0 GB");
    expect(formatBytes(1024 ** 4)).toBe("1.0 TB");
  });

  it("drops decimals for large values", () => {
    expect(formatBytes(150 * 1024)).toBe("150 KB");
  });
});

describe("formatDuration", () => {
  it("handles invalid input", () => {
    expect(formatDuration(null)).toBe("—");
    expect(formatDuration(-5)).toBe("—");
    expect(formatDuration(Number.NaN)).toBe("—");
  });

  it("formats under an hour as m:ss", () => {
    expect(formatDuration(0)).toBe("0:00");
    expect(formatDuration(5_000)).toBe("0:05");
    expect(formatDuration(65_000)).toBe("1:05");
  });

  it("formats an hour or more as h:mm:ss", () => {
    expect(formatDuration(3_600_000)).toBe("1:00:00");
    expect(formatDuration(3_661_000)).toBe("1:01:01");
  });

  it("formats clock seconds", () => {
    expect(formatClock(90)).toBe("1:30");
    expect(formatClock(null)).toBe("—");
  });
});

describe("formatPercent", () => {
  it("clamps to 0..100", () => {
    expect(formatPercent(-10)).toBe("0%");
    expect(formatPercent(150)).toBe("100%");
    expect(formatPercent(Number.NaN)).toBe("0%");
  });

  it("uses one decimal below ten percent", () => {
    expect(formatPercent(4.25)).toBe("4.3%");
    expect(formatPercent(42.6)).toBe("43%");
  });
});

describe("formatRelative", () => {
  it("returns a dash for missing input", () => {
    expect(formatRelative(null)).toBe("—");
    expect(formatRelative(0)).toBe("—");
  });

  it("describes recent timestamps", () => {
    const now = Math.floor(Date.now() / 1000);
    expect(formatRelative(now - 10)).toBe("just now");
    expect(formatRelative(now - 300)).toBe("5 min ago");
    expect(formatRelative(now - 7200)).toBe("2 h ago");
    expect(formatRelative(now - 3 * 86400)).toBe("3 d ago");
  });
});

describe("filename helpers", () => {
  it("extracts lowercased extensions", () => {
    expect(extensionOf("Movie.MKV")).toBe("mkv");
    expect(extensionOf("archive.tar.gz")).toBe("gz");
    expect(extensionOf("noext")).toBe("");
    expect(extensionOf(".hidden")).toBe("");
    expect(extensionOf("trailing.")).toBe("");
  });

  it("strips the extension", () => {
    expect(stemOf("Movie.MKV")).toBe("Movie");
    expect(stemOf("noext")).toBe("noext");
    expect(stemOf("a.b.c")).toBe("a.b");
  });

  it("detects image names", () => {
    expect(isImageName("photo.JPG")).toBe(true);
    expect(isImageName("art.webp")).toBe(true);
    expect(isImageName("movie.mp4")).toBe(false);
    expect(isImageName("notes")).toBe(false);
  });
});

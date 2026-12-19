import { describe, expect, it, vi } from "vitest";
import { base64ToBytes, bytesToBase64, downloadBytes } from "./bytes";

describe("base64 transfer helpers", () => {
  it("round-trips binary content including NULs and high bytes", () => {
    const bytes = new Uint8Array([0, 255, 1, 128, 65, 0, 23]);
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
  });
  it("round-trips a payload larger than one btoa chunk", () => {
    const bytes = new Uint8Array(0x8000 * 2 + 17);
    for (let i = 0; i < bytes.length; i++) bytes[i] = i % 256;
    expect(base64ToBytes(bytesToBase64(bytes))).toEqual(bytes);
  });
  it("decodes empty content", () => {
    expect(base64ToBytes("")).toEqual(new Uint8Array(0));
  });
});

describe("downloadBytes", () => {
  it("defers URL.revokeObjectURL so browsers finish starting the download", () => {
    vi.useFakeTimers();
    const createObjectURL = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:test-url");
    const revokeObjectURL = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const anchor = { href: "", download: "", click: vi.fn(), remove: vi.fn() };
    vi.stubGlobal("document", {
      createElement: () => anchor,
      body: { appendChild: vi.fn() },
    });

    try {
      downloadBytes("report.html", new Uint8Array([65, 66]), "text/html");
      expect(anchor.download).toBe("report.html");
      expect(anchor.click).toHaveBeenCalledOnce();
      expect(anchor.remove).toHaveBeenCalledOnce();
      expect(revokeObjectURL).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1000);
      expect(revokeObjectURL).toHaveBeenCalledWith("blob:test-url");
    } finally {
      createObjectURL.mockRestore();
      revokeObjectURL.mockRestore();
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });
});

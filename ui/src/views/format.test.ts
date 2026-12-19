import { describe, expect, it } from "vitest";
import { ageOf, formatHostPort, interactPrompt, parseMaxPerHost } from "./format";

describe("ageOf", () => {
  it("formats seconds, minutes and hours", () => {
    const now = Date.now();
    expect(ageOf(new Date(now - 5_000).toISOString(), now)).toBe("5s");
    expect(ageOf(new Date(now - 90_000).toISOString(), now)).toBe("1m");
    expect(ageOf(new Date(now - 7_200_000).toISOString(), now)).toBe("2h");
  });

  it("never renders NaN for missing or garbage timestamps", () => {
    expect(ageOf(undefined, Date.now())).toBe("-");
    expect(ageOf("", Date.now())).toBe("-");
    expect(ageOf("not-a-date", Date.now())).toBe("-");
  });

  it("clock skew from the server clamps to zero", () => {
    expect(ageOf(new Date(Date.now() + 60_000).toISOString(), Date.now())).toBe("0s");
  });
});

describe("interactPrompt", () => {
  it("meterpreter sessions get the meterpreter prompt", () => {
    expect(interactPrompt("meterpreter", "4")).toBe("meterpreter 4 > ");
  });

  it("shell sessions must not claim to be meterpreter", () => {
    expect(interactPrompt("shell", "7")).toBe("7 sh > ");
    expect(interactPrompt("", "7")).toBe("7 sh > ");
  });
});

describe("formatHostPort", () => {
  it("formats IPv4 and hostnames without brackets", () => {
    expect(formatHostPort("10.0.0.5", 445)).toBe("10.0.0.5:445");
    expect(formatHostPort("db.internal", "5432")).toBe("db.internal:5432");
  });

  it("brackets raw IPv6 addresses without double-bracketing", () => {
    expect(formatHostPort("::1", 55553)).toBe("[::1]:55553");
    expect(formatHostPort("2001:db8::1", 4444)).toBe("[2001:db8::1]:4444");
    expect(formatHostPort("[::1]", 55553)).toBe("[::1]:55553");
  });
});

describe("parseMaxPerHost", () => {
  it("accepts integers from 1 to 50", () => {
    expect(parseMaxPerHost("1")).toBe(1);
    expect(parseMaxPerHost(" 10 ")).toBe(10);
    expect(parseMaxPerHost("50")).toBe(50);
  });

  it("rejects out-of-range, non-integer, and empty values", () => {
    expect(parseMaxPerHost("")).toBeUndefined();
    expect(parseMaxPerHost("0")).toBeUndefined();
    expect(parseMaxPerHost("51")).toBeUndefined();
    expect(parseMaxPerHost("-5")).toBeUndefined();
    expect(parseMaxPerHost("10.5")).toBeUndefined();
    expect(parseMaxPerHost("abc")).toBeUndefined();
  });
});

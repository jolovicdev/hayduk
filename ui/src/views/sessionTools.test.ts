import { describe, expect, it } from "vitest";
import {
  MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES, isValidForwardHost,
  joinRemote, parentRemote, parsePortForwards, parseProcesses,
} from "./sessionTools";

describe("parseProcesses", () => {
  it("reads meterpreter ps rows", () => {
    const out = [
      "Process List",
      "============",
      "",
      " PID   PPID  Name               Arch  Session  User              Path",
      " ---   ----  ----               ----  -------  ----              ----",
      " 4     0     System             x64   0",
      " 812   4     smss.exe           x64   0        NT AUTHORITY\\SYSTEM",
      " 2312  812   explorer.exe       x64   1        WS1\\alice",
    ].join("\n");
    const rows = parseProcesses(out);
    expect(rows.map(r => r.pid)).toEqual(["4", "812", "2312"]);
    expect(rows[2]).toMatchObject({ name: "explorer.exe", ppid: "812" });
  });
  it("ignores prose", () => {
    expect(parseProcesses("no processes here")).toEqual([]);
  });
});

describe("remote path navigation", () => {
  it("joins with the remote separator", () => {
    expect(joinRemote("/home/msfadmin", "docs", "/")).toBe("/home/msfadmin/docs");
    expect(joinRemote("C:\\Users", "alice", "\\")).toBe("C:\\Users\\alice");
    expect(joinRemote("C:\\", "Windows", "\\")).toBe("C:\\Windows");
    expect(joinRemote("/", "etc", "/")).toBe("/etc");
  });
  it("walks up to the root and stops there", () => {
    expect(parentRemote("/home/msfadmin", "/")).toBe("/home");
    expect(parentRemote("/home", "/")).toBe("/");
    expect(parentRemote("/", "/")).toBe("/");
    expect(parentRemote("C:\\Users\\alice", "\\")).toBe("C:\\Users");
    expect(parentRemote("C:\\Users", "\\")).toBe("C:\\");
    expect(parentRemote("C:\\", "\\")).toBe("C:\\");
  });
});

describe("parsePortForwards", () => {
  it("reads indexed forward rows", () => {
    const out = "Active Port Forwards\n====================\n\n   Index  Forward          Destination\n   -----  -------          -----------\n   1      *:3389           10.0.0.9:3389\n";
    expect(parsePortForwards(out)).toEqual([{ local: "*:3389", remote: "10.0.0.9:3389" }]);
  });

  it("reads IPv6 bracketed binds in arrow and indexed rows", () => {
    const out = [
      "1. [::1]:3389 -> [fd00::1]:3389",
      "   2      [fe80::1]:8080   10.0.0.9:80",
      "0.0.0.0:8443 => 10.0.0.2:443",
    ].join("\n");
    expect(parsePortForwards(out)).toEqual([
      { local: "[::1]:3389", remote: "[fd00::1]:3389" },
      { local: "[fe80::1]:8080", remote: "10.0.0.9:80" },
      { local: "0.0.0.0:8443", remote: "10.0.0.2:443" },
    ]);
  });

  it("reads 4-column Metasploit portfwd tables with Direction", () => {
    const out = [
      "Active Port Forwards",
      "====================",
      "",
      "   Index  Local          Remote           Direction",
      "   -----  -----          ------           ---------",
      "   1      0.0.0.0:18080  172.18.0.4:80    Forward",
      "   2      0.0.0.0:9090   127.0.0.1:9090   Reverse",
      "",
      "2 total active port forwards.",
    ].join("\n");
    expect(parsePortForwards(out)).toEqual([
      { local: "0.0.0.0:18080", remote: "172.18.0.4:80" },
      { local: "0.0.0.0:9090", remote: "127.0.0.1:9090", reverse: true },
    ]);
  });

  it("returns empty array when no forwards are listed", () => {
    expect(parsePortForwards("")).toEqual([]);
    expect(parsePortForwards("No active port forwards.")).toEqual([]);
  });
});

describe("isValidForwardHost", () => {
  it("accepts IPv4, IPv6, and hostnames", () => {
    expect(isValidForwardHost("10.0.0.5")).toBe(true);
    expect(isValidForwardHost("db.internal")).toBe(true);
    expect(isValidForwardHost("fd00::1")).toBe(true);
  });

  it("rejects empty, leading flags, quotes, whitespace, and control characters", () => {
    expect(isValidForwardHost("")).toBe(false);
    expect(isValidForwardHost("   ")).toBe(false);
    expect(isValidForwardHost("-R")).toBe(false);
    expect(isValidForwardHost("--flush")).toBe(false);
    expect(isValidForwardHost(`10.0.0.5"`)).toBe(false);
    expect(isValidForwardHost(`10.0.0.5'`)).toBe(false);
    expect(isValidForwardHost("10.0.0.5 -r evil")).toBe(false);
    expect(isValidForwardHost("10.0.0.5\nwhoami")).toBe(false);
    expect(isValidForwardHost("10.0.0.5\x00")).toBe(false);
  });
});

describe("upload limits", () => {
  it("uses 64 MiB cap and 384 KiB chunks", () => {
    expect(MAX_UPLOAD_BYTES).toBe(64 * 1024 * 1024);
    expect(UPLOAD_CHUNK_BYTES).toBe(384 * 1024);
  });
});

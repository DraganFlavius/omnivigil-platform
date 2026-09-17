import { describe, expect, it } from "vitest";
import { AppError } from "./errors.js";
import {
  assertOwnerWebhookUrl,
  assertPublicHttpUrl,
  assertRepositoryUrl,
  isPrivateOrLocalHostname,
  sanitizeRelativePath,
  sanitizeSourceMap,
} from "./input-guard.js";

describe("input-guard", () => {
  it("accepts public https URLs and rejects credentials", () => {
    expect(assertPublicHttpUrl("https://app.example.com/path")).toContain("https://app.example.com");
    expect(() => assertPublicHttpUrl("https://user:pass@app.example.com")).toThrow(AppError);
    expect(() => assertPublicHttpUrl("file:///etc/passwd")).toThrow(AppError);
    expect(() => assertPublicHttpUrl("javascript:alert(1)")).toThrow(AppError);
  });

  it("classifies loopback, RFC1918, and link-local hosts as private", () => {
    expect(isPrivateOrLocalHostname("127.0.0.1")).toBe(true);
    expect(isPrivateOrLocalHostname("10.1.2.3")).toBe(true);
    expect(isPrivateOrLocalHostname("192.168.0.8")).toBe(true);
    expect(isPrivateOrLocalHostname("169.254.169.254")).toBe(true);
    expect(isPrivateOrLocalHostname("metadata.google.internal")).toBe(true);
    expect(isPrivateOrLocalHostname("metadata")).toBe(true);
    expect(isPrivateOrLocalHostname("app.example.com")).toBe(false);
  });

  it("rejects owner webhook SSRF and non-https targets", () => {
    expect(assertOwnerWebhookUrl("https://hooks.example.com/ov")).toContain("https://hooks.example.com");
    expect(() => assertOwnerWebhookUrl("http://127.0.0.1")).toThrow(AppError);
    expect(() => assertOwnerWebhookUrl("http://169.254.169.254")).toThrow(AppError);
    expect(() => assertOwnerWebhookUrl("https://127.0.0.1")).toThrow(AppError);
    expect(() => assertOwnerWebhookUrl("https://169.254.169.254")).toThrow(AppError);
    expect(() => assertOwnerWebhookUrl("https://10.1.2.3/hook")).toThrow(AppError);
    expect(() => assertOwnerWebhookUrl("https://metadata.google.internal")).toThrow(AppError);
    expect(() => assertOwnerWebhookUrl("http://hooks.example.com/ov")).toThrow(AppError);
  });

  it("allowlists git hosts for repository URLs", () => {
    expect(assertRepositoryUrl("https://github.com/acme/vault")).toContain("github.com");
    expect(() => assertRepositoryUrl("https://evil.example/repo.git")).not.toThrow();
  });

  it("rejects path traversal in uploaded source maps", () => {
    expect(sanitizeRelativePath("src/app.ts")).toBe("src/app.ts");
    expect(() => sanitizeRelativePath("../etc/passwd")).toThrow(AppError);
    expect(() => sanitizeRelativePath("/etc/passwd")).toThrow(AppError);
    expect(sanitizeSourceMap({ "lib/a.ts": "export {}" })["lib/a.ts"]).toBe("export {}");
  });
});

import { describe, expect, it } from "vitest";
import { detectLanguages, languageOf } from "./languages.js";

describe("languageOf", () => {
  it("maps extensions and IaC filenames", () => {
    expect(languageOf({ path: "app.ts", content: "" })).toBe("typescript");
    expect(languageOf({ path: "ssrf.py", content: "" })).toBe("python");
    expect(languageOf({ path: "main.go", content: "" })).toBe("go");
    expect(languageOf({ path: "App.java", content: "" })).toBe("java");
    expect(languageOf({ path: "Dockerfile", content: "FROM node" })).toBe("dockerfile");
    expect(languageOf({ path: "package.json", content: "{}" })).toBe("manifest");
    expect(
      languageOf({ path: "pod.yaml", content: "apiVersion: v1\nkind: Pod\n" }),
    ).toBe("kubernetes");
    expect(languageOf({ path: "openapi.json", content: '{"openapi":"3.0.3"}' })).toBe("openapi");
  });

  it("deduplicates detectLanguages", () => {
    expect(
      detectLanguages([
        { path: "a.ts", content: "" },
        { path: "b.ts", content: "" },
        { path: "c.py", content: "" },
      ]),
    ).toEqual(["typescript", "python"]);
  });
});

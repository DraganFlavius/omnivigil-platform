import { describe, expect, it } from "vitest";
import { extractCalls, firstArg, isStringLiteral, pythonTainted } from "./call-extractor.js";
import { walkGo, walkJava, walkPython } from "./polyglot-walkers.js";
import { walkTypeScript } from "./typescript-walker.js";

describe("extractCalls", () => {
  it("skips strings and comments while capturing dotted callees", () => {
    const src = `
# requests.get("https://example.com")
url = request.args["url"]
requests.get(url)  # live
"""
requests.post(request.args["x"])
"""
`;
    const calls = extractCalls(src, "python").filter((c) => c.name.startsWith("requests."));
    expect(calls).toHaveLength(1);
    expect(calls[0]!.name).toBe("requests.get");
    expect(firstArg(calls[0]!.args)).toBe("url");
    expect(isStringLiteral("https://x")).toBe(false);
    expect(isStringLiteral('"https://x"')).toBe(true);
    expect(pythonTainted("request.args['url']")).toBe(true);
  });
});

describe("polyglot walkers", () => {
  it("flags Python SSRF, pickle, yaml, redirect, and os.system", () => {
    const hits = walkPython({
      path: "app.py",
      content: `
url = request.args["url"]
requests.get(url)
pickle.loads(request.data)
yaml.load(request.data)
redirect(request.args["next"])
os.system(request.args["cmd"])
`,
    });
    const ids = hits.map((h) => h.detectorId);
    expect(ids).toEqual(
      expect.arrayContaining([
        "ssrf-url",
        "insecure-deserialization",
        "open-redirect",
        "command-injection",
      ]),
    );
  });

  it("does not flag yaml.load with SafeLoader", () => {
    const hits = walkPython({
      path: "ok.py",
      content: "yaml.load(data, Loader=yaml.SafeLoader)\n",
    });
    expect(hits.filter((h) => h.detectorId === "insecure-deserialization")).toHaveLength(0);
  });

  it("flags Go http.Get, Redirect, exec.Command, and SQL sprintf", () => {
    const hits = walkGo({
      path: "main.go",
      content: `
http.Get(r.URL.Query().Get("url"))
http.Redirect(w, r, r.FormValue("next"), 302)
exec.Command(r.FormValue("bin"))
db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", r.FormValue("id")))
`,
    });
    expect(hits.map((h) => h.detectorId)).toEqual(
      expect.arrayContaining(["ssrf-url", "open-redirect", "command-injection", "sql-concat"]),
    );
  });

  it("flags Java Runtime.exec, ObjectInputStream, SQL concat, and sendRedirect", () => {
    const hits = walkJava({
      path: "App.java",
      content: `
Runtime.getRuntime().exec(request.getParameter("cmd"));
new ObjectInputStream(request.getInputStream());
stmt.executeQuery("SELECT * FROM t WHERE id=" + request.getParameter("id"));
response.sendRedirect(request.getParameter("next"));
`,
    });
    expect(hits.map((h) => h.detectorId)).toEqual(
      expect.arrayContaining([
        "command-injection",
        "insecure-deserialization",
        "sql-concat",
        "open-redirect",
      ]),
    );
  });
});

describe("TypeScript AST walker", () => {
  it("flags innerHTML, jwt.decode, and fetch(req.query)", () => {
    const hits = walkTypeScript({
      path: "a.ts",
      content: `
el.innerHTML = req.query.html;
jwt.decode(token);
fetch(req.query.url);
`,
    });
    expect(hits.map((h) => h.detectorId)).toEqual(
      expect.arrayContaining(["xss-dom", "jwt-misconfiguration", "ssrf-url"]),
    );
  });
});

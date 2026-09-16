import * as ts from "typescript";
import type { Hit, SourceFile } from "../types.js";
import { snippet } from "../findings.js";

function loc(sf: ts.SourceFile, node: ts.Node): { start: number; end: number } {
  const start = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  const end = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1;
  return { start, end };
}

function hit(
  file: SourceFile,
  sf: ts.SourceFile,
  node: ts.Node,
  detectorId: string,
  detail: string,
): Hit {
  const { start, end } = loc(sf, node);
  return {
    detectorId,
    filePath: file.path,
    startLine: start,
    endLine: end,
    snippet: snippet(file.content, start, end),
    detail,
  };
}

function text(node: ts.Node): string {
  return node.getText();
}

function looksTainted(expr: ts.Node): boolean {
  const t = text(expr);
  return (
    /\breq\.(query|body|params|headers|cookies)\b/.test(t) ||
    /\brequest\.(args|GET|POST|form|json|query_params|headers)\b/.test(t) ||
    /\bctx\.(query|request)\b/.test(t)
  );
}

function isCallNamed(node: ts.CallExpression, name: string): boolean {
  if (ts.isIdentifier(node.expression)) return node.expression.text === name;
  if (ts.isPropertyAccessExpression(node.expression)) return node.expression.name.text === name;
  return false;
}

function calleeName(node: ts.CallExpression): string {
  if (ts.isIdentifier(node.expression)) return node.expression.text;
  if (ts.isPropertyAccessExpression(node.expression)) {
    return `${node.expression.expression.getText()}.${node.expression.name.text}`;
  }
  return node.expression.getText();
}

export function walkTypeScript(file: SourceFile): Hit[] {
  const sf = ts.createSourceFile(
    file.path,
    file.content,
    ts.ScriptTarget.Latest,
    true,
    file.path.endsWith(".tsx") || file.path.endsWith(".jsx")
      ? ts.ScriptKind.TSX
      : ts.ScriptKind.TS,
  );
  const hits: Hit[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      if (ts.isPropertyAccessExpression(node.left) && node.left.name.text === "innerHTML") {
        hits.push(hit(file, sf, node, "xss-dom", "Assignment to innerHTML — DOM XSS sink."));
      }
    }
    if (ts.isJsxAttribute(node) && node.name.getText() === "dangerouslySetInnerHTML") {
      hits.push(hit(file, sf, node, "xss-dom", "React dangerouslySetInnerHTML sink."));
    }
    if (ts.isPropertyAssignment(node) && node.name.getText() === "dangerouslySetInnerHTML") {
      hits.push(hit(file, sf, node, "xss-dom", "dangerouslySetInnerHTML object property."));
    }
    if (ts.isCallExpression(node)) {
      const name = calleeName(node);
      const arg0 = node.arguments[0];
      if (isCallNamed(node, "eval") || name.endsWith(".write") || name === "Function") {
        hits.push(hit(file, sf, node, "eval-code-injection", `Dynamic evaluation via ${name}.`));
      }
      if (/\.decode$/.test(name) && /jwt/i.test(name) && arg0) {
        hits.push(
          hit(file, sf, node, "jwt-misconfiguration", "jwt.decode does not verify signatures."),
        );
      }
      if (/\.verify$/.test(name) && /jwt/i.test(name) && /algorithms\s*:\s*\[\s*['"]none['"]/.test(text(node))) {
        hits.push(
          hit(file, sf, node, "jwt-misconfiguration", "jwt.verify accepts the none algorithm."),
        );
      }
      if (
        (isCallNamed(node, "fetch") ||
          name.endsWith(".get") ||
          name.endsWith(".request") ||
          /\baxios\b/.test(name) ||
          name.endsWith("got")) &&
        arg0 &&
        looksTainted(arg0)
      ) {
        hits.push(
          hit(
            file,
            sf,
            node,
            "ssrf-url",
            `${name} uses a request-controlled URL (SSRF; cloud metadata is in scope for the owner review).`,
          ),
        );
      }
      if (
        (name.endsWith(".redirect") || name.endsWith("redirect") || name.endsWith(".location")) &&
        arg0 &&
        looksTainted(arg0)
      ) {
        hits.push(hit(file, sf, node, "open-redirect", `${name} redirects to user-controlled input.`));
      }
      if (
        (name.includes("exec") ||
          name.includes("spawn") ||
          name.includes("execSync") ||
          name.includes("spawnSync")) &&
        arg0 &&
        (looksTainted(arg0) || /\$\{/.test(text(arg0)))
      ) {
        hits.push(hit(file, sf, node, "command-injection", `${name} executes a tainted or interpolated command.`));
      }
      if (
        (name.endsWith(".query") || name.endsWith(".execute") || name.endsWith(".raw")) &&
        arg0 &&
        (ts.isTemplateExpression(arg0) || (ts.isBinaryExpression(arg0) && looksTainted(arg0)))
      ) {
        hits.push(hit(file, sf, node, "sql-concat", `${name} builds SQL from a template or concatenation.`));
      }
      if (name.endsWith("send") && arg0 && looksTainted(arg0) && /<\w|html/i.test(text(arg0) + text(node))) {
        hits.push(hit(file, sf, node, "xss-dom", "Response writes HTML derived from request data."));
      }
    }
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Function") {
      hits.push(hit(file, sf, node, "eval-code-injection", "new Function compiles a string."));
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);

  const source = file.content;
  const lines = source.split(/\r?\n/);
  lines.forEach((line, idx) => {
    const n = idx + 1;
    const add = (detectorId: string, detail: string) => {
      hits.push({
        detectorId,
        filePath: file.path,
        startLine: n,
        endLine: n,
        snippet: line.trim().slice(0, 500),
        detail,
      });
    };
    if (/origin\s*:\s*['"]\*['"]/.test(line) || /Access-Control-Allow-Origin['"]?\s*:\s*['"]\*/.test(line)) {
      add("cors-wildcard", "CORS origin wildcard.");
    }
    if (/credentials\s*:\s*true/.test(line) && /origin/.test(source)) {
      // handled globally below
    }
    if (/cookie\s*\(/.test(line) && !/httpOnly|httponly/i.test(line) && /session|token|auth/i.test(line)) {
      add("insecure-cookie", "Auth cookie set without HttpOnly in this call.");
    }
    if (/login|signin|authenticate/i.test(line) && /session/i.test(line) && !/regenerate|rotate/i.test(source)) {
      if (/\.login\s*\(|signIn\s*\(/.test(line)) {
        add("session-fixation", "Authentication path does not show session regeneration in this file.");
      }
    }
    if (/csrf_exempt|csrf\s*:\s*false/.test(line)) {
      add("csrf-missing", "CSRF protection explicitly disabled.");
    }
    if (/introspection\s*:\s*true/.test(line)) {
      add("graphql-introspection", "GraphQL introspection enabled.");
    }
    if (/\b(role|isAdmin|is_admin|isStaff)\s*[:=]\s*(req\.body|body\.)/.test(line)) {
      add("business-privilege-escalation", "Role/admin flag taken from the client body.");
    }
    if (/(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)/.test(line)) {
      add("secrets-hardcoded", "Embedded cloud or private key material.");
    }
    if (/api[_-]?secret|jwt[_-]?secret|password\s*[:=]\s*['"][^'"]{8,}/i.test(line) && !/process\.env/.test(line)) {
      add("secrets-hardcoded", "Literal secret assignment.");
    }
    if (/\b(ethers|web3|viem)\b/.test(line) && /Contract|getContract|createWalletClient/.test(line)) {
      add(
        "cross-domain-web3-bridge",
        "Application constructs a web3 contract client — correlate with blockchain-engine findings.",
      );
    }
  });

  if (/credentials\s*:\s*true/.test(source) && /origin\s*:\s*['"]\*/.test(source)) {
    const n = source.split(/\n/).findIndex((l) => /credentials\s*:\s*true/.test(l)) + 1;
    hits.push({
      detectorId: "cors-wildcard",
      filePath: file.path,
      startLine: Math.max(1, n),
      endLine: Math.max(1, n),
      snippet: snippet(source, n, n),
      detail: "CORS wildcard origin combined with credentials: true.",
    });
  }

  if (
    /\b(express|fastify|koa)\b/.test(source) &&
    /\.(post|put|patch|delete)\s*\(/.test(source) &&
    !/csurf|csrf|sameSite/i.test(source)
  ) {
    hits.push({
      detectorId: "csrf-missing",
      filePath: file.path,
      startLine: 1,
      endLine: 1,
      snippet: snippet(source, 1, 8),
      detail: "Cookie-capable Node server exposes mutating routes without a CSRF library.",
    });
  }

  return hits;
}

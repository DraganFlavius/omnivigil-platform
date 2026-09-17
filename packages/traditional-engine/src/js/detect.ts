import type { Hit, SourceFile } from "../types.js";
import { snippet } from "../findings.js";
import type { ParsedCall, ParsedModule } from "./ir.js";
import {
  childProcessCalls,
  childProcessRisks,
  evalRisks,
  htmlSinkRisks,
  jwtCalls,
  looksTainted,
  outboundHttpCalls,
  redirectCalls,
  sendCalls,
  sqlCalls,
} from "./helpers.js";

function hit(
  file: SourceFile,
  parser: ParsedModule["parser"],
  detectorId: string,
  line: number,
  detail: string,
): Hit {
  return {
    detectorId,
    filePath: file.path,
    startLine: line,
    endLine: line,
    snippet: snippet(file.content, line, line),
    detail,
    parser,
  };
}

function callHit(file: SourceFile, parser: ParsedModule["parser"], detectorId: string, call: ParsedCall, detail: string): Hit {
  return hit(file, parser, detectorId, call.line, detail);
}

/**
 * Existing detector IDs only. ts-ast matches IR; regex-fallback uses the same
 * helpers on IR-lite (confidence capped later).
 */
export function detectFromParsedModule(mod: ParsedModule, file: SourceFile): Hit[] {
  const parser = mod.parser;
  const hits: Hit[] = [];

  for (const risk of htmlSinkRisks(mod)) {
    hits.push(
      hit(
        file,
        parser,
        "xss-dom",
        risk.line,
        risk.kind === "dangerouslySetInnerHTML"
          ? "React dangerouslySetInnerHTML sink with a non-static, unsanitized value."
          : risk.kind === "document.write"
            ? "document.write HTML sink."
            : "Assignment to innerHTML — DOM XSS sink.",
      ),
    );
  }

  for (const risk of evalRisks(mod)) {
    hits.push(
      hit(
        file,
        parser,
        "eval-code-injection",
        risk.line,
        risk.kind === "newFunction" ? "new Function compiles a string." : "Dynamic evaluation via eval.",
      ),
    );
  }

  const cpCalls = childProcessCalls(mod);
  const cpRisks = childProcessRisks(mod);
  for (const call of cpCalls) {
    const args = `${call.firstArg ?? ""} ${call.argsPreview}`;
    if (looksTainted(args) || /\$\{|\+/.test(args)) {
      hits.push(callHit(file, parser, "command-injection", call, `${call.calleeText} executes a tainted or interpolated command.`));
    }
  }
  if (cpCalls.length === 0) {
    for (const risk of cpRisks) {
      const line = file.content.split(/\r?\n/)[risk.line - 1] ?? "";
      if (looksTainted(line) || /\$\{|\+/.test(line)) {
        hits.push(hit(file, parser, "command-injection", risk.line, "child_process executes a tainted or interpolated command."));
      }
    }
  }

  for (const call of jwtCalls(mod)) {
    if (call.name === "decode") {
      hits.push(callHit(file, parser, "jwt-misconfiguration", call, "jwt.decode does not verify signatures."));
    }
    if (call.name === "verify" && /algorithms\s*:\s*\[\s*['"]none['"]/.test(call.argsPreview)) {
      hits.push(callHit(file, parser, "jwt-misconfiguration", call, "jwt.verify accepts the none algorithm."));
    }
  }

  for (const call of outboundHttpCalls(mod)) {
    if (looksTainted(call.firstArg ?? "")) {
      hits.push(
        callHit(
          file,
          parser,
          "ssrf-url",
          call,
          `${call.calleeText} uses a request-controlled URL (SSRF; cloud metadata is in scope for the owner review).`,
        ),
      );
    }
  }

  for (const call of redirectCalls(mod)) {
    if (looksTainted(call.firstArg ?? call.argsPreview)) {
      hits.push(callHit(file, parser, "open-redirect", call, `${call.calleeText} redirects to user-controlled input.`));
    }
  }

  for (const call of sqlCalls(mod)) {
    if (/`/.test(call.argsPreview) || /\+/.test(call.argsPreview) || looksTainted(call.argsPreview)) {
      hits.push(callHit(file, parser, "sql-concat", call, `${call.calleeText} builds SQL from a template or concatenation.`));
    }
  }

  for (const call of sendCalls(mod)) {
    const arg = call.firstArg ?? call.argsPreview;
    if (looksTainted(arg) && /<\w|html/i.test(arg)) {
      hits.push(callHit(file, parser, "xss-dom", call, "Response writes HTML derived from request data."));
    }
  }

  for (const asg of mod.assignments) {
    if (/\b(role|isAdmin|is_admin|isStaff)\b/.test(asg.target) && looksTainted(asg.valuePreview ?? "")) {
      hits.push(
        hit(file, parser, "business-privilege-escalation", asg.line, "Role/admin flag taken from the client body."),
      );
    }
    const value = asg.valuePreview ?? "";
    if (/(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)/.test(value)) {
      hits.push(hit(file, parser, "secrets-hardcoded", asg.line, "Embedded cloud or private key material."));
    }
    if (/api[_-]?secret|jwt[_-]?secret|password\s*[:=]\s*['"][^'"]{8,}/i.test(`${asg.target}=${value}`) && !/process\.env/.test(value)) {
      hits.push(hit(file, parser, "secrets-hardcoded", asg.line, "Literal secret assignment."));
    }
  }

  return hits;
}

/** Line heuristics that are not represented in the JS IR (regex-fallback only). */
export function regexExtraLineHits(file: SourceFile): Hit[] {
  const parser = "regex-fallback" as const;
  const hits: Hit[] = [];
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
        parser,
      });
    };
    if (/origin\s*:\s*['"]\*['"]/.test(line) || /Access-Control-Allow-Origin['"]?\s*:\s*['"]\*/.test(line)) {
      add("cors-wildcard", "CORS origin wildcard.");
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
    if (/\b(ethers|web3|viem)\b/.test(line) && /Contract|getContract|createWalletClient/.test(line)) {
      add(
        "cross-domain-web3-bridge",
        "Application constructs a web3 contract client — correlate with blockchain-engine findings.",
      );
    }
    if (/(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)/.test(line)) {
      add("secrets-hardcoded", "Embedded cloud or private key material.");
    }
    if (/api[_-]?secret|jwt[_-]?secret|password\s*[:=]\s*['"][^'"]{8,}/i.test(line) && !/process\.env/.test(line)) {
      add("secrets-hardcoded", "Literal secret assignment.");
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
      parser,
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
      parser,
    });
  }

  return hits;
}

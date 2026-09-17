import type { Hit, SourceFile } from "../types.js";
import {
  extractCalls,
  firstArg,
  goTainted,
  isStringLiteral,
  javaTainted,
  pythonTainted,
  type ExtractedCall,
} from "./call-extractor.js";

function hitFromCall(file: SourceFile, call: ExtractedCall, detectorId: string, detail: string): Hit {
  return {
    detectorId,
    filePath: file.path,
    startLine: call.startLine,
    endLine: call.endLine,
    snippet: `${call.name}(${call.args})`.slice(0, 500),
    detail,
    parser: "regex-fallback",
  };
}

function lineHits(
  file: SourceFile,
  rules: Array<{ re: RegExp; detectorId: string; detail: string }>,
): Hit[] {
  const hits: Hit[] = [];
  const lines = file.content.split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const rule of rules) {
      if (rule.re.test(line)) {
        hits.push({
          detectorId: rule.detectorId,
          filePath: file.path,
          startLine: idx + 1,
          endLine: idx + 1,
          snippet: line.trim().slice(0, 500),
          detail: rule.detail,
          parser: "regex-fallback",
        });
      }
    }
  });
  return hits;
}

export function walkPython(file: SourceFile): Hit[] {
  const hits: Hit[] = [];
  for (const call of extractCalls(file.content, "python")) {
    const name = call.name;
    const args = call.args;
    if (name === "pickle.loads" || name === "pickle.load" || name.endsWith(".loads") && /pickle/.test(name)) {
      hits.push(hitFromCall(file, call, "insecure-deserialization", "pickle.load deserializes arbitrary objects."));
    }
    if ((name === "yaml.load" || name.endsWith("yaml.load")) && !/SafeLoader|CSafeLoader/.test(args)) {
      hits.push(hitFromCall(file, call, "insecure-deserialization", "yaml.load without SafeLoader."));
    }
    if (
      /^(requests|httpx)\.(get|post|put|delete|request|head|patch)$/.test(name) ||
      name === "urllib.request.urlopen" ||
      name.endsWith("urlopen")
    ) {
      const target = firstArg(args);
      if (pythonTainted(args) || (!isStringLiteral(target) && target.length > 0)) {
        hits.push(
          hitFromCall(
            file,
            call,
            "ssrf-url",
            "Python HTTP client uses a non-literal URL (request-controlled or variable).",
          ),
        );
      }
    }
    if ((name === "redirect" || name.endsWith(".redirect")) && pythonTainted(args)) {
      hits.push(hitFromCall(file, call, "open-redirect", "Flask/Django redirect to request data."));
    }
    if (
      (name === "os.system" ||
        name === "os.popen" ||
        name === "subprocess.call" ||
        name === "subprocess.run" ||
        name === "subprocess.Popen") &&
      (pythonTainted(args) || /shell\s*=\s*True/.test(args))
    ) {
      hits.push(
        hitFromCall(file, call, "command-injection", "subprocess/os invocation with shell or request data."),
      );
    }
    if (
      (name === "execute" || name.endsWith(".execute") || name === "cursor") &&
      (/f["']/.test(args) || /%s|%\(/.test(args) || /\+/.test(args))
    ) {
      hits.push(hitFromCall(file, call, "sql-concat", "SQL execute with formatting or concatenation."));
    }
    if ((name === "eval" || name === "exec") && args.length > 0) {
      hits.push(hitFromCall(file, call, "eval-code-injection", "Python eval/exec."));
    }
  }
  hits.push(
    ...lineHits(file, [
      { re: /@csrf_exempt/, detectorId: "csrf-missing", detail: "Django csrf_exempt." },
      {
        re: /\b(is_staff|is_superuser|role)\s*=\s*request\.(data|POST|json)/,
        detectorId: "business-privilege-escalation",
        detail: "Privilege flag assigned from request body.",
      },
    ]),
  );
  return hits;
}

export function walkGo(file: SourceFile): Hit[] {
  const hits: Hit[] = [];
  for (const call of extractCalls(file.content, "go")) {
    const name = call.name;
    const args = call.args;
    if ((name === "http.Get" || name === "http.Post" || name === "http.Head" || name.endsWith(".Get")) && goTainted(args)) {
      if (name.startsWith("http.") || name.includes("http.")) {
        hits.push(hitFromCall(file, call, "ssrf-url", "net/http client uses request input as URL."));
      }
    }
    if ((name === "http.Redirect" || name.endsWith("Redirect")) && goTainted(args)) {
      hits.push(hitFromCall(file, call, "open-redirect", "http.Redirect to request input."));
    }
    if ((name === "exec.Command" || name.endsWith("Command")) && goTainted(args)) {
      hits.push(hitFromCall(file, call, "command-injection", "exec.Command influenced by the request."));
    }
    if ((name === "Query" || name.endsWith(".Query") || name.endsWith(".Exec")) && /fmt\.Sprintf/.test(args)) {
      hits.push(hitFromCall(file, call, "sql-concat", "SQL via fmt.Sprintf."));
    }
    if (name === "template.HTML" || name.endsWith("HTML")) {
      if (name.includes("template") || name === "template.HTML") {
        hits.push(hitFromCall(file, call, "xss-dom", "template.HTML bypasses contextual escaping."));
      }
    }
    if (name === "json.Unmarshal" && /map\[string\]interface\s*\{/.test(args)) {
      hits.push(
        hitFromCall(file, call, "api-mass-assignment", "Unmarshalling into an open map can bind unexpected fields."),
      );
    }
  }
  return hits;
}

export function walkJava(file: SourceFile): Hit[] {
  const hits: Hit[] = [];
  for (const call of extractCalls(file.content, "java")) {
    const name = call.name;
    const args = call.args;
    if (name === "exec" || name.endsWith(".exec")) {
      hits.push(hitFromCall(file, call, "command-injection", "Runtime.exec."));
    }
    if (call.isConstructor && /ObjectInputStream$/.test(name)) {
      hits.push(hitFromCall(file, call, "insecure-deserialization", "Java native deserialization."));
    }
    if (
      (name.endsWith("execute") || name.endsWith("executeQuery") || name.endsWith("createStatement")) &&
      /\+/.test(args)
    ) {
      hits.push(hitFromCall(file, call, "sql-concat", "JDBC SQL concatenation."));
    }
    if (
      (name.endsWith("getForObject") || name.endsWith("exchange") || name === "uri" || name.endsWith(".uri")) &&
      javaTainted(args)
    ) {
      hits.push(hitFromCall(file, call, "ssrf-url", "Java HTTP client with servlet parameter URL."));
    }
    if ((name === "sendRedirect" || name.endsWith("sendRedirect")) && javaTainted(args)) {
      hits.push(hitFromCall(file, call, "open-redirect", "sendRedirect to a parameter."));
    }
  }
  hits.push(
    ...lineHits(file, [
      {
        re: /\b(RestTemplate|WebClient|HttpClient).{0,80}(getForObject|exchange|uri)\([^)]*getParameter/,
        detectorId: "ssrf-url",
        detail: "Java HTTP client with servlet parameter URL.",
      },
    ]),
  );
  return hits;
}

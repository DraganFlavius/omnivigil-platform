import * as ts from "typescript";
import type { JsLanguage, JsxRisk, ParsedAssignment, ParsedCall, ParsedImport, ParsedModule } from "./ir.js";
import { jsLanguageOf } from "./ir.js";
import { isSanitizingPreview, isStaticHtmlPreview } from "./helpers.js";

const PREVIEW = 220;
const CHILD_PROCESS_FNS = new Set(["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"]);

function scriptKind(language: JsLanguage): ts.ScriptKind {
  if (language === "tsx") return ts.ScriptKind.TSX;
  if (language === "jsx") return ts.ScriptKind.JSX;
  if (language === "js") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function clip(text: string): string {
  return text.replace(/\s+/g, " ").trim().slice(0, PREVIEW);
}

function unwrap(expr: ts.Expression): ts.Expression {
  let cur: ts.Expression = expr;
  for (let i = 0; i < 8; i += 1) {
    if (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur) || ts.isNonNullExpression(cur)) {
      cur = cur.expression;
      continue;
    }
    if (ts.isTypeAssertionExpression(cur)) {
      cur = cur.expression;
      continue;
    }
    break;
  }
  return cur;
}

function isLiteralStringExpr(expr: ts.Expression): boolean {
  const inner = unwrap(expr);
  return ts.isStringLiteralLike(inner) || ts.isNoSubstitutionTemplateLiteral(inner);
}

function locOf(sf: ts.SourceFile, node: ts.Node): { line: number; col: number } {
  const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf, false));
  return { line: pos.line + 1, col: pos.character + 1 };
}

function propName(node: ts.PropertyName | ts.JsxAttributeName | ts.BindingName | ts.Node): string {
  if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) return node.text;
  if (ts.isStringLiteral(node) || ts.isNumericLiteral(node)) return node.text;
  if (ts.isJsxNamespacedName(node)) return `${node.namespace.text}:${node.name.text}`;
  return clip(node.getText());
}

function calleeParts(expr: ts.Expression): { name: string; calleeText: string } {
  const inner = unwrap(expr);
  const calleeText = clip(inner.getText());
  if (ts.isIdentifier(inner)) return { name: inner.text, calleeText };
  if (ts.isPropertyAccessExpression(inner)) return { name: inner.name.text, calleeText };
  if (ts.isElementAccessExpression(inner) && ts.isStringLiteralLike(inner.argumentExpression)) {
    return { name: inner.argumentExpression.text, calleeText };
  }
  return { name: calleeText.split(".").pop() ?? calleeText, calleeText };
}

function argsPreview(node: ts.CallExpression | ts.NewExpression): string {
  return clip((node.arguments ?? []).map((arg) => arg.getText()).join(", "));
}

function htmlExprIsSafe(expr: ts.Expression | undefined): boolean {
  if (!expr) return false;
  const inner = unwrap(expr);
  const text = clip(inner.getText());
  if (isStaticHtmlPreview(text) || ts.isStringLiteralLike(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) {
    return true;
  }
  if (isSanitizingPreview(text)) return true;
  if (ts.isCallExpression(inner)) {
    const { name, calleeText } = calleeParts(inner.expression);
    return isSanitizingPreview(name) || isSanitizingPreview(calleeText);
  }
  return false;
}

function htmlFromDangerousValue(expr: ts.Expression | undefined): ts.Expression | undefined {
  if (!expr) return undefined;
  const inner = unwrap(expr);
  if (ts.isJsxExpression(inner)) return htmlFromDangerousValue(inner.expression);
  if (!ts.isObjectLiteralExpression(inner)) return inner;
  for (const prop of inner.properties) {
    if (ts.isPropertyAssignment(prop) && propName(prop.name) === "__html") return prop.initializer;
  }
  return inner;
}

function assignmentTarget(left: ts.Expression, aliases: Map<string, string>): { target: string; innerHtml: boolean; proven: boolean } {
  const inner = unwrap(left);
  if (ts.isPropertyAccessExpression(inner) && inner.name.text === "innerHTML") {
    return { target: "innerHTML", innerHtml: true, proven: true };
  }
  if (ts.isElementAccessExpression(inner)) {
    const arg = unwrap(inner.argumentExpression);
    if (ts.isStringLiteralLike(arg) && arg.text === "innerHTML") {
      return { target: "innerHTML", innerHtml: true, proven: true };
    }
    if (ts.isIdentifier(arg)) {
      const aliased = aliases.get(arg.text);
      if (aliased === "innerHTML") return { target: "innerHTML", innerHtml: true, proven: true };
      return { target: arg.text, innerHtml: false, proven: false };
    }
  }
  if (ts.isIdentifier(inner)) return { target: inner.text, innerHtml: false, proven: true };
  if (ts.isPropertyAccessExpression(inner)) return { target: inner.name.text, innerHtml: false, proven: true };
  return { target: clip(inner.getText()), innerHtml: false, proven: true };
}

function recordAlias(name: string, init: ts.Expression | undefined, aliases: Map<string, string>): void {
  if (!init) return;
  const inner = unwrap(init);
  if (ts.isStringLiteralLike(inner) && inner.text === "innerHTML") aliases.set(name, "innerHTML");
  if (ts.isIdentifier(inner) && (inner.text === "innerHTML" || aliases.get(inner.text) === "innerHTML")) {
    aliases.set(name, "innerHTML");
  }
}

function bindNames(name: ts.BindingName, init: ts.Expression | undefined, aliases: Map<string, string>): string[] {
  if (ts.isIdentifier(name)) {
    recordAlias(name.text, init, aliases);
    return [name.text];
  }
  if (!ts.isObjectBindingPattern(name) && !ts.isArrayBindingPattern(name)) return [];
  const names: string[] = [];
  for (const el of name.elements) {
    if (ts.isOmittedExpression(el) || !ts.isBindingElement(el)) continue;
    names.push(...bindNames(el.name, el.initializer ?? init, aliases));
  }
  return names;
}

/**
 * Isolated SourceFile walk. Does not create a Program, does not follow imports,
 * and never reads the filesystem or node_modules.
 */
export function parseTsAst(path: string, content: string, language: JsLanguage): ParsedModule {
  const sf = ts.createSourceFile(path, content, ts.ScriptTarget.Latest, true, scriptKind(language));
  const imports: ParsedImport[] = [];
  const calls: ParsedCall[] = [];
  const assignments: ParsedAssignment[] = [];
  const jsxRisks: JsxRisk[] = [];
  const aliases = new Map<string, string>();
  const childProcessLocals = new Set<string>();

  const addChildProcessRisk = (line: number) => {
    jsxRisks.push({ kind: "child_process", line, proven: true });
  };

  const noteChildProcessModule = (localNames: string[]) => {
    for (const name of localNames) childProcessLocals.add(name);
  };

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
      const module = node.moduleSpecifier.text;
      const names: string[] = [];
      const clause = node.importClause;
      if (clause?.name) names.push(clause.name.text);
      const bindings = clause?.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) names.push(bindings.name.text);
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) names.push(el.name.text);
      }
      imports.push({ module, names });
      if (module === "child_process") noteChildProcessModule(names.length ? names : ["child_process"]);
    }

    if (ts.isVariableDeclaration(node)) {
      bindNames(node.name, node.initializer, aliases);
      const init = node.initializer ? unwrap(node.initializer) : undefined;
      if (ts.isIdentifier(node.name) && node.initializer) {
        const { line } = locOf(sf, node);
        assignments.push({ target: node.name.text, line, valuePreview: clip(node.initializer.getText()) });
      }
      if (init && ts.isCallExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === "require") {
        const arg0 = init.arguments[0];
        if (arg0 && ts.isStringLiteralLike(arg0)) {
          const names = ts.isIdentifier(node.name) ? [node.name.text] : bindNames(node.name, undefined, aliases);
          imports.push({ module: arg0.text, names });
          if (arg0.text === "child_process") noteChildProcessModule(names);
        }
      }
    }

    if (ts.isCallExpression(node)) {
      const { name, calleeText } = calleeParts(node.expression);
      const firstExpr = node.arguments[0];
      const first = firstExpr ? clip(firstExpr.getText()) : "";
      const args = argsPreview(node);
      const { line, col } = locOf(sf, node);
      const firstArgLiteral = firstExpr ? isLiteralStringExpr(firstExpr) : undefined;
      calls.push({ name, calleeText, argsPreview: args, firstArg: first, firstArgLiteral, line, col });
      if (ts.isIdentifier(node.expression) && node.expression.text === "require" && node.arguments[0] && ts.isStringLiteralLike(node.arguments[0])) {
        imports.push({ module: node.arguments[0].text, names: [] });
        if (node.arguments[0].text === "child_process") noteChildProcessModule(["child_process"]);
      }
      if (name === "eval") jsxRisks.push({ kind: "eval", line, proven: true });
      if (name === "Function") jsxRisks.push({ kind: "newFunction", line, proven: true });
      if (name === "write" || name === "writeln") {
        if (/\bdocument\b/.test(calleeText)) jsxRisks.push({ kind: "document.write", line, proven: true });
      }
      const fromCp =
        childProcessLocals.has(name) ||
        childProcessLocals.has(calleeText.split(".")[0] ?? "") ||
        /\bchild_process\b/.test(calleeText);
      if (CHILD_PROCESS_FNS.has(name) && fromCp) addChildProcessRisk(line);
    }

    if (ts.isNewExpression(node)) {
      const ctor = unwrap(node.expression);
      if (ts.isIdentifier(ctor) && ctor.text === "Function") {
        const { line } = locOf(sf, node);
        jsxRisks.push({ kind: "newFunction", line, proven: true });
      }
    }

    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const { line } = locOf(sf, node);
      const { target, innerHtml, proven } = assignmentTarget(node.left, aliases);
      assignments.push({ target, line, valuePreview: clip(node.right.getText()) });
      if (innerHtml && !htmlExprIsSafe(node.right)) {
        jsxRisks.push({ kind: "innerhtml", line, proven });
      }
    }

    if (ts.isPropertyAssignment(node)) {
      const { line } = locOf(sf, node);
      assignments.push({ target: propName(node.name), line, valuePreview: clip(node.initializer.getText()) });
    }

    if (ts.isJsxAttribute(node) && propName(node.name) === "dangerouslySetInnerHTML") {
      const { line } = locOf(sf, node);
      const html = htmlFromDangerousValue(node.initializer && ts.isJsxExpression(node.initializer) ? node.initializer.expression : undefined);
      if (!htmlExprIsSafe(html)) jsxRisks.push({ kind: "dangerouslySetInnerHTML", line, proven: true });
    }

    if (ts.isPropertyAssignment(node) && propName(node.name) === "dangerouslySetInnerHTML") {
      const { line } = locOf(sf, node);
      const html = htmlFromDangerousValue(node.initializer);
      if (!htmlExprIsSafe(html)) jsxRisks.push({ kind: "dangerouslySetInnerHTML", line, proven: true });
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);
  return { path, language, parser: "ts-ast", imports, calls, assignments, jsxRisks };
}

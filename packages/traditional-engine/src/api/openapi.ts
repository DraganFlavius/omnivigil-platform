import { makeFinding, sourceLoc } from "../findings.js";
import type { EngineFindingDraft } from "../types.js";

interface OpenApiOp {
  path: string;
  method: string;
  security?: unknown;
  parameters?: Array<{ name?: string; in?: string }>;
  requestBody?: { content?: Record<string, { schema?: { additionalProperties?: unknown; properties?: Record<string, unknown> } }> };
  responses?: Record<string, unknown>;
}

interface PathItem {
  parameters?: OpenApiOp["parameters"];
  [method: string]: unknown;
}

interface OpenApiDoc {
  swagger?: string;
  openapi?: string;
  security?: unknown[];
  paths?: Record<string, PathItem>;
  components?: { securitySchemes?: Record<string, unknown> };
  securityDefinitions?: Record<string, unknown>;
}

function parseDoc(raw: string): OpenApiDoc | null {
  try {
    return JSON.parse(raw) as OpenApiDoc;
  } catch {
    return null;
  }
}

function operations(doc: OpenApiDoc): Array<OpenApiOp & { hasGlobalSecurity: boolean }> {
  const global = Array.isArray(doc.security) && doc.security.length > 0;
  const out: Array<OpenApiOp & { hasGlobalSecurity: boolean }> = [];
  for (const [path, item] of Object.entries(doc.paths ?? {})) {
    for (const method of ["get", "post", "put", "patch", "delete", "head", "options"]) {
      const op = item[method];
      if (!op || typeof op !== "object" || Array.isArray(op)) continue;
      const operation = op as OpenApiOp;
      const pathParams = Array.isArray(item.parameters) ? item.parameters : [];
      out.push({
        path,
        method,
        security: operation.security,
        parameters: [...pathParams, ...(operation.parameters ?? [])],
        requestBody: operation.requestBody,
        responses: operation.responses,
        hasGlobalSecurity: global,
      });
    }
  }
  return out;
}

function opAuthenticated(op: OpenApiOp & { hasGlobalSecurity: boolean }): boolean {
  if (Array.isArray(op.security)) return op.security.length > 0;
  return op.hasGlobalSecurity;
}

const ID_PARAMS = /^(id|userId|accountId|orderId|uuid|uid)$/i;
const SENSITIVE = /login|password|reset|token|otp|auth/i;
const MUTATING = new Set(["post", "put", "patch", "delete"]);

export function analyzeOpenApi(raw: string, filePath = "openapi.json"): EngineFindingDraft[] {
  const doc = parseDoc(raw);
  if (!doc || (!doc.paths && !doc.openapi && !doc.swagger)) return [];
  const findings: EngineFindingDraft[] = [];
  const ops = operations(doc);
  const schemes = doc.components?.securitySchemes ?? doc.securityDefinitions ?? {};
  const hasAnyScheme = Object.keys(schemes).length > 0 || (Array.isArray(doc.security) && doc.security.length > 0);

  if (!hasAnyScheme && ops.length > 0) {
    findings.push(
      makeFinding({
        detectorId: "api-missing-auth",
        location: sourceLoc(filePath, 1, 1),
        engines: ["omnivigil-api"],
        description: "OpenAPI document defines no security schemes. All operations are effectively public.",
      }),
    );
  }

  for (const op of ops) {
    const loc = sourceLoc(filePath, 1, 1);
    const label = `${op.method.toUpperCase()} ${op.path}`;
    if (MUTATING.has(op.method) && !opAuthenticated(op)) {
      findings.push(
        makeFinding({
          detectorId: "api-missing-auth",
          location: loc,
          engines: ["omnivigil-api"],
          evidence: { operation: label },
          description: `${label} is mutating and does not declare a security requirement.`,
        }),
      );
    }
    const params = op.parameters ?? [];
    const hasId = params.some((p) => p.in === "path" && p.name && ID_PARAMS.test(p.name));
    if (hasId && !opAuthenticated(op)) {
      findings.push(
        makeFinding({
          detectorId: "api-idor",
          location: loc,
          engines: ["omnivigil-api"],
          evidence: { operation: label },
          description: `${label} exposes an object identifier in the path without an authorization scheme — classic IDOR shape.`,
        }),
      );
    }
    const schema = op.requestBody?.content?.["application/json"]?.schema;
    if (schema?.additionalProperties === true) {
      findings.push(
        makeFinding({
          detectorId: "api-mass-assignment",
          location: loc,
          engines: ["omnivigil-api"],
          evidence: { operation: label },
          description: `${label} JSON body allows additionalProperties: true.`,
        }),
      );
    }
    const props = schema?.properties ?? {};
    if (Object.keys(props).some((k) => /^(role|isAdmin|is_admin|permissions)$/i.test(k))) {
      findings.push(
        makeFinding({
          detectorId: "api-mass-assignment",
          location: loc,
          engines: ["omnivigil-api"],
          evidence: { operation: label, fields: Object.keys(props) },
          description: `${label} accepts role/admin fields from the client.`,
        }),
      );
    }
    if (SENSITIVE.test(op.path) && !(op.responses && ("429" in op.responses))) {
      findings.push(
        makeFinding({
          detectorId: "api-missing-rate-limit",
          location: loc,
          engines: ["omnivigil-api"],
          evidence: { operation: label },
          description: `${label} looks like an authentication-sensitive endpoint without a 429 response documented.`,
        }),
      );
    }
  }
  return findings;
}

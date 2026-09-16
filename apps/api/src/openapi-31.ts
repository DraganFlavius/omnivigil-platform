/**
 * Lift a Nest-generated OpenAPI 3.0 document to 3.1.0.
 * NestJS still emits 3.0; Fortune 500 consumers expect 3.1 nullable/type arrays.
 */
export function toOpenApi31(document: Record<string, unknown>): Record<string, unknown> {
  const cloned = structuredClone(document) as Record<string, unknown>;
  cloned.openapi = "3.1.0";
  cloned.jsonSchemaDialect = "https://json-schema.org/draft/2020-12/schema";
  rewriteNullables(cloned);
  return cloned;
}

function rewriteNullables(node: unknown): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) rewriteNullables(item);
    return;
  }
  const obj = node as Record<string, unknown>;
  if (obj.nullable === true) {
    delete obj.nullable;
    if (typeof obj.type === "string") {
      obj.type = [obj.type, "null"];
    } else if (Array.isArray(obj.type) && !obj.type.includes("null")) {
      obj.type = [...obj.type, "null"];
    }
  }
  for (const value of Object.values(obj)) rewriteNullables(value);
}

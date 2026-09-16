import { describe, expect, it } from "vitest";
import { toOpenApi31 } from "./openapi-31";

describe("OpenAPI 3.1 lift", () => {
  it("sets 3.1.0 and rewrites nullable types", () => {
    const doc = toOpenApi31({
      openapi: "3.0.3",
      info: { title: "t", version: "1" },
      paths: {},
      components: { schemas: { Maybe: { type: "string", nullable: true } } },
    });
    expect(doc.openapi).toBe("3.1.0");
    const maybe = (doc.components as { schemas: { Maybe: { type: unknown } } }).schemas.Maybe;
    expect(maybe.type).toEqual(["string", "null"]);
  });
});

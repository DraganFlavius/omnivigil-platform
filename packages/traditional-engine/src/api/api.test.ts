import { describe, expect, it } from "vitest";
import { analyzeOpenApi } from "./openapi.js";
import { analyzeGraphql } from "./graphql.js";

describe("OpenAPI analysis", () => {
  it("flags missing auth, IDOR, mass assignment, and missing 429", () => {
    const findings = analyzeOpenApi(
      JSON.stringify({
        openapi: "3.0.3",
        paths: {
          "/users/{id}": {
            parameters: [{ name: "id", in: "path" }],
            get: { responses: { "200": { description: "ok" } } },
            put: {
              requestBody: {
                content: {
                  "application/json": {
                    schema: { additionalProperties: true, properties: { role: { type: "string" } } },
                  },
                },
              },
              responses: { "200": { description: "ok" } },
            },
          },
          "/login": { post: { responses: { "200": { description: "ok" } } } },
        },
      }),
    );
    const ids = findings.map((f) => f.detectorId);
    expect(ids).toEqual(
      expect.arrayContaining(["api-missing-auth", "api-idor", "api-mass-assignment", "api-missing-rate-limit"]),
    );
  });

  it("returns nothing for empty JSON", () => {
    expect(analyzeOpenApi("{}")).toEqual([]);
  });
});

describe("GraphQL analysis", () => {
  it("flags introspection and missing depth limits", () => {
    const findings = analyzeGraphql(
      [{ path: "server.ts", content: "export const server = new ApolloServer({ introspection: true });" }],
      "type Query { me: User }",
    );
    expect(findings.map((f) => f.detectorId)).toEqual(
      expect.arrayContaining(["graphql-introspection", "graphql-unbounded-depth"]),
    );
  });
});

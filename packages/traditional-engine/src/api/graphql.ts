import { makeFinding, sourceLoc } from "../findings.js";
import type { EngineFindingDraft, SourceFile } from "../types.js";

export function analyzeGraphql(
  files: SourceFile[],
  sdl?: string,
): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  const blob = [sdl ?? "", ...files.map((f) => f.content)].join("\n");
  const filePath =
    files.find((f) => f.path.endsWith(".graphql") || f.path.endsWith(".gql") || /apollo|yoga|graphql/i.test(f.path))
      ?.path ?? "graphql.ts";

  if (/introspection\s*:\s*true/.test(blob)) {
    findings.push(
      makeFinding({
        detectorId: "graphql-introspection",
        location: sourceLoc(filePath, 1, 1),
        engines: ["omnivigil-api"],
        description: "GraphQL introspection is enabled. Disable it in production and serve a public schema separately if needed.",
      }),
    );
  }

  const hasGraphqlServer = /ApolloServer|createYoga|graphql-http|GraphQLSchema/.test(blob) || Boolean(sdl);
  const hasDepth =
    /depthLimit|graphql-depth-limit|complexity|costAnalysis|maxDepth/.test(blob);
  if (hasGraphqlServer && !hasDepth) {
    findings.push(
      makeFinding({
        detectorId: "graphql-unbounded-depth",
        location: sourceLoc(filePath, 1, 1),
        engines: ["omnivigil-api"],
        description:
          "GraphQL server configuration does not show a query depth or complexity limit. Nested queries can exhaust resolver resources.",
      }),
    );
  }
  return findings;
}

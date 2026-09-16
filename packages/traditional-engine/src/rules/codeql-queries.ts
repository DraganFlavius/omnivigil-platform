/**
 * CodeQL queries shipped with the engine. CI runs them against a CodeQL DB
 * and feeds SARIF back via OMNIVIGIL_CODEQL_SARIF. OmniVigil never executes payloads.
 */
export interface CodeQlQuery {
  id: string;
  language: "javascript" | "python" | "go" | "java";
  detectorId: string;
  source: string;
}

export const CODEQL_QUERIES: readonly CodeQlQuery[] = [
  {
    id: "omnivigil/js/xss-innerhtml",
    language: "javascript",
    detectorId: "xss-dom",
    source: `/**
 * @name Untrusted data into HTML sink
 * @kind problem
 * @id omnivigil/js/xss-innerhtml
 * @problem.severity error
 * @tags security external/cwe/cwe-079
 */
import javascript

from DataFlow::Node sink
where DOM::documentWrite(sink) or DOM::innerHtmlSink(sink)
select sink, "Untrusted HTML sink (OmniVigil xss-dom)."
`,
  },
  {
    id: "omnivigil/js/ssrf",
    language: "javascript",
    detectorId: "ssrf-url",
    source: `/**
 * @name Request-controlled URL in client request
 * @kind problem
 * @id omnivigil/js/ssrf
 * @problem.severity error
 * @tags security external/cwe/cwe-918
 */
import javascript

from ClientRequest r
where r.getUrl().getALocalSource() instanceof RemoteFlowSource
select r, "SSRF-shaped client request (OmniVigil ssrf-url)."
`,
  },
  {
    id: "omnivigil/python/command-injection",
    language: "python",
    detectorId: "command-injection",
    source: `/**
 * @name Command execution from remote data
 * @kind problem
 * @id omnivigil/python/command-injection
 * @problem.severity error
 * @tags security external/cwe/cwe-078
 */
import python
import semmle.python.security.dataflow.CommandInjectionQuery

from CommandInjectionFlow::PathNode source, CommandInjectionFlow::PathNode sink
where CommandInjectionFlow::flowPath(source, sink)
select sink.getNode(), source, sink, "Command injection (OmniVigil)."
`,
  },
  {
    id: "omnivigil/java/sqli",
    language: "java",
    detectorId: "sql-concat",
    source: `/**
 * @name JDBC SQL concatenation
 * @kind problem
 * @id omnivigil/java/sqli
 * @problem.severity error
 * @tags security external/cwe/cwe-089
 */
import java
import semmle.code.java.security.SqlInjectionQuery

from QueryInjectionSink sink
select sink, "SQL injection sink (OmniVigil sql-concat)."
`,
  },
  {
    id: "omnivigil/go/ssrf",
    language: "go",
    detectorId: "ssrf-url",
    source: `/**
 * @name HTTP client from request input
 * @kind problem
 * @id omnivigil/go/ssrf
 * @problem.severity error
 * @tags security external/cwe/cwe-918
 */
import go

from HTTP::ClientRequest r
select r, "Go HTTP client (review for SSRF; OmniVigil ssrf-url)."
`,
  },
];

export const CODEQL_QUERY_SUITE = CODEQL_QUERIES.map((q) => q.id);

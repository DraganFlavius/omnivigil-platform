import { createServer, type Server } from "node:http";
import { prometheusContentType, renderPrometheus } from "./metrics";

/**
 * Worker processes have no Nest HTTP server. Bind a loopback-capable
 * Prometheus scrape port (default 9464) for /metrics and /health.
 */
export function listenMetrics(port: number, host = "0.0.0.0"): Server {
  const server = createServer((req, res) => {
    const url = req.url?.split("?")[0] ?? "";
    if (req.method === "GET" && url === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }
    if (req.method === "GET" && url === "/metrics") {
      void renderPrometheus().then((body) => {
        res.writeHead(200, { "content-type": prometheusContentType() });
        res.end(body);
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  server.listen(port, host);
  return server;
}

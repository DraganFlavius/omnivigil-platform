import { Writable } from "node:stream";
import pino from "pino";
import { describe, expect, it } from "vitest";
import {
  PINO_REDACT_CENSOR,
  pinoRedactOptions,
  serializeLoggedRequest,
  sharedPinoHttpRedaction,
  shouldOmitRequestBody,
} from "./pino-redact";

describe("pino secret redaction", () => {
  it("serialize + redact drops raw password and Authorization", () => {
    const password = "SuperSecretPassword1!";
    const bearer = "Bearer eyJhbGciOiJIUzI1NiJ9.fake.signature";
    const chunks: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        chunks.push(String(chunk));
        cb();
      },
    });
    const redaction = sharedPinoHttpRedaction();
    const logger = pino(
      {
        level: "info",
        redact: pinoRedactOptions(),
        serializers: redaction.serializers,
      },
      stream,
    );

    const req = serializeLoggedRequest({
      method: "POST",
      url: "/v1/projects/x",
      headers: {
        authorization: bearer,
        cookie: "ov_session=raw-session-cookie-value",
      },
      body: {
        email: "owner@example.com",
        password,
        accessToken: "raw-access-token-value",
      },
    });

    logger.info({ req }, "incoming");
    const out = chunks.join("");

    expect(out).not.toContain(password);
    expect(out).not.toContain(bearer);
    expect(out).not.toContain("raw-session-cookie-value");
    expect(out).not.toContain("raw-access-token-value");
    expect(out).toContain(PINO_REDACT_CENSOR);
  });

  it("omits full bodies for login / invite / ingest / destinations", () => {
    expect(shouldOmitRequestBody("/v1/auth/login")).toBe(true);
    expect(shouldOmitRequestBody("/v1/auth/invite/accept")).toBe(true);
    expect(shouldOmitRequestBody("/v1/ingest/findings")).toBe(true);
    expect(shouldOmitRequestBody("/v1/destinations")).toBe(true);
    expect(shouldOmitRequestBody("/v1/ingest-keys")).toBe(true);
    expect(shouldOmitRequestBody("/v1/auth/me")).toBe(false);

    const password = "MustNotAppearInBodyLog99!";
    const logged = serializeLoggedRequest({
      method: "POST",
      url: "/v1/auth/login",
      headers: { authorization: "Bearer stay-for-header-redact" },
      body: { email: "a@b.com", password },
    });
    expect(logged.body).toBe(PINO_REDACT_CENSOR);
    expect(JSON.stringify(logged)).not.toContain(password);
  });
});

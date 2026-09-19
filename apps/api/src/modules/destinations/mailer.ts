import { createRequire } from "node:module";
import { DESTINATION_TIMEOUT_MS, type DestinationWebhookPayload, type WebhookFinding } from "@omnivigil/orchestrator";

export type MailSink = "log" | "smtp" | "webhook";

export type MailLogger = {
  info: (obj: Record<string, unknown>, msg?: string) => void;
};

export type MailerConfig = {
  smtpUrl?: string;
  mailWebhook?: string;
};

export type DigestMail = {
  to: string;
  subject: string;
  text: string;
  event: string;
  findings: Array<Pick<WebhookFinding, "fingerprint" | "severity" | "detectorId">>;
};

const nodeRequire = createRequire(__filename);

export function redactDigestFindings(
  findings: WebhookFinding[],
): Array<Pick<WebhookFinding, "fingerprint" | "severity" | "detectorId">> {
  return findings.map((row) => ({
    fingerprint: row.fingerprint,
    severity: row.severity,
    detectorId: row.detectorId,
  }));
}

export function buildDigestSubject(event: string, findingCount: number): string {
  if (event === "finding.regressed") {
    return `[OmniVigil] finding regressed · ${findingCount} findings`;
  }
  return `[OmniVigil] scan completed · ${findingCount} new findings`;
}

export function buildDigestBody(opts: {
  event: string;
  payload: DestinationWebhookPayload;
  findings: Array<Pick<WebhookFinding, "fingerprint" | "severity" | "detectorId">>;
}): string {
  const lines = [
    `Event: ${opts.event}`,
    `Tenant: ${opts.payload.tenantId}`,
    `Project: ${opts.payload.projectId}`,
    `Scan: ${opts.payload.scanId}`,
    `SARIF: ${opts.payload.sarifDownload}`,
    "",
    "Findings (fingerprint · severity · detector):",
  ];
  if (opts.findings.length === 0) {
    lines.push("(none)");
  } else {
    for (const row of opts.findings) {
      lines.push(`${row.fingerprint} · ${row.severity} · ${row.detectorId}`);
    }
  }
  lines.push("", "Text-only digest. No secret snippets.");
  return lines.join("\n");
}

export function resolveMailSink(config: MailerConfig): MailSink {
  if (config.mailWebhook?.trim()) return "webhook";
  if (config.smtpUrl?.trim()) return "smtp";
  return "log";
}

async function sendViaSmtp(smtpUrl: string, mail: DigestMail): Promise<void> {
  let nodemailer: {
    createTransport: (url: string) => { sendMail: (opts: Record<string, string>) => Promise<unknown> };
  };
  try {
    nodemailer = nodeRequire("nodemailer") as typeof nodemailer;
  } catch {
    throw new Error("nodemailer is not installed; set OMNIVIGIL_MAIL_WEBHOOK or install nodemailer");
  }
  const transporter = nodemailer.createTransport(smtpUrl);
  await Promise.race([
    transporter.sendMail({
      to: mail.to,
      from: "omnivigil@localhost",
      subject: mail.subject,
      text: mail.text,
    }),
    new Promise((_, reject) => {
      setTimeout(() => reject(new Error("smtp timeout")), DESTINATION_TIMEOUT_MS);
    }),
  ]);
}

export async function deliverDigestMail(opts: {
  mail: DigestMail;
  config: MailerConfig;
  logger?: MailLogger;
  fetchImpl?: typeof fetch;
}): Promise<{ delivered: boolean; sink: MailSink; errorMessage: string | null }> {
  const sink = resolveMailSink(opts.config);
  if (sink === "log") {
    opts.logger?.info(
      {
        sink: "log",
        to: opts.mail.to,
        subject: opts.mail.subject,
        event: opts.mail.event,
        findings: opts.mail.findings,
      },
      "email digest (log sink)",
    );
    return { delivered: true, sink: "log", errorMessage: null };
  }

  if (sink === "webhook") {
    const url = opts.config.mailWebhook!.trim();
    const fetchImpl = opts.fetchImpl ?? fetch;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), DESTINATION_TIMEOUT_MS);
    try {
      const response = await fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          to: opts.mail.to,
          subject: opts.mail.subject,
          text: opts.mail.text,
        }),
        signal: controller.signal,
        redirect: "manual",
      });
      if (!response.ok) {
        return {
          delivered: false,
          sink: "webhook",
          errorMessage: `http ${response.status}`,
        };
      }
      return { delivered: true, sink: "webhook", errorMessage: null };
    } catch (error) {
      return {
        delivered: false,
        sink: "webhook",
        errorMessage: error instanceof Error ? error.message : String(error),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  try {
    await sendViaSmtp(opts.config.smtpUrl!.trim(), opts.mail);
    return { delivered: true, sink: "smtp", errorMessage: null };
  } catch (error) {
    return {
      delivered: false,
      sink: "smtp",
      errorMessage: error instanceof Error ? error.message : String(error),
    };
  }
}

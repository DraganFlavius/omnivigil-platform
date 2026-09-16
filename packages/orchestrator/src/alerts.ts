import type { AlertChannel, Severity } from "@omnivigil/core";

export interface AlertDraft {
  channel: AlertChannel;
  title: string;
  body: string;
  severity: Severity;
  targetUrl: string;
}

export function buildFindingAlert(opts: {
  channel: AlertChannel;
  targetUrl: string;
  title: string;
  severity: Severity;
  priorityScore: number;
  projectName: string;
}): AlertDraft {
  return {
    channel: opts.channel,
    targetUrl: opts.targetUrl,
    severity: opts.severity,
    title: `[OmniVigil] ${opts.severity.toUpperCase()} ${opts.title}`,
    body: `Project ${opts.projectName}: ${opts.title} (priority ${opts.priorityScore}/100). Owner-only. This alert does not include exploits.`,
  };
}

export async function deliverAlert(
  draft: AlertDraft,
  fetchImpl: typeof fetch = fetch,
): Promise<{ delivered: boolean; errorMessage: string | null }> {
  try {
    const response = await fetchImpl(draft.targetUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        text: draft.body,
        title: draft.title,
        severity: draft.severity,
        channel: draft.channel,
      }),
    });
    if (!response.ok) return { delivered: false, errorMessage: `http ${response.status}` };
    return { delivered: true, errorMessage: null };
  } catch (error) {
    return { delivered: false, errorMessage: error instanceof Error ? error.message : String(error) };
  }
}

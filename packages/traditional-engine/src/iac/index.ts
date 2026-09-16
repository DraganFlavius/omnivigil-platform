import { makeFinding, snippet, sourceLoc } from "../findings.js";
import { languageOf } from "../languages.js";
import type { EngineFindingDraft, SourceFile } from "../types.js";

export function scanDockerfiles(files: SourceFile[]): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const file of files) {
    if (languageOf(file) !== "dockerfile") continue;
    const lines = file.content.split(/\r?\n/);
    const hasUser = lines.some((l) => /^\s*USER\s+/.test(l) && !/USER\s+0\b|USER\s+root\b/i.test(l));
    const userRoot = lines.some((l) => /^\s*USER\s+(0|root)\b/i.test(l));
    if (!hasUser || userRoot) {
      const line = Math.max(1, lines.findIndex((l) => /^\s*USER\s+/.test(l)) + 1);
      findings.push(
        makeFinding({
          detectorId: "dockerfile-root",
          location: sourceLoc(file.path, line, line),
          engines: ["omnivigil-iac"],
          snippet: snippet(file.content, line, line),
          description: `${file.path} runs as root (missing USER or USER root).`,
        }),
      );
    }
    lines.forEach((l, idx) => {
      if (/^FROM\s+\S+:latest\b/i.test(l) || /^FROM\s+\S+\s*$/i.test(l)) {
        findings.push(
          makeFinding({
            detectorId: "dockerfile-root",
            location: sourceLoc(file.path, idx + 1, idx + 1),
            engines: ["omnivigil-iac"],
            title: "Unpinned container base image",
            snippet: l,
            description: `${file.path} uses an unpinned or :latest base image.`,
          }),
        );
      }
      if (/^ENV\s+.*(SECRET|PASSWORD|AWS_|TOKEN|PRIVATE_KEY)/i.test(l) && /=\s*\S+/.test(l)) {
        findings.push(
          makeFinding({
            detectorId: "secrets-hardcoded",
            location: sourceLoc(file.path, idx + 1, idx + 1),
            engines: ["omnivigil-iac"],
            snippet: l.split("=")[0] + "=***",
            description: "Dockerfile ENV appears to embed a secret. Use a secret manager instead.",
          }),
        );
      }
    });
  }
  return findings;
}

export function scanKubernetes(files: SourceFile[]): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const file of files) {
    if (languageOf(file) !== "kubernetes") continue;
    const content = file.content;
    const flag = (re: RegExp, title: string, description: string) => {
      if (!re.test(content)) return;
      const line = content.split(/\n/).findIndex((l) => re.test(l)) + 1;
      findings.push(
        makeFinding({
          detectorId: "k8s-privileged",
          location: sourceLoc(file.path, Math.max(1, line), Math.max(1, line)),
          engines: ["omnivigil-iac"],
          title,
          description,
          snippet: snippet(content, line, line),
        }),
      );
    };
    flag(/privileged:\s*true/, "Privileged container", `${file.path} sets privileged: true.`);
    flag(/hostNetwork:\s*true/, "hostNetwork enabled", `${file.path} shares the host network.`);
    flag(/hostPID:\s*true/, "hostPID enabled", `${file.path} shares the host PID namespace.`);
    flag(/runAsUser:\s*0\b/, "Runs as UID 0", `${file.path} sets runAsUser: 0.`);
    flag(/allowPrivilegeEscalation:\s*true/, "Privilege escalation allowed", `${file.path} allows privilege escalation.`);
    flag(/hostPath\s*:/, "hostPath volume", `${file.path} mounts a hostPath volume.`);
    flag(/SYS_ADMIN/, "SYS_ADMIN capability", `${file.path} adds SYS_ADMIN.`);
  }
  return findings;
}

export function scanTerraform(files: SourceFile[]): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const file of files) {
    if (languageOf(file) !== "terraform") continue;
    const lines = file.content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (/acl\s*=\s*"public-read/.test(line) || /public-read-write/.test(line) || /block_public_acls\s*=\s*false/.test(line)) {
        findings.push(
          makeFinding({
            detectorId: "terraform-public-exposure",
            location: sourceLoc(file.path, idx + 1, idx + 1),
            engines: ["omnivigil-iac"],
            snippet: line.trim(),
            description: `${file.path} exposes object storage publicly.`,
          }),
        );
      }
      if (/cidr_blocks\s*=\s*\[[^\]]*0\.0\.0\.0\/0/.test(line) || /0\.0\.0\.0\/0/.test(line) && /ingress|ingress_rules/.test(file.content)) {
        findings.push(
          makeFinding({
            detectorId: "terraform-public-exposure",
            location: sourceLoc(file.path, idx + 1, idx + 1),
            engines: ["omnivigil-iac"],
            title: "Security group open to the world",
            snippet: line.trim(),
            description: `${file.path} allows ingress from 0.0.0.0/0.`,
          }),
        );
      }
    });
  }
  return findings;
}

export function runIac(files: SourceFile[]): EngineFindingDraft[] {
  return [...scanDockerfiles(files), ...scanKubernetes(files), ...scanTerraform(files)];
}

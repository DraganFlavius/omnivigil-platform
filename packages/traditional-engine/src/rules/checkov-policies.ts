/**
 * Custom Checkov-style policies. Evaluated in-process by the IaC engine
 * (and written beside sources when the Checkov CLI adapter runs).
 */
export interface CheckovPolicy {
  id: string;
  detectorId: string;
  target: "dockerfile" | "kubernetes" | "terraform";
  pattern: RegExp;
  title: string;
  description: string;
}

export const CUSTOM_CHECKOV_POLICIES: readonly CheckovPolicy[] = [
  {
    id: "CKV2_OMNIVIGIL_DOCKER_ROOT",
    detectorId: "dockerfile-root",
    target: "dockerfile",
    pattern: /^\s*USER\s+(0|root)\b/im,
    title: "Container user is root",
    description: "Dockerfile USER is root or UID 0.",
  },
  {
    id: "CKV2_OMNIVIGIL_DOCKER_LATEST",
    detectorId: "dockerfile-root",
    target: "dockerfile",
    pattern: /^FROM\s+\S+:latest\b/im,
    title: "Unpinned :latest base image",
    description: "Base image tag :latest is not reproducible or scannable.",
  },
  {
    id: "CKV2_OMNIVIGIL_K8S_PRIV",
    detectorId: "k8s-privileged",
    target: "kubernetes",
    pattern: /privileged:\s*true/,
    title: "Privileged pod",
    description: "Pod securityContext.privileged is true.",
  },
  {
    id: "CKV2_OMNIVIGIL_K8S_HOSTNET",
    detectorId: "k8s-privileged",
    target: "kubernetes",
    pattern: /hostNetwork:\s*true/,
    title: "hostNetwork",
    description: "Pod shares the host network namespace.",
  },
  {
    id: "CKV2_OMNIVIGIL_K8S_HOSTPATH",
    detectorId: "k8s-privileged",
    target: "kubernetes",
    pattern: /hostPath\s*:/,
    title: "hostPath volume",
    description: "hostPath mounts expand container breakout impact.",
  },
  {
    id: "CKV2_OMNIVIGIL_TF_PUBLIC_ACL",
    detectorId: "terraform-public-exposure",
    target: "terraform",
    pattern: /acl\s*=\s*"public-read/,
    title: "Public storage ACL",
    description: "Object storage ACL is public-read.",
  },
  {
    id: "CKV2_OMNIVIGIL_TF_OPEN_CIDR",
    detectorId: "terraform-public-exposure",
    target: "terraform",
    pattern: /0\.0\.0\.0\/0/,
    title: "World-open CIDR",
    description: "Ingress from 0.0.0.0/0.",
  },
];

export const CHECKOV_POLICY_YAML = CUSTOM_CHECKOV_POLICIES.map(
  (p) => `metadata:
  id: ${p.id}
  name: ${p.title}
  category: ${p.target.toUpperCase()}
definition:
  cond_type: attribute
  omnivigil_detector: ${p.detectorId}
`,
).join("\n---\n");

import { USER_ROLES, uuidSchema, type UserRole } from "@omnivigil/core";
import { z } from "zod";

/**
 * Internal access-token claims. OmniVigil JWTs are issued after password, OIDC,
 * or SAML exchange. They are not opaque session cookies.
 *
 * `tid` is the compact claim; `tenant_id` is accepted as an OIDC/SAML-aligned alias.
 */
export const accessTokenPayloadSchema = z
  .object({
    sub: uuidSchema,
    tid: uuidSchema.optional(),
    tenant_id: uuidSchema.optional(),
    /** Unique session id per login/renew. Revoked on logout and when sliding renew issues a new jti. */
    jti: uuidSchema,
    role: z.enum(USER_ROLES),
    email: z.string().email().max(320),
    name: z.string().min(1).max(120),
    iss: z.string().min(1).optional(),
    aud: z.union([z.string().min(1), z.array(z.string().min(1))]).optional(),
    exp: z.number().int().optional(),
    iat: z.number().int().optional(),
  })
  .superRefine((value, ctx) => {
    const tenantId = value.tid ?? value.tenant_id;
    if (!tenantId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "tid or tenant_id is required",
        path: ["tid"],
      });
    }
    if (value.tid && value.tenant_id && value.tid !== value.tenant_id) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "tid and tenant_id must match",
        path: ["tenant_id"],
      });
    }
  })
  .transform((value) => {
    const tid = value.tid ?? value.tenant_id!;
    return {
      ...value,
      tid,
      tenant_id: value.tenant_id ?? tid,
    };
  });

export type AccessTokenPayload = z.infer<typeof accessTokenPayloadSchema>;

export function parseAccessTokenPayload(raw: unknown): AccessTokenPayload {
  return accessTokenPayloadSchema.parse(raw);
}

export function principalMatchesToken(
  token: Pick<AccessTokenPayload, "sub" | "tid" | "role">,
  principal: { userId: string; tenantId: string; role: UserRole },
): boolean {
  return (
    token.sub === principal.userId &&
    token.tid === principal.tenantId &&
    token.role === principal.role
  );
}

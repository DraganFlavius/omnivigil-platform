-- AlterTable
CREATE TYPE "UserStatus" AS ENUM ('active', 'invited');

ALTER TABLE "users"
  ADD COLUMN "status" "UserStatus" NOT NULL DEFAULT 'active',
  ADD COLUMN "invite_token_hash" TEXT,
  ADD COLUMN "invite_expires_at" TIMESTAMPTZ(6);

CREATE UNIQUE INDEX "users_invite_token_hash_key" ON "users"("invite_token_hash");
CREATE INDEX "users_status_idx" ON "users"("status");

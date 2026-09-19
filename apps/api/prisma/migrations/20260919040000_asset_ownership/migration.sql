-- Asset ownership proof. Existing and new rows default to unverified.

CREATE TYPE "OwnershipStatus" AS ENUM ('unverified', 'verified', 'failed');
CREATE TYPE "OwnershipMethod" AS ENUM ('github_admin', 'dns_txt', 'signed_message', 'demo_flag');

ALTER TABLE "assets"
  ADD COLUMN "ownership_status" "OwnershipStatus" NOT NULL DEFAULT 'unverified',
  ADD COLUMN "ownership_method" "OwnershipMethod",
  ADD COLUMN "ownership_verified_at" TIMESTAMPTZ(6),
  ADD COLUMN "ownership_dns_token" VARCHAR(96),
  ADD COLUMN "ownership_repo" VARCHAR(256);

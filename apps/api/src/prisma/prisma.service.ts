import { Injectable, OnModuleDestroy, OnModuleInit } from "@nestjs/common";
import { Prisma, PrismaClient } from "@prisma/client";

@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit, OnModuleDestroy {
  async onModuleInit(): Promise<void> {
    await this.$connect();
  }

  async onModuleDestroy(): Promise<void> {
    await this.$disconnect();
  }

  /**
   * Binds the current tenant into PostgreSQL session state for RLS, then
   * runs work in that transaction. SET LOCAL lasts only for this transaction.
   */
  async withTenant<T>(
    tenantId: string,
    fn: (tx: Prisma.TransactionClient) => Promise<T>,
    opts?: { userId?: string },
  ): Promise<T> {
    return this.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_tenant_id', ${tenantId}, true)`;
      if (opts?.userId) {
        await tx.$executeRaw`SELECT set_config('app.current_user_id', ${opts.userId}, true)`;
      }
      return fn(tx);
    });
  }

  /**
   * Pre-tenant identity reads (login, API key hash). Permissive RLS policies
   * key off SET LOCAL app.identity_lookup = 'on' for this transaction only.
   */
  async withIdentityLookup<T>(fn: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> {
    return this.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.identity_lookup', 'on', true)`;
      return fn(tx);
    });
  }
}

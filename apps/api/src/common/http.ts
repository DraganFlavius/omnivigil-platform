import { AppError } from "@omnivigil/core";
import { Prisma } from "@prisma/client";

export function notFound(entity: string): never {
  throw new AppError("not_found", `${entity} not found`);
}

export function isUniqueViolation(error: unknown): boolean {
  return error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002";
}

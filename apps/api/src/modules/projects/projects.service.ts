import { Injectable } from "@nestjs/common";
import {
  AppError,
  createProjectSchema,
  updateProjectSchema,
  type AuthenticatedPrincipal,
  type Project,
} from "@omnivigil/core";
import { isUniqueViolation } from "../../common/http";
import { toProject } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";

@Injectable()
export class ProjectsService {
  constructor(private readonly prisma: PrismaService) {}

  async create(principal: AuthenticatedPrincipal, input: unknown): Promise<Project> {
    const data = createProjectSchema.parse(input);
    try {
      const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
        const duplicate = await tx.project.findFirst({
          where: { tenantId: principal.tenantId, name: data.name, deletedAt: null },
        });
        if (duplicate) {
          throw new AppError("conflict", "a project with that name already exists");
        }
        return tx.project.create({
          data: {
            tenantId: principal.tenantId,
            name: data.name,
            description: data.description ?? null,
            createdBy: principal.userId,
            updatedBy: principal.userId,
          },
        });
      });
      return toProject(row);
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new AppError("conflict", "a project with that name already exists");
      }
      throw error;
    }
  }

  async list(principal: AuthenticatedPrincipal): Promise<Project[]> {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.project.findMany({
        where: { tenantId: principal.tenantId, deletedAt: null },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map(toProject);
  }

  async get(principal: AuthenticatedPrincipal, id: string): Promise<Project> {
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.project.findFirst({
        where: { id, tenantId: principal.tenantId, deletedAt: null },
      }),
    );
    if (!row) {
      throw new AppError("not_found", "project not found");
    }
    return toProject(row);
  }

  async update(principal: AuthenticatedPrincipal, id: string, input: unknown): Promise<Project> {
    await this.get(principal, id);
    const data = updateProjectSchema.parse(input);
    try {
      const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
        tx.project.update({
          where: { id },
          data: {
            name: data.name,
            description: data.description,
            status: data.status,
            updatedBy: principal.userId,
          },
        }),
      );
      return toProject(row);
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new AppError("conflict", "a project with that name already exists");
      }
      throw error;
    }
  }

  async remove(principal: AuthenticatedPrincipal, id: string): Promise<void> {
    await this.get(principal, id);
    await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.project.update({
        where: { id },
        data: { deletedAt: new Date(), updatedBy: principal.userId },
      }),
    );
  }
}

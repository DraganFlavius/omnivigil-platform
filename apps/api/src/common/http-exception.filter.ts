import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
  Logger,
} from "@nestjs/common";
import { AppError, ERROR_HTTP_STATUS, isAppError } from "@omnivigil/core";
import type { Request, Response } from "express";
import { Prisma } from "@prisma/client";

@Catch()
export class AppExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(AppExceptionFilter.name);

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();
    const requestId = (request.id as string | undefined) ?? request.header("x-request-id");

    if (isAppError(exception)) {
      if (
        exception.code === "rate_limited" ||
        exception.code === "auth_rate_limited" ||
        exception.code === "scan_quota"
      ) {
        const details = exception.details as { retryAfterSec?: unknown } | null;
        const retry =
          typeof details?.retryAfterSec === "number" && Number.isFinite(details.retryAfterSec)
            ? Math.max(1, Math.ceil(details.retryAfterSec))
            : 60;
        response.setHeader("Retry-After", String(retry));
      }
      response.status(exception.httpStatus).json({
        error: {
          code: exception.code,
          message: exception.expose ? exception.message : "internal error",
          details: exception.expose ? exception.details : null,
          requestId,
        },
      });
      return;
    }

    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      const payload = exception.getResponse();
      const body =
        typeof payload === "string"
          ? { message: payload }
          : (payload as Record<string, unknown>);
      const code =
        typeof body.code === "string"
          ? body.code
          : status === HttpStatus.UNAUTHORIZED
            ? "unauthorized"
            : status === HttpStatus.FORBIDDEN
              ? "forbidden"
              : status === HttpStatus.NOT_FOUND
                ? "not_found"
                : status === HttpStatus.BAD_REQUEST
                  ? "validation_error"
                  : status === HttpStatus.CONFLICT
                    ? "conflict"
                    : "internal";
      response.status(status).json({
        error: {
          code,
          message: typeof body.message === "string" ? body.message : exception.message,
          details: body.details ?? body.message ?? null,
          requestId,
        },
      });
      return;
    }

    if (
      exception instanceof Prisma.PrismaClientKnownRequestError &&
      exception.code === "P2002"
    ) {
      response.status(ERROR_HTTP_STATUS.conflict).json({
        error: {
          code: "conflict",
          message: "resource already exists",
          details: exception.meta ?? null,
          requestId,
        },
      });
      return;
    }

    this.logger.error(
      exception instanceof Error ? exception.stack ?? exception.message : String(exception),
    );
    response.status(HttpStatus.INTERNAL_SERVER_ERROR).json({
      error: {
        code: "internal",
        message: "internal error",
        details: null,
        requestId,
      },
    });
  }
}

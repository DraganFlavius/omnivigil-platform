import {
  Body,
  Controller,
  Get,
  Headers,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
} from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import type { RawBodyRequest } from "@nestjs/common";
import {
  AppError,
  createGitWebhookSchema,
  createNotificationChannelSchema,
  createOnChainWatchSchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import type { Request } from "express";
import { parseGithubEvent, parseGitlabEvent } from "@omnivigil/orchestrator";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { OpsService } from "./ops.service";

@ApiTags("ops")
@Controller()
export class OpsController {
  constructor(private readonly ops: OpsService) {}

  @Post("notification-channels")
  @Auth("alert:manage")
  @ApiOperation({ summary: "Register a webhook, Slack, or PagerDuty-style notification channel." })
  createChannel(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createNotificationChannelSchema)) body: unknown,
  ) {
    return this.ops.createChannel(user, body);
  }

  @Get("notification-channels")
  @Auth("alert:manage")
  listChannels(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.ops.listChannels(user);
  }

  @Get("alerts")
  @Auth("alert:manage")
  listAlerts(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.ops.listAlerts(user);
  }

  @Post("webhooks/git")
  @Auth("webhook:manage")
  @ApiOperation({ summary: "Create a Git push/PR webhook endpoint. Raw secret is returned once." })
  createGitWebhook(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createGitWebhookSchema)) body: unknown,
  ) {
    return this.ops.createGitWebhook(user, body);
  }

  @Get("webhooks/git")
  @Auth("webhook:manage")
  listGitWebhooks(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.ops.listGitWebhooks(user);
  }

  @Post("hooks/git/:id")
  @ApiOperation({ summary: "Inbound GitHub/GitLab webhook. HMAC-verified; starts an orchestrated scan." })
  ingestGit(
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Req() req: RawBodyRequest<Request>,
    @Headers("x-hub-signature-256") githubSig?: string,
    @Headers("x-gitlab-token") gitlabToken?: string,
    @Headers("x-github-event") githubEvent?: string,
    @Headers("x-gitlab-event") gitlabEvent?: string,
  ) {
    const raw = req.rawBody?.toString("utf8");
    if (!raw) {
      throw new AppError("validation_error", "missing raw webhook body");
    }
    let payload: Record<string, unknown> = {};
    try {
      payload = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      throw new AppError("validation_error", "webhook body is not JSON");
    }
    const parsed = githubEvent
      ? parseGithubEvent(githubEvent, payload)
      : gitlabEvent
        ? parseGitlabEvent(gitlabEvent, payload)
        : parseGithubEvent("unknown", payload);
    return this.ops.ingestGitWebhook({
      id,
      rawBody: raw,
      githubSignature: githubSig,
      gitlabToken,
      parsed,
    });
  }

  @Post("on-chain-watches")
  @Auth("webhook:manage")
  @ApiOperation({ summary: "Watch a contract asset with read-only eth_getCode polling." })
  createWatch(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createOnChainWatchSchema)) body: unknown,
  ) {
    return this.ops.createOnChainWatch(user, body);
  }

  @Get("on-chain-watches")
  @Auth("webhook:manage")
  listWatches(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.ops.listOnChainWatches(user);
  }
}

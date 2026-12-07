import { isFullAccessApiKey, resolveAgentInboxAgentId } from '@lobechat/const/apiKeyScope';
import { and, eq, isNull, sql } from 'drizzle-orm';
import type { Context } from 'hono';

import { getServerDB } from '@/database/core/db-adaptor';
import { agents, workspaceMembers } from '@/database/schemas';
import { AgentInboxService } from '@/server/services/agentInbox';
import { isInboxAgent } from '@/server/services/agentInbox/entry';

/**
 * Who is calling `/mcp`.
 *
 * - An **agent inbox key** speaks for its one hosted agent, exactly as on `/api/v1/agent/inbox`.
 * - A **person** (an OIDC access token, e.g. an MCP client that signed in with OAuth, or a
 *   full-access API key) may act for hosted agents they own, naming one with `agentId`.
 *
 * A person's reach follows the REST API's workspace rules (`workspaceAuthMiddleware`, which runs
 * first): an API key reaches only its own scope, a personal key personal agents and a workspace
 * key that workspace's agents; an OIDC token reaches the workspace `X-Workspace-Id` names, or,
 * without it, the agents of every workspace its user is still a member of.
 *
 * A scoped API key that is not an inbox key is refused: none of its scopes covers an inbox.
 */
export type McpPrincipal =
  | { inboxAgentId: string; kind: 'inbox'; userId: string; workspaceId?: string }
  | {
      kind: 'user';
      userId: string;
      /** A workspace id, `null` for personal agents only, `undefined` for any scope. */
      workspaceScope?: string | null;
    };

export class McpPrincipalError extends Error {
  constructor(
    readonly reason: 'Forbidden' | 'InvalidParams' | 'NotFound',
    message: string,
  ) {
    super(message);
  }
}

export const resolveMcpPrincipal = (c: Context): McpPrincipal | undefined => {
  const userId = c.get('userId') as string | null | undefined;
  if (!userId) return;
  const workspaceId = (c.get('workspaceId') as string | undefined) ?? undefined;
  if (c.get('authType') === 'apikey') {
    const scopes = c.get('apiKeyScopes') as string[] | null | undefined;
    const inboxAgentId = resolveAgentInboxAgentId(scopes);
    if (inboxAgentId) return { inboxAgentId, kind: 'inbox', userId, workspaceId };
    return isFullAccessApiKey(scopes)
      ? { kind: 'user', userId, workspaceScope: workspaceId ?? null }
      : undefined;
  }
  return { kind: 'user', userId, workspaceScope: workspaceId };
};

/** The workspaces the user is still a member of. */
const memberWorkspaces = async (userId: string) => {
  const db = await getServerDB();
  const rows = await db
    .select({ workspaceId: workspaceMembers.workspaceId })
    .from(workspaceMembers)
    .where(and(eq(workspaceMembers.userId, userId), isNull(workspaceMembers.deletedAt)));
  return new Set(rows.map((row) => row.workspaceId));
};

/** Whether a person may reach an agent in this scope (personal when `agentWorkspaceId` is null). */
const inScope = (
  principal: Extract<McpPrincipal, { kind: 'user' }>,
  agentWorkspaceId: string | null,
  members: Set<string>,
) => {
  if (principal.workspaceScope !== undefined) return agentWorkspaceId === principal.workspaceScope;
  return agentWorkspaceId === null || members.has(agentWorkspaceId);
};

/** The hosted agent a call acts for, its workspace, and its inbox. */
export const resolveInbox = async (principal: McpPrincipal, agentId?: string) => {
  const db = await getServerDB();
  if (principal.kind === 'inbox') {
    if (agentId && agentId !== principal.inboxAgentId)
      throw new McpPrincipalError('Forbidden', 'This inbox key speaks for another agent');
    return {
      agentId: principal.inboxAgentId,
      service: new AgentInboxService(
        db,
        principal.userId,
        principal.workspaceId,
        principal.inboxAgentId,
      ),
      workspaceId: principal.workspaceId,
    };
  }

  if (!agentId)
    throw new McpPrincipalError(
      'InvalidParams',
      'agentId is required: name the hosted agent to act for (see inbox_agents)',
    );
  const [row] = await db
    .select({
      agencyConfig: agents.agencyConfig,
      userId: agents.userId,
      workspaceId: agents.workspaceId,
    })
    .from(agents)
    .where(eq(agents.id, agentId))
    .limit(1);
  // Only the owner acts for an agent, as only the owner can mint its inbox key.
  const reachable =
    !!row &&
    row.userId === principal.userId &&
    isInboxAgent(row) &&
    inScope(
      principal,
      row.workspaceId ?? null,
      principal.workspaceScope === undefined && row.workspaceId
        ? await memberWorkspaces(principal.userId)
        : new Set(),
    );
  if (!reachable) throw new McpPrincipalError('NotFound', 'No hosted agent of yours has this id');
  const workspaceId = row.workspaceId ?? undefined;
  return {
    agentId,
    service: new AgentInboxService(db, principal.userId, workspaceId, agentId),
    workspaceId,
  };
};

/** The hosted agents the caller may act for. */
export const listInboxAgents = async (principal: McpPrincipal) => {
  const db = await getServerDB();
  const rows = await db
    .select({
      agencyConfig: agents.agencyConfig,
      description: agents.description,
      id: agents.id,
      title: agents.title,
      workspaceId: agents.workspaceId,
    })
    .from(agents)
    .where(
      principal.kind === 'inbox'
        ? and(eq(agents.id, principal.inboxAgentId), eq(agents.userId, principal.userId))
        : and(
            eq(agents.userId, principal.userId),
            sql`${agents.agencyConfig} -> 'heterogeneousProvider' ->> 'delivery' = 'inbox'`,
          ),
    )
    .limit(100);

  const members =
    principal.kind === 'user' && principal.workspaceScope === undefined
      ? await memberWorkspaces(principal.userId)
      : new Set<string>();

  return rows
    .filter(
      (row) =>
        isInboxAgent(row) &&
        (principal.kind === 'inbox'
          ? (row.workspaceId ?? undefined) === principal.workspaceId
          : inScope(principal, row.workspaceId ?? null, members)),
    )
    .map((row) => ({
      description: row.description ?? undefined,
      id: row.id,
      title: row.title ?? undefined,
      workspaceId: row.workspaceId ?? undefined,
    }));
};

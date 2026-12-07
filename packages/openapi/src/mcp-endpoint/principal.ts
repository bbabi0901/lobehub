import { isFullAccessApiKey, resolveAgentInboxAgentId } from '@lobechat/const/apiKeyScope';
import { and, eq, sql } from 'drizzle-orm';
import type { Context } from 'hono';

import { getServerDB } from '@/database/core/db-adaptor';
import { agents } from '@/database/schemas';
import { AgentInboxService } from '@/server/services/agentInbox';
import { isInboxAgent } from '@/server/services/agentInbox/entry';

/**
 * Who is calling `/mcp`.
 *
 * - An **agent inbox key** speaks for its one hosted agent, exactly as on `/api/v1/agent/inbox`.
 * - A **person** (an OIDC access token, e.g. an MCP client that signed in with OAuth, or a
 *   full-access API key) may act for any hosted agent they own, naming it with `agentId`.
 *
 * A scoped API key that is not an inbox key is refused: none of its scopes covers an inbox.
 */
export type McpPrincipal =
  | { inboxAgentId: string; kind: 'inbox'; userId: string; workspaceId?: string }
  | { kind: 'user'; userId: string };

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
  const authType = c.get('authType') as string | null | undefined;
  if (authType === 'apikey') {
    const scopes = c.get('apiKeyScopes') as string[] | null | undefined;
    const inboxAgentId = resolveAgentInboxAgentId(scopes);
    if (inboxAgentId)
      return {
        inboxAgentId,
        kind: 'inbox',
        userId,
        workspaceId: (c.get('apiKeyWorkspaceId') as string | null | undefined) ?? undefined,
      };
    return isFullAccessApiKey(scopes) ? { kind: 'user', userId } : undefined;
  }
  return { kind: 'user', userId };
};

/** The hosted agent a call acts for, and its inbox. */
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
  if (!row || row.userId !== principal.userId || !isInboxAgent(row))
    throw new McpPrincipalError('NotFound', 'No hosted agent of yours has this id');
  return {
    agentId,
    service: new AgentInboxService(db, principal.userId, row.workspaceId ?? undefined, agentId),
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

  return rows
    .filter((row) => isInboxAgent(row))
    .map((row) => ({
      description: row.description ?? undefined,
      id: row.id,
      title: row.title ?? undefined,
      workspaceId: row.workspaceId ?? undefined,
    }));
};

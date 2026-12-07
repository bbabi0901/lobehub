import { beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * Who `/mcp` lets act for which hosted agent: the REST API's workspace boundary carries over to
 * every way of signing in.
 */

const data = vi.hoisted(() => ({
  agents: [] as Record<string, unknown>[],
  members: [] as { workspaceId: string }[],
}));

vi.mock('@/database/core/db-adaptor', async () => {
  const { workspaceMembers } = await import('@/database/schemas');
  return {
    getServerDB: async () => ({
      select: () => ({
        from: (table: unknown) => ({
          where: () => {
            const rows = table === workspaceMembers ? data.members : data.agents;
            const result = Promise.resolve(rows);
            return Object.assign(result, {
              limit: async () => rows,
            });
          },
        }),
      }),
    }),
  };
});
vi.mock('@/server/services/agentInbox', () => ({
  AgentInboxService: class {
    constructor(
      readonly db: unknown,
      readonly userId: string,
      readonly workspaceId: string | undefined,
      readonly agentId: string,
    ) {}
  },
}));

const { listInboxAgents, McpPrincipalError, resolveInbox, resolveMcpPrincipal } =
  await import('./principal');

const hosted = { heterogeneousProvider: { delivery: 'inbox', type: 'external' } };
const agent = (id: string, workspaceId: string | null, userId = 'user_1') => ({
  agencyConfig: hosted,
  description: null,
  id,
  title: id,
  userId,
  workspaceId,
});

const context = (vars: Record<string, unknown>) => ({ get: (key: string) => vars[key] }) as any;

beforeEach(() => {
  data.agents = [];
  data.members = [];
});

describe('resolveMcpPrincipal', () => {
  it('reads an inbox key, a full-access key and an OIDC token', () => {
    expect(
      resolveMcpPrincipal(
        context({
          apiKeyScopes: ['agent-inbox:agt_dot'],
          authType: 'apikey',
          userId: 'user_1',
          workspaceId: 'ws_1',
        }),
      ),
    ).toEqual({ inboxAgentId: 'agt_dot', kind: 'inbox', userId: 'user_1', workspaceId: 'ws_1' });

    // A personal full-access key reaches personal agents only.
    expect(
      resolveMcpPrincipal(context({ apiKeyScopes: null, authType: 'apikey', userId: 'user_1' })),
    ).toEqual({ kind: 'user', userId: 'user_1', workspaceScope: null });
    expect(
      resolveMcpPrincipal(
        context({ apiKeyScopes: ['*'], authType: 'apikey', userId: 'user_1', workspaceId: 'ws_1' }),
      ),
    ).toEqual({ kind: 'user', userId: 'user_1', workspaceScope: 'ws_1' });

    // An OIDC token without X-Workspace-Id is not narrowed to one scope.
    expect(resolveMcpPrincipal(context({ authType: 'oidc', userId: 'user_1' }))).toEqual({
      kind: 'user',
      userId: 'user_1',
      workspaceScope: undefined,
    });
  });

  it('refuses a scoped key that is not an inbox key', () => {
    expect(
      resolveMcpPrincipal(
        context({ apiKeyScopes: ['agent:read'], authType: 'apikey', userId: 'user_1' }),
      ),
    ).toBeUndefined();
  });
});

describe('resolveInbox for a person', () => {
  it('keeps a personal API key out of workspace agents, and a workspace key in its own', async () => {
    data.agents = [agent('agt_ws', 'ws_1')];
    await expect(
      resolveInbox({ kind: 'user', userId: 'user_1', workspaceScope: null }, 'agt_ws'),
    ).rejects.toBeInstanceOf(McpPrincipalError);
    await expect(
      resolveInbox({ kind: 'user', userId: 'user_1', workspaceScope: 'ws_2' }, 'agt_ws'),
    ).rejects.toThrow(/No hosted agent/);
    expect(
      await resolveInbox({ kind: 'user', userId: 'user_1', workspaceScope: 'ws_1' }, 'agt_ws'),
    ).toMatchObject({ agentId: 'agt_ws', workspaceId: 'ws_1' });

    data.agents = [agent('agt_me', null)];
    await expect(
      resolveInbox({ kind: 'user', userId: 'user_1', workspaceScope: 'ws_1' }, 'agt_me'),
    ).rejects.toThrow(/No hosted agent/);
  });

  it('lets an unscoped OIDC sign-in reach workspace agents only while still a member', async () => {
    data.agents = [agent('agt_ws', 'ws_1')];
    const person = { kind: 'user' as const, userId: 'user_1' };

    await expect(resolveInbox(person, 'agt_ws')).rejects.toThrow(/No hosted agent/);
    data.members = [{ workspaceId: 'ws_1' }];
    expect(await resolveInbox(person, 'agt_ws')).toMatchObject({ workspaceId: 'ws_1' });
  });

  it('only acts for the agent’s owner, and only for hosted agents', async () => {
    data.agents = [agent('agt_dot', null, 'user_2')];
    await expect(resolveInbox({ kind: 'user', userId: 'user_1' }, 'agt_dot')).rejects.toThrow(
      /No hosted agent/,
    );
    data.agents = [{ ...agent('agt_dot', null), agencyConfig: {} }];
    await expect(resolveInbox({ kind: 'user', userId: 'user_1' }, 'agt_dot')).rejects.toThrow(
      /No hosted agent/,
    );
  });
});

describe('listInboxAgents', () => {
  it('lists only the agents in the caller’s scope', async () => {
    data.agents = [agent('agt_me', null), agent('agt_ws1', 'ws_1'), agent('agt_ws2', 'ws_2')];
    data.members = [{ workspaceId: 'ws_1' }];
    const ids = async (principal: any) => (await listInboxAgents(principal)).map((a) => a.id);

    expect(await ids({ kind: 'user', userId: 'user_1', workspaceScope: null })).toEqual(['agt_me']);
    expect(await ids({ kind: 'user', userId: 'user_1', workspaceScope: 'ws_2' })).toEqual([
      'agt_ws2',
    ]);
    expect(await ids({ kind: 'user', userId: 'user_1' })).toEqual(['agt_me', 'agt_ws1']);
  });
});

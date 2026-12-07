// @vitest-environment node
import { createHmac } from 'node:crypto';
import { createServer, type Server } from 'node:http';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * The inbox MCP server end to end: LobeHub's own MCP Events client (`MCPClient`, the one Agents
 * subscribe with) against `/mcp`'s handler, and a real webhook receiver that verifies every
 * Standard Webhooks signature. Only storage (Redis), the key vault and the agent lookup are
 * stand-ins; the protocol, the challenge and the signed delivery are real.
 */

const store = vi.hoisted(() => ({
  subs: new Map<string, any>(),
  verified: new Set<string>(),
}));

vi.mock('@lobechat/ssrf-safe-fetch', () => ({
  // Loopback receivers in a test; the real one refuses private addresses.
  ssrfSafeFetch: (url: string, init?: RequestInit) => fetch(url, init),
}));
vi.mock('@/server/utils/publicHttpsUrl', () => ({ isPublicHttpsUrl: () => true }));
vi.mock('@/server/modules/KeyVaultsEncrypt', () => ({
  KeyVaultsGateKeeper: {
    initWithEnvKey: async () => ({
      decrypt: async (value: string) => ({ plaintext: value.slice(4), wasAuthentic: true }),
      encrypt: async (value: string) => `enc:${value}`,
    }),
  },
}));
/** The agent row delivery checks: still this owner's hosted agent, in the same scope. */
const agentRow = vi.hoisted(() => ({
  current: {
    agencyConfig: { heterogeneousProvider: { delivery: 'inbox', type: 'external' } },
    userId: 'user_1',
    workspaceId: null as string | null,
  },
}));
vi.mock('@/database/core/db-adaptor', () => ({
  getServerDB: async () => ({
    select: () => ({ from: () => ({ where: () => ({ limit: async () => [agentRow.current] }) }) }),
  }),
}));

vi.mock('@/server/services/redis', () => ({
  redisService: {
    mcpInboxEvents: {
      get: async (id: string) => store.subs.get(id),
      isAvailable: async () => true,
      isVerified: async (userId: string, url: string) => store.verified.has(`${userId} ${url}`),
      listForAgent: async (agentId: string) =>
        [...store.subs.values()].filter((s) => s.agentId === agentId),
      markVerified: async (userId: string, url: string) =>
        void store.verified.add(`${userId} ${url}`),
      remove: async ({ id }: { id: string }) => void store.subs.delete(id),
      save: async (s: any) => void store.subs.set(s.id, s),
      updateStatus: async (id: string, status: any) => {
        const s = store.subs.get(id);
        if (s) store.subs.set(id, { ...s, ...status });
      },
    },
  },
}));

const inbox = vi.hoisted(() => ({
  assertAgent: vi.fn(),
  decline: vi.fn(),
  listRuns: vi.fn(),
  reply: vi.fn(),
  typing: vi.fn(),
}));
vi.mock('./principal', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return {
    ...actual,
    listInboxAgents: async () => [{ id: 'agt_dot', title: 'Dot' }],
    resolveInbox: async (principal: any, agentId?: string) => {
      if (principal.kind === 'inbox') {
        if (agentId && agentId !== principal.inboxAgentId)
          throw new actual.McpPrincipalError(
            'Forbidden',
            'This inbox key speaks for another agent',
          );
        return { agentId: principal.inboxAgentId, service: inbox, workspaceId: undefined };
      }
      if (!agentId) throw new actual.McpPrincipalError('InvalidParams', 'agentId is required');
      if (agentId !== 'agt_dot')
        throw new actual.McpPrincipalError('NotFound', 'No hosted agent of yours has this id');
      return { agentId, service: inbox, workspaceId: undefined };
    },
  };
});

const { MCPClient } = await import('@/libs/mcp/client');
const { notifyInboxReady } = await import('@/server/services/agentInbox/events');
const { inboxMcpHandler } = await import('./server');

const secretKey = Buffer.alloc(32, 7);
const secret = `whsec_${secretKey.toString('base64')}`;

interface Received {
  body: any;
  headers: Record<string, string>;
  signatureValid: boolean;
}

/** A webhook receiver that checks signatures and answers the challenge, as LobeHub's does. */
const startReceiver = async (opts: { echo?: boolean } = {}) => {
  const received: Received[] = [];
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks).toString();
    const headers = req.headers as Record<string, string>;
    const expected = createHmac('sha256', secretKey)
      .update(`${headers['webhook-id']}.${headers['webhook-timestamp']}.${raw}`)
      .digest('base64');
    const body = JSON.parse(raw);
    received.push({
      body,
      headers,
      signatureValid: headers['webhook-signature'] === `v1,${expected}`,
    });
    if (body.type === 'verification' && opts.echo !== false) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ challenge: body.challenge }));
      return;
    }
    res.writeHead(opts.echo === false ? 403 : 200).end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  return { received, server, url: `http://127.0.0.1:${port}/hook` };
};

/** `/mcp` with the caller the route would resolve. */
const startMcp = async (principal: any) => {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const body = Buffer.concat(chunks);
    const response = await inboxMcpHandler.fetch(
      new Request(`http://127.0.0.1/mcp`, {
        body: body.length ? body : undefined,
        headers: req.headers as Record<string, string>,
        method: req.method,
      }),
      { authInfo: { clientId: 'test', extra: { principal }, scopes: [], token: '' } },
    );
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  return { server, url: `http://127.0.0.1:${port}/mcp` };
};

const close = (server: Server) => new Promise((resolve) => server.close(resolve));

describe('/mcp inbox server', () => {
  const servers: Server[] = [];
  const clients: InstanceType<typeof MCPClient>[] = [];

  const connect = async (principal: any) => {
    const mcp = await startMcp(principal);
    servers.push(mcp.server);
    const client = new MCPClient(
      { auth: { token: 'x', type: 'bearer' }, name: 'lobehub', type: 'http', url: mcp.url },
      { mcpEvents: true },
    );
    clients.push(client);
    await client.initialize();
    return client;
  };

  beforeEach(() => {
    vi.stubEnv('SSRF_ALLOW_IP_ADDRESS_LIST', '127.0.0.1');
    store.subs.clear();
    store.verified.clear();
    Object.values(inbox).forEach((fn) => fn.mockReset());
    agentRow.current = {
      agencyConfig: { heterogeneousProvider: { delivery: 'inbox', type: 'external' } },
      userId: 'user_1',
      workspaceId: null,
    };
  });
  afterEach(async () => {
    await Promise.all(clients.splice(0).map((client) => client.disconnect()));
    await Promise.all(servers.splice(0).map(close));
    vi.unstubAllEnvs();
  });

  const inboxKey = { inboxAgentId: 'agt_dot', kind: 'inbox', userId: 'user_1' };
  const person = { kind: 'user', userId: 'user_1' };

  it('advertises MCP Events and lists inbox.ready', async () => {
    const client = await connect(inboxKey);
    expect(client.getEventsCapability().supported).toBe(true);
    expect(await client.listEvents()).toMatchObject([
      { delivery: ['webhook'], name: 'inbox.ready' },
    ]);
  });

  it('lists the inbox tools', async () => {
    const client = await connect(inboxKey);
    const names = (await client.listTools()).map((tool: any) => tool.name).sort();
    expect(names).toEqual([
      'inbox_agents',
      'inbox_decline',
      'inbox_list',
      'inbox_reply',
      'inbox_typing',
    ]);
  });

  it('reads and answers runs as the key’s agent', async () => {
    inbox.listRuns.mockResolvedValue([
      { id: 'op_1', prompt: 'hi', queuedAt: 'now', state: 'taken' },
    ]);
    inbox.reply.mockResolvedValue({ messageId: 'msg_1' });
    const client = await connect(inboxKey);

    const listed: any = await client.callTool('inbox_list', {});
    expect(JSON.stringify(listed)).toContain('op_1');

    await client.callTool('inbox_reply', { content: 'hello', runId: 'op_1' });
    expect(inbox.reply).toHaveBeenCalledWith('op_1', { content: 'hello' });

    await client.callTool('inbox_reply', { error: 'cannot', runId: 'op_1' });
    expect(inbox.reply).toHaveBeenLastCalledWith('op_1', { error: { message: 'cannot' } });
  });

  it('refuses another agent with an inbox key, and asks a person to name one', async () => {
    const keyClient = await connect(inboxKey);
    const forbidden: any = await keyClient.callTool('inbox_list', { agentId: 'agt_other' });
    expect(JSON.stringify(forbidden)).toContain('another agent');
    expect(inbox.listRuns).not.toHaveBeenCalled();

    const personClient = await connect(person);
    const missing: any = await personClient.callTool('inbox_list', {});
    expect(JSON.stringify(missing)).toContain('agentId is required');
  });

  it('verifies the callback, then wakes it with a signed inbox.ready carrying ids only', async () => {
    const receiver = await startReceiver();
    servers.push(receiver.server);
    const client = await connect(inboxKey);

    const subscribed = await client.subscribeEvent({
      delivery: { mode: 'webhook', secret, url: receiver.url },
      name: 'inbox.ready',
    });
    expect(subscribed.id).toMatch(/^sub_[\da-f]{32}$/);
    expect(new Date(subscribed.refreshBefore!).getTime()).toBeGreaterThan(Date.now());

    // The challenge came first, signed, naming the subscription.
    expect(receiver.received[0].body.type).toBe('verification');
    expect(receiver.received[0].signatureValid).toBe(true);
    expect(receiver.received[0].headers['x-mcp-subscription-id']).toBe(subscribed.id);

    await notifyInboxReady({
      agentId: 'agt_dot',
      channel: true,
      queuedAt: '2026-12-07T00:00:00.000Z',
      runId: 'op_42',
    });

    const event = receiver.received[1];
    expect(event.signatureValid).toBe(true);
    expect(event.headers['x-mcp-subscription-id']).toBe(subscribed.id);
    expect(event.headers['webhook-id']).toMatch(/^msg_evt_[\da-f]+$/);
    expect(event.body).toMatchObject({
      cursor: null,
      data: {
        agentId: 'agt_dot',
        channel: true,
        queuedAt: '2026-12-07T00:00:00.000Z',
        runId: 'op_42',
      },
      eventId: 'inbox_op_42',
      name: 'inbox.ready',
    });
    expect(Object.keys(event.body.data).sort()).toEqual([
      'agentId',
      'channel',
      'queuedAt',
      'runId',
    ]);
    expect(store.subs.get(subscribed.id).lastDeliveryAt).toBeTruthy();
  });

  it('is idempotent: refreshing keeps the id and skips a second challenge', async () => {
    const receiver = await startReceiver();
    servers.push(receiver.server);
    const client = await connect(inboxKey);
    const params = {
      delivery: { mode: 'webhook' as const, secret, url: receiver.url },
      name: 'inbox.ready',
    };

    const first = await client.subscribeEvent(params);
    const second = await client.subscribeEvent(params);
    expect(second.id).toBe(first.id);
    expect(store.subs.size).toBe(1);
    expect(receiver.received.filter((r) => r.body.type === 'verification')).toHaveLength(1);
  });

  it('fails the subscription when the callback does not echo the challenge', async () => {
    const receiver = await startReceiver({ echo: false });
    servers.push(receiver.server);
    const client = await connect(inboxKey);

    await expect(
      client.subscribeEvent({
        delivery: { mode: 'webhook', secret, url: receiver.url },
        name: 'inbox.ready',
      }),
    ).rejects.toThrow(/CallbackEndpointError/);
    expect(store.subs.size).toBe(0);
  });

  it('lets a person subscribe for an agent they own, by agentId', async () => {
    const receiver = await startReceiver();
    servers.push(receiver.server);
    const client = await connect(person);

    await expect(
      client.subscribeEvent({
        delivery: { mode: 'webhook', secret, url: receiver.url },
        name: 'inbox.ready',
      }),
    ).rejects.toThrow();

    const subscribed = await client.subscribeEvent({
      arguments: { agentId: 'agt_dot' },
      delivery: { mode: 'webhook', secret, url: receiver.url },
      name: 'inbox.ready',
    });
    expect(store.subs.get(subscribed.id)).toMatchObject({ agentId: 'agt_dot', userId: 'user_1' });
  });

  it('rejects an unknown event and a malformed secret, and unsubscribes idempotently', async () => {
    const receiver = await startReceiver();
    servers.push(receiver.server);
    const client = await connect(inboxKey);

    await expect(
      client.subscribeEvent({
        delivery: { mode: 'webhook', secret, url: receiver.url },
        name: 'nope',
      }),
    ).rejects.toThrow(/NotFound/);
    await expect(
      client.subscribeEvent({
        delivery: { mode: 'webhook', secret: 'not-a-secret', url: receiver.url },
        name: 'inbox.ready',
      }),
    ).rejects.toThrow(/InvalidParams/);

    const subscribed = await client.subscribeEvent({
      delivery: { mode: 'webhook', secret, url: receiver.url },
      name: 'inbox.ready',
    });
    await client.unsubscribeEvent({
      delivery: { mode: 'webhook', url: receiver.url },
      name: 'inbox.ready',
    });
    expect(store.subs.has(subscribed.id)).toBe(false);
    await client.unsubscribeEvent({
      delivery: { mode: 'webhook', url: receiver.url },
      name: 'inbox.ready',
    });
  });

  it('serves a 2025-era client (ChatGPT) over stateless JSON-RPC, events included', async () => {
    const receiver = await startReceiver();
    servers.push(receiver.server);
    const mcp = await startMcp(inboxKey);
    servers.push(mcp.server);
    const rpc = async (method: string, params: Record<string, unknown>, headers = {}) => {
      const response = await fetch(mcp.url, {
        body: JSON.stringify({ id: 1, jsonrpc: '2.0', method, params }),
        headers: {
          'accept': 'application/json, text/event-stream',
          'content-type': 'application/json',
          'mcp-protocol-version': '2025-03-26',
          ...headers,
        },
        method: 'POST',
      });
      const text = await response.text();
      // Legacy streamable HTTP may answer with one SSE frame.
      const json = text.startsWith('{')
        ? text
        : text
            .split('\n')
            .find((l) => l.startsWith('data:'))!
            .slice(5);
      return JSON.parse(json);
    };

    const init = await rpc('initialize', {
      capabilities: {},
      clientInfo: { name: 'chatgpt', version: '1' },
      protocolVersion: '2025-03-26',
    });
    expect(init.result.capabilities).toMatchObject({
      events: {},
      extensions: { 'io.modelcontextprotocol/events': {} },
      tools: {},
    });

    const subscribed = await rpc('events/subscribe', {
      delivery: { mode: 'webhook', secret, url: receiver.url },
      name: 'inbox.ready',
    });
    expect(subscribed.result.id).toMatch(/^sub_/);

    const mismatch = await rpc(
      'events/subscribe',
      { delivery: { mode: 'webhook', secret, url: receiver.url }, name: 'inbox.ready' },
      { 'mcp-name': 'other.event' },
    );
    expect(mismatch.error?.code).toBe(-32_020);
  });

  it('refuses to subscribe with a key that no longer speaks for its agent', async () => {
    const { AgentInboxError } = await import('@/server/services/agentInbox');
    inbox.assertAgent.mockRejectedValue(
      new AgentInboxError(403, 'This key no longer speaks for a hosted agent'),
    );
    const receiver = await startReceiver();
    servers.push(receiver.server);
    const client = await connect(inboxKey);

    await expect(
      client.subscribeEvent({
        delivery: { mode: 'webhook', secret, url: receiver.url },
        name: 'inbox.ready',
      }),
    ).rejects.toThrow(/Forbidden/);
    expect(store.subs.size).toBe(0);
    expect(receiver.received).toHaveLength(0);
  });

  it('stops waking a subscription once the agent changes hands or scope', async () => {
    const receiver = await startReceiver();
    servers.push(receiver.server);
    const client = await connect(inboxKey);
    await client.subscribeEvent({
      delivery: { mode: 'webhook', secret, url: receiver.url },
      name: 'inbox.ready',
    });
    const queued = { agentId: 'agt_dot', queuedAt: '2026-12-07T00:00:00.000Z', runId: 'op_1' };

    agentRow.current = { ...agentRow.current, userId: 'user_2' };
    await notifyInboxReady(queued);
    agentRow.current = { ...agentRow.current, userId: 'user_1', workspaceId: 'ws_1' };
    await notifyInboxReady(queued);
    expect(receiver.received.filter((r) => r.body.name === 'inbox.ready')).toHaveLength(0);

    agentRow.current = { ...agentRow.current, workspaceId: null };
    await notifyInboxReady(queued);
    expect(receiver.received.filter((r) => r.body.name === 'inbox.ready')).toHaveLength(1);
  });
});

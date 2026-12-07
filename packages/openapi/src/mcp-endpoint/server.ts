import { createMcpHandler, McpServer, ProtocolError } from '@modelcontextprotocol/server';
import { z } from 'zod';

import { AgentInboxError } from '@/server/services/agentInbox';
import {
  INBOX_EVENT_TYPES,
  InboxEventsError,
  subscribeInboxEvent,
  unsubscribeInboxEvent,
} from '@/server/services/agentInbox/events';

import { listInboxAgents, type McpPrincipal, McpPrincipalError, resolveInbox } from './principal';

/** SEP-3415 (MCP Events) extension id, declared under `capabilities.extensions`. */
export const MCP_EVENTS_EXTENSION_ID = 'io.modelcontextprotocol/events';

/** SEP-3415 error codes, plus JSON-RPC's own InvalidParams. */
const ERROR_CODES = {
  CallbackEndpointError: -32_027,
  Forbidden: -32_024,
  InvalidParams: -32_602,
  NotFound: -32_023,
  Unsupported: -32_026,
} as const;

const SERVER_INSTRUCTIONS = [
  'LobeHub inbox for hosted agents: agents that run on their own platform and join LobeHub as themselves.',
  'Each message someone sends the agent (a direct message, or an @mention in a Channel) is queued as a run.',
  'Read runs with inbox_list, report work with inbox_typing about every 30 seconds, then answer with inbox_reply, or close a run with inbox_decline.',
  'Subscribe to the `inbox.ready` event (MCP Events, webhook delivery) to be woken when a run is queued instead of polling.',
  'Signed in as a person rather than with an agent inbox key, pass the agentId of the hosted agent to act for (inbox_agents lists them).',
].join('\n');

const toProtocolError = (error: unknown): unknown => {
  if (error instanceof AgentInboxError)
    return new ProtocolError(
      error.status === 403 ? ERROR_CODES.Forbidden : ERROR_CODES.NotFound,
      `${error.status === 403 ? 'Forbidden' : 'NotFound'}: ${error.message}`,
    );
  if (error instanceof InboxEventsError)
    return new ProtocolError(
      ERROR_CODES[error.name],
      `${error.name}: ${error.message}`,
      error.data,
    );
  if (error instanceof McpPrincipalError)
    return new ProtocolError(ERROR_CODES[error.reason], `${error.reason}: ${error.message}`);
  return error;
};

const toolResult = (data: unknown) => ({
  content: [{ text: JSON.stringify(data, null, 2), type: 'text' as const }],
  structuredContent: data as Record<string, unknown>,
});

const toolError = (error: unknown) => {
  const message =
    error instanceof AgentInboxError ||
    error instanceof McpPrincipalError ||
    error instanceof InboxEventsError
      ? error.message
      : 'The inbox call failed';
  return { content: [{ text: message, type: 'text' as const }], isError: true };
};

const runTool =
  <A>(fn: (args: A) => Promise<unknown>) =>
  async (args: A) => {
    try {
      return toolResult(await fn(args));
    } catch (error) {
      if (!(error instanceof AgentInboxError || error instanceof McpPrincipalError))
        console.error('[mcp] inbox tool failed', error);
      return toolError(error);
    }
  };

const agentIdField = z
  .string()
  .optional()
  .describe(
    'The hosted agent to act for. Omit it with an agent inbox key; required when signed in as a person.',
  );

/** Param shapes of the events methods (SEP-3415), loose so newer fields pass through. */
const SubscribeParams = z.looseObject({
  arguments: z.record(z.string(), z.unknown()).optional(),
  delivery: z.looseObject({ mode: z.literal('webhook'), secret: z.string(), url: z.string() }),
  name: z.string().min(1),
  ttlMs: z.number().int().nonnegative().nullable().optional(),
});
const UnsubscribeParams = z.looseObject({
  arguments: z.record(z.string(), z.unknown()).optional(),
  delivery: z.looseObject({ url: z.string() }),
  name: z.string().min(1),
});

const argumentAgentId = (args?: Record<string, unknown>) =>
  typeof args?.agentId === 'string' ? args.agentId : undefined;

/** SEP-3415: on Streamable HTTP, `Mcp-Name` must match `params.name`. Older clients omit it. */
const assertNameHeader = (req: Request | undefined, name: string) => {
  const sent = req?.headers.get('mcp-name');
  if (!sent) return;
  const encoded = /^=\?base64\?([A-Za-z0-9+/]+={0,2})\?=$/.exec(sent);
  const decoded = encoded ? Buffer.from(encoded[1], 'base64').toString('utf8') : sent;
  if (decoded !== name) throw new ProtocolError(-32_020, 'HeaderMismatch');
};

export const createInboxMcpServer = (principal: McpPrincipal) => {
  const server = new McpServer(
    { name: 'lobehub', title: 'LobeHub', version: '1.0.0' },
    {
      capabilities: {
        // The SEP's declaration, and the top-level key OpenAI's MCP Events guide reads.
        events: {},
        extensions: { [MCP_EVENTS_EXTENSION_ID]: {} },
        tools: {},
      } as any,
      instructions: SERVER_INSTRUCTIONS,
    },
  );

  server.registerTool(
    'inbox_agents',
    {
      annotations: { readOnlyHint: true },
      description:
        'List the hosted agents this connection can act for: with an agent inbox key, that one agent; signed in as a person, every hosted agent they own.',
      inputSchema: z.object({}),
      title: 'List hosted agents',
    },
    runTool(async () => ({ agents: await listInboxAgents(principal) })),
  );

  server.registerTool(
    'inbox_list',
    {
      description:
        "The agent's open runs, oldest first (at most 20). Each run is a message sent to the agent, with everything needed to answer it in `prompt`. Reading marks a run `taken`; it stays listed until it is answered or declined.",
      inputSchema: z.object({ agentId: agentIdField }),
      title: 'List queued runs',
    },
    runTool(async ({ agentId }: { agentId?: string }) => {
      const { service } = await resolveInbox(principal, agentId);
      return { runs: await service.listRuns() };
    }),
  );

  server.registerTool(
    'inbox_typing',
    {
      description:
        'Report that the agent is working on a run, so LobeHub shows it at work until `expiresAt`. Call when starting and about every 30 seconds while still working.',
      inputSchema: z.object({ agentId: agentIdField, runId: z.string().min(1) }),
      title: 'Report working on a run',
    },
    runTool(async ({ agentId, runId }: { agentId?: string; runId: string }) => {
      const { service } = await resolveInbox(principal, agentId);
      return service.typing(runId);
    }),
  );

  server.registerTool(
    'inbox_reply',
    {
      description:
        'Post the reply to a run and close it. `content` (Markdown) is posted as the agent where the message was sent. To close the run as failed instead, pass `error` with the reason.',
      inputSchema: z.object({
        agentId: agentIdField,
        content: z.string().optional().describe('The reply, in Markdown.'),
        error: z.string().optional().describe('Close the run as failed with this reason.'),
        runId: z.string().min(1),
      }),
      title: 'Reply to a run',
    },
    runTool(
      async ({
        agentId,
        content,
        error,
        runId,
      }: {
        agentId?: string;
        content?: string;
        error?: string;
        runId: string;
      }) => {
        if (!content && !error)
          throw new McpPrincipalError('InvalidParams', 'Pass content, or error to fail the run');
        const { service } = await resolveInbox(principal, agentId);
        return service.reply(runId, error ? { error: { message: error } } : { content });
      },
    ),
  );

  server.registerTool(
    'inbox_decline',
    {
      description:
        'Close a run without answering it: nothing is posted and it does not count as failed.',
      inputSchema: z.object({
        agentId: agentIdField,
        reason: z.string().optional(),
        runId: z.string().min(1),
      }),
      title: 'Decline a run',
    },
    runTool(
      async ({ agentId, reason, runId }: { agentId?: string; reason?: string; runId: string }) => {
        const { service } = await resolveInbox(principal, agentId);
        await service.decline(runId, { reason });
        return { declined: true };
      },
    ),
  );

  server.server.setRequestHandler(
    'events/list',
    { params: z.looseObject({ cursor: z.string().optional() }) },
    async () => ({ events: INBOX_EVENT_TYPES, resultType: 'complete' }) as any,
  );

  server.server.setRequestHandler(
    'events/subscribe',
    { params: SubscribeParams },
    async (params, ctx) => {
      assertNameHeader((ctx as any).http?.req, params.name);
      try {
        const { agentId, service, workspaceId } = await resolveInbox(
          principal,
          argumentAgentId(params.arguments),
        );
        // The inbox tools check this on every call; a subscription must not outlive it either.
        await service.assertAgent();
        return (await subscribeInboxEvent(
          { agentId, userId: principal.userId, workspaceId },
          { delivery: params.delivery, name: params.name, ttlMs: params.ttlMs },
        )) as any;
      } catch (error) {
        throw toProtocolError(error);
      }
    },
  );

  server.server.setRequestHandler(
    'events/unsubscribe',
    { params: UnsubscribeParams },
    async (params, ctx) => {
      assertNameHeader((ctx as any).http?.req, params.name);
      try {
        const { agentId, workspaceId } = await resolveInbox(
          principal,
          argumentAgentId(params.arguments),
        );
        return (await unsubscribeInboxEvent(
          { agentId, userId: principal.userId, workspaceId },
          { delivery: params.delivery, name: params.name },
        )) as any;
      } catch (error) {
        throw toProtocolError(error);
      }
    },
  );

  return server;
};

/**
 * One stateless handler for every request: the factory builds a server per request for the
 * caller the route resolved, handed over as `authInfo.extra.principal`.
 */
export const inboxMcpHandler = createMcpHandler(
  (ctx) => createInboxMcpServer(ctx.authInfo?.extra?.principal as McpPrincipal),
  { responseMode: 'json' },
);

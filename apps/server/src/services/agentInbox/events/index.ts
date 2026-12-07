import { createHash } from 'node:crypto';

import debug from 'debug';
import { eq } from 'drizzle-orm';
import pMap from 'p-map';

import { getServerDB } from '@/database/core/db-adaptor';
import { agents } from '@/database/schemas';
import { KeyVaultsGateKeeper } from '@/server/modules/KeyVaultsEncrypt';
import { redisService } from '@/server/services/redis';
import type {
  InboxDeliveryStatus,
  InboxSubscription,
} from '@/server/services/redis/mcpInboxEvents';
import { isPublicHttpsUrl } from '@/server/utils/publicHttpsUrl';

import { isInboxAgent } from '../entry';
import { deliverWebhook, parseWebhookSecret, verifyCallback } from './delivery';

const log = debug('lobe-server:agent-inbox:events');

const store = redisService.mcpInboxEvents;

/**
 * The subscription's handle: a truncated SHA-256 of its key, as the SEP suggests. The key is the
 * principal (owner and agent), the callback URL and the event name; the agent stands in for the
 * only argument an inbox event takes.
 */
export const subscriptionId = (params: {
  agentId: string;
  name: string;
  url: string;
  userId: string;
}) =>
  `sub_${createHash('sha256')
    .update([params.userId, params.agentId, params.url, params.name].join('\0'))
    .digest('hex')
    .slice(0, 32)}`;

/** The one event an inbox has: a run was queued for the agent. */
export const INBOX_READY_EVENT = 'inbox.ready';

/** Lease bounds. The default and cap are a day; a client refreshes before `refreshBefore`. */
const DEFAULT_GRANT_MS = 24 * 60 * 60 * 1000;
const MAX_GRANT_MS = DEFAULT_GRANT_MS;
const MIN_GRANT_MS = 5 * 60 * 1000;

export const INBOX_EVENT_TYPES = [
  {
    delivery: ['webhook'],
    description:
      'A message for the agent was queued in its LobeHub inbox. The payload carries only the run id: read the run with the inbox tools (`inbox_list`) and answer it with `inbox_reply`.',
    inputSchema: {
      properties: {
        agentId: {
          description:
            'The hosted agent whose inbox to watch. Omit it with an agent inbox key, which speaks for its own agent.',
          type: 'string',
        },
      },
      type: 'object',
    },
    name: INBOX_READY_EVENT,
    payloadSchema: {
      properties: {
        agentId: { type: 'string' },
        channel: { description: 'The run answers a Channel message.', type: 'boolean' },
        queuedAt: { format: 'date-time', type: 'string' },
        runId: { type: 'string' },
      },
      required: ['agentId', 'runId', 'queuedAt'],
      type: 'object',
    },
    title: 'Inbox message queued',
  },
];

/** SEP-3415 error names; the endpoint maps them to their JSON-RPC codes. */
export type InboxEventsErrorName =
  'CallbackEndpointError' | 'Forbidden' | 'InvalidParams' | 'NotFound' | 'Unsupported';

export class InboxEventsError extends Error {
  constructor(
    readonly name: InboxEventsErrorName,
    message: string,
    readonly data?: Record<string, unknown>,
  ) {
    super(message);
  }
}

/** Who subscribes: the agent's owner, for one hosted agent the caller has already been checked for. */
export interface InboxEventsPrincipal {
  agentId: string;
  userId: string;
  /** The agent's workspace when it was subscribed; a move away mutes the subscription. */
  workspaceId?: string;
}

/**
 * The subscriptions that may still hear about the agent: made by its current owner, in its
 * current workspace, while it is still a hosted agent. A moved, reassigned or reconnected agent
 * mutes the old ones at once, as it mutes old inbox keys, rather than when their lease ends.
 */
const currentSubscriptions = async (agentId: string, subscriptions: InboxSubscription[]) => {
  const db = await getServerDB();
  const [agent] = await db
    .select({
      agencyConfig: agents.agencyConfig,
      userId: agents.userId,
      workspaceId: agents.workspaceId,
    })
    .from(agents)
    .where(eq(agents.id, agentId))
    .limit(1);
  if (!agent || !isInboxAgent(agent)) return [];
  return subscriptions.filter(
    (subscription) =>
      subscription.userId === agent.userId &&
      (subscription.workspaceId ?? null) === (agent.workspaceId ?? null),
  );
};

const publicStatus = (status: InboxDeliveryStatus) => ({
  active: true,
  failedSince: status.failedSince ?? null,
  lastDeliveryAt: status.lastDeliveryAt ?? null,
  lastError: status.lastError ?? null,
});

const assertEvent = (name: string) => {
  if (name !== INBOX_READY_EVENT) throw new InboxEventsError('NotFound', `Unknown event "${name}"`);
};

export const subscribeInboxEvent = async (
  principal: InboxEventsPrincipal,
  params: {
    delivery: { secret: string; url: string };
    name: string;
    ttlMs?: number | null;
  },
) => {
  assertEvent(params.name);
  const { secret, url } = params.delivery;
  if (!isPublicHttpsUrl(url))
    throw new InboxEventsError('InvalidParams', 'delivery.url must be a public https URL');
  if (!parseWebhookSecret(secret))
    throw new InboxEventsError(
      'InvalidParams',
      'delivery.secret must be whsec_ followed by base64 of 24 to 64 bytes',
    );
  if (!(await store.isAvailable()))
    throw new InboxEventsError('Unsupported', 'Webhook subscriptions are not available here');

  const id = subscriptionId({ ...principal, name: params.name, url });

  // Nothing is delivered to a URL until it proves it wants these events.
  if (!(await store.isVerified(principal.userId, url))) {
    const verified = await verifyCallback({ secret, subscriptionId: id, url });
    if (!verified)
      throw new InboxEventsError(
        'CallbackEndpointError',
        'The callback did not echo the challenge',
        {
          reason: 'challenge_failed',
        },
      );
    await store.markVerified(principal.userId, url);
  }

  const requested = params.ttlMs ?? DEFAULT_GRANT_MS;
  const grant = Math.min(Math.max(requested, MIN_GRANT_MS), MAX_GRANT_MS);
  const expiresAt = Date.now() + grant;

  // Idempotent on its key: a refresh replaces the secret, extends the lease and keeps the
  // delivery history.
  const existing = await store.get(id);
  const gateKeeper = await KeyVaultsGateKeeper.initWithEnvKey();
  await store.save({
    agentId: principal.agentId,
    createdAt: existing?.createdAt ?? new Date().toISOString(),
    expiresAt,
    id,
    name: params.name,
    secret: await gateKeeper.encrypt(secret),
    url,
    userId: principal.userId,
    workspaceId: principal.workspaceId,
  });

  return {
    cursor: null,
    deliveryStatus: publicStatus(existing ?? {}),
    id,
    refreshBefore: new Date(expiresAt).toISOString(),
    resultType: 'complete' as const,
  };
};

/** Idempotent: unsubscribing what is not there succeeds, as OpenAI asks. */
export const unsubscribeInboxEvent = async (
  principal: InboxEventsPrincipal,
  params: { delivery: { url: string }; name: string },
) => {
  assertEvent(params.name);
  const id = subscriptionId({ ...principal, name: params.name, url: params.delivery.url });
  await store.remove({ agentId: principal.agentId, id });
  return { resultType: 'complete' as const };
};

/**
 * Wake whoever subscribed to the agent's inbox: a run was queued for it. Each subscription gets
 * the run id only, never the message, so the receiver reads it with the agent's own credentials.
 * Never throws; a failed wake leaves the run waiting for the agent's next read.
 */
export const notifyInboxReady = async (params: {
  agentId: string;
  channel?: boolean;
  queuedAt: string;
  runId: string;
}) => {
  try {
    const subscribed = await store.listForAgent(params.agentId);
    if (subscribed.length === 0) return;
    const subscriptions = await currentSubscriptions(params.agentId, subscribed);
    if (subscriptions.length === 0) return;
    const gateKeeper = await KeyVaultsGateKeeper.initWithEnvKey();
    const timestamp = new Date().toISOString();

    await pMap(
      subscriptions,
      async (subscription) => {
        const { plaintext, wasAuthentic } = await gateKeeper.decrypt(subscription.secret);
        if (!wasAuthentic) return;
        const body = JSON.stringify({
          cursor: null,
          data: {
            agentId: params.agentId,
            channel: !!params.channel,
            queuedAt: params.queuedAt,
            runId: params.runId,
          },
          eventId: `inbox_${params.runId}`,
          name: subscription.name,
          timestamp,
        });
        const result = await deliverWebhook(
          { secret: plaintext, subscriptionId: subscription.id, url: subscription.url },
          body,
        );
        const now = new Date().toISOString();
        await store.updateStatus(
          subscription.id,
          result.ok
            ? { failedSince: undefined, lastDeliveryAt: now, lastError: null }
            : { failedSince: subscription.failedSince ?? now, lastError: result.error },
        );
        if (!result.ok)
          log('inbox.ready for %s to %s failed: %s', params.runId, subscription.id, result.error);
      },
      // Each delivery may retry for seconds; a few at a time bounds the outbound calls.
      { concurrency: 5 },
    );
  } catch (error) {
    log('inbox.ready for %s failed: %O', params.runId, error);
  }
};

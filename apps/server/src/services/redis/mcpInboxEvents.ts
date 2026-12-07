import { createHash } from 'node:crypto';

import { RedisKeys } from '@/server/modules/Redis';

import { getRedisServiceClient } from './client';

const getClient = () => getRedisServiceClient('integrations');

/** How long a callback stays verified for its owner: a new subscription to it skips the challenge. */
const VERIFIED_TTL_SECONDS = 30 * 24 * 60 * 60;

/** SEP-3415 `deliveryStatus.lastError` values. */
export type InboxDeliveryError =
  'challenge_failed' | 'connection_refused' | 'http_4xx' | 'http_5xx' | 'timeout' | 'tls_error';

export interface InboxDeliveryStatus {
  failedSince?: string;
  lastDeliveryAt?: string;
  lastError?: InboxDeliveryError | null;
}

export interface InboxSubscription extends InboxDeliveryStatus {
  agentId: string;
  createdAt: string;
  /** Lease end, epoch ms. */
  expiresAt: number;
  id: string;
  name: string;
  /** The client's `whsec_` signing secret, encrypted with the key vault key. */
  secret: string;
  url: string;
  /** The owner of the agent, on whose behalf the client subscribed. */
  userId: string;
  /** The agent's workspace when it was subscribed. */
  workspaceId?: string;
}

const ttlSeconds = (expiresAt: number) => Math.max(1, Math.ceil((expiresAt - Date.now()) / 1000));

const verifiedDigest = (userId: string, url: string) =>
  createHash('sha256').update(`${userId}\0${url}`).digest('hex');

const parse = (raw: string | null): InboxSubscription | undefined => {
  if (!raw) return;
  try {
    return JSON.parse(raw) as InboxSubscription;
  } catch {
    return;
  }
};

/**
 * Webhook subscriptions MCP clients hold on a hosted agent's inbox (`/mcp`, MCP Events).
 *
 * A subscription is a lease the client refreshes before `refreshBefore`, so it is stored with
 * that lease as its TTL: an unrefreshed one disappears on its own. Each agent keeps an index of
 * its subscriptions so a queued run finds them in one read. Without Redis there are none:
 * `isAvailable` answers false, reads answer empty and writes throw.
 */
const subscriptionKey = RedisKeys.integrations.mcpInboxSubscription;
const statusKey = RedisKeys.integrations.mcpInboxStatus;

const STATUS_FIELDS = ['failedSince', 'lastDeliveryAt', 'lastError'] as const;

/** A delivery-status hash back to its fields; each field holds its JSON value. */
const parseStatus = (raw: Record<string, string> | null | undefined): InboxDeliveryStatus => {
  const status: Record<string, unknown> = {};
  for (const field of STATUS_FIELDS) {
    if (raw?.[field] === undefined) continue;
    try {
      status[field] = JSON.parse(raw[field]);
    } catch {
      // A field that does not parse reads as absent.
    }
  }
  return status as InboxDeliveryStatus;
};

/**
 * Webhook subscriptions MCP clients hold on a hosted agent's inbox (`/mcp`, MCP Events).
 *
 * A subscription is a lease the client refreshes before `refreshBefore`, so it is stored with
 * that lease as its TTL: an unrefreshed one disappears on its own. Each agent keeps an index of
 * its subscriptions so a queued run finds them in one read.
 *
 * Delivery status lives in a hash of its own, written field by field: a delivery finishing while
 * the client refreshes can never write an old secret or lease back over the refresh, and a
 * refresh never erases the status. Without Redis there are no subscriptions: `isAvailable`
 * answers false, reads answer empty and writes throw.
 */
export const mcpInboxEvents = {
  async isAvailable() {
    return !!(await getClient());
  },

  /** Create or refresh a subscription: its secret and lease. Its delivery status is kept. */
  async save(subscription: Omit<InboxSubscription, keyof InboxDeliveryStatus>) {
    const redis = await getClient();
    if (!redis) throw new Error('MCP inbox subscriptions need Redis');
    const ttl = ttlSeconds(subscription.expiresAt);
    const { agentId, createdAt, expiresAt, id, name, secret, url, userId, workspaceId } =
      subscription;
    const indexKey = RedisKeys.integrations.mcpInboxAgent(agentId);
    await redis.set(
      subscriptionKey(id),
      JSON.stringify({ agentId, createdAt, expiresAt, id, name, secret, url, userId, workspaceId }),
      { ex: ttl },
    );
    // The status lives exactly as long as its subscription (a no-op while it has none).
    await redis.expire(statusKey(id), ttl);
    await redis.hset(indexKey, id, String(expiresAt));
    // The index lives as long as its longest lease; each save extends it to at least this one.
    if ((await redis.ttl(indexKey)) < ttl) await redis.expire(indexKey, ttl);
  },

  async get(id: string): Promise<InboxSubscription | undefined> {
    const redis = await getClient();
    if (!redis) return;
    const subscription = parse(await redis.get(subscriptionKey(id)));
    if (!subscription) return;
    return { ...subscription, ...parseStatus(await redis.hgetall(statusKey(id))) };
  },

  async remove(subscription: { agentId: string; id: string }) {
    const redis = await getClient();
    if (!redis) return;
    await redis.del(subscriptionKey(subscription.id), statusKey(subscription.id));
    await redis.hdel(RedisKeys.integrations.mcpInboxAgent(subscription.agentId), subscription.id);
  },

  /** The agent's live subscriptions, with their status; expired index entries are pruned. */
  async listForAgent(agentId: string): Promise<InboxSubscription[]> {
    const redis = await getClient();
    if (!redis) return [];
    const indexKey = RedisKeys.integrations.mcpInboxAgent(agentId);
    const ids = Object.keys((await redis.hgetall(indexKey)) ?? {});
    if (ids.length === 0) return [];

    const now = Date.now();
    const raws = await redis.mget(...ids.map(subscriptionKey));
    const live: InboxSubscription[] = [];
    const stale: string[] = [];
    ids.forEach((id, i) => {
      const subscription = parse(raws[i]);
      if (subscription && subscription.expiresAt > now) live.push(subscription);
      else stale.push(id);
    });
    if (stale.length > 0) await redis.hdel(indexKey, ...stale);
    if (live.length === 0) return [];
    // Every status in one round-trip, however many subscriptions the agent holds.
    const pipeline = redis.pipeline();
    for (const subscription of live) pipeline.hgetall(statusKey(subscription.id));
    const statuses = (await pipeline.exec()) ?? [];
    return live.map((subscription, i) => {
      const [error, status] = statuses[i] ?? [];
      return {
        ...subscription,
        ...(error ? {} : parseStatus(status as Record<string, string> | null)),
      };
    });
  },

  /**
   * Record a delivery outcome on a subscription that still exists, field by field: `undefined`
   * clears a field. The subscription itself (secret, lease) is never rewritten here.
   */
  async updateStatus(id: string, status: InboxDeliveryStatus) {
    const redis = await getClient();
    if (!redis) return;
    const ttl = await redis.ttl(subscriptionKey(id));
    if (ttl <= 0) return;
    const key = statusKey(id);
    for (const field of STATUS_FIELDS) {
      if (!(field in status)) continue;
      const value = status[field];
      if (value === undefined) await redis.hdel(key, field);
      else await redis.hset(key, field, JSON.stringify(value));
    }
    await redis.expire(key, ttl);
  },

  async isVerified(userId: string, url: string) {
    const redis = await getClient();
    if (!redis) return false;
    return (
      (await redis.exists(RedisKeys.integrations.mcpInboxVerified(verifiedDigest(userId, url)))) > 0
    );
  },

  async markVerified(userId: string, url: string) {
    const redis = await getClient();
    if (!redis) return;
    await redis.set(RedisKeys.integrations.mcpInboxVerified(verifiedDigest(userId, url)), '1', {
      ex: VERIFIED_TTL_SECONDS,
    });
  },
};

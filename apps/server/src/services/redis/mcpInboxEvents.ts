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
export const mcpInboxEvents = {
  async isAvailable() {
    return !!(await getClient());
  },

  async save(subscription: InboxSubscription) {
    const redis = await getClient();
    if (!redis) throw new Error('MCP inbox subscriptions need Redis');
    const ttl = ttlSeconds(subscription.expiresAt);
    const indexKey = RedisKeys.integrations.mcpInboxAgent(subscription.agentId);
    await redis.set(
      RedisKeys.integrations.mcpInboxSubscription(subscription.id),
      JSON.stringify(subscription),
      { ex: ttl },
    );
    await redis.hset(indexKey, subscription.id, String(subscription.expiresAt));
    // The index lives as long as its longest lease; each save extends it to at least this one.
    if ((await redis.ttl(indexKey)) < ttl) await redis.expire(indexKey, ttl);
  },

  async get(id: string): Promise<InboxSubscription | undefined> {
    const redis = await getClient();
    if (!redis) return;
    return parse(await redis.get(RedisKeys.integrations.mcpInboxSubscription(id)));
  },

  async remove(subscription: { agentId: string; id: string }) {
    const redis = await getClient();
    if (!redis) return;
    await redis.del(RedisKeys.integrations.mcpInboxSubscription(subscription.id));
    await redis.hdel(RedisKeys.integrations.mcpInboxAgent(subscription.agentId), subscription.id);
  },

  /** The agent's live subscriptions; expired index entries are pruned on the way. */
  async listForAgent(agentId: string): Promise<InboxSubscription[]> {
    const redis = await getClient();
    if (!redis) return [];
    const indexKey = RedisKeys.integrations.mcpInboxAgent(agentId);
    const ids = Object.keys((await redis.hgetall(indexKey)) ?? {});
    if (ids.length === 0) return [];

    const now = Date.now();
    const raws = await redis.mget(...ids.map(RedisKeys.integrations.mcpInboxSubscription));
    const live: InboxSubscription[] = [];
    const stale: string[] = [];
    ids.forEach((id, i) => {
      const subscription = parse(raws[i]);
      if (subscription && subscription.expiresAt > now) live.push(subscription);
      else stale.push(id);
    });
    if (stale.length > 0) await redis.hdel(indexKey, ...stale);
    return live;
  },

  /** Record a delivery outcome on a subscription that still exists, keeping its lease. */
  async updateStatus(id: string, status: InboxDeliveryStatus) {
    const redis = await getClient();
    if (!redis) return;
    const key = RedisKeys.integrations.mcpInboxSubscription(id);
    const subscription = parse(await redis.get(key));
    if (!subscription) return;
    await redis.set(key, JSON.stringify({ ...subscription, ...status }), {
      ex: ttlSeconds(subscription.expiresAt),
    });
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

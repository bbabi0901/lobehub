import { beforeEach, describe, expect, it, vi } from 'vitest';

import { type InboxSubscription, mcpInboxEvents } from './mcpInboxEvents';

const strings = new Map<string, { ex?: number; value: string }>();
const hashes = new Map<string, Map<string, string>>();
const ttls = new Map<string, number>();
const redis = vi.hoisted(() => ({ client: null as any }));
vi.mock('./client', () => ({ getRedisServiceClient: async () => redis.client }));

const memoryClient = {
  del: vi.fn(async (...keys: string[]) => {
    let removed = 0;
    for (const key of keys) {
      if (strings.delete(key)) removed += 1;
      if (hashes.delete(key)) removed += 1;
    }
    return removed;
  }),
  exists: vi.fn(async (key: string) => (strings.has(key) ? 1 : 0)),
  expire: vi.fn(async (key: string, seconds: number) => {
    ttls.set(key, seconds);
    return 1;
  }),
  get: vi.fn(async (key: string) => strings.get(key)?.value ?? null),
  hdel: vi.fn(async (key: string, ...fields: string[]) => {
    fields.forEach((field) => hashes.get(key)?.delete(field));
    return fields.length;
  }),
  hgetall: vi.fn(async (key: string) => Object.fromEntries(hashes.get(key) ?? [])),
  hset: vi.fn(async (key: string, field: string, value: string) => {
    if (!hashes.has(key)) hashes.set(key, new Map());
    hashes.get(key)!.set(field, value);
    return 1;
  }),
  pipeline: vi.fn(() => {
    const keys: string[] = [];
    const pipe = {
      exec: async () => keys.map((key) => [null, Object.fromEntries(hashes.get(key) ?? [])]),
      hgetall: (key: string) => {
        keys.push(key);
        return pipe;
      },
    };
    return pipe;
  }),
  mget: vi.fn(async (...keys: string[]) => keys.map((key) => strings.get(key)?.value ?? null)),
  set: vi.fn(async (key: string, value: string, options?: { ex?: number }) => {
    strings.set(key, { ex: options?.ex, value });
    if (options?.ex) ttls.set(key, options.ex);
    return 'OK';
  }),
  ttl: vi.fn(async (key: string) => ttls.get(key) ?? -2),
};

const subscription = (patch: Partial<InboxSubscription> = {}): InboxSubscription => ({
  agentId: 'agt_dot',
  createdAt: '2026-12-07T00:00:00.000Z',
  expiresAt: Date.now() + 60 * 60 * 1000,
  id: 'sub_1',
  name: 'inbox.ready',
  secret: 'enc',
  url: 'https://hooks.example.com/x',
  userId: 'user_1',
  ...patch,
});

beforeEach(() => {
  strings.clear();
  hashes.clear();
  ttls.clear();
  vi.clearAllMocks();
  redis.client = memoryClient;
});

describe('redisService.mcpInboxEvents', () => {
  it('stores a subscription for its lease and indexes it under its agent', async () => {
    await mcpInboxEvents.save(subscription());

    const stored = strings.get('mcp_inbox_subscription:v1:sub_1')!;
    expect(stored.ex).toBeGreaterThan(3590);
    expect(stored.ex).toBeLessThanOrEqual(3600);
    expect(await mcpInboxEvents.get('sub_1')).toMatchObject({ agentId: 'agt_dot' });
    expect(memoryClient.expire).toHaveBeenCalledWith('mcp_inbox_agent:v1:agt_dot', stored.ex);
    expect((await mcpInboxEvents.listForAgent('agt_dot')).map((s) => s.id)).toEqual(['sub_1']);
  });

  it('prunes index entries whose subscription lapsed', async () => {
    await mcpInboxEvents.save(subscription());
    await mcpInboxEvents.save(subscription({ id: 'sub_2' }));
    strings.delete('mcp_inbox_subscription:v1:sub_2');

    expect((await mcpInboxEvents.listForAgent('agt_dot')).map((s) => s.id)).toEqual(['sub_1']);
    expect([...hashes.get('mcp_inbox_agent:v1:agt_dot')!.keys()]).toEqual(['sub_1']);
  });

  it('records delivery status beside the subscription, field by field', async () => {
    await mcpInboxEvents.save(subscription());
    await mcpInboxEvents.updateStatus('sub_1', { failedSince: 'then', lastError: 'timeout' });
    await mcpInboxEvents.updateStatus('sub_1', {
      failedSince: undefined,
      lastDeliveryAt: 'now',
      lastError: null,
    });

    expect(await mcpInboxEvents.get('sub_1')).toMatchObject({
      lastDeliveryAt: 'now',
      lastError: null,
      secret: 'enc',
    });
    expect((await mcpInboxEvents.get('sub_1'))?.failedSince).toBeUndefined();
    expect(memoryClient.expire).toHaveBeenCalledWith(
      'mcp_inbox_status:v1:sub_1',
      ttls.get('mcp_inbox_subscription:v1:sub_1'),
    );

    await mcpInboxEvents.updateStatus('sub_missing', { lastError: 'timeout' });
    expect(hashes.has('mcp_inbox_status:v1:sub_missing')).toBe(false);
  });

  it('never writes an old secret or lease back over a refresh', async () => {
    await mcpInboxEvents.save(subscription());
    const refreshedUntil = Date.now() + 20 * 60 * 60 * 1000;
    // A delivery that started before the refresh finishes after it.
    await mcpInboxEvents.save(subscription({ expiresAt: refreshedUntil, secret: 'enc-new' }));
    await mcpInboxEvents.updateStatus('sub_1', { lastDeliveryAt: 'now', lastError: null });

    expect(await mcpInboxEvents.get('sub_1')).toMatchObject({
      expiresAt: refreshedUntil,
      lastDeliveryAt: 'now',
      secret: 'enc-new',
    });
  });

  it('keeps the delivery status when the client refreshes', async () => {
    await mcpInboxEvents.save(subscription());
    await mcpInboxEvents.updateStatus('sub_1', { lastDeliveryAt: 'now', lastError: null });
    await mcpInboxEvents.save(subscription({ secret: 'enc-new' }));

    expect((await mcpInboxEvents.listForAgent('agt_dot'))[0]).toMatchObject({
      lastDeliveryAt: 'now',
      secret: 'enc-new',
    });
  });

  it('remembers a verified callback per owner and URL', async () => {
    expect(await mcpInboxEvents.isVerified('user_1', 'https://a.example')).toBe(false);
    await mcpInboxEvents.markVerified('user_1', 'https://a.example');
    expect(await mcpInboxEvents.isVerified('user_1', 'https://a.example')).toBe(true);
    expect(await mcpInboxEvents.isVerified('user_2', 'https://a.example')).toBe(false);
  });

  it('removes a subscription and its index entry', async () => {
    await mcpInboxEvents.save(subscription());
    await mcpInboxEvents.updateStatus('sub_1', { lastError: 'timeout' });
    await mcpInboxEvents.remove({ agentId: 'agt_dot', id: 'sub_1' });
    expect(await mcpInboxEvents.get('sub_1')).toBeUndefined();
    expect(hashes.has('mcp_inbox_status:v1:sub_1')).toBe(false);
    expect(await mcpInboxEvents.listForAgent('agt_dot')).toEqual([]);
  });

  it('has nothing without Redis, and refuses to save', async () => {
    redis.client = null;
    expect(await mcpInboxEvents.isAvailable()).toBe(false);
    expect(await mcpInboxEvents.listForAgent('agt_dot')).toEqual([]);
    await expect(mcpInboxEvents.save(subscription())).rejects.toThrow(/Redis/);
  });
});

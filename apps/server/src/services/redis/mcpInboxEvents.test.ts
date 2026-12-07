import { beforeEach, describe, expect, it, vi } from 'vitest';

import { type InboxSubscription, mcpInboxEvents } from './mcpInboxEvents';

const strings = new Map<string, { ex?: number; value: string }>();
const hashes = new Map<string, Map<string, string>>();
const ttls = new Map<string, number>();
const redis = vi.hoisted(() => ({ client: null as any }));
vi.mock('./client', () => ({ getRedisServiceClient: async () => redis.client }));

const memoryClient = {
  del: vi.fn(async (key: string) => (strings.delete(key) ? 1 : 0)),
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
  mget: vi.fn(async (...keys: string[]) => keys.map((key) => strings.get(key)?.value ?? null)),
  set: vi.fn(async (key: string, value: string, options?: { ex?: number }) => {
    strings.set(key, { ex: options?.ex, value });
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

  it('records delivery status without touching the lease', async () => {
    await mcpInboxEvents.save(subscription());
    await mcpInboxEvents.updateStatus('sub_1', { lastDeliveryAt: 'now', lastError: null });
    expect(await mcpInboxEvents.get('sub_1')).toMatchObject({
      expiresAt: expect.any(Number),
      lastDeliveryAt: 'now',
    });
    await mcpInboxEvents.updateStatus('sub_missing', { lastError: 'timeout' });
    expect(strings.has('mcp_inbox_subscription:v1:sub_missing')).toBe(false);
  });

  it('remembers a verified callback per owner and URL', async () => {
    expect(await mcpInboxEvents.isVerified('user_1', 'https://a.example')).toBe(false);
    await mcpInboxEvents.markVerified('user_1', 'https://a.example');
    expect(await mcpInboxEvents.isVerified('user_1', 'https://a.example')).toBe(true);
    expect(await mcpInboxEvents.isVerified('user_2', 'https://a.example')).toBe(false);
  });

  it('removes a subscription and its index entry', async () => {
    await mcpInboxEvents.save(subscription());
    await mcpInboxEvents.remove({ agentId: 'agt_dot', id: 'sub_1' });
    expect(await mcpInboxEvents.get('sub_1')).toBeUndefined();
    expect(await mcpInboxEvents.listForAgent('agt_dot')).toEqual([]);
  });

  it('has nothing without Redis, and refuses to save', async () => {
    redis.client = null;
    expect(await mcpInboxEvents.isAvailable()).toBe(false);
    expect(await mcpInboxEvents.listForAgent('agt_dot')).toEqual([]);
    await expect(mcpInboxEvents.save(subscription())).rejects.toThrow(/Redis/);
  });
});

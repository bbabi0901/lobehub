// @vitest-environment node
import { createHmac } from 'node:crypto';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const fetchMock = vi.hoisted(() => vi.fn());
vi.mock('@lobechat/ssrf-safe-fetch', () => ({ ssrfSafeFetch: fetchMock }));

const { deliverWebhook, parseWebhookSecret, signWebhook, verifyCallback } =
  await import('./delivery');

const key = Buffer.alloc(32, 3);
const target = {
  secret: `whsec_${key.toString('base64')}`,
  subscriptionId: 'sub_1',
  url: 'https://hooks.example.com/x',
};

describe('agent inbox webhook delivery', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    fetchMock.mockReset();
  });
  afterEach(() => vi.useRealTimers());

  it('accepts only whsec_ secrets of 24 to 64 bytes', () => {
    expect(parseWebhookSecret(target.secret)).toEqual(key);
    expect(parseWebhookSecret(`whsec_${Buffer.alloc(16).toString('base64')}`)).toBeUndefined();
    expect(parseWebhookSecret(`whsec_${Buffer.alloc(65).toString('base64')}`)).toBeUndefined();
    expect(parseWebhookSecret(key.toString('base64'))).toBeUndefined();
  });

  it('signs the exact bytes with the Standard Webhooks scheme', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
    const body = '{"name":"inbox.ready"}';

    expect(await deliverWebhook(target, body)).toEqual({ attempts: 1, ok: true });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(target.url);
    expect(init.redirect).toBe('manual');
    const { headers } = init;
    const expected = createHmac('sha256', key)
      .update(`${headers['webhook-id']}.${headers['webhook-timestamp']}.${body}`)
      .digest('base64');
    expect(headers['webhook-signature']).toBe(`v1,${expected}`);
    expect(headers['x-mcp-subscription-id']).toBe('sub_1');
    expect(
      signWebhook(key, headers['webhook-id'], Number(headers['webhook-timestamp']), body),
    ).toBe(headers['webhook-signature']);
  });

  it('retries a 5xx with the same webhook-id, then gives up', async () => {
    fetchMock.mockImplementation(async () => new Response(null, { status: 503 }));
    const pending = deliverWebhook(target, '{}');
    await vi.runAllTimersAsync();

    expect(await pending).toEqual({ attempts: 3, error: 'http_5xx', ok: false });
    const ids = fetchMock.mock.calls.map(([, init]) => init.headers['webhook-id']);
    expect(new Set(ids).size).toBe(1);
  });

  it('does not retry a 4xx the receiver means', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 410 }));
    expect(await deliverWebhook(target, '{}')).toEqual({
      attempts: 1,
      error: 'http_4xx',
      ok: false,
    });
  });

  it('recovers from a network error on retry', async () => {
    fetchMock
      .mockRejectedValueOnce(
        Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 200 }));
    const pending = deliverWebhook(target, '{}');
    await vi.runAllTimersAsync();
    expect(await pending).toEqual({ attempts: 2, ok: true });
  });

  it('verifies a callback only when it echoes the nonce', async () => {
    fetchMock.mockImplementationOnce(async (_url, init) => {
      const { challenge } = JSON.parse(init.body);
      return Response.json({ challenge });
    });
    expect(await verifyCallback(target)).toBe(true);
    const [, init] = fetchMock.mock.calls[0];
    expect(JSON.parse(init.body).type).toBe('verification');
    expect(init.headers['webhook-id']).toMatch(/^msg_verification_/);

    fetchMock.mockResolvedValueOnce(Response.json({ challenge: 'wrong' }));
    expect(await verifyCallback(target)).toBe(false);
    fetchMock.mockResolvedValueOnce(new Response('ok', { status: 200 }));
    expect(await verifyCallback(target)).toBe(false);
  });
});

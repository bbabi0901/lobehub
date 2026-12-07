import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

import { ssrfSafeFetch } from '@lobechat/ssrf-safe-fetch';
import debug from 'debug';

import type { InboxDeliveryError } from '@/server/services/redis/mcpInboxEvents';

const log = debug('lobe-server:agent-inbox:events');

/** One attempt's budget; the SEP calls ~5 seconds common. */
const ATTEMPT_TIMEOUT_MS = 5000;

/**
 * Retries after the first attempt. The SEP asks for 3-5 attempts within 10-15 minutes; these run
 * after the response of the request that queued the run, so they stay short. A missed wake is not
 * lost work: the run waits in the inbox for the agent's next read.
 */
const RETRY_DELAYS_MS = [2000, 10_000];

/** `whsec_` + base64 of 24 to 64 bytes (SEP-3415, Standard Webhooks). */
export const parseWebhookSecret = (secret: string): Buffer | undefined => {
  const match = /^whsec_([A-Za-z0-9+/]+={0,2})$/.exec(secret);
  if (!match) return;
  const key = Buffer.from(match[1], 'base64');
  return key.length >= 24 && key.length <= 64 ? key : undefined;
};

/** A Standard Webhooks message id: ASCII letters, digits, `_` and `-`. */
export const webhookMessageId = (kind = 'evt') => `msg_${kind}_${randomBytes(12).toString('hex')}`;

export const signWebhook = (key: Buffer, id: string, timestamp: number, body: string) =>
  `v1,${createHmac('sha256', key).update(`${id}.${timestamp}.${body}`).digest('base64')}`;

export interface WebhookTarget {
  /** The client's `whsec_` secret, in plain text. */
  secret: string;
  subscriptionId: string;
  url: string;
}

export type WebhookAttempt =
  | { ok: true; response: Response }
  | { error: InboxDeliveryError; ok: false; retryable: boolean; status?: number };

const classifyFailure = (error: unknown): InboxDeliveryError => {
  const text = `${(error as any)?.name ?? ''} ${(error as any)?.code ?? ''} ${String(
    (error as any)?.message ?? error,
  )}`.toLowerCase();
  if (text.includes('abort') || text.includes('timeout')) return 'timeout';
  if (text.includes('cert') || text.includes('tls') || text.includes('ssl')) return 'tls_error';
  return 'connection_refused';
};

/**
 * POST one signed message. Signs the exact bytes sent; never follows redirects, and resolves the
 * callback host through the SSRF-safe agent so a public name cannot point at a private address.
 */
export const postWebhook = async (
  target: WebhookTarget,
  body: string,
  id: string,
): Promise<WebhookAttempt> => {
  const key = parseWebhookSecret(target.secret);
  if (!key) return { error: 'http_4xx', ok: false, retryable: false };
  const timestamp = Math.floor(Date.now() / 1000);
  try {
    const response = await ssrfSafeFetch(target.url, {
      body,
      headers: {
        'content-type': 'application/json',
        'webhook-id': id,
        'webhook-signature': signWebhook(key, id, timestamp, body),
        'webhook-timestamp': String(timestamp),
        'x-mcp-subscription-id': target.subscriptionId,
      },
      method: 'POST',
      redirect: 'manual',
      signal: AbortSignal.timeout(ATTEMPT_TIMEOUT_MS),
    });
    if (response.ok) return { ok: true, response };
    await response.body?.cancel().catch(() => {});
    const { status } = response;
    // 410 and 413 end this delivery, not the subscription; other 4xx are the receiver's
    // standing answer, so retrying the same bytes will not change them, except 408 and 429.
    const retryable = status >= 500 || status === 408 || status === 429;
    return { error: status >= 500 ? 'http_5xx' : 'http_4xx', ok: false, retryable, status };
  } catch (error) {
    log('Webhook to subscription %s failed: %O', target.subscriptionId, error);
    return { error: classifyFailure(error), ok: false, retryable: true };
  }
};

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Deliver one event, retrying with the same `webhook-id` and a fresh signature. */
export const deliverWebhook = async (
  target: WebhookTarget,
  body: string,
): Promise<{ attempts: number; error?: InboxDeliveryError; ok: boolean }> => {
  const id = webhookMessageId();
  let attempts = 0;
  let last: WebhookAttempt | undefined;
  for (const delay of [0, ...RETRY_DELAYS_MS]) {
    if (delay) await wait(delay);
    attempts += 1;
    last = await postWebhook(target, body, id);
    if (last.ok) {
      await last.response.body?.cancel().catch(() => {});
      return { attempts, ok: true };
    }
    if (!last.retryable) break;
  }
  return { attempts, error: last && !last.ok ? last.error : undefined, ok: false };
};

/**
 * The SEP's callback verification: before anything is delivered to a URL, POST it a signed
 * `verification` envelope with a fresh nonce; the receiver proves it wants these events by
 * echoing the nonce in a 2xx `{ "challenge" }` body.
 */
export const verifyCallback = async (target: WebhookTarget): Promise<boolean> => {
  const challenge = randomBytes(24).toString('base64url');
  const attempt = await postWebhook(
    target,
    JSON.stringify({ challenge, type: 'verification' }),
    webhookMessageId('verification'),
  );
  if (!attempt.ok) return false;
  try {
    const echoed = ((await attempt.response.json()) as { challenge?: unknown } | null)?.challenge;
    if (typeof echoed !== 'string') return false;
    const a = Buffer.from(echoed);
    const b = Buffer.from(challenge);
    return a.length === b.length && timingSafeEqual(a, b);
  } catch {
    return false;
  }
};

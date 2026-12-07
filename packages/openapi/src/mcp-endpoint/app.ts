import { Hono } from 'hono';
import { cors } from 'hono/cors';

import { appEnv } from '@/envs/app';
import { mcpBearerChallenge } from '@/libs/oidc-provider/discovery-metadata';

import { userAuthMiddleware } from '../middleware/auth';
import { WWW_AUTHENTICATE_HEADER } from '../middleware/auth-challenge';
import { rateLimit } from '../middleware/rate-limit';
import { REQUEST_ID_HEADER, requestIdMiddleware } from '../middleware/request-id';
import { resolveMcpPrincipal } from './principal';
import { inboxMcpHandler } from './server';

/**
 * LobeHub as an MCP server at `<origin>/mcp` (Streamable HTTP, stateless).
 *
 * Today it serves the hosted-agent inbox: an agent on its own platform (e.g. a ChatGPT dot)
 * reads the runs queued for it, answers them as itself, and subscribes to `inbox.ready` (MCP
 * Events, webhook delivery) to be woken instead of polling. Authentication is the REST API's:
 * an agent inbox key, an OIDC access token or a full-access API key, as `Authorization: Bearer`.
 */
// Auth middleware fills these (`userId`, `authType`, `apiKeyScopes`, ...).
const app = new Hono<{ Variables: Record<string, any> }>().basePath('/mcp');

app.use('*', requestIdMiddleware);
app.use(
  '*',
  cors({
    allowHeaders: [
      'Authorization',
      'Content-Type',
      'Mcp-Method',
      'Mcp-Name',
      'Mcp-Protocol-Version',
      'Mcp-Session-Id',
    ],
    exposeHeaders: [REQUEST_ID_HEADER, WWW_AUTHENTICATE_HEADER, 'Mcp-Session-Id'],
  }),
);
app.use('*', userAuthMiddleware);
app.use('*', rateLimit());

const unauthorized = () =>
  Response.json(
    { error: { code: 'unauthorized', message: 'Authentication required' } },
    { headers: { [WWW_AUTHENTICATE_HEADER]: mcpBearerChallenge(appEnv.APP_URL!) }, status: 401 },
  );

app.all('/', async (c) => {
  if (!c.get('userId')) return unauthorized();
  const principal = resolveMcpPrincipal(c);
  if (!principal)
    return c.json(
      {
        error: {
          code: 'forbidden',
          message: 'Use an agent inbox key, an OAuth sign-in or a full-access API key',
        },
      },
      403,
    );

  return inboxMcpHandler.fetch(c.req.raw, {
    authInfo: {
      clientId: principal.kind === 'inbox' ? `inbox:${principal.inboxAgentId}` : 'user',
      extra: { principal },
      scopes: [],
      token: '',
    },
  });
});

export { app as mcpApp };

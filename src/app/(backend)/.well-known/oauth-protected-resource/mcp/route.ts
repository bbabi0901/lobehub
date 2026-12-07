import { appEnv } from '@/envs/app';
import { authEnv } from '@/envs/auth';
import { buildMcpProtectedResourceMetadata } from '@/libs/oidc-provider/discovery-metadata';

/** RFC 9728 protected resource metadata of the MCP endpoint at `/mcp`. */
export const GET = () =>
  Response.json(buildMcpProtectedResourceMetadata(appEnv.APP_URL!, authEnv.ENABLE_OIDC), {
    headers: { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' },
  });

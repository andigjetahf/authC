import type { FastifyInstance } from 'fastify';
import { Client } from 'ldapts';
import { z } from 'zod';
import { env } from '../config/env.js';
import { db, redis } from '../lib/clients.js';

async function checkLdapReachable(): Promise<{ ok: boolean; url: string; error?: string }> {
  const client = new Client({
    url: env.AD_URL,
    timeout: 3000,
    connectTimeout: 3000,
    tlsOptions: { rejectUnauthorized: env.AD_TLS_REJECT_UNAUTHORIZED },
  });
  try {
    if (env.AD_BIND_DN && env.AD_BIND_PASSWORD) {
      await client.bind(env.AD_BIND_DN, env.AD_BIND_PASSWORD);
    }
    return { ok: true, url: env.AD_URL };
  } catch (err) {
    return {
      ok: false,
      url: env.AD_URL,
      error: err instanceof Error ? err.message : 'AD connection failed',
    };
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

export async function healthRoutes(app: FastifyInstance): Promise<void> {
  app.get(
    '/healthz',
    {
      schema: {
        tags: ['Health'],
        summary: 'Liveness probe',
        response: {
          200: z.object({ status: z.literal('ok'), service: z.literal('authC') }),
        },
      },
    },
    async () => ({ status: 'ok' as const, service: 'authC' as const }),
  );

  app.get('/readyz', { schema: { tags: ['Health'], summary: 'Readiness probe (DB, Redis, AD)' } }, async (_req, reply) => {
    const checks: Record<string, { ok: boolean; error?: string; url?: string }> = {};

    try {
      await db.query('SELECT 1');
      checks.postgres = { ok: true };
    } catch (err) {
      checks.postgres = { ok: false, error: err instanceof Error ? err.message : 'DB error' };
    }

    try {
      if (redis.status === 'wait') {
        await redis.connect();
      }
      const pong = await redis.ping();
      checks.redis = { ok: pong === 'PONG' };
    } catch (err) {
      checks.redis = { ok: false, error: err instanceof Error ? err.message : 'Redis error' };
    }

    checks.active_directory = await checkLdapReachable();

    const allOk = Object.values(checks).every((c) => c.ok);
    return reply.code(allOk ? 200 : 503).send({
      status: allOk ? 'ready' : 'degraded',
      service: 'authC',
      checks,
    });
  });
}

import crypto from 'node:crypto';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import {
  jsonSchemaTransform,
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { env } from './config/env.js';
import { db, redis } from './lib/clients.js';
import { startAdBackgroundSync } from './lib/ad-sync.js';
import { getSigningKeys } from './lib/crypto.js';
import { registerErrorHandler } from './plugins/error-handler.js';
import { healthRoutes } from './routes/health.js';
import { authRoutes } from './routes/auth.js';

async function buildServer() {
  const app = Fastify({
    logger: { level: env.LOG_LEVEL },
    trustProxy: true,
    genReqId: (req) => {
      const existing = req.headers['x-request-id'];
      return typeof existing === 'string' && existing.length > 0
        ? existing
        : crypto.randomUUID();
    },
  });

  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);

  await app.register(helmet, { contentSecurityPolicy: false });
  await app.register(cors, { origin: env.CORS_ORIGIN, credentials: true });
  await app.register(cookie);

  if (env.ENABLE_SWAGGER) {
    await app.register(swagger, {
      openapi: {
        info: {
          title: 'School Clubs — authC API',
          version: '0.1.0',
          description: 'Active Directory authentication, JWT/JWKS issuance, sessions, and AD group mappings.',
        },
      },
      transform: jsonSchemaTransform,
    });
    await app.register(swaggerUi, { routePrefix: '/docs' });
  }

  registerErrorHandler(app);
  await app.register(healthRoutes);
  await app.register(authRoutes);

  let adSyncHandle: { stop: () => void } | null = null;
  app.addHook('onReady', async () => {
    adSyncHandle = startAdBackgroundSync(app.log);
  });

  app.addHook('onClose', async () => {
    adSyncHandle?.stop();
    await Promise.allSettled([db.end(), redis.quit()]);
  });

  // Pre-warm JWT keys if configured (fail fast on mismatched key pairs)
  if (env.JWT_PUBLIC_KEY_PEM) {
    await getSigningKeys();
  }

  return app;
}

const server = await buildServer();
await server.listen({ host: env.HOST, port: env.PORT });

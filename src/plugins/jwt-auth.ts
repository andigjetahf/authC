import type { FastifyReply, FastifyRequest } from 'fastify';
import { ACCESS_COOKIE_NAME } from '../lib/cookies.js';
import { verifyAccessToken } from '../lib/crypto.js';
import { AppError } from '../lib/errors.js';
import { isAccessTokenRevoked } from '../lib/redis-auth.js';
import type { SchoolRole } from '../schemas/common.js';

export interface AuthenticatedUser {
  id: string;
  sessionId: string;
  jti: string;
  iat: number;
  exp: number;
  username: string;
  name: string;
  email: string | null;
  schoolRole: SchoolRole;
  adOu: string | null;
  ver: number;
  rawToken: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    user?: AuthenticatedUser;
  }
}

export async function authenticateRequest(
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  const cookieToken = request.cookies?.[ACCESS_COOKIE_NAME];
  const authHeader = request.headers.authorization;
  const bearerToken =
    typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : undefined;
  const token = cookieToken || bearerToken;

  if (!token) {
    return reply.code(401).send({
      code: 'UNAUTHENTICATED',
      message: 'Missing access token.',
      trace_id: request.id,
    });
  }

  let claims;
  try {
    claims = await verifyAccessToken(token);
  } catch (err) {
    if (err instanceof AppError) {
      return reply.code(err.statusCode).send({
        code: err.code,
        message: err.message,
        trace_id: request.id,
      });
    }
    return reply.code(401).send({
      code: 'INVALID_TOKEN',
      message: 'Access token is invalid or expired.',
      trace_id: request.id,
    });
  }

  let revoked = false;
  try {
    revoked = await isAccessTokenRevoked({
      jti: claims.jti,
      sessionId: claims.sid,
      userId: claims.sub,
      iat: claims.iat,
      roleVersion: claims.ver,
    });
  } catch {
    return reply.code(503).send({
      code: 'AUTH_STORE_UNAVAILABLE',
      message: 'Unable to verify token revocation status.',
      trace_id: request.id,
    });
  }

  if (revoked) {
    return reply.code(401).send({
      code: 'TOKEN_REVOKED',
      message: 'Access token has been revoked.',
      trace_id: request.id,
    });
  }

  request.user = {
    id: claims.sub,
    sessionId: claims.sid,
    jti: claims.jti,
    iat: claims.iat,
    exp: claims.exp,
    username: claims.username,
    name: claims.name,
    email: claims.email,
    schoolRole: claims.school_role,
    adOu: claims.ad_ou,
    ver: claims.ver,
    rawToken: token,
  };
}

export function requireRoles(allowed: SchoolRole[]) {
  return async (request: FastifyRequest, reply: FastifyReply): Promise<void> => {
    if (!request.user) {
      return reply.code(401).send({
        code: 'UNAUTHENTICATED',
        message: 'Authentication required.',
        trace_id: request.id,
      });
    }
    if (!allowed.includes(request.user.schoolRole)) {
      return reply.code(403).send({
        code: 'FORBIDDEN',
        message: 'Insufficient school role.',
        trace_id: request.id,
      });
    }
  };
}

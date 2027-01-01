import { env } from '../config/env.js';
import { redis } from './clients.js';

// Lua skript atomik: rrit numëruesin dhe vendos TTL nëse është krijuar tani
const INCR_WITH_EXPIRE_LUA = `
local current = redis.call("INCR", KEYS[1])
if current == 1 then
  redis.call("EXPIRE", KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call("TTL", KEYS[1])
return { current, ttl }
`;

async function ensureConnected(): Promise<void> {
  if (redis.status === 'wait') {
    await redis.connect();
  }
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

/**
 * Kontrollon pragun e rate-limit per hyrje (read-only) pa rritur numeruesin e IP-se.
 * Hyrjet e suksesshme nuk konsumojne kuoten e laboratorit pas NAT; rritja behet
 * vetem per tentativat e deshtuara permes recordFailedLoginAttempt().
 */
export async function checkLoginRateLimit(
  ipAddress: string,
  username: string,
): Promise<RateLimitResult> {
  await ensureConnected();
  const normalizedUser = username.trim().toLowerCase();

  const userIpKey = `auth:rl:login:ui:${ipAddress}:${normalizedUser}`;
  const ipKey = `auth:rl:login:ip:${ipAddress}`;

  const [rawUserIpCount, rawIpCount] = await redis.mget(userIpKey, ipKey);
  const userIpCount = rawUserIpCount ? Number(rawUserIpCount) : 0;
  const ipCount = rawIpCount ? Number(rawIpCount) : 0;

  if (userIpCount >= env.LOGIN_RATE_LIMIT_MAX || ipCount >= env.LOGIN_IP_RATE_LIMIT_MAX) {
    const [userIpTtl, ipTtl] = await Promise.all([redis.ttl(userIpKey), redis.ttl(ipKey)]);
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: Math.max(userIpTtl, ipTtl, 1),
    };
  }

  return {
    allowed: true,
    remaining: Math.max(0, env.LOGIN_RATE_LIMIT_MAX - userIpCount),
    retryAfterSeconds: 0,
  };
}

/**
 * Regjistron nje tentative te deshtuar autentikimi duke rritur numeruesit
 * user+IP dhe IP ne menyre atomike (me TTL ne dritaren LOGIN_RATE_LIMIT_WINDOW_SECONDS).
 */
export async function recordFailedLoginAttempt(
  ipAddress: string,
  username: string,
): Promise<void> {
  await ensureConnected();
  const windowSec = env.LOGIN_RATE_LIMIT_WINDOW_SECONDS;
  const normalizedUser = username.trim().toLowerCase();

  const userIpKey = `auth:rl:login:ui:${ipAddress}:${normalizedUser}`;
  const ipKey = `auth:rl:login:ip:${ipAddress}`;

  await Promise.all([
    redis.eval(INCR_WITH_EXPIRE_LUA, 1, userIpKey, windowSec),
    redis.eval(INCR_WITH_EXPIRE_LUA, 1, ipKey, windowSec),
  ]);
}

export async function resetUserLoginRateLimit(
  ipAddress: string,
  username: string,
): Promise<void> {
  await ensureConnected();
  const normalizedUser = username.trim().toLowerCase();
  await redis.del(`auth:rl:login:ui:${ipAddress}:${normalizedUser}`);
}

export async function revokeJti(jti: string, ttlSeconds: number): Promise<void> {
  if (ttlSeconds <= 0) return;
  await ensureConnected();
  await redis.set(`auth:revoked:jti:${jti}`, '1', 'EX', ttlSeconds);
}

export async function revokeSession(sessionId: string, ttlSeconds?: number): Promise<void> {
  const ttl = ttlSeconds ?? env.JWT_ACCESS_TTL_SECONDS;
  if (ttl <= 0) return;
  await ensureConnected();
  await redis.set(`auth:revoked:sid:${sessionId}`, '1', 'EX', ttl);
}

export async function revokeAllUserAccessTokens(userId: string): Promise<void> {
  await ensureConnected();
  const nowSec = Math.floor(Date.now() / 1000);
  await redis.set(
    `auth:revoked:user_before:${userId}`,
    String(nowSec),
    'EX',
    env.JWT_ACCESS_TTL_SECONDS + 60,
  );
}

/**
 * Rrit pragun minimal te role_version ne Redis qe token-et e vjetra (me rol te
 * meparshem) te revokohen menjehere pa bllokuar token-in e ri te po atij sekondi.
 */
export async function setMinUserRoleVersion(userId: string, minRoleVersion: number): Promise<void> {
  await ensureConnected();
  await redis.set(
    `auth:min_role_ver:${userId}`,
    String(minRoleVersion),
    'EX',
    env.JWT_ACCESS_TTL_SECONDS + 60,
  );
}

/**
 * Lejon nje sesion te ri te krijuar ne te njejtin sekond pas logout-all te kaloje
 * kontrollin user_before (por jo kontrollin jti/sid revocation).
 */
export async function allowSessionAfterUserRevoke(userId: string, sessionId: string): Promise<void> {
  await ensureConnected();
  const userBefore = await redis.get(`auth:revoked:user_before:${userId}`);
  const nowSec = Math.floor(Date.now() / 1000);
  if (userBefore !== null && nowSec <= Number(userBefore)) {
    await redis.set(`auth:allow_sid:${sessionId}`, '1', 'EX', env.JWT_ACCESS_TTL_SECONDS + 60);
  }
}

export async function isAccessTokenRevoked(params: {
  jti: string;
  sessionId: string;
  userId: string;
  iat: number;
  roleVersion: number;
}): Promise<boolean> {
  await ensureConnected();
  const [jtiFlag, sidFlag, userBefore, allowSidFlag, minRoleVer] = await redis.mget(
    `auth:revoked:jti:${params.jti}`,
    `auth:revoked:sid:${params.sessionId}`,
    `auth:revoked:user_before:${params.userId}`,
    `auth:allow_sid:${params.sessionId}`,
    `auth:min_role_ver:${params.userId}`,
  );

  if (jtiFlag !== null || sidFlag !== null) {
    return true;
  }
  if (minRoleVer !== null && params.roleVersion < Number(minRoleVer)) {
    return true;
  }
  if (userBefore !== null && params.iat <= Number(userBefore) && allowSidFlag === null) {
    return true;
  }
  return false;
}

export async function getCachedUserClubs(userId: string): Promise<unknown[] | null> {
  try {
    await ensureConnected();
    const raw = await redis.get(`auth:user_clubs:${userId}`);
    return raw ? (JSON.parse(raw) as unknown[]) : null;
  } catch {
    return null;
  }
}

export async function setCachedUserClubs(
  userId: string,
  clubs: unknown[],
  ttlSeconds = 60,
): Promise<void> {
  try {
    await ensureConnected();
    await redis.set(`auth:user_clubs:${userId}`, JSON.stringify(clubs), 'EX', ttlSeconds);
  } catch {
    // Cache failure nuk duhet te bllokoje /me
  }
}

/**
 * Fshin cache-in e klubeve te perdoruesit ne Redis DB 2 (p.sh. pas switch-role
 * ose ndryshimit te grupit ne AD) qe /api/v1/auth/me te ktheje te dhena te fresketa.
 */
export async function invalidateCachedUserClubs(userId: string): Promise<void> {
  try {
    await ensureConnected();
    await redis.del(`auth:user_clubs:${userId}`);
  } catch {
    // Veprim jo-bllokues
  }
}

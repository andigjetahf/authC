import net from 'node:net';
import type { FastifyReply } from 'fastify';
import { env } from '../config/env.js';

export const ACCESS_COOKIE_NAME = 'access_token';
export const REFRESH_COOKIE_NAME = 'refresh_token';
const REFRESH_COOKIE_PATH = '/api/v1/auth';

/**
 * Kthen vleren e atributit Domain per Set-Cookie vetem kur eshte nje emer domeni
 * i vlefshem. Kur COOKIE_DOMAIN eshte bosh ose eshte adrese IP (p.sh. 192.168.200.47),
 * kthen undefined qe shfletuesit moderne ta ruajne cookie-n automatikisht per ate IP.
 */
function resolveCookieDomain(rawDomain: string | undefined): string | undefined {
  if (!rawDomain) return undefined;
  const trimmed = rawDomain.trim();
  if (!trimmed) return undefined;
  // net.isIP kthen 4 (IPv4) ose 6 (IPv6); ne te dy rastet Domain= duhet hequr
  if (net.isIP(trimmed) !== 0) {
    return undefined;
  }
  return trimmed;
}

function buildBaseCookieOptions() {
  const domain = resolveCookieDomain(env.COOKIE_DOMAIN);
  return {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: 'lax' as const,
    ...(domain ? { domain } : {}),
  };
}

/**
 * Perditeson vetem cookie-n access_token (p.sh. gjate switch-role ose sync-ad)
 * pa ndryshuar ose rinovuar cookie-n ekzistues refresh_token.
 */
export function setAccessCookie(reply: FastifyReply, accessToken: string): void {
  const baseOptions = buildBaseCookieOptions();
  reply.setCookie(ACCESS_COOKIE_NAME, accessToken, {
    ...baseOptions,
    path: '/',
    maxAge: env.JWT_ACCESS_TTL_SECONDS,
  });
}

export function setAuthCookies(
  reply: FastifyReply,
  accessToken: string,
  refreshToken: string,
): void {
  const baseOptions = buildBaseCookieOptions();

  reply.setCookie(ACCESS_COOKIE_NAME, accessToken, {
    ...baseOptions,
    path: '/',
    maxAge: env.JWT_ACCESS_TTL_SECONDS,
  });

  reply.setCookie(REFRESH_COOKIE_NAME, refreshToken, {
    ...baseOptions,
    path: REFRESH_COOKIE_PATH,
    maxAge: env.JWT_REFRESH_TTL_DAYS * 24 * 60 * 60,
  });
}

export function clearAuthCookies(reply: FastifyReply): void {
  const baseOptions = buildBaseCookieOptions();

  reply.clearCookie(ACCESS_COOKIE_NAME, { ...baseOptions, path: '/' });
  reply.clearCookie(REFRESH_COOKIE_NAME, { ...baseOptions, path: REFRESH_COOKIE_PATH });
}

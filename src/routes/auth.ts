import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import { env } from '../config/env.js';
import {
  clampActiveRolesForUser,
  createRefreshSession,
  getAdMappings,
  getAvailableRolesForUser,
  getUserById,
  getUserByRefreshTokenHash,
  getUserByUsername,
  getUserIdsBySchoolRoles,
  getUsersBatch,
  listActiveSessions,
  listAllAdUsers,
  replaceAdMappings,
  resolveAllSchoolRolesFromGroups,
  revokeAllUserSessions,
  revokeSessionById,
  rotateRefreshSession,
  searchActiveUsers,
  syncAdUser,
  updateSessionActiveRole,
  writeAuditLog,
  type AuthUserRow,
} from '../lib/auth-repository.js';
import { syncSingleUserWithAd, type AdSyncOutcome } from '../lib/ad-sync.js';
import { fetchActiveClubsForUser, fetchUserSearchPrivilege } from '../lib/club-client.js';
import {
  clearAuthCookies,
  REFRESH_COOKIE_NAME,
  setAccessCookie,
  setAuthCookies,
} from '../lib/cookies.js';
import {
  generateRefreshToken,
  getJwksPayload,
  hashRefreshToken,
  signAccessToken,
} from '../lib/crypto.js';
import { AppError } from '../lib/errors.js';
import { authenticateAgainstAd } from '../lib/ldap.js';
import {
  allowSessionAfterUserRevoke,
  checkLoginRateLimit,
  invalidateCachedUserClubs,
  recordFailedLoginAttempt,
  resetUserLoginRateLimit,
  revokeAllUserAccessTokens,
  revokeJti,
  revokeSession,
  setMinUserRoleVersion,
} from '../lib/redis-auth.js';
import { verifyInternalServiceToken } from '../plugins/internal-auth.js';
import { authenticateRequest, requireRoles } from '../plugins/jwt-auth.js';
import { ErrorEnvelopeSchema, SchoolRoleSchema } from '../schemas/common.js';

const LoginBodySchema = z.object({
  username: z.string().min(1).max(128),
  password: z.string().min(1).max(256),
});

const AdMappingItemSchema = z.object({
  ad_group_name: z.string().min(1).max(255),
  ad_group_dn: z.string().max(512).nullable().optional(),
  env_var_key: z.string().max(64).nullable().optional(),
  mapped_school_role: SchoolRoleSchema,
  priority: z.number().int().min(1),
  is_active: z.boolean().default(true),
});

const UserProfileSchema = z.object({
  id: z.string().uuid(),
  username: z.string(),
  email: z.string().email().nullable(),
  full_name: z.string(),
  school_role: SchoolRoleSchema,
  ad_ou: z.string().nullable(),
});

const ActiveClubSummarySchema = z.object({
  id: z.string().uuid(),
  slug: z.string(),
  name: z.string(),
  category: z.string(),
  club_status: z.enum(['draft', 'pending_approval', 'active', 'rejected', 'archived']),
  member_role: z.enum(['primary_teacher', 'mentor', 'coordinator', 'student']),
  joined_at: z.string(),
  academic_year_id: z.string().uuid(),
  academic_year_code: z.string(),
});

const UuidSchema = z.string().uuid();

// Rolet e stafit qe lejohen te kerkojne perdorues me email ne /api/v1/auth/users/search
const STAFF_SEARCH_ROLES = new Set([
  'Admin',
  'Drejtoria',
  'Zyra_Mesimore',
  'Shef_Departamenti',
  'Mesues',
]);

function getClientMeta(headers: Record<string, string | string[] | undefined>, ip: string) {
  const ua = typeof headers['user-agent'] === 'string' ? headers['user-agent'] : null;
  return {
    ipAddress: ip || null,
    userAgent: ua,
    deviceInfo: ua ? ua.slice(0, 512) : null,
  };
}

export async function authRoutes(app: FastifyInstance): Promise<void> {
  const r = app.withTypeProvider<ZodTypeProvider>();

  // --- JWKS (internal) ---
  r.get(
    '/.well-known/jwks.json',
    {
      schema: {
        tags: ['JWKS'],
        summary: 'Public JWT signing keys (internal verification)',
      },
    },
    async () => getJwksPayload(),
  );

  // --- Login (Active Directory LDAPS/LDAP + Rate-Limit + Audit) ---
  r.post(
    '/api/v1/auth/login',
    {
      schema: {
        tags: ['Auth'],
        summary: 'Authenticate via Active Directory (LDAPS/LDAP) and issue HttpOnly cookies',
        body: LoginBodySchema,
        response: {
          200: z.object({
            user: UserProfileSchema,
            expires_in: z.number().int().positive(),
          }),
          401: ErrorEnvelopeSchema,
          403: ErrorEnvelopeSchema,
          429: ErrorEnvelopeSchema,
          503: ErrorEnvelopeSchema,
        },
      },
    },
    async (req, reply) => {
      const { username, password } = req.body;
      const meta = getClientMeta(req.headers, req.ip);

      // 1. Rate-limiting ne Redis DB 2 kunder brute-force
      const rateLimit = await checkLoginRateLimit(req.ip, username);
      if (!rateLimit.allowed) {
        reply.header('Retry-After', String(rateLimit.retryAfterSeconds));
        await writeAuditLog({
          usernameAttempted: username,
          eventType: 'login_fail',
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          details: { reason: 'rate_limited', retry_after: rateLimit.retryAfterSeconds },
        });
        throw new AppError(
          429,
          'RATE_LIMITED',
          'Too many login attempts. Please try again later.',
          { retry_after_seconds: rateLimit.retryAfterSeconds },
        );
      }

      // 2. Autentikimi me Active Directory (pa ruajtur kurre fjalekalimin)
      let adProfile;
      try {
        adProfile = await authenticateAgainstAd(username, password);
      } catch (err) {
        const reason = err instanceof AppError ? err.code : 'AD_ERROR';
        // Numero ne rate-limit vetem deshtimet reale te kredencialeve/llogarise (401/403),
        // jo nderprerjet tranziente te AD (503) apo hyrjet e suksesshme
        if (err instanceof AppError && (err.statusCode === 401 || err.statusCode === 403)) {
          await recordFailedLoginAttempt(req.ip, username).catch(() => undefined);
        }
        await writeAuditLog({
          usernameAttempted: username,
          eventType: 'login_fail',
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          details: { reason },
        });
        throw err;
      }

      // 3. Caktimi i te gjitha roleve te autorizuara sipas prioritetit te auth.ad_group_mappings
      const availableRoles = await resolveAllSchoolRolesFromGroups(adProfile.groups);
      if (availableRoles.length === 0) {
        await recordFailedLoginAttempt(req.ip, username).catch(() => undefined);
        await writeAuditLog({
          usernameAttempted: adProfile.username,
          eventType: 'login_fail',
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          details: {
            reason: 'FORBIDDEN_NO_ROLE',
            ad_group_count: adProfile.groups.length,
            used_fallback: adProfile.usedFallback,
          },
        });
        throw new AppError(
          403,
          'FORBIDDEN_NO_ROLE',
          'Your Active Directory account does not belong to any authorized school group.',
        );
      }

      // 4. Sinkronizimi ne auth.users dhe auth.user_ad_groups (me ri-aktivizim automatik nga AD)
      const primaryRole = availableRoles[0];
      const { user, roleChanged, reactivated } = await syncAdUser(adProfile, primaryRole, {
        allowReactivate: true,
      });

      if (roleChanged || reactivated) {
        if (roleChanged) {
          await setMinUserRoleVersion(user.id, user.role_version);
        }
        await clampActiveRolesForUser(user.id, availableRoles);
        await writeAuditLog({
          userId: user.id,
          usernameAttempted: user.username,
          eventType: 'role_sync',
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          details: {
            action: reactivated ? 'reactivated_on_login' : 'role_changed_on_login',
            new_role: user.school_role,
            available_roles: availableRoles,
            role_version: user.role_version,
          },
        });
      }

      // 5. Krijimi i sesionit Refresh (me active_role fillestar = roli maksimal) + Access JWT
      const rawRefresh = generateRefreshToken();
      const refreshHash = hashRefreshToken(rawRefresh);
      const session = await createRefreshSession({
        userId: user.id,
        tokenHash: refreshHash,
        deviceInfo: meta.deviceInfo,
        ipAddress: meta.ipAddress,
        ttlDays: env.JWT_REFRESH_TTL_DAYS,
        activeRole: user.school_role,
      });

      const { token: accessToken } = await signAccessToken({
        userId: user.id,
        sessionId: session.id,
        username: user.username,
        name: user.full_name,
        email: user.email,
        schoolRole: user.school_role,
        adOu: user.ad_ou,
        roleVersion: user.role_version,
      });

      await allowSessionAfterUserRevoke(user.id, session.id);
      await resetUserLoginRateLimit(req.ip, username).catch(() => undefined);
      setAuthCookies(reply, accessToken, rawRefresh);

      await writeAuditLog({
        userId: user.id,
        usernameAttempted: user.username,
        eventType: 'login_ok',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        details: {
          session_id: session.id,
          school_role: user.school_role,
          used_ldap_fallback: adProfile.usedFallback,
        },
      });

      return {
        user: {
          id: user.id,
          username: user.username,
          email: user.email,
          full_name: user.full_name,
          school_role: user.school_role,
          ad_ou: user.ad_ou,
        },
        expires_in: env.JWT_ACCESS_TTL_SECONDS,
      };
    },
  );

  // --- Refresh Token Rotation + Reuse Detection ---
  r.post(
    '/api/v1/auth/refresh',
    {
      schema: {
        tags: ['Auth'],
        summary: 'Rotate refresh token and issue new access JWT (with family reuse detection)',
        response: {
          200: z.object({
            user: UserProfileSchema,
            expires_in: z.number().int().positive(),
          }),
          401: ErrorEnvelopeSchema,
          403: ErrorEnvelopeSchema,
        },
      },
    },
    async (req, reply) => {
      const meta = getClientMeta(req.headers, req.ip);
      const rawOldRefresh = req.cookies?.[REFRESH_COOKIE_NAME];
      if (!rawOldRefresh) {
        clearAuthCookies(reply);
        throw new AppError(401, 'MISSING_REFRESH_TOKEN', 'Missing refresh token cookie.');
      }

      const oldHash = hashRefreshToken(rawOldRefresh);

      // Verifikim automatik me AD kur last_ad_sync_at eshte me i vjeter se AD_SYNC_STALE_SECONDS (5 min)
      const preUser = await getUserByRefreshTokenHash(oldHash);
      if (preUser) {
        const lastSyncMs = new Date(preUser.last_ad_sync_at).getTime();
        const staleMs = env.AD_SYNC_STALE_SECONDS * 1000;
        if (!Number.isFinite(lastSyncMs) || Date.now() - lastSyncMs >= staleMs) {
          const outcome = await syncSingleUserWithAd(preUser, {
            log: req.log,
            ipAddress: meta.ipAddress,
            userAgent: meta.userAgent,
            trigger: 'refresh',
          });
          if (
            outcome.status === 'disabled' ||
            outcome.status === 'not_found_disabled' ||
            outcome.status === 'no_role_disabled'
          ) {
            clearAuthCookies(reply);
            throw new AppError(
              403,
              'ACCOUNT_DISABLED',
              'Your Active Directory account has been disabled or removed from authorized groups.',
            );
          }
        }
      }

      const newRawRefresh = generateRefreshToken();
      const newHash = hashRefreshToken(newRawRefresh);

      const result = await rotateRefreshSession({
        oldTokenHash: oldHash,
        newTokenHash: newHash,
        deviceInfo: meta.deviceInfo,
        ipAddress: meta.ipAddress,
        ttlDays: env.JWT_REFRESH_TTL_DAYS,
      });

      if (result.status === 'not_found') {
        clearAuthCookies(reply);
        throw new AppError(401, 'INVALID_REFRESH_TOKEN', 'Refresh token is invalid.');
      }

      if (result.status === 'expired') {
        clearAuthCookies(reply);
        throw new AppError(401, 'REFRESH_TOKEN_EXPIRED', 'Refresh token has expired.');
      }

      if (result.status === 'reused') {
        await Promise.allSettled(result.revokedSessionIds.map((sid) => revokeSession(sid)));
        clearAuthCookies(reply);
        await writeAuditLog({
          userId: result.userId,
          usernameAttempted: 'refresh_reuse',
          eventType: 'token_reuse_detected',
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          details: { family_id: result.familyId, revoked_count: result.revokedSessionIds.length },
        });
        throw new AppError(
          401,
          'REFRESH_TOKEN_REUSED',
          'Refresh token reuse detected. Session family has been revoked.',
        );
      }

      if (result.status === 'account_disabled') {
        await Promise.allSettled(result.revokedSessionIds.map((sid) => revokeSession(sid)));
        clearAuthCookies(reply);
        throw new AppError(403, 'ACCOUNT_DISABLED', 'Your account is deactivated.');
      }

      // Ruaj active_role e sesionit vetem nese ben ende pjese ne available_roles te perdoruesit
      const availableRoles = await getAvailableRolesForUser(result.user.id);
      const allowedList = availableRoles.length > 0 ? availableRoles : [result.user.school_role];
      const effectiveRole =
        result.previousActiveRole && allowedList.includes(result.previousActiveRole)
          ? result.previousActiveRole
          : allowedList[0];

      if (result.newSession.active_role !== effectiveRole) {
        await updateSessionActiveRole(result.user.id, result.newSession.id, effectiveRole);
      }

      const { token: accessToken } = await signAccessToken({
        userId: result.user.id,
        sessionId: result.newSession.id,
        username: result.user.username,
        name: result.user.full_name,
        email: result.user.email,
        schoolRole: effectiveRole,
        adOu: result.user.ad_ou,
        roleVersion: result.user.role_version,
      });

      setAuthCookies(reply, accessToken, newRawRefresh);
      await writeAuditLog({
        userId: result.user.id,
        usernameAttempted: result.user.username,
        eventType: 'token_refresh',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        details: {
          previous_session_id: result.previousSessionId,
          session_id: result.newSession.id,
          active_role: effectiveRole,
        },
      });

      return {
        user: {
          id: result.user.id,
          username: result.user.username,
          email: result.user.email,
          full_name: result.user.full_name,
          school_role: effectiveRole,
          ad_ou: result.user.ad_ou,
        },
        expires_in: env.JWT_ACCESS_TTL_SECONDS,
      };
    },
  );

  // --- Logout (current session + jti blacklist) ---
  r.post(
    '/api/v1/auth/logout',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Auth'],
        summary: 'Revoke current session, blacklist jti in Redis, and clear cookies',
        response: {
          200: z.object({ ok: z.literal(true) }),
        },
      },
    },
    async (req, reply) => {
      const user = req.user!;
      const meta = getClientMeta(req.headers, req.ip);
      const remainingTtl = Math.max(1, user.exp - Math.floor(Date.now() / 1000));

      await Promise.all([
        revokeSessionById(user.id, user.sessionId, 'logout'),
        revokeJti(user.jti, remainingTtl),
        revokeSession(user.sessionId, remainingTtl),
      ]);

      clearAuthCookies(reply);
      await writeAuditLog({
        userId: user.id,
        usernameAttempted: user.username,
        eventType: 'logout',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        details: { session_id: user.sessionId },
      });

      return { ok: true as const };
    },
  );

  // --- Logout All Sessions ---
  r.post(
    '/api/v1/auth/logout-all',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Auth'],
        summary: 'Revoke all active sessions and invalidate all current access tokens',
        response: {
          200: z.object({ ok: z.literal(true), revoked_sessions: z.number().int() }),
        },
      },
    },
    async (req, reply) => {
      const user = req.user!;
      const meta = getClientMeta(req.headers, req.ip);
      const remainingTtl = Math.max(1, user.exp - Math.floor(Date.now() / 1000));

      const revokedIds = await revokeAllUserSessions(user.id, 'logout_all');
      await Promise.all([
        revokeJti(user.jti, remainingTtl),
        revokeAllUserAccessTokens(user.id),
        ...revokedIds.map((sid) => revokeSession(sid)),
      ]);

      clearAuthCookies(reply);
      await writeAuditLog({
        userId: user.id,
        usernameAttempted: user.username,
        eventType: 'logout_all',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        details: { revoked_sessions: revokedIds.length },
      });

      return { ok: true as const, revoked_sessions: revokedIds.length };
    },
  );

  // --- Current Profile + Active Clubs ---
  r.get(
    '/api/v1/auth/me',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Auth'],
        summary: 'Current authenticated user profile and active clubs',
        response: {
          200: z.object({
            user: UserProfileSchema.extend({
              role_version: z.number().int(),
              last_ad_sync_at: z.string(),
            }),
            // active_role = roli i sesionit aktual (JWT); primary_role = roli maksimal nga AD
            active_role: SchoolRoleSchema,
            primary_role: SchoolRoleSchema,
            available_roles: z.array(SchoolRoleSchema),
            session_id: z.string().uuid(),
            // Kontrata e sinkronizuar me clubC GET /internal/users/:userId/active-clubs
            active_clubs: z.array(ActiveClubSummarySchema),
            clubs_unavailable: z.boolean(),
          }),
          404: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const authUser = req.user!;
      const dbUser = await getUserById(authUser.id);
      if (!dbUser || !dbUser.is_active) {
        throw new AppError(404, 'USER_NOT_FOUND', 'User profile not found.');
      }

      const [clubsResult, computedRoles] = await Promise.all([
        fetchActiveClubsForUser(dbUser.id),
        getAvailableRolesForUser(dbUser.id),
      ]);
      const availableRoles =
        computedRoles.length > 0 ? computedRoles : [dbUser.school_role];

      return {
        user: {
          id: dbUser.id,
          username: dbUser.username,
          email: dbUser.email,
          full_name: dbUser.full_name,
          // Pasqyron rolin aktiv te sesionit aktual qe UI dhe backendC/clubC te jene 100% te unifikuar
          school_role: authUser.schoolRole,
          ad_ou: dbUser.ad_ou,
          role_version: dbUser.role_version,
          last_ad_sync_at: new Date(dbUser.last_ad_sync_at).toISOString(),
        },
        active_role: authUser.schoolRole,
        primary_role: dbUser.school_role,
        available_roles: availableRoles,
        session_id: authUser.sessionId,
        active_clubs: clubsResult.clubs,
        clubs_unavailable: clubsResult.unavailable,
      };
    },
  );

  // --- Kalimi i thjeshte mes roleve (Multi-Group) vetem per sesionin aktual ---
  r.post(
    '/api/v1/auth/switch-role',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Auth'],
        summary: 'Switch active role for the current session only (multi-group AD users)',
        body: z.object({ role: SchoolRoleSchema }),
        response: {
          200: z.object({
            active_role: SchoolRoleSchema,
            primary_role: SchoolRoleSchema,
            available_roles: z.array(SchoolRoleSchema),
            expires_in: z.number().int().positive(),
          }),
          403: ErrorEnvelopeSchema,
          404: ErrorEnvelopeSchema,
        },
      },
    },
    async (req, reply) => {
      const authUser = req.user!;
      const targetRole = req.body.role;
      const meta = getClientMeta(req.headers, req.ip);

      const dbUser = await getUserById(authUser.id);
      if (!dbUser || !dbUser.is_active) {
        throw new AppError(404, 'USER_NOT_FOUND', 'User profile not found.');
      }

      const computedRoles = await getAvailableRolesForUser(dbUser.id);
      const availableRoles =
        computedRoles.length > 0 ? computedRoles : [dbUser.school_role];

      if (!availableRoles.includes(targetRole)) {
        throw new AppError(
          403,
          'ROLE_NOT_ALLOWED',
          'You do not belong to the Active Directory group for the requested role.',
        );
      }

      // Perditeso active_role VETEM ne kete sesion (pa prekur pajisjet e tjera)
      const updated = await updateSessionActiveRole(dbUser.id, authUser.sessionId, targetRole);
      if (!updated) {
        throw new AppError(404, 'SESSION_NOT_FOUND', 'Active session not found.');
      }

      // Revoko VETEM jti e vjetër te ketij sesioni (MOS rrit auth:min_role_ver!)
      const remainingTtl = Math.max(1, authUser.exp - Math.floor(Date.now() / 1000));
      await Promise.allSettled([
        revokeJti(authUser.jti, remainingTtl),
        invalidateCachedUserClubs(dbUser.id),
      ]);

      const { token: accessToken } = await signAccessToken({
        userId: dbUser.id,
        sessionId: authUser.sessionId,
        username: dbUser.username,
        name: dbUser.full_name,
        email: dbUser.email,
        schoolRole: targetRole,
        adOu: dbUser.ad_ou,
        roleVersion: dbUser.role_version,
      });

      setAccessCookie(reply, accessToken);

      await writeAuditLog({
        userId: dbUser.id,
        usernameAttempted: dbUser.username,
        eventType: 'role_switch',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        details: {
          session_id: authUser.sessionId,
          from_role: authUser.schoolRole,
          to_role: targetRole,
          primary_role: dbUser.school_role,
        },
      });

      return {
        active_role: targetRole,
        primary_role: dbUser.school_role,
        available_roles: availableRoles,
        expires_in: env.JWT_ACCESS_TTL_SECONDS,
      };
    },
  );

  // --- Sinkronizim manual i shpejte me Active Directory (self ose Admin user/all) ---
  r.post(
    '/api/v1/auth/sync-ad',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Auth'],
        summary: 'On-demand sync with Active Directory (self, specific user, or all users for Admin)',
        body: z
          .object({
            scope: z.enum(['self', 'user', 'all']).default('self'),
            user_id: z.string().uuid().optional(),
          })
          .optional(),
      },
    },
    async (req, reply) => {
      const authUser = req.user!;
      const meta = getClientMeta(req.headers, req.ip);
      const scope = req.body?.scope ?? 'self';

      if (scope === 'self') {
        const selfUser = await getUserById(authUser.id);
        if (!selfUser) {
          throw new AppError(404, 'USER_NOT_FOUND', 'User profile not found.');
        }
        const outcome = await syncSingleUserWithAd(selfUser, {
          log: req.log,
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          trigger: 'manual_self',
        });

        if (
          outcome.status === 'disabled' ||
          outcome.status === 'not_found_disabled' ||
          outcome.status === 'no_role_disabled'
        ) {
          clearAuthCookies(reply);
          throw new AppError(
            403,
            'ACCOUNT_DISABLED',
            'Your Active Directory account has been disabled or removed from authorized groups.',
          );
        }

        // Nese roli kryesor ndryshoi, u ri-aktivizua, ose roli aktiv i ketij sesioni u hoq nga AD,
        // lesho menjehere access JWT te re dhe revoko jti e vjeter te ketij sesioni
        const activeRoleNoLongerAllowed =
          outcome.status === 'synced' && !outcome.available_roles.includes(authUser.schoolRole);
        if (
          outcome.status === 'synced' &&
          (outcome.role_changed || outcome.reactivated || activeRoleNoLongerAllowed)
        ) {
          const updatedSelf = await getUserById(authUser.id);
          if (updatedSelf) {
            const nextRole = outcome.available_roles.includes(authUser.schoolRole)
              ? authUser.schoolRole
              : updatedSelf.school_role;
            await updateSessionActiveRole(updatedSelf.id, authUser.sessionId, nextRole);
            const remainingTtl = Math.max(1, authUser.exp - Math.floor(Date.now() / 1000));
            await revokeJti(authUser.jti, remainingTtl);
            const { token: accessToken } = await signAccessToken({
              userId: updatedSelf.id,
              sessionId: authUser.sessionId,
              username: updatedSelf.username,
              name: updatedSelf.full_name,
              email: updatedSelf.email,
              schoolRole: nextRole,
              adOu: updatedSelf.ad_ou,
              roleVersion: updatedSelf.role_version,
            });
            setAccessCookie(reply, accessToken);
          }
        }

        return {
          scope,
          synced_count: outcome.status === 'synced' ? 1 : 0,
          disabled_count: 0,
          role_changed_count: outcome.role_changed ? 1 : 0,
          results: [outcome],
        };
      }

      // scope === 'user' ose 'all' lejohet vetem per Admin
      if (authUser.schoolRole !== 'Admin') {
        throw new AppError(403, 'FORBIDDEN', 'Only Admin users can sync other accounts with AD.');
      }

      let targets: AuthUserRow[] = [];
      if (scope === 'user') {
        if (!req.body?.user_id) {
          throw new AppError(400, 'USER_ID_REQUIRED', 'user_id is required when scope is user.');
        }
        const target = await getUserById(req.body.user_id);
        if (!target) {
          throw new AppError(404, 'USER_NOT_FOUND', 'Target user not found.');
        }
        targets = [target];
      } else {
        targets = await listAllAdUsers();
      }

      const results: AdSyncOutcome[] = [];
      let syncedCount = 0;
      let disabledCount = 0;
      let roleChangedCount = 0;

      for (const target of targets) {
        const outcome = await syncSingleUserWithAd(target, {
          log: req.log,
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          trigger: 'manual_admin',
        });
        results.push(outcome);
        if (outcome.status === 'synced') syncedCount++;
        if (
          outcome.status === 'disabled' ||
          outcome.status === 'not_found_disabled' ||
          outcome.status === 'no_role_disabled'
        ) {
          disabledCount++;
        }
        if (outcome.role_changed) roleChangedCount++;
        if (outcome.status === 'ad_unavailable' && scope === 'all') {
          break;
        }
      }

      return {
        scope,
        synced_count: syncedCount,
        disabled_count: disabledCount,
        role_changed_count: roleChangedCount,
        results,
      };
    },
  );

  // --- Session Management ---
  r.get(
    '/api/v1/auth/sessions',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Auth'],
        summary: 'List active refresh sessions for current user',
        response: {
          200: z.object({
            sessions: z.array(
              z.object({
                id: z.string().uuid(),
                device_info: z.string().nullable(),
                ip_address: z.string().nullable(),
                created_at: z.string(),
                expires_at: z.string(),
                is_current: z.boolean(),
              }),
            ),
          }),
        },
      },
    },
    async (req) => {
      const authUser = req.user!;
      const rows = await listActiveSessions(authUser.id);
      return {
        sessions: rows.map((row) => ({
          id: row.id,
          device_info: row.device_info,
          ip_address: row.ip_address,
          created_at: new Date(row.created_at).toISOString(),
          expires_at: new Date(row.expires_at).toISOString(),
          is_current: row.id === authUser.sessionId,
        })),
      };
    },
  );

  r.delete(
    '/api/v1/auth/sessions/:sessionId',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Auth'],
        summary: 'Revoke a specific session belonging to current user',
        params: z.object({ sessionId: z.string().uuid() }),
        response: {
          200: z.object({ ok: z.literal(true) }),
          404: ErrorEnvelopeSchema,
        },
      },
    },
    async (req, reply) => {
      const authUser = req.user!;
      const { sessionId } = req.params;
      const meta = getClientMeta(req.headers, req.ip);

      const revoked = await revokeSessionById(authUser.id, sessionId, 'manual_revoke');
      if (!revoked) {
        throw new AppError(404, 'SESSION_NOT_FOUND', 'Active session not found.');
      }

      await revokeSession(sessionId);
      if (sessionId === authUser.sessionId) {
        clearAuthCookies(reply);
      }

      await writeAuditLog({
        userId: authUser.id,
        usernameAttempted: authUser.username,
        eventType: 'logout',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        details: { revoked_session_id: sessionId, manual: true },
      });

      return { ok: true as const };
    },
  );

  // --- Kerkim i lehte i perdoruesve aktive (kufizuar per privatesi: staf + koordinator/lider projekti) ---
  r.get(
    '/api/v1/auth/users/search',
    {
      preHandler: [authenticateRequest],
      schema: {
        tags: ['Users'],
        summary: 'Search active users (staff, club coordinators, and project leaders; emails hidden for students)',
        querystring: z.object({
          q: z.string().trim().max(128).default(''),
          limit: z.coerce.number().int().min(1).max(20).default(20),
        }),
        response: {
          200: z.object({
            users: z.array(
              z.object({
                id: z.string().uuid(),
                username: z.string(),
                name: z.string(),
                email: z.string().email().nullable(),
                school_role: SchoolRoleSchema,
                ad_ou: z.string().nullable(),
              }),
            ),
          }),
          403: ErrorEnvelopeSchema,
          503: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const authUser = req.user!;
      const isStaff = STAFF_SEARCH_ROLES.has(authUser.schoolRole);

      // Per Nxenes: kontrollo te clubC nese eshte Koordinator_Klubi ose Leader_Projekti aktiv
      if (!isStaff) {
        const priv = await fetchUserSearchPrivilege(authUser.id);
        if (priv.unavailable) {
          throw new AppError(
            503,
            'CLUBC_UNAVAILABLE',
            'Nuk mund të verifikohet privilegji i kërkimit aktualisht. Provoni më vonë.',
          );
        }
        if (!priv.isCoordinator && !priv.isProjectLeader) {
          throw new AppError(
            403,
            'FORBIDDEN',
            'Kërkimi i përdoruesve lejohet vetëm për stafin, koordinatorët e klubeve dhe liderët e projekteve.',
          );
        }
      }

      if (!req.query.q) {
        return { users: [] };
      }

      const users = await searchActiveUsers(req.query.q, req.query.limit);
      // Fshih adresat email per perdoruesit jo-staf (koordinator/lider projekti)
      return {
        users: isStaff ? users : users.map((u) => ({ ...u, email: null })),
      };
    },
  );

  // --- Admin AD Group Mappings ---
  r.get(
    '/api/v1/auth/ad-mappings',
    {
      preHandler: [authenticateRequest, requireRoles(['Admin'])],
      schema: {
        tags: ['AD Mappings'],
        summary: 'List configured AD group to school_role mappings',
        response: {
          200: z.object({
            mappings: z.array(
              AdMappingItemSchema.extend({
                id: z.string().uuid(),
              }),
            ),
          }),
        },
      },
    },
    async () => {
      const mappings = await getAdMappings();
      return { mappings };
    },
  );

  r.put(
    '/api/v1/auth/ad-mappings',
    {
      preHandler: [authenticateRequest, requireRoles(['Admin'])],
      schema: {
        tags: ['AD Mappings'],
        summary: 'Replace/update AD group mappings without code changes',
        body: z.object({ mappings: z.array(AdMappingItemSchema).min(1) }),
        response: {
          200: z.object({
            mappings: z.array(
              AdMappingItemSchema.extend({
                id: z.string().uuid(),
              }),
            ),
          }),
          400: ErrorEnvelopeSchema,
          422: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const authUser = req.user!;
      const meta = getClientMeta(req.headers, req.ip);
      const updated = await replaceAdMappings(
        req.body.mappings,
        authUser.id,
        meta.ipAddress,
        meta.userAgent,
        authUser.username,
      );
      return { mappings: updated };
    },
  );

  // --- Internal Service Endpoints ---
  r.get(
    '/internal/users/batch',
    {
      preHandler: [verifyInternalServiceToken],
      schema: {
        tags: ['Internal'],
        summary: 'Resolve UUID list to basic user profiles (no cross-schema SQL)',
        querystring: z.object({ ids: z.string().min(1) }),
        response: {
          200: z.object({
            users: z.array(
              z.object({
                id: z.string().uuid(),
                username: z.string(),
                email: z.string().email().nullable(),
                full_name: z.string(),
                school_role: SchoolRoleSchema,
                ad_ou: z.string().nullable(),
                is_active: z.boolean(),
              }),
            ),
          }),
          400: ErrorEnvelopeSchema,
          422: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const rawIds = req.query.ids
        .split(',')
        .map((id) => id.trim())
        .filter(Boolean);

      const uniqueIds = Array.from(new Set(rawIds));
      if (uniqueIds.length === 0 || uniqueIds.length > 200) {
        throw new AppError(400, 'INVALID_BATCH_SIZE', 'Provide between 1 and 200 unique user UUIDs.');
      }

      for (const id of uniqueIds) {
        if (!UuidSchema.safeParse(id).success) {
          throw new AppError(400, 'INVALID_UUID', `Invalid UUID in ids parameter: ${id}`);
        }
      }

      const users = await getUsersBatch(uniqueIds);
      return { users };
    },
  );

  // Kthen nje perdorues te vetem sipas username-it (per zgjidhjen e shtimit manual ne clubC)
  r.get(
    '/internal/users/by-username',
    {
      preHandler: [verifyInternalServiceToken],
      schema: {
        tags: ['Internal'],
        summary: 'Resolve a single user profile by username (case-insensitive)',
        querystring: z.object({ username: z.string().trim().min(1).max(128) }),
        response: {
          200: z.object({
            user: z.object({
              id: z.string().uuid(),
              username: z.string(),
              email: z.string().email().nullable(),
              full_name: z.string(),
              school_role: SchoolRoleSchema,
              ad_ou: z.string().nullable(),
              is_active: z.boolean(),
            }),
          }),
          404: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const user = await getUserByUsername(req.query.username);
      if (!user) {
        throw new AppError(404, 'USER_NOT_FOUND', `User "${req.query.username}" was not found.`);
      }
      return { user };
    },
  );

  // Kthen UUID-te e perdoruesve aktive sipas roleve AD (p.sh. per njoftimin e Shef_Departamenti)
  r.get(
    '/internal/users/by-roles',
    {
      preHandler: [verifyInternalServiceToken],
      schema: {
        tags: ['Internal'],
        summary: 'Resolve active user UUIDs matching requested school roles',
        querystring: z.object({ roles: z.string().min(1) }),
        response: {
          200: z.object({ user_ids: z.array(z.string().uuid()) }),
          400: ErrorEnvelopeSchema,
          422: ErrorEnvelopeSchema,
        },
      },
    },
    async (req) => {
      const requested = req.query.roles
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const validRoles = requested
        .map((role) => SchoolRoleSchema.safeParse(role))
        .filter((res): res is { success: true; data: z.infer<typeof SchoolRoleSchema> } => res.success)
        .map((res) => res.data);

      if (validRoles.length === 0) {
        throw new AppError(400, 'INVALID_ROLES', 'Provide at least one valid school role.');
      }

      const userIds = await getUserIdsBySchoolRoles(validRoles);
      return { user_ids: userIds };
    },
  );
}

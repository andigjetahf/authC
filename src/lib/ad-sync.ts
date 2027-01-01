import type { FastifyBaseLogger } from 'fastify';
import { env } from '../config/env.js';
import {
  clampActiveRolesForUser,
  deactivateAdUser,
  listActiveSessionUsers,
  resolveAllSchoolRolesFromGroups,
  syncAdUser,
  writeAuditLog,
  type AuthUserRow,
} from './auth-repository.js';
import { fetchAdUserProfileByServiceAccount } from './ldap.js';
import {
  invalidateCachedUserClubs,
  revokeAllUserAccessTokens,
  revokeSession,
  setMinUserRoleVersion,
} from './redis-auth.js';
import type { SchoolRole } from '../schemas/common.js';

export type AdSyncOutcome = {
  user_id: string;
  username: string;
  status: 'synced' | 'disabled' | 'not_found_disabled' | 'no_role_disabled' | 'ad_unavailable';
  role_changed: boolean;
  reactivated: boolean;
  school_role: SchoolRole | null;
  available_roles: SchoolRole[];
  role_version: number;
};

/**
 * Sinkronizon nje perdorues te vetem me Active Directory (Bind 1, pa fjalekalim).
 * - Nese AD eshte i paarritshëm -> kthen 'ad_unavailable' PA caktivizuar askend.
 * - Nese perdoruesi eshte fshire ose caktivizuar ne AD -> caktivizohet lokalisht
 *   dhe i revokohen te gjitha sesionet & JWT-te.
 * - Nese eshte ri-aktivizuar ne AD -> ri-aktivizohet automatikisht (AD = SSOT).
 * - Nese ndryshon grupi/roli -> rritet auth:min_role_ver dhe ulet active_role
 *   i sesioneve qe nuk jane me te autorizuara.
 */
export async function syncSingleUserWithAd(
  user: AuthUserRow,
  options: {
    log: FastifyBaseLogger;
    ipAddress?: string | null;
    userAgent?: string | null;
    trigger: 'refresh' | 'manual_self' | 'manual_admin' | 'background';
  },
): Promise<AdSyncOutcome> {
  let lookup;
  try {
    lookup = await fetchAdUserProfileByServiceAccount({
      objectGuid: user.ad_object_guid,
      username: user.username,
    });
  } catch (err) {
    options.log.warn(
      { err, userId: user.id, username: user.username, trigger: options.trigger },
      'AD unavailable during user sync; skipping deactivation to stay safe.',
    );
    return {
      user_id: user.id,
      username: user.username,
      status: 'ad_unavailable',
      role_changed: false,
      reactivated: false,
      school_role: user.school_role,
      available_roles: [],
      role_version: user.role_version,
    };
  }

  // 1. Perdoruesi u fshi nga Active Directory -> caktivizo lokalisht & revoko sesionet
  if (lookup.status === 'not_found') {
    const { revokedSessionIds, roleVersion } = await deactivateAdUser(user.id, 'ad_deleted');
    await Promise.allSettled([
      revokeAllUserAccessTokens(user.id),
      setMinUserRoleVersion(user.id, roleVersion),
      invalidateCachedUserClubs(user.id),
      ...revokedSessionIds.map((sid) => revokeSession(sid)),
    ]);
    await writeAuditLog({
      userId: user.id,
      usernameAttempted: user.username,
      eventType: 'role_sync',
      ipAddress: options.ipAddress ?? null,
      userAgent: options.userAgent ?? null,
      details: {
        action: 'deactivated_missing_in_ad',
        trigger: options.trigger,
        revoked_sessions: revokedSessionIds.length,
      },
    });
    return {
      user_id: user.id,
      username: user.username,
      status: 'not_found_disabled',
      role_changed: false,
      reactivated: false,
      school_role: null,
      available_roles: [],
      role_version: roleVersion,
    };
  }

  // 2. Llogaria eshte caktivizuar ne Active Directory (userAccountControl & 0x0002)
  if (lookup.isDisabled) {
    const { revokedSessionIds, roleVersion } = await deactivateAdUser(user.id, 'account_disabled');
    await Promise.allSettled([
      revokeAllUserAccessTokens(user.id),
      setMinUserRoleVersion(user.id, roleVersion),
      invalidateCachedUserClubs(user.id),
      ...revokedSessionIds.map((sid) => revokeSession(sid)),
    ]);
    await writeAuditLog({
      userId: user.id,
      usernameAttempted: lookup.profile.username,
      eventType: 'role_sync',
      ipAddress: options.ipAddress ?? null,
      userAgent: options.userAgent ?? null,
      details: {
        action: 'deactivated_disabled_in_ad',
        trigger: options.trigger,
        revoked_sessions: revokedSessionIds.length,
      },
    });
    return {
      user_id: user.id,
      username: lookup.profile.username,
      status: 'disabled',
      role_changed: false,
      reactivated: false,
      school_role: null,
      available_roles: [],
      role_version: roleVersion,
    };
  }

  // 3. Llogarit te gjitha rolet e lejuara sipas grupeve aktuale ne AD
  const availableRoles = await resolveAllSchoolRolesFromGroups(lookup.profile.groups);
  if (availableRoles.length === 0) {
    const { revokedSessionIds, roleVersion } = await deactivateAdUser(user.id, 'no_authorized_group');
    await Promise.allSettled([
      revokeAllUserAccessTokens(user.id),
      setMinUserRoleVersion(user.id, roleVersion),
      invalidateCachedUserClubs(user.id),
      ...revokedSessionIds.map((sid) => revokeSession(sid)),
    ]);
    await writeAuditLog({
      userId: user.id,
      usernameAttempted: lookup.profile.username,
      eventType: 'role_sync',
      ipAddress: options.ipAddress ?? null,
      userAgent: options.userAgent ?? null,
      details: {
        action: 'deactivated_no_authorized_group',
        trigger: options.trigger,
        revoked_sessions: revokedSessionIds.length,
      },
    });
    return {
      user_id: user.id,
      username: lookup.profile.username,
      status: 'no_role_disabled',
      role_changed: true,
      reactivated: false,
      school_role: null,
      available_roles: [],
      role_version: roleVersion,
    };
  }

  // 4. Sinkronizo profilin (me ri-aktivizim automatik nese u ri-aktivizua ne AD)
  const primaryRole = availableRoles[0];
  const { user: updated, roleChanged, reactivated } = await syncAdUser(
    lookup.profile,
    primaryRole,
    { allowReactivate: true },
  );

  // Ul automatikisht active_role ne sesionet qe mbanin nje rol te hequr nga AD
  const clampedCount = await clampActiveRolesForUser(updated.id, availableRoles);

  if (roleChanged || reactivated || clampedCount > 0) {
    await Promise.allSettled([
      roleChanged ? setMinUserRoleVersion(updated.id, updated.role_version) : Promise.resolve(),
      invalidateCachedUserClubs(updated.id),
    ]);
    await writeAuditLog({
      userId: updated.id,
      usernameAttempted: updated.username,
      eventType: 'role_sync',
      ipAddress: options.ipAddress ?? null,
      userAgent: options.userAgent ?? null,
      details: {
        action: reactivated ? 'reactivated_from_ad' : 'groups_synced_from_ad',
        trigger: options.trigger,
        new_role: updated.school_role,
        available_roles: availableRoles,
        role_version: updated.role_version,
        clamped_sessions: clampedCount,
      },
    });
  }

  return {
    user_id: updated.id,
    username: updated.username,
    status: 'synced',
    role_changed: roleChanged,
    reactivated,
    school_role: updated.school_role,
    available_roles: availableRoles,
    role_version: updated.role_version,
  };
}

export type AdBackgroundSyncHandle = {
  stop: () => void;
};

/**
 * Nis sinkronizimin periodik ne background vetem per perdoruesit me sesione aktive
 * (refresh_sessions te parevokuara), qe te mos mbingarkohet Active Directory.
 */
export function startAdBackgroundSync(log: FastifyBaseLogger): AdBackgroundSyncHandle | null {
  const intervalSeconds = env.AD_SYNC_INTERVAL_SECONDS;
  if (intervalSeconds <= 0) {
    log.info('authC background AD sync disabled (AD_SYNC_INTERVAL_SECONDS=0).');
    return null;
  }

  let running = false;
  const runTick = async () => {
    if (running) return;
    running = true;
    try {
      const users = await listActiveSessionUsers();
      if (users.length === 0) return;

      let changedCount = 0;
      let disabledCount = 0;
      for (const user of users) {
        const outcome = await syncSingleUserWithAd(user, { log, trigger: 'background' });
        if (outcome.status === 'ad_unavailable') {
          // Nese AD eshte offline, mos vazhdo me te gjithe perdoruesit e ketij cikli
          break;
        }
        if (outcome.role_changed || outcome.reactivated) changedCount++;
        if (
          outcome.status === 'disabled' ||
          outcome.status === 'not_found_disabled' ||
          outcome.status === 'no_role_disabled'
        ) {
          disabledCount++;
        }
      }

      if (changedCount > 0 || disabledCount > 0) {
        log.info(
          { checked: users.length, changedCount, disabledCount },
          'authC background AD sync tick completed with updates.',
        );
      }
    } catch (err) {
      log.warn({ err }, 'authC background AD sync tick failed (non-blocking).');
    } finally {
      running = false;
    }
  };

  const timer = setInterval(() => {
    void runTick();
  }, intervalSeconds * 1000);
  // Mos e pengo procesin te mbyllet gjate graceful shutdown
  timer.unref();

  log.info({ intervalSeconds }, 'authC background AD sync started (active sessions only).');

  return {
    stop: () => clearInterval(timer),
  };
}

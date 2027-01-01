import { env } from '../config/env.js';
import { db } from './clients.js';
import { AppError } from './errors.js';
import type { AdGroupInfo, AdUserProfile } from './ldap.js';
import type { SchoolRole } from '../schemas/common.js';

export type AuthUserRow = {
  id: string;
  ad_object_guid: string;
  username: string;
  email: string | null;
  full_name: string;
  school_role: SchoolRole;
  ad_ou: string | null;
  role_version: number;
  is_active: boolean;
  last_ad_sync_at: string;
};

export type AdGroupMappingRow = {
  id: string;
  ad_group_name: string;
  ad_group_dn: string | null;
  env_var_key: string | null;
  mapped_school_role: SchoolRole;
  priority: number;
  is_active: boolean;
};

export type RefreshSessionRow = {
  id: string;
  user_id: string;
  family_id: string;
  token_hash: string;
  replaced_by_id: string | null;
  device_info: string | null;
  ip_address: string | null;
  // Roli aktiv i zgjedhur per kete sesion (Multi-Group); NULL = school_role zyrtar
  active_role: SchoolRole | null;
  expires_at: string;
  revoked_at: string | null;
  revoked_reason: string | null;
  created_at: string;
};

const ENV_GROUP_OVERRIDES: Record<string, string> = {
  AD_GROUP_ADMINS: env.AD_GROUP_ADMINS,
  AD_GROUP_DREJTORIA: env.AD_GROUP_DREJTORIA,
  AD_GROUP_ZYRA_MESIMORE: env.AD_GROUP_ZYRA_MESIMORE,
  AD_GROUP_SHEFA_DEPARTAMENTI: env.AD_GROUP_SHEFA_DEPARTAMENTI,
  AD_GROUP_MESUESIT: env.AD_GROUP_MESUESIT,
  AD_GROUP_NXENESIT: env.AD_GROUP_NXENESIT,
};

export async function getAdMappings(): Promise<AdGroupMappingRow[]> {
  const { rows } = await db.query<AdGroupMappingRow>(
    `SELECT id, ad_group_name, ad_group_dn, env_var_key, mapped_school_role, priority, is_active
     FROM auth.ad_group_mappings
     ORDER BY priority DESC, ad_group_name ASC`,
  );
  return rows;
}

export async function replaceAdMappings(
  mappings: Array<{
    ad_group_name: string;
    ad_group_dn?: string | null;
    env_var_key?: string | null;
    mapped_school_role: SchoolRole;
    priority: number;
    is_active: boolean;
  }>,
  actorId: string,
  ipAddress: string | null,
  userAgent: string | null,
  actorUsername: string,
): Promise<AdGroupMappingRow[]> {
  const uniqueNames = new Set(mappings.map((m) => m.ad_group_name.trim().toLowerCase()));
  if (uniqueNames.size !== mappings.length) {
    throw new AppError(400, 'DUPLICATE_AD_GROUP', 'Duplicate ad_group_name entries are not allowed.');
  }

  // Mbrojtje kunder bllokimit te administratoreve: duhet te mbetet te pakten 1 mapim aktiv Admin
  const hasActiveAdminMapping = mappings.some(
    (m) => m.is_active && m.mapped_school_role === 'Admin',
  );
  if (!hasActiveAdminMapping) {
    throw new AppError(
      422,
      'LAST_ADMIN_MAPPING',
      'Duhet të mbetet të paktën një mapim aktiv për rolin Admin.',
    );
  }

  const client = await db.connect();
  try {
    await client.query('BEGIN');
    await client.query('DELETE FROM auth.ad_group_mappings');

    for (const item of mappings) {
      await client.query(
        `INSERT INTO auth.ad_group_mappings
           (ad_group_name, ad_group_dn, env_var_key, mapped_school_role, priority, is_active)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          item.ad_group_name.trim(),
          item.ad_group_dn ?? null,
          item.env_var_key ?? null,
          item.mapped_school_role,
          item.priority,
          item.is_active,
        ],
      );
    }

    await client.query(
      `INSERT INTO auth.auth_audit_logs
         (user_id, username_attempted, event_type, ip_address, user_agent, details)
       VALUES ($1, $2, 'ad_mapping_updated', $3, $4, $5::jsonb)`,
      [
        actorId,
        actorUsername,
        ipAddress,
        userAgent,
        JSON.stringify({ count: mappings.length }),
      ],
    );

    const { rows } = await client.query<AdGroupMappingRow>(
      `SELECT id, ad_group_name, ad_group_dn, env_var_key, mapped_school_role, priority, is_active
       FROM auth.ad_group_mappings
       ORDER BY priority DESC, ad_group_name ASC`,
    );

    await client.query('COMMIT');
    return rows;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Kthen TE GJITHA rolet e autorizuara qe perputhen me grupet AD te perdoruesit,
 * te renditura sipas prioritetit me te larte (pa dublikata).
 * Elementi i pare [0] eshte roli zyrtar/maksimal (auth.users.school_role).
 */
export async function resolveAllSchoolRolesFromGroups(
  groups: Array<{ name: string; dn: string | null }>,
): Promise<SchoolRole[]> {
  const mappings = await getAdMappings();
  const activeMappings = mappings.filter((m) => m.is_active);
  if (activeMappings.length === 0 || groups.length === 0) {
    return [];
  }

  const groupNamesLower = new Set(groups.map((g) => g.name.trim().toLowerCase()));
  const groupDnsLower = new Set(
    groups
      .map((g) => g.dn?.trim().toLowerCase())
      .filter((dn): dn is string => Boolean(dn)),
  );

  // activeMappings eshte tashme i renditur ORDER BY priority DESC
  const orderedRoles: SchoolRole[] = [];
  const seen = new Set<SchoolRole>();
  for (const mapping of activeMappings) {
    const envName = mapping.env_var_key ? ENV_GROUP_OVERRIDES[mapping.env_var_key] : undefined;
    const candidateNames = [mapping.ad_group_name, envName]
      .filter((v): v is string => Boolean(v && v.trim()))
      .map((v) => v.trim().toLowerCase());

    const nameMatch = candidateNames.some((n) => groupNamesLower.has(n));
    const dnMatch = Boolean(
      mapping.ad_group_dn && groupDnsLower.has(mapping.ad_group_dn.trim().toLowerCase()),
    );

    if ((nameMatch || dnMatch) && !seen.has(mapping.mapped_school_role)) {
      seen.add(mapping.mapped_school_role);
      orderedRoles.push(mapping.mapped_school_role);
    }
  }

  return orderedRoles;
}

/**
 * Percakton school_role kryesor (prioriteti me i larte) duke ripërdorur
 * resolveAllSchoolRolesFromGroups().
 */
export async function resolveSchoolRoleFromGroups(groups: AdGroupInfo[]): Promise<SchoolRole | null> {
  const roles = await resolveAllSchoolRolesFromGroups(groups);
  return roles[0] ?? null;
}

/**
 * Llogarit te gjitha rolet e lejuara (available_roles) per nje perdorues direkt
 * nga snapshot-i ekzistues auth.user_ad_groups x auth.ad_group_mappings.
 */
export async function getAvailableRolesForUser(userId: string): Promise<SchoolRole[]> {
  const { rows } = await db.query<{ group_name: string; group_dn: string | null }>(
    `SELECT group_name, group_dn
     FROM auth.user_ad_groups
     WHERE user_id = $1`,
    [userId],
  );
  return resolveAllSchoolRolesFromGroups(
    rows.map((r) => ({ name: r.group_name, dn: r.group_dn })),
  );
}

export async function syncAdUser(
  profile: AdUserProfile,
  schoolRole: SchoolRole,
  options?: { allowReactivate?: boolean },
): Promise<{ user: AuthUserRow; roleChanged: boolean; reactivated: boolean }> {
  const allowReactivate = options?.allowReactivate ?? true;
  const client = await db.connect();
  try {
    await client.query('BEGIN');

    const existingRes = await client.query<AuthUserRow>(
      `SELECT id, ad_object_guid, username, email, full_name, school_role, ad_ou, role_version, is_active, last_ad_sync_at
       FROM auth.users
       WHERE ad_object_guid = $1
       FOR UPDATE`,
      [profile.objectGuid],
    );

    let user: AuthUserRow;
    let roleChanged = false;
    let reactivated = false;

    if (existingRes.rows.length === 0) {
      const insertRes = await client.query<AuthUserRow>(
        `INSERT INTO auth.users
           (ad_object_guid, username, email, full_name, school_role, ad_ou, role_version, is_active, last_ad_sync_at)
         VALUES ($1, $2, $3, $4, $5, $6, 1, TRUE, NOW())
         RETURNING id, ad_object_guid, username, email, full_name, school_role, ad_ou, role_version, is_active, last_ad_sync_at`,
        [profile.objectGuid, profile.username, profile.email, profile.fullName, schoolRole, profile.adOu],
      );
      user = insertRes.rows[0];
    } else {
      const current = existingRes.rows[0];
      if (!current.is_active) {
        if (!allowReactivate) {
          throw new AppError(403, 'ACCOUNT_DISABLED', 'Your platform account is deactivated.');
        }
        // AD eshte burimi i vetem i se vertetes: ri-aktivizo automatikisht nese u aktivizua ne AD
        reactivated = true;
      }
      roleChanged = current.school_role !== schoolRole;
      const nextRoleVersion = roleChanged ? current.role_version + 1 : current.role_version;

      const updateRes = await client.query<AuthUserRow>(
        `UPDATE auth.users
         SET username = $2,
             email = $3,
             full_name = $4,
             school_role = $5,
             ad_ou = $6,
             role_version = $7,
             is_active = TRUE,
             last_ad_sync_at = NOW()
         WHERE id = $1
         RETURNING id, ad_object_guid, username, email, full_name, school_role, ad_ou, role_version, is_active, last_ad_sync_at`,
        [current.id, profile.username, profile.email, profile.fullName, schoolRole, profile.adOu, nextRoleVersion],
      );
      user = updateRes.rows[0];
    }

    // Zevendeso snapshot-in e grupeve AD per auditim dhe llogaritjen e available_roles
    await client.query(`DELETE FROM auth.user_ad_groups WHERE user_id = $1`, [user.id]);
    for (const grp of profile.groups) {
      await client.query(
        `INSERT INTO auth.user_ad_groups (user_id, group_name, group_dn, synced_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (user_id, group_name) DO UPDATE
         SET group_dn = EXCLUDED.group_dn, synced_at = NOW()`,
        [user.id, grp.name, grp.dn],
      );
    }

    await client.query('COMMIT');
    return { user, roleChanged, reactivated };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Caktivizon lokalisht nje perdorues qe eshte caktivizuar ose fshire nga AD,
 * rrit role_version dhe revokon te gjitha sesionet aktive ne te njejtin transaksion.
 */
export async function deactivateAdUser(
  userId: string,
  reason = 'account_disabled',
): Promise<{ revokedSessionIds: string[]; roleVersion: number }> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const userRes = await client.query<{ role_version: number }>(
      `UPDATE auth.users
       SET is_active = FALSE,
           role_version = role_version + 1,
           last_ad_sync_at = NOW()
       WHERE id = $1
       RETURNING role_version`,
      [userId],
    );
    const revokedRes = await client.query<{ id: string }>(
      `UPDATE auth.refresh_sessions
       SET revoked_at = NOW(), revoked_reason = $2
       WHERE user_id = $1 AND revoked_at IS NULL
       RETURNING id`,
      [userId, reason],
    );
    await client.query('COMMIT');
    return {
      revokedSessionIds: revokedRes.rows.map((r) => r.id),
      roleVersion: userRes.rows[0]?.role_version ?? 1,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Nese active_role e nje sesioni nuk ben me pjese ne available_roles te reja pas
 * sinkronizimit me AD, e ul automatikisht te roli me i larte i mbetur (fallbackRole).
 */
export async function clampActiveRolesForUser(
  userId: string,
  allowedRoles: SchoolRole[],
): Promise<number> {
  if (allowedRoles.length === 0) return 0;
  const fallbackRole = allowedRoles[0];
  const { rowCount } = await db.query(
    `UPDATE auth.refresh_sessions
     SET active_role = $2
     WHERE user_id = $1
       AND revoked_at IS NULL
       AND (active_role IS NULL OR NOT (active_role = ANY($3::text[])))`,
    [userId, fallbackRole, allowedRoles],
  );
  return rowCount ?? 0;
}

/**
 * Perditeson active_role VETEM per sesionin aktual (pa prekur pajisjet e tjera).
 */
export async function updateSessionActiveRole(
  userId: string,
  sessionId: string,
  activeRole: SchoolRole,
): Promise<boolean> {
  const { rowCount } = await db.query(
    `UPDATE auth.refresh_sessions
     SET active_role = $3
     WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
    [sessionId, userId, activeRole],
  );
  return (rowCount ?? 0) > 0;
}

export async function createRefreshSession(input: {
  userId: string;
  tokenHash: string;
  deviceInfo: string | null;
  ipAddress: string | null;
  ttlDays: number;
  activeRole?: SchoolRole | null;
  familyId?: string;
}): Promise<RefreshSessionRow> {
  const { rows } = input.familyId
    ? await db.query<RefreshSessionRow>(
        `INSERT INTO auth.refresh_sessions
           (user_id, family_id, token_hash, device_info, ip_address, active_role, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW() + make_interval(days => $7))
         RETURNING *`,
        [
          input.userId,
          input.familyId,
          input.tokenHash,
          input.deviceInfo,
          input.ipAddress,
          input.activeRole ?? null,
          input.ttlDays,
        ],
      )
    : await db.query<RefreshSessionRow>(
        `INSERT INTO auth.refresh_sessions
           (user_id, token_hash, device_info, ip_address, active_role, expires_at)
         VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(days => $6))
         RETURNING *`,
        [
          input.userId,
          input.tokenHash,
          input.deviceInfo,
          input.ipAddress,
          input.activeRole ?? null,
          input.ttlDays,
        ],
      );
  return rows[0];
}

export type RotateResult =
  | { status: 'not_found' }
  | { status: 'expired'; userId: string }
  | { status: 'reused'; userId: string; familyId: string; revokedSessionIds: string[] }
  | { status: 'account_disabled'; userId: string; familyId: string; revokedSessionIds: string[] }
  | {
      status: 'ok';
      user: AuthUserRow;
      newSession: RefreshSessionRow;
      previousSessionId: string;
      previousActiveRole: SchoolRole | null;
    };

export async function rotateRefreshSession(input: {
  oldTokenHash: string;
  newTokenHash: string;
  deviceInfo: string | null;
  ipAddress: string | null;
  ttlDays: number;
}): Promise<RotateResult> {
  const client = await db.connect();
  try {
    await client.query('BEGIN');

    const { rows } = await client.query<RefreshSessionRow>(
      `SELECT * FROM auth.refresh_sessions WHERE token_hash = $1 FOR UPDATE`,
      [input.oldTokenHash],
    );

    if (rows.length === 0) {
      await client.query('ROLLBACK');
      return { status: 'not_found' };
    }

    const current = rows[0];

    // Reuse detection: nese nje token eshte perdorur ose revokuar me pare, revoko gjithe familjen!
    if (current.revoked_at !== null || current.replaced_by_id !== null) {
      const revoked = await client.query<{ id: string }>(
        `UPDATE auth.refresh_sessions
         SET revoked_at = NOW(), revoked_reason = 'reuse_detected'
         WHERE family_id = $1 AND revoked_at IS NULL
         RETURNING id`,
        [current.family_id],
      );
      await client.query('COMMIT');
      return {
        status: 'reused',
        userId: current.user_id,
        familyId: current.family_id,
        revokedSessionIds: Array.from(new Set([current.id, ...revoked.rows.map((r) => r.id)])),
      };
    }

    if (new Date(current.expires_at).getTime() <= Date.now()) {
      await client.query(
        `UPDATE auth.refresh_sessions
         SET revoked_at = NOW(), revoked_reason = 'expired'
         WHERE id = $1`,
        [current.id],
      );
      await client.query('COMMIT');
      return { status: 'expired', userId: current.user_id };
    }

    const userRes = await client.query<AuthUserRow>(
      `SELECT id, ad_object_guid, username, email, full_name, school_role, ad_ou, role_version, is_active, last_ad_sync_at
       FROM auth.users WHERE id = $1`,
      [current.user_id],
    );

    if (userRes.rows.length === 0 || !userRes.rows[0].is_active) {
      const revoked = await client.query<{ id: string }>(
        `UPDATE auth.refresh_sessions
         SET revoked_at = NOW(), revoked_reason = 'account_disabled'
         WHERE family_id = $1 AND revoked_at IS NULL
         RETURNING id`,
        [current.family_id],
      );
      await client.query('COMMIT');
      return {
        status: 'account_disabled',
        userId: current.user_id,
        familyId: current.family_id,
        revokedSessionIds: Array.from(new Set([current.id, ...revoked.rows.map((r) => r.id)])),
      };
    }

    const inserted = await client.query<RefreshSessionRow>(
      `INSERT INTO auth.refresh_sessions
         (user_id, family_id, token_hash, device_info, ip_address, active_role, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, NOW() + make_interval(days => $7))
       RETURNING *`,
      [
        current.user_id,
        current.family_id,
        input.newTokenHash,
        input.deviceInfo ?? current.device_info,
        input.ipAddress ?? current.ip_address,
        current.active_role ?? userRes.rows[0].school_role,
        input.ttlDays,
      ],
    );

    const newSession = inserted.rows[0];
    await client.query(
      `UPDATE auth.refresh_sessions
       SET replaced_by_id = $2, revoked_at = NOW(), revoked_reason = 'rotated'
       WHERE id = $1`,
      [current.id, newSession.id],
    );

    await client.query('COMMIT');
    return {
      status: 'ok',
      user: userRes.rows[0],
      newSession,
      previousSessionId: current.id,
      previousActiveRole: current.active_role,
    };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function revokeSessionById(
  userId: string,
  sessionId: string,
  reason: string,
): Promise<boolean> {
  const { rowCount } = await db.query(
    `UPDATE auth.refresh_sessions
     SET revoked_at = NOW(), revoked_reason = $3
     WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
    [sessionId, userId, reason],
  );
  return (rowCount ?? 0) > 0;
}

export async function revokeAllUserSessions(userId: string, reason: string): Promise<string[]> {
  const { rows } = await db.query<{ id: string }>(
    `UPDATE auth.refresh_sessions
     SET revoked_at = NOW(), revoked_reason = $2
     WHERE user_id = $1 AND revoked_at IS NULL
     RETURNING id`,
    [userId, reason],
  );
  return rows.map((r) => r.id);
}

export async function listActiveSessions(userId: string): Promise<
  Array<{
    id: string;
    device_info: string | null;
    ip_address: string | null;
    created_at: string;
    expires_at: string;
  }>
> {
  const { rows } = await db.query(
    `SELECT id, device_info, ip_address::text AS ip_address, created_at, expires_at
     FROM auth.refresh_sessions
     WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
     ORDER BY created_at DESC`,
    [userId],
  );
  return rows;
}

export async function getUserById(userId: string): Promise<AuthUserRow | null> {
  const { rows } = await db.query<AuthUserRow>(
    `SELECT id, ad_object_guid, username, email, full_name, school_role, ad_ou, role_version, is_active, last_ad_sync_at
     FROM auth.users WHERE id = $1`,
    [userId],
  );
  return rows[0] ?? null;
}

/**
 * Gjen pronarin e nje refresh token (pa e rotuar) per te kontrolluar nese
 * last_ad_sync_at eshte i vjeteruar gjate POST /api/v1/auth/refresh.
 */
export async function getUserByRefreshTokenHash(tokenHash: string): Promise<AuthUserRow | null> {
  const { rows } = await db.query<AuthUserRow>(
    `SELECT u.id, u.ad_object_guid, u.username, u.email, u.full_name, u.school_role, u.ad_ou,
            u.role_version, u.is_active, u.last_ad_sync_at
     FROM auth.refresh_sessions s
     JOIN auth.users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW()
     LIMIT 1`,
    [tokenHash],
  );
  return rows[0] ?? null;
}

/**
 * Kthen vetem perdoruesit qe kane te pakten nje sesion aktiv (per background sync
 * te lehte pa mbingarkuar Active Directory me perdorues joaktive).
 */
export async function listActiveSessionUsers(): Promise<AuthUserRow[]> {
  const { rows } = await db.query<AuthUserRow>(
    `SELECT DISTINCT u.id, u.ad_object_guid, u.username, u.email, u.full_name, u.school_role,
            u.ad_ou, u.role_version, u.is_active, u.last_ad_sync_at
     FROM auth.users u
     JOIN auth.refresh_sessions s ON s.user_id = u.id
     WHERE s.revoked_at IS NULL AND s.expires_at > NOW()`,
  );
  return rows;
}

/**
 * Kthen te gjithe perdoruesit ne auth.users (per sinkronizim te plote nga Admini,
 * perfshire edhe ata qe mund te jene ri-aktivizuar ne Active Directory).
 */
export async function listAllAdUsers(): Promise<AuthUserRow[]> {
  const { rows } = await db.query<AuthUserRow>(
    `SELECT id, ad_object_guid, username, email, full_name, school_role, ad_ou,
            role_version, is_active, last_ad_sync_at
     FROM auth.users
     ORDER BY last_ad_sync_at ASC`,
  );
  return rows;
}

export async function getUsersBatch(ids: string[]): Promise<
  Array<{
    id: string;
    username: string;
    email: string | null;
    full_name: string;
    school_role: SchoolRole;
    ad_ou: string | null;
    is_active: boolean;
  }>
> {
  const { rows } = await db.query(
    `SELECT id, username, email, full_name, school_role, ad_ou, is_active
     FROM auth.users
     WHERE id = ANY($1::uuid[])`,
    [ids],
  );
  return rows;
}

/**
 * Gjen nje perdorues sipas username-it (case-insensitive) per zgjidhjen e brendshme
 * te shtimit manual ne klub (POST /api/v1/clubs/:clubId/members).
 */
export async function getUserByUsername(username: string): Promise<{
  id: string;
  username: string;
  email: string | null;
  full_name: string;
  school_role: SchoolRole;
  ad_ou: string | null;
  is_active: boolean;
} | null> {
  const { rows } = await db.query(
    `SELECT id, username, email, full_name, school_role, ad_ou, is_active
     FROM auth.users
     WHERE LOWER(username) = LOWER($1)
     LIMIT 1`,
    [username.trim()],
  );
  return rows[0] ?? null;
}

/**
 * Kerkon perdorues aktive sipas username-it, emrit te plote ose email-it
 * (deri ne 20 rezultate) per UX-in Search & Select ne frontendC.
 * Karakteret wildcard LIKE (%, _, \) escape-ohen qe te trajtohen si tekst i thjeshte.
 */
export async function searchActiveUsers(
  rawQuery: string,
  limit = 20,
): Promise<
  Array<{
    id: string;
    username: string;
    name: string;
    email: string | null;
    school_role: SchoolRole;
    ad_ou: string | null;
  }>
> {
  const trimmed = rawQuery.trim();
  if (!trimmed) return [];

  const safeLimit = Math.max(1, Math.min(20, Math.floor(limit)));
  const escaped = trimmed.replace(/[\\%_]/g, '\\$&');
  const containsPattern = `%${escaped}%`;
  const prefixPattern = `${escaped}%`;

  const { rows } = await db.query<{
    id: string;
    username: string;
    name: string;
    email: string | null;
    school_role: SchoolRole;
    ad_ou: string | null;
  }>(
    `SELECT id, username, full_name AS name, email, school_role, ad_ou
     FROM auth.users
     WHERE is_active = TRUE
       AND (
         username ILIKE $1 ESCAPE '\\'
         OR full_name ILIKE $1 ESCAPE '\\'
         OR COALESCE(email, '') ILIKE $1 ESCAPE '\\'
       )
     ORDER BY
       CASE
         WHEN username ILIKE $2 ESCAPE '\\' OR full_name ILIKE $2 ESCAPE '\\' THEN 0
         ELSE 1
       END,
       full_name ASC
     LIMIT $3`,
    [containsPattern, prefixPattern, safeLimit],
  );
  return rows;
}

/**
 * Kthen UUID-te e perdoruesve aktive qe kane njerin nga rolet e kerkuara
 * (qofte si school_role kryesor, qofte permes snapshot-it te grupeve AD).
 * Perdoret nga clubC per te njoftuar Shef_Departamenti kur krijohet nje klub.
 */
export async function getUserIdsBySchoolRoles(roles: SchoolRole[]): Promise<string[]> {
  if (roles.length === 0) return [];
  const mappings = await getAdMappings();
  const groupNamesLower = new Set<string>();
  for (const m of mappings) {
    if (!m.is_active || !roles.includes(m.mapped_school_role)) continue;
    groupNamesLower.add(m.ad_group_name.trim().toLowerCase());
    const envName = m.env_var_key ? ENV_GROUP_OVERRIDES[m.env_var_key] : undefined;
    if (envName && envName.trim()) {
      groupNamesLower.add(envName.trim().toLowerCase());
    }
  }

  const groupArray = Array.from(groupNamesLower);
  const { rows } = await db.query<{ id: string }>(
    `SELECT DISTINCT u.id
     FROM auth.users u
     LEFT JOIN auth.user_ad_groups g ON g.user_id = u.id
     WHERE u.is_active = TRUE
       AND (
         u.school_role = ANY($1::text[])
         OR (cardinality($2::text[]) > 0 AND LOWER(g.group_name) = ANY($2::text[]))
       )`,
    [roles, groupArray],
  );
  return rows.map((r) => r.id);
}

export type AuditEventType =
  | 'login_ok'
  | 'login_fail'
  | 'logout'
  | 'logout_all'
  | 'token_refresh'
  | 'token_reuse_detected'
  | 'role_sync'
  | 'ad_mapping_updated'
  | 'role_switch';

export async function writeAuditLog(input: {
  userId?: string | null;
  usernameAttempted: string;
  eventType: AuditEventType;
  ipAddress: string | null;
  userAgent: string | null;
  details?: Record<string, unknown>;
}): Promise<void> {
  try {
    await db.query(
      `INSERT INTO auth.auth_audit_logs
         (user_id, username_attempted, event_type, ip_address, user_agent, details)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
      [
        input.userId ?? null,
        input.usernameAttempted.slice(0, 128),
        input.eventType,
        input.ipAddress,
        input.userAgent ? input.userAgent.slice(0, 512) : null,
        JSON.stringify(input.details ?? {}),
      ],
    );
  } catch {
    // Nuk bllokojme rrjedhen kryesore nese audit shkrimi ka gabim tranzient
  }
}

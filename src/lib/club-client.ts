import { env } from '../config/env.js';
import { getCachedUserClubs, setCachedUserClubs } from './redis-auth.js';

/**
 * Kontrata e kthyer nga clubC: GET /internal/users/:userId/active-clubs
 * (perfshin vetem klubet e vitit shkollor aktiv bashke me rolin e anetarit).
 */
export interface ActiveClubSummary {
  id: string;
  slug: string;
  name: string;
  category: string;
  club_status: 'draft' | 'pending_approval' | 'active' | 'rejected' | 'archived';
  member_role: 'primary_teacher' | 'mentor' | 'coordinator' | 'student';
  joined_at: string;
  academic_year_id: string;
  academic_year_code: string;
}

export interface ActiveClubsResult {
  clubs: ActiveClubSummary[];
  unavailable: boolean;
}

export interface UserSearchPrivilegeResult {
  isCoordinator: boolean;
  isProjectLeader: boolean;
  unavailable: boolean;
}

/**
 * Verifikon strukturen e rekordeve nga cache Redis DB 2 qe hyrjet e vjetra
 * (nga endpoint-i i meparshem /api/v1/clubs?mine=true) te mos kthehen si te vlefshme.
 */
function isValidActiveClubList(value: unknown[]): value is ActiveClubSummary[] {
  return value.every((item) => {
    if (typeof item !== 'object' || item === null) return false;
    const rec = item as Record<string, unknown>;
    return (
      typeof rec.id === 'string' &&
      typeof rec.club_status === 'string' &&
      typeof rec.member_role === 'string' &&
      typeof rec.academic_year_id === 'string'
    );
  });
}

/**
 * Lexon klubet aktive te perdoruesit nga endpoint-i i brendshem i clubC
 * (GET /internal/users/:userId/active-clubs) me cache 60s ne Redis DB 2.
 * Nese clubC nuk pergjigjet, degradon ne menyre te qete duke kthyer liste boshe
 * me unavailable=true qe /api/v1/auth/me te mbetet funksional.
 */
export async function fetchActiveClubsForUser(
  userId: string,
): Promise<ActiveClubsResult> {
  // 1. Kontrollo fillimisht cache-in ne Redis DB 2 (invalidohet nga clubC ne cdo ndryshim)
  const cached = await getCachedUserClubs(userId);
  if (cached !== null && isValidActiveClubList(cached)) {
    return { clubs: cached, unavailable: false };
  }

  // 2. Pergatit kerkesen e brendshme me timeout dhe token sherbim-me-sherbim
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), env.INTERNAL_FETCH_TIMEOUT_MS);

  try {
    const response = await fetch(
      `${env.CLUBC_INTERNAL_URL}/internal/users/${encodeURIComponent(userId)}/active-clubs`,
      {
        method: 'GET',
        headers: {
          'X-Internal-Service-Token': env.INTERNAL_SERVICE_TOKEN,
          Accept: 'application/json',
        },
        signal: controller.signal,
      },
    );

    if (!response.ok) {
      return { clubs: [], unavailable: true };
    }

    // 3. Lexo listen e klubeve aktive dhe ruaje ne cache per 60 sekonda
    const body = (await response.json()) as { clubs?: ActiveClubSummary[] };
    const clubs = Array.isArray(body.clubs) ? body.clubs : [];
    await setCachedUserClubs(userId, clubs, 60);
    return { clubs, unavailable: false };
  } catch {
    return { clubs: [], unavailable: true };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Verifikon te clubC nese nje nxenes ka rol aktiv Koordinator_Klubi ose
 * Leader_Projekti (per te lejuar qasje te kufizuar te GET /api/v1/auth/users/search).
 * Fail-closed: nese clubC nuk pergjigjet, kthen unavailable=true.
 */
export async function fetchUserSearchPrivilege(
  userId: string,
): Promise<UserSearchPrivilegeResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), env.INTERNAL_FETCH_TIMEOUT_MS);

  try {
    const response = await fetch(
      `${env.CLUBC_INTERNAL_URL}/internal/users/${encodeURIComponent(userId)}/search-privilege`,
      {
        method: 'GET',
        headers: {
          'X-Internal-Service-Token': env.INTERNAL_SERVICE_TOKEN,
          Accept: 'application/json',
        },
        signal: controller.signal,
      },
    );

    if (!response.ok) {
      return { isCoordinator: false, isProjectLeader: false, unavailable: true };
    }

    const body = (await response.json()) as {
      is_coordinator?: boolean;
      is_project_leader?: boolean;
    };
    return {
      isCoordinator: body.is_coordinator === true,
      isProjectLeader: body.is_project_leader === true,
      unavailable: false,
    };
  } catch {
    return { isCoordinator: false, isProjectLeader: false, unavailable: true };
  } finally {
    clearTimeout(timer);
  }
}

import { Client, InvalidCredentialsError, type Entry } from 'ldapts';
import { env } from '../config/env.js';
import { formatAdObjectGuid, uuidToAdObjectGuidFilter } from './crypto.js';
import { AppError } from './errors.js';

export interface AdGroupInfo {
  name: string;
  dn: string;
}

export interface AdUserProfile {
  objectGuid: string;
  username: string;
  email: string | null;
  fullName: string;
  distinguishedName: string;
  adOu: string | null;
  groups: AdGroupInfo[];
  usedFallback: boolean;
}

/**
 * Escaping i rreptë sipas RFC 4515 për të parandaluar LDAP injection.
 */
export function escapeLdapFilter(value: string): string {
  return value.replace(/[\\*()\0]/g, (char) => {
    const code = char.charCodeAt(0).toString(16).padStart(2, '0');
    return `\\${code}`;
  });
}

/**
 * Normalizon emrin e përdoruesit nga formatet DOMAIN\user ose user@domain.local
 */
export function normalizeUsername(input: string): string {
  let cleaned = input.trim();
  if (cleaned.includes('\\')) {
    cleaned = cleaned.split('\\').pop() ?? '';
  }
  if (cleaned.includes('@')) {
    cleaned = cleaned.split('@')[0] ?? '';
  }
  cleaned = cleaned.trim();
  if (!cleaned || /[*()\0/\\]/.test(cleaned)) {
    throw new AppError(400, 'INVALID_USERNAME', 'Username contains disallowed characters.');
  }
  return cleaned;
}

function asString(value: unknown): string | null {
  if (typeof value === 'string') return value.trim() || null;
  if (Array.isArray(value) && typeof value[0] === 'string') return value[0].trim() || null;
  return null;
}

function asStringArray(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  return [];
}

/**
 * Ndan nje DN duke respektuar presjet e escape-uara (\,).
 */
function splitDn(dn: string): string[] {
  return dn
    .split(/(?<!\\),/)
    .map((part) => part.trim())
    .filter(Boolean);
}

export function extractCnFromDn(dn: string): string {
  const first = splitDn(dn)[0] ?? dn;
  if (first.toUpperCase().startsWith('CN=')) {
    return first.slice(3).replace(/\\([,=+<>#;\\"])/g, '$1').trim();
  }
  return first;
}

/**
 * Nxjerr OU-në më specifike (p.sh. Klasa-11A) nga distinguishedName i përdoruesit.
 */
export function extractOuFromDn(dn: string): string | null {
  const parts = splitDn(dn);
  const ous = parts
    .filter((p) => p.toUpperCase().startsWith('OU='))
    .map((p) => p.slice(3).replace(/\\([,=+<>#;\\"])/g, '$1').trim())
    .filter(Boolean);

  if (ous.length === 0) return null;
  const specific = ous.find((ou) => !['users', 'accounts', 'people'].includes(ou.toLowerCase()));
  return specific ?? ous[0];
}

function buildLdapClient(url: string): Client {
  return new Client({
    url,
    timeout: 5_000,
    connectTimeout: 5_000,
    ...(url.startsWith('ldaps://')
      ? { tlsOptions: { rejectUnauthorized: env.AD_TLS_REJECT_UNAUTHORIZED } }
      : {}),
  });
}

function isTransportError(err: unknown): boolean {
  if (err instanceof InvalidCredentialsError) return false;
  if (!(err instanceof Error)) return true;
  const code = (err as { code?: string }).code ?? '';
  if (['ECONNREFUSED', 'ETIMEDOUT', 'ENOTFOUND', 'EHOSTUNREACH', 'ECONNRESET', 'EAI_AGAIN'].includes(code)) {
    return true;
  }
  return /TLS|CERT|SSL|connect|timeout|socket/i.test(err.message);
}

async function fetchRecursiveGroups(client: Client, userDn: string): Promise<string[]> {
  try {
    const escapedDn = escapeLdapFilter(userDn);
    const { searchEntries } = await client.search(env.AD_BASE_DN, {
      scope: 'sub',
      filter: `(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=${escapedDn}))`,
      attributes: ['distinguishedName', 'cn'],
    });
    return searchEntries
      .map((entry) => asString(entry.dn) ?? asString(entry.distinguishedName))
      .filter((dn): dn is string => Boolean(dn));
  } catch {
    // Fallback graceful ne memberOf direkt nese serveri nuk suporton matching rule in chain
    return [];
  }
}

async function performAdAuthOnUrl(
  url: string,
  username: string,
  password: string,
  usedFallback: boolean,
): Promise<AdUserProfile> {
  if (!env.AD_BIND_DN || !env.AD_BIND_PASSWORD) {
    throw new AppError(503, 'AD_NOT_CONFIGURED', 'AD service account credentials are not configured.');
  }

  const serviceClient = buildLdapClient(url);
  let userEntry: Entry | undefined;
  let recursiveGroupDns: string[] = [];

  try {
    // Bind 1: llogaria e shërbimit (least privilege) për kërkim
    await serviceClient.bind(env.AD_BIND_DN, env.AD_BIND_PASSWORD);

    const escapedUsername = escapeLdapFilter(username);
    const { searchEntries } = await serviceClient.search(env.AD_BASE_DN, {
      scope: 'sub',
      filter: `(&(objectClass=user)(objectCategory=person)(sAMAccountName=${escapedUsername}))`,
      attributes: [
        'objectGUID',
        'sAMAccountName',
        'mail',
        'userPrincipalName',
        'displayName',
        'cn',
        'distinguishedName',
        'memberOf',
        'userAccountControl',
      ],
      explicitBufferAttributes: ['objectGUID'],
      sizeLimit: 2,
    });

    if (searchEntries.length === 0) {
      throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid username or password.');
    }

    userEntry = searchEntries[0];
    const userDn = asString(userEntry.distinguishedName) ?? asString(userEntry.dn);
    if (!userDn) {
      throw new AppError(502, 'AD_MISSING_DN', 'Active Directory entry is missing distinguishedName.');
    }

    const uacRaw = asString(userEntry.userAccountControl);
    if (uacRaw !== null && (Number(uacRaw) & 0x0002) !== 0) {
      throw new AppError(403, 'ACCOUNT_DISABLED', 'Your Active Directory account is disabled.');
    }

    recursiveGroupDns = await fetchRecursiveGroups(serviceClient, userDn);
  } finally {
    await serviceClient.unbind().catch(() => undefined);
  }

  if (!userEntry) {
    throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid username or password.');
  }
  const userDn = asString(userEntry.distinguishedName) ?? asString(userEntry.dn);
  if (!userDn) {
    throw new AppError(502, 'AD_MISSING_DN', 'Active Directory entry is missing distinguishedName.');
  }

  // Bind 2: verifikimi i fjalëkalimit të përdoruesit në lidhje të veçantë
  const userClient = buildLdapClient(url);
  try {
    await userClient.bind(userDn, password);
  } catch (err) {
    if (err instanceof InvalidCredentialsError || !isTransportError(err)) {
      throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid username or password.');
    }
    throw err;
  } finally {
    await userClient.unbind().catch(() => undefined);
  }

  const directGroupDns = asStringArray(userEntry.memberOf);
  const allGroupDns = Array.from(new Set([...directGroupDns, ...recursiveGroupDns]));

  const samAccountName = asString(userEntry.sAMAccountName) ?? username;
  const rawEmail = asString(userEntry.mail) ?? asString(userEntry.userPrincipalName);
  const email = rawEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) ? rawEmail : null;
  const fullName = asString(userEntry.displayName) ?? asString(userEntry.cn) ?? samAccountName;

  return {
    objectGuid: formatAdObjectGuid(userEntry.objectGUID),
    username: samAccountName,
    email,
    fullName,
    distinguishedName: userDn,
    adOu: extractOuFromDn(userDn),
    groups: allGroupDns.map((dn) => ({ name: extractCnFromDn(dn), dn })),
    usedFallback,
  };
}

export type AdLookupResult =
  | { status: 'found'; profile: AdUserProfile; isDisabled: boolean }
  | { status: 'not_found'; usedFallback: boolean };

const AD_USER_ATTRIBUTES = [
  'objectGUID',
  'sAMAccountName',
  'mail',
  'userPrincipalName',
  'displayName',
  'cn',
  'distinguishedName',
  'memberOf',
  'userAccountControl',
];

function mapEntryToProfile(
  userEntry: Entry,
  userDn: string,
  recursiveGroupDns: string[],
  fallbackUsername: string,
  usedFallback: boolean,
): AdUserProfile {
  const directGroupDns = asStringArray(userEntry.memberOf);
  const allGroupDns = Array.from(new Set([...directGroupDns, ...recursiveGroupDns]));

  const samAccountName = asString(userEntry.sAMAccountName) ?? fallbackUsername;
  const rawEmail = asString(userEntry.mail) ?? asString(userEntry.userPrincipalName);
  const email = rawEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) ? rawEmail : null;
  const fullName = asString(userEntry.displayName) ?? asString(userEntry.cn) ?? samAccountName;

  return {
    objectGuid: formatAdObjectGuid(userEntry.objectGUID),
    username: samAccountName,
    email,
    fullName,
    distinguishedName: userDn,
    adOu: extractOuFromDn(userDn),
    groups: allGroupDns.map((dn) => ({ name: extractCnFromDn(dn), dn })),
    usedFallback,
  };
}

/**
 * Lexon profilin dhe grupet (perfshire nested) e nje perdoruesi ne AD duke perdorur
 * VETEM Bind 1 me llogarine e sherbimit (AD_BIND_DN), pa kerkuar fjalekalimin.
 * Kerkon fillimisht sipas objectGUID (i pandryshueshem) dhe me pas fallback sipas sAMAccountName.
 */
async function performServiceLookupOnUrl(
  url: string,
  identifier: { objectGuid?: string; username?: string },
  usedFallback: boolean,
): Promise<AdLookupResult> {
  if (!env.AD_BIND_DN || !env.AD_BIND_PASSWORD) {
    throw new AppError(503, 'AD_NOT_CONFIGURED', 'AD service account credentials are not configured.');
  }

  const serviceClient = buildLdapClient(url);
  try {
    await serviceClient.bind(env.AD_BIND_DN, env.AD_BIND_PASSWORD);

    let searchEntries: Entry[] = [];

    // 1. Kerko sipas ad_object_guid (rezistent ndaj ndryshimit te username-it ne AD)
    if (identifier.objectGuid) {
      const guidFilter = uuidToAdObjectGuidFilter(identifier.objectGuid);
      if (guidFilter) {
        const res = await serviceClient.search(env.AD_BASE_DN, {
          scope: 'sub',
          filter: `(&(objectClass=user)(objectCategory=person)(objectGUID=${guidFilter}))`,
          attributes: AD_USER_ATTRIBUTES,
          explicitBufferAttributes: ['objectGUID'],
          sizeLimit: 2,
        });
        searchEntries = res.searchEntries;
      }
    }

    // 2. Fallback sipas sAMAccountName nese objectGUID mungon ose nuk u gjet
    if (searchEntries.length === 0 && identifier.username) {
      const escapedUsername = escapeLdapFilter(normalizeUsername(identifier.username));
      const res = await serviceClient.search(env.AD_BASE_DN, {
        scope: 'sub',
        filter: `(&(objectClass=user)(objectCategory=person)(sAMAccountName=${escapedUsername}))`,
        attributes: AD_USER_ATTRIBUTES,
        explicitBufferAttributes: ['objectGUID'],
        sizeLimit: 2,
      });
      searchEntries = res.searchEntries;
    }

    if (searchEntries.length === 0) {
      return { status: 'not_found', usedFallback };
    }

    const userEntry = searchEntries[0];
    const userDn = asString(userEntry.distinguishedName) ?? asString(userEntry.dn);
    if (!userDn) {
      throw new AppError(502, 'AD_MISSING_DN', 'Active Directory entry is missing distinguishedName.');
    }

    const uacRaw = asString(userEntry.userAccountControl);
    const isDisabled = uacRaw !== null && (Number(uacRaw) & 0x0002) !== 0;
    const recursiveGroupDns = await fetchRecursiveGroups(serviceClient, userDn);

    return {
      status: 'found',
      profile: mapEntryToProfile(
        userEntry,
        userDn,
        recursiveGroupDns,
        identifier.username ?? '',
        usedFallback,
      ),
      isDisabled,
    };
  } finally {
    await serviceClient.unbind().catch(() => undefined);
  }
}

export async function fetchAdUserProfileByServiceAccount(identifier: {
  objectGuid?: string;
  username?: string;
}): Promise<AdLookupResult> {
  try {
    return await performServiceLookupOnUrl(env.AD_URL, identifier, false);
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }
    if (env.AD_ALLOW_INSECURE_FALLBACK && env.AD_FALLBACK_URL && isTransportError(err)) {
      return await performServiceLookupOnUrl(env.AD_FALLBACK_URL, identifier, true);
    }
    throw new AppError(503, 'AD_UNAVAILABLE', 'Unable to connect to Active Directory.');
  }
}

export async function authenticateAgainstAd(
  rawUsername: string,
  password: string,
): Promise<AdUserProfile> {
  const username = normalizeUsername(rawUsername);
  if (!password || password.length === 0) {
    throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid username or password.');
  }

  try {
    return await performAdAuthOnUrl(env.AD_URL, username, password, false);
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }
    if (env.AD_ALLOW_INSECURE_FALLBACK && env.AD_FALLBACK_URL && isTransportError(err)) {
      return await performAdAuthOnUrl(env.AD_FALLBACK_URL, username, password, true);
    }
    throw new AppError(503, 'AD_UNAVAILABLE', 'Unable to connect to Active Directory.');
  }
}

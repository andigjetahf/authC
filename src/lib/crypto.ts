import crypto from 'node:crypto';
import { exportJWK, importPKCS8, importSPKI, jwtVerify, SignJWT, type JWK, type KeyLike } from 'jose';
import { env } from '../config/env.js';
import { AppError } from './errors.js';
import type { JwtClaims, SchoolRole } from '../schemas/common.js';

export type SupportedJwtAlg = 'EdDSA' | 'RS256';

interface CachedKeys {
  alg: SupportedJwtAlg;
  kid: string;
  publicKey: KeyLike;
  privateKey: KeyLike | null;
  jwks: { keys: JWK[] };
}

let cachedKeys: CachedKeys | null = null;

function normalizePem(raw: string): string {
  return raw.replace(/\\n/g, '\n').trim();
}

export function detectJwtAlgorithm(publicKeyPem: string): SupportedJwtAlg {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  if (keyObj.asymmetricKeyType === 'ed25519') {
    return 'EdDSA';
  }
  if (keyObj.asymmetricKeyType === 'rsa') {
    return 'RS256';
  }
  throw new Error(`Unsupported JWT public key type: ${keyObj.asymmetricKeyType ?? 'unknown'}`);
}

export async function getSigningKeys(): Promise<CachedKeys> {
  if (cachedKeys) {
    return cachedKeys;
  }

  const publicPem = normalizePem(env.JWT_PUBLIC_KEY_PEM);
  if (!publicPem) {
    throw new AppError(503, 'AUTH_KEYS_NOT_CONFIGURED', 'JWT_PUBLIC_KEY_PEM is not configured in authC.');
  }

  const alg = detectJwtAlgorithm(publicPem);
  const publicKey = await importSPKI(publicPem, alg);

  const privatePem = normalizePem(env.JWT_PRIVATE_KEY_PEM);
  let privateKey: KeyLike | null = null;
  if (privatePem) {
    const privObj = crypto.createPrivateKey(privatePem);
    const pubObj = crypto.createPublicKey(publicPem);
    if (privObj.asymmetricKeyType !== pubObj.asymmetricKeyType) {
      throw new AppError(500, 'AUTH_KEY_MISMATCH', 'JWT private and public key types do not match.');
    }
    privateKey = await importPKCS8(privatePem, alg);
  }

  const jwk = await exportJWK(publicKey);
  cachedKeys = {
    alg,
    kid: env.JWT_KEY_ID,
    publicKey,
    privateKey,
    jwks: {
      keys: [{ ...jwk, kid: env.JWT_KEY_ID, use: 'sig', alg }],
    },
  };
  return cachedKeys;
}

export async function signAccessToken(input: {
  userId: string;
  sessionId: string;
  username: string;
  name: string;
  email: string | null;
  schoolRole: SchoolRole;
  adOu: string | null;
  roleVersion: number;
}): Promise<{ token: string; jti: string; exp: number }> {
  const keys = await getSigningKeys();
  if (!keys.privateKey) {
    throw new AppError(503, 'AUTH_KEYS_NOT_CONFIGURED', 'JWT_PRIVATE_KEY_PEM is not configured in authC.');
  }

  const now = Math.floor(Date.now() / 1000);
  const exp = now + env.JWT_ACCESS_TTL_SECONDS;
  const jti = crypto.randomUUID();

  const token = await new SignJWT({
    username: input.username,
    name: input.name,
    email: input.email,
    school_role: input.schoolRole,
    ad_ou: input.adOu,
    ver: input.roleVersion,
    sid: input.sessionId,
  })
    .setProtectedHeader({ alg: keys.alg, kid: keys.kid, typ: 'JWT' })
    .setIssuer(env.JWT_ISSUER)
    .setAudience(env.JWT_AUDIENCE)
    .setSubject(input.userId)
    .setJti(jti)
    .setIssuedAt(now)
    .setNotBefore(now)
    .setExpirationTime(exp)
    .sign(keys.privateKey);

  return { token, jti, exp };
}

export async function verifyAccessToken(token: string): Promise<JwtClaims> {
  const keys = await getSigningKeys();
  const { payload } = await jwtVerify(token, keys.publicKey, {
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE,
    algorithms: [keys.alg],
  });

  return {
    iss: String(payload.iss),
    aud: String(payload.aud),
    sub: String(payload.sub),
    jti: String(payload.jti),
    sid: String(payload.sid),
    iat: Number(payload.iat),
    nbf: Number(payload.nbf),
    exp: Number(payload.exp),
    username: String(payload.username),
    name: String(payload.name),
    email: payload.email ? String(payload.email) : null,
    school_role: payload.school_role as SchoolRole,
    ad_ou: payload.ad_ou ? String(payload.ad_ou) : null,
    ver: Number(payload.ver ?? 1),
  };
}

export async function getJwksPayload(): Promise<{ keys: JWK[] }> {
  const keys = await getSigningKeys();
  return keys.jwks;
}

export function generateRefreshToken(): string {
  return crypto.randomBytes(48).toString('base64url');
}

export function hashRefreshToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Konverton objectGUID binar (16 bytes, formati mixed-endian i Microsoft AD)
 * ne UUID standard RFC 4122 (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).
 */
export function formatAdObjectGuid(raw: unknown): string {
  if (typeof raw === 'string') {
    const trimmed = raw.trim().replace(/[{}]/g, '').toLowerCase();
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(trimmed)) {
      return trimmed;
    }
    throw new AppError(502, 'AD_INVALID_GUID', 'Active Directory returned an invalid objectGUID string.');
  }

  if (Buffer.isBuffer(raw) || raw instanceof Uint8Array) {
    const buf = Buffer.from(raw);
    if (buf.length !== 16) {
      throw new AppError(502, 'AD_INVALID_GUID', `Expected 16-byte objectGUID, received ${buf.length} bytes.`);
    }
    const p1 = buf.subarray(0, 4).reverse().toString('hex');
    const p2 = buf.subarray(4, 6).reverse().toString('hex');
    const p3 = buf.subarray(6, 8).reverse().toString('hex');
    const p4 = buf.subarray(8, 10).toString('hex');
    const p5 = buf.subarray(10, 16).toString('hex');
    return `${p1}-${p2}-${p3}-${p4}-${p5}`;
  }

  throw new AppError(502, 'AD_MISSING_GUID', 'Active Directory user entry is missing objectGUID.');
}

/**
 * Konverton UUID standard RFC 4122 mbrapsht ne formatin binar mixed-endian
 * te escapuar per filter LDAP (objectGUID=...) ne Active Directory.
 */
export function uuidToAdObjectGuidFilter(uuid: string): string | null {
  const cleaned = uuid.trim().replace(/[{}]/g, '').toLowerCase();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(cleaned)) {
    return null;
  }
  const [p1, p2, p3, p4, p5] = cleaned.split('-');
  const b1 = Buffer.from(p1, 'hex').reverse();
  const b2 = Buffer.from(p2, 'hex').reverse();
  const b3 = Buffer.from(p3, 'hex').reverse();
  const b4 = Buffer.from(p4, 'hex');
  const b5 = Buffer.from(p5, 'hex');
  const full = Buffer.concat([b1, b2, b3, b4, b5]);

  return Array.from(full)
    .map((byte) => `\\${byte.toString(16).padStart(2, '0')}`)
    .join('');
}

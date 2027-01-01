import { z } from 'zod';

// Rolet zyrtare globale te shkolles (sinkronizuar me Active Directory dhe dbC 007)
export const SchoolRoleSchema = z.enum([
  'Admin',
  'Drejtoria',
  'Zyra_Mesimore',
  'Shef_Departamenti',
  'Mesues',
  'Nxenes',
]);
export type SchoolRole = z.infer<typeof SchoolRoleSchema>;

export const ErrorEnvelopeSchema = z.object({
  code: z.string(),
  message: z.string(),
  details: z.unknown().optional(),
  trace_id: z.string(),
});

export type ErrorEnvelope = z.infer<typeof ErrorEnvelopeSchema>;

export const JwtClaimsSchema = z.object({
  iss: z.string(),
  aud: z.string(),
  sub: z.string().uuid(),
  jti: z.string().uuid(),
  sid: z.string().uuid(),
  iat: z.number().int(),
  nbf: z.number().int(),
  exp: z.number().int(),
  username: z.string(),
  name: z.string(),
  email: z.string().email().nullable(),
  school_role: SchoolRoleSchema,
  ad_ou: z.string().nullable(),
  ver: z.number().int().positive(),
});

export type JwtClaims = z.infer<typeof JwtClaimsSchema>;

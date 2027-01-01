import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('production'),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().positive().default(4001),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
  CORS_ORIGIN: z.string().default('https://klubet.harryfultz.local'),
  ENABLE_SWAGGER: z
    .string()
    .default('true')
    .transform((v) => v === 'true'),

  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().min(1),

  AD_URL: z.string().default('ldaps://ad.harryfultz.local:636'),
  AD_FALLBACK_URL: z.string().default('ldap://ad.harryfultz.local:389'),
  AD_ALLOW_INSECURE_FALLBACK: z
    .string()
    .default('false')
    .transform((v) => v === 'true'),
  AD_TLS_REJECT_UNAUTHORIZED: z
    .string()
    .default('true')
    .transform((v) => v === 'true'),
  AD_BASE_DN: z.string().default('DC=harryfultz,DC=local'),
  AD_BIND_DN: z.string().default('CN=svc_klubet,OU=ServiceAccounts,DC=harryfultz,DC=local'),
  AD_BIND_PASSWORD: z.string().default(''),

  AD_GROUP_ADMINS: z.string().default('IT_Admins'),
  AD_GROUP_DREJTORIA: z.string().default('Drejtoria'),
  AD_GROUP_ZYRA_MESIMORE: z.string().default('Zyra_Mesimore'),
  AD_GROUP_SHEFA_DEPARTAMENTI: z.string().default('Shefa_Departamenti'),
  AD_GROUP_MESUESIT: z.string().default('Mesuesit'),
  AD_GROUP_NXENESIT: z.string().default('Nxenesit'),
  // Intervali i sinkronizimit automatik ne background me AD (sekonda; 0 e caktivizon)
  AD_SYNC_INTERVAL_SECONDS: z.coerce.number().int().min(0).default(300),
  // Pragu i vjetersise se last_ad_sync_at per verifikim te detyrueshem gjate /refresh
  AD_SYNC_STALE_SECONDS: z.coerce.number().int().positive().default(300),

  JWT_ISSUER: z.string().default('https://klubet.harryfultz.local/auth'),
  JWT_AUDIENCE: z.string().default('school-clubs-platform'),
  JWT_ACCESS_TTL_SECONDS: z.coerce.number().int().positive().default(900),
  JWT_REFRESH_TTL_DAYS: z.coerce.number().int().positive().default(7),
  JWT_KEY_ID: z.string().default('klubet-key-1'),
  JWT_PRIVATE_KEY_PEM: z.string().default(''),
  JWT_PUBLIC_KEY_PEM: z.string().default(''),
  COOKIE_SECURE: z
    .string()
    .default('true')
    .transform((v) => v === 'true'),
  COOKIE_DOMAIN: z.string().optional(),

  CLUBC_INTERNAL_URL: z.string().url().default('http://192.168.200.45:4003'),
  INTERNAL_FETCH_TIMEOUT_MS: z.coerce.number().int().positive().default(3000),
  LOGIN_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(10),
  // Kufiri per IP i rritur ne 240 tentativa te deshtuara / 15 min per 2-3 laboratore NAT
  LOGIN_IP_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(240),
  LOGIN_RATE_LIMIT_WINDOW_SECONDS: z.coerce.number().int().positive().default(900),

  INTERNAL_SERVICE_TOKEN: z.string().min(16),
});

export type Env = z.infer<typeof envSchema>;
export const env: Env = envSchema.parse(process.env);

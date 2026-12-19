import { validateTwoFactorSecret } from './src/lib/security/two-factor-config.mjs';

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  images: {
    remotePatterns: [{ protocol: 'https', hostname: '**.supabase.co' }],
  },
  // Turbopack (padrao no Next.js 16). Equivale ao antigo resolve.fallback do Webpack
  // ({ fs: false, net: false, tls: false }): no bundle do navegador, esses modulos de Node
  // viram um modulo vazio.
  turbopack: {
    resolveAlias: {
      fs: { browser: './src/lib/empty-module.ts' },
      net: { browser: './src/lib/empty-module.ts' },
      tls: { browser: './src/lib/empty-module.ts' },
    },
  },
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          {
            key: 'X-DNS-Prefetch-Control',
            value: 'on',
          },
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=63072000; includeSubDomains; preload',
          },
          {
            key: 'X-Frame-Options',
            value: 'DENY',
          },
          {
            key: 'X-Content-Type-Options',
            value: 'nosniff',
          },
          {
            key: 'Referrer-Policy',
            value: 'origin-when-cross-origin',
          },
          {
            key: 'Permissions-Policy',
            value: 'camera=(), microphone=(), geolocation=()',
          },
        ],
      },
    ];
  },
};

/**
 * Impede publicar em produção uma versão sem 2FA configurado.
 * Só roda no build de produção da Vercel (VERCEL_ENV === 'production'); desenvolvimento local,
 * previews e builds locais não exigem a configuração de produção. O runtime também falha fechado
 * (ver src/lib/security/session.ts). Nunca imprime o valor do segredo.
 */
export default function config(phase) {
  if (phase === 'phase-production-build' && process.env.VERCEL_ENV === 'production') {
    const result = validateTwoFactorSecret(process.env.ADMIN_2FA_SECRET);
    if (!result.valid) {
      throw new Error(
        `[Segurança] Build de produção bloqueado: ADMIN_2FA_SECRET inválido (${result.reason}). ` +
          'Configure um segredo TOTP Base32 válido na Vercel (Production) antes de publicar.'
      );
    }
  }
  return nextConfig;
}

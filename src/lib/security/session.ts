import crypto from 'crypto';
import { validateTwoFactorSecret } from './two-factor-config.mjs';

const SESSION_COOKIE_NAME = 'lava_admin_session';
/** Segredo obrigatório: sem valor padrão. Lido sob demanda para não quebrar o build. */
function getSessionSecret(): string {
  const secret = process.env.ADMIN_SESSION_SECRET;
  if (!secret || secret.length < 32) {
    console.error('[Segurança] ADMIN_SESSION_SECRET ausente ou com menos de 32 caracteres.');
    throw new Error('Configuração de segurança ausente.');
  }
  return secret;
}

export interface SessionData {
  authenticated: boolean;
  authenticatedAt: number;
  is2FAVerified: boolean;
  /**
   * Somente desenvolvimento local sem ADMIN_2FA_SECRET. Nunca é aceito em produção
   * (NODE_ENV === 'production') e nunca é emitido lá.
   */
  is2FADevBypass?: boolean;
}

function isProduction(): boolean {
  return process.env.NODE_ENV === 'production';
}

export type TwoFactorConfig =
  | { status: 'enabled'; secret: string }
  | { status: 'disabled' } // somente fora de produção e sem ADMIN_2FA_SECRET
  | { status: 'misconfigured'; reason: string };

/**
 * Resolve a configuração de 2FA.
 * - Produção: ADMIN_2FA_SECRET é obrigatório e precisa ser válido; caso contrário, 'misconfigured'.
 * - Desenvolvimento: sem a variável o 2FA fica 'disabled'; se ela existir, precisa ser válida.
 */
export function resolveTwoFactorConfig(): TwoFactorConfig {
  const raw = process.env.ADMIN_2FA_SECRET;
  const result = validateTwoFactorSecret(raw);

  if (result.valid) return { status: 'enabled', secret: raw as string };
  if (!isProduction() && result.reason === 'ausente') return { status: 'disabled' };
  return { status: 'misconfigured', reason: result.reason };
}

/**
 * Cria um token de sessão assinado com HMAC
 */
export function createSessionToken(data: SessionData): string {
  const jsonStr = JSON.stringify(data);
  const base64Str = Buffer.from(jsonStr).toString('base64url');
  const signature = crypto.createHmac('sha256', getSessionSecret()).update(base64Str).digest('base64url');
  return `${base64Str}.${signature}`;
}

/**
 * Valida o token de sessão assinado
 */
export function verifySessionToken(token: string | undefined | null): SessionData | null {
  if (!token || !token.includes('.')) return null;

  const [base64Str, signature] = token.split('.');
  let expectedSig: string;
  try {
    expectedSig = crypto.createHmac('sha256', getSessionSecret()).update(base64Str).digest('base64url');
  } catch {
    return null; // sem segredo configurado, nenhuma sessão é válida
  }

  if (signature !== expectedSig) {
    return null;
  }

  try {
    const jsonStr = Buffer.from(base64Str, 'base64url').toString('utf8');
    const data: SessionData = JSON.parse(jsonStr);

    // 2FA obrigatório: sessão sem is2FAVerified === true é inválida.
    // O bypass de desenvolvimento só é aceito fora de produção.
    const twoFactorOk =
      data.is2FAVerified === true || (!isProduction() && data.is2FADevBypass === true);
    if (!twoFactorOk) {
      return null;
    }
    
    // Expira em 24 horas
    const now = Date.now();
    if (now - data.authenticatedAt > 24 * 60 * 60 * 1000) {
      return null;
    }
    
    return data;
  } catch {
    return null;
  }
}

/**
 * Utilitário padrão RFC 4648/6238 para validação de 2FA TOTP (Google Authenticator / Authy).
 * Falha fechado: segredo ausente/inválido ou código fora do formato de 6 dígitos => false.
 */
export function verify2FACode(userInputCode: unknown, secret?: string): boolean {
  if (typeof userInputCode !== 'string') return false;
  const sanitized = userInputCode.trim();
  if (!/^\d{6}$/.test(sanitized)) return false;

  const parsed = validateTwoFactorSecret(secret);
  if (!parsed.valid) return false;

  const keyBuffer = parsed.key;
  const currentEpoch = Math.floor(Date.now() / 1000 / 30);
  const provided = Buffer.from(sanitized);
  let matched = false;

  for (let delta = -1; delta <= 1; delta++) {
    const epoch = currentEpoch + delta;
    const hmac = crypto.createHmac('sha1', keyBuffer);
    const timeBuffer = Buffer.alloc(8);
    timeBuffer.writeUInt32BE(epoch, 4);
    hmac.update(timeBuffer);
    const hash = hmac.digest();
    const offset = hash[hash.length - 1] & 0xf;
    const binary = ((hash[offset] & 0x7f) << 24) |
      ((hash[offset + 1] & 0xff) << 16) |
      ((hash[offset + 2] & 0xff) << 8) |
      (hash[offset + 3] & 0xff);
    const otp = (binary % 1000000).toString().padStart(6, '0');
    // Comparação em tempo constante; percorre todas as janelas sem sair cedo.
    if (crypto.timingSafeEqual(provided, Buffer.from(otp))) matched = true;
  }

  return matched;
}

export { SESSION_COOKIE_NAME };

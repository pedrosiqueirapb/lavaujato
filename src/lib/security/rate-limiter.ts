import 'server-only';
import crypto from 'crypto';
import { isIP } from 'net';
import { getSupabase } from '@/lib/db/supabase';

/** 5 tentativas por IP em 15 minutos; ao atingir o limite, o IP fica bloqueado por 15 minutos. */
export const MAX_ATTEMPTS = 5;
const WINDOW_SECONDS = 15 * 60;
const BLOCK_SECONDS = 15 * 60;

/**
 * Lançado quando o limite não pode ser aplicado (Supabase indisponível, configuração ausente
 * ou IP do cliente indeterminado em produção). O login deve falhar fechado: nada é autenticado.
 */
export class RateLimitUnavailableError extends Error {
  constructor() {
    super('Limite de tentativas indisponível.');
    this.name = 'RateLimitUnavailableError';
  }
}

/**
 * IP do cliente a partir dos cabeçalhos definidos pela plataforma, validado como IPv4 ou IPv6.
 * Ordem: x-vercel-forwarded-for (definido pela Vercel, que descarta o valor enviado pelo cliente),
 * x-real-ip e, por último, o primeiro item de x-forwarded-for. Fora da Vercel (proxy próprio)
 * esses cabeçalhos só são confiáveis se o proxy os sobrescrever.
 * Em produção, sem um IP válido o login falha fechado (nunca usa um contador compartilhado).
 * Fora de produção (desenvolvimento local, sem proxy) usa 127.0.0.1.
 */
export function getClientIp(headers: Headers): string {
  const candidates = [headers.get('x-vercel-forwarded-for'), headers.get('x-real-ip'), headers.get('x-forwarded-for')];
  for (const raw of candidates) {
    const first = raw?.split(',')[0]?.trim();
    if (first && isIP(first) !== 0) return first.toLowerCase();
  }

  if (process.env.NODE_ENV === 'production') {
    console.error('[Segurança] IP do cliente indisponível ou inválido; login bloqueado por segurança.');
    throw new RateLimitUnavailableError();
  }
  return '127.0.0.1';
}

/**
 * Identificação do IP: HMAC-SHA256 (hex) com PII_HMAC_SECRET. O IP nunca é armazenado nem logado.
 * Sem o segredo configurado, falha fechado.
 */
export function hashClientKey(ip: string): string {
  const secret = process.env.PII_HMAC_SECRET;
  if (!secret || secret.length < 16) {
    console.error('[Segurança] PII_HMAC_SECRET ausente ou curto demais; limite de login indisponível.');
    throw new RateLimitUnavailableError();
  }
  return crypto.createHmac('sha256', secret).update(`login-rate-limit:v1:${ip}`).digest('hex');
}

export interface AttemptReservation {
  /** false = limite já atingido: não avalie as credenciais e responda 429. */
  allowed: boolean;
  /** Tentativas restantes depois desta reserva (0 = esta é a última; se falhar, o IP é bloqueado). */
  remaining: number;
  /** Segundos até o fim do bloqueio, quando houver bloqueio vigente. */
  retryAfterSeconds?: number;
}

/**
 * Reserva uma tentativa ANTES de avaliar as credenciais. A reserva é atômica no banco: cada
 * requisição recebe um número único, e só as de 1 a MAX_ATTEMPTS podem avaliar credenciais,
 * mesmo com requisições simultâneas. Senha ou TOTP incorretos mantêm a reserva consumida.
 */
export async function reserveLoginAttempt(key: string): Promise<AttemptReservation> {
  const { data, error } = await getSupabase().rpc('register_login_attempt', {
    p_key: key,
    p_max_attempts: MAX_ATTEMPTS,
    p_window_seconds: WINDOW_SECONDS,
    p_block_seconds: BLOCK_SECONDS,
  });

  const row = Array.isArray(data) ? data[0] : data;
  if (error || !row || typeof row.out_attempts !== 'number' || typeof row.out_allowed !== 'boolean') {
    console.error('[Segurança] Falha ao reservar tentativa de login (código:', error?.code ?? 'resposta inválida', ').');
    throw new RateLimitUnavailableError();
  }

  return {
    allowed: row.out_allowed,
    remaining: Math.max(0, MAX_ATTEMPTS - row.out_attempts),
    retryAfterSeconds: typeof row.out_retry_after_seconds === 'number' ? row.out_retry_after_seconds : undefined,
  };
}

/** Devolve a reserva quando a senha está correta e a requisição apenas pede o código TOTP. */
export async function releaseLoginAttempt(key: string): Promise<void> {
  const { error } = await getSupabase().rpc('release_login_attempt', { p_key: key, p_max_attempts: MAX_ATTEMPTS });
  if (error) {
    console.error('[Segurança] Falha ao devolver tentativa de login (código:', error.code ?? 'desconhecido', ').');
    throw new RateLimitUnavailableError();
  }
}

/** Limpa o contador após autenticação completa (senha e TOTP). */
export async function resetRateLimit(key: string): Promise<void> {
  const { error } = await getSupabase().from('login_attempts').delete().eq('key_hash', key);
  if (error) {
    console.error('[Segurança] Falha ao limpar o limite de login (código:', error.code ?? 'desconhecido', ').');
    throw new RateLimitUnavailableError();
  }
}

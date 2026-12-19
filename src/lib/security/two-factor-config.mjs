/**
 * Validação do segredo TOTP do administrador (ADMIN_2FA_SECRET).
 *
 * Arquivo .mjs de propósito: é usado tanto pelo código da aplicação (session.ts) quanto pelo
 * next.config.mjs, que roda no build e não consegue importar TypeScript. Não registra nem
 * devolve o valor do segredo; as mensagens de erro descrevem apenas o motivo.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Mínimo de caracteres Base32 (16 caracteres = 80 bits, o tamanho padrão dos autenticadores). */
export const TOTP_MIN_SECRET_CHARS = 16;
/** Mínimo de bytes após a decodificação. */
export const TOTP_MIN_KEY_BYTES = 10;

/**
 * Normaliza o texto Base32: remove espaços, hífens e o padding `=` final e usa maiúsculas.
 * Não descarta nenhum outro caractere (a validação os rejeita).
 * @param {unknown} raw
 * @returns {string}
 */
function normalizeBase32(raw) {
  return String(raw ?? '')
    .replace(/[\s-]/g, '')
    .replace(/=+$/, '')
    .toUpperCase();
}

/**
 * Decodifica Base32 (RFC 4648). Bits finais incompletos são ignorados, como já era feito antes,
 * para que o mesmo segredo continue gerando exatamente a mesma chave.
 * @param {string} normalized
 * @returns {Buffer}
 */
function decodeBase32(normalized) {
  let bits = 0;
  let value = 0;
  const output = [];

  for (let i = 0; i < normalized.length; i++) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(normalized[i]);
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return Buffer.from(output);
}

/**
 * Valida o segredo TOTP.
 * Rejeita: ausente, caracteres fora do alfabeto Base32, curto demais, chave decodificada
 * curta demais ou composta só por zeros (chave vazia/nula).
 * @param {string | undefined | null} raw
 * @returns {{ valid: true, key: Buffer } | { valid: false, reason: string }}
 */
export function validateTwoFactorSecret(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return { valid: false, reason: 'ausente' };
  }

  const normalized = normalizeBase32(raw);

  if (!/^[A-Z2-7]+$/.test(normalized)) {
    return { valid: false, reason: 'contém caracteres fora do alfabeto Base32' };
  }
  if (normalized.length < TOTP_MIN_SECRET_CHARS) {
    return { valid: false, reason: `curto demais (mínimo de ${TOTP_MIN_SECRET_CHARS} caracteres Base32)` };
  }

  const key = decodeBase32(normalized);
  if (key.length < TOTP_MIN_KEY_BYTES) {
    return { valid: false, reason: 'chave decodificada curta demais' };
  }
  if (key.every((byte) => byte === 0)) {
    return { valid: false, reason: 'chave decodificada nula' };
  }

  return { valid: true, key };
}

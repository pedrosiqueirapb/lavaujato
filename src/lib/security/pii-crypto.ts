import crypto from 'crypto';

const ALGORITHM = 'aes-256-gcm';
function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v || v.length < 16) {
    console.error(`[Segurança] ${name} ausente ou curta demais.`);
    throw new Error('Configuração de segurança ausente.');
  }
  return v;
}

/** Chaves obrigatórias, sem valor padrão. Lidas sob demanda para não quebrar o build. */
const getSecretKey = () => crypto.createHash('sha256').update(requireEnv('PII_ENCRYPTION_KEY')).digest();
const getHmacSecret = () => requireEnv('PII_HMAC_SECRET');

/**
 * Formato de armazenamento (inalterado): `iv:authTag:ciphertext`, tudo em hexadecimal minúsculo.
 * iv = 16 bytes (32 hex), authTag = 16 bytes (32 hex), ciphertext = 1+ bytes (pares hex).
 * Valores que não casam com este formato são dados legados em texto puro.
 */
const CIPHERTEXT_FORMAT = /^[0-9a-f]{32}:[0-9a-f]{32}:(?:[0-9a-f]{2})+$/;

/**
 * Estrutura de ciphertext (três partes sem espaços, as duas primeiras com 32 caracteres), mesmo que
 * o conteúdo não seja hexadecimal válido. Um valor com esta estrutura que não casa com
 * CIPHERTEXT_FORMAT é dado criptografado corrompido, nunca texto puro legado.
 */
const CIPHERTEXT_SHAPE = /^[^:\s]{32}:[^:\s]{32}:[^:\s]+$/;

/**
 * Confirma que a criptografia está configurada (PII_ENCRYPTION_KEY presente e válida).
 * Lança erro caso contrário. Use antes de operações externas que precedem a gravação de PII.
 */
export function assertPIIEncryptionReady(): void {
  getSecretKey();
}

/**
 * Criptografa uma string PII usando AES-256-GCM.
 * Falha fechada: se a chave estiver ausente/inválida ou a criptografia der erro, lança exceção.
 * Nunca devolve o texto original, para que dado pessoal jamais seja gravado sem criptografia.
 * Nenhuma mensagem de erro ou log contém o valor recebido.
 */
export function encryptPII(text: string | undefined | null): string {
  if (!text) return '';

  const key = getSecretKey(); // lança se PII_ENCRYPTION_KEY estiver ausente ou curta demais
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');

  // Format: iv:authTag:encrypted
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
}

/**
 * Descriptografa uma string PII criptografada com AES-256-GCM.
 * - Fora do formato `iv:tag:ciphertext` (hex): dado legado em texto puro, devolvido como está.
 * - No formato criptografado: precisa autenticar (GCM). Se a chave estiver errada ou o dado
 *   estiver corrompido/adulterado, lança exceção; nunca devolve o ciphertext como se fosse dado.
 */
export function decryptPII(encryptedFormatted: string | undefined | null): string {
  if (!encryptedFormatted) return '';
  if (!CIPHERTEXT_FORMAT.test(encryptedFormatted)) {
    if (CIPHERTEXT_SHAPE.test(encryptedFormatted)) {
      console.error('[Segurança] Dado pessoal com formato criptográfico inválido.');
      throw new Error('Dado pessoal com formato criptográfico inválido.');
    }
    return encryptedFormatted; // legado em texto puro
  }

  const key = getSecretKey(); // lança se a chave estiver ausente (erro de configuração)
  const [ivHex, authTagHex, encryptedHex] = encryptedFormatted.split(':');

  try {
    const decipher = crypto.createDecipheriv(ALGORITHM, key, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));

    let decrypted = decipher.update(encryptedHex, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch {
    console.error('[Segurança] Falha ao autenticar dado pessoal criptografado (chave incorreta ou dado corrompido).');
    throw new Error('Falha ao descriptografar dado pessoal.');
  }
}

/**
 * Gera um Hash HMAC SHA-256 determinístico para permitir busca de clientes
 */
export function hashPII(text: string | undefined | null): string {
  if (!text) return '';
  const sanitized = text.trim().toLowerCase();
  return crypto.createHmac('sha256', getHmacSecret()).update(sanitized).digest('hex');
}

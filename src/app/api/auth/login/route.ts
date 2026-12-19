import { NextResponse } from 'next/server';
import { checkRateLimit, recordFailedAttempt, resetRateLimit } from '@/lib/security/rate-limiter';
import { createSessionToken, verify2FACode, resolveTwoFactorConfig, SESSION_COOKIE_NAME } from '@/lib/security/session';

export async function POST(request: Request) {
  try {
    const rawIp = request.headers.get('x-forwarded-for') || request.headers.get('x-real-ip') || '127.0.0.1';
    const ip = rawIp.split(',')[0].trim();
    
    // 1. Checa Rate Limit (OWASP Protection)
    const limitCheck = checkRateLimit(ip);
    if (!limitCheck.allowed) {
      return NextResponse.json(
        { 
          error: `Muitas tentativas de login. Acesso bloqueado temporariamente. Tente novamente em ${limitCheck.retryAfterSeconds} segundos.`,
          retryAfterSeconds: limitCheck.retryAfterSeconds 
        },
        { status: 429 }
      );
    }

    const { password, twoFactorCode } = await request.json();
    const correctPassword = process.env.ADMIN_PASSWORD;
    if (!correctPassword || !process.env.ADMIN_SESSION_SECRET) {
      console.error('[Segurança] ADMIN_PASSWORD e/ou ADMIN_SESSION_SECRET não configurados.');
      return NextResponse.json({ error: 'Erro interno ao processar autenticação.' }, { status: 500 });
    }

    // 2FA é obrigatório em produção: configuração ausente ou inválida bloqueia o login (fail-closed).
    // Esta checagem vem antes da senha para não revelar se a senha está correta.
    const twoFactor = resolveTwoFactorConfig();
    if (twoFactor.status === 'misconfigured') {
      console.error(`[Segurança] ADMIN_2FA_SECRET inválido ou ausente: ${twoFactor.reason}. Login bloqueado.`);
      return NextResponse.json({ error: 'Erro interno ao processar autenticação.' }, { status: 500 });
    }

    // 2. Valida Senha
    if (password !== correctPassword) {
      const failed = recordFailedAttempt(ip);
      return NextResponse.json(
        { 
          error: `Senha incorreta. Tentativas restantes: ${failed.remaining}`,
          remainingAttempts: failed.remaining 
        },
        { status: 401 }
      );
    }

    // 3. Valida o TOTP (obrigatório sempre que o 2FA estiver habilitado, o que é garantido em produção)
    let twoFactorVerified = false;
    if (twoFactor.status === 'enabled') {
      const code = typeof twoFactorCode === 'string' ? twoFactorCode.trim() : '';
      if (!code) {
        return NextResponse.json(
          { require2FA: true, message: 'Digite o código de verificação 2FA (6 dígitos).' },
          { status: 200 }
        );
      }

      if (!verify2FACode(code, twoFactor.secret)) {
        const failed = recordFailedAttempt(ip);
        return NextResponse.json(
          { error: `Código 2FA inválido ou expirado. Tentativas restantes: ${failed.remaining}` },
          { status: 401 }
        );
      }
      twoFactorVerified = true;
    }

    // 4. Sucesso -> Reseta tentativas e gera cookie HTTP-Only
    resetRateLimit(ip);

    // is2FAVerified só é true depois da validação efetiva do código.
    // Sem 2FA (apenas desenvolvimento local, nunca em produção) a sessão recebe o marcador de bypass.
    const sessionToken = createSessionToken({
      authenticated: true,
      authenticatedAt: Date.now(),
      is2FAVerified: twoFactorVerified,
      ...(twoFactorVerified ? {} : { is2FADevBypass: true }),
    });

    const response = NextResponse.json({ success: true, redirect: '/admin' });
    
    response.cookies.set({
      name: SESSION_COOKIE_NAME,
      value: sessionToken,
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 24 * 60 * 60, // 1 dia
      path: '/',
    });

    return response;
  } catch (error) {
    return NextResponse.json({ error: 'Erro interno ao processar autenticação.' }, { status: 500 });
  }
}

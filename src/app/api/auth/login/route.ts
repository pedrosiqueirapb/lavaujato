import { NextResponse } from 'next/server';
import {
  reserveLoginAttempt,
  releaseLoginAttempt,
  resetRateLimit,
  getClientIp,
  hashClientKey,
} from '@/lib/security/rate-limiter';
import { createSessionToken, verify2FACode, resolveTwoFactorConfig, SESSION_COOKIE_NAME } from '@/lib/security/session';

function blockedResponse(retryAfterSeconds?: number) {
  const seconds = retryAfterSeconds ?? 900;
  return NextResponse.json(
    {
      error: `Muitas tentativas de login. Acesso bloqueado temporariamente. Tente novamente em ${seconds} segundos.`,
      retryAfterSeconds: seconds,
    },
    { status: 429, headers: { 'Retry-After': String(seconds) } }
  );
}

export async function POST(request: Request) {
  try {
    // Identifica o cliente pelo IP definido pela plataforma e guarda apenas o HMAC dele.
    // Se o Supabase estiver indisponível, as chamadas abaixo lançam erro e o login falha fechado (500).
    const rateKey = hashClientKey(getClientIp(request.headers));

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

    // 1. Reserva atômica de uma tentativa ANTES de avaliar qualquer credencial.
    // Requisições simultâneas recebem números distintos; só as de 1 a 5 podem avaliar credenciais.
    const reservation = await reserveLoginAttempt(rateKey);
    if (!reservation.allowed) {
      return blockedResponse(reservation.retryAfterSeconds);
    }

    const { password, twoFactorCode } = await request.json();

    // 2. Valida Senha (a reserva consumida conta como falha)
    if (password !== correctPassword) {
      if (reservation.remaining === 0) return blockedResponse(reservation.retryAfterSeconds);
      return NextResponse.json(
        { 
          error: `Senha incorreta. Tentativas restantes: ${reservation.remaining}`,
          remainingAttempts: reservation.remaining 
        },
        { status: 401 }
      );
    }

    // 3. Valida o TOTP (obrigatório sempre que o 2FA estiver habilitado, o que é garantido em produção)
    let twoFactorVerified = false;
    if (twoFactor.status === 'enabled') {
      const code = typeof twoFactorCode === 'string' ? twoFactorCode.trim() : '';
      if (!code) {
        // Senha correta: apenas solicita o TOTP, então devolve a reserva.
        await releaseLoginAttempt(rateKey);
        return NextResponse.json(
          { require2FA: true, message: 'Digite o código de verificação 2FA (6 dígitos).' },
          { status: 200 }
        );
      }

      if (!verify2FACode(code, twoFactor.secret)) {
        if (reservation.remaining === 0) return blockedResponse(reservation.retryAfterSeconds);
        return NextResponse.json(
          { error: `Código 2FA inválido ou expirado. Tentativas restantes: ${reservation.remaining}` },
          { status: 401 }
        );
      }
      twoFactorVerified = true;
    }

    // 4. Sucesso -> Limpa o contador deste IP e gera cookie HTTP-Only
    await resetRateLimit(rateKey);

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

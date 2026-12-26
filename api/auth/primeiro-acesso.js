'use strict';
/* POST /api/auth/primeiro-acesso { email, codigoAcesso, novaSenha, nome? }
   Cliente nova entra direto com o codigo de acesso da compra (chegou no
   e-mail dela, prova a compra) — sem codigo de 6 digitos.
   Codigo consumido atomicamente; conta nasce liberada no plano do codigo.
   E-mail ja cadastrado: orienta entrar/esqueci senha SEM consumir o codigo. */
const lib = require('../_lib');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  try {
    const corpo = await lib.lerCorpo(req);
    const email = lib.normalizarEmail(corpo.email);
    if (!lib.emailValido(email)) {
      return lib.responder(res, 400, { erro: 'E-mail inválido. Confira e tente de novo.' });
    }
    if (!lib.rateLimit('primeiro-ip:' + lib.ipDoPedido(req), 20, 15 * 60 * 1000) ||
        !lib.rateLimit('primeiro-email:' + email, 10, 15 * 60 * 1000)) {
      return lib.responder(res, 429, { erro: 'Muitas tentativas. Espere alguns minutos.' });
    }
    const novaSenha = String(corpo.novaSenha || '');
    if (novaSenha.length < 10) {
      return lib.responder(res, 400, { erro: 'A senha precisa ter pelo menos 10 caracteres.' });
    }
    const codigoAcesso = lib.normalizarCodigoAcesso(corpo.codigoAcesso);
    if (!/^CC-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(codigoAcesso)) {
      return lib.responder(res, 400, {
        erro: 'Informe o código de acesso da compra, no formato CC-XXXX-XXXX. Ele chegou no e-mail de confirmação.',
      });
    }
    await lib.garantirTabelas();

    const existentes = await lib.query('SELECT id FROM users WHERE email = $1', [email]);
    if (existentes[0]) {
      return lib.responder(res, 409, {
        erro: 'Este e-mail já tem conta. Entre com sua senha ou use "Esqueci a senha". Seu código de acesso não foi usado.',
      });
    }
    const achados = await lib.query(
      `SELECT id FROM codigos_acesso
       WHERE codigo_hash = $1 AND usado_por IS NULL`,
      [lib.hashCodigoAcesso(codigoAcesso)]);
    if (!achados[0]) {
      return lib.responder(res, 400, {
        erro: 'Código de acesso inválido ou já usado. Confira o e-mail da compra e tente de novo.',
      });
    }

    const nome = String(corpo.nome || '').trim().slice(0, 80) || null;
    const criados = await lib.query(
      `INSERT INTO users (email, senha_hash, nome) VALUES ($1, $2, $3)
       ON CONFLICT (email) DO NOTHING
       RETURNING id, email, nome`,
      [email, lib.hashSenha(novaSenha), nome]);
    const u = criados[0];
    if (!u) {
      return lib.responder(res, 409, {
        erro: 'Este e-mail já tem conta. Entre com sua senha ou use "Esqueci a senha". Seu código de acesso não foi usado.',
      });
    }
    const usados = await lib.query(
      `UPDATE codigos_acesso SET usado_por = $1, usado_em = now()
       WHERE codigo_hash = $2 AND usado_por IS NULL
       RETURNING plano`,
      [u.id, lib.hashCodigoAcesso(codigoAcesso)]);
    if (!usados[0]) {
      // Corrida: outra pessoa consumiu o codigo entre a checagem e agora.
      await lib.query('DELETE FROM users WHERE id = $1', [u.id]);
      return lib.responder(res, 400, {
        erro: 'Código de acesso inválido ou já usado. Confira o e-mail da compra e tente de novo.',
      });
    }
    await lib.query(
      'UPDATE users SET acesso_liberado = TRUE, plano = $1 WHERE id = $2',
      [usados[0].plano, u.id]);
    return lib.responder(res, 200,
      { email: u.email, nome: u.nome, acesso: true, plano: usados[0].plano },
      { 'Set-Cookie': lib.cookieSessao(u.id) });
  } catch (e) {
    console.error('auth/primeiro-acesso', e.message);
    return lib.responder(res, 500, { erro: 'Erro interno. Tente de novo.' });
  }
};

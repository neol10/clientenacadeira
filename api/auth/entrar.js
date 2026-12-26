'use strict';
/* POST /api/auth/entrar
   { email, senha }                 -> login normal
   { email, codigo, novaSenha }     -> esqueci a senha (conta existente)
   Primeiro acesso e em /api/auth/primeiro-acesso (codigo de acesso). */
const lib = require('../_lib');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  try {
    const corpo = await lib.lerCorpo(req);
    const email = lib.normalizarEmail(corpo.email);
    if (!lib.emailValido(email)) {
      return lib.responder(res, 400, { erro: 'E-mail inválido.' });
    }
    if (!lib.rateLimit('entrar-ip:' + lib.ipDoPedido(req), 30, 15 * 60 * 1000) ||
        !lib.rateLimit('entrar-email:' + email, 15, 15 * 60 * 1000)) {
      return lib.responder(res, 429, { erro: 'Muitas tentativas. Espere alguns minutos.' });
    }
    await lib.garantirTabelas();

    if (corpo.codigo) {
      const novaSenha = String(corpo.novaSenha || '');
      if (novaSenha.length < 10) {
        return lib.responder(res, 400, { erro: 'A senha precisa ter pelo menos 10 caracteres.' });
      }
      const rows = await lib.query(
        `SELECT id, codigo_hash, tentativas FROM codigos_email
         WHERE email = $1 AND expira_em > now()
         ORDER BY criado_em DESC LIMIT 1`, [email]);
      const registro = rows[0];
      if (!registro) {
        return lib.responder(res, 400, { erro: 'Código expirado ou não encontrado. Peça um novo.' });
      }
      if (registro.tentativas >= 5) {
        return lib.responder(res, 429, { erro: 'Código bloqueado por tentativas. Peça um novo.' });
      }
      const confere = lib.hashCodigoEmail(email, String(corpo.codigo).trim()) === registro.codigo_hash;
      if (!confere) {
        await lib.query('UPDATE codigos_email SET tentativas = tentativas + 1 WHERE id = $1', [registro.id]);
        return lib.responder(res, 400, { erro: 'Código incorreto. Confira o e-mail e tente de novo.' });
      }
      const jaTem = await lib.query('SELECT id FROM users WHERE email = $1', [email]);
      if (!jaTem[0]) {
        return lib.responder(res, 403, {
          erro: 'Este e-mail ainda não tem conta. Use "Primeiro acesso? Ativar meu kit" com o código de acesso da compra.',
        });
      }
      await lib.query('DELETE FROM codigos_email WHERE email = $1', [email]);
      const senhaHash = lib.hashSenha(novaSenha);
      const nome = String(corpo.nome || '').trim().slice(0, 80) || null;
      const usuarios = await lib.query(
        `INSERT INTO users (email, senha_hash, nome) VALUES ($1, $2, $3)
         ON CONFLICT (email) DO UPDATE SET senha_hash = EXCLUDED.senha_hash,
           nome = COALESCE(EXCLUDED.nome, users.nome)
         RETURNING id, email, nome, acesso_liberado, plano`,
        [email, senhaHash, nome]);
      const u = usuarios[0];
      return lib.responder(res, 200,
        { email: u.email, nome: u.nome, acesso: u.acesso_liberado, plano: u.plano },
        { 'Set-Cookie': lib.cookieSessao(u.id) });
    }

    const rows = await lib.query(
      'SELECT id, email, nome, senha_hash, acesso_liberado, plano FROM users WHERE email = $1',
      [email]);
    const u = rows[0];
    if (!u || !u.senha_hash || !lib.verificarSenha(corpo.senha || '', u.senha_hash)) {
      return lib.responder(res, 401, { erro: 'E-mail ou senha incorretos. Se é seu primeiro acesso, toque em "Primeiro acesso? Ativar meu kit".' });
    }
    return lib.responder(res, 200,
      { email: u.email, nome: u.nome, acesso: u.acesso_liberado, plano: u.plano },
      { 'Set-Cookie': lib.cookieSessao(u.id) });
  } catch (e) {
    console.error('auth/entrar', e.message);
    return lib.responder(res, 500, { erro: 'Erro interno. Tente de novo.' });
  }
};

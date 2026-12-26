'use strict';
/* POST /api/auth/entrar
   { email, senha }                 -> login normal
   { email, codigo, novaSenha }     -> primeiro acesso / redefinir senha
   Conta nasce SEM acesso; liberacao e pelo codigo CC-XXXX-XXXX ou admin. */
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
      // Cadastro com codigo de acesso: consome o mesmo codigo aqui, sem
      // pedir de novo na tela de ativacao.
      if (!u.acesso_liberado && corpo.codigoAcesso) {
        const codigoAcesso = lib.normalizarCodigoAcesso(corpo.codigoAcesso);
        if (/^CC-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(codigoAcesso)) {
          const usados = await lib.query(
            `UPDATE codigos_acesso SET usado_por = $1, usado_em = now()
             WHERE codigo_hash = $2 AND usado_por IS NULL
             RETURNING plano`,
            [u.id, lib.hashCodigoAcesso(codigoAcesso)]);
          if (usados[0]) {
            await lib.query(
              'UPDATE users SET acesso_liberado = TRUE, plano = $1 WHERE id = $2',
              [usados[0].plano, u.id]);
            u.acesso_liberado = true;
            u.plano = usados[0].plano;
          }
        }
      }
      return lib.responder(res, 200,
        { email: u.email, nome: u.nome, acesso: u.acesso_liberado, plano: u.plano },
        { 'Set-Cookie': lib.cookieSessao(u.id) });
    }

    const rows = await lib.query(
      'SELECT id, email, nome, senha_hash, acesso_liberado, plano FROM users WHERE email = $1',
      [email]);
    const u = rows[0];
    if (!u || !u.senha_hash || !lib.verificarSenha(corpo.senha || '', u.senha_hash)) {
      return lib.responder(res, 401, { erro: 'E-mail ou senha incorretos. Se é seu primeiro acesso, use "Receber código por e-mail".' });
    }
    return lib.responder(res, 200,
      { email: u.email, nome: u.nome, acesso: u.acesso_liberado, plano: u.plano },
      { 'Set-Cookie': lib.cookieSessao(u.id) });
  } catch (e) {
    console.error('auth/entrar', e.message);
    return lib.responder(res, 500, { erro: 'Erro interno. Tente de novo.' });
  }
};

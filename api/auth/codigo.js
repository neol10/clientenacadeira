'use strict';
/* POST /api/auth/codigo { email } — codigo de 6 digitos SO para
   "esqueci a senha" de conta EXISTENTE. Cliente nova entra pelo
   /api/auth/primeiro-acesso com o codigo de acesso da compra; e-mail novo
   aqui nao recebe codigo nem cria conta. */
const lib = require('../_lib');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  try {
    const corpo = await lib.lerCorpo(req);
    const email = lib.normalizarEmail(corpo.email);
    if (!lib.emailValido(email)) {
      return lib.responder(res, 400, { erro: 'E-mail inválido. Confira e tente de novo.' });
    }
    if (!lib.rateLimit('codigo-ip:' + lib.ipDoPedido(req), 10, 60 * 60 * 1000) ||
        !lib.rateLimit('codigo-email:' + email, 5, 60 * 60 * 1000)) {
      return lib.responder(res, 429, { erro: 'Muitos códigos pedidos. Espere um pouco e tente de novo.' });
    }
    await lib.garantirTabelas();
    const existentes = await lib.query(
      'SELECT id FROM users WHERE email = $1', [email]);
    if (!existentes[0]) {
      return lib.responder(res, 403, {
        erro: 'Este e-mail ainda não tem conta. Se você comprou o kit, use "Primeiro acesso? Ativar meu kit" com o código de acesso que chegou no seu e-mail.',
      });
    }
    const recentes = await lib.query(
      `SELECT count(*)::int AS total FROM codigos_email
       WHERE email = $1 AND criado_em > now() - interval '1 hour'`, [email]);
    if (recentes[0] && recentes[0].total >= 5) {
      return lib.responder(res, 429, { erro: 'Muitos códigos pedidos. Espere um pouco e tente de novo.' });
    }
    const codigo = lib.gerarCodigoEmail();
    await lib.query(
      `INSERT INTO codigos_email (email, codigo_hash, expira_em)
       VALUES ($1, $2, now() + interval '10 minutes')`,
      [email, lib.hashCodigoEmail(email, codigo)]);
    await lib.enviarCodigoEmail(email, codigo);
    return lib.responder(res, 200, { ok: true });
  } catch (e) {
    console.error('auth/codigo', e.message);
    return lib.responder(res, 502, { erro: 'Não consegui enviar o código agora. Tente de novo em instantes.' });
  }
};

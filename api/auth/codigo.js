'use strict';
/* POST /api/auth/codigo { email, codigoAcesso? } — codigo de 6 digitos.
   Trava de cadastro: e-mail NOVO so recebe codigo se trouxer um codigo de
   acesso CC-XXXX-XXXX valido e nao usado (quem nao comprou nao cria conta
   nem recebe e-mail). E-mail ja cadastrado (login/esqueci senha): normal. */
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
      const codigoAcesso = lib.normalizarCodigoAcesso(corpo.codigoAcesso);
      let valido = false;
      if (/^CC-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(codigoAcesso)) {
        const achados = await lib.query(
          `SELECT id FROM codigos_acesso
           WHERE codigo_hash = $1 AND usado_por IS NULL`,
          [lib.hashCodigoAcesso(codigoAcesso)]);
        valido = !!achados[0];
      }
      if (!valido) {
        return lib.responder(res, 403, {
          erro: 'Para criar sua conta, informe o código de acesso que você recebeu na compra (CC-XXXX-XXXX). Ainda não comprou? Volte à página inicial.',
        });
      }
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

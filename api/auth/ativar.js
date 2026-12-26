'use strict';
/* POST /api/auth/ativar { codigo } — codigo CC-XXXX-XXXX, uso unico.
   Exige sessao. Marca o codigo como usado de forma atomica. */
const lib = require('../_lib');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  try {
    const u = await lib.usuarioDaSessao(req);
    if (!u) return lib.responder(res, 401, { erro: 'Entre na sua conta primeiro.' });
    if (u.acesso_liberado) {
      return lib.responder(res, 200, { acesso: true, plano: u.plano, jaTinha: true });
    }
    if (!lib.rateLimit('ativar:' + u.id, 10, 60 * 60 * 1000)) {
      return lib.responder(res, 429, { erro: 'Muitas tentativas. Espere um pouco.' });
    }
    const corpo = await lib.lerCorpo(req);
    const codigo = lib.normalizarCodigoAcesso(corpo.codigo);
    if (!/^CC-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(codigo)) {
      return lib.responder(res, 400, { erro: 'Código no formato errado. Ele é assim: CC-XXXX-XXXX.' });
    }
    const usados = await lib.query(
      `UPDATE codigos_acesso SET usado_por = $1, usado_em = now()
       WHERE codigo_hash = $2 AND usado_por IS NULL
       RETURNING plano`,
      [u.id, lib.hashCodigoAcesso(codigo)]);
    if (!usados[0]) {
      return lib.responder(res, 400, { erro: 'Código inválido ou já usado. Confira a mensagem da compra ou fale com a NEWNEO.' });
    }
    await lib.query(
      'UPDATE users SET acesso_liberado = TRUE, plano = $1 WHERE id = $2',
      [usados[0].plano, u.id]);
    return lib.responder(res, 200, { acesso: true, plano: usados[0].plano });
  } catch (e) {
    console.error('auth/ativar', e.message);
    return lib.responder(res, 500, { erro: 'Erro interno. Tente de novo.' });
  }
};

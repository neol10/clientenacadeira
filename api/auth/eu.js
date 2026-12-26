'use strict';
/* GET /api/auth/eu — quem esta logada (sessao) e se tem acesso liberado. */
const lib = require('../_lib');

module.exports = async (req, res) => {
  if (req.method !== 'GET') return lib.responder(res, 405, { erro: 'metodo' });
  try {
    const u = await lib.usuarioDaSessao(req);
    if (!u) return lib.responder(res, 401, { erro: 'sem sessao' });
    return lib.responder(res, 200,
      { email: u.email, nome: u.nome, acesso: u.acesso_liberado, plano: u.plano });
  } catch (e) {
    console.error('auth/eu', e.message);
    return lib.responder(res, 500, { erro: 'Erro interno.' });
  }
};

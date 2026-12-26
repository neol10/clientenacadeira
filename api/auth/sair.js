'use strict';
/* POST /api/auth/sair — limpa o cookie de sessao. */
const lib = require('../_lib');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  return lib.responder(res, 200, { ok: true }, { 'Set-Cookie': lib.cookieLimpar() });
};

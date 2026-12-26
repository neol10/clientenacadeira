'use strict';
/* GET /api/progresso  -> { dados } da usuaria da sessao
   PUT /api/progresso { dados } -> salva (JSON unico por usuaria)
   Exige sessao E acesso liberado. Consulta sempre pelo user_id da sessao. */
const lib = require('./_lib');

module.exports = async (req, res) => {
  try {
    const u = await lib.usuarioDaSessao(req);
    if (!u) return lib.responder(res, 401, { erro: 'sem sessao' });
    if (!u.acesso_liberado) return lib.responder(res, 403, { erro: 'sem acesso' });

    if (req.method === 'GET') {
      const rows = await lib.query(
        'SELECT dados, atualizado_em FROM progresso WHERE user_id = $1', [u.id]);
      return lib.responder(res, 200, {
        dados: rows[0] ? rows[0].dados : null,
        atualizado_em: rows[0] ? rows[0].atualizado_em : null,
      });
    }
    if (req.method === 'PUT') {
      if (!lib.rateLimit('progresso:' + u.id, 120, 60 * 1000)) {
        return lib.responder(res, 429, { erro: 'Muitas salvadas seguidas. Espere um instante.' });
      }
      const corpo = await lib.lerCorpo(req);
      const dados = corpo && corpo.dados;
      if (!dados || typeof dados !== 'object' || Array.isArray(dados)) {
        return lib.responder(res, 400, { erro: 'dados invalidos' });
      }
      const texto = JSON.stringify(dados);
      if (texto.length > 100000) {
        return lib.responder(res, 413, { erro: 'progresso grande demais' });
      }
      await lib.query(
        `INSERT INTO progresso (user_id, dados, atualizado_em)
         VALUES ($1, $2::jsonb, now())
         ON CONFLICT (user_id) DO UPDATE SET dados = EXCLUDED.dados, atualizado_em = now()`,
        [u.id, texto]);
      return lib.responder(res, 200, { ok: true });
    }
    return lib.responder(res, 405, { erro: 'metodo' });
  } catch (e) {
    console.error('progresso', e.message);
    return lib.responder(res, 500, { erro: 'Erro interno.' });
  }
};

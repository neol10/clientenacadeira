'use strict';
/* POST /api/admin { senha, acao, ... } — somente Viana.
   Protegido pela env ADMIN_SENHA. Sem essa env, responde desativado.
   Acoes: gerar { plano, quantidade } | listar | liberar { email } |
          revogar { email } | codigos (resumo, sem valores)
   Codigos gerados aparecem UMA vez na resposta; no banco fica so o hash. */
const crypto = require('crypto');
const lib = require('./_lib');

function senhaConfere(informada) {
  const esperada = process.env.ADMIN_SENHA || '';
  if (!esperada) return false;
  const a = crypto.createHash('sha256').update(String(informada || '')).digest();
  const b = crypto.createHash('sha256').update(esperada).digest();
  return crypto.timingSafeEqual(a, b);
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  if (!process.env.ADMIN_SENHA) {
    return lib.responder(res, 503, {
      erro: 'Admin desativado: crie a variável ADMIN_SENHA na Vercel (Production) e faça redeploy.',
    });
  }
  try {
    if (!lib.rateLimit('admin-ip:' + lib.ipDoPedido(req), 20, 15 * 60 * 1000)) {
      return lib.responder(res, 429, { erro: 'Muitas tentativas. Espere alguns minutos.' });
    }
    const corpo = await lib.lerCorpo(req);
    if (!senhaConfere(corpo.senha)) {
      return lib.responder(res, 401, { erro: 'Senha de admin incorreta.' });
    }
    await lib.garantirTabelas();
    const acao = String(corpo.acao || '');

    if (acao === 'gerar') {
      const plano = corpo.plano === 'combo' ? 'combo' : 'kit';
      const quantidade = Math.max(1, Math.min(50, parseInt(corpo.quantidade, 10) || 1));
      const codigos = [];
      for (let i = 0; i < quantidade; i++) {
        const codigo = lib.gerarCodigoAcesso();
        await lib.query(
          'INSERT INTO codigos_acesso (codigo_hash, plano) VALUES ($1, $2)',
          [lib.hashCodigoAcesso(codigo), plano]);
        codigos.push(codigo);
      }
      return lib.responder(res, 200, { codigos, plano });
    }
    if (acao === 'listar') {
      const usuarias = await lib.query(
        `SELECT email, nome, acesso_liberado, plano, criado_em
         FROM users ORDER BY criado_em DESC LIMIT 200`);
      const resumo = await lib.query(
        `SELECT count(*)::int AS total,
                count(usado_por)::int AS usados
         FROM codigos_acesso`);
      return lib.responder(res, 200, { usuarias, codigos: resumo[0] });
    }
    if (acao === 'liberar' || acao === 'revogar') {
      const email = lib.normalizarEmail(corpo.email);
      if (!lib.emailValido(email)) return lib.responder(res, 400, { erro: 'E-mail inválido.' });
      const plano = corpo.plano === 'combo' ? 'combo' : 'kit';
      const rows = acao === 'liberar'
        ? await lib.query(
            'UPDATE users SET acesso_liberado = TRUE, plano = $1 WHERE email = $2 RETURNING email',
            [plano, email])
        : await lib.query(
            'UPDATE users SET acesso_liberado = FALSE WHERE email = $1 RETURNING email',
            [email]);
      if (!rows[0]) return lib.responder(res, 404, { erro: 'Usuária não encontrada (ela precisa criar a conta antes).' });
      return lib.responder(res, 200, { ok: true, email });
    }
    return lib.responder(res, 400, { erro: 'Ação desconhecida.' });
  } catch (e) {
    console.error('admin', e.message);
    return lib.responder(res, 500, { erro: 'Erro interno.' });
  }
};

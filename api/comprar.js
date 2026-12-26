'use strict';
/* POST /api/comprar { email, plano } — cria pedido pendente e o link do
   Checkout Integrado InfinitePay. Preco vem de lib.PLANOS, nunca do navegador. */
const crypto = require('crypto');
const lib = require('./_lib');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  try {
    const corpo = await lib.lerCorpo(req);
    const email = lib.normalizarEmail(corpo.email);
    const plano = corpo.plano === 'combo' ? 'combo' : 'kit';
    if (!lib.emailValido(email)) {
      return lib.responder(res, 400, { erro: 'E-mail inválido. Confira e tente de novo — é para ele que vai seu acesso.' });
    }
    if (!lib.rateLimit('comprar-ip:' + lib.ipDoPedido(req), 20, 60 * 60 * 1000) ||
        !lib.rateLimit('comprar-email:' + email, 10, 60 * 60 * 1000)) {
      return lib.responder(res, 429, { erro: 'Muitas tentativas. Espere um pouco e tente de novo.' });
    }
    if (!process.env.INFINITEPAY_HANDLE) {
      return lib.responder(res, 503, { erro: 'Checkout indisponível agora. Tente de novo em instantes.' });
    }
    await lib.garantirTabelas();
    const orderNsu = 'cnc-' + Date.now().toString(36) + '-' +
      crypto.randomBytes(6).toString('hex');
    await lib.query(
      `INSERT INTO pedidos (order_nsu, email, plano, valor_centavos, status)
       VALUES ($1, $2, $3, $4, 'pendente')`,
      [orderNsu, email, plano, lib.PLANOS[plano].valorCentavos]);
    let url;
    try {
      url = await lib.criarLinkPagamento({ orderNsu, email, plano });
    } catch (e) {
      await lib.query(
        "UPDATE pedidos SET status = 'erro' WHERE order_nsu = $1", [orderNsu]
      ).catch(() => {});
      throw e;
    }
    return lib.responder(res, 200, { url });
  } catch (e) {
    console.error('comprar', e.message);
    return lib.responder(res, 502, { erro: 'Não consegui abrir o pagamento agora. Tente de novo em instantes.' });
  }
};

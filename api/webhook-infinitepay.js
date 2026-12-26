'use strict';
/* POST /api/webhook-infinitepay — aviso da InfinitePay (SEM assinatura).
   Regra: aviso sozinho nunca libera nada. Liberacao somente apos
   payment_check responder paid:true. Idempotente por order_nsu: aviso
   duplicado nao gera outro codigo nem outro e-mail.
   Reembolso/cancelamento de pedido pago: so revoga se o payment_check
   confirmar que nao esta mais pago (aviso falso de reembolso nao revoga);
   revoga o acesso da usuaria do e-mail/plano se ela nao tiver outro
   pedido pago, e marca o pedido como reembolsado. */
const lib = require('./_lib');

function campo(corpo, nomes) {
  for (const n of nomes) {
    if (corpo && corpo[n] != null && corpo[n] !== '') return corpo[n];
    if (corpo && corpo.data && corpo.data[n] != null && corpo.data[n] !== '') return corpo.data[n];
  }
  return null;
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return lib.responder(res, 405, { erro: 'metodo' });
  try {
    const corpo = await lib.lerCorpo(req);
    const orderNsu = campo(corpo, ['order_nsu', 'orderNsu']);
    const transactionNsu = campo(corpo, ['transaction_nsu', 'transactionNsu']);
    const slug = campo(corpo, ['invoice_slug', 'slug']);
    const evento = String(campo(corpo, ['event', 'type', 'status']) || '').toLowerCase();
    if (!orderNsu) return lib.responder(res, 200, { ok: true });

    await lib.garantirTabelas();
    const pedidos = await lib.query(
      'SELECT order_nsu, email, plano, valor_centavos, status FROM pedidos WHERE order_nsu = $1',
      [String(orderNsu)]);
    const pedido = pedidos[0];
    if (!pedido) return lib.responder(res, 200, { ok: true }); // desconhecido: nada a fazer

    const ehReembolso = /refund|cancel|chargeback|estorn/.test(evento);

    // Confirmacao oficial antes de qualquer efeito.
    let check = null;
    try {
      check = await lib.confirmarPagamento({
        orderNsu: pedido.order_nsu,
        transactionNsu: transactionNsu ? String(transactionNsu) : undefined,
        slug: slug ? String(slug) : undefined,
      });
    } catch (e) {
      console.error('webhook payment_check', e.message);
      // Sem confirmacao nao libera nem revoga; 500 faz a InfinitePay reenviar.
      return lib.responder(res, 500, { erro: 'confirmacao pendente' });
    }
    const pago = !!(check && check.paid === true);

    if (ehReembolso) {
      if (pedido.status === 'pago' && !pago) {
        await lib.query(
          "UPDATE pedidos SET status = 'reembolsado' WHERE order_nsu = $1 AND status = 'pago'",
          [pedido.order_nsu]);
        const outros = await lib.query(
          `SELECT count(*)::int AS total FROM pedidos
           WHERE email = $1 AND status = 'pago'`, [pedido.email]);
        if (!outros[0] || outros[0].total === 0) {
          await lib.query(
            'UPDATE users SET acesso_liberado = FALSE WHERE email = $1 AND plano = $2',
            [pedido.email, pedido.plano]);
        }
      }
      return lib.responder(res, 200, { ok: true });
    }

    if (!pago) return lib.responder(res, 200, { ok: true }); // aviso sem pagamento: nada
    if (pedido.status === 'pago') return lib.responder(res, 200, { ok: true }); // duplicado

    // Marca pago de forma atomica: so quem vencer gera codigo e envia e-mail.
    const marcados = await lib.query(
      `UPDATE pedidos SET status = 'pago', pago_em = now(),
         transaction_nsu = $2, slug = $3
       WHERE order_nsu = $1 AND status <> 'pago'
       RETURNING order_nsu`,
      [pedido.order_nsu,
       transactionNsu ? String(transactionNsu) : null,
       slug ? String(slug) : null]);
    if (!marcados[0]) return lib.responder(res, 200, { ok: true });

    const codigo = lib.gerarCodigoAcesso();
    const hash = lib.hashCodigoAcesso(codigo);
    await lib.query(
      'INSERT INTO codigos_acesso (codigo_hash, plano) VALUES ($1, $2)',
      [hash, pedido.plano]);
    await lib.query(
      'UPDATE pedidos SET codigo_acesso_hash = $2 WHERE order_nsu = $1',
      [pedido.order_nsu, hash]);
    try {
      await lib.enviarEntregaEmail(pedido.email, codigo, pedido.plano);
    } catch (e) {
      // E-mail falhou: desfaz para o reenvio do webhook tentar de novo
      // (o codigo so existe em hash; sem e-mail ele se perderia).
      console.error('webhook entrega email', e.message);
      await lib.query('DELETE FROM codigos_acesso WHERE codigo_hash = $1', [hash]).catch(() => {});
      await lib.query(
        "UPDATE pedidos SET status = 'pendente', codigo_acesso_hash = NULL WHERE order_nsu = $1",
        [pedido.order_nsu]).catch(() => {});
      return lib.responder(res, 500, { erro: 'entrega pendente' });
    }
    return lib.responder(res, 200, { ok: true });
  } catch (e) {
    console.error('webhook-infinitepay', e.message);
    return lib.responder(res, 500, { erro: 'erro interno' });
  }
};

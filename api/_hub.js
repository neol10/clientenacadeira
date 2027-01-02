'use strict';
/* Cliente na Cadeira — endpoints privados SOMENTE LEITURA do Admin
   Central. Bearer <ADMIN_HUB_READ_TOKEN> (so o nome da env). Sem env =
   503. E-mail so mascarado, nenhum codigo de acesso sai daqui. */
const crypto = require('crypto');
const { query, garantirTabelas, emailValido, normalizarEmail, ipDoPedido } = require('./_lib.js');

const APP = 'cliente';
const DIA_MS = 86400000;
const LIMITES = { health: 60, summary: 60, users: 30, orders: 30 };

function tokenValido(recebido, esperado) {
  if (!recebido || !esperado) return false;
  const a = crypto.createHash('sha256').update(String(recebido), 'utf8').digest();
  const b = crypto.createHash('sha256').update(String(esperado), 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

function mascararEmail(email) {
  const e = normalizarEmail(email || '');
  const arroba = e.lastIndexOf('@');
  if (arroba <= 0 || arroba === e.length - 1) return '***';
  return e[0] + '***@' + e.slice(arroba + 1);
}

const tempo = (valor) => {
  if (!valor) return null;
  const t = new Date(valor).getTime();
  return Number.isFinite(t) ? t : null;
};
const iso = (valor) => {
  const t = tempo(valor);
  return t === null ? null : new Date(t).toISOString();
};

const janelas = new Map();
function rateLimit(chave, limite, agoraMs) {
  const atual = janelas.get(chave);
  if (!atual || agoraMs - atual.inicio >= 60000) {
    janelas.set(chave, { inicio: agoraMs, contagem: 1 });
    return true;
  }
  atual.contagem += 1;
  return atual.contagem <= limite;
}

function responder(res, status, corpo) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(corpo));
}

function auditar(rota, status) {
  try {
    console.log(JSON.stringify({
      ts: new Date().toISOString(), hub: 'admin-central', app: APP, rota, status,
    }));
  } catch { /* auditoria nao derruba a resposta */ }
}

function porteiro(rota, req, res) {
  const barrar = (status, corpo) => { auditar(rota, status); responder(res, status, corpo); return false; };
  if (req.method !== 'GET') return barrar(405, { erro: 'metodo nao permitido' });
  const hubApp = req.headers['x-hub-app'];
  if (hubApp !== undefined && hubApp !== APP) return barrar(401, { erro: 'nao autorizado' });
  const esperado = process.env.ADMIN_HUB_READ_TOKEN;
  if (!esperado) return barrar(503, { erro: 'servico indisponivel' });
  const auth = String(req.headers.authorization || '');
  const recebido = /^Bearer\s+(.+)$/i.test(auth) ? auth.replace(/^Bearer\s+/i, '').trim() : '';
  if (!tokenValido(recebido, esperado)) return barrar(401, { erro: 'nao autorizado' });
  const ip = ipDoPedido(req) || 'desconhecido';
  if (!rateLimit('admin-hub:' + rota + ':' + ip, LIMITES[rota], Date.now())) {
    return barrar(429, { erro: 'muitas requisicoes' });
  }
  return true;
}

function ok(rota, res, corpo, status) {
  auditar(rota, status || 200);
  responder(res, status || 200, corpo);
}

async function handler(req, res) {
  const url = new URL(req.url || '/', 'http://hub.local');
  const rota = String((req.query && req.query.rota) || url.searchParams.get('rota') || '');
  if (!(rota in LIMITES)) return responder(res, 404, { erro: 'rota nao encontrada' });
  if (!porteiro(rota, req, res)) return;
  const agora = new Date();
  const sha = process.env.VERCEL_GIT_COMMIT_SHA;

  try {
    await garantirTabelas();

    if (rota === 'health') {
      await query('SELECT 1');
      return ok(rota, res, {
        ok: true, app: APP, version: sha ? String(sha).slice(0, 7) : null,
        db: 'ok', ts: agora.toISOString(),
      });
    }

    if (rota === 'summary') {
      const corte7d = agora.getTime() - 7 * DIA_MS;
      const usuarios = await query('SELECT criado_em, acesso_liberado FROM users');
      const pedidos = await query(
        "SELECT status, pago_em, valor_centavos FROM pedidos WHERE status = 'pago'");
      const pagos7d = pedidos.filter((p) => {
        const t = tempo(p.pago_em);
        return t !== null && t >= corte7d && t <= agora.getTime();
      });
      return ok(rota, res, {
        users_total: usuarios.length,
        users_new_7d: usuarios.filter((u) => {
          const t = tempo(u.criado_em);
          return t !== null && t >= corte7d && t <= agora.getTime();
        }).length,
        plans_active: usuarios.filter((u) => u.acesso_liberado).length,
        trials_active: null,
        trials_expiring_3d: null,
        orders_7d: pagos7d.length,
        revenue_7d_cents: pagos7d.reduce((soma, p) => soma + (Number(p.valor_centavos) || 0), 0),
        ts: agora.toISOString(),
      });
    }

    if (rota === 'users') {
      const email = normalizarEmail(url.searchParams.get('email') || '');
      if (!emailValido(email)) return ok(rota, res, { erro: 'email invalido' }, 400);
      const linhas = await query(
        'SELECT plano, acesso_liberado, criado_em FROM users WHERE email = $1 LIMIT 1', [email]);
      const usuario = linhas[0] || null;
      return ok(rota, res, {
        found: !!usuario,
        plan: usuario ? (usuario.plano || null) : null,
        plan_expires_at: null,
        created_at: usuario ? iso(usuario.criado_em) : null,
        status: !usuario ? 'sem' : usuario.acesso_liberado ? 'plano' : 'sem',
      });
    }

    const bruto = Number.parseInt(url.searchParams.get('limit') || '', 10);
    const limite = Number.isFinite(bruto) ? Math.min(50, Math.max(1, bruto)) : 20;
    const linhas = await query(
      'SELECT order_nsu, email, plano, valor_centavos, status, criado_em ' +
      'FROM pedidos ORDER BY criado_em DESC LIMIT $1', [limite]);
    return ok(rota, res, linhas.map((o) => ({
      id_curto: o.order_nsu ? String(o.order_nsu).slice(-8) : null,
      email_mascarado: mascararEmail(o.email),
      plan: o.plano || null,
      amount_cents: Number.isFinite(Number(o.valor_centavos)) ? Number(o.valor_centavos) : null,
      status: o.status || null,
      created_at: iso(o.criado_em),
    })));
  } catch (e) {
    if (rota === 'health') {
      return ok(rota, res, {
        ok: false, app: APP, version: sha ? String(sha).slice(0, 7) : null,
        db: 'down', ts: agora.toISOString(),
      }, 503);
    }
    return ok(rota, res, { erro: 'servico indisponivel' }, 503);
  }
}

module.exports = { handler };

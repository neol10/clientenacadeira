'use strict';
/* Cliente na Cadeira — biblioteca compartilhada da API (Vercel serverless).
   Zero dependencias: Neon via HTTP SQL, Resend via fetch, crypto do Node.
   Segredos somente via process.env (DATABASE_URL, RESEND_API_KEY,
   ADMIN_SENHA opcional, SESSION_SECRET opcional). */
const crypto = require('crypto');

/* ---------- banco (Neon HTTP) ---------- */
function neonHost() {
  const url = process.env.DATABASE_URL || '';
  const m = url.match(/@([^/?]+)/);
  if (!m) throw new Error('DATABASE_URL ausente ou invalida');
  return m[1];
}
async function query(sql, params) {
  const resp = await fetch('https://' + neonHost() + '/sql', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Neon-Connection-String': process.env.DATABASE_URL,
    },
    body: JSON.stringify({ query: sql, params: params || [] }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error('Neon HTTP ' + resp.status + ': ' + (data.message || 'erro'));
  return data.rows || [];
}

let tabelasPromise = null;
function garantirTabelas() {
  if (!tabelasPromise) {
    tabelasPromise = (async () => {
      await query(`CREATE TABLE IF NOT EXISTS users (
        id BIGSERIAL PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        senha_hash TEXT,
        nome TEXT,
        acesso_liberado BOOLEAN NOT NULL DEFAULT FALSE,
        plano TEXT,
        criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await query(`CREATE TABLE IF NOT EXISTS codigos_acesso (
        id BIGSERIAL PRIMARY KEY,
        codigo_hash TEXT UNIQUE NOT NULL,
        plano TEXT NOT NULL DEFAULT 'kit',
        usado_por BIGINT REFERENCES users(id),
        usado_em TIMESTAMPTZ,
        criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await query(`CREATE TABLE IF NOT EXISTS codigos_email (
        id BIGSERIAL PRIMARY KEY,
        email TEXT NOT NULL,
        codigo_hash TEXT NOT NULL,
        expira_em TIMESTAMPTZ NOT NULL,
        tentativas INT NOT NULL DEFAULT 0,
        criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await query(`CREATE TABLE IF NOT EXISTS progresso (
        user_id BIGINT PRIMARY KEY REFERENCES users(id),
        dados JSONB NOT NULL DEFAULT '{}'::jsonb,
        atualizado_em TIMESTAMPTZ NOT NULL DEFAULT now()
      )`);
      await query(`CREATE TABLE IF NOT EXISTS pedidos (
        order_nsu TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        plano TEXT NOT NULL,
        valor_centavos INT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pendente',
        transaction_nsu TEXT,
        slug TEXT,
        codigo_acesso_hash TEXT,
        criado_em TIMESTAMPTZ NOT NULL DEFAULT now(),
        pago_em TIMESTAMPTZ
      )`);
    })().catch((e) => { tabelasPromise = null; throw e; });
  }
  return tabelasPromise;
}

/* ---------- segredos derivados ----------
   Sessao assinada com HMAC. Se SESSION_SECRET existir, usa ela; senao
   deriva de DATABASE_URL (que ja e segredo server-side e nunca sai da
   Vercel). Trocar a connection string invalida as sessoes — aceitavel. */
function segredoSessao() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  return crypto.createHash('sha256')
    .update(String(process.env.DATABASE_URL || '') + '|cnc-sessao-v1')
    .digest('hex');
}
function pepper() {
  return crypto.createHash('sha256')
    .update(String(process.env.DATABASE_URL || '') + '|cnc-pepper-v1')
    .digest('hex');
}

/* ---------- senha (scrypt) ---------- */
function hashSenha(senha) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(senha), salt, 64).toString('hex');
  return 'scrypt$' + salt + '$' + hash;
}
function verificarSenha(senha, armazenado) {
  try {
    const partes = String(armazenado || '').split('$');
    if (partes.length !== 3 || partes[0] !== 'scrypt') return false;
    const hash = crypto.scryptSync(String(senha), partes[1], 64);
    const esperado = Buffer.from(partes[2], 'hex');
    return hash.length === esperado.length && crypto.timingSafeEqual(hash, esperado);
  } catch (e) { return false; }
}

/* ---------- codigos ---------- */
function hashCodigoEmail(email, codigo) {
  return crypto.createHash('sha256')
    .update(email + '|' + codigo + '|' + pepper()).digest('hex');
}
function gerarCodigoEmail() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}
const ALFABETO_CODIGO = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // sem 0/O/1/I/L
function gerarCodigoAcesso() {
  const bloco = () => Array.from({ length: 4 },
    () => ALFABETO_CODIGO[crypto.randomInt(ALFABETO_CODIGO.length)]).join('');
  return 'CC-' + bloco() + '-' + bloco();
}
function normalizarCodigoAcesso(codigo) {
  return String(codigo || '').trim().toUpperCase().replace(/\s+/g, '');
}
function hashCodigoAcesso(codigo) {
  return crypto.createHash('sha256')
    .update(normalizarCodigoAcesso(codigo) + '|' + pepper()).digest('hex');
}

/* ---------- sessao (cookie httpOnly assinado) ---------- */
const COOKIE_NOME = 'cnc_sessao';
const SESSAO_DIAS = 30;
function assinarSessao(userId) {
  const exp = Date.now() + SESSAO_DIAS * 24 * 60 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ uid: userId, exp })).toString('base64url');
  const assinatura = crypto.createHmac('sha256', segredoSessao())
    .update(payload).digest('base64url');
  return payload + '.' + assinatura;
}
function validarSessao(token) {
  try {
    const [payload, assinatura] = String(token || '').split('.');
    if (!payload || !assinatura) return null;
    const esperada = crypto.createHmac('sha256', segredoSessao())
      .update(payload).digest('base64url');
    const a = Buffer.from(assinatura), b = Buffer.from(esperada);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const dados = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!dados.uid || !dados.exp || dados.exp < Date.now()) return null;
    return dados.uid;
  } catch (e) { return null; }
}
function lerCookie(req, nome) {
  const bruto = (req.headers && req.headers.cookie) || '';
  for (const parte of bruto.split(';')) {
    const i = parte.indexOf('=');
    if (i > 0 && parte.slice(0, i).trim() === nome) {
      return decodeURIComponent(parte.slice(i + 1).trim());
    }
  }
  return null;
}
function cookieSessao(userId) {
  return COOKIE_NOME + '=' + assinarSessao(userId) +
    '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + (SESSAO_DIAS * 24 * 60 * 60);
}
function cookieLimpar() {
  return COOKIE_NOME + '=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
}
async function usuarioDaSessao(req) {
  const uid = validarSessao(lerCookie(req, COOKIE_NOME));
  if (!uid) return null;
  await garantirTabelas();
  const rows = await query(
    'SELECT id, email, nome, acesso_liberado, plano FROM users WHERE id = $1', [uid]);
  return rows[0] || null;
}

/* ---------- utilidades HTTP ---------- */
function responder(res, status, corpo, headers) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (headers) for (const k of Object.keys(headers)) res.setHeader(k, headers[k]);
  res.end(JSON.stringify(corpo));
}
async function lerCorpo(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  const partes = [];
  for await (const chunk of req) partes.push(chunk);
  const texto = Buffer.concat(partes).toString('utf8');
  if (!texto) return {};
  try { return JSON.parse(texto); } catch (e) { return {}; }
}
function emailValido(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || ''));
}
function normalizarEmail(email) {
  return String(email || '').trim().toLowerCase();
}
function ipDoPedido(req) {
  const fwd = (req.headers && req.headers['x-forwarded-for']) || '';
  return String(fwd).split(',')[0].trim() || 'sem-ip';
}

/* Rate limit em memoria (por instancia da funcao) + limites no banco
   para codigos de e-mail. Suficiente para o volume do kit. */
const baldes = new Map();
function rateLimit(chave, maximo, janelaMs) {
  const agora = Date.now();
  const lista = (baldes.get(chave) || []).filter((t) => agora - t < janelaMs);
  if (lista.length >= maximo) { baldes.set(chave, lista); return false; }
  lista.push(agora);
  baldes.set(chave, lista);
  if (baldes.size > 5000) baldes.clear();
  return true;
}

/* ---------- e-mail (Resend) ---------- */
async function enviarEmail(email, subject, html, text) {
  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + process.env.RESEND_API_KEY,
    },
    body: JSON.stringify({
      from: 'Cliente na Cadeira <contato@newneo.com.br>',
      to: [email], subject, html, text,
    }),
  });
  if (!resp.ok) {
    const detalhe = await resp.text().catch(() => '');
    throw new Error('Resend HTTP ' + resp.status + ': ' + detalhe.slice(0, 200));
  }
}
async function enviarCodigoEmail(email, codigo) {
  await enviarEmail(email, 'Seu código de acesso: ' + codigo,
    '<div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:24px">' +
    '<h2 style="color:#c24d84">Cliente na Cadeira 💺</h2>' +
    '<p>Seu código para entrar no kit é:</p>' +
    '<p style="font-size:36px;font-weight:bold;letter-spacing:8px;color:#6d2547">' + codigo + '</p>' +
    '<p>Ele vale por 10 minutos. Se não foi você que pediu, ignore este e-mail.</p>' +
    '<p style="color:#8a5a70;font-size:13px">NEWNEO — clientenacadeira.newneo.com.br</p></div>',
    'Cliente na Cadeira\n\nSeu código para entrar no kit é: ' + codigo +
    '\n\nEle vale por 10 minutos. Se não foi você que pediu, ignore este e-mail.');
}
async function enviarEntregaEmail(email, codigoAcesso, plano) {
  const combo = plano === 'combo';
  const link = 'https://clientenacadeira.newneo.com.br/kit-completo';
  const extraHtml = combo
    ? '<tr><td style="padding:0 28px 8px;font-size:15px;line-height:1.6;color:#5b3a4a">' +
      'Seu combo também inclui os <b>Prompts Ilimitados do Estúdio NEWNEO</b>. ' +
      'Se ainda não recebeu o acesso a eles, fale com a gente pelo Instagram ' +
      '<a href="https://instagram.com/newneo.br" style="color:#c24d84;font-weight:bold;text-decoration:none">@newneo.br</a>.</td></tr>'
    : '';
  const html =
    '<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1"></head>' +
    '<body style="margin:0;padding:0;background:#fdf0f5">' +
    '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#fdf0f5;padding:24px 12px">' +
    '<tr><td align="center">' +
    '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border:1px solid #f3d3e0;border-radius:24px;overflow:hidden;font-family:Arial,Helvetica,sans-serif">' +
    '<tr><td style="background:linear-gradient(135deg,#c73a74,#f06ba8);padding:30px 28px 24px;text-align:center">' +
    '<div style="font-size:28px;font-weight:bold;color:#ffffff">Cliente na Cadeira 💺</div>' +
    '<div style="font-size:15px;color:#ffe3ef;margin-top:6px">Compra confirmada — obrigada! 💖</div></td></tr>' +
    '<tr><td style="padding:26px 28px 4px;font-size:16px;line-height:1.6;color:#3d2030">' +
    'Seu kit já está liberado. Guarde este e-mail: nele está o seu ' +
    '<b>código de acesso</b> (de uso único, só seu).</td></tr>' +
    '<tr><td style="padding:14px 28px 4px" align="center">' +
    '<div style="background:#fdf0f5;border:2px dashed #f06ba8;border-radius:16px;padding:18px 10px">' +
    '<div style="font-size:12px;letter-spacing:2px;color:#a05a7c;font-weight:bold">SEU CÓDIGO DE ACESSO</div>' +
    '<div style="font-size:32px;font-weight:bold;letter-spacing:3px;color:#6d2547;margin-top:6px">' + codigoAcesso + '</div>' +
    '<div style="font-size:13px;color:#a05a7c;margin-top:6px">Toque e segure no código para copiar</div>' +
    '</div></td></tr>' +
    '<tr><td style="padding:20px 28px 4px;font-size:16px;line-height:1.65;color:#3d2030">' +
    '<b>Primeiro acesso, rapidinho:</b>' +
    '<ol style="margin:10px 0 0;padding-left:22px">' +
    '<li>Toque no botão abaixo para abrir seu kit</li>' +
    '<li>Toque em <b>“Primeiro acesso? Ativar meu kit”</b></li>' +
    '<li>Informe <b>este e-mail</b>, o <b>código de acesso</b> acima e crie sua senha</li>' +
    '<li>Pronto — o kit já abre liberado, e seu progresso fica salvo na sua conta</li></ol></td></tr>' +
    '<tr><td style="padding:22px 28px 8px" align="center">' +
    '<a href="' + link + '" style="display:inline-block;background:linear-gradient(135deg,#c73a74,#f06ba8);color:#ffffff;font-size:17px;font-weight:bold;text-decoration:none;padding:16px 38px;border-radius:999px">Abrir meu kit 💺</a></td></tr>' +
    extraHtml +
    '<tr><td style="padding:14px 28px 26px;font-size:14px;line-height:1.6;color:#8a5a70;text-align:center">' +
    'Dúvidas? Chama a gente no Instagram ' +
    '<a href="https://instagram.com/newneo.br" style="color:#c24d84;font-weight:bold;text-decoration:none">@newneo.br</a><br>' +
    '<span style="font-size:12px">NEWNEO — clientenacadeira.newneo.com.br</span></td></tr>' +
    '</table></td></tr></table></body></html>';
  const texto =
    'Cliente na Cadeira — compra confirmada!\n\n' +
    'Seu código de acesso (uso único, guarde este e-mail): ' + codigoAcesso + '\n\n' +
    'Primeiro acesso, rapidinho:\n' +
    '1. Abra ' + link + '\n' +
    '2. Toque em "Primeiro acesso? Ativar meu kit"\n' +
    '3. Informe este e-mail, o código de acesso acima e crie sua senha\n' +
    '4. Pronto — o kit já abre liberado\n\n' +
    (combo ? 'Seu combo inclui os Prompts Ilimitados do Estúdio NEWNEO; se ainda não recebeu esse acesso, fale com @newneo.br.\n\n' : '') +
    'Dúvidas? Instagram @newneo.br.\nNEWNEO — clientenacadeira.newneo.com.br';
  await enviarEmail(email, 'Compra confirmada! Seu acesso ao Cliente na Cadeira 💺', html, texto);
}

/* ---------- InfinitePay (Checkout Integrado) ----------
   Webhook NAO tem assinatura: liberacao so apos payment_check paid:true.
   Handle e chave somente via env (INFINITEPAY_HANDLE / INFINITEPAY_API_KEY). */
const PLANOS = {
  kit: { valorCentavos: 2700, descricao: 'Cliente na Cadeira — Kit Completo' },
  combo: { valorCentavos: 3690, descricao: 'Cliente na Cadeira + Prompts Ilimitados' },
};
function infinitepayHeaders() {
  const h = { 'Content-Type': 'application/json' };
  if (process.env.INFINITEPAY_API_KEY) h['X-Api-Key'] = process.env.INFINITEPAY_API_KEY;
  return h;
}
async function criarLinkPagamento({ orderNsu, email, plano }) {
  const p = PLANOS[plano];
  const resp = await fetch('https://api.checkout.infinitepay.io/links', {
    method: 'POST',
    headers: infinitepayHeaders(),
    body: JSON.stringify({
      handle: process.env.INFINITEPAY_HANDLE,
      items: [{ description: p.descricao, quantity: 1, price: p.valorCentavos }],
      order_nsu: orderNsu,
      redirect_url: 'https://clientenacadeira.newneo.com.br/obrigado',
      webhook_url: 'https://clientenacadeira.newneo.com.br/api/webhook-infinitepay',
      customer: { email },
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.url) {
    throw new Error('InfinitePay links HTTP ' + resp.status + ': ' +
      JSON.stringify(data).slice(0, 200));
  }
  return data.url;
}
async function confirmarPagamento({ orderNsu, transactionNsu, slug }) {
  const resp = await fetch('https://api.checkout.infinitepay.io/payment_check', {
    method: 'POST',
    headers: infinitepayHeaders(),
    body: JSON.stringify({
      handle: process.env.INFINITEPAY_HANDLE,
      order_nsu: orderNsu,
      transaction_nsu: transactionNsu,
      slug,
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error('InfinitePay payment_check HTTP ' + resp.status + ': ' +
      JSON.stringify(data).slice(0, 200));
  }
  return data;
}

module.exports = {
  query, garantirTabelas,
  hashSenha, verificarSenha,
  hashCodigoEmail, gerarCodigoEmail,
  gerarCodigoAcesso, normalizarCodigoAcesso, hashCodigoAcesso,
  assinarSessao, validarSessao, cookieSessao, cookieLimpar, usuarioDaSessao, lerCookie,
  responder, lerCorpo, emailValido, normalizarEmail, ipDoPedido, rateLimit,
  enviarCodigoEmail, enviarEntregaEmail,
  PLANOS, criarLinkPagamento, confirmarPagamento,
};

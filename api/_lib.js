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
async function enviarCodigoEmail(email, codigo) {
  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + process.env.RESEND_API_KEY,
    },
    body: JSON.stringify({
      from: 'Cliente na Cadeira <contato@newneo.com.br>',
      to: [email],
      subject: 'Seu código de acesso: ' + codigo,
      html: '<div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:24px">' +
        '<h2 style="color:#c24d84">Cliente na Cadeira 💺</h2>' +
        '<p>Seu código para entrar no kit é:</p>' +
        '<p style="font-size:36px;font-weight:bold;letter-spacing:8px;color:#6d2547">' + codigo + '</p>' +
        '<p>Ele vale por 10 minutos. Se não foi você que pediu, ignore este e-mail.</p>' +
        '<p style="color:#8a5a70;font-size:13px">NEWNEO — clientenacadeira.newneo.com.br</p></div>',
      text: 'Cliente na Cadeira\n\nSeu código para entrar no kit é: ' + codigo +
        '\n\nEle vale por 10 minutos. Se não foi você que pediu, ignore este e-mail.',
    }),
  });
  if (!resp.ok) {
    const detalhe = await resp.text().catch(() => '');
    throw new Error('Resend HTTP ' + resp.status + ': ' + detalhe.slice(0, 200));
  }
}

module.exports = {
  query, garantirTabelas,
  hashSenha, verificarSenha,
  hashCodigoEmail, gerarCodigoEmail,
  gerarCodigoAcesso, normalizarCodigoAcesso, hashCodigoAcesso,
  assinarSessao, validarSessao, cookieSessao, cookieLimpar, usuarioDaSessao, lerCookie,
  responder, lerCorpo, emailValido, normalizarEmail, ipDoPedido, rateLimit,
  enviarCodigoEmail,
};

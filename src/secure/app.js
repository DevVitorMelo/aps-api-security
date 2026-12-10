'use strict';

/**
 * LOJA DEMO — API SEGURA
 *
 * Mesma API da versão vulnerável, com a correção de cada falha marcada com
 * "CORREÇÃO (APIx:2023)", em referência ao OWASP API Security Top 10 2023.
 */

const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { createRouter } = require('../lib/http');
const jwt = require('../lib/jwt');
const { createDb } = require('../data/seed');

const scrypt = promisify(crypto.scrypt);

// CORREÇÃO (API2:2023): chave longa e aleatória, lida do ambiente.
// Sem variável definida, gera 256 bits aleatórios a cada inicialização.
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_SEC = 15 * 60; // token vale 15 minutos

// CORREÇÃO (API2:2023): hash de senha lento, com salt aleatório por usuário
// (scrypt com os parâmetros mínimos recomendados pela OWASP: N=2^17, r=8, p=1).
const SCRYPT = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(String(password), salt, 32, SCRYPT);
  return `scrypt$${salt.toString('base64')}$${hash.toString('base64')}`;
}

async function verifyPassword(password, stored) {
  const [, saltB64, hashB64] = stored.split('$');
  const expected = Buffer.from(hashB64, 'base64');
  const actual = await scrypt(String(password), Buffer.from(saltB64, 'base64'), expected.length, SCRYPT);
  return crypto.timingSafeEqual(actual, expected); // comparação em tempo constante
}

// Hash usado quando o e-mail não existe, para o tempo de resposta não
// revelar quais e-mails estão cadastrados.
const DUMMY_HASH_PROMISE = hashPassword('senha-inexistente');

// CORREÇÃO (API4:2023): limite de requisições por IP (janela fixa).
function createRateLimiter({ windowMs, max }) {
  const hits = new Map();
  return (req, res) => {
    const key = req.socket.remoteAddress;
    const now = Date.now();
    let entry = hits.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }
    entry.count++;
    if (entry.count > max) {
      const retryAfter = Math.ceil((entry.resetAt - now) / 1000);
      return res.json(429, { erro: 'Muitas requisições. Tente novamente em instantes.' }, {
        'Retry-After': String(retryAfter),
      });
    }
  };
}

// CORREÇÃO (API2:2023): bloqueio da conta após falhas seguidas de login.
const MAX_LOGIN_FAILURES = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

async function createApp() {
  const db = createDb();
  for (const user of db.users) {
    user.passwordHash = await hashPassword(user.password);
    delete user.password;
  }

  const loginFailures = new Map(); // e-mail -> { count, lockedUntil }

  // CORREÇÃO (API4:2023): corpo da requisição limitado a 10 KB.
  const app = createRouter({ name: 'segura', bodyLimitBytes: 10 * 1024 });
  app.use(createRateLimiter({ windowMs: 10_000, max: 30 }));

  // CORREÇÃO (API2:2023): só aceita o algoritmo esperado (HS256), confere a
  // assinatura em tempo constante e exige que o token não esteja expirado.
  function verifyToken(token) {
    const decoded = jwt.decode(token);
    if (!decoded) return null;
    if (decoded.header.alg !== 'HS256' || decoded.header.typ !== 'JWT') return null;

    const expected = Buffer.from(jwt.hmacSha256(decoded.signingInput, JWT_SECRET));
    const received = Buffer.from(decoded.signature);
    if (expected.length !== received.length || !crypto.timingSafeEqual(expected, received)) {
      return null;
    }

    const now = Math.floor(Date.now() / 1000);
    if (typeof decoded.payload.exp !== 'number' || decoded.payload.exp <= now) return null;

    return decoded.payload;
  }

  function authenticate(req, res) {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const payload = token && verifyToken(token);
    const user = payload && db.users.find((u) => u.id === payload.sub);
    if (!user) return res.json(401, { erro: 'Não autenticado' });
    req.user = user;
  }

  // O papel vem do banco de dados, nunca do token ou do corpo da requisição.
  function requireAdmin(req, res) {
    if (req.user.role !== 'admin') {
      return res.json(403, { erro: 'Acesso restrito a administradores' });
    }
  }

  // CORREÇÃO (API5:2023): negar por padrão. Toda rota sob /api/admin passa
  // pela mesma verificação central, antes de chegar ao handler.
  app.use((req, res) => {
    if (!req.path.startsWith('/api/admin/')) return;
    authenticate(req, res);
    if (res.writableEnded) return;
    requireAdmin(req, res);
  });

  // CORREÇÃO (API3:2023): a resposta é montada campo a campo (DTO).
  // O hash da senha nunca sai da API.
  const toUserDto = ({ id, name, email, phone, role }) => ({ id, name, email, phone, role });

  app.get('/api/health', (req, res) => res.json(200, { status: 'ok', versao: 'segura' }));

  // ---------------------------------------------------------------- Login
  app.post('/api/auth/login', async (req, res) => {
    const email = typeof req.body.email === 'string' ? req.body.email.toLowerCase() : '';
    const password = typeof req.body.password === 'string' ? req.body.password : '';

    const state = loginFailures.get(email) || { count: 0, lockedUntil: 0 };
    if (state.lockedUntil > Date.now()) {
      return res.json(429, { erro: 'Conta temporariamente bloqueada por excesso de tentativas' });
    }

    const user = db.users.find((u) => u.email === email);
    const ok = await verifyPassword(password, user ? user.passwordHash : await DUMMY_HASH_PROMISE);

    if (!user || !ok) {
      state.count++;
      if (state.count >= MAX_LOGIN_FAILURES) {
        state.lockedUntil = Date.now() + LOCKOUT_MS;
        state.count = 0;
      }
      loginFailures.set(email, state);
      return res.json(401, { erro: 'E-mail ou senha inválidos' });
    }

    loginFailures.delete(email);
    const token = jwt.sign({ sub: user.id }, JWT_SECRET, { expiresInSec: TOKEN_TTL_SEC });
    res.json(200, { token, expiraEm: TOKEN_TTL_SEC });
  });

  // ---------------------------------------------------------------- Perfil
  app.get('/api/users/me', authenticate, (req, res) => {
    res.json(200, toUserDto(req.user));
  });

  // CORREÇÃO (API3:2023): lista de campos permitidos. Qualquer outro campo,
  // como "role", é recusado.
  const EDITABLE_FIELDS = ['name', 'phone'];

  app.patch('/api/users/me', authenticate, (req, res) => {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const forbidden = Object.keys(body).filter((field) => !EDITABLE_FIELDS.includes(field));
    if (forbidden.length) {
      return res.json(400, { erro: `Campos não permitidos: ${forbidden.join(', ')}` });
    }
    for (const field of EDITABLE_FIELDS) {
      if (field in body) {
        if (typeof body[field] !== 'string' || body[field].length > 100) {
          return res.json(400, { erro: `Valor inválido para ${field}` });
        }
        req.user[field] = body[field];
      }
    }
    res.json(200, toUserDto(req.user));
  });

  // ---------------------------------------------------------------- Produtos
  // CORREÇÃO (API4:2023): o servidor valida quantos registros devolve.
  const MAX_PAGE_SIZE = 50;

  app.get('/api/products', (req, res) => {
    const limit = req.query.limit === undefined ? 20 : Number(req.query.limit);
    const page = req.query.page === undefined ? 1 : Number(req.query.page);
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_PAGE_SIZE) {
      return res.json(400, { erro: `"limit" deve ser um inteiro entre 1 e ${MAX_PAGE_SIZE}` });
    }
    if (!Number.isInteger(page) || page < 1) {
      return res.json(400, { erro: '"page" deve ser um inteiro maior que zero' });
    }
    const start = (page - 1) * limit;
    res.json(200, {
      total: db.products.length,
      page,
      limit,
      items: db.products.slice(start, start + limit),
    });
  });

  // ---------------------------------------------------------------- Pedidos
  app.get('/api/orders', authenticate, (req, res) => {
    res.json(200, db.orders.filter((o) => o.userId === req.user.id));
  });

  // CORREÇÃO (API1:2023): o pedido só é devolvido se pertencer ao usuário
  // logado. Para os demais, a resposta é 404, sem confirmar que o id existe.
  app.get('/api/orders/:id', authenticate, (req, res) => {
    const order = db.orders.find(
      (o) => o.id === Number(req.params.id) && o.userId === req.user.id,
    );
    if (!order) return res.json(404, { erro: 'Pedido não encontrado' });
    res.json(200, order);
  });

  // ---------------------------------------------------------------- Admin
  // As duas rotas já passaram pela verificação central de admin (acima).
  app.get('/api/admin/users', (req, res) => {
    res.json(200, db.users.map(toUserDto));
  });

  app.delete('/api/admin/users/:id', (req, res) => {
    const index = db.users.findIndex((u) => u.id === Number(req.params.id));
    if (index === -1) return res.json(404, { erro: 'Usuário não encontrado' });
    const [removed] = db.users.splice(index, 1);
    res.json(200, { mensagem: `Usuário ${removed.email} removido` });
  });

  return app.handler;
}

module.exports = { createApp };

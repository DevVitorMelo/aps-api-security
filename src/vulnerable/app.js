'use strict';

/**
 * LOJA DEMO — API VULNERÁVEL
 *
 * Versão propositalmente insegura, para fins didáticos (APS: Segurança em APIs
 * REST). Cada falha está marcada com "FALHA (APIx:2023)", em referência ao
 * OWASP API Security Top 10 2023.
 *
 * NÃO use este código em produção.
 */

const crypto = require('node:crypto');
const { createRouter } = require('../lib/http');
const jwt = require('../lib/jwt');
const { createDb } = require('../data/seed');

// FALHA (API2:2023): chave do JWT fraca, curta e fixa no código-fonte.
const JWT_SECRET = 'segredo';

// FALHA (API2:2023): senha guardada com hash rápido e sem "salt" (SHA-256 puro).
// Senhas comuns viram o mesmo hash em qualquer sistema e são quebradas por tabela.
const hashPassword = (password) =>
  crypto.createHash('sha256').update(String(password)).digest('hex');

function createApp() {
  const db = createDb();
  for (const user of db.users) {
    user.passwordHash = hashPassword(user.password);
    delete user.password;
  }

  // FALHA (API4:2023): sem limite de tamanho do corpo e sem rate limiting.
  const app = createRouter({ name: 'vulneravel' });

  // FALHA (API2:2023): confia no algoritmo que vem dentro do próprio token
  // ("alg": "none" passa sem assinatura) e não confere a expiração ("exp").
  function verifyToken(token) {
    const decoded = jwt.decode(token);
    if (!decoded) return null;

    if (decoded.header.alg === 'none') return decoded.payload;

    const expected = jwt.hmacSha256(decoded.signingInput, JWT_SECRET);
    if (decoded.signature !== expected) return null;

    return decoded.payload;
  }

  function authenticate(req, res) {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const payload = token && verifyToken(token);
    const user = payload && db.users.find((u) => u.id === Number(payload.sub));
    if (!user) return res.json(401, { erro: 'Não autenticado' });
    req.user = user;
  }

  function requireAdmin(req, res) {
    if (req.user.role !== 'admin') {
      return res.json(403, { erro: 'Acesso restrito a administradores' });
    }
  }

  app.get('/api/health', (req, res) => res.json(200, { status: 'ok', versao: 'vulneravel' }));

  // ---------------------------------------------------------------- Login
  // FALHA (API2:2023): nenhuma limitação de tentativas (permite força bruta)
  // e o token emitido nunca expira.
  app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;
    const user = db.users.find((u) => u.email === email);
    if (!user || user.passwordHash !== hashPassword(password)) {
      return res.json(401, { erro: 'E-mail ou senha inválidos' });
    }
    const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET); // sem "exp"
    res.json(200, { token });
  });

  // ---------------------------------------------------------------- Perfil
  // FALHA (API3:2023): devolve o objeto inteiro do banco, inclusive o hash da senha.
  app.get('/api/users/me', authenticate, (req, res) => {
    res.json(200, req.user);
  });

  // FALHA (API3:2023): "mass assignment". Copia para o usuário QUALQUER campo
  // enviado no corpo, inclusive "role", que deveria ser só leitura.
  app.patch('/api/users/me', authenticate, (req, res) => {
    Object.assign(req.user, req.body);
    res.json(200, req.user);
  });

  // ---------------------------------------------------------------- Produtos
  // FALHA (API4:2023): o parâmetro "limit" não tem teto. Um único cliente pode
  // pedir o catálogo inteiro (20.000 itens) de uma vez, quantas vezes quiser.
  app.get('/api/products', (req, res) => {
    const limit = Number(req.query.limit) || 20;
    const page = Number(req.query.page) || 1;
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

  // FALHA (API1:2023): BOLA. Busca o pedido só pelo id da URL, sem conferir
  // se ele pertence ao usuário logado. Basta trocar o número para ver o
  // pedido (endereço, itens, cartão) de outra pessoa.
  app.get('/api/orders/:id', authenticate, (req, res) => {
    const order = db.orders.find((o) => o.id === Number(req.params.id));
    if (!order) return res.json(404, { erro: 'Pedido não encontrado' });
    res.json(200, order);
  });

  // ---------------------------------------------------------------- Admin
  // Esta rota está protegida corretamente (exige papel "admin")...
  app.get('/api/admin/users', authenticate, requireAdmin, (req, res) => {
    res.json(
      200,
      db.users.map(({ id, name, email, role }) => ({ id, name, email, role })),
    );
  });

  // FALHA (API5:2023): BFLA. ...mas esta, igualmente administrativa, só exige
  // estar logado. Qualquer cliente consegue apagar a conta de outro usuário.
  app.delete('/api/admin/users/:id', authenticate, (req, res) => {
    const index = db.users.findIndex((u) => u.id === Number(req.params.id));
    if (index === -1) return res.json(404, { erro: 'Usuário não encontrado' });
    const [removed] = db.users.splice(index, 1);
    res.json(200, { mensagem: `Usuário ${removed.email} removido` });
  });

  return app.handler;
}

module.exports = { createApp };

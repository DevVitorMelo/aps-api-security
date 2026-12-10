'use strict';

/**
 * Mini roteador HTTP sobre o módulo nativo "node:http", sem dependências.
 * Usado pelas duas versões da API (vulnerável e segura), para que a única
 * diferença entre elas seja o código de segurança de cada rota.
 */

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function toPattern(path) {
  const keys = [];
  const source = path.replace(/:(\w+)/g, (_, key) => {
    keys.push(key);
    return '([^/]+)';
  });
  return { regex: new RegExp(`^${source}/?$`), keys };
}

function readBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    if (req.method === 'GET' || req.method === 'HEAD') {
      req.resume();
      return resolve({});
    }

    const chunks = [];
    let size = 0;
    let tooLarge = false;

    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        tooLarge = true; // continua lendo para responder, mas descarta o conteúdo
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (tooLarge) return reject(new HttpError(413, 'Corpo da requisição grande demais'));
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new HttpError(400, 'JSON inválido'));
      }
    });

    req.on('error', reject);
  });
}

function createRouter({ name = 'api', bodyLimitBytes = Infinity } = {}) {
  const middlewares = [];
  const routes = [];

  function add(method, path, handlers) {
    routes.push({ method, ...toPattern(path), handlers });
  }

  function match(method, path) {
    for (const route of routes) {
      if (route.method !== method) continue;
      const found = route.regex.exec(path);
      if (!found) continue;
      const params = {};
      route.keys.forEach((key, i) => {
        params[key] = decodeURIComponent(found[i + 1]);
      });
      return { route, params };
    }
    return null;
  }

  async function handler(req, res) {
    res.json = (status, data, headers = {}) => {
      if (res.writableEnded) return;
      const body = JSON.stringify(data, null, 2);
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        'X-API-Versao': name,
        ...headers,
      });
      res.end(body);
    };

    try {
      const url = new URL(req.url, 'http://localhost');
      req.path = url.pathname;
      req.query = Object.fromEntries(url.searchParams);

      // Middlewares globais (ex.: rate limiting na versão segura)
      for (const mw of middlewares) {
        await mw(req, res);
        if (res.writableEnded) return;
      }

      const found = match(req.method, req.path);
      if (!found) return res.json(404, { erro: 'Rota não encontrada' });

      req.params = found.params;
      req.body = await readBody(req, bodyLimitBytes);

      // Cada handler pode encerrar a resposta (ex.: middleware de autenticação)
      for (const h of found.route.handlers) {
        await h(req, res);
        if (res.writableEnded) return;
      }
    } catch (err) {
      if (err instanceof HttpError) return res.json(err.status, { erro: err.message });
      console.error(`[${name}]`, err);
      res.json(500, { erro: 'Erro interno' });
    }
  }

  return {
    use: (fn) => middlewares.push(fn),
    get: (path, ...h) => add('GET', path, h),
    post: (path, ...h) => add('POST', path, h),
    patch: (path, ...h) => add('PATCH', path, h),
    delete: (path, ...h) => add('DELETE', path, h),
    handler,
  };
}

module.exports = { createRouter, HttpError };

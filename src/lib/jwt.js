'use strict';

/**
 * JWT (JSON Web Token) implementado com o módulo nativo "node:crypto".
 * Um JWT tem três partes em base64url, separadas por ponto:
 *   header.payload.assinatura
 * A assinatura é um HMAC-SHA256 de "header.payload" com uma chave secreta.
 *
 * Este módulo só cria e decodifica tokens. A VERIFICAÇÃO fica dentro de cada
 * versão da API, porque é justamente nela que mora a diferença entre a versão
 * vulnerável e a segura.
 */

const crypto = require('node:crypto');

const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');

function hmacSha256(signingInput, secret) {
  return crypto.createHmac('sha256', secret).update(signingInput).digest('base64url');
}

/**
 * Cria um token HS256.
 * @param {object} payload dados do token (ex.: { sub: 2 })
 * @param {string} secret chave secreta
 * @param {{ expiresInSec?: number }} options validade em segundos (opcional)
 */
function sign(payload, secret, { expiresInSec } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const body = { ...payload, iat: now };
  if (expiresInSec) body.exp = now + expiresInSec;

  const signingInput = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(body)}`;
  return `${signingInput}.${hmacSha256(signingInput, secret)}`;
}

/** Separa e decodifica as partes do token, SEM verificar nada. */
function decode(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  try {
    return {
      header: JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')),
      payload: JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')),
      signature: parts[2],
      signingInput: `${parts[0]}.${parts[1]}`,
    };
  } catch {
    return null;
  }
}

module.exports = { sign, decode, hmacSha256, encode };

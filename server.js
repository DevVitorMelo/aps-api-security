'use strict';

/**
 * Sobe as duas versões da API da Loja Demo, lado a lado:
 *   API vulnerável: http://localhost:3001
 *   API segura:     http://localhost:3002
 *
 * Uso: node server.js
 */

const http = require('node:http');
const vulnerable = require('./src/vulnerable/app');
const secure = require('./src/secure/app');

const PORT_VULNERABLE = Number(process.env.PORT_VULNERABLE) || 3001;
const PORT_SECURE = Number(process.env.PORT_SECURE) || 3002;

async function main() {
  const secureHandler = await secure.createApp(); // calcula os hashes scrypt das senhas

  http.createServer(vulnerable.createApp()).listen(PORT_VULNERABLE, () => {
    console.log(`API vulnerável rodando em http://localhost:${PORT_VULNERABLE}`);
  });

  http.createServer(secureHandler).listen(PORT_SECURE, () => {
    console.log(`API segura rodando em     http://localhost:${PORT_SECURE}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

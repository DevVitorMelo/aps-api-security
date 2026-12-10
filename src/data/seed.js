'use strict';

/**
 * Dados fictícios da "Loja Demo", em memória.
 * Cada versão da API chama createDb() e recebe sua própria cópia, então um
 * ataque contra a API vulnerável não afeta a segura (e vice-versa).
 * Reiniciar o servidor restaura os dados.
 *
 * As senhas ficam em texto aqui só para a demonstração: cada API transforma
 * a senha em hash ao iniciar, com o seu próprio método.
 */

const FEATURED_PRODUCTS = [
  { name: 'Notebook 14"', price: 3899.9, category: 'Informática' },
  { name: 'Mouse sem fio', price: 89.9, category: 'Periféricos' },
  { name: 'Teclado mecânico', price: 349.0, category: 'Periféricos' },
  { name: 'Monitor 24"', price: 899.0, category: 'Informática' },
  { name: 'Headset USB', price: 199.9, category: 'Áudio' },
];

// Catálogo grande de propósito, para o cenário de consumo de recursos (API4).
const CATALOG_SIZE = 20000;

function createProducts() {
  const products = [];
  for (let id = 1; id <= CATALOG_SIZE; id++) {
    const featured = FEATURED_PRODUCTS[id - 1];
    products.push({
      id,
      name: featured ? featured.name : `Produto genérico ${id}`,
      category: featured ? featured.category : 'Diversos',
      price: featured ? featured.price : Number((10 + (id % 500) * 1.5).toFixed(2)),
      stock: (id * 7) % 100,
    });
  }
  return products;
}

function createDb() {
  const users = [
    {
      id: 1,
      name: 'Ana Souza',
      email: 'admin@example.com',
      password: 'Adm!n#Loja-2026',
      role: 'admin',
      phone: '(11) 90000-0001',
    },
    {
      id: 2,
      name: 'Maria Oliveira',
      email: 'maria@example.com',
      password: '123456', // senha fraca de propósito (alvo da força bruta)
      role: 'customer',
      phone: '(11) 90000-0002',
    },
    {
      id: 3,
      name: 'João Santos',
      email: 'joao@example.com',
      password: 'joao2026', // o "atacante" das demonstrações
      role: 'customer',
      phone: '(11) 90000-0003',
    },
    {
      id: 4,
      name: 'Carlos Lima',
      email: 'carlos@example.com',
      password: 'Carl0s!2026',
      role: 'customer',
      phone: '(11) 90000-0004',
    },
  ];

  const orders = [
    {
      id: 1001,
      userId: 2,
      status: 'entregue',
      createdAt: '2026-11-03',
      items: [{ productId: 1, name: 'Notebook 14"', qty: 1, price: 3899.9 }],
      total: 3899.9,
      shippingAddress: 'Rua das Acácias, 120, ap. 32 – São Paulo/SP – 04000-000',
      paymentCard: '**** **** **** 4242',
    },
    {
      id: 1002,
      userId: 3,
      status: 'em transporte',
      createdAt: '2026-11-20',
      items: [{ productId: 2, name: 'Mouse sem fio', qty: 2, price: 89.9 }],
      total: 179.8,
      shippingAddress: 'Av. dos Ipês, 45 – Guarulhos/SP – 07000-000',
      paymentCard: '**** **** **** 1881',
    },
    {
      id: 1003,
      userId: 2,
      status: 'processando',
      createdAt: '2026-12-01',
      items: [
        { productId: 3, name: 'Teclado mecânico', qty: 1, price: 349.0 },
        { productId: 5, name: 'Headset USB', qty: 1, price: 199.9 },
      ],
      total: 548.9,
      shippingAddress: 'Rua das Acácias, 120, ap. 32 – São Paulo/SP – 04000-000',
      paymentCard: '**** **** **** 4242',
    },
    {
      id: 1004,
      userId: 4,
      status: 'entregue',
      createdAt: '2026-10-15',
      items: [{ productId: 4, name: 'Monitor 24"', qty: 1, price: 899.0 }],
      total: 899.0,
      shippingAddress: 'Rua Jequitibá, 9 – Osasco/SP – 06000-000',
      paymentCard: '**** **** **** 0005',
    },
  ];

  return { users, orders, products: createProducts() };
}

module.exports = { createDb };

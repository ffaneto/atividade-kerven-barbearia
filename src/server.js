require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');

const app = express();
const prisma = new PrismaClient();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'chave-secreta-web2';

app.use(express.json());

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

const parseId = (valor) => {
  const id = Number(valor);
  return Number.isInteger(id) && id > 0 ? id : null;
};

function autenticar(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ erro: 'Token não fornecido.' });
  }
  try {
    req.usuario = jwt.verify(header.split(' ')[1], JWT_SECRET);
    return next();
  } catch {
    return res.status(401).json({ erro: 'Token inválido ou expirado.' });
  }
}

function exigirAdmin(req, res, next) {
  if (!req.usuario || req.usuario.role !== 'ADMIN') {
    return res.status(403).json({ erro: 'Acesso negado: apenas administradores.' });
  }
  return next();
}

app.get('/ok', (req, res) => {
  res.status(200).json({ status: 'ok' });
});

app.post('/auth/cadastro', asyncHandler(async (req, res) => {
  const { nome, email, senha, role = 'USER' } = req.body;

  if (!nome || !email || !senha || typeof email !== 'string' || !email.includes('@')) {
    return res.status(400).json({ erro: 'Nome, email válido e senha são obrigatórios.' });
  }
  if (typeof senha !== 'string' || senha.length < 6) {
    return res.status(400).json({ erro: 'A senha deve ter pelo menos 6 caracteres.' });
  }

  const roleNorm = String(role).toUpperCase();
  if (!['USER', 'ADMIN'].includes(roleNorm)) {
    return res.status(400).json({ erro: 'Role inválida. Use USER ou ADMIN.' });
  }

  const emailNorm = email.trim().toLowerCase();
  const existente = await prisma.usuario.findUnique({ where: { email: emailNorm } });
  if (existente) {
    return res.status(400).json({ erro: 'Email já cadastrado.' });
  }

  const usuario = await prisma.usuario.create({
    data: {
      nome: nome.trim(),
      email: emailNorm,
      senha: await bcrypt.hash(senha, 10),
      role: roleNorm,
    },
    select: { id: true, nome: true, email: true, role: true },
  });

  return res.status(201).json(usuario);
}));

app.post('/auth/login', asyncHandler(async (req, res) => {
  const { email, senha } = req.body;
  if (!email || !senha) {
    return res.status(401).json({ erro: 'Email e senha são obrigatórios.' });
  }

  const usuario = await prisma.usuario.findUnique({
    where: { email: String(email).trim().toLowerCase() },
  });

  if (!usuario || !(await bcrypt.compare(senha, usuario.senha))) {
    return res.status(401).json({ erro: 'Email ou senha inválidos.' });
  }

  const token = jwt.sign(
    { id: usuario.id, email: usuario.email, role: usuario.role },
    JWT_SECRET,
    { expiresIn: '1d' }
  );

  return res.status(200).json({
    token,
    usuario: {
      id: usuario.id,
      nome: usuario.nome,
      email: usuario.email,
      role: usuario.role,
    },
  });
}));

app.get('/auth/perfil', autenticar, asyncHandler(async (req, res) => {
  const usuario = await prisma.usuario.findUnique({
    where: { id: req.usuario.id },
    select: { id: true, nome: true, email: true, role: true },
  });

  if (!usuario) return res.status(401).json({ erro: 'Usuário não encontrado.' });
  return res.status(200).json(usuario);
}));

// ==================== BARBEIROS ====================
app.get('/barbeiros', asyncHandler(async (req, res) => {
  const barbeiros = await prisma.barbeiro.findMany({
    include: { agendamentos: true },
  });
  return res.status(200).json(barbeiros);
}));

app.get('/barbeiros/:id', asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(404).json({ erro: 'Barbeiro não encontrado.' });

  const barbeiro = await prisma.barbeiro.findUnique({
    where: { id },
    include: { agendamentos: true },
  });
  if (!barbeiro) return res.status(404).json({ erro: 'Barbeiro não encontrado.' });

  return res.status(200).json(barbeiro);
}));

app.post('/barbeiros', autenticar, asyncHandler(async (req, res) => {
  const { horarioLivre, salario } = req.body;
  const salarioNum = Number(salario);

  if (typeof horarioLivre !== 'string' || !horarioLivre.trim()) {
    return res.status(400).json({ erro: 'horarioLivre é obrigatório.' });
  }
  if (salario === undefined || Number.isNaN(salarioNum) || salarioNum < 0) {
    return res.status(400).json({ erro: 'salario deve ser um número >= 0.' });
  }

  const barbeiro = await prisma.barbeiro.create({
    data: { horarioLivre: horarioLivre.trim(), salario: salarioNum },
  });

  return res.status(201).json(barbeiro);
}));

app.put('/barbeiros/:id', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ erro: 'ID inválido.' });

  const existente = await prisma.barbeiro.findUnique({ where: { id } });
  if (!existente) return res.status(404).json({ erro: 'Barbeiro não encontrado.' });

  const { horarioLivre, salario } = req.body;
  if (horarioLivre === undefined && salario === undefined) {
    return res.status(400).json({ erro: 'Informe horarioLivre ou salario.' });
  }

  const data = {};
  if (horarioLivre !== undefined) {
    if (typeof horarioLivre !== 'string' || !horarioLivre.trim()) {
      return res.status(400).json({ erro: 'horarioLivre inválido.' });
    }
    data.horarioLivre = horarioLivre.trim();
  }
  if (salario !== undefined) {
    const salarioNum = Number(salario);
    if (Number.isNaN(salarioNum) || salarioNum < 0) {
      return res.status(400).json({ erro: 'salario inválido.' });
    }
    data.salario = salarioNum;
  }

  const atualizado = await prisma.barbeiro.update({ where: { id }, data });
  return res.status(200).json(atualizado);
}));

app.delete('/barbeiros/:id', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(404).json({ erro: 'Barbeiro não encontrado.' });

  const existente = await prisma.barbeiro.findUnique({ where: { id } });
  if (!existente) return res.status(404).json({ erro: 'Barbeiro não encontrado.' });

  await prisma.barbeiro.delete({ where: { id } });
  return res.status(204).send();
}));

app.post('/clientes', asyncHandler(async (req, res) => {
  const { horarioAgendado } = req.body;
  if (typeof horarioAgendado !== 'string' || !horarioAgendado.trim()) {
    return res.status(400).json({ erro: 'horarioAgendado é obrigatório.' });
  }

  const cliente = await prisma.cliente.create({
    data: { horarioAgendado: horarioAgendado.trim() },
  });

  return res.status(201).json(cliente);
}));

app.get('/clientes', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const clientes = await prisma.cliente.findMany({
    include: { agendamentos: true },
  });
  return res.status(200).json(clientes);
}));

app.get('/clientes/:id', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(404).json({ erro: 'Cliente não encontrado.' });

  const cliente = await prisma.cliente.findUnique({
    where: { id },
    include: { agendamentos: true },
  });
  if (!cliente) return res.status(404).json({ erro: 'Cliente não encontrado.' });

  return res.status(200).json(cliente);
}));

app.put('/clientes/:id', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ erro: 'ID inválido.' });

  const existente = await prisma.cliente.findUnique({ where: { id } });
  if (!existente) return res.status(404).json({ erro: 'Cliente não encontrado.' });

  const { horarioAgendado } = req.body;
  if (typeof horarioAgendado !== 'string' || !horarioAgendado.trim()) {
    return res.status(400).json({ erro: 'horarioAgendado é obrigatório.' });
  }

  const atualizado = await prisma.cliente.update({
    where: { id },
    data: { horarioAgendado: horarioAgendado.trim() },
  });

  return res.status(200).json(atualizado);
}));

app.delete('/clientes/:id', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(404).json({ erro: 'Cliente não encontrado.' });

  const existente = await prisma.cliente.findUnique({ where: { id } });
  if (!existente) return res.status(404).json({ erro: 'Cliente não encontrado.' });

  await prisma.cliente.delete({ where: { id } });
  return res.status(204).send();
}));

app.get('/agendamentos', autenticar, asyncHandler(async (req, res) => {
  const agendamentos = await prisma.agendamento.findMany({
    include: { cliente: true, barbeiro: true },
  });
  return res.status(200).json(agendamentos);
}));

app.get('/agendamentos/:id', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(404).json({ erro: 'Agendamento não encontrado.' });

  const agendamento = await prisma.agendamento.findUnique({
    where: { id },
    include: { cliente: true, barbeiro: true },
  });
  if (!agendamento) return res.status(404).json({ erro: 'Agendamento não encontrado.' });

  return res.status(200).json(agendamento);
}));

app.post('/agendamentos', autenticar, asyncHandler(async (req, res) => {
  const { tipoServico, meioPagamento, data, horario, idCliente, idBarbeiro } = req.body;

  if (!tipoServico || !meioPagamento || !data || !horario || !idCliente || !idBarbeiro) {
    return res.status(400).json({
      erro: 'tipoServico, meioPagamento, data, horario, idCliente e idBarbeiro são obrigatórios.',
    });
  }

  const clienteId = parseId(idCliente);
  const barbeiroId = parseId(idBarbeiro);
  if (!clienteId || !barbeiroId) {
    return res.status(400).json({ erro: 'idCliente e idBarbeiro devem ser números válidos.' });
  }

  const [cliente, barbeiro] = await Promise.all([
    prisma.cliente.findUnique({ where: { id: clienteId } }),
    prisma.barbeiro.findUnique({ where: { id: barbeiroId } }),
  ]);

  if (!cliente) return res.status(400).json({ erro: 'Cliente informado não existe.' });
  if (!barbeiro) return res.status(400).json({ erro: 'Barbeiro informado não existe.' });

  const conflito = await prisma.agendamento.findFirst({
    where: {
      idBarbeiro: barbeiroId,
      data: String(data).trim(),
      horario: String(horario).trim(),
    },
  });
  if (conflito) {
    return res.status(400).json({ erro: 'Barbeiro já possui agendamento nessa data e horário.' });
  }

  const agendamento = await prisma.agendamento.create({
    data: {
      tipoServico: String(tipoServico).trim(),
      meioPagamento: String(meioPagamento).trim(),
      data: String(data).trim(),
      horario: String(horario).trim(),
      idCliente: clienteId,
      idBarbeiro: barbeiroId,
    },
    include: { cliente: true, barbeiro: true },
  });

  return res.status(201).json(agendamento);
}));

app.put('/agendamentos/:id', autenticar, exigirAdmin, asyncHandler(async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ erro: 'ID inválido.' });

  const existente = await prisma.agendamento.findUnique({ where: { id } });
  if (!existente) return res.status(404).json({ erro: 'Agendamento não encontrado.' });

  const { tipoServico, meioPagamento, data, horario, idCliente, idBarbeiro } = req.body;
  if (
    tipoServico === undefined &&
    meioPagamento === undefined &&
    data === undefined &&
    horario === undefined &&
    idCliente === undefined &&
    idBarbeiro === undefined
  ) {
    return res.status(400).json({ erro: 'Informe ao menos um campo para atualizar.' });
  }

  const novoClienteId = idCliente !== undefined ? parseId(idCliente) : existente.idCliente;
  const novoBarbeiroId = idBarbeiro !== undefined ? parseId(idBarbeiro) : existente.idBarbeiro;
  const novaData = data !== undefined ? String(data).trim() : existente.data;
  const novoHorario = horario !== undefined ? String(horario).trim() : existente.horario;

  if (!novoClienteId || !novoBarbeiroId) {
    return res.status(400).json({ erro: 'idCliente ou idBarbeiro inválido.' });
  }

  const [cliente, barbeiro] = await Promise.all([
    prisma.cliente.findUnique({ where: { id: novoClienteId } }),
    prisma.barbeiro.findUnique({ where: { id: novoBarbeiroId } }),
  ]);

  if (!cliente) return res.status(400).json({ erro: 'Cliente informado não existe.' });
  if (!barbeiro) return res.status(400).json({ erro: 'Barbeiro informado não existe.' });

  const conflito = await prisma.agendamento.findFirst({
    where: {
      idBarbeiro: novoBarbeiroId,
      data: novaData,
      horario: novoHorario,
      NOT: { id },
    },
  });
  if (conflito) {
    return res.status(400).json({ erro: 'Barbeiro já possui agendamento nessa data e horário.' });
  }

  const atualizado = await prisma.agendamento.update({
    where: { id },
    data: {
      tipoServico: tipoServico !== undefined ? String(tipoServico).trim() : existente.tipoServico,
      meioPagamento: meioPagamento !== undefined ? String(meioPagamento).trim() : existente.meioPagamento,
      data: novaData,
      horario: novoHorario,
      idCliente: novoClienteId,
      idBarbeiro: novoBarbeiroId,
    },
    include: { cliente: true, barbeiro: true },
  });

  return res.status(200).json(atualizado);
}));

app.use((req, res) => {
  res.status(404).json({ erro: `Rota ${req.method} ${req.originalUrl} não encontrada.` });
});

app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).json({ erro: 'JSON inválido no corpo da requisição.' });
  }
  if (err.code === 'P2002') {
    return res.status(400).json({ erro: 'Registro duplicado.' });
  }
  if (err.code === 'P2025') {
    return res.status(404).json({ erro: 'Registro não encontrado.' });
  }
  console.error(err);
  return res.status(500).json({ erro: 'Erro interno do servidor.' });
});

app.listen(PORT, () => {
  console.log(`API rodando em http://localhost:${PORT}`);
});
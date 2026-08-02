/* POST /register → cria usuário com senha criptografada
POST /login → retorna token
Front salva token
Front envia token nas requisições
Backend valida via middleware auth
Rotas protegidas funcionam */

//DNS custom (não recomendado em produção - pode causar erro no Render)
const dns = require('dns');
dns.setServers(['8.8.8.8', '1.1.1.1']);

require('dotenv').config();

if (!process.env.MONGODB_URI) {
  throw new Error("MONGODB_URI não definida");
}

if (!process.env.JWT_SECRET) {
  throw new Error("JWT_SECRET não definida");
}

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const User = require('./models/User');

const app = express();

/* =========================
        MIDDLEWARE
========================= */
app.use(express.json());
app.use(express.static('public'));

// CORS liberado (depois você pode restringir)
app.use(cors({
  origin: process.env.FRONTEND_URL,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

/* =========================
        MONGODB
========================= */
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('Conectado ao MongoDB'))
  .catch(err => console.error(err));

/* =========================
      MIDDLEWARE AUTH
========================= */
function auth(req, res, next) {
  const header = req.headers.authorization;

  if (!header) {
    return res.status(401).json({ error: 'Token não fornecido' });
  }

  const token = header.split(' ')[1];

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(400).json({ error: 'Token inválido' });
  }
}

/* =========================
        REGISTER
========================= */
app.post('/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!password) {
      return res.status(400).json({ error: 'Senha obrigatória' });
    }

    const hash = await bcrypt.hash(password, 10);

    const user = new User({
      name,
      email,
      password: hash
    });

    await user.save();

    res.json({ message: 'Usuário criado' });

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* =========================
        LOGIN
========================= */
app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(400).json({ error: 'Usuário não encontrado' });
    }

    const valid = await bcrypt.compare(password, user.password);

    if (!valid) {
      return res.status(400).json({ error: 'Senha inválida' });
    }

    const token = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '1h' }
    );

    res.json({ token });

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* =========================
     USERS (PROTEGIDO)
========================= */

// Criar usuário
app.post('/users', auth, async (req, res) => {
  try {
    const userData = { ...req.body };

    // só faz hash se tiver senha
    if (userData.password) {
      userData.password = await bcrypt.hash(userData.password, 10);
    }

    const user = new User(userData);

    const saved = await user.save();
    res.json(saved);

  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Listar usuários
app.get('/users', auth, async (req, res) => {
  try {
    const users = await User.find();
    res.json(users);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Buscar por ID
app.get('/users/:id', auth, async (req, res) => {
  try {
    const user = await User.findById(req.params.id);
    res.json(user);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Deletar
app.delete('/users/:id', auth, async (req, res) => {
  try {
    await User.findByIdAndDelete(req.params.id);
    res.json({ message: 'Usuário deletado' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* =========================
          START
========================= */
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});
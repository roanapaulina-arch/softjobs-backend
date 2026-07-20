require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db');
const { reportarConsulta, verificarCredenciales, validarToken } = require('./middleware');

const app = express();

app.use(cors());
app.use(express.json());
app.use(reportarConsulta);

// 1. POST /usuarios - Registro
app.post("/usuarios", verificarCredenciales, async (req, res) => {
  try {
    const { email, password, rol, lenguage } = req.body;
    const passwordEncriptada = bcrypt.hashSync(password, 10);

    const query = "INSERT INTO usuarios (email, password, rol, lenguage) VALUES ($1, $2, $3, $4)";
    await pool.query(query, [email, passwordEncriptada, rol, lenguage]);

    res.status(201).json({ message: "Usuario registrado con éxito" });
  } catch (error) {
    console.error("Error en POST /usuarios:", error);
    if (error.code === '23505') {
      return res.status(400).json({ message: "El email ya está registrado." });
    }
    res.status(500).json({ message: "Error interno del servidor" });
  }
});

// 2. POST /login - Autenticación
app.post("/login", verificarCredenciales, async (req, res) => {
  try {
    const { email, password } = req.body;

    const query = "SELECT * FROM usuarios WHERE email = $1";
    const { rows, rowCount } = await pool.query(query, [email]);

    if (!rowCount) {
      return res.status(404).json({ message: "Usuario no encontrado" });
    }

    const usuario = rows[0];
    const passwordEsCorrecta = bcrypt.compareSync(password, usuario.password);

    if (!passwordEsCorrecta) {
      return res.status(401).json({ message: "Contraseña incorrecta" });
    }

    const token = jwt.sign({ email: usuario.email }, process.env.JWT_SECRET, { expiresIn: '1h' });
    res.status(200).json({ token });
  } catch (error) {
    console.error("Error en POST /login:", error);
    res.status(500).json({ message: "Error interno del servidor" });
  }
});

// 3. GET /usuarios - Perfil
app.get("/usuarios", validarToken, async (req, res) => {
  try {
    const email = req.email;
    const query = "SELECT id, email, rol, lenguage FROM usuarios WHERE email = $1";
    const { rows } = await pool.query(query, [email]);

    if (rows.length === 0) {
      return res.status(404).json({ message: "Usuario no encontrado" });
    }

    res.status(200).json(rows);
  } catch (error) {
    console.error("Error en GET /usuarios:", error);
    res.status(500).json({ message: "Error interno del servidor" });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Backend escuchando en puerto ${PORT}`));
require('dotenv').config();
const jwt = require('jsonwebtoken');

// Logger para reportar consultas en consola
const reportarConsulta = (req, res, next) => {
  console.log(`[${new Date().toISOString()}] Consulta recibida: ${req.method} en ${req.url}`);
  next();
};

// Validación de credenciales para login y registro
const verificarCredenciales = (req, res, next) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ message: "El email y la contraseña son obligatorios." });
  }
  next();
};

// Validación del Token JWT
const validarToken = (req, res, next) => {
  try {
    const Authorization = req.header("Authorization");
    if (!Authorization) {
      return res.status(401).json({ message: "Token no proporcionado" });
    }

    const token = Authorization.split("Bearer ")[1];
    if (!token) {
      return res.status(401).json({ message: "Formato de token inválido" });
    }

    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.email = payload.email;
    next();
  } catch (error) {
    return res.status(401).json({ message: "Token inválido o expirado" });
  }
};

module.exports = { reportarConsulta, verificarCredenciales, validarToken };
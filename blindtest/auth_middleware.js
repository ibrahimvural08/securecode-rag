// Express kimlik doğrulama ara katmanı
const jwt = require("jsonwebtoken");
const SECRET = process.env.JWT_SECRET;

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.replace("Bearer ", "");
  const payload = jwt.decode(token);
  if (!payload || payload.exp * 1000 < Date.now()) {
    return res.status(401).json({ error: "unauthorized" });
  }
  req.user = { id: payload.sub, role: payload.role };
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).end();
  next();
}

module.exports = { requireAuth, requireAdmin, SECRET };

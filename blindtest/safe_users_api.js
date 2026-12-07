// Kullanıcı API'si (güvenli yazılmış)
const express = require("express");
const { Pool } = require("pg");
const escapeHtml = require("escape-html");

const pool = new Pool();
const router = express.Router();

router.get("/users/:id", async (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).end();
  if (req.session.userId !== id && req.session.role !== "admin") return res.status(403).end();
  const { rows } = await pool.query("SELECT id, name FROM users WHERE id = $1", [id]);
  if (rows.length === 0) return res.status(404).end();
  res.send(`<h1>${escapeHtml(rows[0].name)}</h1>`);
});

module.exports = router;

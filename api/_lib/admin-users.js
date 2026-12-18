const crypto = require("crypto");
const { list, get, put } = require("@vercel/blob");

const USERS_PATH = "private/admin/users.json";
const AUDIT_PATH = "private/admin/audit.json";
const ITERATIONS = 310000;
const ROLES = new Set(["super_admin", "admin", "editor"]);

function token() {
  const privateToken = process.env.SIB_PRIVATE_BLOB_READ_WRITE_TOKEN || process.env.BLOB_READ_WRITE_TOKEN;
  if (!privateToken) throw new Error("Stockage privé non configuré.");
  return privateToken;
}
async function readJson(path, fallback) {
  const found = await list({ prefix: path, access: "private", token: token() });
  const item = (found.blobs || []).find(x => x.pathname === path);
  if (!item) return fallback;
  const result = await get(item.url, { access: "private", token: token() });
  if (!result || !result.stream) return fallback;
  const raw = await new Response(result.stream).text();
  return JSON.parse(raw);
}
async function writeJson(path, value) {
  await put(path, JSON.stringify(value), {
    access: "private", token: token(), addRandomSuffix: false,
    allowOverwrite: true, contentType: "application/json; charset=utf-8"
  });
}
async function readUsers() {
  const users = await readJson(USERS_PATH, []);
  if (!Array.isArray(users)) throw new Error("Fichier des comptes invalide.");
  return users;
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(String(password), salt, ITERATIONS, 32, "sha256");
  return "pbkdf2$" + ITERATIONS + "$" + salt.toString("base64url") + "$" + hash.toString("base64url");
}
async function checkPassword(password, encoded) {
  const parts = String(encoded || "").split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const rounds = Number(parts[1]);
  if (!Number.isInteger(rounds) || rounds < 200000 || rounds > 1000000) return false;
  try {
    const salt = Buffer.from(parts[2], "base64url");
    const expected = Buffer.from(parts[3], "base64url");
    const actual = await new Promise((resolve, reject) =>
      crypto.pbkdf2(String(password), salt, rounds, expected.length, "sha256", (e, key) => e ? reject(e) : resolve(key))
    );
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}
async function ensureBootstrapAdmin() {
  const users = await readUsers();
  if (users.length) return users;
  const legacyHash = process.env.ADMIN_PASSWORD_HASH || "";
  if (!legacyHash) throw new Error("Aucun compte Super Administrateur initial n'est configuré.");
  const now = new Date().toISOString();
  const admin = {
    id: crypto.randomUUID(), username: "admin", displayName: "Super Administrateur",
    email: "", role: "super_admin", passwordHash: legacyHash,
    active: true, mustChangePassword: true, createdAt: now, updatedAt: now
  };
  await writeJson(USERS_PATH, [admin]);
  await audit("system", "bootstrap_super_admin", { username: "admin" });
  return [admin];
}
async function audit(actorId, action, details = {}) {
  const rows = await readJson(AUDIT_PATH, []);
  rows.unshift({ id: crypto.randomUUID(), actorId, action, details, at: new Date().toISOString() });
  await writeJson(AUDIT_PATH, rows.slice(0, 5000));
}
function publicUser(u) {
  return { id:u.id, username:u.username, displayName:u.displayName, email:u.email || "",
    role:u.role, active:u.active !== false, avatar:u.avatar || "", mustChangePassword:!!u.mustChangePassword,
    createdAt:u.createdAt, updatedAt:u.updatedAt };
}
module.exports = { readUsers, writeJson, USERS_PATH, AUDIT_PATH, hashPassword, checkPassword,
  ensureBootstrapAdmin, audit, publicUser, ROLES };

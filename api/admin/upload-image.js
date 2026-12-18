const crypto = require("crypto");
const { put } = require("@vercel/blob");
const { cors, rejectMethod, send, readSession, readBody, isAllowedOrigin } = require("../_lib/admin-auth");
const { readUsers } = require("../_lib/admin-users");

const OWNER = "soriteh";
const REPO = "soritechinnov";
const MAX_BYTES = 2 * 1024 * 1024;

module.exports = async function handler(req, res) {
  cors(req, res);
  if (rejectMethod(req, res, ["POST"])) return;
  if (!isAllowedOrigin(req.headers.origin)) return send(req, res, 403, { error: "Origine non autorisée." });

  const session = readSession(req);
  if (!session) return send(req, res, 401, { error: "Session expirée. Veuillez vous reconnecter." });

  try {
    const users = await readUsers();
    const actor = users.find(user => user.id === session.userId && user.active !== false);
    if (!actor) return send(req, res, 401, { error: "Compte désactivé ou introuvable." });
    if (actor.role === "editor") return send(req, res, 403, { error: "Le rôle Éditeur ne dispose pas du droit de publication." });

    const body = await readBody(req);
    const match = typeof body.image === "string" && body.image.match(/^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/);
    if (!match) return send(req, res, 400, { error: "Format invalide. Utilisez une image PNG, JPG ou WebP." });

    const mime = "image/" + match[1];
    const buffer = Buffer.from(match[2], "base64");
    if (!buffer.length || buffer.length > MAX_BYTES) return send(req, res, 400, { error: "Le logo ne doit pas dépasser 2 Mo." });
    const valid = (mime === "image/png" && buffer.subarray(0, 8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) ||
      (mime === "image/jpeg" && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) ||
      (mime === "image/webp" && buffer.toString("ascii", 0, 4) === "RIFF" && buffer.toString("ascii", 8, 12) === "WEBP");
    if (!valid) return send(req, res, 400, { error: "Le fichier sélectionné n'est pas une image valide." });

    const ext = match[1] === "jpeg" ? "jpg" : match[1];
    const path = "uploads/partners/" + Date.now() + "-" + crypto.randomUUID() + "." + ext;
    const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
    if (!blobToken) throw new Error("Stockage public des logos non configuré dans Vercel.");

    const blob = await put(path, buffer, {
      access: "public",
      token: blobToken,
      addRandomSuffix: false,
      contentType: mime,
      cacheControlMaxAge: 31536000
    });

    return send(req, res, 201, {
      uploaded: true,
      url: blob.url,
      path,
      commit: result.commit && result.commit.sha
    });
  } catch (error) {
    const status = error.status === 409 ? 409 : error.status === 422 ? 400 : 500;
    return send(req, res, status, { error: error.message || "Erreur serveur pendant l'importation du logo." });
  }
};

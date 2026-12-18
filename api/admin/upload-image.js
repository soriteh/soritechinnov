const crypto = require("crypto");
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
    const token = process.env.GITHUB_TOKEN;
    if (!token) throw new Error("Le jeton GitHub n'est pas configuré dans Vercel.");

    const response = await fetch("https://api.github.com/repos/" + OWNER + "/" + REPO + "/contents/" + path, {
      method: "PUT",
      headers: {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        message: "Upload partenaire depuis l'administration SIB",
        content: buffer.toString("base64"),
        branch: process.env.GITHUB_BRANCH || "main"
      })
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(result.message || "Impossible de publier le logo sur GitHub.");
      error.status = response.status;
      throw error;
    }

    return send(req, res, 201, {
      uploaded: true,
      url: "https://soriteh.github.io/soritechinnov/" + path,
      path,
      commit: result.commit && result.commit.sha
    });
  } catch (error) {
    const status = error.status === 409 ? 409 : error.status === 422 ? 400 : 500;
    return send(req, res, status, { error: error.message || "Erreur serveur pendant l'importation du logo." });
  }
};

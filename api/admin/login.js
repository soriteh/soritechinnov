const { cors, rejectMethod, send, createSession, setSessionCookie, readBody, verifyPassword } = require("../../lib/admin-auth");

module.exports = async function handler(req, res) {
  cors(req, res);
  if (rejectMethod(req, res, ["POST"])) return;
  if (req.headers.origin !== "https://soriteh.github.io") return send(req, res, 403, { error: "Origine non autorisée." });
  if (!process.env.ADMIN_PASSWORD_HASH || !process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    return send(req, res, 503, { error: "Configuration administrateur incomplète sur le serveur." });
  }
  try {
    const body = await readBody(req);
    if (typeof body.password !== "string" || body.password.length < 1 || body.password.length > 256) {
      return send(req, res, 400, { error: "Mot de passe invalide." });
    }
    if (!await verifyPassword(body.password)) return send(req, res, 401, { error: "Identifiants incorrects." });
    setSessionCookie(res, createSession());
    return send(req, res, 200, { authenticated: true });
  } catch (error) {
    return send(req, res, 400, { error: error.message || "Requête invalide." });
  }
};

const { cors, rejectMethod, send, verifySession, readBody } = require("../../lib/admin-auth");

const OWNER = "soriteh";
const REPO = "soritechinnov";
const PATH = "content/site-content.json";
const API = `https://api.github.com/repos/${OWNER}/${REPO}/contents/${PATH}`;

function validContent(value) {
  const fields = [
    ["hero", "kicker", 100], ["hero", "titleLead", 140], ["hero", "titleHighlight", 100],
    ["hero", "description", 600], ["services", "heading", 180], ["services", "description", 600],
    ["formations", "heading", 180], ["formations", "description", 600],
    ["contact", "heading", 180], ["contact", "description", 600],
    ["contact", "phoneDisplay", 100]
  ];
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  return fields.every(([group, key, max]) =>
    value[group] && typeof value[group][key] === "string" &&
    value[group][key].trim().length > 0 && value[group][key].length <= max
  );
}

async function githubRequest(method, body) {
  const token = process.env.GITHUB_TOKEN;
  if (!token) throw new Error("Le jeton GitHub n'est pas configuré dans Vercel.");
  const response = await fetch(API, {
    method,
    headers: {
      "Authorization": `Bearer ${token}`,
      "Accept": "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json"
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.message || "Erreur de communication avec GitHub.");
    error.status = response.status;
    throw error;
  }
  return data;
}

module.exports = async function handler(req, res) {
  cors(req, res);
  if (rejectMethod(req, res, ["GET", "PUT"])) return;
  if (!verifySession(req)) return send(req, res, 401, { error: "Session expirée. Veuillez vous reconnecter." });
  try {
    if (req.method === "GET") {
      const data = await githubRequest("GET");
      const decoded = Buffer.from(data.content.replace(/\n/g, ""), "base64").toString("utf8");
      return send(req, res, 200, JSON.parse(decoded));
    }
    const content = await readBody(req);
    if (!validContent(content)) return send(req, res, 400, { error: "Certains champs sont manquants ou trop longs." });
    let sha;
    try {
      const current = await githubRequest("GET");
      sha = current.sha;
    } catch (error) {
      if (error.status !== 404) throw error;
    }
    const result = await githubRequest("PUT", {
      message: "Mise à jour du contenu du site SIB depuis l'administration",
      content: Buffer.from(JSON.stringify(content, null, 2) + "\n").toString("base64"),
      branch: process.env.GITHUB_BRANCH || "main",
      ...(sha ? { sha } : {})
    });
    return send(req, res, 200, { saved: true, commit: result.commit && result.commit.sha });
  } catch (error) {
    const status = error.status === 404 ? 404 : error.status === 409 ? 409 : 500;
    return send(req, res, status, { error: error.message || "Une erreur est survenue." });
  }
};

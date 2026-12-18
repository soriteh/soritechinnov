const { cors, rejectMethod, send, readSession, readBody } = require("../_lib/admin-auth");
const { readUsers } = require("../_lib/admin-users");

const OWNER = "soriteh";
const REPO = "soritechinnov";
const PATH = "content/site-content.json";
const API = `https://api.github.com/repos/${OWNER}/${REPO}/contents/${PATH}`;

const REQUIRED_TEXT = [
  ["hero","kicker",100],["hero","titleLead",140],["hero","titleHighlight",100],["hero","description",600],
  ["services","heading",180],["services","description",600],["formations","heading",180],["formations","description",600],
  ["contact","heading",180],["contact","description",600],["contact","phoneDisplay",100]
];
const COLLECTIONS = {
  servicesItems: ["title","category","description","image"],
  products: ["title","category","description","image"],
  projects: ["title","client","year","description","image"],
  formationsItems: ["title","level","duration","description","image"],
  partners: ["title","website","image"]
};
const LIMITS = { title:140,category:80,description:500,image:500,client:120,year:4,level:80,duration:80,website:300 };

function validWebUrl(value) {
  if (value === undefined || value === "") return true;
  try { const url = new URL(value); return url.protocol === "https:" || url.protocol === "http:"; }
  catch { return false; }
}

function validContent(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (!REQUIRED_TEXT.every(([g,k,max]) => value[g] && typeof value[g][k] === "string" && value[g][k].trim() && value[g][k].length <= max)) return false;
  for (const [key, fields] of Object.entries(COLLECTIONS)) {
    if (value[key] === undefined) continue;
    if (!Array.isArray(value[key]) || value[key].length > 250) return false;
    for (const item of value[key]) {
      if (!item || typeof item !== "object" || Array.isArray(item) || typeof item.title !== "string" || !item.title.trim()) return false;
      for (const field of fields) {
        if (item[field] !== undefined && (typeof item[field] !== "string" || item[field].length > (LIMITS[field] || 500))) return false;
      }
      if (!validWebUrl(item.image) || !validWebUrl(item.website)) return false;
      if (item.active !== undefined && typeof item.active !== "boolean") return false;
    }
  }
  if (value.customSections !== undefined) {\n    if (!Array.isArray(value.customSections) || value.customSections.length > 50) return false;\n    for (const section of value.customSections) {\n      if (!section || typeof section !== "object" || typeof section.title !== "string" || !section.title.trim() || section.title.length > 120) return false;\n      for (const key of ["kicker","description","position"]) if (section[key] !== undefined && (typeof section[key] !== "string" || section[key].length > 700)) return false;\n      if (section.items !== undefined && (!Array.isArray(section.items) || section.items.length > 50 || section.items.some(x => typeof x !== "string" || x.length > 300))) return false;\n      if (section.active !== undefined && typeof section.active !== "boolean") return false;\n    }\n  }\n  if (value.settings !== undefined) {
    if (!value.settings || typeof value.settings !== "object" || Array.isArray(value.settings)) return false;
    for (const [k,max] of Object.entries({companyName:120,companySlogan:160,companyAddress:180,companyEmail:160,companyWebsite:180})) {
      if (value.settings[k] !== undefined && (typeof value.settings[k] !== "string" || value.settings[k].length > max)) return false;
    }
    if (!validWebUrl(value.settings.companyWebsite)) return false;
    if (value.settings.companyEmail && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(value.settings.companyEmail)) return false;
  }
  return true;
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
  if (rejectMethod(req, res, ["GET","PUT"])) return;
  const session = readSession(req);
  if (!session) return send(req, res, 401, { error: "Session expirée. Veuillez vous reconnecter." });
  try {
    const users = await readUsers();
    const actor = users.find(u => u.id === session.userId && u.active !== false);
    if (!actor) return send(req, res, 401, { error: "Compte désactivé ou introuvable." });
    if (req.method === "PUT" && actor.role === "editor") return send(req, res, 403, { error: "Le rôle Éditeur ne dispose pas du droit de publication." });
    if (req.method === "GET") {
      const data = await githubRequest("GET");
      const decoded = Buffer.from(data.content.replace(/\n/g, ""), "base64").toString("utf8");
      return send(req, res, 200, JSON.parse(decoded));
    }
    const content = await readBody(req);
    if (!validContent(content)) return send(req, res, 400, { error: "Contenu invalide : vérifiez les champs obligatoires et les limites de taille." });
    const current = await githubRequest("GET");
    const result = await githubRequest("PUT", {
      message: "Mise à jour du contenu du site SIB depuis l'administration",
      content: Buffer.from(JSON.stringify(content, null, 2) + "\n").toString("base64"),
      branch: process.env.GITHUB_BRANCH || "main",
      sha: current.sha
    });
    return send(req, res, 200, { saved: true, commit: result.commit && result.commit.sha });
  } catch (error) {
    const status = error.status === 404 ? 404 : error.status === 409 ? 409 : 500;
    return send(req, res, status, { error: error.message || "Une erreur est survenue." });
  }
};

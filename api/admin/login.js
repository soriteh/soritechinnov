const { cors, rejectMethod, send, createSession, isAllowedOrigin, readBody } = require("../_lib/admin-auth");
const { ensureBootstrapAdmin, checkPassword, publicUser, audit } = require("../_lib/admin-users");
module.exports = async function handler(req, res) {
  cors(req,res); if (rejectMethod(req,res,["POST"])) return;
  if (!isAllowedOrigin(req.headers.origin)) return send(req,res,403,{error:"Origine non autorisée."});
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32 || !process.env.BLOB_READ_WRITE_TOKEN)
    return send(req,res,503,{error:"Configuration de sécurité incomplète sur le serveur."});
  try {
    const body=await readBody(req), username=String(body.username||"").trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,40}$/.test(username) || typeof body.password!=="string" || body.password.length<1 || body.password.length>256)
      return send(req,res,400,{error:"Identifiant ou mot de passe invalide."});
    const users=await ensureBootstrapAdmin(), user=users.find(u=>u.username.toLowerCase()===username && u.active!==false);
    if (!user || !await checkPassword(body.password,user.passwordHash)) {
      await audit("anonymous","login_failed",{username});
      return send(req,res,401,{error:"Identifiant ou mot de passe incorrect."});
    }
    const session=createSession(user); await audit(user.id,"login",{username:user.username});
    return send(req,res,200,{authenticated:true,token:session,user:publicUser(user)});
  } catch(e) { return send(req,res,500,{error:e.message||"Erreur serveur."}); }
};

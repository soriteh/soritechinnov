const {cors,rejectMethod,send,readBody,readSession,isAllowedOrigin}=require("../_lib/admin-auth");
const {readUsers,writeJson,USERS_PATH,checkPassword,hashPassword,audit,publicUser}=require("../_lib/admin-users");
module.exports=async function handler(req,res){
 cors(req,res);if(rejectMethod(req,res,["POST"]))return;
 if(!isAllowedOrigin(req.headers.origin))return send(req,res,403,{error:"Origine non autorisée."});
 const session=readSession(req);if(!session)return send(req,res,401,{error:"Session expirée."});
 try{
  const body=await readBody(req),users=await readUsers(),user=users.find(u=>u.id===session.userId&&u.active!==false);
  if(!user)return send(req,res,401,{error:"Compte désactivé ou introuvable."});
  const changingPassword=body.newPassword!==undefined;
  if(changingPassword){
   if(typeof body.currentPassword!=="string"||!await checkPassword(body.currentPassword,user.passwordHash))return send(req,res,401,{error:"Mot de passe actuel incorrect."});
   if(typeof body.newPassword!=="string"||body.newPassword.length<12||body.newPassword.length>256)return send(req,res,400,{error:"Le nouveau mot de passe doit contenir au moins 12 caractères."});
   user.passwordHash=hashPassword(body.newPassword);user.mustChangePassword=false;
  }
  if(body.displayName!==undefined){const name=String(body.displayName).trim();if(!name||name.length>100)return send(req,res,400,{error:"Le nom affiché est obligatoire (100 caractères maximum)."});user.displayName=name;}
  if(body.email!==undefined){const email=String(body.email).trim();if(email.length>160||email&&!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email))return send(req,res,400,{error:"Adresse email invalide."});user.email=email;}
  if(body.avatar!==undefined){if(body.avatar!==""&&(!/^data:image\\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(body.avatar)||body.avatar.length>700000))return send(req,res,400,{error:"Photo invalide ou trop volumineuse (500 Ko maximum)."});user.avatar=body.avatar;}
  user.updatedAt=new Date().toISOString();
  await writeJson(USERS_PATH,users);await audit(user.id,changingPassword?"password_changed":"profile_updated",{});
  return send(req,res,200,{saved:true,user:publicUser(user)});
 }catch(e){return send(req,res,500,{error:e.message||"Erreur serveur."});}
};

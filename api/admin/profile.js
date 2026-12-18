const {cors,rejectMethod,send,readBody,readSession,isAllowedOrigin}=require("../_lib/admin-auth");
const {readUsers,writeJson,USERS_PATH,checkPassword,hashPassword,audit,publicUser}=require("../_lib/admin-users");
module.exports=async function handler(req,res){
 cors(req,res);if(rejectMethod(req,res,["POST"]))return;
 if(!isAllowedOrigin(req.headers.origin))return send(req,res,403,{error:"Origine non autorisée."});
 const session=readSession(req);if(!session)return send(req,res,401,{error:"Session expirée."});
 try{
  const body=await readBody(req),users=await readUsers(),user=users.find(u=>u.id===session.userId&&u.active!==false);
  if(!user)return send(req,res,401,{error:"Compte désactivé ou introuvable."});
  if(typeof body.currentPassword!=="string"||!await checkPassword(body.currentPassword,user.passwordHash))return send(req,res,401,{error:"Mot de passe actuel incorrect."});
  if(typeof body.newPassword!=="string"||body.newPassword.length<12||body.newPassword.length>256)return send(req,res,400,{error:"Le nouveau mot de passe doit contenir au moins 12 caractères."});
  user.passwordHash=hashPassword(body.newPassword);user.mustChangePassword=false;user.updatedAt=new Date().toISOString();
  await writeJson(USERS_PATH,users);await audit(user.id,"password_changed",{});
  return send(req,res,200,{saved:true,user:publicUser(user)});
 }catch(e){return send(req,res,500,{error:e.message||"Erreur serveur."});}
};

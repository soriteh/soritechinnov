const crypto=require("crypto");
const {cors,rejectMethod,send,readBody,readSession,isAllowedOrigin}=require("../_lib/admin-auth");
const {readUsers,writeJson,USERS_PATH,hashPassword,audit,publicUser,ROLES}=require("../_lib/admin-users");
const validPassword=p=>typeof p==="string"&&p.length>=12&&p.length<=256;
module.exports=async function handler(req,res){
 cors(req,res);if(rejectMethod(req,res,["GET","POST","PATCH"]))return;
 if(!isAllowedOrigin(req.headers.origin))return send(req,res,403,{error:"Origine non autorisée."});
 const session=readSession(req);if(!session)return send(req,res,401,{error:"Session expirée."});
 try{
  const users=await readUsers(),actor=users.find(u=>u.id===session.userId&&u.active!==false);
  if(!actor)return send(req,res,401,{error:"Compte désactivé ou introuvable."});
  if(req.method==="GET"){
   if(!["super_admin","admin"].includes(actor.role))return send(req,res,403,{error:"Accès réservé aux administrateurs."});
   return send(req,res,200,{users:users.filter(u=>actor.role==="super_admin"||u.role!=="super_admin").map(publicUser)});
  }
  const body=await readBody(req);
  if(req.method==="POST"){
   if(!["super_admin","admin"].includes(actor.role))return send(req,res,403,{error:"Autorisation insuffisante."});
   const username=String(body.username||"").trim().toLowerCase(),role=String(body.role||"");
   if(!/^[a-z0-9._-]{3,40}$/.test(username)||!ROLES.has(role)||!validPassword(body.password))return send(req,res,400,{error:"Identifiant, rôle ou mot de passe invalide (12 caractères minimum)."});
   if(actor.role==="admin"&&role==="super_admin")return send(req,res,403,{error:"Un administrateur ne peut pas créer un Super Administrateur."});
   if(users.some(u=>u.username.toLowerCase()===username))return send(req,res,409,{error:"Cet identifiant existe déjà."});
   const now=new Date().toISOString(),user={id:crypto.randomUUID(),username,displayName:String(body.displayName||username).trim().slice(0,100),email:String(body.email||"").trim().slice(0,160),role,passwordHash:hashPassword(body.password),active:true,mustChangePassword:true,createdAt:now,updatedAt:now};
   users.push(user);await writeJson(USERS_PATH,users);await audit(actor.id,"user_created",{userId:user.id,username,role});return send(req,res,201,{user:publicUser(user)});
  }
  const target=users.find(u=>u.id===body.id);if(!target)return send(req,res,404,{error:"Compte introuvable."});
  if(actor.id===target.id&&body.active===false)return send(req,res,400,{error:"Vous ne pouvez pas désactiver votre propre compte."});
  if(actor.role!=="super_admin"&&target.role==="super_admin")return send(req,res,403,{error:"Seul le Super Administrateur peut gérer ce compte."});
  if(actor.role!=="super_admin"&&body.role==="super_admin")return send(req,res,403,{error:"Vous ne pouvez pas attribuer ce rôle."});
  if(body.role!==undefined){if(!ROLES.has(body.role))return send(req,res,400,{error:"Rôle invalide."});target.role=body.role;}
  if(body.active!==undefined){if(typeof body.active!=="boolean")return send(req,res,400,{error:"Statut invalide."});target.active=body.active;}
  if(body.displayName!==undefined)target.displayName=String(body.displayName).trim().slice(0,100);
  if(body.email!==undefined)target.email=String(body.email).trim().slice(0,160);
  if(body.password!==undefined){if(!validPassword(body.password))return send(req,res,400,{error:"Le mot de passe doit contenir au moins 12 caractères."});target.passwordHash=hashPassword(body.password);target.mustChangePassword=true;}
  target.updatedAt=new Date().toISOString();await writeJson(USERS_PATH,users);await audit(actor.id,"user_updated",{userId:target.id,changes:Object.keys(body).filter(k=>k!=="password")});return send(req,res,200,{user:publicUser(target)});
 }catch(e){return send(req,res,500,{error:e.message||"Erreur serveur."});}
};

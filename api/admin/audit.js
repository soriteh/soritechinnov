const {cors,rejectMethod,send,readSession,isAllowedOrigin}=require("../_lib/admin-auth");
const {readUsers}=require("../_lib/admin-users");
module.exports=async function handler(req,res){
 cors(req,res);if(rejectMethod(req,res,["GET"]))return;
 if(!isAllowedOrigin(req.headers.origin))return send(req,res,403,{error:"Origine non autorisée."});
 const session=readSession(req);if(!session)return send(req,res,401,{error:"Session expirée."});
 try{
  const users=await readUsers(),actor=users.find(u=>u.id===session.userId&&u.active!==false);
  if(!actor||actor.role!=="super_admin")return send(req,res,403,{error:"Accès réservé au Super Administrateur."});
  const {list,get}=require("@vercel/blob"),path="private/admin/audit.json",found=await list({prefix:path,token:process.env.BLOB_READ_WRITE_TOKEN});
  const item=(found.blobs||[]).find(x=>x.pathname===path);if(!item)return send(req,res,200,{events:[]});
  const result=await get(item.url,{token:process.env.BLOB_READ_WRITE_TOKEN});
  return send(req,res,200,{events:JSON.parse(await new Response(result.stream).text()).slice(0,500)});
 }catch(e){return send(req,res,500,{error:e.message||"Erreur serveur."});}
};

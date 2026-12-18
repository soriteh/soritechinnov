const {cors,rejectMethod,send,readSession}=require("../_lib/admin-auth");
const {readUsers,publicUser}=require("../_lib/admin-users");
module.exports=async function handler(req,res){
 cors(req,res);if(rejectMethod(req,res,["GET"]))return;
 const session=readSession(req);if(!session)return send(req,res,200,{authenticated:false});
 try{const users=await readUsers(),user=users.find(u=>u.id===session.userId&&u.active!==false);return send(req,res,200,{authenticated:!!user,user:user?publicUser(user):null});}
 catch(e){return send(req,res,503,{authenticated:false,error:"Stockage privé indisponible."});}
};

require("dotenv").config();
const express=require("express"),path=require("path"),crypto=require("crypto");
const {MongoClient}=require("mongodb"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken");
const E=process.env,PORT=E.PORT||3000;
const DOMAINS=(E.ALLOWED_DOMAINS||"@xu.edu.ph,@gmail.com").split(",").map(s=>s.trim().toLowerCase()).filter(Boolean);
if(!E.MONGODB_URI||!E.JWT_SECRET){console.error("Missing MONGODB_URI or JWT_SECRET in .env");process.exit(1)}
const admins=(E.ADMIN_EMAILS||"").split(",").map(s=>s.trim().toLowerCase()).filter(Boolean);
const mailer=E.SMTP_HOST?require("nodemailer").createTransport({host:E.SMTP_HOST,port:+(E.SMTP_PORT||587),auth:{user:E.SMTP_USER,pass:E.SMTP_PASS}}):null;
const app=express();app.use(express.json({limit:"6mb"}));app.use(express.static(path.join(__dirname,"public")));
let U,R,C,N;
const isAdmin=e=>admins.includes(e);
const allowed=e=>/^\S+@\S+\.\S+$/.test(e)&&(isAdmin(e)||DOMAINS.some(d=>e.endsWith(d)));
const nid=async c=>{const l=await c.find().sort({id:-1}).limit(1).next();return l?l.id+1:1};
const h=f=>(q,s)=>f(q,s).catch(e=>{console.error(e);s.status(500).json({error:"Server error"})});
const bad=(s,m,c=400)=>s.status(c).json({error:m});
const userOut=u=>({email:u.email,name:u.name,admin:isAdmin(u.email)});
const token=u=>jwt.sign({email:u.email},E.JWT_SECRET,{expiresIn:"7d"});
const key=u=>u.admin?"admin":u.email;
async function note(email,text,rid,actor){
 if(email===actor)return;
 await N.insertOne({id:await nid(N),to:isAdmin(email)?"admin":email,text,rid:rid||null,t:Date.now(),read:false});
}
async function notifyAdmins(text,rid,actor){
 if(isAdmin(actor))return;
 await N.insertOne({id:await nid(N),to:"admin",text,rid,t:Date.now(),read:false});
}
async function auth(q,s,next){
 try{
  const p=jwt.verify((q.headers.authorization||"").slice(7),E.JWT_SECRET),u=await U.findOne({email:p.email});
  if(!u)throw new Error("no user");
  q.user=userOut(u);next();
 }catch(e){bad(s,"Please log in again",401)}
}
const adminOnly=(q,s,next)=>q.user.admin?next():bad(s,"Admins only",403);

/* ---------- accounts ---------- */
app.post("/api/register",h(async(q,s)=>{
 const email=String(q.body.email||"").trim().toLowerCase(),pw=String(q.body.password||"");
 const name=String(q.body.name||"").trim().slice(0,60)||email.split("@")[0];
 if(!allowed(email))return bad(s,"This email is not allowed. Use an address ending in "+DOMAINS.join(" or "));
 if(pw.length<6)return bad(s,"Password must be at least 6 characters");
 if(await U.findOne({email}))return bad(s,"This email is already registered",409);
 const vt=mailer?crypto.randomBytes(24).toString("hex"):null;
 const u={email,name,hash:await bcrypt.hash(pw,10),verified:!mailer,vt};
 await U.insertOne(u);
 if(mailer){
  const url=(E.APP_URL||"http://localhost:"+PORT)+"/api/verify?token="+vt;
  try{await mailer.sendMail({from:E.SMTP_FROM||E.SMTP_USER,to:email,subject:"Verify your Findr account",text:"Open this link to verify your account: "+url})}
  catch(e){console.error(e.message);await U.deleteOne({email});return bad(s,"Could not send the verification email. Try again later.",500)}
  return s.json({verify:true});
 }
 s.json({token:token(u),user:userOut(u)});
}));
app.get("/api/verify",h(async(q,s)=>{
 const r=await U.updateOne({vt:String(q.query.token||"x")},{$set:{verified:true},$unset:{vt:""}});
 s.send(r.matchedCount?"Email verified. You can now log in to Findr.":"This link is invalid or was already used.");
}));
app.post("/api/login",h(async(q,s)=>{
 const email=String(q.body.email||"").trim().toLowerCase(),u=await U.findOne({email});
 if(!u||!(await bcrypt.compare(String(q.body.password||""),u.hash)))return bad(s,"Wrong email or password",401);
 if(!u.verified)return bad(s,"Please verify your email first (check your inbox)",403);
 s.json({token:token(u),user:userOut(u)});
}));
app.get("/api/me",auth,(q,s)=>s.json(q.user));

/* ---------- data ---------- */
app.get("/api/state",auth,h(async(q,s)=>{
 const me=q.user,P={projection:{_id:0}};
 const reports=await R.find(me.admin?{}:{$or:[{owner:me.email},{status:{$nin:["pending","rejected"]}}]},P).toArray();
 const claims=await C.find(me.admin?{}:{by:me.email},P).toArray();
 const notes=await N.find({to:key(me)},P).sort({id:-1}).toArray();
 if(me.admin){
  const names=new Map((await U.find({},{projection:{_id:0,email:1,name:1}}).toArray()).map(u=>[u.email,u.name]));
  reports.forEach(r=>r.ownerName=names.get(r.owner)||"");
  claims.forEach(c=>c.byName=names.get(c.by)||"");
 }
 s.json({reports,claims,notes});
}));
app.post("/api/reports",auth,h(async(q,s)=>{
 const b=q.body,t=String(b.title||"").trim().slice(0,100);
 if(!t)return bad(s,"Enter an item name");
 const type=b.type==="found"?"found":"lost",hd=type==="found"&&!!b.handed;
 const r={id:await nid(R),type,title:t,cat:String(b.cat||"Others").slice(0,60),desc:String(b.desc||"").slice(0,1000),
  place:String(b.place||"").slice(0,60),date:String(b.date||"").slice(0,10),owner:q.user.email,status:"pending",
  handed:hd,auth:hd?String(b.auth||"").slice(0,80):"",photo:String(b.photo||"").startsWith("data:image/")?b.photo:""};
 await R.insertOne(r);
 await notifyAdmins("New ticket to review: "+t,r.id,q.user.email);
 s.json({id:r.id});
}));
app.post("/api/claims",auth,h(async(q,s)=>{
 const r=await R.findOne({id:+q.body.rid}),d=String(q.body.details||"").trim();
 if(!r||r.status!=="open"||r.owner===q.user.email)return bad(s,"This item cannot be claimed");
 if(d.length<10)return bad(s,"Add more detail (at least 10 characters)");
 await C.insertOne({id:await nid(C),rid:r.id,by:q.user.email,details:d.slice(0,1000),status:"pending"});
 await R.updateOne({id:r.id},{$set:{status:"claim_pending"}});
 await notifyAdmins((r.type==="lost"?"New finder request to review: ":"New claim to review: ")+r.title,r.id,q.user.email);
 s.json({ok:1});
}));

/* ---------- admin actions ---------- */
app.post("/api/decide",auth,adminOnly,h(async(q,s)=>{
 const k=q.body.k,v=q.body.v,id=+q.body.id,me=q.user.email;
 if(k==="r"){
  const r=await R.findOne({id});
  if(!r||!["open","rejected"].includes(v))return bad(s,"Invalid request");
  await R.updateOne({id},{$set:{status:v}});
  await note(r.owner,v==="open"?"Your ticket was verified and is now live: "+r.title:"Your ticket was not approved and was removed: "+r.title,v==="open"?id:null,me);
 }else{
  const c=await C.findOne({id}),r=c&&await R.findOne({id:c.rid});
  if(!r)return bad(s,"Not found",404);
  if(k==="c"){
   if(!["approved","rejected"].includes(v))return bad(s,"Invalid request");
   await C.updateOne({id},{$set:{status:v}});
   if(v==="rejected")await R.updateOne({id:r.id},{$set:{status:"open"}});
   const lost=r.type==="lost";
   await note(c.by,v==="approved"?(lost?"Your finder report was approved: "+r.title+". Please hand the item to the admin or the lost and found office.":"Your claim was approved: "+r.title+". Pick up at "+(r.auth||"the local authority")):(lost?"Your finder report was rejected: ":"Your claim was rejected: ")+r.title,r.id,me);
   if(lost&&v==="approved")await note(r.owner,"Someone reported finding your item: "+r.title+". The admin is arranging the return.",r.id,me);
  }else return bad(s,"Invalid request");
 }
 s.json({ok:1});
}));
app.post("/api/reports/:id/done",auth,adminOnly,h(async(q,s)=>{
 const id=+q.params.id,r=await R.findOne({id});
 if(!r)return bad(s,"Not found",404);
 const done=!!q.body.done;
 await R.updateOne({id},{$set:{status:done?"returned":"open"}});
 if(done){
  await note(r.owner,"Your ticket is done, the item was found and returned: "+r.title,id,q.user.email);
  for(const c of await C.find({rid:id,status:"approved"}).toArray())if(c.by!==r.owner)await note(c.by,r.type==="lost"?"Thank you! Your finder report is complete: "+r.title:"The item was handed over to you: "+r.title,id,q.user.email);
 }
 s.json({ok:1});
}));
app.delete("/api/reports/:id",auth,adminOnly,h(async(q,s)=>{
 const id=+q.params.id,r=await R.findOne({id});
 if(!r)return bad(s,"Not found",404);
 await note(r.owner,"Your ticket was removed by an admin: "+r.title,null,q.user.email);
 for(const c of await C.find({rid:id}).toArray())if(c.by!==r.owner)await note(c.by,"A ticket you claimed was removed: "+r.title,null,q.user.email);
 await R.deleteOne({id});await C.deleteMany({rid:id});
 s.json({ok:1});
}));

/* ---------- notifications ---------- */
app.post("/api/notes/read",auth,h(async(q,s)=>{
 const f={to:key(q.user)};if(q.body&&q.body.id)f.id=+q.body.id;
 await N.updateMany(f,{$set:{read:true}});s.json({ok:1});
}));
app.delete("/api/notes",auth,h(async(q,s)=>{await N.deleteMany({to:key(q.user)});s.json({ok:1})}));

MongoClient.connect(E.MONGODB_URI).then(async c=>{
 const d=c.db(E.DB_NAME||"findr");
 U=d.collection("users");R=d.collection("reports");C=d.collection("claims");N=d.collection("notifications");
 await U.createIndex({email:1},{unique:true});
 app.listen(PORT,()=>console.log("Findr running at http://localhost:"+PORT+(mailer?"":" (email verification is off)")));
}).catch(e=>{console.error("Could not connect to MongoDB:",e.message);process.exit(1)});

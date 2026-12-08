require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";
if (isProduction && !process.env.SESSION_SECRET) throw new Error("SESSION_SECRET must be set in production.");
app.disable("x-powered-by");
if (isProduction) app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "5mb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));

const db = new Database(process.env.DB_FILE || path.join(__dirname, "careerlaunch.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('student','company')),
 company_name TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS profiles (
 user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 phone TEXT DEFAULT '', degree TEXT DEFAULT '', college TEXT DEFAULT '',
 graduation_year INTEGER, cgpa REAL DEFAULT NULL, skills TEXT DEFAULT '', about TEXT DEFAULT '', resume_url TEXT DEFAULT '', resume_pdf BLOB DEFAULT NULL, resume_pdf_name TEXT DEFAULT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
 title TEXT NOT NULL, company TEXT NOT NULL, location TEXT NOT NULL,
 type TEXT NOT NULL CHECK(type IN ('Full-time','Internship')),
 salary TEXT DEFAULT '', skills TEXT DEFAULT '', description TEXT NOT NULL, min_cgpa REAL DEFAULT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS applications (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
 student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 status TEXT NOT NULL DEFAULT 'Applied' CHECK(status IN ('Applied','In Review','Shortlisted','Rejected')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(job_id, student_id)
);
CREATE INDEX IF NOT EXISTS idx_jobs_owner ON jobs(owner_id);
CREATE INDEX IF NOT EXISTS idx_apps_job ON applications(job_id);
CREATE INDEX IF NOT EXISTS idx_apps_student ON applications(student_id);
`);
const profileColumns = db.pragma("table_info(profiles)").map(column => column.name);
if (!profileColumns.includes("cgpa")) db.exec("ALTER TABLE profiles ADD COLUMN cgpa REAL DEFAULT NULL");
if (!profileColumns.includes("resume_pdf")) db.exec("ALTER TABLE profiles ADD COLUMN resume_pdf BLOB DEFAULT NULL");
if (!profileColumns.includes("resume_pdf_name")) db.exec("ALTER TABLE profiles ADD COLUMN resume_pdf_name TEXT DEFAULT NULL");
const jobColumns = db.pragma("table_info(jobs)").map(column => column.name);
if (!jobColumns.includes("min_cgpa")) db.exec("ALTER TABLE jobs ADD COLUMN min_cgpa REAL DEFAULT NULL");
const seedCount = db.prepare("SELECT COUNT(*) AS n FROM jobs").get().n;
if (!seedCount) {
 const seed = [
  ["Frontend Developer","TechNova","Bengaluru","Full-time","₹6–9 LPA","HTML, CSS, JavaScript","Build polished, accessible user interfaces and collaborate with product and design teams."],
  ["Software Engineer Intern","PixelCraft","Remote","Internship","₹20k–30k/mo","JavaScript, React","Work with engineers to develop and test features for a growing web platform."],
  ["Data Analyst","InsightWorks","Hyderabad","Full-time","₹5–7 LPA","SQL, Python, Excel","Turn business data into clear insights, dashboards and actionable reports."],
  ["UI/UX Design Intern","BrightLabs","Pune","Internship","₹15k–25k/mo","Figma, UI Design","Create user flows, wireframes and high-fidelity designs for digital products."],
  ["Backend Developer","CloudAxis","Gurugram","Full-time","₹7–10 LPA","Node.js, MongoDB, APIs","Design reliable APIs and backend services for customer-facing applications."],
  ["Python Developer Intern","CodeSpring","Remote","Internship","₹18k–25k/mo","Python, Django","Help automate workflows and build Python services with mentor support."]
 ];
 const insert=db.prepare("INSERT INTO jobs(owner_id,title,company,location,type,salary,skills,description) VALUES(NULL,?,?,?,?,?,?,?)");
 const tx=db.transaction(rows=>rows.forEach(r=>insert.run(...r)));
 tx(seed);
}
app.use(session({
 store: new SQLiteStore({ db: "sessions.sqlite", dir: path.dirname(process.env.DB_FILE || path.join(__dirname,"careerlaunch.sqlite")) }),
 name: "careerlaunch.sid",
 secret: process.env.SESSION_SECRET || "development-only-change-this-secret-before-deploying",
 resave: false, saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: "lax", secure: isProduction, maxAge: 1000*60*60*8 }
}));
const authLimiter=rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:"draft-7",legacyHeaders:false,message:{error:"Too many attempts. Please try again later."}});
const clean=s=>typeof s==="string"?s.trim():"";
const validEmail=s=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const asyncRoute=fn=>(req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);
function requireAuth(req,res,next){if(!req.session.user)return res.status(401).json({error:"Please sign in."});next()}
function requireRole(role){return (req,res,next)=>{if(!req.session.user)return res.status(401).json({error:"Please sign in."});if(req.session.user.role!==role)return res.status(403).json({error:"You do not have permission for this action."});next()}}
function csrfToken(req){if(!req.session.csrfToken)req.session.csrfToken=crypto.randomBytes(32).toString("hex");return req.session.csrfToken}
app.get("/api/csrf", (req,res)=>res.json({csrfToken:csrfToken(req)}));
app.use("/api", (req,res,next)=>{
 if(["GET","HEAD","OPTIONS"].includes(req.method))return next();
 const supplied=req.get("x-csrf-token")||"";
 const expected=req.session.csrfToken||"";
 if(!supplied||!expected||supplied.length!==expected.length||!crypto.timingSafeEqual(Buffer.from(supplied),Buffer.from(expected)))return res.status(403).json({error:"Security token expired. Refresh the page and try again."});
 next();
});
app.post("/api/register",authLimiter,asyncRoute(async(req,res)=>{
 const name=clean(req.body.name),email=clean(req.body.email).toLowerCase(),password=String(req.body.password||""),role=clean(req.body.role);
 const companyName=clean(req.body.companyName);
 if(name.length<2||name.length>80)return res.status(400).json({error:"Enter a name between 2 and 80 characters."});
 if(!validEmail(email)||email.length>160)return res.status(400).json({error:"Enter a valid email address."});
 if(password.length<10||password.length>72)return res.status(400).json({error:"Password must be 10–72 characters long."});
 if(!["student","company"].includes(role))return res.status(400).json({error:"Choose Student or Company account."});
 if(role==="company"&&(companyName.length<2||companyName.length>100))return res.status(400).json({error:"Enter your company name."});
 const exists=db.prepare("SELECT id FROM users WHERE email=?").get(email);
 if(exists)return res.status(409).json({error:"An account with this email already exists."});
 const hash=await bcrypt.hash(password,12);
 const info=db.prepare("INSERT INTO users(name,email,password_hash,role,company_name) VALUES(?,?,?,?,?)").run(name,email,hash,role,role==="company"?companyName:null);
 if(role==="student")db.prepare("INSERT INTO profiles(user_id) VALUES(?)").run(info.lastInsertRowid);
 await new Promise((resolve,reject)=>req.session.regenerate(err=>err?reject(err):resolve()));
 req.session.user={id:Number(info.lastInsertRowid),name,email,role,companyName:role==="company"?companyName:null};
 csrfToken(req);
 res.status(201).json({user:req.session.user});
}));
app.post("/api/login",authLimiter,asyncRoute(async(req,res)=>{
 const email=clean(req.body.email).toLowerCase(),password=String(req.body.password||"");
 const user=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!user||!(await bcrypt.compare(password,user.password_hash)))return res.status(401).json({error:"Incorrect email or password."});
 await new Promise((resolve,reject)=>req.session.regenerate(err=>err?reject(err):resolve()));
 req.session.user={id:user.id,name:user.name,email:user.email,role:user.role,companyName:user.company_name};
 csrfToken(req);
 res.json({user:req.session.user});
}));
app.get("/api/me",requireAuth,(req,res)=>res.json({user:req.session.user}));
app.post("/api/logout",requireAuth,(req,res)=>req.session.destroy(err=>{if(err)return res.status(500).json({error:"Could not sign out."});res.clearCookie("careerlaunch.sid",{httpOnly:true,sameSite:"lax",secure:isProduction});res.json({ok:true})}));

app.get("/api/jobs",(req,res)=>{
 const rows=db.prepare(`SELECT j.id,j.owner_id,j.title,j.company,j.location,j.type,j.salary,j.skills,j.description,j.min_cgpa AS minCgpa,j.created_at,
 (SELECT COUNT(*) FROM applications a WHERE a.job_id=j.id) AS applicant_count
 FROM jobs j ORDER BY j.created_at DESC,j.id DESC`).all();
 res.json({jobs:rows.map(r=>({...r,skills:r.skills.split(",").map(x=>x.trim()).filter(Boolean)}))});
});
app.post("/api/jobs",requireRole("company"),(req,res)=>{
 const b=req.body,title=clean(b.title),location=clean(b.location),type=clean(b.type),description=clean(b.description);
 const minCgpa=b.minCgpa===""||b.minCgpa==null?null:Number(b.minCgpa);
 if(minCgpa!==null&&(!Number.isFinite(minCgpa)||minCgpa<0||minCgpa>10))return res.status(400).json({error:"Enter a minimum CGPA between 0 and 10."});
 const company=req.session.user.companyName;
 if(title.length<3||title.length>120||location.length<2||location.length>100||description.length<10||description.length>3000||!["Full-time","Internship"].includes(type))return res.status(400).json({error:"Check the job title, location, job type and description."});
 const skills=Array.isArray(b.skills)?b.skills.map(clean).filter(Boolean).slice(0,15).join(", "):clean(b.skills).slice(0,300);
 const info=db.prepare("INSERT INTO jobs(owner_id,title,company,location,type,salary,skills,description,min_cgpa) VALUES(?,?,?,?,?,?,?,?,?)").run(req.session.user.id,title,company,location,type,clean(b.salary).slice(0,60),skills,description,minCgpa);
 res.status(201).json({id:info.lastInsertRowid});
});
app.delete("/api/jobs/:id",requireRole("company"),(req,res)=>{
 const result=db.prepare("DELETE FROM jobs WHERE id=? AND owner_id=?").run(Number(req.params.id),req.session.user.id);
 if(!result.changes)return res.status(404).json({error:"Job not found or not owned by your company."});
 res.json({ok:true});
});
app.get("/api/profile",requireRole("student"),(req,res)=>{
 const p=db.prepare("SELECT name,email FROM users WHERE id=?").get(req.session.user.id);
 const profile=db.prepare("SELECT phone,degree,college,graduation_year AS graduationYear,cgpa,skills,about,resume_url AS resumeUrl,resume_pdf_name AS resumePdfName FROM profiles WHERE user_id=?").get(req.session.user.id);
 res.json({profile:{...p,...profile,hasResumePdf:Boolean(profile?.resumePdfName)}});
});
app.put("/api/profile",requireRole("student"),(req,res)=>{
 const b=req.body;
 const name=clean(b.name),email=clean(b.email).toLowerCase();
 if(name.length<2||name.length>80||!validEmail(email))return res.status(400).json({error:"Enter a valid name and email."});
 const duplicate=db.prepare("SELECT id FROM users WHERE email=? AND id<>?").get(email,req.session.user.id);
 if(duplicate)return res.status(409).json({error:"That email is already used by another account."});
 const year=Number(b.graduationYear)||null;
 if(year&& (year<2000||year>2040))return res.status(400).json({error:"Enter a valid graduation year."});
 const cgpa=b.cgpa===""||b.cgpa==null?null:Number(b.cgpa);
 if(cgpa!==null&&(!Number.isFinite(cgpa)||cgpa<0||cgpa>10))return res.status(400).json({error:"Enter a CGPA between 0 and 10."});
 db.prepare("UPDATE users SET name=?,email=? WHERE id=?").run(name,email,req.session.user.id);
 db.prepare(`INSERT INTO profiles(user_id,phone,degree,college,graduation_year,cgpa,skills,about,resume_url)
 VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET phone=excluded.phone,degree=excluded.degree,college=excluded.college,graduation_year=excluded.graduation_year,cgpa=excluded.cgpa,skills=excluded.skills,about=excluded.about,resume_url=excluded.resume_url`)
 .run(req.session.user.id,clean(b.phone).slice(0,30),clean(b.degree).slice(0,100),clean(b.college).slice(0,150),year,cgpa,clean(b.skills).slice(0,500),clean(b.about).slice(0,2000),clean(b.resumeUrl).slice(0,500));
 req.session.user.name=name;req.session.user.email=email;
 res.json({ok:true});
});
app.post("/api/profile/resume",requireRole("student"),(req,res)=>{
 const fileName=clean(req.body.fileName).replace(/[^\w.-]/g,"_").slice(0,120);
 const encoded=String(req.body.data||"");
 if(!fileName||!fileName.toLowerCase().endsWith(".pdf")||!encoded||encoded.length>4*1024*1024)return res.status(400).json({error:"Choose a PDF resume no larger than 3 MB."});
 const pdf=Buffer.from(encoded,"base64");
 if(pdf.length>3*1024*1024||pdf.subarray(0,5).toString("ascii")!=="%PDF-")return res.status(400).json({error:"The uploaded file is not a valid PDF (maximum 3 MB)."});
 db.prepare("UPDATE profiles SET resume_pdf=?,resume_pdf_name=? WHERE user_id=?").run(pdf,fileName,req.session.user.id);
 res.json({ok:true,fileName});
});
app.get("/api/profile/resume",requireRole("student"),(req,res)=>{
 const file=db.prepare("SELECT resume_pdf AS data,resume_pdf_name AS name FROM profiles WHERE user_id=?").get(req.session.user.id);
 if(!file||!file.data)return res.status(404).json({error:"No PDF resume uploaded."});
 res.type("application/pdf").set("Content-Disposition",`attachment; filename="${file.name}"`).send(file.data);
});
app.post("/api/applications",requireRole("student"),(req,res)=>{
 const jobId=Number(req.body.jobId);
 if(!Number.isInteger(jobId))return res.status(400).json({error:"Invalid job."});
 const job=db.prepare("SELECT id,min_cgpa FROM jobs WHERE id=?").get(jobId);
 if(!job)return res.status(404).json({error:"This job is no longer available."});
 if(job.min_cgpa!==null){const profile=db.prepare("SELECT cgpa FROM profiles WHERE user_id=?").get(req.session.user.id);if(profile?.cgpa==null||profile.cgpa<job.min_cgpa)return res.status(403).json({error:`This job requires a minimum CGPA of ${Number(job.min_cgpa).toFixed(2)}.`});}
 try{db.prepare("INSERT INTO applications(job_id,student_id) VALUES(?,?)").run(jobId,req.session.user.id);res.status(201).json({ok:true})}
 catch(e){if(String(e.code).includes("CONSTRAINT"))return res.status(409).json({error:"You have already applied for this job."});throw e}
});
app.get("/api/applications",requireRole("student"),(req,res)=>{
 const rows=db.prepare(`SELECT a.id,a.status,a.created_at,j.id AS jobId,j.title,j.company,j.type,j.location
 FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.student_id=? ORDER BY a.created_at DESC`).all(req.session.user.id);
 res.json({applications:rows});
});
app.get("/api/company/applications",requireRole("company"),(req,res)=>{
 const rows=db.prepare(`SELECT a.id,a.status,a.created_at,j.id AS jobId,j.title AS jobTitle,u.name AS studentName,u.email,p.degree,p.college,p.skills,p.resume_pdf_name AS resumePdfName,p.resume_url AS resumeUrl
 FROM applications a JOIN jobs j ON j.id=a.job_id JOIN users u ON u.id=a.student_id
 LEFT JOIN profiles p ON p.user_id=u.id WHERE j.owner_id=? ORDER BY a.created_at DESC`).all(req.session.user.id);
 res.json({applications:rows});
});
app.get("/api/company/applications/:id/resume",requireRole("company"),(req,res)=>{
 const file=db.prepare(`SELECT p.resume_pdf AS data,p.resume_pdf_name AS name FROM applications a JOIN jobs j ON j.id=a.job_id LEFT JOIN profiles p ON p.user_id=a.student_id WHERE a.id=? AND j.owner_id=?`).get(Number(req.params.id),req.session.user.id);
 if(!file||!file.data)return res.status(404).json({error:"No PDF resume was uploaded for this applicant."});
 res.type("application/pdf").set("Content-Disposition",`attachment; filename="${file.name}"`).send(file.data);
});
app.patch("/api/company/applications/:id",requireRole("company"),(req,res)=>{
 const status=clean(req.body.status);
 if(!["Applied","In Review","Shortlisted","Rejected"].includes(status))return res.status(400).json({error:"Invalid application status."});
 const result=db.prepare(`UPDATE applications SET status=? WHERE id=? AND job_id IN (SELECT id FROM jobs WHERE owner_id=?)`).run(status,Number(req.params.id),req.session.user.id);
 if(!result.changes)return res.status(404).json({error:"Application not found for your company."});
 res.json({ok:true});
});
app.use(express.static(path.join(__dirname,"public")));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Something went wrong. Please try again."})});
app.listen(PORT,()=>console.log(`CareerLaunch running at http://localhost:${PORT}`));

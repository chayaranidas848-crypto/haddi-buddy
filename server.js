require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === "production";
const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET in .env to a random string of at least 32 characters.");
  process.exit(1);
}
for (const key of ["ADMIN_EMAIL", "ADMIN_PASSWORD", "EDUCATION_SHARED_KEY"]) {
  if (!process.env[key]) {
    console.error(`Missing ${key} in .env`);
    process.exit(1);
  }
}

const db = new Database(path.join(dataDir, "haddi-buddy.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  section TEXT NOT NULL CHECK(section IN ('news','education','help','ideas')),
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  link TEXT,
  is_protected INTEGER NOT NULL DEFAULT 0,
  created_by INTEGER,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(created_by) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price_paise INTEGER NOT NULL DEFAULT 0,
  image_url TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  product_id INTEGER NOT NULL,
  quantity INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'Request received',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id),
  FOREIGN KEY(product_id) REFERENCES products(id)
);
`);
const count = db.prepare("SELECT COUNT(*) AS n FROM users").get().n;
if (!count) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')")
    .run("Haddi Buddy Admin", process.env.ADMIN_EMAIL, hash);
}
const seedPosts = db.prepare("SELECT COUNT(*) AS n FROM posts").get().n;
if (!seedPosts) {
  const insert = db.prepare("INSERT INTO posts(section,title,body,is_protected) VALUES(?,?,?,?)");
  insert.run("news", "Welcome to Haddi Buddy", "This is the daily updates area. Administrators can publish verified news and useful everyday information.", 0);
  insert.run("help", "How can we help?", "Post a clear question or browse trusted guidance. Do not share passwords, bank details or other sensitive information.", 0);
  insert.run("ideas", "Suggest a new feature", "Have an idea for Haddi Buddy? Share it with the team so it can be reviewed.", 0);
  insert.run("education", "Education library is ready", "Add your notes, worksheets, PDFs and learning resources here. This area requires the shared access key.", 1);
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "200kb" }));
app.use(express.urlencoded({ extended: false, limit: "50kb" }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  name: "haddibuddy.sid",
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: isProduction,
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));
app.use(express.static(path.join(__dirname, "public")));

const safeUser = user => ({ id: user.id, name: user.name, email: user.email, role: user.role });
const currentUser = req => req.session.user || null;
function requireAuth(req, res, next) {
  if (!currentUser(req)) return res.status(401).json({ error: "Please sign in first." });
  next();
}
function requireAdmin(req, res, next) {
  if (!currentUser(req) || currentUser(req).role !== "admin") return res.status(403).json({ error: "Administrator access required." });
  next();
}
function validText(value, max=5000) {
  return typeof value === "string" && value.trim().length > 0 && value.length <= max;
}

app.get("/api/health", (req,res) => res.json({ ok:true, name:"Haddi Buddy" }));
app.get("/api/me", (req,res) => res.json({ user: currentUser(req) }));

app.post("/api/register", async (req,res) => {
  const { name, email, password } = req.body || {};
  if (!validText(name,80) || !validText(email,180) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      typeof password !== "string" || password.length < 10 || password.length > 128) {
    return res.status(400).json({ error: "Enter a name, valid email and password of at least 10 characters." });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)").run(name.trim(), email.trim().toLowerCase(), hash);
    const user = safeUser(db.prepare("SELECT * FROM users WHERE id=?").get(result.lastInsertRowid));
    req.session.user = user;
    res.status(201).json({ user });
  } catch (e) {
    if (String(e.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({ error: "An account with that email already exists." });
    res.status(500).json({ error: "Could not create account." });
  }
});
app.post("/api/login", async (req,res) => {
  const { email, password } = req.body || {};
  if (!validText(email,180) || typeof password !== "string") return res.status(400).json({ error: "Enter your email and password." });
  const user = db.prepare("SELECT * FROM users WHERE email=? COLLATE NOCASE").get(email.trim());
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: "Email or password is incorrect." });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Could not start session." });
    req.session.user = safeUser(user);
    res.json({ user: req.session.user });
  });
});
app.post("/api/logout", requireAuth, (req,res) => req.session.destroy(() => {
  res.clearCookie("haddibuddy.sid");
  res.json({ ok:true });
}));

app.post("/api/education/unlock", requireAuth, (req,res) => {
  const key = req.body && req.body.key;
  if (typeof key !== "string" || key !== process.env.EDUCATION_SHARED_KEY) return res.status(403).json({ error: "The shared education key is incorrect." });
  req.session.educationUnlocked = true;
  res.json({ unlocked:true });
});
app.get("/api/posts/:section", (req,res) => {
  const section = req.params.section;
  if (!["news","education","help","ideas"].includes(section)) return res.status(404).json({ error:"Section not found." });
  if (section === "education" && !req.session.educationUnlocked) return res.status(403).json({ error:"Unlock the Education section first." });
  const posts = db.prepare("SELECT id,section,title,body,link,created_at FROM posts WHERE section=? ORDER BY created_at DESC,id DESC").all(section);
  res.json({ posts });
});
app.post("/api/posts", requireAdmin, (req,res) => {
  const { section,title,body,link } = req.body || {};
  if (!["news","education","help","ideas"].includes(section) || !validText(title,160) || !validText(body,5000)) return res.status(400).json({error:"Check the section, title and content."});
  if (link && (typeof link !== "string" || !/^https:\/\/\S+$/i.test(link))) return res.status(400).json({error:"Links must use https://"});
  const result = db.prepare("INSERT INTO posts(section,title,body,link,is_protected,created_by) VALUES(?,?,?,?,?,?)")
    .run(section,title.trim(),body.trim(),link||null,section==="education"?1:0,currentUser(req).id);
  res.status(201).json({ id:result.lastInsertRowid });
});
app.delete("/api/posts/:id", requireAdmin, (req,res) => {
  const result = db.prepare("DELETE FROM posts WHERE id=?").run(Number(req.params.id));
  if (!result.changes) return res.status(404).json({error:"Post not found."});
  res.json({ok:true});
});

app.get("/api/products", (req,res) => {
  const products = db.prepare("SELECT id,name,description,price_paise,image_url FROM products WHERE active=1 ORDER BY id DESC").all();
  res.json({ products });
});
app.post("/api/products", requireAdmin, (req,res) => {
  const {name,description,price,image_url}=req.body||{};
  const amount=Number(price);
  if(!validText(name,140)||typeof description!=="string"||description.length>1500||!Number.isFinite(amount)||amount<0||amount>10000000)
    return res.status(400).json({error:"Enter a product name, description and valid price."});
  if(image_url && (typeof image_url!=="string"||!/^https:\/\/\S+$/i.test(image_url))) return res.status(400).json({error:"Image URL must use https://"});
  const result=db.prepare("INSERT INTO products(name,description,price_paise,image_url) VALUES(?,?,?,?)").run(name.trim(),description,Math.round(amount*100),image_url||null);
  res.status(201).json({id:result.lastInsertRowid});
});
app.post("/api/orders", requireAuth, (req,res) => {
  const productId=Number(req.body && req.body.product_id);
  const quantity=Number(req.body && req.body.quantity || 1);
  if(!Number.isInteger(productId)||!Number.isInteger(quantity)||quantity<1||quantity>20) return res.status(400).json({error:"Invalid product or quantity."});
  const product=db.prepare("SELECT id FROM products WHERE id=? AND active=1").get(productId);
  if(!product)return res.status(404).json({error:"Product not found."});
  const result=db.prepare("INSERT INTO orders(user_id,product_id,quantity) VALUES(?,?,?)").run(currentUser(req).id,productId,quantity);
  res.status(201).json({order_id:result.lastInsertRowid,status:"Request received",message:"This demo records an order request; no payment has been taken."});
});
app.get("/api/orders", requireAuth, (req,res) => {
  const orders=db.prepare(`SELECT o.id,o.quantity,o.status,o.created_at,p.name,p.price_paise
    FROM orders o JOIN products p ON p.id=o.product_id WHERE o.user_id=? ORDER BY o.id DESC`).all(currentUser(req).id);
  res.json({orders});
});

app.get("/api/admin/summary", requireAdmin, (req,res) => {
  res.json({
    users:db.prepare("SELECT COUNT(*) n FROM users").get().n,
    posts:db.prepare("SELECT COUNT(*) n FROM posts").get().n,
    products:db.prepare("SELECT COUNT(*) n FROM products WHERE active=1").get().n,
    orders:db.prepare("SELECT COUNT(*) n FROM orders").get().n
  });
});
app.get("*", (req,res) => res.sendFile(path.join(__dirname,"public","index.html")));

app.listen(PORT, () => console.log(`Haddi Buddy running at http://localhost:${PORT}`));

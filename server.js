// server.js
import dotenv from "dotenv";
import express from "express";
import mongoose from "mongoose";
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import mongoSanitize from "express-mongo-sanitize";
import xss from "xss-clean";
import morgan from "morgan";
import cookieParser from "cookie-parser";
import csrf from "csurf";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import multer from "multer";
import ExcelJS from "exceljs";
import path from "path";
import validator from "validator";
import { fileURLToPath } from "url";
import fs from "fs";

// ====== Fix __dirname in ESM ======
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ====== Load Environment ======
dotenv.config();

// ====== Express App ======
const app = express();

// ====== Middleware ======
app.use(express.json());
app.use(express.urlencoded({ extended: true })); // parse form data
app.use(cookieParser());
app.use(helmet());
app.use(cors());
app.use(mongoSanitize());
app.use(xss());
app.use(morgan("dev"));

// Rate Limiting
app.use(
  rateLimit({
    windowMs: 1 * 60 * 1000, // 1 minute
    max: 10,
  })
);

// CSRF Protection
const csrfProtection = csrf({ cookie: true });

// Serve static files
app.use(express.static(path.join(__dirname, "public")));

// ====== View Engine ======
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

// ====== MongoDB Connection ======
mongoose
  .connect(process.env.MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(() => console.log("✅ MongoDB connected"))
  .catch((err) => console.error("MongoDB Error:", err));

// ====== Models ======
const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
    validate: [validator.isEmail, "Invalid email"],
  },
  phone: { type: String, required: true, unique: true, trim: true },
  password: { type: String, required: true, minlength: 6 },
});
const User = mongoose.model("User", userSchema);

// ====== Ban List & Datasets ======
let bannedList = [];
let datasets = [];

// ====== Auth Middleware ======
const authMiddleware = (req, res, next) => {
  const token = req.cookies.token;
  if (!token) return res.status(401).send("Unauthorized");

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch {
    return res.status(401).send("Invalid token");
  }
};

// ====== Routes ======

// Home
app.get("/", (req, res) => {
  res.render("index", { message: "Welcome to Secure App" });
});

// Register
app.get("/register", csrfProtection, (req, res) => {
  res.render("register", { csrfToken: req.csrfToken(), error: null });
});

app.post("/register", csrfProtection, async (req, res) => {
  try {
    let { name, email, phone, password } = req.body;
    name = name.trim();
    email = email.trim().toLowerCase();
    phone = phone.trim();
    password = password.trim();

    if (bannedList.find((u) => u.email === email || u.phone === phone)) {
      return res.render("register", {
        csrfToken: req.csrfToken(),
        error: "❌ Registration blocked (Banned user)",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({ name, email, phone, password: hashedPassword });
    await user.save();

    res.redirect("/login");
  } catch (err) {
    res.render("register", {
      csrfToken: req.csrfToken(),
      error: "❌ " + err.message,
    });
  }
});

// Login
app.get("/login", csrfProtection, (req, res) => {
  res.render("login", { csrfToken: req.csrfToken(), error: null, success: null });
});

app.post("/login", csrfProtection, async (req, res) => {
  try {
    let { email, password } = req.body;
    email = email.trim().toLowerCase();
    password = password.trim();

    const user = await User.findOne({ email });
    if (!user) throw new Error("Invalid credentials");

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) throw new Error("Invalid credentials");

    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "1h" });
    res.cookie("token", token, { httpOnly: true });
    res.redirect("/dashboard");
  } catch (err) {
    res.render("login", { csrfToken: req.csrfToken(), error: "❌ " + err.message, success: null });
  }
});

// Dashboard
app.get("/dashboard", authMiddleware, csrfProtection, (req, res) => {
  res.render("dashboard", { datasets, csrfToken: req.csrfToken(), message: null });
});

// Logout
app.post("/logout", csrfProtection, (req, res) => {
  res.clearCookie("token");
  res.redirect("/");
});

// Excel Upload
const upload = multer({ dest: "uploads/" });

app.get("/upload", authMiddleware, csrfProtection, (req, res) => {
  res.render("upload", { message: null, csrfToken: req.csrfToken() });
});

app.post("/upload", authMiddleware, upload.single("file"), csrfProtection, async (req, res) => {
  try {
    if (!req.file) throw new Error("No file uploaded");

    const workbook = new ExcelJS.Workbook();
    await workbook.xlsx.readFile(req.file.path);

    const sheet = workbook.worksheets[0];
    bannedList = [];

    sheet.eachRow((row, idx) => {
      if (idx === 1) return; // skip header
      const [name, email, phone] = row.values.slice(1);
      bannedList.push({ name, email, phone });
    });

    datasets.push({ name: req.body.name, rowCount: sheet.rowCount });

    // Remove uploaded file after reading
    // fs.unlinkSync(req.file.path);

    res.render("upload", { message: "✅ Ban list updated!", csrfToken: req.csrfToken() });
  } catch (err) {
    res.render("upload", { message: "❌ " + err.message, csrfToken: req.csrfToken() });
  }
});

// ====== Start Server ======
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));

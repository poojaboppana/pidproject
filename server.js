// server.js
import dotenv from "dotenv";
import express from "express";
import mongoose from "mongoose";
import helmet from "helmet";
import cors from "cors";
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
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(helmet());
app.use(cors());
app.use(mongoSanitize());
app.use(xss());
app.use(morgan("dev"));

// ====== Serve static files ======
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

// ====== Failed login tracker ======
const loginAttempts = {}; // { email: { count, lastAttemptTime, blockedUntil } }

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
app.get("/register", csrf({ cookie: true }), (req, res) => {
  res.render("register", { csrfToken: req.csrfToken(), error: null });
});

app.post("/register", csrf({ cookie: true }), async (req, res) => {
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
app.get("/login", csrf({ cookie: true }), (req, res) => {
  res.render("login", { csrfToken: req.csrfToken(), error: null, success: null });
});

app.post("/login", csrf({ cookie: true }), async (req, res) => {
  try {
    let { email, password } = req.body;
    email = email.trim().toLowerCase();
    password = password.trim();

    const now = Date.now();
    const attempts = loginAttempts[email] || { count: 0, lastAttemptTime: 0, blockedUntil: 0 };

    if (attempts.blockedUntil > now) {
      const waitMinutes = Math.ceil((attempts.blockedUntil - now) / 60000);
      return res.render("login", {
        csrfToken: req.csrfToken(),
        error: `⚠️ Possible brute-force attack detected. Try again in ${waitMinutes} minutes.`,
        success: null,
      });
    }

    const user = await User.findOne({ email });
    if (!user) throw new Error("Invalid credentials");

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) throw new Error("Invalid credentials");

    // Reset attempts
    loginAttempts[email] = { count: 0, lastAttemptTime: 0, blockedUntil: 0 };

    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: "1h" });
    res.cookie("token", token, { httpOnly: true });
    res.redirect("/dashboard");
  } catch (err) {
    const attempts = loginAttempts[req.body.email] || { count: 0, lastAttemptTime: 0, blockedUntil: 0 };
    const now = Date.now();

    if (now - attempts.lastAttemptTime > 60 * 1000) {
      attempts.count = 1;
    } else {
      attempts.count += 1;
    }
    attempts.lastAttemptTime = now;

    if (attempts.count >= 5) attempts.blockedUntil = now + 5 * 60 * 1000;

    loginAttempts[req.body.email] = attempts;

    return res.render("login", {
      csrfToken: req.csrfToken(),
      error: attempts.count >= 5
        ? "⚠️ Possible brute-force attack detected. Try again in 5 minutes."
        : "❌ " + err.message,
      success: null,
    });
  }
});

// Dashboard
app.get("/dashboard", authMiddleware, csrf({ cookie: true }), (req, res) => {
  res.render("dashboard", { datasets, csrfToken: req.csrfToken(), message: null });
});

// Logout
app.post("/logout", csrf({ cookie: true }), (req, res) => {
  res.clearCookie("token");
  res.redirect("/");
});

// Excel Upload
const upload = multer({ dest: "uploads/" });

app.get("/upload", authMiddleware, csrf({ cookie: true }), (req, res) => {
  res.render("upload", { message: null, csrfToken: req.csrfToken() });
});

app.post("/upload", authMiddleware, upload.single("file"), csrf({ cookie: true }), async (req, res) => {
  try {
    if (!req.file) throw new Error("No file uploaded");

    // Read uploaded Excel
    const workbook = new ExcelJS.Workbook();
    await workbook.xlsx.readFile(req.file.path);
    const sheet = workbook.worksheets[0];

    // Update banned list
    bannedList = [];
    sheet.eachRow((row, idx) => {
      if (idx === 1) return; // skip header
      const [name, email, phone, aadhar, password] = row.values.slice(1);
      bannedList.push({ name, email, phone });
    });

    // Save original file in uploads/
    const newFileName = `uploads/${Date.now()}_${req.file.originalname}`;
    fs.renameSync(req.file.path, newFileName);

    // Create a clean Excel (remove phone, password, aadhar)
    const cleanWorkbook = new ExcelJS.Workbook();
    const cleanSheet = cleanWorkbook.addWorksheet("CleanData");

    // Add header
    cleanSheet.addRow(["Name", "Email"]);

    // Add rows without sensitive info
    sheet.eachRow((row, idx) => {
      if (idx === 1) return;
      const [name, email] = row.values.slice(1);
      cleanSheet.addRow([name, email]);
    });

    const cleanFileName = `uploads/clean_${Date.now()}_${req.file.originalname}`;
    await cleanWorkbook.xlsx.writeFile(cleanFileName);

    // Store dataset info
    datasets.push({
      name: req.body.name || req.file.originalname,
      rowCount: sheet.rowCount,
      filePath: newFileName,
      cleanFilePath: cleanFileName,
    });

    res.render("upload", { message: `✅ Upload successful! Clean file: ${cleanFileName}`, csrfToken: req.csrfToken() });
  } catch (err) {
    res.render("upload", { message: "❌ " + err.message, csrfToken: req.csrfToken() });
  }
});

// ====== Start Server ======
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));

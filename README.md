# fullstack8.3
// server.js
const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const app = express();
app.use(express.json());

// Secret key for JWT signing
const JWT_SECRET = "my_secret_key";

// Dummy users (password: 12345)
const users = [
  {
    id: 1,
    username: "admin",
    role: "admin",
    password: "$2a$10$Ww1yEZaXThsE1d7R5LJbSOkm8gNgPT9T.lRSUks3lyweBlgl01Xve", // hashed "12345"
  },
  {
    id: 2,
    username: "user",
    role: "user",
    password: "$2a$10$Ww1yEZaXThsE1d7R5LJbSOkm8gNgPT9T.lRSUks3lyweBlgl01Xve", // hashed "12345"
  },
];

// 🟢 LOGIN — returns JWT with user role embedded
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const user = users.find((u) => u.username === username);
  if (!user) return res.status(400).json({ message: "User not found" });

  const validPass = await bcrypt.compare(password, user.password);
  if (!validPass) return res.status(400).json({ message: "Invalid password" });

  // Include role in the token payload
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({ message: "Login successful", token });
});

// 🟡 Middleware: Verify Token
function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token)
    return res.status(401).json({ message: "Access denied. No token provided." });

  try {
    const verified = jwt.verify(token, JWT_SECRET);
    req.user = verified; // attach user info to req
    next();
  } catch (err) {
    res.status(403).json({ message: "Invalid or expired token" });
  }
}

// 🔒 Middleware: Role-Based Authorization
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ message: "Access forbidden: insufficient rights" });
    }
    next();
  };
}

// 🌐 Public route
app.get("/", (req, res) => {
  res.send("Public route: Anyone can access this.");
});

// 👤 User route — only logged-in users (any role)
app.get("/profile", verifyToken, (req, res) => {
  res.json({
    message: `Hello, ${req.user.username}!`,
    role: req.user.role,
  });
});

// 🛠 Admin-only route — requires admin role
app.get("/admin", verifyToken, authorizeRoles("admin"), (req, res) => {
  res.json({
    message: `Welcome Admin ${req.user.username}, you can manage everything here!`,
  });
});

// 👥 Multi-role route — both admin and user can access
app.get("/data", verifyToken, authorizeRoles("admin", "user"), (req, res) => {
  res.json({
    message: `Access granted to ${req.user.role}: Here’s the protected data.`,
  });
});

// Start the server
app.listen(5000, () => console.log("✅ Server running on http://localhost:5000"));

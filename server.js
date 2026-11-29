
require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");
const { rateLimit } = require("express-rate-limit");

const app = express();

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 20
});

// User Schema
const userSchema = new mongoose.Schema({
    email: {
        type: String,
        required: true,
        unique: true
    },
    password: {
        type: String,
        required: true,
        select: false
    },
    tokenVersion: {
        type: Number,
        default: 0
    }
});

const User = mongoose.model("User", userSchema);

// Registration
app.post("/register", limiter, async (req, res) => {
    const { email, password } = req.body || {};

    if (
        typeof email !== "string" ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        typeof password !== "string" ||
        password.length < 8 ||
        Buffer.byteLength(password) > 72
    ) {
        return res.status(400).json({
            message: "Enter a valid email and password."
        });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 12);

        await User.create({
            email: email.trim().toLowerCase(),
            password: hashedPassword
        });

        res.status(201).json({
            message: "Registration successful!"
        });

    } catch (error) {
        if (error.code === 11000) {
            return res.status(409).json({
                message: "Email already registered."
            });
        }

        res.status(500).json({
            message: "Registration failed."
        });
    }
});

// Login
app.post("/login", limiter, async (req, res) => {
    const { email, password } = req.body || {};

    if (
        typeof email !== "string" ||
        typeof password !== "string" ||
        Buffer.byteLength(password) > 72
    ) {
        return res.status(400).json({
            message: "Invalid login details."
        });
    }

    const user = await User.findOne({
        email: email.trim().toLowerCase()
    }).select("+password");

    if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({
            message: "Invalid email or password."
        });
    }

    const token = jwt.sign(
        {
            id: user._id.toString(),
            version: user.tokenVersion
        },
        process.env.JWT_SECRET,
        {
            algorithm: "HS256",
            expiresIn: "1h"
        }
    );

    res.set("Cache-Control", "no-store");

    res.json({
        message: "Login successful!",
        token
    });
});

// JWT Authentication Middleware
async function authenticate(req, res, next) {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
        return res.status(401).json({
            message: "Access denied."
        });
    }

    try {
        const decoded = jwt.verify(
            header.slice(7),
            process.env.JWT_SECRET,
            { algorithms: ["HS256"] }
        );

        const user = await User.findById(decoded.id);

        if (!user || user.tokenVersion !== decoded.version) {
            return res.status(401).json({
                message: "Invalid session."
            });
        }

        req.user = user;
        next();

    } catch (error) {
        res.status(401).json({
            message: "Invalid or expired token."
        });
    }
}

// Protected Profile
app.get("/profile", authenticate, (req, res) => {
    res.set("Cache-Control", "no-store");

    res.json({
        email: req.user.email
    });
});

// Logout
app.post("/logout", authenticate, async (req, res) => {
    await User.findByIdAndUpdate(req.user._id, {
        $inc: { tokenVersion: 1 }
    });

    res.json({
        message: "Logout successful!"
    });
});

// Error Handler
app.use((err, req, res, next) => {
    res.status(err.status === 400 ? 400 : 500).json({
        message: "Something went wrong."
    });
});

// MongoDB Connection
async function startServer() {
    if (!process.env.JWT_SECRET ||
        process.env.JWT_SECRET.length < 32) {
        throw new Error("JWT secret is missing.");
    }

    await mongoose.connect(process.env.MONGO_URI);
    await User.init();

    console.log("MongoDB connected successfully");

    const PORT = process.env.PORT || 3001;

    app.listen(PORT, "127.0.0.1", () => {
        console.log(`Server running at http://localhost:${PORT}`);
    });
}

startServer().catch(error => {
    console.error("Startup failed:", error.message);
    process.exit(1);
});

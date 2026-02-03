require("dotenv").config();

const path = require("path");
const express = require("express");
const session = require("express-session");
const MongoStore = require("connect-mongo").default;
const bcrypt = require("bcrypt");
const mysql = require("mysql2/promise");
const fs = require("fs");

const app = express();
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));

const db = mysql.createPool({
    host: process.env.MYSQL_HOST,
    port: Number(process.env.MYSQL_PORT),
    user: process.env.MYSQL_USER,
    password: process.env.MYSQL_PASSWORD,
    database: process.env.MYSQL_DATABASE,
    waitForConnections: true,
    connectionLimit: 10,
    multipleStatements: false,

    ssl: {
        ca: process.env.MYSQL_CA_CERT,
        rejectUnauthorized: true,
    },
});

app.use(
    session({
        secret: process.env.SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: {
            maxAge: 60 * 60 * 1000, 
            httpOnly: true
        },
        store: MongoStore.create({
            mongoUrl: process.env.MONGO_URI
        })
    })
);

function requireAuth(req, res, next) {
    if (!req.session.user) return res.redirect("/");
    next();
}

function isNonEmptyString(x) {
    return typeof x === "string" && x.trim().length > 0;
}

app.get("/", (req, res) => {
    res.render("home", { user: req.session.user });
});

app.get("/signup", (req, res) => {
    res.render("signup", { error: req.query.error || "" });
});

app.post("/signup", async (req, res) => {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";

    if (!isNonEmptyString(username)) return res.redirect("/signup?error=" + encodeURIComponent("Please provide a username."));
    if (!isNonEmptyString(password)) return res.redirect("/signup?error=" + encodeURIComponent("Please provide a password."));

    try {
        const hash = await bcrypt.hash(password, 10);

        // SAFE: parameterized query
        const sql = "INSERT INTO users (username, password_hash) VALUES (?, ?)";
        await db.execute(sql, [username, hash]);

        req.session.user = { username };
        console.log("Session created for:", username, "SessionID:", req.sessionID);
        res.redirect("/members");
    } catch (err) {
        console.error(err);
        res.redirect("/signup?error=" + encodeURIComponent("Signup failed (username may already exist)."));
    }
});

app.get("/login", (req, res) => {
    res.render("login", { error: req.query.error || "" });
});

app.post("/login", async (req, res) => {
    const username = (req.body.username || "").trim();
    const password = req.body.password || "";

    if (!isNonEmptyString(username)) return res.redirect("/login?error=" + encodeURIComponent("Please provide a username."));
    if (!isNonEmptyString(password)) return res.redirect("/login?error=" + encodeURIComponent("Please provide a password."));

    try {
        // SAFE: parameterized query
        const [rows] = await db.execute("SELECT * FROM users WHERE username = ? LIMIT 1", [username]);

        if (rows.length === 0) {
            return res.redirect("/login?error=" + encodeURIComponent("User and password not found."));
        }

        const userRow = rows[0];
        const ok = await bcrypt.compare(password, userRow.password_hash);

        if (!ok) {
            return res.redirect("/login?error=" + encodeURIComponent("User and password not found."));
        }

        req.session.user = { username: userRow.username };
        res.redirect("/members");
    } catch (err) {
        console.error(err);
        res.redirect("/login?error=" + encodeURIComponent("Login failed."));
    }
});

app.get("/members", requireAuth, async (req, res) => {
    const images = ["/img/a.jpg", "/img/b.jpg", "/img/c.jpg"];
    const randomImage = images[Math.floor(Math.random() * images.length)];

    const search = req.query.search ? req.query.search.trim() : "";
    let results = [];

    try {
        if (req.query.search && search.length > 0) {
            const like = `%${search}%`;
            const [rows] = await db.execute(
                "SELECT id, username FROM users WHERE username LIKE ? ORDER BY id",
                [like]
            );
            results = rows;
        } else {
            results = [];
        }
    } catch (err) {
        console.error(err);
    }

    res.render("members", {
        user: req.session.user,
        randomImage,
        search,
        results
    });
});

app.get("/logout", (req, res) => {
    req.session.destroy(() => res.redirect("/"));
});

app.use((req, res) => {
    res.status(404).render("404");
});

app.listen(process.env.PORT || 3000, () => {
    console.log("V2_Safe running on port", process.env.PORT || 3000);
});

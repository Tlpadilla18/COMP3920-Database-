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
    multipleStatements: true,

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
            maxAge: 60 * 60 * 1000, // 1 hour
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

app.get("/", (req, res) => {
    res.render("home", { user: req.session.user });
});

app.get("/signup", (req, res) => {
    res.render("signup", { error: req.query.error || "" });
});

app.post("/signup", async (req, res) => {
    const { username, password } = req.body;

    if (!username) return res.redirect("/signup?error=" + encodeURIComponent("Please provide a username."));
    if (!password) return res.redirect("/signup?error=" + encodeURIComponent("Please provide a password."));

    try {
        const hash = await bcrypt.hash(password, 10);

        // UNSAFE: SQL string concatenation
        const sql =
            "INSERT INTO users (username, password_hash) VALUES ('" +
            username +
            "', '" +
            hash +
            "')";
        console.log("V1 UNSAFE SQL:", sql);

        await db.query(sql);

        req.session.user = { username };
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
    const { username, password } = req.body;

    if (!username) return res.redirect("/login?error=" + encodeURIComponent("Please provide a username."));
    if (!password) return res.redirect("/login?error=" + encodeURIComponent("Please provide a password."));

    try {
        // UNSAFE: SQL string concatenation
        const sql = "SELECT * FROM users WHERE username = '" + username + "' LIMIT 1;";
        console.log("V1 UNSAFE SQL:", sql);

        const [rows] = await db.query(sql);

        if (rows.length === 0) {
            return res.redirect("/login?error=" + encodeURIComponent("User and password not found."));
        }

        const userRow = rows[0];
        const ok = await bcrypt.compare(password, userRow.password_hash);

        if (!ok) {
            return res.redirect("/login?error=" + encodeURIComponent("User and password not found."));
        }

        req.session.user = { username: userRow.username };
        console.log("Session created for:", userRow.username, "SessionID:", req.sessionID);
        res.redirect("/members");

    } catch (err) {
        console.error(err);
        res.redirect("/login?error=" + encodeURIComponent("Login failed."));
    }
});

app.get("/members", requireAuth, async (req, res) => {
    const images = ["/img/a.jpg", "/img/b.jpg", "/img/c.jpg"];
    const randomImage = images[Math.floor(Math.random() * images.length)];

    const search = req.query.search;

    let results = [];
    try {
        if (search) {
            // UNSAFE: string concat with LIKE
            const sql =
                "SELECT id, username FROM users WHERE username LIKE '%" + search + "%' ORDER BY id;";
            console.log("V1 UNSAFE SQL (search):", sql);

            const [rows] = await db.query(sql);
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

// 404 handler
app.use((req, res) => {
    res.status(404).render("404");
});

app.listen(process.env.PORT || 3000, () => {
    console.log("V1_Unsafe running on port", process.env.PORT || 3000);
});

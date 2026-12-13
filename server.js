import express from "express";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const LOG_DIR = path.join(__dirname, "logs");
const LOG_FILE = path.join(LOG_DIR, "honeypot.jsonl");
const LOGIN_HTML_PATH = path.join(__dirname, "public", "login.html");

const LOGIN_TEMPLATE = fs.readFileSync(LOGIN_HTML_PATH, "utf-8");
const TRAP_ROUTES = ["/", "/login", "/admin", "/admin/login", "/wp-login.php"];

const ERROR_BANNER = `
  <div class="mb-4 rounded-lg border border-red-500/40 bg-red-500/15 px-3.5 py-2.5 text-sm text-red-200">
    Username atau password salah. Silakan coba lagi.
  </div>
`;

function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim().length > 0) {
    return forwarded.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || req.ip || "unknown";
}

function writeLog(eventType, req, extra = {}) {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  const record = {
    timestamp: new Date().toISOString(),
    event: eventType,
    ip: getClientIp(req),
    method: req.method,
    path: req.path,
    userAgent: req.headers["user-agent"] || "",
    query: req.query || {},
    ...extra,
  };
  fs.appendFileSync(LOG_FILE, JSON.stringify(record) + "\n", "utf-8");
}

function renderLoginPage(hasError = false) {
  return LOGIN_TEMPLATE.replace(
    "<!-- ERROR_PLACEHOLDER -->",
    hasError ? ERROR_BANNER : ""
  );
}

export function createApp() {
  const app = express();
  app.disable("x-powered-by");
  app.use(express.urlencoded({ extended: false }));
  app.use(express.json());

  app.get(TRAP_ROUTES, (req, res) => {
    writeLog("page_visit", req);
    res.status(200).type("html").send(renderLoginPage(false));
  });

  app.post(TRAP_ROUTES, (req, res) => {
    const username = typeof req.body?.username === "string" ? req.body.username : "";
    const password = typeof req.body?.password === "string" ? req.body.password : "";
    writeLog("login_attempt", req, { username, password });
    res.status(401).type("html").send(renderLoginPage(true));
  });

  app.use((req, res) => {
    writeLog("probe", req, { subpath: req.originalUrl });
    res.status(404).send("Not Found");
  });

  return app;
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === __filename;

if (isDirectRun) {
  const host = process.env.HONEYPOT_HOST || "0.0.0.0";
  const port = Number(process.env.HONEYPOT_PORT || 3000);
  const app = createApp();
  app.listen(port, host, () => {
    console.log(`Honeypot berjalan di http://${host}:${port}`);
  });
}

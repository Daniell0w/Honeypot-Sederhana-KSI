import express from "express";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PUBLIC_DIR = path.join(__dirname, "public");
const LOGS_PATH = path.join(__dirname, "logs.json");
const RATE_WINDOW_MS = 60_000;
const MAX_ATTEMPTS_PER_MINUTE = 5;

const SQLI_PATTERNS = [
  /'/,
  /--/,
  /\/\*/,
  /\bUNION\s+(ALL\s+)?SELECT\b/i,
  /\bOR\b\s+['"]?\w+['"]?\s*=\s*['"]?\w+/i,
  /;\s*(DROP|DELETE|INSERT|UPDATE|SELECT)\b/i,
];

function detectSqlInjection(...inputs) {
  return inputs.some((value) => {
    if (typeof value !== "string" || value.length === 0) return false;
    return SQLI_PATTERNS.some((pattern) => pattern.test(value));
  });
}

function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim().length > 0) {
    return forwarded.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || req.ip || "127.0.0.1";
}

export function createApp(options = {}) {
  const logsFile = options.logsFile || LOGS_PATH;
  let controlEnabled = Boolean(options.initialControl ?? false);
  const rateTracker = new Map();
  let writeQueue = Promise.resolve();

  async function ensureLogsFile() {
    try {
      await fs.access(logsFile);
    } catch {
      await fs.writeFile(logsFile, "[]\n", "utf-8");
    }
  }

  async function readLogs() {
    await ensureLogsFile();
    const raw = await fs.readFile(logsFile, "utf-8");
    const trimmed = raw.trim();
    if (!trimmed) return [];
    const parsed = JSON.parse(trimmed);
    return Array.isArray(parsed) ? parsed : [];
  }

  function appendLog(entry) {
    const task = writeQueue.then(async () => {
      const logs = await readLogs();
      logs.push(entry);
      await fs.writeFile(logsFile, JSON.stringify(logs, null, 2) + "\n", "utf-8");
    });
    writeQueue = task.catch(() => {});
    return task;
  }

  function resetLogs() {
    const task = writeQueue.then(async () => {
      rateTracker.clear();
      await fs.writeFile(logsFile, "[]\n", "utf-8");
    });
    writeQueue = task.catch(() => {});
    return task;
  }

  function recordAndCheckRateLimit(ip) {
    const now = Date.now();
    const recent = (rateTracker.get(ip) || []).filter(
      (ts) => now - ts < RATE_WINDOW_MS
    );
    const isExceeded = recent.length >= MAX_ATTEMPTS_PER_MINUTE;
    recent.push(now);
    rateTracker.set(ip, recent);
    return { isExceeded, attemptCount: recent.length };
  }

  const app = express();
  app.disable("x-powered-by");
  app.use(express.json({ limit: "10kb" }));
  app.use(express.urlencoded({ extended: true, limit: "10kb" }));

  // Halaman UI utama
  app.get(["/", "/admin", "/login", "/admin/login", "/wp-login.php"], (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, "login.html"));
  });

  app.get(["/monitor", "/monitor.html"], (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, "monitor.html"));
  });

  app.get("/blocked.html", (_req, res) => {
    res.status(403).sendFile(path.join(PUBLIC_DIR, "blocked.html"));
  });

  // Endpoint autentikasi umpan + Silent Logger + Security Control Middleware
  async function handleLoginAttempt(req, res) {
    const ip = getClientIp(req);
    const username = typeof req.body?.username === "string" ? req.body.username : "";
    const password = typeof req.body?.password === "string" ? req.body.password : "";

    const hasSqlInjection = detectSqlInjection(username, password);
    const { isExceeded, attemptCount } = recordAndCheckRateLimit(ip);
    const isAttack = hasSqlInjection || isExceeded;

    let reason = "Invalid credentials";
    if (hasSqlInjection) {
      reason = "SQL Injection pattern detected";
    } else if (isExceeded) {
      reason = `Rate limit exceeded (${attemptCount} attempts/min)`;
    }

    const shouldBlock = controlEnabled && isAttack;
    const status = shouldBlock ? 403 : 401;

    let label = "NORMAL";
    if (shouldBlock) {
      label = "ALERT: BLOCKED";
    } else if (isAttack) {
      label = "SUSPICIOUS";
    }

    const logEntry = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      timestamp: new Date().toISOString(),
      ip,
      method: req.method,
      path: req.path,
      userAgent: req.headers["user-agent"] || "",
      username,
      password,
      status,
      label,
      reason,
      controlEnabled,
    };

    await appendLog(logEntry);

    if (shouldBlock) {
      if (req.path.startsWith("/api/") || req.is("application/json")) {
        return res.status(403).json({
          ok: false,
          blocked: true,
          message: "Akses diblokir oleh sistem keamanan.",
          reason,
          redirect: "/blocked.html",
        });
      }
      return res.status(403).sendFile(path.join(PUBLIC_DIR, "blocked.html"));
    }

    return res.status(401).json({
      ok: false,
      blocked: false,
      message: "Username atau password salah. Silakan coba lagi.",
    });
  }

  app.post(["/api/login", "/admin", "/login"], handleLoginAttempt);

  // API Dasbor Monitoring & Sakelar Kontrol
  app.get("/api/logs", async (_req, res) => {
    const logs = await readLogs();
    const stats = {
      total: logs.length,
      normal: logs.filter((l) => l.label === "NORMAL").length,
      suspicious: logs.filter((l) => l.label === "SUSPICIOUS").length,
      blocked: logs.filter((l) => l.label === "ALERT: BLOCKED").length,
    };
    res.json({ controlEnabled, logs, stats });
  });

  app.delete("/api/logs", async (_req, res) => {
    await resetLogs();
    res.json({ ok: true, message: "Log berhasil dibersihkan." });
  });

  app.get("/api/control", (_req, res) => {
    res.json({ enabled: controlEnabled });
  });

  app.post("/api/control", (req, res) => {
    if (typeof req.body?.enabled === "boolean") {
      controlEnabled = req.body.enabled;
    } else {
      controlEnabled = !controlEnabled;
    }
    res.json({ enabled: controlEnabled });
  });

  // Catch-all probe logger untuk path scanning lain
  app.use(async (req, res) => {
    await appendLog({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      timestamp: new Date().toISOString(),
      ip: getClientIp(req),
      method: req.method,
      path: req.originalUrl,
      userAgent: req.headers["user-agent"] || "",
      username: "",
      password: "",
      status: 404,
      label: "SUSPICIOUS",
      reason: "Path probe / scanner",
      controlEnabled,
    });
    res.status(404).send("Not Found");
  });

  // Global error handler agar server tidak crash saat malformed payload
  app.use((err, _req, res, _next) => {
    const status = err.status || err.statusCode || 400;
    res.status(status).json({
      ok: false,
      message: err.type === "entity.too.large"
        ? "Payload melebihi batas maksimum (10kb)."
        : "Permintaan tidak valid.",
    });
  });

  return app;
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === __filename;

if (isDirectRun) {
  const host = process.env.HONEYPOT_HOST || "127.0.0.1";
  const port = Number(process.env.HONEYPOT_PORT || 3000);
  const app = createApp();
  app.listen(port, host, () => {
    console.log(`Honeypot berjalan di http://${host}:${port}`);
    console.log(`Portal umpan : http://${host}:${port}/admin`);
    console.log(`Dasbor log   : http://${host}:${port}/monitor`);
  });
}

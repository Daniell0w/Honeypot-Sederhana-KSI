import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const LOG_FILE = path.join(__dirname, "logs", "honeypot.jsonl");

function topN(counts, n = 5) {
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n);
}

function main() {
  if (!fs.existsSync(LOG_FILE)) {
    console.log("Belum ada log yang tercatat di logs/honeypot.jsonl");
    return;
  }

  const lines = fs
    .readFileSync(LOG_FILE, "utf-8")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    console.log("File log masih kosong.");
    return;
  }

  const events = lines.map((line) => JSON.parse(line));
  const eventCounts = {};
  const ipCounts = {};
  const userCounts = {};
  const loginAttempts = [];

  for (const e of events) {
    const ev = e.event || "unknown";
    const ip = e.ip || "unknown";
    eventCounts[ev] = (eventCounts[ev] || 0) + 1;
    ipCounts[ip] = (ipCounts[ip] || 0) + 1;

    if (ev === "login_attempt") {
      loginAttempts.push(e);
      const user = e.username || "";
      userCounts[user] = (userCounts[user] || 0) + 1;
    }
  }

  console.log(`Total event tercatat : ${events.length}`);
  console.log("Ringkasan event      :", eventCounts);
  console.log("Top 5 IP             :", topN(ipCounts, 5));
  console.log("Top 5 Username       :", topN(userCounts, 5));
  console.log("\n--- 10 Percobaan Login Terakhir ---");

  for (const entry of loginAttempts.slice(-10)) {
    console.log(
      `[${entry.timestamp}] IP=${entry.ip} path=${entry.path} user=${JSON.stringify(entry.username)} pass=${JSON.stringify(entry.password)}`
    );
  }
}

main();

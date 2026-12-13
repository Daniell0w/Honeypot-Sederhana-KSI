import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const LOG_FILE = path.join(__dirname, "logs.json");

function topN(counts, n = 5) {
  return Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n);
}

function main() {
  if (!fs.existsSync(LOG_FILE)) {
    console.log("Belum ada file logs.json.");
    return;
  }

  const raw = fs.readFileSync(LOG_FILE, "utf-8").trim();
  const events = raw ? JSON.parse(raw) : [];

  if (!Array.isArray(events) || events.length === 0) {
    console.log("logs.json masih kosong.");
    return;
  }

  const labelCounts = {};
  const ipCounts = {};
  const userCounts = {};

  for (const e of events) {
    const label = e.label || "NORMAL";
    const ip = e.ip || "unknown";
    labelCounts[label] = (labelCounts[label] || 0) + 1;
    ipCounts[ip] = (ipCounts[ip] || 0) + 1;
    if (e.username) {
      userCounts[e.username] = (userCounts[e.username] || 0) + 1;
    }
  }

  console.log(`Total event tercatat : ${events.length}`);
  console.log("Ringkasan label      :", labelCounts);
  console.log("Top 5 IP             :", topN(ipCounts, 5));
  console.log("Top 5 Username       :", topN(userCounts, 5));
  console.log("\n--- 10 Log Terakhir ---");

  for (const entry of events.slice(-10)) {
    console.log(
      `[${entry.timestamp}] ${entry.label} (${entry.status}) IP=${entry.ip} path=${entry.path} user=${JSON.stringify(entry.username)} pass=${JSON.stringify(entry.password)}`
    );
  }
}

main();

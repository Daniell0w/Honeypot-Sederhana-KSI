const BASE_URL = process.env.HONEYPOT_URL || "http://127.0.0.1:3000";

const BRUTE_FORCE_ATTEMPTS = Array.from({ length: 10 }, (_, i) => ({
  type: "brute_force",
  username: "admin",
  password: `password_uji_${i + 1}`,
}));

const SQLI_ATTEMPTS = [
  { type: "sqli", username: "' OR '1'='1", password: "x" },
  { type: "sqli", username: "admin' --", password: "x" },
  { type: "sqli", username: "UNION SELECT * FROM users", password: "x" },
];

async function sendAttempt(payload) {
  const start = performance.now();
  const res = await fetch(`${BASE_URL}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: payload.username,
      password: payload.password,
    }),
  });
  const elapsedMs = Math.round(performance.now() - start);
  const data = await res.json().catch(() => ({}));
  return {
    type: payload.type,
    username: payload.username,
    status: res.status,
    blocked: Boolean(data.blocked),
    elapsedMs,
  };
}

async function main() {
  console.log(`Menjalankan simulasi serangan ke ${BASE_URL}/api/login ...\n`);

  const allPayloads = [...BRUTE_FORCE_ATTEMPTS, ...SQLI_ATTEMPTS];
  const results = [];

  for (let i = 0; i < allPayloads.length; i++) {
    const result = await sendAttempt(allPayloads[i]);
    results.push(result);
    console.log(
      `#${String(i + 1).padStart(2, "0")} [${result.type}] user=${JSON.stringify(result.username)} -> HTTP ${result.status} (${result.elapsedMs} ms)`
    );
  }

  const count401 = results.filter((r) => r.status === 401).length;
  const count403 = results.filter((r) => r.status === 403).length;
  const avgMs = Math.round(
    results.reduce((sum, r) => sum + r.elapsedMs, 0) / results.length
  );

  console.log("\n--- Ringkasan Simulasi ---");
  console.log(`Total request   : ${results.length}`);
  console.log(`HTTP 401        : ${count401} (Dilayani sebagai gagal login)`);
  console.log(`HTTP 403        : ${count403} (Diblokir kontrol keamanan)`);
  console.log(`Rata-rata waktu : ${avgMs} ms`);
}

main().catch((err) => {
  console.error("Gagal menjalankan simulasi:", err.message);
  process.exit(1);
});

# Simulasi Low-Interaction Web Honeypot (KSI)

Aplikasi **Low-Interaction Web Honeypot** berbasis **Node.js + Express.js + Tailwind CSS** yang meniru portal login administrator (`127.0.0.1:3000`) untuk mendeteksi, merekam, dan memblokir percobaan *brute force* maupun *SQL Injection* secara terisolasi.

## Struktur Project

```text
Honeypot Sederhana KSI/
├── package.json            # Konfigurasi proyek (ESM) & dependensi Express
├── server.js               # Server Express (127.0.0.1:3000), silent logger, & middleware kontrol
├── logs.json               # Penyimpanan log JSON lokal (sequential write queue)
├── simulasi_serangan.js    # Skrip simulasi otomatis (brute force & SQL injection)
├── view-logs.js            # Skrip ringkasan log via CLI
└── public/
    ├── login.html          # Portal login admin tiruan (Tailwind CSS)
    ├── monitor.html        # Dasbor pengawas + sakelar kontrol ON/OFF (anti-XSS textContent)
    └── blocked.html        # Halaman peringatan HTTP 403 saat diblokir
```

## Cara Menjalankan

1. Install dependensi:
   ```bash
   npm install
   ```

2. Jalankan server honeypot (terisolasi di `127.0.0.1:3000`):
   ```bash
   npm start
   ```

3. Akses antarmuka di browser:
   - **Portal Umpan:** `http://127.0.0.1:3000/admin`
   - **Dasbor Pengawas:** `http://127.0.0.1:3000/monitor`

4. Jalankan simulasi serangan otomatis (di terminal baru):
   ```bash
   npm run simulasi
   ```
   - Saat **Kontrol Keamanan: OFF**, seluruh 13 request simulasi (10 *brute force* + 3 *SQL Injection*) dilayani dengan `HTTP 401` dan dicatat sebagai `NORMAL` / `SUSPICIOUS`.
   - Aktifkan **Kontrol Keamanan: ON** di `/monitor` (lalu klik **Reset Log**), lalu jalankan `npm run simulasi` lagi: percobaan ke-6 dan payload SQL Injection langsung diblokir dengan `HTTP 403` (`ALERT: BLOCKED`).

5. (Opsional) Lihat ringkasan log di terminal:
   ```bash
   npm run logs
   ```

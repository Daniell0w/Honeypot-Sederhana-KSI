# Honeypot Sederhana KSI

Web Login Honeypot sederhana berbasis **Node.js + Express.js + Tailwind CSS** untuk keperluan pembelajaran/simulasi **Keamanan Sistem Informasi (KSI)**.

Aplikasi ini menampilkan halaman login admin palsu pada beberapa endpoint umum (`/`, `/login`, `/admin`, `/admin/login`, `/wp-login.php`), lalu mencatat setiap kunjungan, percobaan login (username & password), serta scanning path lain ke file log terstruktur (`logs/honeypot.jsonl`).

## Struktur Project

```text
Honeypot Sederhana KSI/
├── server.js           # Server Express.js honeypot
├── view-logs.js        # Skrip ringkasan log di terminal
├── public/
│   └── login.html      # Tampilan form login palsu (Tailwind CSS)
├── package.json
└── .gitignore
```

## Cara Menjalankan

1. Install dependensi:
   ```bash
   npm install
   ```

2. Jalankan server honeypot:
   ```bash
   npm start
   ```
   Secara default berjalan di `http://127.0.0.1:3000` (atau ubah via `HONEYPOT_HOST` dan `HONEYPOT_PORT`).

3. Uji coba dengan membuka browser ke `http://127.0.0.1:3000/admin` dan memasukkan username/password sembarang.

4. Lihat ringkasan log serangan/percobaan:
   ```bash
   npm run logs
   ```

> **Catatan:** Project ini hanya untuk tujuan edukasi dan pengujian di lingkungan lokal/terisolasi.

# Honeypot Sederhana KSI

Web Login Honeypot sederhana berbasis **Flask (Python)** untuk keperluan pembelajaran/simulasi **Keamanan Sistem Informasi (KSI)**.

Aplikasi ini menampilkan halaman login admin palsu pada beberapa endpoint umum (`/`, `/login`, `/admin`, `/admin/login`, `/wp-login.php`), lalu mencatat setiap kunjungan, percobaan login (username & password), serta scanning path lain ke file log terstruktur (`logs/honeypot.jsonl`).

## Struktur Project

```text
Honeypot Sederhana KSI/
├── app.py              # Server Flask honeypot
├── view_logs.py        # Skrip ringkasan log di terminal
├── templates/
│   └── login.html      # Tampilan form login palsu
├── requirements.txt    # Dependensi Python
└── .gitignore
```

## Cara Menjalankan

1. Buat virtual environment (opsional, disarankan) dan install dependensi:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Jalankan server honeypot:
   ```bash
   python app.py
   ```
   Secara default berjalan di `http://127.0.0.1:5000` (atau ubah via `HONEYPOT_HOST` dan `HONEYPOT_PORT`).

3. Uji coba dengan membuka browser ke `http://127.0.0.1:5000/admin` dan memasukkan username/password sembarang.

4. Lihat ringkasan log serangan/percobaan:
   ```bash
   python view_logs.py
   ```

> **Catatan:** Project ini hanya untuk tujuan edukasi dan pengujian di lingkungan lokal/terisolasi.

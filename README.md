# RSA From Scratch (Python) — Implementasi Kode (Tanpa Library Kripto Instan)

Repository ini berisi **implementasi RSA (Rivest–Shamir–Adleman)** dari awal (*from scratch*) menggunakan Python, **tanpa** memanggil library enkripsi instan seperti `cryptography`, `rsa`, dll. Program ini menampilkan **proses Key Generation → Enkripsi → Dekripsi** secara **step-by-step** di terminal sehingga cocok untuk **screen record** / presentasi.

> ⚠️ **Penting (Wajib Dibaca):** Implementasi ini dibuat untuk **edukasi/demonstrasi tugas**. Menggunakan bilangan prima kecil dan **tanpa padding** (OAEP/PKCS#1), sehingga **tidak aman untuk penggunaan nyata**.

---

## 1) Ringkasan Algoritma RSA (Singkat)

RSA adalah kriptografi **asimetris**:
- **Public Key (e, n)**: untuk enkripsi
- **Private Key (d, n)**: untuk dekripsi

**Key Generation:**
1. Pilih dua bilangan prima: `p` dan `q`
2. Hitung:
   - `n = p * q`
   - `phi = (p-1) * (q-1)`
3. Pilih `e` sehingga `gcd(e, phi) = 1`
4. Hitung `d` sebagai invers modulo:
   - `d ≡ e^-1 (mod phi)`

**Enkripsi:**
- `c = m^e mod n`

**Dekripsi:**
- `m = c^d mod n`

Pada demo ini, plaintext diubah menjadi **bytes UTF-8** lalu dienkripsi **per byte** (byte → integer 0..255).

---

## 2) Isi File & Struktur Proyek

Struktur minimal:

- `rsa_from_scratch.py` : program utama RSA from scratch
- `README.md` : instruksi lengkap menjalankan program

---

## 3) Requirements (Persyaratan)

### A. Python
- Python **3.8+** (disarankan)

Cek versi:
```bash
python3 --version
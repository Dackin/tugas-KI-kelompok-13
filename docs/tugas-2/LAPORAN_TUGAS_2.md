# Laporan Tugas 2 — Berbagi Data Privat pada Secure RT

**Mata kuliah:** Keamanan Informasi
**Kelompok:** 13
**Repository:** https://github.com/Dackin/tugas-KI-kelompok-13
**Branch:** `tugas_2`
**Basis Tugas 1:** `4a375fb` · **Commit fitur:** `a8eb8d2` · **Commit cache:** `f65716b`

> Target cetak: maksimal 2 halaman A4. Gunakan tabel apa adanya agar ringkas.

## 1. Mengapa berbagi data dibutuhkan

Secure RT adalah layanan administrasi RT tempat warga mengajukan surat dan
mengunggah dokumen identitas seperti KK, KTP, atau surat pendukung. Pada
praktiknya, dokumen yang dibutuhkan sering dimiliki warga lain: seorang anak
memerlukan KK orang tua untuk pendaftaran sekolah, penyewa memerlukan dokumen
pemilik rumah untuk surat domisili, atau satu keluarga perlu memakai dokumen
anggota keluarga lain untuk pengajuan bantuan.

Tanpa fitur berbagi, pemilik harus mengunggah ulang dokumen ke tiket pemohon.
Cara itu menduplikasi dokumen, menghilangkan kendali pemilik, dan tidak memiliki
batas waktu atau mekanisme pencabutan. Fitur berbagi memberi pemilik kontrol
granular: ia memilih dokumen, menentukan masa berlaku dan batas unduhan, lalu
dapat mencabut akses. Pemohon tidak pernah menerima akun, tiket, master key, atau
akses ke dokumen lain milik pemilik.

## 2. Desain dan justifikasi

### 2.1 Permintaan tanpa memilih dokumen

Pemohon mengirim username pemilik dan keperluan; pemilik yang memilih dokumen.
Ini mencegah pemohon menebak atau memaksa dokumen tertentu, serta menghindari
kebocoran daftar dokumen. Pesan untuk username tidak valid dibuat seragam agar
daftar warga tidak dapat dienumerasi. Konsekuensinya, satu permintaan mewakili
satu dokumen; kebutuhan multi-dokumen dapat dibuat sebagai beberapa grant.

### 2.2 Kunci simetris per share

Setiap persetujuan membangkitkan `K` acak 32 byte. `K` hanya berlaku untuk satu
grant. Jika satu `K` bocor, grant lain tetap aman; pencabutan satu grant tidak
memengaruhi grant lain. Pemilik tidak pernah membagikan master key atau kunci
file asli.

### 2.3 Distribusi `K` dengan RSA-OAEP

`K` dibungkus dengan public key RSA pemohon memakai RSA-OAEP-SHA256 (3072 bit).
Package dikirim melalui WhatsApp/email; kanal tersebut boleh tidak tepercaya
karena hanya private key pemohon yang dapat membukanya. Private key dibuat
dengan passphrase, diunduh sekali, dan tidak disimpan server. Fingerprint
SHA-256 public key ditampilkan dan wajib dikonfirmasi pemilik lewat jalur lain
untuk mengurangi risiko public key substitution.

### 2.4 Salinan dokumen dengan AES-256-GCM

Pemilik tidak memberikan akses ke file asli. Server mendekripsi file asli dengan
master key, lalu membuat salinan yang dienkripsi dengan `K` memakai
AES-256-GCM. AAD mengikat `share_uid`, ID pemilik, ID pemohon, dan ID dokumen.
Akibatnya ciphertext tidak dapat dipindah ke grant, pemohon, atau dokumen lain;
perubahan metadata dan tag juga ditolak.

### 2.5 Penyimpanan `K` di server

`K` disimpan hanya dalam bentuk terbungkus: AES-GCM dengan KEK 32 byte turunan
HKDF-SHA256 dari master key, memakai salt/info khusus dan `share_uid` sebagai
AAD. Plaintext `K` tidak masuk database, log, audit, atau template. Penyimpanan
terbungkus dipilih agar pemilik dapat membuat ulang package saat pemohon
merotasi public key.

### 2.6 Expiry, batas unduhan, pencabutan, dan audit

Grant memiliki masa berlaku 1/3/7 hari dan batas 1/2/3/5 unduhan. Sebelum
dekripsi, server memeriksa status, expiry, dan counter. Setelah batas tercapai
atau pemilik mencabut, salinan dan material kunci dihapus. Lima percobaan kunci
salah membuat grant terkunci dan salinan dihapus. Semua aksi penting dicatat di
`audit_logs`. Response modul berbagi memakai `Cache-Control: no-store` agar
halaman paket, fingerprint, dan file hasil dekripsi tidak tersimpan di cache
browser.

### 2.7 Dekripsi di server dan trust model

Pemohon menempelkan `K` ke form; server mendekripsi salinan dan mengirim file.
Desain ini dipilih karena server sudah menyimpan dokumen asli dan tugas meminta
`K` disimpan di sistem. Konsekuensinya, ini **bukan end-to-end encryption**:
server dipercaya dan secara teoritis dapat membaca `K`. Alternatif yang lebih
kuat adalah dekripsi di browser dengan WebCrypto, tetapi menambah kompleksitas
dan mengubah model penyimpanan kunci.

## 3. Analisis desain

Analisis difokuskan pada kegagalan yang paling mungkin terjadi saat data
dibagikan antar-warga: salah penerima, kebocoran package, penyalahgunaan ID,
kompromi akun/perangkat, dan penyalahgunaan setelah akses diberikan. Fokus ini
tepat karena objek yang dibagikan adalah dokumen identitas, melibatkan beberapa
pengguna dengan hak berbeda, dan sebagian kanal distribusi berada di luar
aplikasi.

| Skenario gagal | Kontrol | Sisa risiko |
|---|---|---|
| Package bocor di WhatsApp/email | RSA-OAEP; hanya private key pemohon dapat membuka | Private key/passphrase pemohon bocor |
| Kunci privat hilang | Rotasi keypair; package dibuat ulang | Share lama tidak dapat dibuka |
| Kunci privat dicuri | Package lama tetap dapat dibuka penyerang | Reissue memakai `K` sama; perlu revoke + `K` baru |
| Pihak ketiga menebak request ID | Query discope ke `current_user`; pihak ketiga 404 | Tidak ada kebocoran keberadaan request |
| Pemohon memilih dokumen orang lain | Hanya pemilik yang memilih; `_owned_document` memeriksa tiket | Pemilik dapat salah memilih dokumen |
| Public key ditukar | Fingerprint ditampilkan dan dikonfirmasi | Checkbox bergantung pada ketelitian manusia |
| Ciphertext/metadata diubah | AES-GCM + AAD; tag diverifikasi sebelum plaintext | — |
| File ditukar antar grant | AAD memuat `share_uid`, pemilik, pemohon, dokumen | — |
| Path traversal | Nama file wajib `share-*.bin` dan resolved path di storage root | — |
| File sudah diunduh lalu disebar | Batas unduhan dan audit | Aplikasi tidak dapat menarik salinan yang sudah keluar |
| Grant kedaluwarsa tidak diakses | Pemeriksaan expiry saat akses | Cleanup terjadwal belum ada; ciphertext dapat tertinggal |
| Spam permintaan | Duplikat pending diabaikan | Belum ada rate limit |
| Server/DB bocor | File dan `K` terenkripsi; `K` terbungkus master key | Jika master key ikut bocor, semua data terbuka |
| Metadata kebijakan diubah di DB | Status/expiry/limit diperiksa server | Field kebijakan tidak ikut AAD; DB attacker dapat mengubah kebijakan |

Kesimpulan analisis: desain kuat untuk kerahasiaan dokumen dan otorisasi
antar-warga selama server dipercaya. Kelemahan utama bukan pada AES/RSA, tetapi
pada lifecycle: cleanup grant kedaluwarsa, pencabutan setelah file keluar, dan
rotasi kunci yang benar-benar membatalkan package lama. Batasan ini dicatat
secara eksplisit agar tidak menimbulkan rasa aman yang berlebihan.

## 4. Kesimpulan dan bukti

Fitur memenuhi kebutuhan berbagi data privat: permintaan akses, kunci simetris
per-share, distribusi `K` dengan enkripsi asimetris di luar aplikasi,
penyimpanan `K` terbungkus, serta pencabutan dan audit. Pengujian otomatis
terakhir: **166 passed** (termasuk round-trip, tamper, IDOR, expiry, batas
unduhan, revoke, rotasi kunci, path traversal, dan cache control). Pengujian
gambar (PNG/JPEG) pada alur berbagi masih perlu ditambahkan sebagai bukti
tambahan untuk persyaratan “gambar dan dokumen”.

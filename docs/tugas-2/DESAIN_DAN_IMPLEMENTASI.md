# Tugas 2 — Desain dan Implementasi Berbagi Data Privat

Dokumen ini khusus membahas delta Tugas 2 pada branch `tugas_2` terhadap `main`
(`4a375fb`). Dokumen Tugas 1 tidak diubah agar riwayat dan laporan lama tetap
terpisah.

| Item | Nilai |
|---|---|
| Basis Tugas 1 | `4a375fb` |
| Commit fitur berbagi | `a8eb8d2` |
| Commit cache control | `f65716b` |
| Branch pengembangan | `tugas_2` |
| Status tes terakhir | `166 passed` |

## 1. Ruang lingkup

Fitur baru memungkinkan warga meminta akses ke dokumen privat warga lain,
kemudian pemilik memilih dokumen, membangkitkan kunci simetris per-share, dan
mengirim kunci tersebut ke pemohon melalui kanal di luar aplikasi (WhatsApp,
email, atau tatap muka). Pemilik tidak mengirim `K` dalam bentuk plaintext;
`K` dibungkus dengan public key RSA pemohon. Pemohon kemudian mengirim `K`
kembali ke server melalui form akses untuk mendekripsi salinan, sehingga
koneksi aplikasi wajib memakai HTTPS.

Yang dibagikan adalah **salinan terenkripsi** dari dokumen asli, bukan akses ke
akun, tiket, atau master key pemilik.

## 2. Model data baru

| Tabel | Fungsi | Catatan keamanan |
|---|---|---|
| `user_keys` | Public key RSA aktif milik warga | Private key tidak disimpan di server; fingerprint SHA-256 disimpan untuk verifikasi |
| `share_requests` | Permintaan akses dari pemohon ke pemilik | `purpose` dienkripsi dengan `EncryptedText`; status dan waktu untuk lifecycle |
| `share_grants` | Salinan dokumen terenkripsi + material kunci per share | `wrapped_key_at_rest` hanya bentuk terbungkus; `key_package_b64` adalah RSA-OAEP ciphertext |

Relasi utama:

```text
User 1---N ShareRequest (requester)
User 1---N ShareRequest (owner)
ShareRequest 1---1 ShareGrant
Document 1---N ShareGrant
User 1---N UserKey
```

## 3. Alur end-to-end

```mermaid
sequenceDiagram
    participant A as Pemohon A
    participant App as Secure RT
    participant B as Pemilik B
    participant Out as WhatsApp/Email

    A->>App: POST /berbagi/minta (username B, keperluan)
    App->>B: ShareRequest pending
    B->>App: POST /berbagi/{id}/setujui (dokumen, expiry, batas unduh)
    App->>App: dekripsi dokumen asli dengan master key
    App->>App: K = 32 byte acak; enkripsi salinan dengan K + AAD
    App->>App: bungkus K dengan public key RSA A
    App-->>B: key package RSA-OAEP
    B->>Out: kirim key package
    Out-->>A: key package
    A->>A: unwrap_key.py + private key + passphrase -> K
    A->>App: POST /berbagi/{id}/akses (K)
    App->>App: cek expiry dan batas unduh; dekripsi salinan dengan K
    App-->>A: file asli
```

Langkah rinci:

1. Pemohon mengirim username pemilik dan keperluan. Jika username tidak valid,
   aplikasi tetap memberi pesan seragam agar daftar warga tidak bisa
   dienumerasi.
2. Pemilik melihat permintaan di inbox, meninjau fingerprint public key pemohon,
   memilih satu dokumen miliknya, menentukan masa berlaku dan batas unduhan.
3. Aplikasi mendekripsi dokumen asli menggunakan master key server, membuat
   kunci simetris `K` baru, lalu mengenkripsi salinan dengan AES-256-GCM.
4. `K` dibungkus dua kali:
   - untuk pemohon: RSA-OAEP-SHA256 dengan public key pemohon;
   - untuk server: AES-GCM dengan KEK turunan HKDF dari master key.
5. Pemilik menyalin key package dan mengirimnya lewat kanal luar aplikasi.
6. Pemohon membuka package secara lokal memakai private key dan passphrase.
   Private key dan passphrase tidak dikirim ke server.
7. Pemohon menempelkan `K` pada form akses. Server memeriksa status, expiry, dan
   batas unduhan, lalu mendekripsi salinan dan mengirim file asli.
8. Akses berhasil, gagal, kedaluwarsa, dan pencabutan dicatat di `audit_logs`.

## 4. Kriptografi

### 4.1 Kunci simetris per share

`new_share_key()` menghasilkan 32 byte acak dari `os.urandom`. Setiap grant
memiliki `K` sendiri. Konsekuensinya:

- kebocoran satu `K` tidak membuka grant lain;
- pencabutan satu grant tidak memengaruhi grant lain;
- pemohon tidak pernah menerima master key atau kunci file asli.

### 4.2 Distribusi `K` dengan RSA-OAEP

`wrap_for_recipient()` memakai RSA-OAEP dengan SHA-256 dan MGF1-SHA256. Default
key size adalah 3072 bit. Package hanya dapat dibuka dengan private key pemohon.
Private key dibuat dengan passphrase dan diunduh sekali sebagai PKCS#8
terenkripsi; server tidak menyimpannya.

Fingerprint SHA-256 dari DER SubjectPublicKeyInfo ditampilkan kepada pemilik.
Pemilik wajib mengonfirmasi fingerprint lewat jalur lain sebelum menyetujui.
Kontrol ini mengurangi risiko public key substitution, tetapi tetap bergantung
pada ketelitian manusia.

### 4.3 Salinan dokumen dengan AES-256-GCM

Salinan dienkripsi dengan `aes.encrypt(plaintext, K, aad=...)`. AAD dibentuk
deterministik dari data server:

```json
{
  "version": 1,
  "share_uid": "<uuid hex>",
  "owner_user_id": 2,
  "requester_user_id": 3,
  "document_id": 17
}
```

AAD mengikat ciphertext ke share, pemilik, pemohon, dan dokumen. Menukar file
antar grant, mengubah metadata, atau memakai AAD grant lain akan gagal
autentikasi. Metadata AES (nonce dan tag) juga diautentikasi.

### 4.4 `K` saat istirahat

`wrap_at_rest()` menurunkan KEK 32 byte dengan HKDF-SHA256 dari master key,
memakai salt dan info khusus share. `K` dienkripsi dengan AES-GCM dan
`share_uid` sebagai AAD. Yang masuk database hanya:

- `wrapped_key_at_rest` (nonce + ciphertext + tag);
- `key_package_b64` (RSA-OAEP ciphertext).

Plaintext `K` tidak ditulis ke database, log, audit, atau template. Penyimpanan
terbungkus ini diperlukan agar pemilik dapat membuat ulang package setelah
pemohon merotasi public key.

### 4.5 Domain separation

| Kebutuhan | Kunci |
|---|---|
| Enkripsi file asli | Master key 32 byte langsung |
| Kolom database | HKDF-SHA256, salt `secure-rt/db-field/v1` |
| KEK share | HKDF-SHA256, salt `secure-rt/share-kek/v1` |
| Salinan share | `K` acak per share |
| Package pemohon | RSA-OAEP public key pemohon |

## 5. Otorisasi dan lifecycle

Semua route berbagi memakai `role_required("warga")`; admin tidak dapat memakai
fitur ini karena admin bukan pemilik data dalam model berbagi dan sudah memiliki
akses administratif ke tiket.

| Aksi | Pemeriksaan |
|---|---|
| Minta akses | Target harus warga aktif, bukan diri sendiri; duplikat pending diabaikan |
| Setujui/tolak | Request harus milik pemilik yang login dan masih `pending` |
| Pilih dokumen | Dokumen harus terhubung ke tiket milik pemilik (`_owned_document`) |
| Unduh salinan | Request harus milik pemohon yang login, status `approved` |
| Lihat package/cabut | Hanya pemilik request |
| Akses pihak ketiga | `404`, bukan `403`, agar keberadaan request tidak bocor |

Status request: `pending -> approved -> expired/revoked`, atau
`pending -> rejected`. Batas unduhan dan expiry diperiksa sebelum dekripsi.
Setelah batas tercapai atau masa berlaku habis, salinan dan material kunci
dihapus.

## 6. Route baru

| Method | Path | Akses |
|---|---|---|
| GET/POST | `/berbagi/kunci` | Warga; membuat/melihat public key |
| GET/POST | `/berbagi/minta` | Warga; membuat permintaan |
| GET | `/berbagi/saya` | Warga; daftar permintaan keluar |
| POST | `/berbagi/<id>/akses` | Pemohon; unduh dengan `K` |
| GET | `/berbagi/masuk` | Pemilik; daftar permintaan masuk |
| GET/POST | `/berbagi/<id>/setujui` | Pemilik; setujui dan pilih dokumen |
| GET | `/berbagi/<id>/paket` | Pemilik; lihat key package |
| POST | `/berbagi/<id>/paket-ulang` | Pemilik; bungkus ulang untuk key baru |
| POST | `/berbagi/<id>/tolak` | Pemilik; tolak |
| POST | `/berbagi/<id>/cabut` | Pemilik; cabut dan hapus salinan |

## 7. Kontrol keamanan

- **IDOR**: query selalu memakai `current_user.id`; pemohon tidak dapat memilih
  dokumen, hanya pemilik yang memilih.
- **Path traversal**: nama file share wajib satu komponen, berekstensi `.bin`,
  berawalan `share-`, dan resolved path harus berada di storage root.
- **Integritas**: ciphertext, metadata, dan AAD diverifikasi sebelum plaintext
  dikembalikan.
- **Error seragam**: kunci salah, Base64 rusak, metadata rusak, dan ciphertext
  berubah menghasilkan `400` yang sama.
- **Brute force**: maksimal 5 percobaan kunci salah per grant; setelah itu grant
  dicabut dan salinan dihapus.
- **CSRF**: semua POST memakai `CSRFProtect`.
- **Audit**: permintaan, persetujuan, akses berhasil/gagal, paket ulang, dan
  pencabutan dicatat.
- **Browser caching**: semua response blueprint berbagi memakai
  `Cache-Control: no-store`, `Pragma: no-cache`, dan `Expires: 0`.
- **Tidak ada plaintext K**: hanya bentuk terbungkus yang disimpan; private key
  tidak disimpan.

## 8. Pengujian

Perintah:

```bash
.venv/bin/python -m pytest -q
```

Hasil aktual terakhir: **166 passed, 1 warning**.

Cakupan utama:

| Area | Contoh uji |
|---|---|
| RSA wrap | round-trip, randomized, wrong private key, wrong passphrase, tamper |
| At-rest wrap | round-trip, wrong `share_uid`, wrong master key, tamper |
| Share copy | payload kosong/biner/besar, wrong key, wrong AAD, tamper, path traversal |
| Otorisasi | pihak ketiga 404, admin 403, pemohon tidak bisa menyetujui, IDOR |
| Lifecycle | expiry, download limit, revoke, lock setelah 5 gagal |
| Integritas | tamper ciphertext, metadata, swap ciphertext antar grant |
| Kripto UI | key package tidak berguna tanpa private key pemohon |
| Cache control | halaman dan unduhan berbagi memakai `no-store` |

## 9. Batasan yang masih terbuka

1. **Server adalah trusted party.** Server memegang master key, dapat membuka
   `wrapped_key_at_rest`, dan menerima `K` saat pemohon mengunduh. Ini bukan
   end-to-end encryption. Desain memilih server-side decryption karena server
   sudah menyimpan dokumen asli dan tugas meminta `K` disimpan di sistem.
2. **Private key dibuat di server** saat endpoint kunci dipanggil, lalu dikirim
   sebagai unduhan. Server tidak menyimpannya, tetapi operator harus memastikan
   body request tidak dicatat oleh reverse proxy/log.
3. **Pembersihan grant kedaluwarsa masih lazy.** Expiry baru diperiksa saat
   `access()` dipanggil. Grant yang tidak pernah diakses dapat menyisakan
   ciphertext sampai ada cleanup terjadwal.
4. **Reissue package memakai `K` yang sama.** Jika private key lama bocor,
   membuat ulang package tidak membatalkan package lama; pemilik harus mencabut
   grant dan membagikan ulang dengan `K` baru.
5. **Batas unduhan hanya berlaku di aplikasi.** Setelah file diunduh, pemohon
   dapat menyebarkannya; aplikasi tidak dapat menarik salinan yang sudah keluar.
6. **Belum ada rate limit** untuk spam permintaan atau pembuatan kunci.
7. **Satu request = satu dokumen.** Untuk beberapa dokumen, pemilik membuat
   beberapa grant atau fitur multi-dokumen perlu ditambahkan.
8. **Unduhan lampiran tiket/admin belum memakai `no-store`**; cache control baru
   diterapkan pada modul berbagi.
9. **Belum ada key versioning/rotasi master key.** Mengganti master key tanpa
   re-enkripsi membuat data lama tidak terbaca.

## 10. Cara demo

```bash
# 1. Siapkan environment dan master key seperti docs/SETUP.md
cp .env.example .env

# 2. Jalankan aplikasi
python run.py

# 3. Login sebagai dua warga (gunakan data dummy)
#    A: /berbagi/kunci -> buat keypair, unduh private key
#    A: /berbagi/minta -> minta akses ke B
#    B: /berbagi/masuk -> setujui, pilih dokumen, salin package
#    B: kirim package ke A lewat WhatsApp/email
#    A: python scripts/unwrap_key.py --private-key kunci_privat_A.pem
#    A: /berbagi/saya -> tempel K -> unduh
```

## 11. Peta file delta Tugas 2

| File | Peran |
|---|---|
| `app/crypto/sharing.py` | RSA-OAEP, at-rest wrap, share copy AES-GCM, AAD |
| `app/sharing/routes.py` | Route, otorisasi, lifecycle, audit, cache control |
| `app/models.py` | `UserKey`, `ShareRequest`, `ShareGrant` |
| `app/templates/sharing/` | UI kunci, permintaan, inbox, approval, package, akses |
| `scripts/unwrap_key.py` | Alat lokal pemohon untuk membuka package |
| `tests/test_sharing_crypto.py` | Uji primitive dan tamper |
| `tests/test_sharing.py` | Uji route, otorisasi, lifecycle, cache |
| `app/__init__.py` | Registrasi blueprint `sharing` |
| `app/templates/base.html` | Menu “Berbagi Data” |

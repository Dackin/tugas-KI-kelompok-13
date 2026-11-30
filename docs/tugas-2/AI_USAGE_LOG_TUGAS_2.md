# Lampiran Tugas 2 — Log Penggunaan Asisten AI

**Mata kuliah:** Keamanan Informasi
**Kelompok:** 13
**Repository:** https://github.com/Dackin/tugas-KI-kelompok-13
**Branch:** `tugas_2`
**Basis Tugas 1:** `4a375fb`
**Commit yang dirujuk:** `a8eb8d2` (fitur berbagi), `f65716b` (cache control)

| Identitas | |
|---|---|
| Nama | __________________________ |
| NRP | __________________________ |
| Peran dalam kelompok | __________________________ |
| Tanggal sesi | __________________________ |

> **Sifat dokumen.** Ini adalah rekonstruksi terstruktur dari sesi kerja bersama
> asisten AI, bukan ekspor verbatim dari penyedia model. Kutipan permintaan
> pengguna ditulis apa adanya; tindakan AI diringkas. Isi laporan dan keputusan
> akhir tetap harus diverifikasi manusia.
>
> **Tautan percakapan AI:** `[ISI TAUTAN PERCAKAPAN DI SINI]`
>
> **Tangkapan layar:** `[LAMPIRKAN SCREENSHOT PERCAKAPAN, HASIL TES, DAN UI]`

## 1. Ringkasan sesi

Sesi ini berfokus pada review dan revisi Tugas 2, yaitu fitur berbagi data privat
antar-warga pada aplikasi Secure RT. Pekerjaan yang dilakukan:

- membaca delta Tugas 2 terhadap `main`;
- menjalankan seluruh suite tes;
- menilai kepatuhan terhadap deskripsi tugas;
- mengidentifikasi celah desain, pengumpulan, dan keamanan;
- menerapkan cache control pada response modul berbagi;
- menyusun dokumen desain, laporan, dan log AI Tugas 2 yang terpisah dari
  dokumen Tugas 1.

**Status verifikasi terakhir:** `166 passed, 1 warning`.

## 2. Peran manusia dan AI

| Aspek | Manusia | AI |
|---|---|---|
| Keputusan merge/branch | Ya | Menyarankan urutan; tidak melakukan push/merge tanpa instruksi |
| Revisi kode | Ya, menentukan prioritas | Menulis perubahan cache control dan tes |
| Verifikasi | Ya, menjalankan/menyetujui hasil | Menjalankan tes otomatis dan membaca output |
| Laporan dan dokumentasi | Ya, meninjau dan menandatangani | Menyusun draf berdasarkan kode dan hasil tes |
| Tautan/screenshot percakapan | Ya | Tidak dapat mengakses akun atau mengambil screenshot |
| Keputusan akhir | Ya | Memberi rekomendasi dan konsekuensi |

## 3. Log kronologis

| No | Permintaan pengguna (ringkas) | Tindakan AI | Bukti/keluaran |
|---|---|---|---|
| 1 | “Review repo ini yang sudah di-update dengan tugas lanjutan” beserta deskripsi Tugas 2 | Membaca `app/crypto/sharing.py`, `app/sharing/routes.py`, model, template, tes, dokumen; menjalankan suite | `165 passed`; ditemukan branch `tugas_2` belum masuk `main`, laporan/AI log belum ada |
| 2 | “Merge nanti, develop full di `tugas_2`; revisi dulu baru laporan; sekarang kerjakan cache control; rotasi kunci masih bingung” | Menunda merge/laporan; menerapkan `no-store` pada seluruh response blueprint berbagi; menambah tes regresi | `166 passed`; commit `f65716b` |
| 3 | “Rotasi kunci nanti dulu; bantu buat Docs, AI log terpisah, dan laporan baru yang terpisah dari Tugas 2” | Menyusun `DESAIN_DAN_IMPLEMENTASI.md`, `LAPORAN_TUGAS_2.md`, dan log ini | Dokumen di `docs/tugas-2/` |

## 4. Keputusan teknis yang diambil

1. **Cache control di level blueprint.** `@sharing_bp.after_request` menetapkan
   `Cache-Control: no-store`, `Pragma: no-cache`, dan `Expires: 0` untuk semua
   response modul berbagi. Ini lebih aman daripada mengandalkan
   `send_file(max_age=0)` yang hanya menghasilkan `no-cache`.
2. **Tes regresi eksplisit.** Tes memeriksa halaman kunci, permintaan, inbox,
   persetujuan, paket kunci, dan unduhan hasil dekripsi.
3. **Dokumentasi terpisah.** Artefak Tugas 2 ditempatkan di `docs/tugas-2/` agar
   dokumen dan laporan Tugas 1 tidak berubah.
4. **Tidak mengubah desain kripto inti.** RSA-OAEP, AES-GCM, AAD, dan at-rest
   wrap dipertahankan; isu rotasi kunci dicatat sebagai batasan, bukan diubah
   pada sesi ini.

## 5. Bukti verifikasi

```text
$ .venv/bin/python -m pytest tests/test_sharing.py -q
37 passed

$ .venv/bin/python -m pytest -q
166 passed, 1 warning
```

Commit yang dibuat:

```text
f65716b security(sharing): disable caching for share pages and downloads
```

Perubahan:

- `app/sharing/routes.py` — hook `after_request` untuk header cache;
- `tests/test_sharing.py` — tes `test_sharing_responses_disable_browser_caching`.

## 6. Hal yang tidak dilakukan AI

- Tidak melakukan merge ke `main`, push, amend, rebase, atau reset.
- Tidak mengisi tautan percakapan atau screenshot.
- Tidak mengisi nama, NRP, atau tanda tangan.
- Tidak mengarang hasil benchmark atau hasil tes di luar output yang dijalankan.
- Tidak mengganti data dummy dengan data pribadi.

## 7. Catatan verifikasi manusia

Sebelum dikumpulkan:

1. Isi tautan percakapan AI yang sebenarnya.
2. Lampirkan screenshot percakapan, hasil `pytest`, dan halaman UI berbagi
   (paket kunci, setujui, akses saya).
3. Baca ulang laporan; pastikan setiap klaim sesuai kode dan hasil tes.
4. Isi identitas dan tanda tangan.
5. Pastikan tidak ada `.env`, kunci, database, atau `private_storage/` yang ikut
   ter-commit.

## 8. Pernyataan

Saya menyatakan bahwa log ini disusun berdasarkan sesi kerja yang benar-benar
dilakukan, dan bahwa kode yang dihasilkan telah diverifikasi sebagaimana bukti
pada Bagian 5.

| | |
|---|---|
| Tanggal | __________________________ |
| Nama | __________________________ |
| Tanda tangan | __________________________ |

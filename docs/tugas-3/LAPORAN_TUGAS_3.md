# Tanda Tangan Digital PDF di Secure RT

**Tugas 3 Keamanan Informasi · Kelompok 13**

## Skenario dan alur pengguna

Warga mengunggah surat pernyataan domisili sebagai lampiran tiket administrasi RT. Ia menandatangani dokumen yang sudah ditinjau agar pengurus dapat memeriksa apakah salinan yang diterima masih sama dan sertifikatnya terdaftar pada akun penandatangan. Jika warga lain meminta dokumen itu, pemilik dapat memilih versi bertanda tangan saat menyetujui permintaan Tugas 2. Penerima bisa mengunduh salinan dan memverifikasi PDF tersebut tanpa memperoleh akses ke tiket pemilik.

## Keputusan desain

**Kunci khusus tanda tangan.** Masing-masing warga memakai pasangan RSA 3072 bit tersendiri. Pembuatan dan rotasi kunci tanda tangan terpisah dari kunci RSA-OAEP untuk berbagi dokumen. Database menyimpan sertifikat publik X.509, fingerprint SHA-256, dan versi. Private key diunduh sekali sebagai PKCS#8 terenkripsi dengan passphrase pengguna. Pengguna memasukkan PEM dan passphrase hanya saat akan menandatangani. Server memprosesnya dalam memori dan dipercaya selama operasi itu. Versi publik lama tetap tersedia untuk verifikasi dokumen terdahulu.

**Format yang dapat diperiksa kembali.** Aplikasi menulis satu field tanda tangan dalam revisi tambahan PDF. `/ByteRange` mendeskripsikan semua byte file kecuali slot `/Contents`. Aplikasi menghitung SHA-256 dari rentang tersebut, mengikatnya ke atribut CMS, lalu menghitung RSA PKCS#1 v1.5 atas atribut DER. CMS dan sertifikat disematkan sebagai `/adbe.pkcs7.detached`. Library menangani struktur PDF, ASN.1, pembangkitan kunci, dan operasi bilangan RSA dengan blinding. Pembentukan padding tanda tangan, rakitan CMS, pemilihan rentang, dan keputusan verifikasi dilakukan kode tim. [ISO 32000-2 §12.8](https://pdf-issues.pdfa.org/32000-2-2020/clause12.html#128-digital-signatures) · [RFC 5652 §5](https://www.rfc-editor.org/rfc/rfc5652.html#section-5) · [RFC 8017 §8–9](https://www.rfc-editor.org/rfc/rfc8017.html#section-8.2)

**Versi asli dan versi bertanda tangan.** Keduanya dapat diunduh dan disimpan sebagai ciphertext AES-256-GCM. Data versi bertanda tangan menunjuk dokumen asal, sertifikat, serta SHA-256 hasil final. Pengurus dan warga pemilik bisa memverifikasi lampiran melalui akses tiket yang sudah ada. Tugas 2 membagikan byte versi yang dipilih saat persetujuan, sehingga salinan lama tetap merujuk ke versi awalnya.

<!-- pagebreak -->

## Analisis dan pengujian

Analisis berfokus pada pemalsuan identitas, perubahan isi, dan keutuhan dokumen saat dibagikan. Empat belas tes fitur dengan PDF dan akun dummy lulus. Regresi di Windows mencatat 179 tes lulus dengan satu tes lama khusus izin POSIX dilewati.

| Risiko | Cara menguji dan hasil |
| --- | --- |
| Orang lain mencoba menandatangani lampiran warga | Warga lain dan pengurus ditolak. Passphrase salah dan PEM yang public key-nya tidak cocok juga ditolak. Pengurus yang berwenang tetap bisa memverifikasi. |
| Isi atau tanda tangan diubah setelah penandatanganan | Perubahan pada byte PDF, signature RSA, `ByteRange`, dan penambahan revisi ditolak. Aplikasi memeriksa bahwa rentang meliputi seluruh file selain slot CMS pada objek tanda tangan yang dirujuk. |
| Nama penandatangan disalin atau kunci dirotasi | PDF dengan sertifikat asing yang lolos pemeriksaan matematis mendapat status **penandatangan belum dikenal**. Identitas akun diberikan setelah fingerprint cocok. Versi publik lama tetap dapat memverifikasi dokumen setelah rotasi. |
| Tanda tangan rusak saat PDF dibagikan | Pemohon membuka paket Tugas 2 lalu mengunduh. Byte hasil unduhan identik dengan PDF yang dipilih pemilik dan lolos verifikasi ulang. Akses langsung ke tiket ditolak. |

**Pemeriksaan independen.** OpenSSL memverifikasi CMS. PyHanko 0.38.2 membaca PDF utuh, menandai tanda tangan `INTACT:TRUSTED` saat sertifikat dummy dipercaya secara eksplisit, dan mendeteksi PDF yang diubah sebagai `INVALID`. Sertifikat *self-signed* yang belum dipercaya menghasilkan `INTACT:UNTRUSTED`. Fingerprint perlu dikonfirmasi lewat kanal tepercaya sebelum pemeriksa eksternal mempercayai sertifikatnya. [Verifikasi PDF dengan PyHanko](https://docs.pyhanko.eu/en/stable/api-docs/pyhanko.sign.validation.html) · [Validasi di Acrobat](https://helpx.adobe.com/acrobat/desktop/e-sign-documents/manage-digital-signatures/validate-digital-sign.html)

**Batas desain.** Verifikator Secure RT mendukung profil satu tanda tangan yang dihasilkan aplikasi. Revisi setelah tanda tangan ditolak untuk menjaga interpretasi “file saat ini masih utuh”. Sistem tidak menyediakan timestamp dari pihak tepercaya atau penerbit sertifikat eksternal. Jika private key atau server saat penandatanganan dikuasai orang lain, pemeriksaan kriptografi sendiri tidak dapat membedakan tindakan penandatangan yang sah dari penyalahgunaan kunci. Gunakan HTTPS dan cegah pencatatan body permintaan pada server dan proxy.

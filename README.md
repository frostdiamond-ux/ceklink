# CekLink

Pemeriksa rantai redirect HTTP/HTTPS untuk Vercel.

## Deploy
1. Upload isi folder ini ke repository GitHub.
2. Import repository di Vercel.
3. Framework preset: Other; Root Directory: `.`.
4. Deploy. Endpoint API tersedia di `/api/cek?url=...`.

## Batasan
- Maksimal 15 redirect dan 6 detik timeout per permintaan HTTP.
- Hanya memeriksa redirect HTTP 3xx dengan header `Location`.
- Tidak menjalankan JavaScript, tidak menyimpan cookie, dan tidak melewati CAPTCHA, login, paywall, atau verifikasi langganan/sub4sub.
- Beberapa layanan dapat menolak permintaan otomatis atau memerlukan interaksi pengguna.
- Validasi alamat IP publik dilakukan sebelum koneksi dan koneksi memakai IP hasil validasi untuk mengurangi risiko SSRF/DNS rebinding.

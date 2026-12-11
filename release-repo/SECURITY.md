# Kebijakan Keamanan

## Melaporkan kerentanan

Jangan membuka Issue publik untuk kerentanan keamanan. Hubungi pemelihara secara privat lewat
[GitHub Security Advisories](https://github.com/ilhamrizanto/hibuagate-releases/security/advisories/new).

## Cara HibuaGate menangani data sensitif

- Username, kata sandi, dan rahasia OTP disimpan terenkripsi dengan Windows DPAPI, terikat pada akun Windows pengguna.
- Cookie dan token sesi tidak ditulis ke disk dan tidak dikirim lewat argumen baris perintah. Keduanya diteruskan ke proses VPN lewat stdin.
- Log aktivitas disanitasi: cookie, token, kata sandi, dan URI OTP disamarkan sebelum disimpan.
- Aplikasi meminta hak Administrator hanya untuk membuat adapter jaringan, rute, dan aturan DNS.

## Memverifikasi installer

Bandingkan SHA-256 file `.msi` dengan nilai di catatan rilis. Unduh hanya dari halaman Releases repositori ini.

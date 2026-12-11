<p align="center">
  <img src="assets/logo.png" alt="HibuaGate" width="112" height="112">
</p>

<h1 align="center">HibuaGate</h1>

<p align="center">
  Klien VPN ringan untuk Windows 10/11 yang hidup di system tray.<br>
  Satu installer, tanpa aplikasi VPN tambahan.
</p>

<p align="center">
  <a href="https://github.com/ilhamrizanto/hibuagate-releases/releases/latest"><b>Unduh rilis terbaru</b></a>
  &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
  &nbsp;·&nbsp;
  <a href="SECURITY.md">Keamanan</a>
</p>

---

## Fitur

- **Tray-only.** Seluruh kendali ada di panel kecil di system tray. Tidak ada jendela utama.
- **Fortinet SSL-VPN dan Palo Alto GlobalProtect** dalam satu aplikasi, termasuk login SSO (SAML), Passkey, dan OTP.
- **Standalone.** Mesin koneksi (OpenConnect), driver Wintun, dan skrip jaringan sudah dibundel di dalam installer.
- **Split-tunnel bypass.** Domain, wildcard, dan subnet tertentu tetap lewat jaringan lokal.
- **Split-DNS otomatis** (Windows NRPT) dan pemulihan rute/DNS yang bersih saat terputus atau aplikasi crash.
- **Sambung ulang otomatis** saat tunnel putus tidak sengaja, dan opsi sambung otomatis saat aplikasi dibuka.
- **Ikon tray berwarna sesuai status.** Abu-abu saat terputus, berdenyut saat menghubungkan, oranye saat terhubung.
- **Penyimpanan rahasia terenkripsi** dengan Windows DPAPI. Tidak ada kata sandi atau token dalam teks biasa di disk maupun log.
- **Pembaruan dari dalam aplikasi.** Pengaturan → Periksa pembaruan → Unduh & Pasang.

## Persyaratan

| Item | Keterangan |
| --- | --- |
| Sistem operasi | Windows 10 atau Windows 11, 64-bit |
| Hak akses | Administrator (diminta otomatis lewat UAC) |
| Komponen | WebView2 Runtime (sudah ada di Windows 11 dan Windows 10 terbaru) |
| Ruang disk | Sekitar 40 MB |

## Instalasi

1. Unduh file `HibuaGate_<versi>_x64_en-US.msi` dari halaman [Releases](https://github.com/ilhamrizanto/hibuagate-releases/releases/latest).
2. Jalankan installer lalu ikuti petunjuknya. Pintasan dibuat di Start Menu dan Desktop.
3. Setelah selesai, HibuaGate muncul sebagai ikon di system tray (pojok kanan bawah). Klik ikonnya untuk membuka panel.

> [!NOTE]
> Installer belum memiliki tanda tangan digital, sehingga Windows SmartScreen dapat menampilkan
> *"Windows protected your PC"*. Pilih **More info → Run anyway**. Cocokkan juga SHA-256 file
> dengan nilai yang tertera di catatan rilis.

### Memverifikasi unduhan

```powershell
Get-FileHash .\HibuaGate_<versi>_x64_en-US.msi -Algorithm SHA256
```

Hasilnya harus sama dengan nilai SHA-256 di halaman rilis.

## Memulai

1. Klik ikon HibuaGate di tray.
2. Pilih profil gateway, lalu tekan **Hubungkan**.
3. Selesaikan login SSO pada jendela yang muncul (username, password, OTP atau Passkey).
4. Ikon tray berubah menjadi oranye saat tunnel aktif.

Pengaturan yang tersedia di panel **Pengaturan**: jalan saat startup, sambung otomatis saat aplikasi dibuka,
sambung ulang otomatis, dan pemeriksaan pembaruan.

## Pembaruan

HibuaGate memeriksa halaman [Releases](https://github.com/ilhamrizanto/hibuagate-releases/releases) ini.
Bila ada versi lebih baru, tombol **Unduh & Pasang Pembaruan** muncul di Pengaturan. VPN diputus dengan bersih sebelum
installer berjalan, dan data profil Anda tetap tersimpan.

## Pemecahan masalah

| Gejala | Penyebab umum | Solusi |
| --- | --- | --- |
| "Berjalan tanpa hak Administrator" | Aplikasi dijalankan tanpa elevasi | Buka lewat pintasan HibuaGate dan setujui prompt UAC |
| Terhubung tetapi situs internal timeout | Kebijakan HIP gateway belum terpenuhi | Pastikan Microsoft Defender dan Windows Firewall aktif, lalu hubungkan ulang |
| Passkey tertutup jendela login | Dialog Windows Security di belakang jendela | Tunggu beberapa detik, dialog diangkat otomatis |
| "Cookie sesi ditolak gateway" | Sesi login kedaluwarsa | Hubungkan ulang dan login SSO kembali |

Log aktivitas yang sudah disanitasi ada di panel **Aktivitas & diagnostik**. Sertakan log tersebut saat melapor masalah.

## Dukungan

Laporkan masalah lewat [Issues](https://github.com/ilhamrizanto/hibuagate-releases/issues).
Jangan menyertakan kata sandi, token, atau cookie dalam laporan.

## Lisensi dan komponen pihak ketiga

Lihat [LICENSE.txt](LICENSE.txt) dan [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

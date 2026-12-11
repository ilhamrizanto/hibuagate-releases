# Komponen pihak ketiga

HibuaGate menyertakan perangkat lunak berikut dalam installer. Masing-masing tunduk pada lisensinya sendiri.

| Komponen | Fungsi | Lisensi | Sumber |
| --- | --- | --- | --- |
| OpenConnect (`openconnect.exe`, `libopenconnect`) | Mesin koneksi VPN | LGPL-2.1 | https://www.infradead.org/openconnect/ |
| GnuTLS, Nettle, GMP, libtasn1, p11-kit, libidn2, libunistring | Kriptografi dan TLS | LGPL-2.1+ / LGPL-3.0+ | https://www.gnutls.org/ |
| libxml2, zlib, liblzma, lz4, libiconv, libintl, libffi, stoken | Pustaka pendukung | MIT / zlib / BSD / LGPL / Public Domain | situs masing-masing proyek |
| vpnc-script-win.js | Konfigurasi rute dan DNS | LGPL-2.1 | https://gitlab.com/openconnect/vpnc-scripts |
| Wintun (`wintun.dll`) | Adapter tunnel layer 3 | Wintun Prebuilt Binaries License | https://www.wintun.net/ |
| Tauri, WebView2 | Kerangka aplikasi desktop | MIT / Apache-2.0, Microsoft WebView2 | https://tauri.app/ |

Pustaka berlisensi LGPL disertakan sebagai DLL terpisah dan dapat diganti oleh pengguna dengan versi yang kompatibel
pada direktori `resources\openconnect` di folder instalasi. Teks lisensi OpenConnect tersedia pada berkas
`resources\openconnect\LICENSE.txt` di folder instalasi.

Nama dan merek dagang Palo Alto Networks, GlobalProtect, dan Fortinet adalah milik pemiliknya masing-masing.
HibuaGate adalah proyek independen dan tidak berafiliasi dengan perusahaan tersebut.

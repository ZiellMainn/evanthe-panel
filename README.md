# Evanthe Panel

Panel web untuk mengirim dan mengatur pesan di server Discord Evanthe: embed, warna garis kiri, GIF dan lampiran, format teks, tombol link / ambil role / open ticket, pin pesan, dan foto sticky di paling bawah channel.

## Cara kerja

- `index.html` adalah seluruh frontend (satu file, tanpa build).
- Login memakai Supabase Auth. Hanya email yang terdaftar sebagai admin yang bisa memakai panel.
- Pengiriman pesan lewat Edge Function `panel-send` di Supabase. URL webhook dan token bot **tidak ada di repo ini**, semuanya tersimpan di Supabase.
- Klik tombol role dan tiket diproses Edge Function `discord-interactions`.

## Pasang

1. Upload semua file ini ke repo GitHub.
2. Settings → Pages → Source: `main` branch, folder `/ (root)`.
3. Buka alamat Pages-nya dan masuk dengan akun admin.

Kalau alamatnya bukan `evanthe.my.id`, domain itu harus didaftarkan di daftar origin pada Edge Function `panel-send` (CORS).

## Catatan keamanan

Kunci di `index.html` adalah anon key Supabase yang memang publik. Jangan pernah menaruh token bot, URL webhook, atau service role key di file mana pun di repo ini.

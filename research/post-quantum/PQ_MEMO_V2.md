# Rancangan Penelitian Memo V2 dan Alamat Terlindungi Pasca-Kuantum

Status: **Rancangan penelitian — belum spesifikasi wire final**  
Tujuan: mengurangi ketergantungan kerahasiaan memo pada X25519/ECDH, sambil mempertahankan scanning privat dan pemulihan wallet.

## 1. Kondisi saat ini

Dari source code yang ditinjau:

- zeltra-core/src/keys.rs menyediakan IncomingViewingKey berbasis X25519.
- zeltra-core/src/memo.rs menghitung shared secret melalui X25519, menurunkan material kunci melalui HKDF-SHA256, lalu mengenkripsi memo menggunakan ChaCha20-Poly1305/committing AEAD.
- Format memo yang didokumentasikan saat ini berukuran 96 byte.
- Wallet menggunakan pemindaian memo dan view tag untuk menemukan note yang ditujukan kepadanya.

Risiko jangka panjang: penyerang dapat merekam memo di blockchain sekarang dan mencoba memperoleh shared secret di masa depan apabila asumsi discrete-log X25519 runtuh.

## 2. Kandidat primitive

ML-KEM adalah standar KEM NIST FIPS 203. KEM menghasilkan shared secret melalui encapsulation/decapsulation; payload tetap dienkripsi menggunakan AEAD.

Ukuran parameter set menurut FIPS 203:

| Parameter | Public/encapsulation key | Ciphertext KEM | Shared secret |
|---|---:|---:|---:|
| ML-KEM-512 | 800 B | 768 B | 32 B |
| ML-KEM-768 | 1.184 B | 1.088 B | 32 B |
| ML-KEM-1024 | 1.568 B | 1.568 B | 32 B |

ML-KEM-768 dan ML-KEM-1024 adalah kandidat pembanding utama untuk prototipe Zeltra. Pemilihan final harus mengikuti model ancaman, ukuran payload, target keamanan, hasil benchmark dan pemeriksaan errata FIPS 203. Halaman NIST mencatat adanya isu yang direncanakan untuk diperbaiki dalam revisi/errata; implementasi harus memeriksa publikasi koreksi terkini sebelum dibekukan.

Rujukan:
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST SP 800-227 — rekomendasi penggunaan KEM](https://csrc.nist.gov/pubs/sp/800/227/final)

## 3. Prinsip rancangan

### 3.1 KEM bukan enkripsi payload dan bukan autentikasi

Alur konseptual:

1. Penerima menyiapkan public key KEM atau prekey yang sesuai.
2. Pengirim melakukan encapsulation terhadap public key tersebut.
3. Pengirim memperoleh shared secret dan ciphertext KEM.
4. Pengirim menurunkan kunci AEAD dengan KDF dan konteks protokol.
5. Pengirim mengenkripsi plaintext note/memo.
6. Penerima melakukan decapsulation, derivasi kunci yang sama, lalu memverifikasi dan membuka AEAD.

ML-KEM sendiri tidak membuktikan siapa pemilik public key. Bundle alamat/prekey harus diikat ke identitas penerima dengan mekanisme autentikasi yang sesuai. Selama masa transisi, tanda tangan autentikasi yang hanya memakai ECDSA masih memiliki ketergantungan klasik.

### 3.2 KDF dan pengikatan konteks

Keluaran KEM tidak boleh langsung dipakai sebagai kunci AEAD tanpa prosedur derivasi yang sesuai. Rancangan harus menetapkan:
- KDF dan panjang keluaran yang selaras dengan target keamanan;
- domain separation untuk Zeltra, versi memo, asset, jaringan, alamat/recipient, dan identitas prekey;
- pengikatan header dan metadata relevan sebagai associated data;
- validasi versi/suite sebelum decapsulation;
- penggabung hybrid yang dianalisis apabila X25519 dan ML-KEM dipakai bersamaan.

Jangan membuat penggabung hybrid sendiri hanya dengan menggabungkan dua string lalu menganggap hasilnya aman. Gunakan konstruksi yang mempunyai analisis dan dokumentasi; ikuti rekomendasi KEM NIST dan evaluasi pengaruh downgrade serta kegagalan salah satu primitive.

### 3.3 Enkripsi payload

ChaCha20-Poly1305 dapat dipertahankan sebagai kandidat AEAD simetris dalam eksperimen awal. Ia tidak menjadi post-quantum hanya karena KEM diganti; panjang kunci, ukuran tag, keamanan autentikasi, nonce unik, dan asumsi kuantum perlu dianalisis terpisah.

Jangan mempertahankan batas 96 byte sebagai persyaratan keras. Ciphertext ML-KEM sendiri sudah lebih besar daripada seluruh memo lama. Format V2 perlu membawa suite/version, data KEM, metadata routing yang tidak mengungkap identitas, nonce, ciphertext, dan tag autentikasi.

## 4. Model pengelolaan kunci penerima

Tiga opsi perlu diuji, bukan langsung dipilih.

### Opsi A — Kunci penerima jangka panjang

- Penerima mempublikasikan satu public key ML-KEM yang dipakai banyak pengirim.
- Pengirim menyertakan ciphertext KEM pada memo.
- Paling sederhana untuk implementasi pertama dan pemulihan wallet.
- Risiko utama: bila private key penerima bocor di masa depan, ciphertext lama yang direkam dan dibuat terhadap public key itu mungkin dapat dibuka. Ini tidak memberikan forward secrecy terhadap kompromi private key jangka panjang.
- Alamat yang memuat public key yang sama dapat ditautkan oleh pihak yang mengumpulkan beberapa salinan alamat tersebut, meskipun ciphertext pada chain tidak dengan sendirinya mengungkap public key penerima.

### Opsi B — Prekey satu kali / key rotation

- Wallet penerima menghasilkan kumpulan prekey KEM satu kali dan mengautentikasi bundle-nya.
- Pengirim menggunakan satu prekey dan mengirim identitas prekey yang tidak dapat dipakai sebagai pengenal stabil lintas transaksi.
- Setelah decapsulation yang berhasil, private prekey dapat dihapus sesuai kebijakan retensi.
- Dapat membatasi dampak kompromi kunci jangka panjang, tetapi tidak otomatis memberi forward secrecy: hasilnya bergantung pada penghapusan kunci, backup, sinkronisasi perangkat, waktu kompromi, dan protokol pemulihan.
- Memerlukan konsumsi prekey yang atomik, proteksi dari penggunaan ganda, mekanisme kehabisan prekey, dan pemulihan setelah backup lama.
- Harus diselaraskan dengan penyimpanan 2PC dan alur transaksi pending/broadcast/confirmed pada SDK.

### Opsi C — KEM terdiversifikasi

- Satu rahasia wallet dapat menghasilkan banyak alamat atau kunci penerima yang tampak berbeda.
- Menarik untuk privasi alamat, pemulihan deterministik dan scanning.
- Anthropic membahas diversified KEM berbasis lattice dalam riset Post-Quantum Zcash. Riset tersebut adalah konstruksi eksperimental dengan ukuran dan asumsi khusus, bukan pengganti ML-KEM standar yang siap dipasang.
- Butuh peninjauan matematis, pengujian implementasi, dan analisis linkability sendiri sebelum dipertimbangkan untuk produksi.

Rujukan eksplorasi: [Anthropic — Bab 9: Private delivery](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/09-delivery.md).

## 5. Pelajaran dari PQXDH

Spesifikasi Signal PQXDH merupakan referensi berguna untuk desain asynchronous prekey: penerima dapat menerbitkan signed prekey dan one-time prekey, sementara pengirim dapat menginisiasi pesan ketika penerima offline.

Namun PQXDH Revision 3 yang terdokumentasi masih menggunakan kunci identitas kurva untuk autentikasi mutual; oleh karena itu ia bukan bukti bahwa keseluruhan autentikasi sudah post-quantum.

Zeltra dapat mempelajari pengelolaan prekey, penggunaan satu kali, dan alur offline-nya, tetapi harus merancang autentikasi PQ yang sesuai.

Rujukan: [Signal PQXDH specification](https://signal.org/docs/specifications/pqxdh/).

## 6. Format data yang perlu dirancang

Belum menetapkan ukuran atau encoding byte final. Draft struktur logis:

| Bidang | Tujuan | Catatan |
|---|---|---|
| format_version | Memilih parser V1/V2 | Wajib, nilai tidak dikenal ditolak |
| suite_id | Identitas KEM, KDF, dan AEAD | Tidak boleh ambigu |
| recipient_prekey_ref | Memilih prekey penerima | Acak/opaque; hindari ID stabil yang menghubungkan transaksi |
| kem_ciphertext | Bahan decapsulation | Panjang mengikuti suite |
| nonce | Nonce AEAD | Keunikan dan aturan pembentukan harus ditetapkan |
| encrypted_payload | Data note dan metadata | Payload plaintext harus didefinisikan secara kanonis |
| authentication_tag | Integritas ciphertext/header | Header penting diikat sebagai associated data |

Header harus mengikat chain_id, kontrak/pool, versi, asset, note context, dan prekey reference yang relevan. Hindari menaruh spending key, viewing key, atau identitas penerima dalam bentuk terbuka.

## 7. Dampak terhadap repository

Perubahan Memo V2 tidak hanya terjadi pada fungsi enkripsi. Area berikut perlu dicakup:

- zeltra-core/src/keys.rs: format viewing/address key dan tipe prekey.
- zeltra-core/src/memo.rs: encapsulation, KDF, AEAD, parsing, validasi, dan versi.
- zeltra-core/src/note.rs: pengikatan domain/context bila ada perubahan protokol note.
- zeltra-contracts/src/events.rs dan kontrak event: ukuran serta struktur memo on-chain.
- zeltra-node/src/mmr_indexer.rs dan database: indeks, penyimpanan, serta sinkronisasi memo V2.
- zeltra-sdk/src/wallet/note_wallet/sync.rs: scanning dan recovery.
- zeltra-sdk/src/storage.rs: persistensi prekey, backup dan state transaksi.
- zeltra-sdk/js dan worker WASM: dukungan implementasi dan kinerja pada browser/mobile.
- DTO, API relayer, CLI, dokumentasi, dan test vectors.

Jangan mengubah event lama atau menafsirkan ulang memo V1. Parser V1 harus tetap eksplisit untuk data historis selama kebijakan dukungan mengharuskannya.

## 8. Rencana prototipe dan pengujian

1. Implementasikan modul eksperimen terpisah; jangan memasang dependency PQ ke jalur produksi dahulu.
2. Uji encapsulation/decapsulation positif dan negatif, ciphertext termodifikasi, kunci tidak valid, prekey kedaluwarsa, dan replay.
3. Uji autentikasi bundle prekey, pengikatan konteks, downgrade suite, dan pemisahan domain.
4. Uji pemulihan wallet dari backup sebelum/sesudah prekey dikonsumsi.
5. Uji crash pada setiap tahap penggunaan prekey dan transaksi 2PC.
6. Ukur ukuran memo total, ukuran public address/bundle, waktu keygen/encap/decap, memori, ukuran WASM, penggunaan CPU dan waktu scanning.
7. Uji scanning privat: relayer/server tidak boleh mendapat kemampuan mendekripsi memo atau menghubungkan penerima dengan transaksi.
8. Uji ketahanan terhadap pengiriman ulang, prekey exhaustion, dua perangkat, dan race condition.
9. Audit implementasi dan format sebelum menyusun proposal produksi.

## 9. Kriteria penerimaan

- Tidak ada penurunan suite secara diam-diam.
- Kunci privat tidak pernah dikirim ke relayer.
- Kesalahan autentikasi atau decapsulation menghasilkan kegagalan yang aman.
- Penggunaan satu kali dan pemulihan wallet mempunyai aturan eksplisit.
- Tidak ada pengenal penerima stabil yang bocor tanpa alasan dan analisis privasi.
- Semua parser dan event memiliki versi serta test vector.
- Ukuran dan latensi diukur pada perangkat yang relevan.
- Hasil audit independen tersedia sebelum klaim siap produksi.

## 10. Kesimpulan

ML-KEM adalah kandidat paling langsung untuk melindungi pertukaran kunci memo dari ancaman kuantum, tetapi tantangan Zeltra yang sesungguhnya adalah autentikasi prekey, privasi alamat, forward secrecy, scanning offline, recovery wallet, dan biaya transaksi. Rancangan V2 harus dinilai sebagai protokol lengkap, bukan sebagai penggantian X25519 satu baris.

**Belum ada perubahan kode atau format produksi yang diusulkan melalui dokumen ini.**

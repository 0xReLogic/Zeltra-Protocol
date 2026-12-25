# Inventaris Kriptografi Zeltra dan Pemetaan Risiko

Status: **Inventaris statis awal — bukan audit keamanan**  
Snapshot repository: \`main\` pada \`6e15b7a08d8baaef5af9808e48d3fd5a0780409d\`  
Tanggal peninjauan: 25 Desember 2026

## Ringkasan eksekutif

Zeltra menggabungkan beberapa lapisan kriptografi dengan tujuan yang berbeda. Ancaman komputer kuantum tidak menyerang semuanya dengan cara yang sama.

- Algoritma elliptic-curve yang mendasari Groth16/BLS12-381, X25519, dan ECDSA termasuk prioritas migrasi karena algoritma Shor pada komputer kuantum yang cukup besar dapat merusak asumsi matematika yang mendasarinya.
- Hash dan kriptografi simetris tidak otomatis rusak oleh Shor. Namun, batas keamanan generik dalam model kuantum berbeda; panjang keluaran hash, kapasitas sponge, panjang kunci, tag, dan bukti keamanan harus dinilai ulang.
- ML-KEM dan ML-DSA adalah standar pasca-kuantum NIST untuk fungsi yang berbeda. ML-KEM adalah mekanisme pembentukan kunci, bukan enkripsi pesan secara langsung; ML-DSA adalah tanda tangan digital, bukan sistem zero-knowledge proof.
- Mengganti satu primitive tidak menjadikan keseluruhan Zeltra tahan kuantum. Wallet, kontrak, relayer, RPC, akun EVM, dan mekanisme upgrade juga harus masuk dalam model ancaman.

## Inventaris komponen

| Komponen | Lokasi source utama | Fungsi | Penilaian awal |
|---|---|---|---|
| Groth16 / BLS12-381 | \`zeltra-core\`, \`zeltra-contracts/src/groth16_*_verifier.rs\` | Bukti Private Note, JoinSplit, dan selective disclosure | **Prioritas kritis** untuk desain pengganti |
| Precompile EIP-2537 | \`zeltra-contracts/src/verification.rs\` | MSM dan pairing BLS12-381 di kontrak | Ikut terdampak karena bergantung pada kurva/pairing |
| X25519 / ECDH | \`zeltra-core/src/keys.rs\`, \`memo.rs\` | Incoming viewing key dan shared secret memo | **Prioritas kritis** untuk kerahasiaan jangka panjang |
| ECDSA secp256k1 | \`zeltra-sdk/src/eip712.rs\` | Tanda tangan execution quote relayer | **Prioritas tinggi**, tetapi cakupannya hanya tanda tangan quote internal |
| Poseidon W3/W5 | \`zeltra-core/src/poseidon.rs\`, \`note.rs\`; konstanta kontrak | Note commitment, nullifier, scope/binding hash, constraint sirkuit | **Prioritas riset tinggi**; bukan algoritma elliptic-curve, tetapi kekuatan kuantum perlu dihitung ulang |
| Keccak-256 / SHA-2 / HKDF | \`zeltra-core/src/note.rs\`, \`memo.rs\`, modul terkait | Domain separator, hashing, derivasi kunci dan autentikasi memo | Perlu target keluaran dan analisis model kuantum |
| ChaCha20-Poly1305 | \`zeltra-core/src/memo.rs\` | Enkripsi dan autentikasi memo | Dapat tetap menjadi kandidat simetris; tinjau panjang kunci/tag dan konstruksi |
| Argon2id + ChaCha20-Poly1305 | \`zeltra-sdk/src/storage.rs\` dan jalur penyimpanan wallet | Enkripsi penyimpanan lokal wallet | Bukan public-key crypto; audit parameter KDF dan kekuatan kata sandi |
| Grain-128 LFSR / parameter Poseidon | \`zeltra-core/src/poseidon.rs\` | Generasi konstanta parameter hash | Tinjau transparansi, reproduksibilitas, spesifikasi parameter, dan prosedur pergantian |
| RNG / entropy | dependensi Rust, WASM, OS | Nonce, randomness note/proof, kunci | Perlu audit sumber entropy pada native dan WASM |
| Tanda tangan transaksi Arbitrum/EVM | Di luar implementasi quote SDK | Otorisasi transaksi akun dan interaksi jaringan | **Di luar kendali SDK Zeltra**; perlu strategi akun/kontrak yang sesuai |

## Temuan source yang perlu dicatat

### 1. Groth16 dan BLS12-381

Arsitektur repository menyebut \`ark-groth16\`, \`ark-bls12-381\`, circuit PrivateNote/JoinSplit/selective disclosure, serta precompile EIP-2537. Validitas dan privasi proof bergantung pada keamanan proof system, kurva, trusted setup, implementasi circuit, dan verifier.

Algoritma Shor relevan terhadap asumsi elliptic-curve/pairing. Karena itu, penambahan ML-DSA ke tanda tangan quote tidak menyelesaikan risiko pada proof transaksi.

### 2. X25519 dan memo

\`IncomingViewingKey\` menggunakan X25519 dan \`memo.rs\` menghitung shared secret dari kunci ephemeral dan kunci publik penerima. Shared secret diproses dengan HKDF-SHA256 untuk memperoleh material kunci memo. Format memo saat ini berukuran 96 byte dan memakai ChaCha20-Poly1305/committing AEAD sesuai versi yang terdokumentasi.

Data memo yang direkam sekarang bisa menjadi sasaran “rekam sekarang, bongkar nanti” jika kerahasiaannya bergantung pada X25519. Ini alasan kuat untuk meneliti Memo V2 sebelum ancaman komputer kuantum matang.

### 3. ECDSA quote bukan tanda tangan seluruh transaksi EVM

\`eip712.rs\` menandatangani execution quote menggunakan \`k256::ecdsa\`. Ini adalah tanda tangan otorisasi quote di SDK. Mengganti fungsi tersebut tidak mengubah tanda tangan akun EOA, transaksi Arbitrum, atau mekanisme konsensus EVM. Batas sistem ini harus ditulis jelas dalam setiap klaim keamanan Zeltra.

### 4. Poseidon dan hash

\`note.rs\` menggunakan Poseidon-W5 untuk commitment note dan derivasi nilai terkait; label domain dibuat menggunakan Keccak-256 lalu direduksi ke elemen field. \`poseidon.rs\` juga memuat parameter W3/W5, generasi konstanta Grain, serta komentar bahwa parameter W3 tertentu masih berstatus fase awal/dapat diganti melalui prosedur yang lebih kuat.

Shor tidak otomatis memecahkan fungsi hash hanya karena implementasinya berada di field yang sama dengan kurva BLS12-381. Namun, analisis kuantum generik untuk collision/preimage berbeda dari analisis klasik. Keluaran field sekitar 255 bit tidak boleh diartikan sebagai 255 bit ketahanan collision kuantum. Target keamanan, serangan generic quantum, serangan khusus Poseidon, domain separation, dan kebutuhan commitment/nullifier harus dianalisis secara terpisah.

Jangan mengganti Poseidon dengan hash lain hanya berdasarkan ukuran keluaran. Perubahan primitive hash memengaruhi circuit, konstanta, root MMR, proof, alamat, nullifier, dan kompatibilitas kontrak.

### 5. Trusted setup dan konstanta

Arsitektur menyebut fase setup deterministik saat ini serta rencana/tujuan untuk prosedur MPC/ceremony. Status aktual setup, sumber proving key, siapa yang memegang material, dan cara mengikat versi circuit dengan verifying key harus diaudit sebagai isu independen. Desain pasca-kuantum tidak otomatis menghapus risiko setup atau implementasi.

## Matriks ancaman kuantum

| Ancaman | Contoh dalam Zeltra | Dampak jika berhasil | Tindakan |
|---|---|---|---|
| Shor terhadap discrete log / pairing | X25519, ECDSA, BLS12-381/Groth16 | Pemulihan kunci atau rusaknya asumsi proof/signature terkait | Rancang migrasi primitive dan batas sistem |
| Grover dan algoritma kuantum generik | Hash, KDF, pencarian kunci simetris | Keamanan efektif bisa lebih rendah dari estimasi klasik | Hitung ulang target keamanan dan panjang output |
| Serangan rekam-sekarang-bongkar-nanti | Memo X25519 terenkripsi di log | Memo historis dapat terbuka setelah kunci/assumsi DH runtuh | Memo V2 dengan KEM PQ dan kebijakan rotasi/prekey |
| Serangan implementasi | RNG, timing, parsing, kesalahan domain separation | Kebocoran rahasia atau pemalsuan state | Uji constant-time, fuzzing, audit implementasi |
| Risiko migrasi lintas versi | Root, nullifier, VK, alamat, note lama dan baru | Double spend, replay, pencampuran domain atau kehilangan dana | Versi eksplisit, domain terpisah, transisi atomik |

## Batas cakupan dan dependensi eksternal

Inventaris source Zeltra tidak cukup untuk menyatakan seluruh ekosistem telah dinilai. Perlu inventaris tambahan untuk:
- tanda tangan transaksi akun Ethereum/Arbitrum dan model akun pengguna;
- validator/sequencer, RPC, relayer, deployment key, admin/owner dan prosedur upgrade;
- CCIP dan jaringan oracle/relayer eksternal;
- token ERC-20 dan kontrak eksternal;
- build artifact, compiler, dependency lockfile, firmware/perangkat wallet;
- prosedur backup, pemulihan, rotasi, dan penghapusan kunci.

## Prioritas audit lanjutan

1. Pastikan seluruh jalur X25519/ECDH, derivasi kunci, dan format memo yang masih aktif.
2. Petakan semua penggunaan BLS12-381/Groth16 hingga kontrak, circuit, trusted setup dan wallet.
3. Pisahkan tanda tangan quote, tanda tangan governance, tanda tangan deployment, dan tanda tangan transaksi EVM.
4. Ukur kekuatan kuantum hash/commitment yang digunakan; jangan menyamakan panjang field dengan tingkat keamanan.
5. Catat versi crate, fitur compile, sumber entropy native/WASM, dan hasil tes side-channel.
6. Tetapkan model ancaman dan target keamanan sebelum memilih parameter PQC.

## Rujukan

- [Zeltra Architecture](../../ARCHITECTURE.md)
- [Zeltra Vision](../../VISION.md)
- [Zeltra key derivation](../../zeltra-core/src/keys.rs)
- [Zeltra memo protocol](../../zeltra-core/src/memo.rs)
- [Zeltra EIP-712 quote signing](../../zeltra-sdk/src/eip712.rs)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST SP 800-227 — Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final)
- [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)

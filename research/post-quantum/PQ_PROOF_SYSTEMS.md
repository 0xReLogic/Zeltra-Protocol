# Kajian Sistem Bukti dan Commitment Pasca-Kuantum untuk Zeltra

Status: **Kajian arsitektur — belum memilih proof system produksi**  
Tujuan: mencari alternatif bagi Groth16/BLS12-381 yang dapat memverifikasi transaksi ZK-UTXO dan menjaga invariants Zeltra.

## 1. Masalah yang sedang dipecahkan

Zeltra memakai Groth16 di atas BLS12-381 untuk membuktikan validitas Private Note dan JoinSplit. Kontrak memakai operasi EIP-2537 untuk MSM dan pairing. Sistem ini memberikan proof ringkas dan verifier yang sesuai dengan jalur EVM saat ini, tetapi keamanan kurva/pairing tidak dianggap tahan terhadap komputer kuantum berskala besar.

Pengganti harus mempertahankan setidaknya:
- kepemilikan note tanpa membuka rahasia;
- keberadaan note dalam commitment tree/MMR;
- nullifier unik dan pencegahan double spend;
- konservasi nilai per aset, termasuk fee dan change;
- pemisahan aset;
- batas rentang nilai dan canonical encoding;
- integritas quote, scope, chain, contract, dan versi circuit;
- privasi penerima, pengirim, dan hubungan transaksi;
- kemampuan verifier kontrak untuk menolak proof yang tidak valid.

Sistem yang hanya menandatangani transaksi dengan ML-DSA belum menggantikan proof transaksi privat.

## 2. Pelajaran utama dari Anthropic crypto-notes

Catatan Post-Quantum Zcash (note 000012) mencoba mengganti beberapa pekerjaan elliptic curve dengan hash dan lattice, lalu menggabungkan komponen menjadi beberapa desain ledger eksperimental.

Pelajaran yang relevan:

1. Jangan mengganti satu primitive secara terisolasi. Peran kurva pada commitment, key shifting, signature, proof folding dan wallet saling berhubungan.
2. Hash dapat memindahkan pemeriksaan konservasi nilai dan otorisasi ke dalam proof, tetapi ini mengubah siapa yang membuat proof, kapan proof dapat dibuat, dan data apa yang diketahui prover.
3. Lattice mempertahankan sebagian struktur linear yang berguna untuk folding, tetapi vektor dan proof dapat menjadi besar.
4. Merging/recursion membuat analisis keamanan keseluruhan ledger lebih sulit daripada keamanan satu proof.
5. Keamanan proof system, privasi wallet, dan keamanan jaringan adalah klaim yang berbeda.

Anthropic secara eksplisit menyatakan bahwa desain ledger yang mereka kaji belum memiliki tingkat keamanan kuantum menyeluruh yang telah dibuktikan. Banyak klaim memerlukan asumsi tentang extraction, random oracle, circuit, atau implementasi. Prototipe dan benchmark mereka adalah bahan riset, bukan kode yang dapat langsung disalin ke Zeltra.

Rujukan:
- [Post-Quantum Zcash — Bab 2: Commitments](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/02-commitments.md)
- [Bab 6: Short proofs](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/06-short-proofs.md)
- [Bab 7: Merging proofs](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/07-recursion.md)
- [Bab 11: Twelve ledgers](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/11-designs.md)
- [Bab 12: Proofs against quantum attackers](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/12-quantum-proofs.md)
- [Bab 13: Lessons and open problems](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/13-open-problems.md)

## 3. Jalur A — Proof berbasis hash

### Gagasan

Gunakan primitive hash, Merkle commitment, dan proof system transparan untuk membuktikan:
- membership note;
- nilai dan asset id;
- konservasi input/output;
- kepemilikan dan otorisasi;
- nullifier derivation;
- validasi semua aturan JoinSplit.

Salah satu arah riset adalah STARK/FRI atau konstruksi hash-based proof lain. Namun label STARK tidak otomatis menjamin post-quantum: hash, transcript Fiat–Shamir, field, commitment, soundness, recursion, dan implementasi harus diperiksa satu per satu.

### Kelebihan potensial

- Tidak memerlukan pairing elliptic curve sebagai fondasi.
- Dapat menggunakan asumsi hash yang dianalisis untuk serangan kuantum.
- Dapat mendukung proof transparan tanpa trusted setup tertentu, tergantung sistemnya.

### Kekurangan dan risiko

- Proof dan data transaksi dapat jauh lebih besar daripada Groth16.
- Proving, verification, dan recursion bisa mahal.
- Hash yang dievaluasi di dalam circuit menimbulkan persoalan model random oracle dan extraction.
- Keamanan kuantum proof satu langkah tidak otomatis meluas ke proof yang digabung berulang kali.
- Konstruksi harus benar-benar memaksa konservasi nilai, nullifier, dan semua batasan finansial.

### Kesesuaian untuk Zeltra

Jalur ini layak menjadi prototipe pertama untuk pembanding, tetapi pemilihan implementasi harus didasarkan pada soundness theorem, quantum random oracle model bila relevan, ukuran proof, biaya Stylus, waktu proving WASM, dan bukti implementasi.

## 4. Jalur B — Proof dan folding berbasis lattice

### Gagasan

Riset lattice memakai asumsi seperti Module-LWE dan Module-SIS untuk membangun commitment, signature, dan proof. Commitment lattice bersifat linear sehingga dapat membantu menggabungkan/fold witness dalam beberapa desain.

Anthropic menunjukkan bahwa lattice dapat mempertahankan sebagian fitur aljabar, tetapi vektor commitment dan proof menjadi besar. Dalam prototipe lattice-node mereka, proof wallet sekitar 286 kB dan final proof sekitar 84 kB pada konfigurasi yang dilaporkan. Angka ini hanya gambaran prototipe eksperimen, bukan estimasi Zeltra.

### Kelebihan potensial

- Menggunakan keluarga asumsi lattice yang menjadi dasar standar PQC NIST.
- Struktur linear dapat bermanfaat untuk folding dan agregasi.
- Ada jalur riset formal yang luas pada commitment dan proof lattice.

### Kekurangan dan risiko

- Ukuran public key, witness, commitment, dan proof dapat besar.
- Arsitektur aritmetika/field berbeda dengan circuit BLS12-381 Zeltra saat ini.
- Folding menambah kompleksitas soundness dan analisis witness extraction.
- Kecocokan dengan biaya gas, ukuran calldata, Stylus WASM dan perangkat wallet belum diketahui.
- Menggunakan ML-DSA tidak sama dengan memperoleh lattice-based ZK proof.

### Kesesuaian untuk Zeltra

Jangan mulai dengan menulis ulang seluruh circuit. Buat benchmark terisolasi untuk satu statement konservasi nilai dan note membership, lalu ukur apakah proof lattice dapat diverifikasi dengan biaya kontrak yang layak.

## 5. Jalur C — Migrasi bertahap dengan pool terpisah

Ini adalah strategi migrasi sistem, bukan proof primitive.

- Pool V1 tetap menggunakan root, nullifier, memo dan verifier lama selama masa dukungan.
- Pool V2 memiliki suite hash/commitment/proof dan domain yang benar-benar terpisah.
- Kontrak menolak pencampuran proof, root, note, nullifier dan asset context antar-versi.
- Migrasi note V1 ke V2 harus atomik: note lama ditandai sudah dipakai dan note baru dibuat dalam satu transisi kontrak yang tidak dapat diulang.
- Bukti migrasi harus membuktikan hak atas note lama tanpa membuka data yang tidak perlu.
- Setelah periode migrasi, aturan penghentian V1 harus eksplisit dan dapat diverifikasi.

Risiko penting: proof migrasi yang masih bergantung pada Groth16/BLS12-381 tidak memberi jaminan apabila asumsi V1 sudah dapat diserang oleh komputer kuantum. Migrasi harus dilakukan sebelum ancaman tersebut menjadi praktis; aturan kontrak juga perlu menghindari dua jalur yang menerima klaim kepemilikan yang sama.

## 6. Commitment, Poseidon, Keccak dan ukuran hash

Jangan menganggap Poseidon otomatis rusak oleh Shor. Poseidon bukan elliptic-curve discrete logarithm. Akan tetapi, Zeltra perlu menilai kembali:
- ketahanan collision dan preimage dalam model kuantum;
- kapasitas dan panjang digest;
- parameter round, S-box, MDS dan generasi konstanta;
- domain separation dan canonical encoding;
- fungsi yang memakai hash sebagai commitment note, nullifier, binding atau Merkle node;
- kebutuhan bukti collision resistance untuk soundness dan solvency.

Zeltra memiliki keluaran hash Poseidon dalam field sekitar 255 bit dan memakai Keccak-256 untuk domain label. Output 255/256 bit tidak boleh otomatis dianggap mempunyai tingkat collision resistance pasca-kuantum 128 bit.

Sebagai model black-box, algoritma Brassard–Høyer–Tapp dapat menemukan collision pada random function dengan kompleksitas query sekitar O(2^(n/3)), tetapi kebutuhan memori/quantum random-access dan model serangannya penting. Angka query ini bukan angka keamanan praktis langsung untuk Poseidon Zeltra. Evaluasi harus memasukkan waktu, memory, depth, akses oracle, dan serangan struktural terhadap desain hash.

Pilihan hash yang lebih panjang juga bukan perubahan sederhana. Mengubah hash note atau Merkle node dapat memengaruhi root, circuit, verifier, nullifier, format storage, event, wallet, dan interoperabilitas. Penelitian harus membandingkan suite yang sesuai target NIST dan kelayakan implementasi Stylus, bukan sekadar menambah byte output.

Rujukan:
- [Brassard, Høyer, Tapp — Quantum Algorithm for the Collision Problem](https://arxiv.org/abs/quant-ph/9705002)
- [NIST — Hash Functions and security strengths](https://csrc.nist.gov/Projects/Hash-Functions)
- [NIST — Quantum security evaluation criteria](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/evaluation-criteria/security-%28evaluation-criteria%29)

## 7. Persyaratan verifier dan kontrak Stylus

EIP-2537 adalah jalur precompile untuk operasi BLS12-381; jalur ini tidak akan memverifikasi sistem hash-based atau lattice secara otomatis.

Untuk setiap kandidat proof system, buat verifier eksperimental dan ukur:
- ukuran proof dan public input;
- jumlah operasi hash/field/matrix;
- gas kontrak pada kondisi normal dan terburuk;
- ukuran calldata dan dampak terhadap biaya L2;
- waktu verification dalam Stylus WASM;
- perilaku saat input non-kanonis, proof malformed, overflow, dan batas rentang;
- apakah verifikasi bisa dibuat deterministik dan fail-closed.

Jangan mengklaim murah atau cepat sebelum benchmark nyata pada target Arbitrum Stylus tersedia.

## 8. Matriks keputusan penelitian

Skala: Rendah / Sedang / Tinggi adalah ekspektasi kualitatif untuk ruang lingkup penelitian, bukan benchmark.

| Kriteria | Hash-based proof | Lattice-based proof | Groth16 V1 |
|---|---|---|---|
| Ketergantungan pada pairing kurva | Tidak harus | Tidak harus | Ya |
| Potensi ukuran proof | Sedang–besar | Besar pada contoh riset | Sangat ringkas |
| Kompleksitas integrasi ke Zeltra | Tinggi | Sangat tinggi | Sudah ada |
| Kesesuaian dengan Stylus | Harus dibuktikan | Harus dibuktikan | Sudah terintegrasi |
| Bukti keamanan kuantum menyeluruh | Belum tersedia untuk rancangan Zeltra | Belum tersedia untuk rancangan Zeltra | Tidak menjadi tujuan V1 |
| Status yang disarankan | Prototipe pembanding | Eksperimen lanjutan | Baseline legacy |

## 9. Rancangan eksperimen minimum

Pilih satu statement sempit, bukan seluruh JoinSplit:

**Statement:** satu note input yang berada dalam Merkle/MMR root menghasilkan dua output yang jumlah nilainya tidak melebihi input setelah fee, asset id sama, nullifier unik, dan pemilik memiliki otorisasi yang benar.

Buat tiga implementasi/benchmark:
1. Baseline Groth16 saat ini.
2. Kandidat hash-based proof dengan model keamanan yang ditulis secara eksplisit.
3. Kandidat lattice proof jika implementasi yang dapat direproduksi tersedia.

Uji kasus benar dan negatif, termasuk:
- nilai input/output tidak seimbang;
- asset id berbeda;
- range overflow dan field wrap-around;
- nullifier ganda;
- root yang tidak diterima;
- recipient/scope/chain mismatch;
- output dummy tidak kanonis;
- signature atau otorisasi palsu;
- proof, transcript atau encoding yang rusak.

Setiap eksperimen harus menyimpan versi source, parameter, compiler, hasil test, ukuran proof, gas, waktu proving/verifying, RAM, dan asumsi keamanan.

## 10. Kriteria sebelum proposal V2

- Ada spesifikasi statement dan seluruh invariant finansial.
- Ada analisis keamanan formal yang menjelaskan asumsi klasik dan kuantum.
- Ada argumen soundness dan zero knowledge, termasuk analisis Fiat–Shamir/recursion bila digunakan.
- Ada test vector lintas Rust native, WASM dan verifier kontrak.
- Ada benchmark Stylus pada ukuran transaksi dan beban nyata.
- Ada audit independen terhadap circuit, verifier, setup (jika ada), parser, dan migrasi.
- Ada desain domain/versioning yang mencegah proof lintas generasi dipakai ulang.

## 11. Kesimpulan

Belum ada alasan untuk memilih satu proof system produksi sekarang. Rekomendasi penelitian adalah membangun proof hash-based sebagai pembanding awal, menguji lattice proof sebagai jalur lanjutan, dan mempertahankan Groth16 hanya sebagai baseline V1 selama migrasi. Semua klaim harus ditulis pada tingkat komponen dan model ancamannya; jangan menyebut keseluruhan Zeltra “post-quantum” sebelum bukti sistemik tersedia.

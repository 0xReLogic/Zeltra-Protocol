# Peta Jalan Migrasi Ketahanan Kuantum Zeltra (ZQRI)

Status: **Rencana riset dan engineering — belum disetujui untuk produksi**  
Cabang kerja: research/zqri-post-quantum  
Snapshot baseline: main pada 6e15b7a08d8baaef5af9808e48d3fd5a0780409d

## Sasaran

Membuat Zeltra memiliki jalur migrasi yang dapat diuji dari kriptografi public-key rentan kuantum menuju primitive pasca-kuantum, tanpa mengorbankan:
- kepemilikan mandiri dan kerahasiaan wallet;
- privasi pengirim/penerima dan jumlah;
- konservasi saldo, pencegahan double spend, dan solvensi per aset;
- kompatibilitas data historis dan pemulihan wallet;
- kemampuan verifikasi di Arbitrum Stylus dengan biaya yang terukur.

Tidak ada tanggal peluncuran produksi yang ditetapkan. Setiap fase memiliki gerbang keputusan dan dapat dihentikan apabila bukti keamanan atau biaya tidak memadai.

## Prioritas kerja

| Prioritas | Jalur | Alasan |
|---|---|---|
| P0 | Inventaris dan model ancaman | Menghindari area kriptografi yang tidak terpetakan |
| P1 | Memo V2 / ML-KEM | Melindungi kerahasiaan memo jangka panjang dari risiko rekam-sekarang-bongkar-nanti |
| P1 | Otorisasi PQ untuk relayer/governance | Mengurangi ketergantungan ECDSA pada batas yang dikuasai Zeltra |
| P1 | Evaluasi hash dan commitment | Commitment/nullifier/Merkle root adalah fondasi state |
| P2 | Proof system pasca-kuantum | Penggantian paling sulit karena memengaruhi seluruh validitas ledger |
| P3 | Pool V2 dan migrasi aset | Dilakukan setelah primitive dan verifier terbukti memadai |

## Fase 0 — Inventaris, model ancaman, dan tata kelola riset

**Status:** dokumen awal telah disusun pada branch ini.

Hasil:
- inventaris primitive dan titik pemakaiannya;
- peta risiko komponen;
- daftar dependensi eksternal yang belum tercakup;
- referensi NIST dan riset Anthropic;
- folder riset terpisah dari source code produksi.

Tugas lanjutan:
- pin versi crate dan dependency yang benar-benar digunakan oleh build/deployment;
- audit pemakaian kunci pada admin, deployment, CCIP, relayer, wallet dan akun EVM;
- verifikasi jalur randomness native/WASM;
- catat status trusted setup Groth16 dan pemilik material yang relevan;
- tetapkan target keamanan serta umur kerahasiaan untuk setiap data.

**Gerbang keluar:** inventaris disetujui dan tidak ada jalur kunci/primitive kritis yang tidak diketahui.

## Fase 1 — Prototipe Memo V2 berbasis ML-KEM

Buat modul eksperimen yang tidak dipakai oleh transaksi produksi.

Perbandingan:
- ML-KEM-768 dan ML-KEM-1024;
- public key jangka panjang dibanding prekey satu kali;
- opsi hybrid X25519 + ML-KEM menggunakan penggabung yang memiliki analisis;
- kebijakan rotasi, penghapusan, backup, dan pemulihan prekey.

Tugas:
1. Pilih implementasi ML-KEM yang telah diuji dan cocok dengan FIPS 203; cek errata NIST terkini.
2. Tetapkan autentikasi bundle prekey, bukan hanya encapsulation.
3. Tetapkan KDF, pengikatan transcript/header, AEAD, nonce, dan domain separation.
4. Rancang format memo V2 dan version negotiation yang fail-closed.
5. Rancang scanning wallet yang tidak memberikan viewing key kepada relayer.
6. Integrasikan model konsumsi prekey dengan storage 2PC, crash recovery, dan multi-device.
7. Uji replay, prekey exhaustion, dua pengirim paralel, restore backup lama, dan kebocoran kunci.

Metrik:
- ukuran total memo/event;
- waktu keygen, encapsulation dan decapsulation;
- biaya bandwidth, penyimpanan dan scanning;
- ukuran WASM, RAM, CPU dan latensi perangkat;
- keberhasilan recovery serta tingkat false positive scanning;
- analisis linkability dan forward secrecy.

**Gerbang keluar:** tidak ada kelemahan downgrade, autentikasi, atau pemulihan yang belum terpecahkan; format dan threat model ditinjau independen.

## Fase 2 — Otorisasi dan tanda tangan pasca-kuantum

Buat eksperimen terpisah untuk:
- ML-DSA-44/65/87;
- SLH-DSA sebagai alternatif berbasis hash;
- tanda tangan execution quote;
- autentikasi prekey dan alamat;
- otorisasi relayer, operator dan governance.

Tugas:
1. Pisahkan signer quote dari signer akun EVM dan signer kontrak/governance.
2. Tentukan struktur pesan kanonis dengan chain id, contract, versi, nonce, expiry, asset dan tujuan.
3. Uji verifikasi ML-DSA/SLH-DSA dalam Rust native dan Stylus/WASM.
4. Ukur ukuran public key/signature, waktu, gas dan batas calldata.
5. Rancang rotasi kunci dan pencabutan kunci tanpa jalur downgrade diam-diam.
6. Evaluasi smart account atau mekanisme account abstraction jika otorisasi pemilik dana harus tahan kuantum.

Catatan cakupan:
- Mengganti tanda tangan EIP-712 quote di SDK tidak mengubah tanda tangan transaksi akun EOA di Ethereum/Arbitrum.
- Desain akun kontrak yang memverifikasi signature PQ dapat mengubah otorisasi pemilik dana, tetapi biaya verifikasi, kompatibilitas bundler, deployment key, dan infrastruktur jaringan tetap perlu dihitung.
- Tanda tangan PQ pada relayer tidak sama dengan proof transaksi privat PQ.

**Gerbang keluar:** otorisasi PQ teruji ujung ke ujung dan batas dependensi jaringan dijelaskan secara eksplisit.

## Fase 3 — Evaluasi hash, commitment, dan state tree

Tugas:
- ukur target collision/preimage kuantum untuk commitment, nullifier dan Merkle/MMR;
- audit Poseidon W3/W5 dan Keccak-256 di seluruh alur;
- evaluasi ukuran digest, kapasitas sponge, parameter dan model kuantum;
- bandingkan kemungkinan hash suite baru yang kompatibel dengan verifier Stylus;
- tetapkan domain/versioning untuk note commitment, nullifier, MMR root, memo context dan quote binding;
- buat test vector lintas Rust, WASM dan kontrak.

Jangan mengganti hash secara lokal. Commitment tree, proof, wallet, node indexer, event, storage dan kontrak harus berpindah dengan aturan satu versi yang konsisten.

**Gerbang keluar:** model keamanan kuantum dan biaya perubahan state dapat diterima.

## Fase 4 — Lab proof system pasca-kuantum

Buat proof prototype dengan statement sempit sebelum membangun ulang JoinSplit.

Kandidat:
- hash-based transparent proof / STARK-FRI atau konstruksi lain yang mempunyai analisis memadai;
- lattice-based proof/folding berbasis asumsi Module-LWE/Module-SIS;
- baseline Groth16 saat ini sebagai pembanding legacy.

Tugas:
1. Tulis spesifikasi statement lengkap dan invariant finansial.
2. Buat kasus benar dan negatif.
3. Analisis soundness, zero knowledge, extraction, Fiat–Shamir dan recursion dalam model penyerang kuantum.
4. Ukur waktu prover, verifier, proof size, RAM, ukuran WASM, gas dan calldata.
5. Uji terhadap malformed proof, overflow, field wraparound, asset mismatch, dummy note, nullifier reuse, scope/chain mismatch dan state root lama.
6. Lakukan audit independen pada circuit, verifier, parameter, setup dan implementasi.

**Gerbang keluar:** ada proof soundness yang sesuai threat model, bukan hanya sekumpulan unit test atau nama algoritma post-quantum.

## Fase 5 — Pool V2, alamat baru, dan migrasi note

Hanya dimulai setelah Fase 1–4 memperoleh hasil memadai.

Prinsip:
- Pool V1 dan V2 memakai domain, root, nullifier, commitment, proof dan suite id yang terpisah.
- Kontrak V2 tidak menerima proof V1 sebagai proof V2.
- Migrasi note lama ke note baru harus menandai nullifier V1 dan membuat note V2 secara atomik.
- Tidak ada jalur yang memungkinkan note yang sama dibelanjakan pada dua generasi.
- Mekanisme migrasi tidak boleh mengungkap spending key atau note plaintext.
- Kebijakan batas waktu, dukungan historis, recovery dan penghentian V1 harus ditetapkan sebelum aktivasi.
- Prosedur upgrade/governance harus transparan dan sesuai filosofi Zeltra; jangan menambahkan backdoor custody atau jalur bypass tersembunyi.

Risiko utama:
- Jika proof V1 sudah dapat dipalsukan, bukti kepemilikan V1 untuk migrasi dapat ikut terancam.
- Migration proof yang mahal dapat menghambat pengguna.
- Dua state tree dapat menyebabkan penghitungan liabilitas yang tidak konsisten jika akuntansi lintas versi tidak dirancang hati-hati.

**Gerbang keluar:** audit end-to-end, simulasi migrasi, pembuktian invariants solvensi dan rencana rollback operasional selesai.

## Fase 6 — Uji testnet dan kesiapan produksi

Sebelum produksi:
- lakukan audit kriptografi independen;
- lakukan peninjauan formal atas circuit dan state transitions;
- uji fuzzing, differential testing, side-channel, fault injection dan crash recovery;
- lakukan pengujian beban dan biaya di Arbitrum Stylus;
- uji upgrade, rotasi kunci, recovery, dan migrasi pengguna;
- verifikasi seluruh build artifact serta source yang dideploy;
- publikasikan threat model, asumsi, keterbatasan, parameter, dan hasil audit.

Klaim “post-quantum” hanya boleh digunakan untuk komponen yang memang telah dianalisis. Klaim pada tingkat protokol harus menunggu analisis sistem menyeluruh dan verifikasi independen.

## Risiko dan mitigasi

| Risiko | Konsekuensi | Mitigasi |
|---|---|---|
| Proof hash/lattice terlalu besar | Biaya gas, bandwidth, UX buruk | Benchmark sejak eksperimen statement kecil |
| KEM tanpa autentikasi | Serangan penggantian public key | Signed/prekey bundle yang autentik |
| Kunci satu kali dan backup tidak sinkron | Note tidak dapat dibuka atau prekey dipakai ulang | 2PC, recovery protocol, test crash |
| Hash tidak cukup kuat dalam model kuantum | Commitment/nullifier dapat terancam | Analisis quantum strength dan suite baru |
| Recursion tidak punya extraction theorem memadai | Soundness ledger tidak terbukti | Batasi kedalaman atau pilih konstruksi dengan proof yang tepat |
| Migrasi lintas versi salah | Double spend atau liabilitas tidak konsisten | Root/domain terpisah dan migrasi atomik |
| Mengubah signature SDK saja | Akun EVM tetap rentan | Pisahkan batas akun, kontrak, relayer dan jaringan |

## Indikator keberhasilan

- Semua primitive dan pemakaiannya dapat ditelusuri.
- Memo baru tidak lagi bergantung hanya pada X25519 untuk kerahasiaan jangka panjang.
- Bundle public key/prekey diautentikasi.
- Wallet dapat scanning dan recovery tanpa membocorkan viewing key.
- Tanda tangan PQ dapat diverifikasi pada batas yang memang dikendalikan Zeltra.
- Commitment dan proof suite mempunyai analisis keamanan kuantum yang eksplisit.
- Bukti validitas menjaga semua invariant finansial.
- Biaya, proof size, waktu dan dampak jaringan diukur.
- Migrasi lintas generasi tidak membuka double spend atau memindahkan liabilitas secara tidak sah.

## Referensi utama

- [Anthropic crypto-notes](https://github.com/anthropics/crypto-notes)
- [Anthropic Post-Quantum Zcash](https://github.com/anthropics/crypto-notes/tree/main/notes/000012-pq-zcash)
- [Anthropic Threshold ML-DSA](https://github.com/anthropics/crypto-notes/tree/main/notes/000001-threshold-ml-dsa)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST SP 800-227 — Recommendations for KEMs](https://csrc.nist.gov/pubs/sp/800/227/final)
- [NIST IR 8547 — Transition to PQC Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [Signal PQXDH](https://signal.org/docs/specifications/pqxdh/)

## Catatan keputusan

Dokumen ini adalah peta jalan penelitian. Tidak ada dependency PQC yang ditambahkan ke workspace produksi, tidak ada format transaksi yang diubah, tidak ada kontrak dideploy, dan tidak ada parameter produksi yang dibekukan.

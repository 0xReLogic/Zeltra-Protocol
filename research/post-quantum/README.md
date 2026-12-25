# Inisiatif Riset Ketahanan Kuantum Zeltra (ZQRI)

Status: **Dokumen riset awal — belum menjadi spesifikasi produksi**  
Tanggal: 25 Desember 2026  
Cabang: **research/zqri-post-quantum**

## Tujuan

Menyusun jalur migrasi bertahap agar Zeltra dapat mengadopsi kriptografi pasca-kuantum (post-quantum cryptography/PQC) tanpa mengorbankan privasi pembayaran, kepemilikan mandiri, integritas saldo, dan kompatibilitas wallet.

ZQRI tidak mengasumsikan bahwa seluruh kriptografi Zeltra harus diganti. Setiap komponen dinilai berdasarkan ancaman, ketergantungan, biaya migrasi, dan bukti keamanan yang tersedia.

## Ruang lingkup

1. Inventaris algoritma dan titik penggunaannya di source code Zeltra.
2. Desain awal Memo V2 dengan key encapsulation mechanism (KEM) pasca-kuantum.
3. Kajian alternatif sistem bukti transaksi privat untuk menggantikan ketergantungan Groth16/BLS12-381.
4. Strategi tanda tangan dan otorisasi pasca-kuantum.
5. Rencana migrasi data, alamat, wallet, kontrak, dan relayer.

## Dokumen

- [Inventaris kriptografi](CRYPTOGRAPHIC_INVENTORY.md)
- [Rancangan Memo V2](PQ_MEMO_V2.md)
- [Kajian sistem bukti pasca-kuantum](PQ_PROOF_SYSTEMS.md)
- [Peta jalan migrasi](ZQRI_ROADMAP.md)

## Prinsip desain

- **Tidak mengubah produksi pada tahap riset.** Kode saat ini tetap menjadi baseline.
- **Versi baru, bukan perubahan diam-diam.** Format alamat, memo, note, proof, dan signature harus memiliki versi serta domain separation yang jelas.
- **Standar sebelum eksperimen.** ML-KEM, ML-DSA, dan SLH-DSA dievaluasi sesuai FIPS NIST; desain ZK baru tetap dianggap eksperimen sampai dianalisis dan diaudit.
- **Keamanan menyeluruh.** KEM pasca-kuantum tidak otomatis membuat proof system, wallet, kontrak, atau jaringan menjadi pasca-kuantum.
- **Fail-closed.** Format/algoritma yang tidak dikenal harus ditolak; jangan menurunkan keamanan secara diam-diam.
- **Kompatibilitas eksplisit.** Jalur lama dan baru harus dibedakan, diuji, dan dimigrasikan dengan aturan yang dapat diverifikasi.

## Status dan batasan

Dokumen ini dibuat dari peninjauan statis terhadap source code dan dokumentasi repository pada branch **main** (snapshot yang ditinjau: commit **6e15b7a08d8baaef5af9808e48d3fd5a0780409d**). Ini bukan audit keamanan, bukan pembuktian formal, dan bukan jaminan bahwa deployment aktif identik dengan source code yang ditinjau.

Catatan Anthropic crypto-notes adalah catatan riset dan prototipe, bukan pustaka siap-produksi. Catatan Post-Quantum Zcash sendiri menyatakan sejumlah klaim keamanan untuk keseluruhan ledger masih terbuka. Gunakan sebagai bahan penelitian, bukan spesifikasi yang dapat langsung disalin.

## Referensi utama

- Anthropic, [crypto-notes](https://github.com/anthropics/crypto-notes)
- Anthropic, [Post-quantum cryptography through Zcash](https://github.com/anthropics/crypto-notes/tree/main/notes/000012-pq-zcash)
- Anthropic, [Threshold ML-DSA](https://github.com/anthropics/crypto-notes/tree/main/notes/000001-threshold-ml-dsa)
- NIST, [FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- NIST, [FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- NIST, [IR 8547 — Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
